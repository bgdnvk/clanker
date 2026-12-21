package sbom

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/inventory"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// ImageOptions bounds container image scanning.
type ImageOptions struct {
	// DockerPath is the docker CLI to use (default "docker").
	DockerPath string
	// MaxImageBytes refuses images whose reported size exceeds this.
	MaxImageBytes int64
	// MaxTarBytes caps how much of the exported layer stream is read.
	MaxTarBytes int64
	// DockerSave is injectable for tests; it must return the `docker save` tar.
	DockerSave func(ctx context.Context, ref string) (io.ReadCloser, error)
	// Now is injectable for tests.
	Now func() time.Time
}

func (o *ImageOptions) normalize() {
	if o.DockerPath == "" {
		o.DockerPath = "docker"
	}
	if o.MaxImageBytes <= 0 {
		o.MaxImageBytes = 4 << 30 // 4 GiB
	}
	if o.MaxTarBytes <= 0 {
		o.MaxTarBytes = 8 << 30
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.DockerSave == nil {
		o.DockerSave = func(ctx context.Context, ref string) (io.ReadCloser, error) {
			cmd := exec.CommandContext(ctx, o.DockerPath, "save", ref) // #nosec G204 -- docker CLI invoked directly with an argument array; no shell
			// Keep docker's stderr out of the stream; surface it on failure.
			var stderr strings.Builder
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				return nil, err
			}
			if err := cmd.Start(); err != nil {
				return nil, fmt.Errorf("docker save: %w", err)
			}
			return &cmdReader{ReadCloser: stdout, cmd: cmd, stderr: &stderr}, nil
		}
	}
}

type cmdReader struct {
	io.ReadCloser
	cmd    *exec.Cmd
	stderr *strings.Builder
}

func (c *cmdReader) Close() error {
	err := c.ReadCloser.Close()
	if waitErr := c.cmd.Wait(); waitErr != nil && err == nil {
		msg := strings.TrimSpace(c.stderr.String())
		if msg == "" {
			msg = waitErr.Error()
		}
		err = fmt.Errorf("docker save failed: %s", msg)
	}
	return err
}

// ImageResult is the outcome of scanning a container image.
type ImageResult struct {
	Reference   string          `json:"reference"`
	OS          string          `json:"os,omitempty"`
	Packages    []model.Package `json:"packages"`
	Warnings    []string        `json:"warnings,omitempty"`
	Limitations []string        `json:"limitations,omitempty"`
}

// ScanImage inventories packages from a container image reference.
//
// It reads the image filesystem (via `docker save`) rather than running it: a
// scanned image must never be executed. Layers are merged in manifest order,
// applying OCI whiteouts and opaque-directory deletions, so the package
// databases parsed are the final filesystem state — an upgrade or removal in
// an upper layer replaces or deletes the lower version rather than leaving it
// behind as a false positive. Supported databases: dpkg status/status.d, APK
// installed, and RPM SQLite (rpmdb.sqlite). Unsupported formats are reported
// explicitly in Limitations instead of being silently skipped.
func ScanImage(ctx context.Context, ref string, opts ImageOptions) (ImageResult, error) {
	opts.normalize()
	if strings.TrimSpace(ref) == "" {
		return ImageResult{}, fmt.Errorf("container image reference is required")
	}
	res := ImageResult{Reference: ref}
	stream, err := opts.DockerSave(ctx, ref)
	if err != nil {
		return res, err
	}
	defer stream.Close()

	workDir, err := os.MkdirTemp("", "clanker-image-*")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(workDir)

	archive, err := spoolImageArchive(ctx, stream, workDir, opts.MaxTarBytes)
	if err != nil {
		return res, err
	}
	layers, err := archive.resolveLayers()
	if err != nil {
		return res, err
	}
	limits := &scanLimits{maxLayerBytes: 512 << 20, layersScanned: 0}
	// merged maps final filesystem paths to the temp file holding the winning
	// version of each database file.
	merged := map[string]string{}
	for _, layer := range layers {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if limits.layersScanned > 256 {
			return res, fmt.Errorf("image has more than 256 layers")
		}
		if layer.path == "" {
			if layer.required {
				return res, fmt.Errorf("image manifest references missing layer %q", layer.name)
			}
			continue
		}
		upper, whiteouts, recognized, lerr := scanLayerBlob(layer.path, workDir, limits.maxLayerBytes)
		if lerr != nil {
			if layer.required {
				return res, fmt.Errorf("read image layer %s: %w", layer.name, lerr)
			}
			continue
		}
		if !recognized {
			if layer.required {
				return res, fmt.Errorf("image manifest layer %s is not a tar archive", layer.name)
			}
			continue // config JSON or other non-layer blob
		}
		applyWhiteouts(merged, whiteouts)
		for p, f := range upper {
			merged[p] = f
		}
		limits.layersScanned++
	}
	// Flat archives (legacy test/export shape) are treated as a final layer.
	for p, f := range archive.flat {
		merged[p] = f
	}

	res.OS = parseMergedOS(merged)
	vendor := vendorOf(res.OS)
	pkgs, warnings, limitations := parseMergedPackages(merged, res.OS, vendor)
	res.Packages = dedupePackages(pkgs)
	res.Warnings = append(res.Warnings, warnings...)
	res.Limitations = append(res.Limitations, limitations...)

	if len(res.Packages) == 0 {
		res.Warnings = append(res.Warnings,
			"no distribution package database was found in the image layers (import a generated SBOM instead)")
	}
	if len(res.Packages) > 0 && res.OS == "" {
		res.Warnings = append(res.Warnings,
			"distro could not be identified from os-release; advisories may be less precise")
	}
	return res, nil
}

// scanLimits bounds the work done inside nested layers.
type scanLimits struct {
	maxLayerBytes int64
	layersScanned int
}

// spooledArchive keeps layer blobs on disk instead of memory so a large image
// cannot exhaust the scanner process. Layers are processed in manifest order
// after the outer archive has been read once.
type spooledArchive struct {
	workDir     string
	layerFiles  map[string]string
	layerOrder  []string
	flat        map[string]string
	manifest    []byte
	index       []byte
	maxFileSize int64
}

func spoolImageArchive(ctx context.Context, stream io.Reader, workDir string, maxTarBytes int64) (*spooledArchive, error) {
	a := &spooledArchive{
		workDir: workDir, layerFiles: map[string]string{}, flat: map[string]string{},
		maxFileSize: 512 << 20,
	}
	tr := tar.NewReader(io.LimitReader(stream, maxTarBytes))
	entries := 0
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read image archive: %w", err)
		}
		entries++
		if entries > 200000 {
			return nil, fmt.Errorf("image archive has too many entries")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		clean := cleanArchivePath(hdr.Name)
		if clean == "" {
			continue
		}
		switch clean {
		case "manifest.json", "index.json":
			raw, rerr := io.ReadAll(io.LimitReader(tr, 4<<20))
			if rerr != nil {
				return nil, fmt.Errorf("read %s: %w", clean, rerr)
			}
			if clean == "manifest.json" {
				a.manifest = raw
			} else {
				a.index = raw
			}
			continue
		}
		if kind := inventoryKind(clean); kind != "" {
			tmp, serr := spoolReader(tr, workDir, fileSizeLimit(kind))
			if serr != nil {
				return nil, fmt.Errorf("spool %s: %w", clean, serr)
			}
			a.flat[clean] = tmp
			continue
		}
		// Legacy flat archives can store the root filesystem under a prefix
		// such as blobs/rootfs/...; canonicalise the known database suffixes.
		if canonical := flatInventoryPath(clean); canonical != "" {
			tmp, serr := spoolReader(tr, workDir, fileSizeLimit(inventoryKind(canonical)))
			if serr != nil {
				return nil, fmt.Errorf("spool %s: %w", clean, serr)
			}
			a.flat[canonical] = tmp
			continue
		}
		if looksLikeLayer(clean) {
			if len(a.layerOrder) >= 512 {
				return nil, fmt.Errorf("image has too many layer blobs")
			}
			tmp, serr := spoolReader(tr, workDir, a.maxFileSize)
			if serr != nil {
				return nil, fmt.Errorf("spool layer %s: %w", clean, serr)
			}
			a.layerFiles[clean] = tmp
			a.layerOrder = append(a.layerOrder, clean)
		}
	}
	return a, nil
}

type layerSpec struct {
	name     string
	path     string
	required bool
}

type dockerManifestEntry struct {
	Layers []string `json:"Layers"`
}

type ociIndex struct {
	Manifests []struct {
		Digest string `json:"digest"`
	} `json:"manifests"`
}

type ociManifest struct {
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
}

// resolveLayers picks layer order from docker-save manifest.json or an OCI
// index/manifest, falling back to archive order for minimal fixtures that
// carry only blobs.
func (a *spooledArchive) resolveLayers() ([]layerSpec, error) {
	if len(a.manifest) > 0 {
		var entries []dockerManifestEntry
		if json.Unmarshal(a.manifest, &entries) == nil && len(entries) > 0 && len(entries[0].Layers) > 0 {
			var out []layerSpec
			for _, raw := range entries[0].Layers {
				name := cleanArchivePath(raw)
				p := a.layerFiles[name]
				out = append(out, layerSpec{name: name, path: p, required: true})
			}
			return out, nil
		}
	}
	if len(a.index) > 0 {
		var idx ociIndex
		if json.Unmarshal(a.index, &idx) == nil && len(idx.Manifests) > 0 {
			digest := idx.Manifests[0].Digest
			if blob := a.blobPath(digest); blob != "" {
				if raw, err := os.ReadFile(blob); err == nil { // #nosec G304 -- internal spooled archive blob
					var man ociManifest
					if json.Unmarshal(raw, &man) == nil && len(man.Layers) > 0 {
						var out []layerSpec
						for _, l := range man.Layers {
							name := blobNameForDigest(l.Digest)
							out = append(out, layerSpec{name: name, path: a.blobPath(l.Digest), required: true})
						}
						return out, nil
					}
				}
			}
		}
	}
	out := make([]layerSpec, 0, len(a.layerOrder))
	for _, name := range a.layerOrder {
		out = append(out, layerSpec{name: name, path: a.layerFiles[name], required: false})
	}
	return out, nil
}

func blobNameForDigest(digest string) string {
	digest = strings.TrimSpace(digest)
	if strings.HasPrefix(digest, "sha256:") {
		return "blobs/sha256/" + strings.TrimPrefix(digest, "sha256:")
	}
	return ""
}

func (a *spooledArchive) blobPath(digest string) string {
	return a.layerFiles[blobNameForDigest(digest)]
}

func cleanArchivePath(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimPrefix(name, "/")
	clean := path.Clean(name)
	if clean == "." || clean == "" {
		return ""
	}
	return clean
}

func spoolReader(r io.Reader, dir string, limit int64) (string, error) {
	f, err := os.CreateTemp(dir, "img-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	if n > limit {
		os.Remove(name)
		return "", fmt.Errorf("file exceeds %d byte scan limit", limit)
	}
	return name, nil
}

// looksLikeLayer reports whether a tar entry could be an image layer blob.
func looksLikeLayer(name string) bool {
	base := path.Base(name)
	if base == "layer.tar" {
		return true
	}
	if strings.HasPrefix(name, "blobs/") && len(base) >= 32 && isHex(base) {
		return true
	}
	return false
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

const (
	kindOSRelease  = "os-release"
	kindDpkg       = "dpkg"
	kindDpkgStatus = "dpkg-statusd"
	kindAPK        = "apk"
	kindRPM        = "rpm"
)

// inventoryKind matches the package databases we parse inside a merged layer.
func inventoryKind(clean string) string {
	switch {
	case clean == "var/lib/dpkg/status":
		return kindDpkg
	case strings.HasPrefix(clean, "var/lib/dpkg/status.d/"):
		if strings.HasSuffix(clean, "/") {
			return ""
		}
		return kindDpkgStatus
	case clean == "lib/apk/db/installed" || clean == "usr/lib/apk/db/installed":
		return kindAPK
	case clean == "var/lib/rpm/rpmdb.sqlite" || clean == "usr/lib/sysimage/rpm/rpmdb.sqlite" ||
		clean == "var/lib/rpm/Packages" || clean == "usr/lib/sysimage/rpm/Packages":
		return kindRPM
	case clean == "etc/os-release" || clean == "usr/lib/os-release":
		return kindOSRelease
	}
	return ""
}

// flatInventoryPath maps an archive-prefixed rootfs path (blobs/rootfs/etc/...)
// to its canonical absolute filesystem path for flat archives.
func flatInventoryPath(clean string) string {
	for _, canonical := range []string{
		"etc/os-release", "usr/lib/os-release", "var/lib/dpkg/status",
		"lib/apk/db/installed", "usr/lib/apk/db/installed",
		"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite",
		"var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages",
	} {
		if strings.HasSuffix(clean, "/"+canonical) {
			return canonical
		}
	}
	if idx := strings.Index(clean, "var/lib/dpkg/status.d/"); idx >= 0 {
		if base := path.Base(clean); base != "" && base != "." && base != "/" {
			return "var/lib/dpkg/status.d/" + base
		}
	}
	return ""
}

func fileSizeLimit(kind string) int64 {
	switch kind {
	case kindDpkg:
		return 256 << 20
	case kindAPK:
		return 64 << 20
	case kindOSRelease:
		return 64 << 10
	case kindRPM:
		return 512 << 20
	default:
		return 64 << 20
	}
}

type whiteout struct {
	path   string
	opaque bool
}

// scanLayerBlob reads one layer tar and returns the database files it sets
// plus the whiteouts it declares. recognized is false when the blob is not a
// tar/gzip layer (for example an image config JSON fallback candidate).
func scanLayerBlob(file, workDir string, maxLayerBytes int64) (map[string]string, []whiteout, bool, error) {
	f, err := os.Open(file) // #nosec G304 -- spooled archive blob under the scan's private temp dir
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	buffered := bufio.NewReader(io.LimitReader(f, maxLayerBytes))
	magic, err := buffered.Peek(2)
	if err != nil {
		if err == io.EOF {
			return map[string]string{}, nil, true, nil
		}
		return nil, nil, false, err
	}
	var layer io.Reader = buffered
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gz, gerr := gzip.NewReader(buffered)
		if gerr != nil {
			return nil, nil, false, gerr
		}
		defer gz.Close()
		layer = gz
	}
	tr := tar.NewReader(layer)
	upper := map[string]string{}
	var whiteouts []whiteout
	first := true
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return upper, whiteouts, true, nil
		}
		if err != nil {
			if first {
				// A non-tar candidate (config JSON, manifest blob) is not a layer.
				return nil, nil, false, nil
			}
			return nil, nil, true, err
		}
		first = false
		clean := cleanArchivePath(hdr.Name)
		if clean == "" {
			continue
		}
		base := path.Base(clean)
		if base == ".wh..wh..opq" {
			dir := path.Dir(clean)
			if dir == "." {
				dir = ""
			}
			whiteouts = append(whiteouts, whiteout{path: dir, opaque: true})
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			target := strings.TrimSuffix(strings.TrimPrefix(base, ".wh."), "/")
			if target == "" {
				continue
			}
			dir := path.Dir(clean)
			if dir == "." {
				dir = ""
			}
			whiteouts = append(whiteouts, whiteout{path: path.Join(dir, target)})
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		kind := inventoryKind(clean)
		if kind == "" {
			continue
		}
		tmp, serr := spoolReader(tr, workDir, fileSizeLimit(kind))
		if serr != nil {
			return nil, nil, true, serr
		}
		upper[clean] = tmp
	}
}

// applyWhiteouts removes lower-layer files hidden by OCI whiteouts. Upper
// files from the same layer are merged after this call, so they survive.
func applyWhiteouts(files map[string]string, whiteouts []whiteout) {
	for _, w := range whiteouts {
		if w.opaque {
			if w.path == "" {
				for k := range files {
					delete(files, k)
				}
				continue
			}
			prefix := w.path + "/"
			for k := range files {
				if k == w.path || strings.HasPrefix(k, prefix) {
					delete(files, k)
				}
			}
			continue
		}
		target := strings.TrimSuffix(w.path, "/")
		prefix := target + "/"
		for k := range files {
			if k == target || strings.HasPrefix(k, prefix) {
				delete(files, k)
			}
		}
	}
}

func parseMergedOS(files map[string]string) string {
	p := files["etc/os-release"]
	if p == "" {
		p = files["usr/lib/os-release"]
	}
	if p == "" {
		return ""
	}
	f, err := os.Open(p) // #nosec G304 -- internal spooled layer file
	if err != nil {
		return ""
	}
	defer f.Close()
	fields, err := inventory.ParseOSReleaseFields(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	return inventory.EcosystemFromFields(fields)
}

func parseMergedPackages(files map[string]string, ecosystem, vendor string) (pkgs []model.Package, warnings, limitations []string) {
	// dpkg status (full database).
	if p := files["var/lib/dpkg/status"]; p != "" {
		if parsed, err := parseDpkgFile(p, ecosystem, vendor, false); err != nil {
			warnings = append(warnings, "dpkg database could not be parsed: "+err.Error())
		} else {
			pkgs = append(pkgs, parsed...)
		}
	}
	// Distroless dpkg status.d directory: one stanza file per package.
	var statusDPaths []string
	for p := range files {
		if strings.HasPrefix(p, "var/lib/dpkg/status.d/") {
			statusDPaths = append(statusDPaths, p)
		}
	}
	sort.Strings(statusDPaths)
	for _, sp := range statusDPaths {
		parsed, err := parseDpkgFile(files[sp], ecosystem, vendor, true)
		if err != nil {
			warnings = append(warnings, "dpkg status.d file "+path.Base(sp)+" could not be parsed: "+err.Error())
			continue
		}
		pkgs = append(pkgs, parsed...)
	}
	// APK installed database.
	for _, p := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if fp := files[p]; fp != "" {
			f, err := os.Open(fp) // #nosec G304 -- internal spooled layer file
			if err != nil {
				warnings = append(warnings, "APK database could not be opened: "+err.Error())
				continue
			}
			parsed, perr := inventory.ParseAPKReader(io.LimitReader(f, 64<<20), ecosystem, vendor)
			f.Close()
			if perr != nil {
				warnings = append(warnings, "APK database could not be parsed: "+perr.Error())
			} else {
				pkgs = append(pkgs, parsed...)
			}
			break
		}
	}
	// RPM database: prefer the modern SQLite layout.
	rpmPath := ""
	for _, p := range []string{"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/Packages"} {
		if fp := files[p]; fp != "" {
			rpmPath = fp
			break
		}
	}
	if rpmPath != "" {
		if isSQLiteFile(rpmPath) {
			parsed, err := parseRPMDB(rpmPath, ecosystem, vendor)
			if err != nil {
				warnings = append(warnings, "RPM SQLite database could not be parsed: "+err.Error())
			} else {
				pkgs = append(pkgs, parsed...)
			}
		} else {
			limitations = append(limitations,
				"RPM Berkeley DB package database (var/lib/rpm/Packages) is not supported; use an rpmdb.sqlite image or export an SBOM")
		}
	}
	return pkgs, warnings, limitations
}

func parseDpkgFile(path, ecosystem, vendor string, statusDir bool) ([]model.Package, error) {
	f, err := os.Open(path) // #nosec G304 -- internal spooled layer file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if statusDir {
		raw, err := io.ReadAll(io.LimitReader(f, 64<<20))
		if err != nil {
			return nil, err
		}
		// Distroless status.d files omit the Status field; each file describes
		// an installed package (possibly multiple stanzas).
		if !bytes.Contains(raw, []byte("Status:")) {
			raw = append([]byte("Status: install ok installed\n"), raw...)
		}
		return inventory.ParseDpkgReader(bytes.NewReader(raw), ecosystem, vendor)
	}
	return inventory.ParseDpkgReader(io.LimitReader(f, 256<<20), ecosystem, vendor)
}

func dedupePackages(in []model.Package) []model.Package {
	if len(in) == 0 {
		return in
	}
	seen := map[string]bool{}
	out := make([]model.Package, 0, len(in))
	for _, p := range in {
		key := p.Manager + "|" + p.Name + "|" + p.Arch + "|" + p.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Manager != out[j].Manager {
			return out[i].Manager < out[j].Manager
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func vendorOf(ecosystem string) string {
	switch {
	case strings.HasPrefix(ecosystem, "Ubuntu"):
		return "Ubuntu"
	case strings.HasPrefix(ecosystem, "Debian"):
		return "Debian"
	case strings.HasPrefix(ecosystem, "Alpine"):
		return "Alpine"
	case strings.HasPrefix(ecosystem, "Rocky"):
		return "Rocky Linux"
	case strings.HasPrefix(ecosystem, "AlmaLinux"):
		return "AlmaLinux"
	case strings.HasPrefix(ecosystem, "Red Hat"):
		return "Red Hat"
	case strings.HasPrefix(ecosystem, "CentOS"):
		return "CentOS"
	case strings.HasPrefix(ecosystem, "Fedora"):
		return "Fedora"
	case strings.HasPrefix(ecosystem, "openSUSE"), strings.HasPrefix(ecosystem, "SUSE"):
		return "SUSE"
	}
	return ""
}

// ImageInspectSize returns the reported image size, used to refuse large exports
// before streaming gigabytes.
func ImageInspectSize(ctx context.Context, dockerPath, ref string) (int64, error) {
	if dockerPath == "" {
		dockerPath = "docker"
	}
	out, err := exec.CommandContext(ctx, dockerPath, "image", "inspect", "--format", "{{.Size}}", ref).Output() // #nosec G204 -- docker CLI invoked directly with an argument array; no shell
	if err != nil {
		return 0, fmt.Errorf("docker image inspect %s: %w", ref, err)
	}
	var size int64
	if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &size); err != nil {
		return 0, fmt.Errorf("unexpected docker inspect output %q", strings.TrimSpace(string(out)))
	}
	return size, nil
}

// MarshalSummary is used by the CLI to print a parsed document or image result.
func MarshalSummary(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

var _ = filepath.Clean

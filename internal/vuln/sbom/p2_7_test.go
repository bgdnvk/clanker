package sbom

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildLayer(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	// deterministic order
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	for _, n := range names {
		content := files[n]
		hdr := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	return out.Bytes()
}

func buildImageArchive(t *testing.T, manifest string, layers map[string][]byte, order []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, data []byte) {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if manifest != "" {
		add("manifest.json", []byte(manifest))
	}
	for _, name := range order {
		add(name, layers[name])
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func scanArchive(t *testing.T, archive []byte) ImageResult {
	t.Helper()
	res, err := ScanImage(context.Background(), "test:latest", ImageOptions{
		DockerSave: func(context.Context, string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(archive)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestScanImageMergesLayersAndHonoursWhiteoutsAndManifestOrder(t *testing.T) {
	base := buildLayer(t, map[string]string{
		"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n" +
			"Package: bash\nStatus: install ok installed\nVersion: 5.0\nArchitecture: amd64\n",
	})
	// Archive order is top first; manifest order (base, top) must win.
	top := buildLayer(t, map[string]string{
		"var/lib/dpkg/status": "Package: openssl\nStatus: install ok installed\nVersion: 2.0\nArchitecture: amd64\n",
	})
	manifest := `[{"Config":"cfg.json","RepoTags":["test:latest"],"Layers":["base/layer.tar","top/layer.tar"]}]`
	archive := buildImageArchive(t, manifest, map[string][]byte{
		"top/layer.tar": top, "base/layer.tar": base,
	}, []string{"top/layer.tar", "base/layer.tar"})
	res := scanArchive(t, archive)
	if res.OS != "Debian:12" {
		t.Fatalf("OS = %q", res.OS)
	}
	if len(res.Packages) != 1 {
		t.Fatalf("packages = %+v, want only final openssl 2.0", res.Packages)
	}
	p := res.Packages[0]
	if p.Name != "openssl" || p.Version != "2.0" {
		t.Fatalf("final package = %+v", p)
	}
}

func TestScanImageAppliesOpaqueWhiteoutAndParsesDistrolessStatusD(t *testing.T) {
	base := buildLayer(t, map[string]string{
		"usr/lib/os-release":                "ID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status.d/openssl":     "Package: openssl\nVersion: 1.0\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/bash":        "Package: bash\nVersion: 5.0\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/left-behind": "Package: curl\nVersion: 7.0\nArchitecture: amd64\n",
	})
	top := buildLayer(t, map[string]string{
		// Opaque directory hides every lower entry; then the new openssl is added.
		"var/lib/dpkg/status.d/.wh..wh..opq": "",
		"var/lib/dpkg/status.d/openssl":      "Package: openssl\nVersion: 3.0\nArchitecture: amd64\n",
	})
	archive := buildImageArchive(t, "", map[string][]byte{
		"l1/layer.tar": base, "l2/layer.tar": top,
	}, []string{"l1/layer.tar", "l2/layer.tar"})
	res := scanArchive(t, archive)
	if len(res.Packages) != 1 {
		t.Fatalf("packages = %+v, want only new openssl", res.Packages)
	}
	if res.Packages[0].Name != "openssl" || res.Packages[0].Version != "3.0" {
		t.Fatalf("package = %+v", res.Packages[0])
	}
}

func TestScanImageRegularWhiteoutDeletesSpecificFile(t *testing.T) {
	base := buildLayer(t, map[string]string{
		"etc/os-release":                "ID=debian\nVERSION_ID=\"12\"\n",
		"var/lib/dpkg/status.d/openssl": "Package: openssl\nVersion: 1.0\nArchitecture: amd64\n",
		"var/lib/dpkg/status.d/bash":    "Package: bash\nVersion: 5.0\nArchitecture: amd64\n",
	})
	top := buildLayer(t, map[string]string{
		"var/lib/dpkg/status.d/.wh.bash": "",
	})
	archive := buildImageArchive(t, "", map[string][]byte{
		"l1/layer.tar": base, "l2/layer.tar": top,
	}, []string{"l1/layer.tar", "l2/layer.tar"})
	res := scanArchive(t, archive)
	if len(res.Packages) != 1 || res.Packages[0].Name != "openssl" {
		t.Fatalf("whiteout did not remove bash: %+v", res.Packages)
	}
}

func rpmHeaderBlob(name, version, release, epoch, arch, vendor, source string) []byte {
	type entry struct {
		tag    uint32
		typ    uint32
		offset uint32
		count  uint32
	}
	var data []byte
	addString := func(tag uint32, s string) entry {
		off := uint32(len(data))
		data = append(data, []byte(s)...)
		data = append(data, 0)
		return entry{tag: tag, typ: 6, offset: off, count: 1}
	}
	entries := []entry{
		addString(rpmTagName, name),
		addString(rpmTagVersion, version),
		addString(rpmTagRelease, release),
		addString(rpmTagVendor, vendor),
		addString(rpmTagArch, arch),
		addString(rpmTagSourceRPM, source),
	}
	epochOff := uint32(len(data))
	var ep [4]byte
	if epoch == "" {
		epoch = "0"
	}
	var ev int32
	for _, c := range epoch {
		ev = ev*10 + int32(c-'0')
	}
	binary.BigEndian.PutUint32(ep[:], uint32(ev))
	data = append(data, ep[:]...)
	entries = append(entries, entry{tag: rpmTagEpoch, typ: 4, offset: epochOff, count: 1})
	// Header: magic(4) reserved(4) nindex(4) hsize(4) index data
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	_ = binary.Write(&out, binary.BigEndian, uint32(len(entries)))
	_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
	for _, e := range entries {
		_ = binary.Write(&out, binary.BigEndian, e.tag)
		_ = binary.Write(&out, binary.BigEndian, e.typ)
		_ = binary.Write(&out, binary.BigEndian, e.offset)
		_ = binary.Write(&out, binary.BigEndian, e.count)
	}
	out.Write(data)
	return out.Bytes()
}

func writeRPMDBFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for i, blob := range [][]byte{
		rpmHeaderBlob("bash", "5.2.21", "2.el9", "", "x86_64", "Red Hat, Inc.", "bash-5.2.21-2.el9.src.rpm"),
		rpmHeaderBlob("openssl", "3.0.7", "28.el9_2", "1", "x86_64", "Rocky Enterprise Software Foundation", "openssl-3.0.7-28.el9_2.src.rpm"),
	} {
		if _, err := db.Exec(`INSERT INTO Packages (hnum, blob) VALUES (?, ?)`, i+1, blob); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	return path
}

func TestScanImageParsesRPMDatabaseAndMapsRockyEcosystem(t *testing.T) {
	rpmPath := writeRPMDBFile(t)
	raw, err := os.ReadFile(rpmPath)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture is binary; build the layer manually.
	var layerBuf bytes.Buffer
	tw := tar.NewWriter(&layerBuf)
	add := func(name string, content []byte) {
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	add("etc/os-release", []byte("ID=rocky\nVERSION_ID=\"9\"\nPRETTY_NAME=\"Rocky Linux 9\"\n"))
	add("var/lib/rpm/rpmdb.sqlite", raw)
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(layerBuf.Bytes())
	zw.Close()
	archive := buildImageArchive(t, "", map[string][]byte{"l1/layer.tar": gz.Bytes()}, []string{"l1/layer.tar"})
	res := scanArchive(t, archive)
	if res.OS != "Rocky Linux:9" {
		t.Fatalf("OS = %q", res.OS)
	}
	if len(res.Packages) != 2 {
		t.Fatalf("RPM packages = %+v (warnings %v limitations %v)", res.Packages, res.Warnings, res.Limitations)
	}
	openssl, ok := byName(res.Packages, "openssl")
	if !ok || openssl.Version != "1:3.0.7-28.el9_2" || openssl.Arch != "x86_64" || openssl.Vendor != "Rocky Enterprise Software Foundation" {
		t.Fatalf("openssl rpm = %+v", openssl)
	}
	if openssl.Manager != "rpm" || openssl.Origin != "openssl-3.0.7-28.el9_2.src.rpm" {
		t.Fatalf("rpm metadata = %+v", openssl)
	}
	bash, _ := byName(res.Packages, "bash")
	if bash.Version != "5.2.21-2.el9" {
		t.Fatalf("bash rpm = %+v", bash)
	}
}

func TestScanImageReportsUnsupportedBerkeleyDBRPMDatabase(t *testing.T) {
	layer := buildLayer(t, map[string]string{
		"etc/os-release":       "ID=rocky\nVERSION_ID=\"9\"\n",
		"var/lib/rpm/Packages": "\x00\x06\x15\x61 legacy berkeley db blob",
	})
	archive := buildImageArchive(t, "", map[string][]byte{"l1/layer.tar": layer}, []string{"l1/layer.tar"})
	res := scanArchive(t, archive)
	if len(res.Packages) != 0 {
		t.Fatalf("unexpected packages: %+v", res.Packages)
	}
	found := false
	for _, l := range res.Limitations {
		if strings.Contains(l, "Berkeley DB") {
			found = true
		}
	}
	if !found {
		t.Fatalf("unsupported RPM format not disclosed in limitations: %+v", res.Limitations)
	}
}

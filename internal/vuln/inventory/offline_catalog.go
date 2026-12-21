package inventory

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

var windowsKBPattern = regexp.MustCompile(`(?i)\bKB\s*(\d{4,})\b`)
var windowsKBDigits = regexp.MustCompile(`^\d{4,}$`)

// ParseWSUSSCN2Catalog reads an offline Microsoft Update catalog file. It
// accepts an extracted WSUSSCN2 XML document (the payload inside
// wsusscn2.cab) or a .cab container when cabextract/expand is available on
// the host. The parser is namespace-agnostic and extracts the fields needed
// for missing-update correlation: title, KB ids, severity, classifications,
// reboot behaviour and applicability/installed flags.
func ParseWSUSSCN2Catalog(path string) ([]model.WindowsUpdate, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured offline catalog path
	if err != nil {
		return nil, fmt.Errorf("read offline catalog: %w", err)
	}
	if len(raw) >= 4 && string(raw[:4]) == "MSCF" {
		xmlPath, cleanup, xerr := extractCatalogCab(path)
		if xerr != nil {
			return nil, xerr
		}
		defer cleanup()
		raw, err = os.ReadFile(xmlPath) // #nosec G304 -- extracted internal temp catalog
		if err != nil {
			return nil, err
		}
	}
	return parseWSUSSCN2XML(raw)
}

func extractCatalogCab(path string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "clanker-wsusscn2-*")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	try := [][]string{
		{"cabextract", "-q", "-d", dir, path},
		{"expand", path, "-F:wsusscn2.xml", dir},
		{"7z", "x", "-y", "-o" + dir, path},
	}
	var last error = errors.New("no cabinet extraction tool (cabextract, expand.exe or 7z) found")
	for _, argv := range try {
		bin, lerr := exec.LookPath(argv[0])
		if lerr != nil {
			continue
		}
		cmd := exec.Command(bin, argv[1:]...) // #nosec G204 -- fixed extractor binaries with operator-supplied catalog path as an argument
		if out, rerr := cmd.CombinedOutput(); rerr != nil {
			last = fmt.Errorf("%s extraction failed: %v: %s", argv[0], rerr, strings.TrimSpace(string(out)))
			continue
		}
		// Prefer wsusscn2.xml; otherwise the first XML file extracted.
		var found string
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() {
				return nil
			}
			if strings.EqualFold(filepath.Base(p), "wsusscn2.xml") {
				found = p
				return io.EOF
			}
			if found == "" && strings.EqualFold(filepath.Ext(p), ".xml") {
				found = p
			}
			return nil
		})
		if found != "" {
			return found, cleanup, nil
		}
		last = fmt.Errorf("%s did not extract an XML catalog", argv[0])
	}
	cleanup()
	return "", func() {}, last
}

type offlineCatalogBuilder struct {
	title, severity, classification, reboot string
	kbs                                     map[string]bool
	applicable, installed, hidden           *bool
}

func (b *offlineCatalogBuilder) addKBText(text string) {
	for _, m := range windowsKBPattern.FindAllStringSubmatch(text, -1) {
		b.kbs["KB"+m[1]] = true
	}
	trimmed := strings.TrimSpace(text)
	if windowsKBDigits.MatchString(trimmed) {
		b.kbs["KB"+trimmed] = true
	}
}

func (b *offlineCatalogBuilder) addAttr(name, value string) {
	name = strings.ToLower(strings.TrimSpace(name))
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	switch name {
	case "title", "updatetitle":
		b.title = value
		b.addKBText(value)
	case "kb", "kbid", "kbids", "kbarticle", "kbarticleid", "kbarticleids", "knowledgebasearticle", "securitybulletinid", "bulletinid":
		b.addKBText(value)
	case "msrcseverity", "severity":
		b.severity = value
	case "classification", "classifications", "categories", "category":
		b.classification = value
	case "rebootbehavior", "reboot":
		b.reboot = value
	case "isapplicable", "applicable":
		if v, ok := parseBool(value); ok {
			b.applicable = &v
		}
	case "isinstalled", "installed":
		if v, ok := parseBool(value); ok {
			b.installed = &v
		}
	case "ishidden", "hidden":
		if v, ok := parseBool(value); ok {
			b.hidden = &v
		}
	}
}

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "y":
		return true, true
	case "0", "false", "no", "n":
		return false, true
	}
	return false, false
}

func parseWSUSSCN2XML(raw []byte) ([]model.WindowsUpdate, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var (
		current *offlineCatalogBuilder
		stack   []string
		updates []model.WindowsUpdate
		seen    = map[string]bool{}
	)
	flush := func() {
		if current == nil {
			return
		}
		defer func() { current = nil; stack = nil }()
		if current.installed != nil && *current.installed {
			return
		}
		if current.applicable != nil && !*current.applicable {
			return
		}
		if current.hidden != nil && *current.hidden {
			return
		}
		if strings.TrimSpace(current.title) == "" && len(current.kbs) == 0 {
			return
		}
		var kbs []string
		for kb := range current.kbs {
			kbs = append(kbs, kb)
		}
		sortStrings(kbs)
		key := strings.ToLower(strings.Join(kbs, ",")) + "|" + strings.ToLower(strings.TrimSpace(current.title))
		if seen[key] {
			return
		}
		seen[key] = true
		updates = append(updates, model.WindowsUpdate{
			Title: current.title, KBs: kbs, MsrcSeverity: current.severity,
			Classification: splitClassification(current.classification), RebootBehavior: current.reboot,
		})
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse offline catalog XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			attrs := make(map[string]string, len(t.Attr))
			for _, a := range t.Attr {
				attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			if local == "update" || local == "package" {
				if current != nil {
					flush()
				}
				current = &offlineCatalogBuilder{kbs: map[string]bool{}}
				stack = []string{local}
				for k, v := range attrs {
					current.addAttr(k, v)
				}
				continue
			}
			if current != nil {
				stack = append(stack, local)
				for k, v := range attrs {
					current.addAttr(k, v)
				}
			}
		case xml.CharData:
			if current != nil && len(stack) > 0 {
				local := stack[len(stack)-1]
				text := string(t)
				switch local {
				case "title", "updatetitle":
					current.title = strings.TrimSpace(current.title + " " + text)
					current.addKBText(text)
				case "kb", "kbid", "kbids", "kbarticle", "kbarticleid", "kbarticleids", "knowledgebasearticle", "securitybulletinid", "bulletinid":
					current.addKBText(text)
				case "msrcseverity", "severity":
					if current.severity == "" {
						current.severity = strings.TrimSpace(text)
					}
				case "classification", "classifications", "categories", "category":
					current.classification = strings.TrimSpace(current.classification + " " + text)
				case "rebootbehavior", "reboot":
					if current.reboot == "" {
						current.reboot = strings.TrimSpace(text)
					}
				case "isapplicable", "applicable", "isinstalled", "installed", "ishidden", "hidden":
					if v, ok := parseBool(string(t)); ok {
						switch local {
						case "isapplicable", "applicable":
							current.applicable = &v
						case "isinstalled", "installed":
							current.installed = &v
						case "ishidden", "hidden":
							current.hidden = &v
						}
					}
				}
			}
		case xml.EndElement:
			local := strings.ToLower(t.Name.Local)
			if current != nil {
				if local == "update" || local == "package" {
					flush()
				} else if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
	}
	if current != nil {
		flush()
	}
	if len(updates) == 0 {
		return nil, errors.New("offline catalog contained no applicable update entries")
	}
	return updates, nil
}

func splitClassification(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := regexp.MustCompile(`[,;|]`).Split(raw, -1)
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// ApplyOfflineCatalog merges applicable catalog updates into the Windows
// servicing state. When the live WUA was unavailable, the catalog becomes the
// applicability source and WUAStatus is set to ok with provenance recorded;
// when both exist, missing updates are unioned by KB/title.
func ApplyOfflineCatalog(ws *model.WindowsState, path string) (int, error) {
	if ws == nil {
		return 0, errors.New("offline catalog requires Windows servicing data in the inventory")
	}
	updates, err := ParseWSUSSCN2Catalog(path)
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, u := range ws.MissingUpdates {
		seen[strings.ToLower(strings.Join(u.KBs, ","))+"|"+strings.ToLower(strings.TrimSpace(u.Title))] = true
	}
	added := 0
	for _, u := range updates {
		key := strings.ToLower(strings.Join(u.KBs, ",")) + "|" + strings.ToLower(strings.TrimSpace(u.Title))
		if seen[key] {
			continue
		}
		seen[key] = true
		ws.MissingUpdates = append(ws.MissingUpdates, u)
		added++
	}
	ws.OfflineCatalogUsed = true
	ws.OfflineCatalogPath = path
	if ws.CollectorStatus == nil {
		ws.CollectorStatus = map[string]string{}
	}
	liveOK := strings.EqualFold(strings.TrimSpace(ws.WUAStatus), "ok")
	if !liveOK {
		ws.WUAStatus = "ok"
		ws.CollectorStatus["windows_update"] = fmt.Sprintf("ok (offline catalog: %d applicable updates)", len(ws.MissingUpdates))
	} else {
		ws.CollectorStatus["windows_update"] = fmt.Sprintf("ok (%d applicable updates; offline catalog merged)", len(ws.MissingUpdates))
	}
	ws.CollectorStatus["offline_catalog"] = path
	return added, nil
}

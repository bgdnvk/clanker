package sbom

import (
	"database/sql"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	_ "modernc.org/sqlite"
)

// RPM header tag numbers used for package identity (rpmtag.h).
const (
	rpmTagName      = 1000
	rpmTagVersion   = 1001
	rpmTagRelease   = 1002
	rpmTagEpoch     = 1003
	rpmTagVendor    = 1011
	rpmTagArch      = 1022
	rpmTagSourceRPM = 1044
)

var rpmHeaderMagic = []byte{0x8e, 0xad, 0xe8, 0x01}

type rpmHeaderEntry struct {
	tag    uint32
	typ    uint32
	offset uint32
	count  uint32
}

// parseRPMDB reads a modern RPM SQLite package database (rpmdb.sqlite).
// The Packages table stores one immutable RPM header blob per installed
// package; we decode only the identity tags needed for vulnerability matching.
func parseRPMDB(path, ecosystem, vendor string) ([]model.Package, error) {
	dsn := "file:" + filepath.ToSlash(path) + "?mode=ro&immutable=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	rows, err := db.Query(`SELECT blob FROM Packages`)
	if err != nil {
		return nil, fmt.Errorf("read RPM packages table: %w", err)
	}
	defer rows.Close()
	var out []model.Package
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		p, ok := parseRPMHeaderBlob(blob)
		if !ok {
			continue
		}
		p.Ecosystem = ecosystem
		if p.Ecosystem == "" {
			p.Ecosystem = string(model.EcosystemUnknown)
		}
		p.Source = model.OriginRPM
		p.Manager = "rpm"
		if p.Vendor == "" || p.Vendor == "(none)" {
			p.Vendor = vendor
		}
		if p.Origin == "(none)" {
			p.Origin = ""
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

// parseRPMHeaderBlob decodes an rpm header structure:
//
//	magic(4) reserved(4) nindex(4 BE) hsize(4 BE) index[nindex] data[hsize]
//
// Each index entry is tag/type/offset/count (all uint32 big-endian). Offsets
// are relative to the start of the data region.
func parseRPMHeaderBlob(blob []byte) (model.Package, bool) {
	if len(blob) < 16 {
		return model.Package{}, false
	}
	// Some rpmdb blobs carry a 4-byte immutable-region prefix or an RPM lead.
	start := 0
	if !headerMagicAt(blob, 0) {
		if idx := findHeaderMagic(blob); idx >= 0 && idx <= 128 {
			start = idx
		} else {
			return model.Package{}, false
		}
	}
	h := blob[start:]
	if len(h) < 16 {
		return model.Package{}, false
	}
	nindex := int(binary.BigEndian.Uint32(h[8:12]))
	hsize := int(binary.BigEndian.Uint32(h[12:16]))
	if nindex < 0 || nindex > 100000 || hsize < 0 || hsize > 64<<20 {
		return model.Package{}, false
	}
	indexEnd := 16 + nindex*16
	if indexEnd > len(h) || indexEnd+hsize > len(h) {
		return model.Package{}, false
	}
	data := h[indexEnd : indexEnd+hsize]
	entries := map[uint32]rpmHeaderEntry{}
	for i := 0; i < nindex; i++ {
		off := 16 + i*16
		e := rpmHeaderEntry{
			tag:    binary.BigEndian.Uint32(h[off : off+4]),
			typ:    binary.BigEndian.Uint32(h[off+4 : off+8]),
			offset: binary.BigEndian.Uint32(h[off+8 : off+12]),
			count:  binary.BigEndian.Uint32(h[off+12 : off+16]),
		}
		entries[e.tag] = e
	}
	str := func(tag uint32) string {
		e, ok := entries[tag]
		if !ok || int(e.offset) >= len(data) {
			return ""
		}
		rest := data[e.offset:]
		if end := indexByte(rest, 0); end >= 0 {
			return string(rest[:end])
		}
		return string(rest)
	}
	name := str(rpmTagName)
	version := str(rpmTagVersion)
	release := str(rpmTagRelease)
	if name == "" || version == "" {
		return model.Package{}, false
	}
	full := version
	if release != "" {
		full += "-" + release
	}
	if epoch := rpmIntTag(entries[rpmTagEpoch], data); epoch != "" && epoch != "0" {
		full = epoch + ":" + full
	}
	p := model.Package{
		Name:    name,
		Version: full,
		Release: release,
		Arch:    str(rpmTagArch),
		Vendor:  str(rpmTagVendor),
		Origin:  str(rpmTagSourceRPM),
	}
	return p, true
}

func headerMagicAt(b []byte, off int) bool {
	if off+len(rpmHeaderMagic) > len(b) {
		return false
	}
	for i, v := range rpmHeaderMagic {
		if b[off+i] != v {
			return false
		}
	}
	return true
}

func findHeaderMagic(b []byte) int {
	limit := len(b) - len(rpmHeaderMagic)
	for i := 0; i <= limit && i <= 128; i++ {
		if headerMagicAt(b, i) {
			return i
		}
	}
	return -1
}

func rpmIntTag(e rpmHeaderEntry, data []byte) string {
	if e.count == 0 || int(e.offset) >= len(data) {
		return ""
	}
	off := int(e.offset)
	switch e.typ {
	case 2: // INT8 (RPM epoch values are non-negative; format unsigned)
		if off+1 <= len(data) {
			return fmt.Sprintf("%d", data[off])
		}
	case 3: // INT16
		if off+2 <= len(data) {
			return fmt.Sprintf("%d", binary.BigEndian.Uint16(data[off:off+2]))
		}
	case 4: // INT32
		if off+4 <= len(data) {
			return fmt.Sprintf("%d", binary.BigEndian.Uint32(data[off:off+4]))
		}
	case 5: // INT64
		if off+8 <= len(data) {
			return fmt.Sprintf("%d", binary.BigEndian.Uint64(data[off:off+8]))
		}
	case 6: // STRING (some producers store epoch as string)
		rest := data[off:]
		if end := indexByte(rest, 0); end >= 0 {
			return strings.TrimSpace(string(rest[:end]))
		}
	}
	return ""
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

func isSQLiteFile(path string) bool {
	// Called after the file is spooled. The 16-byte SQLite header is checked
	// without importing os into callers.
	return fileHasPrefix(path, []byte("SQLite format 3\x00"))
}

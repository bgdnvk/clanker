package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

const offlineCatalogFixture = `<?xml version="1.0" encoding="utf-8"?>
<OfflineSyncPackage xmlns="http://schemas.microsoft.com/wsus/2005/04/OfflineSync">
  <Package>
    <Update Title="2026-12 Cumulative Update for Windows 11 (KB5044284)" KBArticleIDs="5044284"
            MsrcSeverity="Important" Classification="Security Updates" RebootBehavior="CanRequestReboot"
            IsApplicable="true" IsInstalled="false" />
    <Update Title="Already installed update KB5000001" KB="KB5000001"
            IsApplicable="true" IsInstalled="true" />
    <Update Title="Not applicable update KB5000002" KB="KB5000002"
            IsApplicable="false" IsInstalled="false" />
    <Update Title="Hidden update KB5000003" KB="KB5000003"
            IsApplicable="true" IsInstalled="false" IsHidden="true" />
  </Package>
</OfflineSyncPackage>`

func TestParseAndApplyOfflineWSUSCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wsusscn2.xml")
	if err := os.WriteFile(path, []byte(offlineCatalogFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	updates, err := ParseWSUSSCN2Catalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(updates) != 1 {
		t.Fatalf("updates = %+v, want only applicable non-hidden missing update", updates)
	}
	u := updates[0]
	if u.Title == "" || len(u.KBs) != 1 || u.KBs[0] != "KB5044284" || u.MsrcSeverity != "Important" {
		t.Fatalf("parsed update = %+v", u)
	}
	if !u.IsSecurityUpdate() {
		t.Fatalf("classification was not parsed as security update: %+v", u)
	}
	ws := &model.WindowsState{WUAStatus: "unavailable: offline", CollectorStatus: map[string]string{}}
	added, err := ApplyOfflineCatalog(ws, path)
	if err != nil {
		t.Fatal(err)
	}
	if added != 1 || !ws.OfflineCatalogUsed || ws.WUAStatus != "ok" {
		t.Fatalf("applied state = added %d ws=%+v", added, ws)
	}
	if len(ws.MissingUpdates) != 1 || !strings.Contains(ws.CollectorStatus["windows_update"], "offline catalog") {
		t.Fatalf("state collector status = %+v missing=%+v", ws.CollectorStatus, ws.MissingUpdates)
	}
	// Merging the same catalog again is idempotent.
	added, err = ApplyOfflineCatalog(ws, path)
	if err != nil || added != 0 {
		t.Fatalf("second merge added %d err=%v", added, err)
	}
	if _, err := ParseWSUSSCN2Catalog(filepath.Join(dir, "missing.xml")); err == nil {
		t.Fatal("missing catalog accepted")
	}
}

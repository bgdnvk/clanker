package apps

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/cpe"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
)

// TestFirefox96RealNVDShape proves the exact registry string of a Firefox 96
// install produces a confirmed finding against the real NVD criteria shape
// (firefox < 99.0, firefox_esr < 91.8).
func TestFirefox96RealNVDShape(t *testing.T) {
	db, err := sql.Open("sqlite", "file:"+t.TempDir()+"/fx.db?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := nvd.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	cfg := cpe.Node{Operator: "OR", Matches: []cpe.Match{
		{Criteria: "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", Vulnerable: true, Range: cpe.Range{EndExcluding: "99.0"}, MatchCriteriaID: "A841617D-181C-45FF-868A-33DD504B1BA8"},
		{Criteria: "cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*", Vulnerable: true, Range: cpe.Range{EndExcluding: "91.8"}, MatchCriteriaID: "AB18B69A-EE03-4E15-A9AA-FCF442042761"},
	}}
	now := time.Now().UTC()
	ns := nvd.NewStore(db)
	if _, _, err := ns.SaveCVEs(context.Background(), []nvd.Record{{
		ID: "CVE-2022-28281", Status: "Modified", Description: "If a document had a malicious page as a sibling, ...",
		Metrics: []nvd.CVSSMetric{{Version: "3.1", Score: 8.8, Severity: "high"}},
		Configs: []cpe.Node{cfg},
	}}, now); err != nil {
		t.Fatal(err)
	}
	seq, _ := ns.RecordSyncStart(context.Background(), "cves", "full", time.Time{}, time.Time{}, now)
	_ = ns.RecordSyncFinish(context.Background(), seq, "ok", 1, 1, 0, 0, "", now)

	inv := model.Inventory{
		Asset:   model.Asset{Hostname: "windows11clankertest", OS: "Windows", OSVersion: "11"},
		Windows: &model.WindowsState{Product: "Windows 11 Pro", Build: "10.0.22631.6199"},
		Packages: []model.Package{{
			Name: "Mozilla Firefox (x64 en-US)", Version: "96.0.3",
			Ecosystem: "Windows", Source: model.OriginManifest,
			Manager: "windows-registry", Vendor: "Mozilla",
		}},
	}
	a := &Assessor{DB: db, Now: func() time.Time { return now }}
	res, err := a.Assess(context.Background(), inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		t.Logf("finding: %s %s %s fixed=%q", f.Product, f.InstalledVersion, f.VulnerabilityID, f.FixedVersion)
	}
	if len(res.Findings) != 1 || res.Findings[0].VulnerabilityID != "CVE-2022-28281" {
		t.Fatalf("expected CVE-2022-28281 confirmed for Firefox 96.0.3, got %+v", res.Findings)
	}
	if res.Findings[0].Affected != model.ApplicabilityConfirmed {
		t.Fatalf("affected = %s", res.Findings[0].Affected)
	}
}

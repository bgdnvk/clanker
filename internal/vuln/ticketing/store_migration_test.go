package ticketing

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestLegacyGitLabTicketTableMigratesWithoutLosingLinks(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Old schema created by prior releases.
	if _, err := db.Exec(`CREATE TABLE gitlab_tickets (
		id TEXT PRIMARY KEY, finding_key TEXT NOT NULL, asset TEXT NOT NULL,
		vulnerability_id TEXT NOT NULL, project_id INTEGER NOT NULL, project_path TEXT,
		issue_iid INTEGER NOT NULL DEFAULT 0, issue_url TEXT NOT NULL DEFAULT '',
		title TEXT NOT NULL, labels TEXT, state TEXT NOT NULL DEFAULT 'pending',
		assignee TEXT, created_by TEXT, created_at TEXT NOT NULL, last_synced_at TEXT, note TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO gitlab_tickets
		(id,finding_key,asset,vulnerability_id,project_id,project_path,issue_iid,issue_url,title,labels,state,created_at)
		VALUES ('TKT-OLD','FK-1','web01','CVE-1',42,'platform/security',9,'http://gitlab/issues/9','Title','security','opened','2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	old, err := st.Get(context.Background(), "TKT-OLD")
	if err != nil {
		t.Fatal(err)
	}
	if old.Provider != ProviderGitLab || old.IntegrationID != ProviderGitLab || old.TargetID != "42" ||
		old.ExternalNumber != 9 || old.ExternalURL != "http://gitlab/issues/9" || old.ProjectID != 42 || old.IssueIID != 9 {
		t.Fatalf("migrated ticket = %+v", old)
	}
	// A GitHub ticket with a colliding numeric project_id/target must be allowed separately.
	if _, _, err := st.Reserve(context.Background(), Ticket{
		FindingKey: "FK-1", Asset: "web01", VulnerabilityID: "CVE-1", Provider: ProviderGitHub,
		IntegrationID: "github", TargetID: "acme/app", ProjectID: 42, ProjectPath: "acme/app",
		Title: "Title", CreatedAt: old.CreatedAt,
	}); err != nil {
		t.Fatalf("reserve github ticket: %v", err)
	}
	// Same GitLab finding+target still resolves to the existing row.
	again, fresh, err := st.Reserve(context.Background(), Ticket{
		FindingKey: "FK-1", Asset: "web01", VulnerabilityID: "CVE-1", Provider: ProviderGitLab,
		IntegrationID: "gitlab", TargetID: "42", ProjectID: 42, Title: "Title",
	})
	if err != nil || fresh || again.ID != "TKT-OLD" {
		t.Fatalf("reuse = %+v fresh=%v err=%v", again, fresh, err)
	}
	gl, _ := st.ListByProvider(context.Background(), ProviderGitLab, 10)
	gh, _ := st.ListByProvider(context.Background(), ProviderGitHub, 10)
	if len(gl) != 1 || len(gh) != 1 {
		t.Fatalf("provider lists gl=%d gh=%d", len(gl), len(gh))
	}
}

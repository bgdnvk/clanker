package msrc

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Lookup answers the correlation questions from the stored advisories.

// CVEForKB is one CVE fixed by a KB, with the vendor's assessment of it.
type CVEForKB struct {
	CVE             string
	Title           string
	Severity        string
	CVSS            float64
	KB              string
	Product         string
	FixedBuild      string
	RestartRequired string
	Document        string
	Supersedes      []string
	URL             string
}

// KBsForProduct returns the CVEs a KB fixes, restricted to products whose name matches the
// host. An empty product pattern means "any product" and is used only by the caller that
// already knows it matched by KB (Windows Update told it so).
func KBsForProduct(ctx context.Context, db *sql.DB, kb string, match func(product string) bool) ([]CVEForKB, error) {
	rows, err := db.QueryContext(ctx, `SELECT f.cve, COALESCE(c.title,''), COALESCE(c.severity,''),
			COALESCE(c.cvss,0), f.kb, COALESCE(p.name,''), COALESCE(f.fixed_build,''), COALESCE(f.restart_required,''),
			COALESCE(f.document,''), COALESCE(f.supersedes,''), COALESCE(f.url,'')
		FROM msrc_fixes f
		LEFT JOIN msrc_cves c ON c.cve = f.cve
		LEFT JOIN msrc_products p ON p.product_id = f.product_id
		WHERE f.kb = ?`, kb)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CVEForKB
	for rows.Next() {
		var c CVEForKB
		var supersedes string
		if err := rows.Scan(&c.CVE, &c.Title, &c.Severity, &c.CVSS, &c.KB, &c.Product,
			&c.FixedBuild, &c.RestartRequired, &c.Document, &supersedes, &c.URL); err != nil {
			return nil, err
		}
		if match != nil && !match(c.Product) {
			continue
		}
		if supersedes != "" {
			c.Supersedes = strings.Split(supersedes, ",")
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FixesForProduct lists every stored fix whose product matches, newest document first.
// Used to answer "which KB does this host need for this CVE" when the endpoint did not run
// the Windows Update Agent.
func FixesForProduct(ctx context.Context, db *sql.DB, match func(product string) bool) ([]CVEForKB, error) {
	rows, err := db.QueryContext(ctx, `SELECT f.cve, COALESCE(c.title,''), COALESCE(c.severity,''),
			COALESCE(c.cvss,0), f.kb, COALESCE(p.name,''), COALESCE(f.fixed_build,''), COALESCE(f.restart_required,''),
			COALESCE(f.document,''), COALESCE(f.supersedes,''), COALESCE(f.url,'')
		FROM msrc_fixes f
		LEFT JOIN msrc_cves c ON c.cve = f.cve
		LEFT JOIN msrc_products p ON p.product_id = f.product_id
		ORDER BY f.document DESC, f.cve, f.kb`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CVEForKB
	for rows.Next() {
		var c CVEForKB
		var supersedes string
		if err := rows.Scan(&c.CVE, &c.Title, &c.Severity, &c.CVSS, &c.KB, &c.Product,
			&c.FixedBuild, &c.RestartRequired, &c.Document, &supersedes, &c.URL); err != nil {
			return nil, err
		}
		if match != nil && !match(c.Product) {
			continue
		}
		if supersedes != "" {
			c.Supersedes = strings.Split(supersedes, ",")
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AdvisoryCount reports how many CVEs are stored, so a caller can distinguish "no MSRC data"
// from "no affected products".
func AdvisoryCount(ctx context.Context, db *sql.DB) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM msrc_cves`).Scan(&n)
	if err != nil {
		// A cache that predates this feature has no table; that is "no data", not an error.
		return 0, nil
	}
	return n, nil
}

// IsClientWindowsProduct reports whether product names a Windows 10/11 client
// family (not Windows Server). Legacy clients (7/8/8.1) are excluded because
// their MSRC product names carry no release label.
func IsClientWindowsProduct(product string) bool {
	p := strings.ToLower(strings.TrimSpace(product))
	if strings.Contains(p, "server") {
		return false
	}
	return strings.Contains(p, "windows 11") || strings.Contains(p, "windows 10")
}

// ReleaseFromBuild derives the Windows client release label (e.g. "24H2")
// from the build number's third component. It returns "" when the build does
// not identify a known release so callers remain conservative instead of
// guessing across branches.
func ReleaseFromBuild(build int) string {
	switch build {
	case 22000:
		return "21H2"
	case 22621:
		return "22H2"
	case 22631:
		return "23H2"
	case 26100:
		return "24H2"
	case 26200:
		return "25H2"
	case 19041:
		return "2004"
	case 19042:
		return "20H2"
	case 19043:
		return "21H1"
	case 19044:
		return "21H2"
	case 19045:
		return "22H2"
	case 17763:
		return "1809"
	case 18362, 18363:
		return "1903"
	}
	return ""
}

// WindowsProductMatch builds the product matcher for a host.
//
// MSRC names products as "Windows 11 Version 24H2 for x64-based Systems". A host reports
// product "Windows 11 Pro", release "24H2" and an architecture. A match requires the family
// and the release to agree; architecture is compared when the advisory states one, but a
// mismatch there narrows rather than rejects, because MSRC alternates between "x64-based" and
// "64-bit" spellings and rejects would silently drop real fixes.
func WindowsProductMatch(product, release, arch string) (func(string) bool, []string) {
	product = strings.ToLower(strings.TrimSpace(product))
	release = strings.ToLower(strings.TrimSpace(release))
	arch = strings.ToLower(strings.TrimSpace(arch))

	family := ""
	switch {
	case strings.Contains(product, "windows 11"):
		family = "windows 11"
	case strings.Contains(product, "windows 10"):
		family = "windows 10"
	case strings.Contains(product, "windows 8.1"):
		family = "windows 8.1"
	case strings.Contains(product, "windows 8"):
		family = "windows 8"
	case strings.Contains(product, "windows 7"):
		family = "windows 7"
	case strings.Contains(product, "server 2025"):
		family = "windows server 2025"
	case strings.Contains(product, "server 2022"):
		family = "windows server 2022"
	case strings.Contains(product, "server 2019"):
		family = "windows server 2019"
	case strings.Contains(product, "server 2016"):
		family = "windows server 2016"
	case strings.Contains(product, "server 2012 r2"):
		family = "windows server 2012 r2"
	case strings.Contains(product, "server 2012"):
		family = "windows server 2012"
	case strings.Contains(product, "server 2008 r2"):
		family = "windows server 2008 r2"
	case strings.Contains(product, "server 2008"):
		family = "windows server 2008"
	}
	var notes []string
	if family == "" {
		return func(string) bool { return false }, []string{
			"the operating system name is not one Microsoft publishes advisories for; update findings were not matched",
		}
	}
	isServer := strings.HasPrefix(family, "windows server")
	isLegacyClient := family == "windows 7" || family == "windows 8" || family == "windows 8.1"
	if release == "" && !isServer && !isLegacyClient {
		notes = append(notes, "the Windows release (e.g. 24H2) is unknown, so advisory matching could not be scoped to a release")
	}
	match := func(name string) bool {
		n := strings.ToLower(strings.TrimSpace(name))
		// Require the product name to begin with the OS family. A substring match
		// would also pull in "Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11
		// Version 23H2..." and app-specific products such as HEVC/Web Media
		// Extensions, turning non-OS fixes into OS findings.
		if !strings.HasPrefix(n, family) {
			return false
		}
		if family == "windows 8" && strings.HasPrefix(n, "windows 8.1") {
			return false
		}
		// Server product names in MSRC are year-based ("Windows Server 2022")
		// and legacy client names carry no release label. Only Windows 10/11
		// product names carry a release like 23H2 that must match.
		if release != "" && !isServer && !isLegacyClient && !strings.Contains(n, release) {
			return false
		}
		if arch != "" {
			switch {
			case strings.Contains(arch, "arm"):
				if !strings.Contains(n, "arm") {
					return false
				}
			case strings.Contains(arch, "amd64"), strings.Contains(arch, "x86_64"):
				if strings.Contains(n, "arm") || strings.Contains(n, "32-bit") {
					return false
				}
			case strings.Contains(arch, "386"), strings.Contains(arch, "x86"):
				if !strings.Contains(n, "32-bit") && !strings.Contains(n, "x86") {
					return false
				}
			}
		}
		return true
	}
	return match, notes
}

// SortedKBs is a stable ordering helper for deterministic output and tests.
func SortedKBs(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// NormalizeKB accepts "5044284", "kb5044284" and "KB 5044284" and returns "KB5044284".
func NormalizeKB(s string) string {
	up := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if strings.HasPrefix(up, "KB") {
		up = up[2:]
	}
	for _, r := range up {
		if r < '0' || r > '9' {
			return ""
		}
	}
	if len(up) < 6 {
		return ""
	}
	return "KB" + up
}

// DescribeSyncText is a one-line health sentence for the dashboard.
func DescribeSyncText(st SyncState, now func() time.Time) (string, bool) {
	if now == nil {
		now = func() time.Time { return st.SyncedAt }
	}
	if st.SyncedAt.IsZero() {
		return "Microsoft advisory data has never been imported; Windows update findings cannot be produced", false
	}
	age := now().Sub(st.SyncedAt)
	stale := age > 35*24*time.Hour
	docs := st.Documents
	if st.Stored > docs {
		docs = st.Stored
	}
	text := fmt.Sprintf("Microsoft advisories: %d documents, %d CVEs, last synced %s",
		docs, st.CVE, st.SyncedAt.UTC().Format("2006-01-02"))
	if stale {
		text += " (stale — more than 35 days old)"
	}
	return text, !stale
}

package assess

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestOSVBatchFailurePreservesCompletedChunks(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail int
		code int
	}{
		{"first chunk", 1, 503},
		{"second chunk", 2, 503},
		{"short response", 2, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			count := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/querybatch" {
					fmt.Fprint(w, `{"id":"TEST-1"}`)
					return
				}
				count++
				if count == tc.fail {
					w.WriteHeader(tc.code)
					fmt.Fprint(w, `{"results":[]}`)
					return
				}
				fmt.Fprint(w, `{"results":[{"vulns":[{"id":"TEST-1"}]}]}`)
			}))
			defer srv.Close()
			e := Engine{Concurrency: 1, OSV: &intel.OSVClient{BaseURL: srv.URL, HTTP: srv.Client(), MaxBatch: 1}}
			pkgs := []model.Package{pypiPkg("one", "1"), pypiPkg("two", "1")}
			got, _, err := e.fetchOnline(t.Context(), pkgs)
			if err == nil || len(got) != tc.fail-1 {
				t.Fatalf("got %d matches and error %v", len(got), err)
			}
		})
	}
}

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientSendsProtocolAndCapabilityHeaders(t *testing.T) {
	old := currentVersion
	currentVersion = "0.4.29"
	defer func() { currentVersion = old }()
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Clone())
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/agents/checkin":
			w.WriteHeader(http.StatusNoContent)
		case "/api/agents/tasks/claim":
			w.WriteHeader(http.StatusNoContent)
		case "/api/agents/report":
			var doc struct {
				ReportID string `json:"report_id"`
			}
			_ = json.Unmarshal(body, &doc)
			_ = json.NewEncoder(w).Encode(map[string]any{"accepted": true, "run_id": doc.ReportID})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "token")
	if err := c.Checkin(context.Background(), Status{State: "idle"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ClaimTaskWait(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReportAttempt(context.Background(), []byte(`{"report_id":"SCAN-PROTO"}`), 1, "", 0); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("requests = %d, want 3", len(seen))
	}
	for i, h := range seen {
		if h.Get("X-Guard-Agent-Protocol") != "1" {
			t.Fatalf("request %d protocol = %q", i, h.Get("X-Guard-Agent-Protocol"))
		}
		if !strings.Contains(h.Get("X-Guard-Agent-Capabilities"), "durable-queue") {
			t.Fatalf("request %d capabilities = %q", i, h.Get("X-Guard-Agent-Capabilities"))
		}
		if h.Get("X-Guard-Agent-Version") != "0.4.29" {
			t.Fatalf("request %d version = %q", i, h.Get("X-Guard-Agent-Version"))
		}
	}
}

func TestClientReturnsActionableProtocolError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUpgradeRequired)
		_, _ = io.WriteString(w, `{"error":"agent protocol 99 is not supported; upgrade the agent","code":"agent_protocol_unsupported","min_protocol":1,"max_protocol":1}`)
	}))
	defer srv.Close()
	c := New(srv.URL, "token")
	var perr *ProtocolError
	if err := c.Checkin(context.Background(), Status{State: "idle"}); !errors.As(err, &perr) {
		t.Fatalf("checkin error = %T %v, want ProtocolError", err, err)
	}
	if perr.Min != 1 || perr.Max != 1 || !strings.Contains(perr.Error(), "protocol 1-1") {
		t.Fatalf("protocol error = %+v (%s)", perr, perr.Error())
	}
	if _, err := c.ClaimTaskWait(context.Background(), time.Second); !errors.As(err, &perr) {
		t.Fatalf("claim error = %T %v, want ProtocolError", err, err)
	}
	if _, err := c.ReportAttempt(context.Background(), []byte(`{"report_id":"SCAN-PROTO"}`), 1, "", 0); !errors.As(err, &perr) {
		t.Fatalf("report error = %T %v, want ProtocolError", err, err)
	}
}

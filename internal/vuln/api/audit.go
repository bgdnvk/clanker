package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// audit records one durable action against the diary table.
//
// It deliberately cannot change the outcome of the request: the work already happened, so
// a failed audit write is a loud log line, not an error the operator sees. The alternative
// — refusing to assign work because the diary is unavailable — trades a missing record for
// a stuck queue.
func (s *Server) audit(r *http.Request, action, target, detail string) {
	s.auditAs(r, s.actorName(r), action, target, detail)
}

// auditAs records an action under an explicit actor.
//
// Needed where the actor is not yet the authenticated caller: a sign-in happens before the
// session cookie exists, so deriving the name from the request there would attribute the
// login to "api-token" and leave the diary unable to answer who signed in.
func (s *Server) auditAs(r *http.Request, actor, action, target, detail string) {
	if s.store == nil {
		return
	}
	err := s.store.AppendAudit(r.Context(), intel.AuditEntry{
		At:     time.Now().UTC().Format(time.RFC3339),
		Actor:  actor,
		Action: action,
		Target: target,
		Detail: detail,
		Remote: s.clientIP(r),
	})
	if err != nil {
		s.log.Warn("audit write failed", "action", action, "target", target, "err", err)
	}
}

// handleAudit lists the diary, newest first.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	items, err := s.store.ListAudit(r.Context(), limit,
		strings.TrimSpace(q.Get("action")), strings.TrimSpace(q.Get("actor")))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	actions, err := s.store.AuditActions(r.Context())
	if err != nil {
		s.log.Warn("audit action list failed", "err", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items), "actions": actions})
}

// handleAuditExport returns the full hash-chained audit diary with an HMAC
// signature over the exported payload. Admin-only: the trail contains
// operational details that viewers should not read.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ExportAudit(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	if err := s.store.VerifyAuditChain(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_integrity_error", err.Error())
		return
	}
	head := ""
	if len(entries) > 0 {
		head = entries[len(entries)-1].Hash
	}
	// SIEM shippers often prefer newline-delimited JSON. The signature is
	// still computed over the exact bytes written, and the hash chain lets
	// the receiver verify every record.
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "jsonl") {
		var buf bytes.Buffer
		for _, e := range entries {
			line, jerr := json.Marshal(e)
			if jerr != nil {
				writeError(w, http.StatusInternalServerError, "audit_error", jerr.Error())
				return
			}
			buf.Write(line)
			buf.WriteByte('\n')
		}
		sig := ""
		if s.secrets != nil {
			if mac, merr := s.secrets.MAC("audit-export", buf.Bytes()); merr == nil {
				sig = "hmac-sha256:" + mac
			}
		}
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-audit.jsonl"`)
		if sig != "" {
			w.Header().Set("X-Guard-Audit-Signature", sig)
		}
		if head != "" {
			w.Header().Set("X-Guard-Audit-Head-Hash", head)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}
	payload, err := json.Marshal(entries)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	sig := ""
	if s.secrets != nil {
		if mac, merr := s.secrets.MAC("audit-export", payload); merr == nil {
			sig = "hmac-sha256:" + mac
		}
	}
	w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-audit.json"`)
	writeJSON(w, http.StatusOK, map[string]any{
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"head_hash":   head,
		"entries":     entries,
		"signature":   sig,
	})
}

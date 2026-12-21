package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Agent wire protocol range supported by this server. The agent sends its
// version and capability list on every request. Missing headers are accepted
// as legacy clients so an upgrade can roll out without breaking existing
// endpoints; an explicit unsupported version fails fast with HTTP 426 and
// upgrade guidance instead of silently dropping fields.
const (
	agentProtocolMin = 1
	agentProtocolMax = 1
)

func (s *Server) acceptAgentProtocol(w http.ResponseWriter, r *http.Request, agentLabel string) bool {
	w.Header().Set("X-Guard-Agent-Protocol-Min", strconv.Itoa(agentProtocolMin))
	w.Header().Set("X-Guard-Agent-Protocol-Max", strconv.Itoa(agentProtocolMax))
	raw := strings.TrimSpace(r.Header.Get("X-Guard-Agent-Protocol"))
	if raw == "" {
		// Pre-protocol agents (<= 0.4.29) did not send a version header. Keep
		// them working during a rolling upgrade; capabilities remain optional.
		return true
	}
	n, err := strconv.Atoi(raw)
	if err == nil && n >= agentProtocolMin && n <= agentProtocolMax {
		return true
	}
	s.log.Warn("agent protocol unsupported", "protocol", raw, "agent", agentLabel,
		"capabilities", strings.TrimSpace(r.Header.Get("X-Guard-Agent-Capabilities")),
		"remote", s.clientIP(r))
	writeJSON(w, http.StatusUpgradeRequired, map[string]any{
		"error": fmt.Sprintf("agent protocol %q is not supported; this server supports protocols %d-%d; upgrade the agent or server", raw, agentProtocolMin, agentProtocolMax),
		"code":  "agent_protocol_unsupported", "min_protocol": agentProtocolMin, "max_protocol": agentProtocolMax,
	})
	return false
}

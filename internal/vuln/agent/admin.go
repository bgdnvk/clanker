package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Administrative surface: status snapshots, health checks, heartbeat and log
// persistence. Everything here reports REAL state — nothing is invented when
// a value cannot be known.

// HeartbeatFile is where the watcher records its last successful contact
// with the server, so `status` and `health` can answer "when did we last
// talk to the server" without asking the server.
func HeartbeatFile() string {
	return filepath.Join(filepath.Dir(ConfigPath()), "heartbeat.json")
}

// Heartbeat is the persisted heartbeat record.
type Heartbeat struct {
	At      time.Time `json:"at"`
	Host    string    `json:"host"`
	AgentID string    `json:"agent_id"`
	Server  string    `json:"server"`
}

// RecordHeartbeat persists a heartbeat atomically (write temp, rename).
func RecordHeartbeat(h Heartbeat) error {
	return RecordHeartbeatAt("", h)
}

func heartbeatPath(config string) string {
	if config == "" || config == ConfigPath() {
		return HeartbeatFile()
	}
	return config + ".heartbeat.json"
}

func RecordHeartbeatAt(config string, h Heartbeat) error {
	path := heartbeatPath(config)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadHeartbeat reads the last recorded heartbeat.
func LoadHeartbeat() (Heartbeat, bool, error) {
	return LoadHeartbeatAt("")
}

func LoadHeartbeatAt(config string) (Heartbeat, bool, error) {
	raw, err := os.ReadFile(heartbeatPath(config))
	if err != nil {
		if os.IsNotExist(err) {
			return Heartbeat{}, false, nil
		}
		return Heartbeat{}, false, err
	}
	var h Heartbeat
	if err := json.Unmarshal(raw, &h); err != nil {
		return Heartbeat{}, false, err
	}
	return h, true, nil
}

// LogFile is the agent's rotating operational log. Commands that run in the
// background (the watcher) and scans append here so `logs` has something
// real to show; interactive commands still write to stderr.
func LogFile() string {
	return filepath.Join(filepath.Dir(ConfigPath()), "agent.log")
}

// AppendLog appends one line (UTC timestamped) to the agent log, rotating at
// 256 KiB so an endpoint that runs for years never fills its disk.
func AppendLog(format string, args ...any) {
	line := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
	path := LogFile()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if st, err := os.Stat(path); err == nil && st.Size() > 256<<10 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

// ReadRecentLogs returns the last n lines of the agent log, newest last.
func ReadRecentLogs(n int) []string {
	if n <= 0 || n > 200 {
		n = 50
	}
	raw, err := os.ReadFile(LogFile())
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// SanitizedConfig is what `config` prints: the shape of the configuration,
// never the credential.
type SanitizedConfig struct {
	ConfigPath        string    `json:"config_path"`
	Server            string    `json:"server"`
	AgentID           string    `json:"agent_id"`
	Host              string    `json:"host"`
	CredentialPresent bool      `json:"credential_present"`
	AllowInsecureHTTP bool      `json:"allow_insecure_http"`
	AutoUpdate        bool      `json:"auto_update"`
	PullIntel         bool      `json:"pull_intel"`
	NextSequence      int64     `json:"next_sequence"`
	EnrolledAt        time.Time `json:"enrolled_at"`
}

// SanitizeConfig renders a Config for display and JSON output. The token is
// reduced to its presence, never its value.
func SanitizeConfig(cfg Config) SanitizedConfig {
	return SanitizedConfig{
		ConfigPath:        ConfigPath(),
		Server:            cfg.Server,
		AgentID:           cfg.AgentID,
		Host:              cfg.Host,
		CredentialPresent: strings.TrimSpace(cfg.Token) != "",
		AllowInsecureHTTP: cfg.AllowInsecureHTTP,
		AutoUpdate:        cfg.AutoUpdate,
		PullIntel:         cfg.PullIntel,
		NextSequence:      cfg.NextSequence,
		EnrolledAt:        cfg.EnrolledAt,
	}
}

// ConnectionProbe is the outcome of one connectivity attempt.
type ConnectionProbe struct {
	// Reachable is true when the server answered /api/health over the
	// network.
	Reachable bool
	// TLS is "https", "plain-http", or "n/a".
	TLS string
	// Authenticated is true when the server accepted this agent's
	// credential on a check-in.
	Authenticated bool
	// Latency is the round trip of the health request.
	Latency time.Duration
	// Error carries the sanitized failure detail (never the credential).
	Error string
}

// ProbeConnection checks reachability, transport and authentication without
// side effects beyond a check-in (which the server treats as "the agent is
// alive").
func ProbeConnection(ctx context.Context, cfg Config) ConnectionProbe {
	p := ConnectionProbe{TLS: "n/a"}
	u, err := url.Parse(cfg.Server)
	if err != nil {
		p.Error = "server URL is not parseable: " + err.Error()
		return p
	}
	switch u.Scheme {
	case "https":
		p.TLS = "https"
	case "http":
		p.TLS = "plain-http"
	default:
		p.Error = "server URL has no http(s) scheme"
		return p
	}
	if err := ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		p.Error = err.Error()
		return p
	}
	start := time.Now()
	client := New(cfg.Server, cfg.Token)
	if _, err := client.Health(ctx); err != nil {
		p.Error = sanitizeErr(err, cfg.Token)
		return p
	}
	p.Reachable = true
	p.Latency = time.Since(start)
	// Authenticate without changing watcher state or build information.
	if err := client.Checkin(ctx, Status{Probe: true, State: "idle"}); err != nil {
		p.Error = "server is reachable but rejected this agent: " + sanitizeErr(err, cfg.Token)
		return p
	}
	p.Authenticated = true
	return p
}

func sanitizeErr(err error, secret string) string {
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

// ResolveServerHost resolves the server's hostname for diagnostics (DNS).
func ResolveServerHost(cfg Config) error {
	u, err := url.Parse(cfg.Server)
	if err != nil {
		return err
	}
	_, err = net.LookupHost(u.Hostname())
	return err
}

// HealthOutcome is the aggregate of all health checks.
type HealthOutcome struct {
	Overall  string        `json:"overall"` // healthy | degraded | stopped | unknown
	Checks   []HealthCheck `json:"checks"`
	Action   string        `json:"recommended_action,omitempty"`
	ExitCode int           `json:"exit_code"`
}

// HealthCheck is one check result.
type HealthCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | warn | fail
	Detail string `json:"detail"`
}

// Exit codes for administrative commands, per the operator contract.
// Priority when several problems exist: highest severity number wins.
const (
	ExitOK           = 0
	ExitGeneral      = 1
	ExitDegraded     = 2
	ExitStopped      = 3
	ExitConnectivity = 4
	ExitAuth         = 5
	ExitConfig       = 6
	ExitPermissions  = 7
	ExitUsage        = 8
)

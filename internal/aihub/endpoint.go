package aihub

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// allowPrivateEndpointsEnv opts a deployment into private-range AI endpoints.
// Loopback stays allowed for local runtimes and tests; link-local/metadata
// destinations are always refused.
const allowPrivateEndpointsEnv = "CLANKER_AI_ALLOW_PRIVATE_ENDPOINTS"

func allowPrivateEndpoints() bool {
	switch strings.ToLower(strings.TrimSpace(getenv(allowPrivateEndpointsEnv))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// getenv is a package variable so tests can inject policy without mutating the
// process environment; production uses os.Getenv.
var getenv = os.Getenv

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func isAlwaysBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	// Carrier-grade NAT (100.64.0.0/10) includes common cloud metadata
	// endpoints such as 100.100.100.200; treat it as non-public.
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	// 0.0.0.0/8 and broadcast are not usable destinations.
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || (v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255)) {
		return true
	}
	return false
}

func endpointIPAllowed(ip net.IP, allowPrivate bool) error {
	if isAlwaysBlockedIP(ip) {
		return fmt.Errorf("endpoint destination %s is link-local, multicast, metadata or otherwise not routable", ip)
	}
	if ip.IsLoopback() {
		return nil
	}
	if ip.IsPrivate() && !allowPrivate {
		return fmt.Errorf("endpoint destination %s is a private address; set %s=1 to allow private AI endpoints explicitly", ip, allowPrivateEndpointsEnv)
	}
	// IPv6 unique-local is private in Go's IsPrivate; older Go versions may
	// not include all masks, so keep the explicit fc00::/7 guard.
	if len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc && !allowPrivate {
		return fmt.Errorf("endpoint destination %s is a private address; set %s=1 to allow private AI endpoints explicitly", ip, allowPrivateEndpointsEnv)
	}
	return nil
}

// validateEndpointConfig performs save-time validation that does not require
// DNS: URL shape, explicit IP literals, and the HTTP/HTTPS policy. Full DNS
// resolution and IP pinning happen at request time.
func validateEndpointConfig(raw, providerID string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("endpoint URL is invalid: %v", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("endpoint URL must use http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("endpoint URL must include a host")
	}
	if u.User != nil {
		return fmt.Errorf("endpoint URL must not include credentials")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("endpoint URL must include a host")
	}
	p, known := Lookup(providerID)
	authNone := known && p.Auth == AuthNone
	if u.Scheme == "http" {
		if !authNone && !isLoopbackHost(host) {
			return fmt.Errorf("credentialed AI provider endpoints must use HTTPS (plain HTTP is only allowed on loopback)")
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := endpointIPAllowed(ip, allowPrivateEndpoints()); err != nil {
			return err
		}
	}
	return nil
}

// preparePinnedHTTPClient resolves the endpoint once, rejects disallowed
// destinations (including link-local/metadata and private addresses without
// explicit opt-in), and returns a client that dials only the validated IPs
// with redirects disabled. This prevents DNS rebinding and redirect-to-internal
// SSRF tricks.
func preparePinnedHTTPClient(ctx context.Context, base *http.Client, rawURL, providerID string) (*http.Client, error) {
	if err := validateEndpointConfig(rawURL, providerID); err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("endpoint URL is invalid: %v", err)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		ips = []net.IP{literal}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("could not resolve AI endpoint host %q: %w", host, err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("AI endpoint host %q resolved to no addresses", host)
	}
	allowPrivate := allowPrivateEndpoints()
	allLoopback := true
	for _, ip := range ips {
		if err := endpointIPAllowed(ip, allowPrivate); err != nil {
			return nil, err
		}
		if !ip.IsLoopback() {
			allLoopback = false
		}
	}
	p, known := Lookup(providerID)
	authNone := known && p.Auth == AuthNone
	if u.Scheme == "http" && !authNone && !allLoopback {
		return nil, fmt.Errorf("credentialed AI provider endpoints must use HTTPS (plain HTTP is only allowed on loopback)")
	}

	client := &http.Client{Timeout: 20 * time.Second}
	if base != nil {
		*client = *base
		if client.Timeout == 0 {
			client.Timeout = 20 * time.Second
		}
	}
	var tr *http.Transport
	var baseTransport http.RoundTripper
	if base != nil {
		baseTransport = base.Transport
	}
	switch t := baseTransport.(type) {
	case nil:
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
	case *http.Transport:
		tr = t.Clone()
	default:
		return nil, fmt.Errorf("AI endpoint client uses an unsupported transport")
	}
	// Direct pinned dialing cannot safely traverse an environment proxy: the
	// proxy would become the dial target and bypass IP validation.
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialHost, dialPort, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("unexpected endpoint dial address %q: %w", addr, err)
		}
		if !strings.EqualFold(strings.TrimSuffix(dialHost, "."), strings.TrimSuffix(host, ".")) {
			return nil, fmt.Errorf("AI endpoint connection attempted unexpected host %q", dialHost)
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), dialPort))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no validated address for %s", host)
		}
		return nil, lastErr
	}
	client.Transport = tr
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client, nil
}

// endpointForProvider returns the configured endpoint override for one
// provider only. A saved override belonging to provider A can never be used
// when querying provider B.
func endpointForProvider(cfg Settings, providerID string) string {
	providerID = strings.ToLower(strings.TrimSpace(providerID))
	if ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoints[providerID]), "/"); ep != "" {
		return ep
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Provider), providerID) {
		return strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	}
	return ""
}

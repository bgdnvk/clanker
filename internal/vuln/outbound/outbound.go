// Package outbound centralises validation and IP pinning for operator-configured
// outbound HTTP targets.
//
// Validating a URL once and then letting net/http resolve the hostname again is
// vulnerable to DNS rebinding: the second lookup can return a metadata or
// loopback address. ValidateAndResolve resolves once, rejects disallowed
// destinations, and ClientFor dials only the approved IPs while still presenting
// the original hostname for TLS SNI and certificate verification.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrInsecure means plain HTTP was refused by policy.
	ErrInsecure = errors.New("plain HTTP is not allowed for this target")
	// ErrUnreachable means the hostname did not resolve.
	ErrUnreachable = errors.New("outbound host could not be resolved")
	// ErrBlockedDestination means an address is link-local, metadata, multicast,
	// unspecified, or private when private targets are not allowed.
	ErrBlockedDestination = errors.New("outbound destination is not allowed")
)

// Policy controls which destinations are acceptable.
type Policy struct {
	// AllowPlainHTTP permits http:// URLs at all. PlainHTTPRequiresPrivate still
	// restricts them to loopback/private addresses.
	AllowPlainHTTP bool
	// PlainHTTPRequiresPrivate requires every resolved address to be loopback or
	// private before sending over plain HTTP.
	PlainHTTPRequiresPrivate bool
	// AllowPrivate permits RFC1918 / IPv6 ULA destinations (HTTPS or opt-in HTTP).
	AllowPrivate bool
	// AllowLoopback permits loopback destinations. Local integrations and tests
	// use loopback, so callers typically enable it while still blocking metadata.
	AllowLoopback bool
	// Resolver overrides DNS for tests.
	Resolver func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Resolved is a validated URL and the exact addresses approved for dialing.
type Resolved struct {
	URL *url.URL
	IPs []net.IP
}

// IsLoopback is a convenience shared by callers that need the same loopback test.
func IsLoopback(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func alwaysBlocked(ip net.IP) bool {
	if ip == nil {
		return true
	}
	v4 := ip.To4()
	if v4 != nil {
		ip = v4
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	// Carrier-grade NAT 100.64.0.0/10 overlaps common cloud metadata ranges.
	if v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	if v4 != nil && (v4[0] == 0 || (v4[0] == 255 && v4[1] == 255 && v4[2] == 255 && v4[3] == 255)) {
		return true
	}
	return false
}

func isPrivateIP(ip net.IP) bool {
	if ip.IsPrivate() {
		return true
	}
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc
}

// ValidateAndResolve checks URL syntax, scheme policy, and every resolved IP.
func ValidateAndResolve(ctx context.Context, raw string, p Policy) (Resolved, error) {
	var res Resolved
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return res, errors.New("destination URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return res, fmt.Errorf("destination URL is invalid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return res, errors.New("destination URL must use http:// or https://")
	}
	if u.Host == "" {
		return res, errors.New("destination URL must include a host")
	}
	if u.User != nil {
		return res, errors.New("destination URL must not embed credentials")
	}
	host := u.Hostname()
	if host == "" {
		return res, errors.New("destination URL must include a host")
	}
	if u.Scheme == "http" && !p.AllowPlainHTTP {
		return res, fmt.Errorf("%w: use https://", ErrInsecure)
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		ips = []net.IP{literal}
	} else {
		lookup := p.Resolver
		if lookup == nil {
			lookup = func(ctx context.Context, h string) ([]net.IPAddr, error) {
				return net.DefaultResolver.LookupIPAddr(ctx, h)
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, rerr := lookup(ctx, host)
		cancel()
		if rerr != nil {
			return res, fmt.Errorf("%w: %s: %v", ErrUnreachable, host, rerr)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return res, fmt.Errorf("%w: %s resolved to no addresses", ErrUnreachable, host)
	}
	for _, ip := range ips {
		if alwaysBlocked(ip) {
			return res, fmt.Errorf("%w: %s resolves to link-local, metadata, multicast or non-routable address %s",
				ErrBlockedDestination, host, ip)
		}
		if ip.IsLoopback() {
			if !p.AllowLoopback {
				return res, fmt.Errorf("%w: %s resolves to loopback address %s", ErrBlockedDestination, host, ip)
			}
			continue
		}
		if isPrivateIP(ip) {
			if !p.AllowPrivate {
				return res, fmt.Errorf("%w: %s resolves to private address %s (set the explicit opt-in to allow private targets)",
					ErrBlockedDestination, host, ip)
			}
			continue
		}
	}
	if u.Scheme == "http" && p.PlainHTTPRequiresPrivate {
		for _, ip := range ips {
			if !ip.IsLoopback() && !isPrivateIP(ip) {
				return res, fmt.Errorf("%w: %s resolves to public address %s", ErrInsecure, host, ip)
			}
		}
	}
	res.URL = u
	res.IPs = ips
	return res, nil
}

// ClientFor builds an HTTP client that only dials the resolved addresses.
func ClientFor(res Resolved, timeout time.Duration, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	host := res.URL.Hostname()
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialHost, dialPort, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("unexpected outbound dial address %q: %w", addr, err)
		}
		if !strings.EqualFold(strings.TrimSuffix(dialHost, "."), strings.TrimSuffix(host, ".")) {
			return nil, fmt.Errorf("outbound connection attempted unexpected host %q", dialHost)
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastErr error
		for _, ip := range res.IPs {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), dialPort))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no approved address for %s", host)
		}
		return nil, lastErr
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if checkRedirect == nil {
		checkRedirect = func(*http.Request, []*http.Request) error {
			return errors.New("outbound redirects are not followed")
		}
	}
	return &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: checkRedirect}
}

// NewPinnedClient validates, resolves once, and returns a pinned client.
func NewPinnedClient(ctx context.Context, raw string, p Policy, timeout time.Duration, checkRedirect func(*http.Request, []*http.Request) error) (*http.Client, Resolved, error) {
	res, err := ValidateAndResolve(ctx, raw, p)
	if err != nil {
		return nil, res, err
	}
	return ClientFor(res, timeout, checkRedirect), res, nil
}

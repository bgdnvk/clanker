package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateAndResolvePolicy(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		raw     string
		policy  Policy
		wantErr error
	}{
		{"loopback http allowed", "http://127.0.0.1:8787/hook", Policy{AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true, AllowLoopback: true}, nil},
		{"https public allowed", "https://93.184.216.34/hook", Policy{AllowLoopback: true}, nil},
		{"plain http public refused", "http://93.184.216.34/hook", Policy{AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true, AllowLoopback: true}, ErrInsecure},
		{"plain http disabled", "http://127.0.0.1/hook", Policy{AllowLoopback: true}, ErrInsecure},
		{"private blocked by default", "https://10.0.0.8/hook", Policy{AllowLoopback: true}, ErrBlockedDestination},
		{"private opt-in", "https://10.0.0.8/hook", Policy{AllowPrivate: true}, nil},
		{"metadata always blocked", "https://169.254.169.254/latest/meta-data", Policy{AllowPrivate: true, AllowLoopback: true, AllowPlainHTTP: true}, ErrBlockedDestination},
		{"loopback blocked if disallowed", "http://127.0.0.1/hook", Policy{AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true}, ErrBlockedDestination},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateAndResolve(ctx, tc.raw, tc.policy)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// DNS rebinding cannot redirect a validated host: the client dials the addresses
// resolved during validation and never asks DNS again at request time.
func TestPinnedClientIgnoresResolverChangesAfterValidation(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	var calls int32
	var returnMetadata atomic.Bool
	resolver := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		atomic.AddInt32(&calls, 1)
		if returnMetadata.Load() {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	raw := "http://rebind.test:" + itoa(port) + "/hook"
	client, res, err := NewPinnedClient(context.Background(), raw, Policy{
		AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true, AllowPrivate: true,
		AllowLoopback: true, Resolver: resolver,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.IPs) != 1 || !res.IPs[0].IsLoopback() {
		t.Fatalf("resolved = %v", res.IPs)
	}
	// Attacker flips DNS to the metadata address after validation.
	returnMetadata.Store(true)
	resp, err := client.Get(raw)
	if err != nil {
		t.Fatalf("pinned request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("status=%d hits=%d", resp.StatusCode, hits)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("resolver calls = %d, want 1 (must not re-resolve at dial time)", got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

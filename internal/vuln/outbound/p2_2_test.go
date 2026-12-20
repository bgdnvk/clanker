package outbound

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPinnedClientDoesNotFollowRedirectsByDefault(t *testing.T) {
	var hits int
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer destination.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer srv.Close()
	client, _, err := NewPinnedClient(context.Background(), srv.URL, Policy{
		AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true, AllowLoopback: true,
	}, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("redirect was followed")
	}
	if hits != 0 {
		t.Fatalf("destination hits = %d", hits)
	}
}

func TestUnreachablePlainHTTPReportsInsecure(t *testing.T) {
	_, err := ValidateAndResolve(context.Background(), "http://nonexistent.invalid", Policy{
		AllowPlainHTTP: true, PlainHTTPRequiresPrivate: true, AllowLoopback: true,
		Resolver: func(context.Context, string) ([]net.IPAddr, error) {
			return nil, errors.New("no such host")
		},
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
}

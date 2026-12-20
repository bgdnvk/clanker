package aihub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEndpointOverrideIsScopedToOwningProvider(t *testing.T) {
	store := newStore(t)
	if _, err := store.SaveSettings(Settings{Provider: "ollama", Endpoint: "http://127.0.0.1:11434", Model: "llama3.1"}); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if got := endpointForProvider(loaded, "ollama"); got != "http://127.0.0.1:11434" {
		t.Fatalf("ollama endpoint = %q", got)
	}
	if got := endpointForProvider(loaded, "google"); got != "" {
		t.Fatalf("google must not inherit ollama's endpoint, got %q", got)
	}
	// The legacy Endpoint field must also be bound to the selected provider:
	// constructing a Settings with a different provider must not reuse it.
	if got := endpointForProvider(Settings{Provider: "ollama", Endpoint: "http://127.0.0.1:11434"}, "openai"); got != "" {
		t.Fatalf("openai inherited another provider's endpoint: %q", got)
	}
}

func TestDiscoveryUsesOnlyRequestedProvidersEndpoint(t *testing.T) {
	store := newStore(t)
	var ollamaCalls, googleCalls atomic.Int32
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ollamaCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ollamaSrv.Close()
	googleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		googleCalls.Add(1)
		if r.Header.Get("x-goog-api-key") != "AIza-test" {
			t.Errorf("google credential not sent in header: %v", r.Header)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"models": []map[string]any{{"name": "models/gemini-1.5-flash", "supportedGenerationMethods": []string{"generateContent"}}},
		})
	}))
	defer googleSrv.Close()
	if err := store.SetCredential("google", "AIza-test"); err != nil {
		t.Fatal(err)
	}
	// A legacy/global endpoint for Ollama plus a per-provider Google override.
	if err := writeJSON(store.settingsPath(), Settings{
		Provider:  "ollama",
		Endpoint:  ollamaSrv.URL,
		Endpoints: map[string]string{"ollama": ollamaSrv.URL, "google": googleSrv.URL},
		Model:     "llama3.1",
	}); err != nil {
		t.Fatal(err)
	}
	m := NewManager(store)
	res, err := m.Models(context.Background(), "google", true)
	if err != nil {
		t.Fatalf("google discovery: %v", err)
	}
	if gem := len(res.Models); gem != 1 || res.Models[0].ID != "gemini-1.5-flash" {
		t.Fatalf("unexpected google models: %+v", res.Models)
	}
	if ollamaCalls.Load() != 0 {
		t.Fatalf("ollama endpoint received %d discovery calls", ollamaCalls.Load())
	}
	if googleCalls.Load() != 1 {
		t.Fatalf("google endpoint calls = %d, want 1", googleCalls.Load())
	}
	// Google's key must not have been placed in the request URL.
	if strings.Contains(res.Models[0].ID, "AIza") {
		t.Fatal("credential leaked into model id")
	}
}

func TestCredentialedHTTPEndpointMustBeLoopbackOrHTTPS(t *testing.T) {
	store := newStore(t)
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "http://example.com/v1"}); err == nil {
		t.Fatal("plain HTTP credentialed endpoint must be refused")
	}
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "http://127.0.0.1:11434"}); err != nil {
		t.Fatalf("loopback HTTP exception refused: %v", err)
	}
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "https://example.com/v1"}); err != nil {
		t.Fatalf("HTTPS endpoint refused: %v", err)
	}
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "https://169.254.169.254/latest"}); err == nil {
		t.Fatal("link-local metadata endpoint must be refused")
	}
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "https://10.0.0.5/v1"}); err == nil {
		t.Fatal("private endpoint must be refused by default")
	}
	t.Setenv("CLANKER_AI_ALLOW_PRIVATE_ENDPOINTS", "1")
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "https://10.0.0.5/v1"}); err != nil {
		t.Fatalf("explicit private opt-in refused: %v", err)
	}
	if _, err := store.SaveSettings(Settings{Provider: "openai", Endpoint: "https://169.254.169.254/latest"}); err == nil {
		t.Fatal("link-local must stay blocked even with private opt-in")
	}
}

func TestPreparePinnedClientBlocksInteriorDestinations(t *testing.T) {
	if _, err := preparePinnedHTTPClient(context.Background(), &http.Client{}, "https://169.254.169.254/", "openai"); err == nil {
		t.Fatal("metadata IP must be refused")
	}
	if _, err := preparePinnedHTTPClient(context.Background(), &http.Client{}, "https://10.0.0.5/", "openai"); err == nil {
		t.Fatal("private IP must be refused by default")
	}
	t.Setenv("CLANKER_AI_ALLOW_PRIVATE_ENDPOINTS", "1")
	if _, err := preparePinnedHTTPClient(context.Background(), &http.Client{}, "https://10.0.0.5/", "openai"); err != nil {
		t.Fatalf("private IP should pass when explicitly opted in: %v", err)
	}
	if _, err := preparePinnedHTTPClient(context.Background(), &http.Client{}, "https://169.254.169.254/", "openai"); err == nil {
		t.Fatal("metadata IP must stay refused with opt-in")
	}
}

func TestDiscoveryDoesNotFollowRedirects(t *testing.T) {
	store := newStore(t)
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "leaked"}}})
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/models", http.StatusFound)
	}))
	defer redirector.Close()
	if _, err := store.SaveSettings(Settings{Provider: "openai", Model: "gpt-4o-mini", Endpoint: redirector.URL}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetCredential("openai", "sk-test"); err != nil {
		t.Fatal(err)
	}
	m := NewManager(store)
	if _, err := m.Models(context.Background(), "openai", true); err == nil {
		t.Fatal("redirected discovery must fail instead of following to another host")
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("redirect target was contacted %d times", targetCalls.Load())
	}
}

func TestLegacyEndpointMigrationKeepsSelectedProvider(t *testing.T) {
	store := newStore(t)
	raw := []byte(`{"provider":"openai","model":"gpt-4o-mini","endpoint":"https://api.openai.com/v1"}`)
	if err := writeFile0600(store.settingsPath(), raw); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Endpoint != "https://api.openai.com/v1" {
		t.Fatalf("legacy endpoint lost: %+v", loaded)
	}
	if loaded.Endpoints["openai"] != "https://api.openai.com/v1" {
		t.Fatalf("legacy endpoint not migrated per provider: %+v", loaded.Endpoints)
	}
	if got := endpointForProvider(loaded, "google"); got != "" {
		t.Fatalf("legacy endpoint leaked to google: %q", got)
	}
}

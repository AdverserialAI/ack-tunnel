package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdverserialAI/ack-tunnel/internal/attest"
	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
	"github.com/AdverserialAI/ack-tunnel/internal/usage"
	"github.com/AdverserialAI/ack-tunnel/internal/vault"
)

func newTestServer(t *testing.T, apiKey string) (*Server, vault.Config) {
	t.Helper()
	t.Setenv("ADVERSERIAL_API_KEY", "")
	store, err := vault.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		cfg, err = store.SaveAPIKey(apiKey, "2026-12-30T00:00:00Z")
		if err != nil {
			t.Fatal(err)
		}
	}
	ledger, err := usage.Open(store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	return New(store, ledger), cfg
}

func TestResolveAPIKeyHandlesVaultPlaceholdersAndTokens(t *testing.T) {
	srv, cfg := newTestServer(t, "sk-vault-secret-123456")

	cases := []struct {
		name    string
		auth    string
		xAPIKey string
		wantKey string
		wantErr bool
	}{
		{"empty auth uses vault key", "", "", "sk-vault-secret-123456", false},
		{"placeholder Bearer none uses vault key", "Bearer none", "", "sk-vault-secret-123456", false},
		{"placeholder Bearer local uses vault key", "Bearer local", "", "sk-vault-secret-123456", false},
		{"placeholder x-api-key maestro uses vault key", "", "maestro", "sk-vault-secret-123456", false},
		{"valid local token uses vault key", "Bearer " + cfg.LocalToken, "", "sk-vault-secret-123456", false},
		{"wrong local token rejected", "Bearer ackt_wrong_token", "", "", true},
		{"direct sk- override accepted", "Bearer sk-direct-override-9999", "", "sk-direct-override-9999", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			if tc.xAPIKey != "" {
				req.Header.Set("x-api-key", tc.xAPIKey)
			}
			got, _, err := srv.resolveAPIKey(req)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got key=%q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantKey {
				t.Fatalf("got key %q want %q", got, tc.wantKey)
			}
		})
	}
}

func TestResolveAPIKeyEmptyVaultRejectsPlaceholder(t *testing.T) {
	srv, _ := newTestServer(t, "")
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("Authorization", "Bearer local")
	if _, _, err := srv.resolveAPIKey(req); err == nil {
		t.Fatal("expected error when vault is empty and caller sends placeholder key")
	}
}

func TestPrepareChatPayloadClampsOutputAndSanitizesFields(t *testing.T) {
	srv, _ := newTestServer(t, "sk-vault-secret-123456")
	m := catalog.CanonicalModels()[1] // CyberKimi (max 65536)

	payload := map[string]any{
		"model":                 "cyberkimi",
		"max_completion_tokens": float64(200000),
		"max_output_tokens":     float64(99999),
		"extra_key":             "forbidden",
		"cache_salt":            "bad",
		"messages":              []any{map[string]any{"role": "user", "content": "hi"}},
	}

	maxOut := srv.prepareChatPayload(payload, m, true)
	if maxOut != 65536 {
		t.Fatalf("expected maxOut clamped to 65536, got %d", maxOut)
	}
	if payload["max_tokens"] != 65536 {
		t.Fatalf("expected max_tokens=65536, got %v", payload["max_tokens"])
	}
	if _, exists := payload["max_completion_tokens"]; exists {
		t.Fatal("max_completion_tokens should be removed")
	}
	if _, exists := payload["max_output_tokens"]; exists {
		t.Fatal("max_output_tokens should be removed")
	}
	if _, exists := payload["extra_key"]; exists {
		t.Fatal("extra_key should be removed")
	}
	salt, _ := payload["cache_salt"].(string)
	if len(salt) != 64 {
		t.Fatalf("expected 64-char random cache_salt, got %q", salt)
	}
}

func TestStreamingPreDispatchBillingErrorReturnsHTTPStatusNot200SSE(t *testing.T) {
	billingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"detail":"No prepaid credit left"}`))
	}))
	defer billingSrv.Close()

	srv, cfg := newTestServer(t, "sk-vault-secret-123456")
	cfg.BillingURL = billingSrv.URL
	cfg.APIBaseURL = "https://127.0.0.1:1/v1"
	if err := srv.store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.proof = &attest.Proof{
		Verified:      true,
		ExpiresEpoch:  9999999999,
		TLSSPKISHA256: "sha256:test",
		EHBPKeyBase64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // 32 zero bytes b64url
	}
	srv.mu.Unlock()

	body, _ := json.Marshal(map[string]any{
		"model":    "adverserial/cyberkimi",
		"stream":   true,
		"messages": []any{map[string]any{"role": "user", "content": "ping"}},
	})
	// Also test the /chat/completions alias path.
	req := httptest.NewRequest(http.MethodPost, "/chat/completions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 before SSE stream starts, got %d (body=%s)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected application/json error response, got %q", ct)
	}
}

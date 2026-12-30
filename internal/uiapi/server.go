package uiapi

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"runtime"
	"strings"

	"github.com/AdverserialAI/ack-tunnel/internal/agents"
	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
	"github.com/AdverserialAI/ack-tunnel/internal/proxy"
	"github.com/AdverserialAI/ack-tunnel/internal/usage"
	"github.com/AdverserialAI/ack-tunnel/internal/vault"
)

//go:embed static/*
var staticFS embed.FS

const Version = "0.1.1"

type Handler struct {
	Store  *vault.Store
	Proxy  *proxy.Server
	Agents *agents.Manager
	Ledger *usage.Ledger
	mux    *http.ServeMux
}

func New(store *vault.Store, prx *proxy.Server, mgr *agents.Manager, ledger *usage.Ledger) *Handler {
	h := &Handler{
		Store:  store,
		Proxy:  prx,
		Agents: mgr,
		Ledger: ledger,
		mux:    http.NewServeMux(),
	}
	h.routes()
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Strict loopback security headers so cross-origin web pages cannot control the local tunnel.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if origin := r.Header.Get("Origin"); origin != "" && !isLoopbackOrigin(origin) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func isLoopbackOrigin(origin string) bool {
	return strings.HasPrefix(origin, "http://127.0.0.1:") ||
		strings.HasPrefix(origin, "http://localhost:") ||
		strings.HasPrefix(origin, "tauri://")
}

func (h *Handler) routes() {
	h.mux.HandleFunc("/api/state", h.handleState)
	h.mux.HandleFunc("/api/tunnel/start", h.handleTunnelStart)
	h.mux.HandleFunc("/api/tunnel/stop", h.handleTunnelStop)
	h.mux.HandleFunc("/api/attest/verify", h.handleAttestVerify)
	h.mux.HandleFunc("/api/key/validate", h.handleKeyValidate)
	h.mux.HandleFunc("/api/key/save", h.handleKeySave)
	h.mux.HandleFunc("/api/key/clear", h.handleKeyClear)
	h.mux.HandleFunc("/api/models", h.handleModels)
	h.mux.HandleFunc("/api/agents", h.handleAgentsList)
	h.mux.HandleFunc("/api/agents/", h.handleAgentAction)
	h.mux.HandleFunc("/api/usage", h.handleUsage)
	h.mux.HandleFunc("/api/settings", h.handleSettings)

	sub, _ := fs.Sub(staticFS, "static")
	fileSrv := http.FileServer(http.FS(sub))
	h.mux.Handle("/", fileSrv)
}

func (h *Handler) handleState(w http.ResponseWriter, r *http.Request) {
	cfg, _ := h.Store.Load()
	running, origin, proof, models := h.Proxy.Snapshot()
	if origin == "" {
		origin = "http://" + cfg.ListenHost + ":" + itoa(cfg.ListenPort)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"product":         "ACK Tunnel",
		"vendor":          "Adverserial AI",
		"version":         Version,
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"tunnel_running":  running,
		"proxy_origin":    origin,
		"proxy_api_url":   origin + "/v1",
		"local_token":     cfg.LocalToken,
		"default_model":   cfg.DefaultModel,
		"key_configured":  cfg.EncryptedAPIKey != "",
		"key_mask":        cfg.KeyMask,
		"key_verified_at": cfg.KeyVerifiedAt,
		"listen_host":     cfg.ListenHost,
		"listen_port":     cfg.ListenPort,
		"api_base_url":    cfg.APIBaseURL,
		"policy_url":      cfg.PolicyURL,
		"watchdog_url":    cfg.WatchdogURL,
		"proof":           proof,
		"models":          models,
		"agents":          h.Agents.List(),
		"usage":           h.Ledger.Summary(50),
	})
}

func (h *Handler) handleTunnelStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if err := h.Proxy.Start(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	h.handleState(w, r)
}

func (h *Handler) handleTunnelStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	_ = h.Proxy.Stop(context.Background())
	h.handleState(w, r)
}

func (h *Handler) handleAttestVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	proof, err := h.Proxy.RefreshAttestation(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"verified": false, "proof": proof, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verified": proof.Verified, "proof": proof})
}

func (h *Handler) handleKeyValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		APIKey string `json:"api_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	cfg, _ := h.Store.Load()
	_, _, proof, _ := h.Proxy.Snapshot()
	spki := ""
	if proof != nil {
		spki = proof.TLSSPKISHA256
	}
	res := vault.ValidateAPIKey(r.Context(), cfg.BillingURL, body.APIKey, spki)
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleKeySave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg, _ := h.Store.Load()
	_, _, proof, _ := h.Proxy.Snapshot()
	spki := ""
	if proof != nil {
		spki = proof.TLSSPKISHA256
	}
	check := vault.ValidateAPIKey(r.Context(), cfg.BillingURL, body.APIKey, spki)
	if !check.Valid {
		writeJSON(w, http.StatusBadRequest, check)
		return
	}
	if _, err := h.Store.SaveAPIKey(body.APIKey, check.VerifiedAt); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, check)
}

func (h *Handler) handleKeyClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	if _, err := h.Store.ClearAPIKey(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleState(w, r)
}

func (h *Handler) handleModels(w http.ResponseWriter, r *http.Request) {
	_, _, _, models := h.Proxy.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

func (h *Handler) handleAgentsList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"agents": h.Agents.List()})
}

func (h *Handler) handleAgentAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/agents/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		writeErr(w, http.StatusNotFound, "expected /api/agents/{id}/{connect|disconnect}")
		return
	}
	agentID, action := parts[0], parts[1]
	switch action {
	case "connect":
		var body struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		cfg, _ := h.Store.Load()
		if body.Model == "" {
			body.Model = cfg.DefaultModel
		}
		_, origin, _, models := h.Proxy.Snapshot()
		if origin == "" {
			origin = "http://" + cfg.ListenHost + ":" + itoa(cfg.ListenPort)
		}
		st, err := h.Agents.Connect(agentID, origin, cfg.LocalToken, body.Model, models)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agent": st, "agents": h.Agents.List()})
	case "disconnect":
		st, err := h.Agents.Disconnect(agentID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"agent": st, "agents": h.Agents.List()})
	default:
		writeErr(w, http.StatusNotFound, "unknown agent action")
	}
}

func (h *Handler) handleUsage(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.Ledger.Summary(200))
}

func (h *Handler) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var body struct {
		DefaultModel string `json:"default_model"`
		ListenPort   int    `json:"listen_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfg, err := h.Store.Load()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if body.DefaultModel != "" {
		m, merr := catalog.ResolveModel(body.DefaultModel)
		if merr != nil {
			writeErr(w, http.StatusBadRequest, merr.Error())
			return
		}
		cfg.DefaultModel = m.ID
	}
	if body.ListenPort >= 1024 && body.ListenPort <= 65535 {
		cfg.ListenPort = body.ListenPort
	}
	if err := h.Store.Save(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.handleState(w, r)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

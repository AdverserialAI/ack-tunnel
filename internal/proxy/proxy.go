package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/AdverserialAI/ack-tunnel/internal/attest"
	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
	"github.com/AdverserialAI/ack-tunnel/internal/confidential"
	"github.com/AdverserialAI/ack-tunnel/internal/usage"
	"github.com/AdverserialAI/ack-tunnel/internal/vault"
)

type Server struct {
	mu        sync.RWMutex
	store     *vault.Store
	ledger    *usage.Ledger
	models    []catalog.Model
	proof     *attest.Proof
	httpSrv   *http.Server
	ln        net.Listener
	running   bool
	origin    string
	cacheSalt string
}

func New(store *vault.Store, ledger *usage.Ledger) *Server {
	return &Server{
		store:     store,
		ledger:    ledger,
		models:    catalog.CanonicalModels(),
		cacheSalt: randomHex(32), // 64 hex chars; isolates prefix cache per tunnel process
	}
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	cfg, err := s.store.Load()
	if err != nil {
		return err
	}
	if cfg.ListenHost != "127.0.0.1" && cfg.ListenHost != "localhost" && cfg.ListenHost != "::1" {
		return fmt.Errorf("listen_host must be loopback (got %q)", cfg.ListenHost)
	}

	// Verify enclave attestation fail-closed before opening the proxy port.
	proof, err := attest.Verify(ctx, cfg.APIBaseURL, cfg.PolicyURL, cfg.WatchdogURL)
	s.mu.Lock()
	s.proof = proof
	s.mu.Unlock()
	if err != nil || !proof.Verified {
		return fmt.Errorf("attestation failed: %v", err)
	}

	// Sync exact 3-model metadata & +50% pricing from api.adverserial.ai/v1/models.
	synced := catalog.SyncFromRemote(ctx, confidential.NewPinnedHTTPClient(proof.TLSSPKISHA256), cfg.APIBaseURL)

	addr := fmt.Sprintf("%s:%d", cfg.ListenHost, cfg.ListenPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("could not bind %s: %w", addr, err)
	}
	httpSrv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 20 * time.Second,
	}

	s.mu.Lock()
	s.models = synced
	s.ln = ln
	s.httpSrv = httpSrv
	s.running = true
	s.origin = "http://" + ln.Addr().String()
	s.mu.Unlock()

	go func() {
		_ = httpSrv.Serve(ln)
	}()
	return nil
}

func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	srv := s.httpSrv
	s.running = false
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	return nil
}

func (s *Server) RefreshAttestation(ctx context.Context) (*attest.Proof, error) {
	cfg, err := s.store.Load()
	if err != nil {
		return nil, err
	}
	proof, err := attest.Verify(ctx, cfg.APIBaseURL, cfg.PolicyURL, cfg.WatchdogURL)
	s.mu.Lock()
	s.proof = proof
	if err == nil && proof.Verified {
		s.models = catalog.SyncFromRemote(ctx, confidential.NewPinnedHTTPClient(proof.TLSSPKISHA256), cfg.APIBaseURL)
	}
	s.mu.Unlock()
	return proof, err
}

func (s *Server) Snapshot() (running bool, origin string, proof *attest.Proof, models []catalog.Model) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mc := make([]catalog.Model, len(s.models))
	copy(mc, s.models)
	return s.running, s.origin, s.proof, mc
}

func (s *Server) ensureFreshProof(ctx context.Context) (*attest.Proof, error) {
	s.mu.RLock()
	p := s.proof
	s.mu.RUnlock()
	if p != nil && p.Verified && p.ExpiresEpoch > time.Now().Unix()+20 {
		return p, nil
	}
	return s.RefreshAttestation(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if r.Method == http.MethodGet && (path == "/health" || path == "/healthz") {
		running, _, proof, models := s.Snapshot()
		verified := proof != nil && proof.Verified
		ids := make([]string, 0, len(models))
		for _, m := range models {
			ids = append(ids, m.ID)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":   "ok",
			"bind":     "loopback",
			"running":  running,
			"verified": verified,
			"models":   ids,
		})
		return
	}

	if r.Method == http.MethodGet && (path == "/v1/models" || path == "/models") {
		_, _, _, models := s.Snapshot()
		writeJSON(w, http.StatusOK, catalog.OpenAIListPayload(models))
		return
	}

	if r.Method == http.MethodGet && (strings.HasPrefix(path, "/v1/models/") || strings.HasPrefix(path, "/models/")) {
		_, _, _, models := s.Snapshot()
		reqID := strings.ToLower(strings.TrimSpace(strings.SplitN(path, "/models/", 2)[1]))
		for _, m := range models {
			if m.ID == reqID {
				writeJSON(w, http.StatusOK, catalog.OpenAIListPayload([]catalog.Model{m})["data"].([]map[string]any)[0])
				return
			}
		}
		writeErr(w, http.StatusNotFound, "model_not_found", fmt.Sprintf("Model not found: %s", reqID))
		return
	}

	if r.Method == http.MethodPost && path == "/v1/messages/count_tokens" {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
		est := len(body) / 4
		if est < 1 {
			est = 1
		}
		writeJSON(w, http.StatusOK, map[string]int{"input_tokens": est})
		return
	}

	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "Only GET and POST are supported")
		return
	}

	switch path {
	case "/v1/chat/completions", "/chat/completions":
		s.handleChatCompletions(w, r)
	case "/v1/messages":
		s.handleAnthropicMessages(w, r)
	case "/v1/responses", "/responses":
		s.handleOpenAIResponses(w, r)
	default:
		writeErr(w, http.StatusNotFound, "not_found", "ACK Tunnel serves /v1/models, /v1/chat/completions, /v1/messages, and /v1/responses")
	}
}

func (s *Server) resolveAPIKey(r *http.Request) (string, vault.Config, error) {
	cfg, err := s.store.Load()
	if err != nil {
		return "", cfg, err
	}
	storedKey, err := s.store.LoadAPIKey()
	if err != nil {
		return "", cfg, err
	}
	provided := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	} else if xk := strings.TrimSpace(r.Header.Get("x-api-key")); xk != "" {
		provided = xk
	}

	// 1. Local tunnel token (ackt_...) must match the configured token.
	if strings.HasPrefix(provided, "ackt_") {
		if cfg.LocalToken == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.LocalToken)) != 1 {
			return "", cfg, errors.New("unauthorized local tunnel token")
		}
		if storedKey == "" {
			return "", cfg, errors.New("no Adverserial AI API key saved in ACK Tunnel — run 'ack-tunnel key set sk-...' or add your key in Settings")
		}
		return storedKey, cfg, nil
	}
	// 2. Direct Adverserial AI platform API key (sk-...) supplied by caller.
	if strings.HasPrefix(provided, "sk-") {
		return provided, cfg, nil
	}
	// 3. Empty auth header or OpenAI-compatible placeholder (e.g. "local", "none", "dummy"):
	//    inject the encrypted vault key if configured.
	if storedKey != "" {
		return storedKey, cfg, nil
	}
	return "", cfg, errors.New("missing Adverserial AI API key — run 'ack-tunnel key set sk-...' or add your key in ACK Tunnel Settings")
}

func clampOutputTokens(requested, modelMax int) int {
	if modelMax <= 0 {
		modelMax = 65536
	}
	if requested <= 0 {
		requested = 8192
	}
	if requested > modelMax {
		return modelMax
	}
	return requested
}

func isValidCacheSalt(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) < 32 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !isAlnum {
			return false
		}
	}
	return true
}

func (s *Server) prepareChatPayload(payload map[string]any, model catalog.Model, streaming bool) int {
	payload["model"] = model.ID
	maxOut := clampOutputTokens(extractMaxTokens(payload, 8192), model.MaxOutputLength)
	delete(payload, "max_completion_tokens")
	delete(payload, "max_output_tokens")
	delete(payload, "extra_key")
	payload["max_tokens"] = maxOut
	if !isValidCacheSalt(payload["cache_salt"]) && s.cacheSalt != "" {
		payload["cache_salt"] = s.cacheSalt
	}
	if streaming {
		payload["stream"] = true
		payload["stream_options"] = map[string]any{"include_usage": true}
	}
	return maxOut
}

func httpErrorInfo(err error) (int, string, string) {
	var he *confidential.HTTPError
	if errors.As(err, &he) && he.StatusCode >= 400 && he.StatusCode < 600 {
		code := he.Code
		if code == "" {
			code = "confidential_inference_error"
		}
		return he.StatusCode, code, he.Message
	}
	return http.StatusBadGateway, "confidential_inference_error", err.Error()
}

func anthropicErrorType(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		return "invalid_request_error"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "authentication_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusServiceUnavailable:
		return "overloaded_error"
	default:
		return "api_error"
	}
}

func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	apiKey, cfg, err := s.resolveAPIKey(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	proof, err := s.ensureFreshProof(r.Context())
	if err != nil || !proof.Verified {
		writeErr(w, http.StatusServiceUnavailable, "attestation_failed", fmt.Sprintf("Enclave verification failed: %v", err))
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil || len(rawBody) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "Request body is required")
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "Request body must be valid JSON")
		return
	}
	rawModel, _ := payload["model"].(string)
	if rawModel == "" {
		rawModel = cfg.DefaultModel
	}
	model, err := catalog.ResolveModel(rawModel)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "unsupported_model", err.Error())
		return
	}
	streaming, _ := payload["stream"].(bool)
	maxOut := s.prepareChatPayload(payload, model, streaming)

	if !streaming {
		res, ierr := confidential.ExecuteEncryptedJSON(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, payload, maxOut)
		if ierr != nil {
			s.recordError(model.ID, "/v1/chat/completions", started, proof, ierr)
			status, code, msg := httpErrorInfo(ierr)
			writeErr(w, status, code, msg)
			return
		}
		s.recordSuccess(model.ID, "/v1/chat/completions", started, proof, res)
		if res.Receipt != "" {
			w.Header().Set("X-Adverserial-Receipt", res.Receipt)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.Body)
		return
	}

	flusher, _ := w.(http.Flusher)
	streamStarted := false
	onStart := func() {
		streamStarted = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
	}

	res, ierr := confidential.StreamEncryptedSSE(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, payload, maxOut, onStart, func(dataLine string) error {
		_, werr := fmt.Fprintf(w, "data: %s\n\n", dataLine)
		if flusher != nil {
			flusher.Flush()
		}
		return werr
	})
	if ierr != nil {
		s.recordError(model.ID, "/v1/chat/completions", started, proof, ierr)
		if !streamStarted {
			status, code, msg := httpErrorInfo(ierr)
			writeErr(w, status, code, msg)
			return
		}
		_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", mustJSON(map[string]any{"error": map[string]any{"message": ierr.Error()}}))
		if flusher != nil {
			flusher.Flush()
		}
		return
	}
	s.recordSuccess(model.ID, "/v1/chat/completions", started, proof, res)
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}

func (s *Server) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	apiKey, cfg, err := s.resolveAPIKey(r)
	if err != nil {
		writeAnthropicErr(w, http.StatusUnauthorized, "authentication_error", err.Error())
		return
	}
	proof, err := s.ensureFreshProof(r.Context())
	if err != nil || !proof.Verified {
		writeAnthropicErr(w, http.StatusServiceUnavailable, "api_error", fmt.Sprintf("Enclave verification failed: %v", err))
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil || len(rawBody) == 0 {
		writeAnthropicErr(w, http.StatusBadRequest, "invalid_request_error", "Request body is required")
		return
	}
	var anth map[string]any
	if err := json.Unmarshal(rawBody, &anth); err != nil {
		writeAnthropicErr(w, http.StatusBadRequest, "invalid_request_error", "Invalid JSON body")
		return
	}
	reqModel, _ := anth["model"].(string)
	if reqModel == "" {
		reqModel = cfg.DefaultModel
	}
	model, err := catalog.ResolveModel(reqModel)
	if err != nil {
		writeAnthropicErr(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	streaming, _ := anth["stream"].(bool)
	maxOut := clampOutputTokens(extractMaxTokens(anth, 8192), model.MaxOutputLength)
	chatReq := anthropicToOpenAI(anth, model.ID, maxOut, streaming)
	if s.cacheSalt != "" {
		chatReq["cache_salt"] = s.cacheSalt
	}

	if !streaming {
		res, ierr := confidential.ExecuteEncryptedJSON(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, chatReq, maxOut)
		if ierr != nil {
			s.recordError(model.ID, "/v1/messages", started, proof, ierr)
			status, _, msg := httpErrorInfo(ierr)
			writeAnthropicErr(w, status, anthropicErrorType(status), msg)
			return
		}
		s.recordSuccess(model.ID, "/v1/messages", started, proof, res)
		writeJSON(w, http.StatusOK, openAIToAnthropic(res.Body, model.ID))
		return
	}

	flusher, _ := w.(http.Flusher)
	msgID := "msg_" + randomHex(12)
	streamStarted := false
	onStart := func() {
		streamStarted = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		writeSSEEvent(w, flusher, "message_start", map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id": msgID, "type": "message", "role": "assistant", "model": model.ID,
				"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
				"usage": map[string]any{"input_tokens": 0, "output_tokens": 0},
			},
		})
	}

	nextIdx := 0
	openKind := ""
	openIdx := -1
	closeBlock := func() {
		if openKind == "" {
			return
		}
		if openKind == "thinking" {
			writeSSEEvent(w, flusher, "content_block_delta", map[string]any{
				"type": "content_block_delta", "index": openIdx,
				"delta": map[string]any{"type": "signature_delta", "signature": ""},
			})
		}
		writeSSEEvent(w, flusher, "content_block_stop", map[string]any{"type": "content_block_stop", "index": openIdx})
		openKind = ""
	}
	ensureBlock := func(kind string) int {
		if openKind == kind {
			return openIdx
		}
		closeBlock()
		idx := nextIdx
		nextIdx++
		openKind = kind
		openIdx = idx
		cb := map[string]any{"type": kind}
		cb[kind] = ""
		writeSSEEvent(w, flusher, "content_block_start", map[string]any{
			"type": "content_block_start", "index": idx, "content_block": cb,
		})
		return idx
	}

	type toolAcc struct {
		id   string
		name string
		args strings.Builder
	}
	var toolOrder []int
	tools := map[int]*toolAcc{}
	finishReason := ""

	res, ierr := confidential.StreamEncryptedSSE(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, chatReq, maxOut, onStart, func(dataLine string) error {
		var chunk map[string]any
		if json.Unmarshal([]byte(dataLine), &chunk) != nil {
			return nil
		}
		choices, _ := chunk["choices"].([]any)
		if len(choices) == 0 {
			return nil
		}
		c0, _ := choices[0].(map[string]any)
		if fr, _ := c0["finish_reason"].(string); fr != "" {
			finishReason = fr
		}
		delta, _ := c0["delta"].(map[string]any)
		if delta == nil {
			return nil
		}
		if rc, _ := delta["reasoning_content"].(string); rc != "" {
			idx := ensureBlock("thinking")
			writeSSEEvent(w, flusher, "content_block_delta", map[string]any{
				"type": "content_block_delta", "index": idx,
				"delta": map[string]any{"type": "thinking_delta", "thinking": rc},
			})
		}
		if txt, _ := delta["content"].(string); txt != "" {
			idx := ensureBlock("text")
			writeSSEEvent(w, flusher, "content_block_delta", map[string]any{
				"type": "content_block_delta", "index": idx,
				"delta": map[string]any{"type": "text_delta", "text": txt},
			})
		}
		if tcs, _ := delta["tool_calls"].([]any); len(tcs) > 0 {
			for _, rawTC := range tcs {
				tc, _ := rawTC.(map[string]any)
				if tc == nil {
					continue
				}
				ti := 0
				if f, ok := tc["index"].(float64); ok {
					ti = int(f)
				}
				acc, exists := tools[ti]
				if !exists {
					id, _ := tc["id"].(string)
					if id == "" {
						id = "toolu_" + randomHex(8)
					}
					fn, _ := tc["function"].(map[string]any)
					name, _ := fn["name"].(string)
					acc = &toolAcc{id: id, name: name}
					tools[ti] = acc
					toolOrder = append(toolOrder, ti)
				}
				if fn, _ := tc["function"].(map[string]any); fn != nil {
					if args, _ := fn["arguments"].(string); args != "" {
						acc.args.WriteString(args)
					}
				}
			}
		}
		return nil
	})
	if ierr != nil {
		s.recordError(model.ID, "/v1/messages", started, proof, ierr)
		if !streamStarted {
			status, _, msg := httpErrorInfo(ierr)
			writeAnthropicErr(w, status, anthropicErrorType(status), msg)
			return
		}
		writeSSEEvent(w, flusher, "error", map[string]any{"type": "error", "error": map[string]any{"type": "api_error", "message": ierr.Error()}})
		return
	}
	s.recordSuccess(model.ID, "/v1/messages", started, proof, res)
	closeBlock()
	for _, ti := range toolOrder {
		acc := tools[ti]
		idx := nextIdx
		nextIdx++
		writeSSEEvent(w, flusher, "content_block_start", map[string]any{
			"type": "content_block_start", "index": idx,
			"content_block": map[string]any{"type": "tool_use", "id": acc.id, "name": acc.name, "input": map[string]any{}},
		})
		writeSSEEvent(w, flusher, "content_block_delta", map[string]any{
			"type": "content_block_delta", "index": idx,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": acc.args.String()},
		})
		writeSSEEvent(w, flusher, "content_block_stop", map[string]any{"type": "content_block_stop", "index": idx})
	}
	stopReason := "end_turn"
	if finishReason == "length" {
		stopReason = "max_tokens"
	} else if len(toolOrder) > 0 {
		stopReason = "tool_use"
	}
	writeSSEEvent(w, flusher, "message_delta", map[string]any{
		"type":  "message_delta",
		"delta": map[string]any{"stop_reason": stopReason, "stop_sequence": nil},
		"usage": map[string]any{"output_tokens": res.OutputTokens},
	})
	writeSSEEvent(w, flusher, "message_stop", map[string]any{"type": "message_stop"})
}

func (s *Server) handleOpenAIResponses(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	apiKey, cfg, err := s.resolveAPIKey(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized", err.Error())
		return
	}
	proof, err := s.ensureFreshProof(r.Context())
	if err != nil || !proof.Verified {
		writeErr(w, http.StatusServiceUnavailable, "attestation_failed", fmt.Sprintf("Enclave verification failed: %v", err))
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil || len(rawBody) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "Request body is required")
		return
	}
	var req map[string]any
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", "Invalid JSON body")
		return
	}
	reqModel, _ := req["model"].(string)
	if reqModel == "" {
		reqModel = cfg.DefaultModel
	}
	model, err := catalog.ResolveModel(reqModel)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "unsupported_model", err.Error())
		return
	}
	streaming, _ := req["stream"].(bool)
	maxOut := clampOutputTokens(extractMaxTokens(req, 8192), model.MaxOutputLength)
	chatReq := responsesToOpenAI(req, model.ID, maxOut, streaming)
	if s.cacheSalt != "" {
		chatReq["cache_salt"] = s.cacheSalt
	}

	if !streaming {
		res, ierr := confidential.ExecuteEncryptedJSON(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, chatReq, maxOut)
		if ierr != nil {
			s.recordError(model.ID, "/v1/responses", started, proof, ierr)
			status, code, msg := httpErrorInfo(ierr)
			writeErr(w, status, code, msg)
			return
		}
		s.recordSuccess(model.ID, "/v1/responses", started, proof, res)
		writeJSON(w, http.StatusOK, openAIToResponseObj(res.Body, model.ID))
		return
	}

	flusher, _ := w.(http.Flusher)
	rid := "resp_" + randomHex(12)
	itemID := "msg_" + randomHex(12)
	streamStarted := false
	onStart := func() {
		streamStarted = true
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		writeSSEEvent(w, flusher, "response.created", map[string]any{
			"type": "response.created",
			"response": map[string]any{
				"id": rid, "object": "response", "status": "in_progress", "model": model.ID, "output": []any{},
			},
		})
	}
	var fullText strings.Builder
	textStarted := false

	res, ierr := confidential.StreamEncryptedSSE(r.Context(), proof, cfg.APIBaseURL, cfg.BillingURL, apiKey, model.ID, chatReq, maxOut, onStart, func(dataLine string) error {
		var chunk map[string]any
		if json.Unmarshal([]byte(dataLine), &chunk) != nil {
			return nil
		}
		choices, _ := chunk["choices"].([]any)
		if len(choices) == 0 {
			return nil
		}
		c0, _ := choices[0].(map[string]any)
		delta, _ := c0["delta"].(map[string]any)
		if txt, _ := delta["content"].(string); txt != "" {
			if !textStarted {
				textStarted = true
				writeSSEEvent(w, flusher, "response.output_item.added", map[string]any{
					"type": "response.output_item.added", "output_index": 0,
					"item": map[string]any{"id": itemID, "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}},
				})
				writeSSEEvent(w, flusher, "response.content_part.added", map[string]any{
					"type": "response.content_part.added", "item_id": itemID, "output_index": 0, "content_index": 0,
					"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
				})
			}
			fullText.WriteString(txt)
			writeSSEEvent(w, flusher, "response.output_text.delta", map[string]any{
				"type": "response.output_text.delta", "item_id": itemID, "output_index": 0, "content_index": 0, "delta": txt,
			})
		}
		return nil
	})
	if ierr != nil {
		s.recordError(model.ID, "/v1/responses", started, proof, ierr)
		if !streamStarted {
			status, code, msg := httpErrorInfo(ierr)
			writeErr(w, status, code, msg)
			return
		}
		writeSSEEvent(w, flusher, "response.failed", map[string]any{
			"type": "response.failed", "response": map[string]any{"id": rid, "status": "failed", "error": map[string]any{"message": ierr.Error()}},
		})
		return
	}
	s.recordSuccess(model.ID, "/v1/responses", started, proof, res)
	outItems := []any{}
	if textStarted {
		item := map[string]any{
			"id": itemID, "type": "message", "status": "completed", "role": "assistant",
			"content": []any{map[string]any{"type": "output_text", "text": fullText.String(), "annotations": []any{}}},
		}
		writeSSEEvent(w, flusher, "response.output_text.done", map[string]any{"type": "response.output_text.done", "item_id": itemID, "output_index": 0, "content_index": 0, "text": fullText.String()})
		writeSSEEvent(w, flusher, "response.output_item.done", map[string]any{"type": "response.output_item.done", "output_index": 0, "item": item})
		outItems = append(outItems, item)
	}
	writeSSEEvent(w, flusher, "response.completed", map[string]any{
		"type": "response.completed",
		"response": map[string]any{
			"id": rid, "object": "response", "status": "completed", "model": model.ID, "output": outItems,
			"usage": map[string]any{"input_tokens": res.InputTokens, "output_tokens": res.OutputTokens, "total_tokens": res.InputTokens + res.OutputTokens},
		},
	})
}

func (s *Server) recordSuccess(modelID, surface string, started time.Time, proof *attest.Proof, res *confidential.InferenceResult) {
	if s.ledger == nil {
		return
	}
	s.ledger.Append(usage.Record{
		Model:           modelID,
		Surface:         surface,
		InputTokens:     res.InputTokens,
		OutputTokens:    res.OutputTokens,
		CacheReadTokens: res.CacheReadTokens,
		LatencyMS:       time.Since(started).Milliseconds(),
		ReceiptVerified: res.ReceiptVerified,
		Receipt:         res.Receipt,
		ReceiptClaims:   res.ReceiptClaims,
		RequestNonce:    res.RequestNonce,
		TLSSPKISHA256:   proof.TLSSPKISHA256,
		ComposeHash:     proof.ComposeHash,
		Status:          "ok",
	})
}

func (s *Server) recordError(modelID, surface string, started time.Time, proof *attest.Proof, err error) {
	if s.ledger == nil {
		return
	}
	rec := usage.Record{
		Model:     modelID,
		Surface:   surface,
		LatencyMS: time.Since(started).Milliseconds(),
		Status:    "error",
		Error:     err.Error(),
	}
	if proof != nil {
		rec.TLSSPKISHA256 = proof.TLSSPKISHA256
		rec.ComposeHash = proof.ComposeHash
	}
	s.ledger.Append(rec)
}

func anthropicToOpenAI(anth map[string]any, modelID string, maxTokens int, streaming bool) map[string]any {
	msgs := []map[string]any{}
	switch sys := anth["system"].(type) {
	case string:
		if sys != "" {
			msgs = append(msgs, map[string]any{"role": "system", "content": sys})
		}
	case []any:
		var sb strings.Builder
		for _, part := range sys {
			if pm, ok := part.(map[string]any); ok {
				if t, ok := pm["text"].(string); ok {
					sb.WriteString(t)
					sb.WriteByte('\n')
				}
			}
		}
		if sb.Len() > 0 {
			msgs = append(msgs, map[string]any{"role": "system", "content": strings.TrimSpace(sb.String())})
		}
	}
	if rawMsgs, ok := anth["messages"].([]any); ok {
		for _, rm := range rawMsgs {
			mm, ok := rm.(map[string]any)
			if !ok {
				continue
			}
			role, _ := mm["role"].(string)
			switch content := mm["content"].(type) {
			case string:
				msgs = append(msgs, map[string]any{"role": role, "content": content})
			case []any:
				var textParts []string
				var toolCalls []map[string]any
				for _, block := range content {
					bm, ok := block.(map[string]any)
					if !ok {
						continue
					}
					bt, _ := bm["type"].(string)
					switch bt {
					case "text":
						if t, _ := bm["text"].(string); t != "" {
							textParts = append(textParts, t)
						}
					case "tool_use":
						id, _ := bm["id"].(string)
						name, _ := bm["name"].(string)
						argsBytes, _ := json.Marshal(bm["input"])
						toolCalls = append(toolCalls, map[string]any{
							"id": id, "type": "function",
							"function": map[string]any{"name": name, "arguments": string(argsBytes)},
						})
					case "tool_result":
						id, _ := bm["tool_use_id"].(string)
						resContent := ""
						switch rc := bm["content"].(type) {
						case string:
							resContent = rc
						default:
							b, _ := json.Marshal(rc)
							resContent = string(b)
						}
						msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": id, "content": resContent})
					}
				}
				if len(textParts) > 0 || len(toolCalls) > 0 {
					entry := map[string]any{"role": role, "content": strings.Join(textParts, "\n")}
					if len(toolCalls) > 0 {
						entry["tool_calls"] = toolCalls
					}
					msgs = append(msgs, entry)
				}
			}
		}
	}
	out := map[string]any{
		"model":      modelID,
		"messages":   msgs,
		"max_tokens": maxTokens,
		"stream":     streaming,
	}
	if streaming {
		out["stream_options"] = map[string]any{"include_usage": true}
	}
	if tools, ok := anth["tools"].([]any); ok && len(tools) > 0 {
		oTools := make([]map[string]any, 0, len(tools))
		for _, rt := range tools {
			tm, ok := rt.(map[string]any)
			if !ok {
				continue
			}
			name, _ := tm["name"].(string)
			if name == "" {
				continue
			}
			desc, _ := tm["description"].(string)
			schema := tm["input_schema"]
			if schema == nil {
				schema = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			oTools = append(oTools, map[string]any{
				"type":     "function",
				"function": map[string]any{"name": name, "description": desc, "parameters": schema},
			})
		}
		if len(oTools) > 0 {
			out["tools"] = oTools
		}
	}
	return out
}

func openAIToAnthropic(raw []byte, modelID string) map[string]any {
	var o map[string]any
	_ = json.Unmarshal(raw, &o)
	blocks := []any{}
	stopReason := "end_turn"
	if choices, ok := o["choices"].([]any); ok && len(choices) > 0 {
		c0, _ := choices[0].(map[string]any)
		if fr, _ := c0["finish_reason"].(string); fr == "length" {
			stopReason = "max_tokens"
		}
		if msg, ok := c0["message"].(map[string]any); ok {
			if txt, _ := msg["content"].(string); txt != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": txt})
			}
			if tcs, ok := msg["tool_calls"].([]any); ok && len(tcs) > 0 {
				stopReason = "tool_use"
				for _, rt := range tcs {
					tc, _ := rt.(map[string]any)
					fn, _ := tc["function"].(map[string]any)
					var inp any = map[string]any{}
					if argStr, _ := fn["arguments"].(string); argStr != "" {
						_ = json.Unmarshal([]byte(argStr), &inp)
					}
					blocks = append(blocks, map[string]any{
						"type": "tool_use", "id": tc["id"], "name": fn["name"], "input": inp,
					})
				}
			}
		}
	}
	inTok, outTok := 0, 0
	if u, ok := o["usage"].(map[string]any); ok {
		if f, ok := u["prompt_tokens"].(float64); ok {
			inTok = int(f)
		}
		if f, ok := u["completion_tokens"].(float64); ok {
			outTok = int(f)
		}
	}
	return map[string]any{
		"id": "msg_" + randomHex(12), "type": "message", "role": "assistant", "model": modelID,
		"content": blocks, "stop_reason": stopReason, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": inTok, "output_tokens": outTok},
	}
}

func responsesToOpenAI(req map[string]any, modelID string, maxTokens int, streaming bool) map[string]any {
	msgs := []map[string]any{}
	if inst, _ := req["instructions"].(string); inst != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": inst})
	}
	switch inp := req["input"].(type) {
	case string:
		msgs = append(msgs, map[string]any{"role": "user", "content": inp})
	case []any:
		for _, item := range inp {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := im["role"].(string)
			if role == "" {
				role = "user"
			}
			switch c := im["content"].(type) {
			case string:
				msgs = append(msgs, map[string]any{"role": role, "content": c})
			case []any:
				var sb strings.Builder
				for _, p := range c {
					if pm, ok := p.(map[string]any); ok {
						if t, _ := pm["text"].(string); t != "" {
							sb.WriteString(t)
						}
					}
				}
				msgs = append(msgs, map[string]any{"role": role, "content": sb.String()})
			}
		}
	}
	out := map[string]any{"model": modelID, "messages": msgs, "max_tokens": maxTokens, "stream": streaming}
	if streaming {
		out["stream_options"] = map[string]any{"include_usage": true}
	}
	return out
}

func openAIToResponseObj(raw []byte, modelID string) map[string]any {
	var o map[string]any
	_ = json.Unmarshal(raw, &o)
	text := ""
	if choices, ok := o["choices"].([]any); ok && len(choices) > 0 {
		c0, _ := choices[0].(map[string]any)
		if msg, ok := c0["message"].(map[string]any); ok {
			text, _ = msg["content"].(string)
		}
	}
	return map[string]any{
		"id": "resp_" + randomHex(12), "object": "response", "status": "completed", "model": modelID,
		"output": []any{map[string]any{
			"id": "msg_" + randomHex(12), "type": "message", "status": "completed", "role": "assistant",
			"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
		}},
	}
}

func extractMaxTokens(payload map[string]any, fallback int) int {
	for _, k := range []string{"max_output_tokens", "max_completion_tokens", "max_tokens"} {
		if f, ok := payload[k].(float64); ok && int(f) > 0 {
			return int(f)
		}
	}
	return fallback
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, payload any) {
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, mustJSON(payload))
	if flusher != nil {
		flusher.Flush()
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"type": code, "message": msg}})
}

func writeAnthropicErr(w http.ResponseWriter, status int, kind, msg string) {
	writeJSON(w, status, map[string]any{"type": "error", "error": map[string]any{"type": kind, "message": msg}})
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, b)
	return hex.EncodeToString(b)
}

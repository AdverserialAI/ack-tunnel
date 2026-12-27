package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ModelPricing stores per-1M-token USD customer rates (including Adverserial AI's
// audited confidential inference +50% markup) alongside per-token string forms
// compatible with OpenAI-style model catalog consumers.
type ModelPricing struct {
	PromptPerToken         string  `json:"prompt"`
	CompletionPerToken     string  `json:"completion"`
	CacheReadPerToken      string  `json:"input_cache_read"`
	InputPer1MUSD          float64 `json:"input_per_1m_usd"`
	OutputPer1MUSD         float64 `json:"output_per_1m_usd"`
	CacheReadPer1MUSD      float64 `json:"cache_read_per_1m_usd"`
}

// Model represents one of Adverserial AI's three text-only confidential TEE models.
type Model struct {
	ID                 string       `json:"id"`
	Object             string       `json:"object"`
	OwnedBy            string       `json:"owned_by"`
	Name               string       `json:"name"`
	Role               string       `json:"role"`
	Hardware           string       `json:"hardware"`
	Description        string       `json:"description"`
	ContextLength      int          `json:"context_length"`
	MaxOutputLength    int          `json:"max_output_length"`
	InputModalities    []string     `json:"input_modalities"`
	OutputModalities   []string     `json:"output_modalities"`
	SupportedEndpoints []string     `json:"supported_endpoints"`
	SupportedFeatures  []string     `json:"supported_features"`
	Pricing            ModelPricing `json:"pricing"`
	KimiAlias          string       `json:"kimi_alias"`
}

const (
	DefaultModelID = "adverserial/cyberglm"
	DefaultAPIBase = "https://api.adverserial.ai/v1"
)

// CanonicalModels returns the exact 3 Adverserial AI text-only confidential models
// in recommended priority order (CyberGLM default, CyberKimi frontier, CyberSeek ultra-low-cost).
func CanonicalModels() []Model {
	return []Model{
		{
			ID:                 "adverserial/cyberglm",
			Object:             "model",
			OwnedBy:            "adverserial",
			Name:               "CyberGLM",
			Role:               "Fast Default",
			Hardware:           "Intel TDX + 4× NVIDIA CC GPUs",
			Description:        "Fast default text model for coding harnesses, tool use, and agentic workflows inside hardware-verified TEE enclaves.",
			ContextLength:      1048576,
			MaxOutputLength:    65536,
			InputModalities:    []string{"text"},
			OutputModalities:   []string{"text"},
			SupportedEndpoints: []string{"/v1/chat/completions", "/v1/messages", "/v1/responses"},
			SupportedFeatures:  []string{"tools", "reasoning"},
			Pricing: ModelPricing{
				PromptPerToken:     "0.0000021",
				CompletionPerToken: "0.0000066",
				CacheReadPerToken:  "0.00000039",
				InputPer1MUSD:      2.10,
				OutputPer1MUSD:     6.60,
				CacheReadPer1MUSD:  0.39,
			},
			KimiAlias: "adverserial_cyberglm",
		},
		{
			ID:                 "adverserial/cyberkimi",
			Object:             "model",
			OwnedBy:            "adverserial",
			Name:               "CyberKimi",
			Role:               "Frontier Reasoning",
			Hardware:           "Intel TDX + 8× NVIDIA CC GPUs",
			Description:        "Frontier deep-context text model for complex security research, architecture, and multi-step engineering inside verified TEEs.",
			ContextLength:      1048576,
			MaxOutputLength:    65536,
			InputModalities:    []string{"text"},
			OutputModalities:   []string{"text"},
			SupportedEndpoints: []string{"/v1/chat/completions", "/v1/messages", "/v1/responses"},
			SupportedFeatures:  []string{"tools", "reasoning"},
			Pricing: ModelPricing{
				PromptPerToken:     "0.000003",
				CompletionPerToken: "0.000015",
				CacheReadPerToken:  "0.0000003",
				InputPer1MUSD:      3.00,
				OutputPer1MUSD:     15.00,
				CacheReadPer1MUSD:  0.30,
			},
			KimiAlias: "adverserial_cyberkimi",
		},
		{
			ID:                 "adverserial/cyberseek",
			Object:             "model",
			OwnedBy:            "adverserial",
			Name:               "CyberSeek",
			Role:               "Ultra-Low-Cost",
			Hardware:           "Intel TDX + 2× NVIDIA CC GPUs",
			Description:        "Ultra-low-cost text model for high-throughput chat, triage, and lightweight API tasks inside verified TEEs.",
			ContextLength:      1048576,
			MaxOutputLength:    65536,
			InputModalities:    []string{"text"},
			OutputModalities:   []string{"text"},
			SupportedEndpoints: []string{"/v1/chat/completions", "/v1/messages", "/v1/responses"},
			SupportedFeatures:  []string{"tools", "reasoning"},
			Pricing: ModelPricing{
				PromptPerToken:     "0.00000045",
				CompletionPerToken: "0.0000018",
				CacheReadPerToken:  "0.000000015",
				InputPer1MUSD:      0.45,
				OutputPer1MUSD:     1.80,
				CacheReadPer1MUSD:  0.015,
			},
			KimiAlias: "adverserial_cyberseek",
		},
	}
}

// ResolveModel normalizes client model names (including short aliases and Claude Code
// background role aliases) strictly onto the 3 canonical Adverserial AI models.
func ResolveModel(raw string) (Model, error) {
	n := strings.ToLower(strings.TrimSpace(raw))
	models := CanonicalModels()
	switch {
	case n == "adverserial/cyberglm" || n == "cyberglm":
		return models[0], nil
	case n == "adverserial/cyberkimi" || n == "cyberkimi":
		return models[1], nil
	case n == "adverserial/cyberseek" || n == "cyberseek":
		return models[2], nil
	case strings.HasPrefix(n, "claude-"):
		if strings.Contains(n, "opus") || strings.Contains(n, "fable") {
			return models[1], nil
		}
		return models[0], nil
	default:
		return Model{}, fmt.Errorf("unsupported model %q: choose adverserial/cyberglm, adverserial/cyberkimi, or adverserial/cyberseek", raw)
	}
}

// EstimateCostUSD calculates the exact customer cost in USD for a request using
// Adverserial AI's +50% markup schedule.
func EstimateCostUSD(modelID string, inputTokens, outputTokens, cacheReadTokens int) float64 {
	m, err := ResolveModel(modelID)
	if err != nil {
		return 0
	}
	billableInput := inputTokens - cacheReadTokens
	if billableInput < 0 {
		billableInput = 0
	}
	cost := (float64(billableInput)/1_000_000.0)*m.Pricing.InputPer1MUSD +
		(float64(cacheReadTokens)/1_000_000.0)*m.Pricing.CacheReadPer1MUSD +
		(float64(outputTokens)/1_000_000.0)*m.Pricing.OutputPer1MUSD
	return cost
}

// SyncFromRemote refreshes metadata (context length, description, pricing) from
// https://api.adverserial.ai/v1/models while strictly enforcing the 3-model text-only allow-list.
func SyncFromRemote(ctx context.Context, client *http.Client, apiBase string) []Model {
	base := CanonicalModels()
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	url := strings.TrimRight(apiBase, "/") + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return base
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return base
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return base
	}
	var payload struct {
		Data []struct {
			ID              string            `json:"id"`
			Name            string            `json:"name"`
			Description     string            `json:"description"`
			ContextLength   int               `json:"context_length"`
			MaxOutputLength int               `json:"max_output_length"`
			Pricing         map[string]string `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return base
	}
	byID := make(map[string]int, len(base))
	for i, m := range base {
		byID[m.ID] = i
	}
	for _, r := range payload.Data {
		idx, ok := byID[strings.ToLower(strings.TrimSpace(r.ID))]
		if !ok {
			continue // Strictly ignore any non-Adverserial model
		}
		if r.Name != "" {
			base[idx].Name = r.Name
		}
		if r.Description != "" {
			base[idx].Description = r.Description
		}
		if r.ContextLength > 0 {
			base[idx].ContextLength = r.ContextLength
		}
		if r.MaxOutputLength > 0 {
			base[idx].MaxOutputLength = r.MaxOutputLength
		}
		if p, err := strconv.ParseFloat(r.Pricing["prompt"], 64); err == nil && p > 0 {
			base[idx].Pricing.PromptPerToken = r.Pricing["prompt"]
			base[idx].Pricing.InputPer1MUSD = p * 1_000_000
		}
		if c, err := strconv.ParseFloat(r.Pricing["completion"], 64); err == nil && c > 0 {
			base[idx].Pricing.CompletionPerToken = r.Pricing["completion"]
			base[idx].Pricing.OutputPer1MUSD = c * 1_000_000
		}
		if cr, err := strconv.ParseFloat(r.Pricing["input_cache_read"], 64); err == nil && cr >= 0 {
			base[idx].Pricing.CacheReadPerToken = r.Pricing["input_cache_read"]
			base[idx].Pricing.CacheReadPer1MUSD = cr * 1_000_000
		}
		// Always enforce text-only modalities.
		base[idx].InputModalities = []string{"text"}
		base[idx].OutputModalities = []string{"text"}
	}
	return base
}

// OpenAIListPayload formats the models for GET /v1/models (OpenAI / harness compatible).
func OpenAIListPayload(models []Model) map[string]any {
	data := make([]map[string]any, 0, len(models))
	for _, m := range models {
		data = append(data, map[string]any{
			"id":                  m.ID,
			"object":              "model",
			"owned_by":            "adverserial",
			"name":                m.Name,
			"description":         m.Description,
			"context_length":      m.ContextLength,
			"max_output_length":   m.MaxOutputLength,
			"input_modalities":    []string{"text"},
			"output_modalities":   []string{"text"},
			"supported_endpoints": m.SupportedEndpoints,
			"supported_features":  m.SupportedFeatures,
			"pricing": map[string]string{
				"prompt":           m.Pricing.PromptPerToken,
				"completion":       m.Pricing.CompletionPerToken,
				"input_cache_read": m.Pricing.CacheReadPerToken,
			},
		})
	}
	return map[string]any{
		"object": "list",
		"data":   data,
	}
}

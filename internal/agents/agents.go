package agents

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
)

type Status struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Binary       string `json:"binary"`
	Installed    bool   `json:"installed"`
	Executable   string `json:"executable,omitempty"`
	Connected    bool   `json:"connected"`
	DefaultModel string `json:"default_model,omitempty"`
	ConfigPath   string `json:"config_path"`
	ConnectedAt  string `json:"connected_at,omitempty"`
	Surface      string `json:"surface"`
}

type journalEntry struct {
	AgentID      string            `json:"agent_id"`
	ConnectedAt  string            `json:"connected_at"`
	DefaultModel string            `json:"default_model"`
	ProxyOrigin  string            `json:"proxy_origin"`
	Backups      map[string]backup `json:"backups"`
}

type backup struct {
	Existed bool   `json:"existed"`
	Content string `json:"content,omitempty"`
}

type Manager struct {
	JournalDir string
}

func NewManager(dataDir string) (*Manager, error) {
	jdir := filepath.Join(dataDir, "journal")
	if err := os.MkdirAll(jdir, 0o700); err != nil {
		return nil, err
	}
	return &Manager{JournalDir: jdir}, nil
}

type agentSpec struct {
	ID          string
	Name        string
	Description string
	Binaries    []string
	Surface     string
	ConfigPath  func(home string) string
}

func specs() []agentSpec {
	return []agentSpec{
		{
			ID:          "claude",
			Name:        "Claude Code",
			Description: "Anthropic CLI coding agent — routes via /v1/messages with 3-model picker & gateway discovery.",
			Binaries:    []string{"claude"},
			Surface:     "Anthropic Messages",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".claude", "settings.json") },
		},
		{
			ID:          "codex",
			Name:        "Codex CLI",
			Description: "OpenAI Codex agent — routes via /v1/responses with custom 3-model catalog JSON.",
			Binaries:    []string{"codex"},
			Surface:     "OpenAI Responses",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".codex", "config.toml") },
		},
		{
			ID:          "opencode",
			Name:        "OpenCode",
			Description: "Terminal coding agent — configures Adverserial provider with CyberGLM, CyberKimi & CyberSeek.",
			Binaries:    []string{"opencode"},
			Surface:     "OpenAI Chat",
			ConfigPath: func(home string) string {
				if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
					return filepath.Join(xdg, "opencode", "opencode.json")
				}
				return filepath.Join(home, ".config", "opencode", "opencode.json")
			},
		},
		{
			ID:          "pi",
			Name:        "Pi Coding Agent",
			Description: "Lightweight terminal coding agent — registers Adverserial Confidential models.json.",
			Binaries:    []string{"pi"},
			Surface:     "OpenAI Chat",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".pi", "agent", "models.json") },
		},
		{
			ID:          "oh-my-pi",
			Name:        "Oh My Pi",
			Description: "Enhanced Pi coding harness — writes ~/.omp/agent/models.yml with all 3 text TEE models.",
			Binaries:    []string{"omp"},
			Surface:     "OpenAI Chat",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".omp", "agent", "models.yml") },
		},
		{
			ID:          "deepseek-harness",
			Name:        "DeepSeek Harness (dsh)",
			Description: "Cordis-based coding harness — writes ~/.dsh/cordis.patch.yml & disables external search.",
			Binaries:    []string{"dsh"},
			Surface:     "OpenAI Chat",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".dsh", "cordis.patch.yml") },
		},
		{
			ID:          "hermes",
			Name:        "Hermes",
			Description: "Autonomous agent runtime — configures ~/.hermes/config.yaml with live model discovery.",
			Binaries:    []string{"hermes"},
			Surface:     "OpenAI Chat",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".hermes", "config.yaml") },
		},
		{
			ID:          "kimi",
			Name:        "Kimi Code",
			Description: "Kimi CLI coding harness — writes managed 3-model block into ~/.kimi-code/config.toml.",
			Binaries:    []string{"kimi"},
			Surface:     "OpenAI Chat",
			ConfigPath:  func(home string) string { return filepath.Join(home, ".kimi-code", "config.toml") },
		},
		{
			ID:          "zcode",
			Name:        "ZCode",
			Description: "Personal AI coding CLI — writes versioned Adverserial provider schema with 3 models.",
			Binaries:    []string{"zcode"},
			Surface:     "OpenAI Chat",
			ConfigPath: func(home string) string {
				return filepath.Join(home, ".config", "ack-tunnel", "zcode", "providers.json")
			},
		},
	}
}

func findExecutable(names []string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
		if runtime.GOOS == "windows" {
			if p, err := exec.LookPath(n + ".cmd"); err == nil {
				return p
			}
			if p, err := exec.LookPath(n + ".exe"); err == nil {
				return p
			}
		}
	}
	// Check common user-local locations on macOS/Linux/Windows.
	home, _ := os.UserHomeDir()
	extraDirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".npm-global", "bin"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
	}
	if runtime.GOOS == "windows" {
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			extraDirs = append(extraDirs, filepath.Join(localApp, "OpenAI", "Codex", "bin"))
		}
		if appData := os.Getenv("APPDATA"); appData != "" {
			extraDirs = append(extraDirs, filepath.Join(appData, "npm"))
		}
	}
	for _, dir := range extraDirs {
		for _, n := range names {
			cands := []string{filepath.Join(dir, n)}
			if runtime.GOOS == "windows" {
				cands = append(cands, filepath.Join(dir, n+".exe"), filepath.Join(dir, n+".cmd"))
			}
			for _, c := range cands {
				if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
					return c
				}
			}
		}
	}
	return ""
}

func (m *Manager) journalPath(id string) string {
	return filepath.Join(m.JournalDir, id+".json")
}

func (m *Manager) loadJournal(id string) (*journalEntry, bool) {
	raw, err := os.ReadFile(m.journalPath(id))
	if err != nil {
		return nil, false
	}
	var j journalEntry
	if json.Unmarshal(raw, &j) != nil {
		return nil, false
	}
	return &j, true
}

// List discovers all 9 coding harnesses on the current OS (macOS, Windows, Linux)
// and reports their installation & connection state.
func (m *Manager) List() []Status {
	home, _ := os.UserHomeDir()
	out := make([]Status, 0, len(specs()))
	for _, s := range specs() {
		exe := findExecutable(s.Binaries)
		st := Status{
			ID:          s.ID,
			Name:        s.Name,
			Description: s.Description,
			Binary:      s.Binaries[0],
			Installed:   exe != "",
			Executable:  exe,
			ConfigPath:  s.ConfigPath(home),
			Surface:     s.Surface,
		}
		if j, ok := m.loadJournal(s.ID); ok {
			st.Connected = true
			st.DefaultModel = j.DefaultModel
			st.ConnectedAt = j.ConnectedAt
		}
		out = append(out, st)
	}
	return out
}

// Connect atomically writes the Adverserial AI 3-model configuration for the
// selected harness and records a reversible backup journal so Disconnect restores
// the user's prior settings cleanly.
func (m *Manager) Connect(agentID, proxyOrigin, localToken, defaultModel string, models []catalog.Model) (Status, error) {
	model, err := catalog.ResolveModel(defaultModel)
	if err != nil {
		model = catalog.CanonicalModels()[0]
	}
	if len(models) == 0 {
		models = catalog.CanonicalModels()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Status{}, err
	}
	var spec *agentSpec
	for _, s := range specs() {
		if s.ID == agentID {
			cp := s
			spec = &cp
			break
		}
	}
	if spec == nil {
		return Status{}, fmt.Errorf("unknown agent %q", agentID)
	}

	proxyOrigin = strings.TrimRight(proxyOrigin, "/")
	apiURL := proxyOrigin + "/v1"

	// Preserve existing backup if already connected (so repeated model updates don't overwrite the user's original pre-connection backup!).
	existingJournal, alreadyConnected := m.loadJournal(agentID)
	backups := map[string]backup{}
	if alreadyConnected {
		backups = existingJournal.Backups
	}
	snapshot := func(path string) {
		if _, saved := backups[path]; saved {
			return
		}
		if raw, rerr := os.ReadFile(path); rerr == nil {
			backups[path] = backup{Existed: true, Content: string(raw)}
		} else {
			backups[path] = backup{Existed: false}
		}
	}
	writeAtomic := func(path string, content []byte) error {
		snapshot(path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		tmp := path + ".ack-tunnel.tmp"
		if err := os.WriteFile(tmp, content, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, path)
	}

	cfgPath := spec.ConfigPath(home)

	switch agentID {
	case "claude":
		doc := map[string]any{}
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			_ = json.Unmarshal(raw, &doc)
		}
		envMap, _ := doc["env"].(map[string]any)
		if envMap == nil {
			envMap = map[string]any{}
		}
		envMap["ANTHROPIC_BASE_URL"] = proxyOrigin
		envMap["ANTHROPIC_AUTH_TOKEN"] = localToken
		envMap["ANTHROPIC_API_KEY"] = ""
		envMap["ANTHROPIC_MODEL"] = model.ID
		envMap["ANTHROPIC_DEFAULT_OPUS_MODEL"] = "adverserial/cyberkimi"
		envMap["ANTHROPIC_DEFAULT_OPUS_MODEL_NAME"] = "CyberKimi"
		envMap["ANTHROPIC_DEFAULT_SONNET_MODEL"] = "adverserial/cyberglm"
		envMap["ANTHROPIC_DEFAULT_SONNET_MODEL_NAME"] = "CyberGLM"
		envMap["ANTHROPIC_DEFAULT_HAIKU_MODEL"] = "adverserial/cyberglm"
		envMap["ANTHROPIC_DEFAULT_HAIKU_MODEL_NAME"] = "CyberGLM"
		envMap["ANTHROPIC_DEFAULT_FABLE_MODEL"] = "adverserial/cyberkimi"
		envMap["ANTHROPIC_DEFAULT_FABLE_MODEL_NAME"] = "CyberKimi"
		envMap["ANTHROPIC_SMALL_FAST_MODEL"] = "adverserial/cyberglm"
		envMap["CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY"] = "1"
		envMap["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
		envMap["CLAUDE_CODE_AUTO_MODE_SERVER"] = "0"
		envMap["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = "1048576"
		envMap["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = "65536"
		opts := make([]map[string]any, 0, len(models))
		for _, entry := range models {
			opts = append(opts, map[string]any{
				"model":       entry.ID,
				"label":       entry.Name,
				"description": entry.Description,
			})
		}
		doc["model"] = model.ID
		doc["env"] = envMap
		doc["modelPicker"] = map[string]any{
			"replaceBuiltInOptions": true,
			"options":               opts,
		}
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomic(cfgPath, append(out, '\n')); err != nil {
			return Status{}, err
		}

	case "codex":
		catalogPath := filepath.Join(filepath.Dir(cfgPath), "adverserial-models.json")
		codexModels := make([]map[string]any, 0, len(models))
		for i, entry := range models {
			codexModels = append(codexModels, map[string]any{
				"slug":                             entry.ID,
				"display_name":                     entry.Name,
				"description":                      entry.Description,
				"visibility":                       "list",
				"supported_in_api":                 true,
				"priority":                         i + 1,
				"context_window":                   entry.ContextLength,
				"max_context_window":               entry.ContextLength,
				"input_modalities":                 []string{"text"},
				"default_reasoning_summary":        "auto",
				"supports_search_tool":             true,
				"apply_patch_tool_type":            "freeform",
				"shell_type":                       "unified_exec",
				"web_search_tool_type":             "text",
				"use_responses_lite":               false,
				"supports_experimental_context":    false,
				"supports_reasoning_effort_updates": false,
				"additional_speed_tiers":           []any{},
				"service_tiers":                    []any{},
			})
		}
		catJSON, _ := json.MarshalIndent(map[string]any{"models": codexModels}, "", "  ")
		if err := writeAtomic(catalogPath, append(catJSON, '\n')); err != nil {
			return Status{}, err
		}
		block := fmt.Sprintf(
			"# BEGIN ACK TUNNEL (managed by Adverserial AI)\nmodel = %q\nmodel_provider = \"ack_tunnel\"\nmodel_catalog_json = %q\n\n[model_providers.ack_tunnel]\nname = \"ACK Tunnel (Adverserial AI)\"\nbase_url = %q\nexperimental_bearer_token = %q\nwire_api = \"responses\"\nrequires_openai_auth = false\nsupports_websockets = false\n# END ACK TUNNEL\n",
			model.ID, catalogPath, apiURL, localToken,
		)
		merged := replaceManagedBlock(readText(cfgPath), "# BEGIN ACK TUNNEL (managed by Adverserial AI)", "# END ACK TUNNEL", block)
		if err := writeAtomic(cfgPath, []byte(merged)); err != nil {
			return Status{}, err
		}

	case "opencode":
		doc := map[string]any{"$schema": "https://opencode.ai/config.json"}
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			_ = json.Unmarshal(raw, &doc)
		}
		providers, _ := doc["provider"].(map[string]any)
		if providers == nil {
			providers = map[string]any{}
		}
		modelMap := map[string]any{}
		for _, entry := range models {
			modelMap[entry.ID] = map[string]any{
				"name":       entry.Name + " — verified TEE",
				"tool_call":  true,
				"modalities": map[string]any{"input": []string{"text"}, "output": []string{"text"}},
				"limit":      map[string]any{"context": entry.ContextLength, "output": entry.MaxOutputLength},
				"cost": map[string]any{
					"input":      entry.Pricing.InputPer1MUSD,
					"output":     entry.Pricing.OutputPer1MUSD,
					"cache_read": entry.Pricing.CacheReadPer1MUSD,
				},
			}
		}
		providers["adverserial"] = map[string]any{
			"npm":  "@ai-sdk/openai-compatible",
			"name": "Adverserial AI (ACK Tunnel)",
			"options": map[string]any{
				"baseURL": apiURL,
				"apiKey":  localToken,
			},
			"models": modelMap,
		}
		doc["provider"] = providers
		doc["model"] = "adverserial/" + model.ID
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomic(cfgPath, append(out, '\n')); err != nil {
			return Status{}, err
		}

	case "pi":
		doc := map[string]any{}
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			_ = json.Unmarshal(raw, &doc)
		}
		providers, _ := doc["providers"].(map[string]any)
		if providers == nil {
			providers = map[string]any{}
		}
		rows := make([]map[string]any, 0, len(models))
		for _, entry := range models {
			rows = append(rows, map[string]any{
				"id":            entry.ID,
				"name":          entry.Name + " — verified TEE",
				"reasoning":     true,
				"input":         []string{"text"},
				"contextWindow": entry.ContextLength,
				"maxTokens":     entry.MaxOutputLength,
				"cost": map[string]any{
					"input":      entry.Pricing.InputPer1MUSD,
					"output":     entry.Pricing.OutputPer1MUSD,
					"cacheRead":  entry.Pricing.CacheReadPer1MUSD,
					"cacheWrite": 0,
				},
			})
		}
		providers["adverserial-confidential"] = map[string]any{
			"baseUrl": apiURL,
			"api":     "openai-completions",
			"apiKey":  localToken,
			"models":  rows,
		}
		doc["providers"] = providers
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomic(cfgPath, append(out, '\n')); err != nil {
			return Status{}, err
		}

	case "oh-my-pi":
		var b strings.Builder
		b.WriteString("# Managed by ACK Tunnel (Adverserial AI)\nproviders:\n  adverserial-confidential:\n")
		b.WriteString(fmt.Sprintf("    baseUrl: %s\n    api: openai-completions\n    apiKey: %s\n    models:\n", apiURL, localToken))
		for _, entry := range models {
			b.WriteString(fmt.Sprintf(
				"      - id: %s\n        name: %s — verified TEE\n        reasoning: true\n        input: [text]\n        contextWindow: %d\n        maxTokens: %d\n        cost:\n          input: %.3f\n          output: %.3f\n          cacheRead: %.4f\n          cacheWrite: 0\n",
				entry.ID, entry.Name, entry.ContextLength, entry.MaxOutputLength,
				entry.Pricing.InputPer1MUSD, entry.Pricing.OutputPer1MUSD, entry.Pricing.CacheReadPer1MUSD,
			))
		}
		if err := writeAtomic(cfgPath, []byte(b.String())); err != nil {
			return Status{}, err
		}

	case "deepseek-harness":
		var b strings.Builder
		b.WriteString("# Managed by ACK Tunnel (Adverserial AI)\n")
		b.WriteString(fmt.Sprintf("- id: agent-default-model\n  config:\n    provider: adverserial-confidential\n    model: %s\n", model.ID))
		b.WriteString(fmt.Sprintf("- id: acp\n  config:\n    provider: adverserial-confidential\n    model: %s\n", model.ID))
		b.WriteString("- id: web-search-deepseek\n  disabled: true\n")
		b.WriteString(fmt.Sprintf("- id: llm-pi-ai\n  config:\n    providers:\n      adverserial-confidential:\n        displayName: Adverserial AI (ACK Tunnel)\n        api: openai-completions\n        baseURL: %s\n        apiKey: %s\n        compat:\n          supportsDeveloperRole: false\n          maxTokensField: max_tokens\n        models:\n", apiURL, localToken))
		for _, entry := range models {
			b.WriteString(fmt.Sprintf("          - id: %s\n            name: %s — verified TEE\n            input: [text]\n            contextWindow: %d\n", entry.ID, entry.Name, entry.ContextLength))
		}
		if err := writeAtomic(cfgPath, []byte(b.String())); err != nil {
			return Status{}, err
		}

	case "hermes":
		var b strings.Builder
		b.WriteString("# Managed by ACK Tunnel (Adverserial AI)\n")
		b.WriteString(fmt.Sprintf("model:\n  default: %s\n  provider: custom:adverserial-confidential\nproviders:\n  adverserial-confidential:\n    name: Adverserial AI (ACK Tunnel)\n    base_url: %s\n    api_key: %s\n    api_mode: chat_completions\n    discover_models: true\n    default_model: %s\n    context_length: 1048576\n    models:\n", model.ID, apiURL, localToken, model.ID))
		for _, entry := range models {
			b.WriteString(fmt.Sprintf("      %s:\n        context_length: %d\n        supports_vision: false\n", entry.ID, entry.ContextLength))
		}
		if err := writeAtomic(cfgPath, []byte(b.String())); err != nil {
			return Status{}, err
		}

	case "kimi":
		var b strings.Builder
		b.WriteString("# BEGIN ACK TUNNEL (managed by Adverserial AI)\n")
		b.WriteString(fmt.Sprintf("default_model = %q\n\n[providers.adverserial_confidential]\ntype = \"openai\"\nbase_url = %q\napi_key = %q\n", model.KimiAlias, apiURL, localToken))
		for _, entry := range models {
			b.WriteString(fmt.Sprintf("\n[models.%s]\nprovider = \"adverserial_confidential\"\nmodel = %q\nmax_context_size = %d\ncapabilities = [\"thinking\", \"always_thinking\", \"tool_use\"]\ndisplay_name = %q\n", entry.KimiAlias, entry.ID, entry.ContextLength, entry.Name+" — verified TEE"))
		}
		b.WriteString("# END ACK TUNNEL\n")
		merged := replaceManagedBlock(readText(cfgPath), "# BEGIN ACK TUNNEL (managed by Adverserial AI)", "# END ACK TUNNEL", b.String())
		if err := writeAtomic(cfgPath, []byte(merged)); err != nil {
			return Status{}, err
		}

	case "zcode":
		ids := make([]string, 0, len(models))
		rules := make([]map[string]any, 0, len(models))
		for _, entry := range models {
			ids = append(ids, entry.ID)
			rules = append(rules, map[string]any{
				"providerId": "adverserial-confidential",
				"modelId":    entry.ID,
				"config":     map[string]any{"properties": map[string]any{"contextWindow": entry.ContextLength}},
			})
		}
		doc := map[string]any{
			"schemaVersion": 1,
			"config": map[string]any{
				"providerOrder": []string{"adverserial-confidential"},
				"providerConfigRules": map[string]any{
					"providerRules": []map[string]any{{
						"providerId":   "adverserial-confidential",
						"providerName": "Adverserial AI (ACK Tunnel)",
						"config": map[string]any{
							"group":            "standard-personal",
							"access":           map[string]any{"type": "api-key", "apiKey": localToken},
							"api":              map[string]any{"type": "openai-chat-completions", "baseUrl": apiURL},
							"personalModelIds": ids,
							"modelOrder":       ids,
						},
					}},
				},
				"modelConfigRules": map[string]any{
					"providerModelRules":       rules,
					"manualProviderModelRules": []any{},
				},
				"defaultModelSelection": map[string]any{
					"providerId": "adverserial-confidential",
					"modelId":    model.ID,
				},
			},
		}
		out, _ := json.MarshalIndent(doc, "", "  ")
		if err := writeAtomic(cfgPath, append(out, '\n')); err != nil {
			return Status{}, err
		}
	}

	j := journalEntry{
		AgentID:      agentID,
		ConnectedAt:  time.Now().UTC().Format(time.RFC3339),
		DefaultModel: model.ID,
		ProxyOrigin:  proxyOrigin,
		Backups:      backups,
	}
	jBytes, _ := json.MarshalIndent(j, "", "  ")
	if err := os.WriteFile(m.journalPath(agentID), append(jBytes, '\n'), 0o600); err != nil {
		return Status{}, err
	}
	for _, st := range m.List() {
		if st.ID == agentID {
			return st, nil
		}
	}
	return Status{}, errors.New("agent state not found after connect")
}

// Disconnect restores every file modified by Connect from the reversible journal.
func (m *Manager) Disconnect(agentID string) (Status, error) {
	j, ok := m.loadJournal(agentID)
	if !ok {
		return Status{}, fmt.Errorf("agent %q is not connected", agentID)
	}
	for path, b := range j.Backups {
		if b.Existed {
			_ = os.MkdirAll(filepath.Dir(path), 0o700)
			_ = os.WriteFile(path, []byte(b.Content), 0o600)
		} else {
			_ = os.Remove(path)
		}
	}
	_ = os.Remove(m.journalPath(agentID))
	for _, st := range m.List() {
		if st.ID == agentID {
			return st, nil
		}
	}
	return Status{}, fmt.Errorf("unknown agent %q", agentID)
}

func readText(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(raw)
}

func replaceManagedBlock(existing, beginMarker, endMarker, replacement string) string {
	if s := strings.Index(existing, beginMarker); s >= 0 {
		if e := strings.Index(existing[s:], endMarker); e >= 0 {
			endIdx := s + e + len(endMarker)
			if endIdx < len(existing) && existing[endIdx] == '\n' {
				endIdx++
			}
			existing = strings.TrimRight(existing[:s]+existing[endIdx:], "\n")
		}
	}
	existing = strings.TrimRight(existing, "\n")
	if existing == "" {
		return replacement
	}
	return existing + "\n\n" + replacement
}

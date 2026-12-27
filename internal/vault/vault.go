package vault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultBillingURL = "https://billing.adverserial.ai"
	DefaultAPIBase    = "https://api.adverserial.ai/v1"
)

type Config struct {
	ListenHost      string `json:"listen_host"`
	ListenPort      int    `json:"listen_port"`
	UIPort          int    `json:"ui_port"`
	DefaultModel    string `json:"default_model"`
	APIBaseURL      string `json:"api_base_url"`
	BillingURL      string `json:"billing_url"`
	PolicyURL       string `json:"policy_url"`
	WatchdogURL     string `json:"watchdog_url"`
	AutoStartTunnel bool   `json:"auto_start_tunnel"`
	EncryptedAPIKey string `json:"encrypted_api_key,omitempty"`
	KeyMask         string `json:"key_mask,omitempty"`
	KeyVerifiedAt   string `json:"key_verified_at,omitempty"`
	LocalToken      string `json:"local_token,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		ListenHost:      "127.0.0.1",
		ListenPort:      8787,
		UIPort:          8788,
		DefaultModel:    "adverserial/cyberglm",
		APIBaseURL:      DefaultAPIBase,
		BillingURL:      DefaultBillingURL,
		PolicyURL:       "https://verify.adverserial.ai/policies/production.json",
		WatchdogURL:     "https://verify.adverserial.ai/audit/latest.json",
		AutoStartTunnel: true,
	}
}

// DataDir returns the OS-appropriate private configuration directory for ACK Tunnel
// across macOS, Windows, and Linux.
func DataDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("ACK_TUNNEL_HOME")); custom != "" {
		return custom, nil
	}
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("cannot resolve user config directory: %w", herr)
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "ack-tunnel"), nil
}

type Store struct {
	Dir string
}

func Open(dir string) (*Store, error) {
	if dir == "" {
		var err error
		dir, err = DataDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) configPath() string { return filepath.Join(s.Dir, "config.json") }
func (s *Store) keyPath() string    { return filepath.Join(s.Dir, ".vault.key") }

func (s *Store) ensureVaultKey() ([]byte, error) {
	raw, err := os.ReadFile(s.keyPath())
	if err == nil && len(raw) >= 32 {
		decoded, derr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if derr == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString(key)
	if err := os.WriteFile(s.keyPath(), []byte(enc+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *Store) Load() (Config, error) {
	cfg := DefaultConfig()
	raw, err := os.ReadFile(s.configPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg.LocalToken = generateLocalToken()
			_ = s.Save(cfg)
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DefaultConfig(), err
	}
	if cfg.ListenHost == "" {
		cfg.ListenHost = "127.0.0.1"
	}
	if cfg.ListenPort <= 0 {
		cfg.ListenPort = 8787
	}
	if cfg.UIPort <= 0 {
		cfg.UIPort = 8788
	}
	if cfg.DefaultModel == "" {
		cfg.DefaultModel = "adverserial/cyberglm"
	}
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = DefaultAPIBase
	}
	if cfg.BillingURL == "" {
		cfg.BillingURL = DefaultBillingURL
	}
	if cfg.PolicyURL == "" {
		cfg.PolicyURL = "https://verify.adverserial.ai/policies/production.json"
	}
	if cfg.WatchdogURL == "" {
		cfg.WatchdogURL = "https://verify.adverserial.ai/audit/latest.json"
	}
	if cfg.LocalToken == "" {
		cfg.LocalToken = generateLocalToken()
		_ = s.Save(cfg)
	}
	return cfg, nil
}

func (s *Store) Save(cfg Config) error {
	if cfg.LocalToken == "" {
		cfg.LocalToken = generateLocalToken()
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.configPath() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.configPath())
}

func (s *Store) SaveAPIKey(apiKey string, verifiedAt string) (Config, error) {
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return Config{}, errors.New("API key must not be empty")
	}
	cfg, err := s.Load()
	if err != nil {
		return Config{}, err
	}
	key, err := s.ensureVaultKey()
	if err != nil {
		return Config{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Config{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Config{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Config{}, err
	}
	ct := gcm.Seal(nonce, nonce, []byte(apiKey), []byte("ack-tunnel-api-key-v1"))
	cfg.EncryptedAPIKey = base64.RawURLEncoding.EncodeToString(ct)
	cfg.KeyMask = MaskKey(apiKey)
	if verifiedAt != "" {
		cfg.KeyVerifiedAt = verifiedAt
	}
	if err := s.Save(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (s *Store) LoadAPIKey() (string, error) {
	if envKey := strings.TrimSpace(os.Getenv("ADVERSERIAL_API_KEY")); envKey != "" {
		return envKey, nil
	}
	cfg, err := s.Load()
	if err != nil {
		return "", err
	}
	if cfg.EncryptedAPIKey == "" {
		return "", nil
	}
	key, err := s.ensureVaultKey()
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(cfg.EncryptedAPIKey)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("corrupted encrypted API key")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte("ack-tunnel-api-key-v1"))
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

func (s *Store) ClearAPIKey() (Config, error) {
	cfg, err := s.Load()
	if err != nil {
		return Config{}, err
	}
	cfg.EncryptedAPIKey = ""
	cfg.KeyMask = ""
	cfg.KeyVerifiedAt = ""
	if err := s.Save(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func MaskKey(key string) string {
	k := strings.TrimSpace(key)
	if len(k) <= 8 {
		return "••••••••"
	}
	return k[:4] + "••••••••" + k[len(k)-4:]
}

func generateLocalToken() string {
	b := make([]byte, 24)
	_, _ = io.ReadFull(rand.Reader, b)
	return "ackt_" + base64.RawURLEncoding.EncodeToString(b)
}

// ValidationResult reports the outcome of verifying an Adverserial AI API key
// directly against billing.adverserial.ai.
type ValidationResult struct {
	Valid             bool   `json:"valid"`
	Message           string `json:"message"`
	MaxOutputTokens   int    `json:"max_output_tokens,omitempty"`
	BillingURL        string `json:"billing_url"`
	VerifiedAt        string `json:"verified_at,omitempty"`
	KeyMask           string `json:"key_mask"`
}

// ValidateAPIKey proves the user's Adverserial AI API key is recognized and active
// by requesting a minimal bounded entitlement from billing.adverserial.ai (and
// immediately releasing the reservation if one is minted).
func ValidateAPIKey(ctx context.Context, billingURL, apiKey, spkiSHA256 string) ValidationResult {
	apiKey = strings.TrimSpace(apiKey)
	res := ValidationResult{
		BillingURL: billingURL,
		KeyMask:    MaskKey(apiKey),
	}
	if apiKey == "" {
		res.Message = "Enter your Adverserial AI API key."
		return res
	}
	if spkiSHA256 == "" {
		// Deterministic placeholder when validating before first attestation check.
		sum := sha256.Sum256([]byte("ack-tunnel-key-check"))
		spkiSHA256 = "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
	}
	body, _ := json.Marshal(map[string]any{
		"model":                "adverserial/cyberglm",
		"max_input_tokens":     64,
		"max_output_tokens":    64,
		"endpoint_spki_sha256": spkiSHA256,
	})
	client := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	endpoint := strings.TrimRight(billingURL, "/") + "/cc/entitlements"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		res.Message = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		res.Message = fmt.Sprintf("Could not reach billing service: %v", err)
		return res
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		var grant struct {
			Entitlement     string `json:"entitlement"`
			MaxOutputTokens int    `json:"max_output_tokens"`
			ReservationID   string `json:"reservation_id"`
		}
		_ = json.Unmarshal(raw, &grant)
		// Best-effort release so key verification never holds a reservation.
		if grant.Entitlement != "" {
			go releaseReservation(billingURL, apiKey, grant.Entitlement)
		}
		res.Valid = true
		res.MaxOutputTokens = grant.MaxOutputTokens
		res.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
		res.Message = "Adverserial AI API key verified and active."
		return res
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		res.Message = "Invalid or revoked Adverserial AI API key."
		return res
	}
	if resp.StatusCode == http.StatusPaymentRequired {
		res.Message = "API key recognized, but account balance is depleted — top up at billing.adverserial.ai."
		return res
	}
	res.Message = fmt.Sprintf("Billing verification returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	return res
}

func releaseReservation(billingURL, apiKey, entitlement string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"entitlement": entitlement})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(billingURL, "/")+"/cc/entitlements/release", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

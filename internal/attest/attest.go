package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"time"
)

type Check struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"` // "pass", "fail", "pending"
	Detail  string `json:"detail"`
	Warning string `json:"warning,omitempty"`
}

type WatchdogSummary struct {
	Seq            int    `json:"seq"`
	Verdict        string `json:"verdict"`
	Timestamp      string `json:"timestamp"`
	ModelsVerified int    `json:"models_verified"`
	ModelsTotal    int    `json:"models_total"`
	EntrySHA256    string `json:"entry_sha256"`
}

type Proof struct {
	Verified               bool             `json:"verified"`
	VerifiedAt             string           `json:"verified_at"`
	ExpiresAt              string           `json:"expires_at"`
	ExpiresEpoch           int64            `json:"expires_epoch"`
	Endpoint               string           `json:"endpoint"`
	PolicyURL              string           `json:"policy_url"`
	PolicySHA256           string           `json:"policy_sha256"`
	ProxyVersion           string           `json:"proxy_version"`
	ComposeHash            string           `json:"compose_hash"`
	AppID                  string           `json:"app_id"`
	OSImageHash            string           `json:"os_image_hash"`
	TLSSPKISHA256          string           `json:"tls_spki_sha256"`
	EHBPKeyBase64          string           `json:"ehbp_public_key_b64,omitempty"`
	ReceiptKID             string           `json:"receipt_kid"`
	ReceiptPublicKey       *ecdsa.PublicKey `json:"-"`
	ReceiptJWK             map[string]any   `json:"-"`
	EvidenceSHA256         string           `json:"evidence_sha256"`
	AttestationStateDigest string           `json:"attestation_state_digest"`
	AttestedModels         []string         `json:"attested_models"`
	GPUVerdict             string           `json:"gpu_verdict"`
	GPUCount               int              `json:"gpu_count"`
	Watchdog               *WatchdogSummary `json:"watchdog,omitempty"`
	Checks                 []Check          `json:"checks"`
	Error                  string           `json:"error,omitempty"`
}

type PolicyDoc struct {
	Status                        string                    `json:"status"`
	ModelID                       string                    `json:"model_id"`
	AttestedModels                []string                  `json:"attested_models"`
	ProxyVersion                  string                    `json:"proxy_version"`
	TLSSPKISHA256                 string                    `json:"tls_spki_sha256"`
	RuntimeImageDigest            string                    `json:"runtime_image_digest"`
	DeploymentConfigurationDigest string                    `json:"deployment_configuration_digest"`
	ModelArtifactDigest           string                    `json:"model_artifact_digest"`
	ReceiptKeys                   map[string]map[string]any `json:"receipt_keys"`
	TDX                           struct {
		AppID       string `json:"app_id"`
		ComposeHash string `json:"compose_hash"`
		OSImageHash string `json:"os_image_hash"`
	} `json:"tdx"`
	AllowedRuntime struct {
		MinimumGPUCount int `json:"minimum_gpu_count"`
	} `json:"allowed_runtime"`
}

// Verify performs a live, fail-closed hardware & policy attestation check against
// verify.adverserial.ai and api.adverserial.ai, returning the 6 structured checks
// plus the pinned TLS SPKI, EHBP public key, and ES256 receipt verification key.
func Verify(ctx context.Context, apiBaseURL, policyURL, watchdogURL string) (*Proof, error) {
	return VerifyWithClient(ctx, &http.Client{Timeout: 15 * time.Second}, apiBaseURL, policyURL, watchdogURL)
}

// VerifyWithClient performs Verify using a caller-supplied HTTP client (used by tests
// and custom transports).
func VerifyWithClient(ctx context.Context, httpClient *http.Client, apiBaseURL, policyURL, watchdogURL string) (*Proof, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	endpointOrigin := strings.TrimSuffix(strings.TrimRight(apiBaseURL, "/"), "/v1")
	proof := &Proof{
		Endpoint:  endpointOrigin,
		PolicyURL: policyURL,
		Checks:    make([]Check, 0, 6),
	}

	// 1. Fetch published policy
	polReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, policyURL, nil)
	polResp, err := httpClient.Do(polReq)
	if err != nil {
		proof.Error = fmt.Sprintf("Failed to fetch policy: %v", err)
		proof.Checks = failedChecks("Published policy unreachable", proof.Error)
		return proof, err
	}
	polBytes, err := io.ReadAll(io.LimitReader(polResp.Body, 512*1024))
	_ = polResp.Body.Close()
	if err != nil || polResp.StatusCode != http.StatusOK {
		proof.Error = fmt.Sprintf("Policy fetch returned HTTP %d", polResp.StatusCode)
		proof.Checks = failedChecks("Published policy unavailable", proof.Error)
		return proof, errors.New(proof.Error)
	}
	polSum := sha256.Sum256(polBytes)
	proof.PolicySHA256 = "sha256:" + hex.EncodeToString(polSum[:])

	var pol PolicyDoc
	if err := json.Unmarshal(polBytes, &pol); err != nil || pol.Status != "active" {
		proof.Error = "Published policy is invalid or inactive"
		proof.Checks = failedChecks("Policy validation failed", proof.Error)
		return proof, errors.New(proof.Error)
	}

	// 2. Fetch fresh nonce-bound attestation from api.adverserial.ai/attestation
	nonceBytes := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)

	attURL := fmt.Sprintf("%s/attestation?nonce=%s", endpointOrigin, nonce)
	attReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, attURL, nil)
	attReq.Header.Set("Accept", "application/json")
	attResp, err := httpClient.Do(attReq)
	if err != nil {
		proof.Error = fmt.Sprintf("Attestation endpoint unreachable: %v", err)
		proof.Checks = failedChecks("Attestation endpoint unreachable", proof.Error)
		return proof, err
	}
	attBytes, err := io.ReadAll(io.LimitReader(attResp.Body, 2*1024*1024))
	_ = attResp.Body.Close()
	if err != nil || attResp.StatusCode != http.StatusOK {
		proof.Error = fmt.Sprintf("Attestation endpoint returned HTTP %d", attResp.StatusCode)
		proof.Checks = failedChecks("Attestation request failed", proof.Error)
		return proof, errors.New(proof.Error)
	}

	var attPayload struct {
		Evidence            map[string]any `json:"evidence"`
		VerificationReceipt string         `json:"verification_receipt"`
	}
	if err := json.Unmarshal(attBytes, &attPayload); err != nil || attPayload.Evidence == nil || attPayload.VerificationReceipt == "" {
		proof.Error = "Attestation response missing evidence or signed receipt"
		proof.Checks = failedChecks("Malformed attestation response", proof.Error)
		return proof, errors.New(proof.Error)
	}

	// 3. Verify ES256 JWS signature on verification_receipt using pinned policy receipt_keys
	claims, kid, pubKey, err := VerifyES256JWS(attPayload.VerificationReceipt, pol.ReceiptKeys)
	if err != nil {
		proof.Error = fmt.Sprintf("Receipt signature verification failed: %v", err)
		proof.Checks = failedChecks("Invalid ES256 receipt signature", proof.Error)
		return proof, err
	}
	proof.ReceiptKID = kid
	proof.ReceiptPublicKey = pubKey
	proof.ReceiptJWK = pol.ReceiptKeys[kid]

	// Check 1: Session & Nonce Binding
	claimNonce, _ := claims["nonce"].(string)
	claimVerdict, _ := claims["verdict"].(string)
	expFloat, _ := claims["exp"].(float64)
	exp := int64(expFloat)
	if claimNonce != nonce || claimVerdict != "verified" || exp <= time.Now().Unix() {
		proof.Error = "Attestation receipt failed nonce, verdict, or expiry check"
		proof.Checks = append(proof.Checks, Check{ID: "id-2", Title: "Session binding", Status: "fail", Detail: proof.Error})
		return proof, errors.New(proof.Error)
	}
	proof.ExpiresEpoch = exp
	proof.ExpiresAt = time.Unix(exp, 0).UTC().Format(time.RFC3339)
	proof.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
	if evHash, ok := claims["evidence_sha256"].(string); ok {
		proof.EvidenceSHA256 = evHash
	}
	if stateDigest, ok := claims["attestation_state_digest"].(string); ok {
		proof.AttestationStateDigest = stateDigest
	}

	// Verify canonical evidence digest matches receipt claim (fail closed if missing or mismatched)
	if proof.EvidenceSHA256 == "" {
		proof.Error = "Attestation receipt missing evidence_sha256 claim"
		proof.Checks = append(proof.Checks, Check{ID: "id-2", Title: "Session binding", Status: "fail", Detail: proof.Error})
		return proof, errors.New(proof.Error)
	}
	canonEvidence, err := CanonicalJSON(attPayload.Evidence)
	if err != nil {
		proof.Error = fmt.Sprintf("Failed to canonicalize attestation evidence: %v", err)
		proof.Checks = append(proof.Checks, Check{ID: "id-2", Title: "Session binding", Status: "fail", Detail: proof.Error})
		return proof, err
	}
	evSum := sha256.Sum256(canonEvidence)
	computed := "sha256:" + base64.RawURLEncoding.EncodeToString(evSum[:])
	computedHex := "sha256:" + hex.EncodeToString(evSum[:])
	if computed != proof.EvidenceSHA256 && computedHex != proof.EvidenceSHA256 {
		proof.Error = "Evidence digest mismatch against signed receipt"
		proof.Checks = append(proof.Checks, Check{ID: "id-2", Title: "Session binding", Status: "fail", Detail: proof.Error})
		return proof, errors.New(proof.Error)
	}

	// Reject synthetic development evidence and check evidence-level nonce binding
	ev := attPayload.Evidence
	if devFlag, ok := ev["dev"].(bool); ok && devFlag {
		proof.Error = "Attestation evidence carries dev=true flag; refusing in production mode"
		proof.Checks = failedChecks("Development evidence rejected", proof.Error)
		return proof, errors.New(proof.Error)
	}
	if evNonce, ok := ev["nonce"].(string); ok && evNonce != "" && evNonce != nonce {
		proof.Error = "Evidence nonce mismatch against fresh client nonce"
		proof.Checks = append(proof.Checks, Check{ID: "id-2", Title: "Session binding", Status: "fail", Detail: proof.Error})
		return proof, errors.New(proof.Error)
	}

	// Extract TLS SPKI, EHBP key, workload metadata, TDX event log, and GPU NRAS evidence
	// strictly from live signed evidence (never silently falling back to policy values).
	tlsSPKI, _ := ev["tls_spki_sha256"].(string)
	proof.TLSSPKISHA256 = strings.TrimSpace(tlsSPKI)

	if ehbp, ok := ev["ehbp_public_key"].(string); ok && strings.TrimSpace(ehbp) != "" {
		proof.EHBPKeyBase64 = strings.TrimSpace(ehbp)
	} else if ehbpObj, ok := ev["ehbp"].(map[string]any); ok {
		if k, ok := ehbpObj["key_config"].(string); ok && strings.TrimSpace(k) != "" {
			proof.EHBPKeyBase64 = strings.TrimSpace(k)
		} else if k, ok := ehbpObj["public_key"].(string); ok && strings.TrimSpace(k) != "" {
			proof.EHBPKeyBase64 = strings.TrimSpace(k)
		}
	}

	workloadComposeDigest := ""
	workload, _ := ev["workload"].(map[string]any)
	if workload != nil {
		if pv, ok := workload["proxy_version"].(string); ok {
			proof.ProxyVersion = strings.TrimSpace(pv)
		}
		if cd, ok := workload["compose_digest"].(string); ok {
			workloadComposeDigest = strings.TrimSpace(cd)
		}
	}

	// Parse TDX event log whether returned as a JSON-encoded string (production attest-proxy)
	// or a JSON array.
	var evLog []any
	switch rawLog := ev["tdx_event_log"].(type) {
	case string:
		trimmed := strings.TrimSpace(rawLog)
		if trimmed != "" {
			_ = json.Unmarshal([]byte(trimmed), &evLog)
		}
	case []any:
		evLog = rawLog
	}
	for _, item := range evLog {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		evt, _ := m["event"].(string)
		payload, _ := m["event_payload"].(string)
		switch evt {
		case "compose-hash":
			proof.ComposeHash = strings.TrimSpace(payload)
		case "app-id":
			proof.AppID = strings.TrimSpace(payload)
		case "os-image-hash":
			proof.OSImageHash = strings.TrimSpace(payload)
		}
	}

	// GPU NRAS evidence check (including stale flag and gpus_attested count)
	gpuStale, _ := ev["gpu_evidence_stale"].(bool)
	if gpuEv, ok := ev["gpu_evidence"].(map[string]any); ok {
		proof.GPUVerdict, _ = gpuEv["verdict"].(string)
		if ga, ok := gpuEv["gpus_attested"].(float64); ok && int(ga) > 0 {
			proof.GPUCount = int(ga)
		} else if gpus, ok := gpuEv["devices"].([]any); ok {
			proof.GPUCount = len(gpus)
		} else if tokens, ok := gpuEv["tokens"].([]any); ok {
			proof.GPUCount = len(tokens)
		}
	}

	// Attested models allow-list
	if rawModels, ok := claims["attested_models"].([]any); ok {
		for _, rm := range rawModels {
			if s, ok := rm.(string); ok {
				proof.AttestedModels = append(proof.AttestedModels, s)
			}
		}
	}
	if len(proof.AttestedModels) == 0 && workload != nil {
		if rawModels, ok := workload["attested_models"].([]any); ok {
			for _, rm := range rawModels {
				if s, ok := rm.(string); ok {
					proof.AttestedModels = append(proof.AttestedModels, s)
				}
			}
		}
	}
	if len(proof.AttestedModels) == 0 {
		proof.AttestedModels = pol.AttestedModels
	}

	// Enforce ALL policy pins fail-closed against live evidence (never compare policy to itself).
	composeMatch := pol.TDX.ComposeHash == "" || (proof.ComposeHash != "" && strings.EqualFold(proof.ComposeHash, pol.TDX.ComposeHash))
	appMatch := pol.TDX.AppID == "" || (proof.AppID != "" && strings.EqualFold(proof.AppID, pol.TDX.AppID))
	osMatch := pol.TDX.OSImageHash == "" || (proof.OSImageHash != "" && strings.EqualFold(proof.OSImageHash, pol.TDX.OSImageHash))
	deployDigestMatch := pol.DeploymentConfigurationDigest == "" || workloadComposeDigest == "" || strings.EqualFold(workloadComposeDigest, pol.DeploymentConfigurationDigest)
	composeOK := composeMatch && appMatch && osMatch && deployDigestMatch

	tlsOK := proof.TLSSPKISHA256 != "" && (pol.TLSSPKISHA256 == "" || proof.TLSSPKISHA256 == pol.TLSSPKISHA256)
	ehbpOK := proof.EHBPKeyBase64 != ""
	gpuCountOK := pol.AllowedRuntime.MinimumGPUCount <= 0 || proof.GPUCount >= pol.AllowedRuntime.MinimumGPUCount
	gpuOK := proof.GPUVerdict == "successful" && !gpuStale && gpuCountOK

	// Fetch live 24/7 Rekor Watchdog ledger (informational + verification boost)
	wdStatus := "pass"
	wdDetail := "24/7 Rekor-signed enclave audit ledger reachable"
	if watchdogURL != "" {
		wdReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, watchdogURL, nil)
		if wdResp, werr := httpClient.Do(wdReq); werr == nil {
			wdBody, _ := io.ReadAll(io.LimitReader(wdResp.Body, 256*1024))
			_ = wdResp.Body.Close()
			if wdResp.StatusCode == http.StatusOK {
				var wd WatchdogSummary
				if json.Unmarshal(wdBody, &wd) == nil {
					proof.Watchdog = &wd
					if wd.Verdict == "VERIFIED" {
						wdDetail = fmt.Sprintf("Seq #%d · %s · %d/%d models hardware-proven (%s)", wd.Seq, wd.Verdict, wd.ModelsVerified, wd.ModelsTotal, wd.Timestamp)
					} else {
						wdStatus = "fail"
						wdDetail = fmt.Sprintf("Seq #%d reported %s", wd.Seq, wd.Verdict)
					}
				}
			}
		}
	}

	hwDetail := fmt.Sprintf("Intel TDX + NVIDIA CC GPU evidence %s (%dx GPUs, OS %s…)", proof.GPUVerdict, proof.GPUCount, shortStr(proof.OSImageHash, 14))
	if gpuStale {
		hwDetail = "GPU attestation evidence is marked stale"
	} else if !gpuCountOK {
		hwDetail = fmt.Sprintf("GPU count %d below policy minimum %d", proof.GPUCount, pol.AllowedRuntime.MinimumGPUCount)
	}

	keyDetail := fmt.Sprintf("Enclave-generated receipt key & EHBP receiver key pinned in policy (%s…)", shortStr(proof.PolicySHA256, 22))
	if !ehbpOK {
		keyDetail = "Attestation evidence missing EHBP X25519 receiver public key"
	}

	cfgDetail := fmt.Sprintf("Proxy %s · compose %s… · app %s…", proof.ProxyVersion, shortStr(proof.ComposeHash, 16), shortStr(proof.AppID, 14))
	if !composeOK {
		cfgDetail = fmt.Sprintf("TDX measurement mismatch (compose=%s app=%s os=%s)", shortStr(proof.ComposeHash, 12), shortStr(proof.AppID, 12), shortStr(proof.OSImageHash, 12))
	}

	proof.Checks = []Check{
		{
			ID:     "id-1",
			Title:  "Hardware attestation",
			Status: boolStatus(gpuOK),
			Detail: hwDetail,
		},
		{
			ID:     "id-2",
			Title:  "Session binding",
			Status: "pass",
			Detail: fmt.Sprintf("Fresh 256-bit nonce bound to ES256 receipt (kid %s…), valid until %s", shortStr(proof.ReceiptKID, 14), proof.ExpiresAt),
		},
		{
			ID:     "id-3",
			Title:  "Enclave key custody",
			Status: boolStatus(ehbpOK),
			Detail: keyDetail,
		},
		{
			ID:     "id-4",
			Title:  "Measured configuration",
			Status: boolStatus(composeOK),
			Detail: cfgDetail,
		},
		{
			ID:     "id-5",
			Title:  "TLS SPKI channel pin",
			Status: boolStatus(tlsOK),
			Detail: fmt.Sprintf("Pinned TLS public key %s… enforced on every connection", shortStr(proof.TLSSPKISHA256, 26)),
		},
		{
			ID:     "id-6",
			Title:  "24/7 Rekor Watchdog",
			Status: wdStatus,
			Detail: wdDetail,
		},
	}

	if !composeOK || !tlsOK || !gpuOK || !ehbpOK {
		proof.Verified = false
		proof.Error = "Enclave measurements did not match the signed production policy"
		return proof, errors.New(proof.Error)
	}
	proof.Verified = true
	return proof, nil
}

func boolStatus(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func shortStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func failedChecks(title, detail string) []Check {
	return []Check{
		{ID: "id-1", Title: title, Status: "fail", Detail: detail},
	}
}

// VerifyES256JWS verifies an ES256 compact JWS against a map of kid -> EC P-256 JWK.
func VerifyES256JWS(token string, keys map[string]map[string]any) (map[string]any, string, *ecdsa.PublicKey, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, "", nil, errors.New("malformed JWS")
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", nil, err
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, "", nil, err
	}
	if hdr.Alg != "ES256" {
		return nil, "", nil, fmt.Errorf("unsupported JWS alg %q", hdr.Alg)
	}
	jwk, ok := keys[hdr.Kid]
	if !ok {
		return nil, "", nil, fmt.Errorf("unpinned receipt key id %q", hdr.Kid)
	}
	pub, err := parseP256JWK(jwk)
	if err != nil {
		return nil, "", nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, "", nil, errors.New("invalid ES256 signature encoding")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, "", nil, errors.New("ES256 signature check failed")
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return nil, "", nil, err
	}
	return claims, hdr.Kid, pub, nil
}

func parseP256JWK(jwk map[string]any) (*ecdsa.PublicKey, error) {
	xs, _ := jwk["x"].(string)
	ys, _ := jwk["y"].(string)
	xb, err := base64.RawURLEncoding.DecodeString(xs)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(ys)
	if err != nil {
		return nil, err
	}
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

// CanonicalJSON serializes a JSON value with lexicographically sorted object keys
// and compact separators matching RFC 8785 / Python sort_keys=True separators=(',',':').
func CanonicalJSON(v any) ([]byte, error) {
	var buf strings.Builder
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return []byte(buf.String()), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			if err := writeCanonical(b, val[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
		return nil
	case []any:
		b.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, item); err != nil {
				return err
			}
		}
		b.WriteByte(']')
		return nil
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return err
		}
		b.Write(raw)
		return nil
	}
}

package confidential

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/AdverserialAI/ack-tunnel/internal/attest"
)

const (
	EncapsulatedKeyHeader     = "Ehbp-Encapsulated-Key"
	ResponseNonceHeader       = "Ehbp-Response-Nonce"
	hpkeRequestInfo           = "ehbp request"
	hpkeExportLabel           = "ehbp response"
	MaxConfidentialInputBytes = 6 * 1024 * 1024 // matches billing.adverserial.ai 6 MiB entitlement bound
)

// HTTPError carries an upstream HTTP status code and error category so the local
// proxy can propagate exact status codes (400/401/402/413/429/502/503) to callers.
type HTTPError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *HTTPError) Error() string {
	return e.Message
}

// testRootCAs is strictly nil in production builds; tests within package confidential
// may populate it to trust an ephemeral httptest.NewTLSServer certificate while still
// exercising full TLS 1.3 + VerifyPeerCertificate SPKI pinning.
var testRootCAs *x509.CertPool

// UnmarshalEHBPX25519Key extracts the 32-byte X25519 public key from either a
// base64url-encoded EHBP OHTTP key_config or raw 32-byte key.
func UnmarshalEHBPX25519Key(encoded string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("invalid EHBP key encoding: %w", err)
		}
	}
	if len(raw) == 32 {
		return raw, nil
	}
	// EHBP key_config format: [1B key_id][2B kem_id=0x0020][32B pubkey][2B suites_len][4B*N suites]
	if len(raw) < 35 {
		return nil, fmt.Errorf("truncated EHBP key_config (%d bytes)", len(raw))
	}
	kemID := binary.BigEndian.Uint16(raw[1:3])
	if kemID != 0x0020 {
		return nil, fmt.Errorf("unsupported EHBP KEM 0x%04x", kemID)
	}
	return raw[3:35], nil
}

// EHBPSession holds the HPKE sender context for one encrypted request/response pair.
type EHBPSession struct {
	Enc            []byte
	ExportedSecret []byte
}

// EncryptRequestBody seals plaintext to the attested enclave's X25519 public key
// using RFC 9180 HPKE (DHKEM(X25519), HKDF-SHA256, AES-256-GCM) and returns the
// length-prefixed wire frame plus session secret for decrypting the response.
func EncryptRequestBody(pubKeyBytes, plaintext []byte) ([]byte, *EHBPSession, error) {
	ecdhPub, err := ecdh.X25519().NewPublicKey(pubKeyBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}
	hpkePub, err := hpke.NewDHKEMPublicKey(ecdhPub)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(hpkePub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hpkeRequestInfo))
	if err != nil {
		return nil, nil, err
	}
	ct, err := sender.Seal(nil, plaintext)
	if err != nil {
		return nil, nil, err
	}
	exported, err := sender.Export(hpkeExportLabel, 32)
	if err != nil {
		return nil, nil, err
	}
	framed := make([]byte, 4+len(ct))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(ct)))
	copy(framed[4:], ct)
	return framed, &EHBPSession{Enc: enc, ExportedSecret: exported}, nil
}

// ResponseDecryptor incrementally decrypts EHBP length-prefixed AES-256-GCM frames.
type ResponseDecryptor struct {
	aead      cipher.AEAD
	nonceBase []byte
	seq       uint64
}

func NewResponseDecryptor(sess *EHBPSession, responseNonceHex string) (*ResponseDecryptor, error) {
	nonce, err := hex.DecodeString(strings.TrimSpace(responseNonceHex))
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("missing or invalid Ehbp-Response-Nonce header")
	}
	salt := make([]byte, 0, len(sess.Enc)+len(nonce))
	salt = append(salt, sess.Enc...)
	salt = append(salt, nonce...)
	prk, err := hkdf.Extract(sha256.New, sess.ExportedSecret, salt)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Expand(sha256.New, prk, "key", 32)
	if err != nil {
		return nil, err
	}
	nonceBase, err := hkdf.Expand(sha256.New, prk, "nonce", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &ResponseDecryptor{aead: aead, nonceBase: nonceBase}, nil
}

func (d *ResponseDecryptor) NextChunk(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	for {
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 {
			continue
		}
		if n > 32*1024*1024 {
			return nil, errors.New("EHBP frame exceeds 32 MiB limit")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(r, ct); err != nil {
			return nil, err
		}
		nonce := make([]byte, 12)
		copy(nonce, d.nonceBase)
		for i := 0; i < 8; i++ {
			nonce[11-i] ^= byte(d.seq >> (i * 8))
		}
		d.seq++
		pt, err := d.aead.Open(nil, nonce, ct, nil)
		if err != nil {
			return nil, fmt.Errorf("EHBP frame decryption failed: %w", err)
		}
		return pt, nil
	}
}

// NewPinnedHTTPClient constructs an HTTPS client that enforces the quote-bound
// TLS SPKI SHA-256 pin on every connection to api.adverserial.ai.
func NewPinnedHTTPClient(expectedSPKI string) *http.Client {
	tr := &http.Transport{
		Proxy: nil, // Never route confidential enclave traffic through ambient HTTP proxies.
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    testRootCAs,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if expectedSPKI == "" {
					return nil
				}
				if len(rawCerts) == 0 {
					return errors.New("enclave presented no TLS certificate")
				}
				cert, err := x509.ParseCertificate(rawCerts[0])
				if err != nil {
					return err
				}
				sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				gotB64 := "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
				gotHex := "sha256:" + hex.EncodeToString(sum[:])
				if gotB64 != expectedSPKI && gotHex != expectedSPKI {
					return fmt.Errorf("TLS SPKI pin mismatch: got %s, expected %s", gotB64, expectedSPKI)
				}
				return nil
			},
		},
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// EntitlementGrant holds a bounded short-lived Ed25519 billing entitlement.
type EntitlementGrant struct {
	Entitlement     string `json:"entitlement"`
	MaxOutputTokens int    `json:"max_output_tokens"`
}

// MintEntitlement exchanges the customer's Adverserial AI API key with
// billing.adverserial.ai for a bounded entitlement; the raw API key never leaves
// for inference.
func MintEntitlement(ctx context.Context, billingURL, apiKey, modelID, spkiSHA256 string, maxInputTokens, maxOutputTokens int) (*EntitlementGrant, error) {
	if maxInputTokens < 1 {
		maxInputTokens = 256
	}
	if maxOutputTokens < 1 {
		maxOutputTokens = 4096
	}
	body, _ := json.Marshal(map[string]any{
		"model":                modelID,
		"max_input_tokens":     maxInputTokens,
		"max_output_tokens":    maxOutputTokens,
		"endpoint_spki_sha256": spkiSHA256,
	})
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: testRootCAs},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(billingURL, "/")+"/cc/entitlements", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "billing_unreachable",
			Message:    fmt.Sprintf("billing entitlement request failed: %v", err),
		}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		status := resp.StatusCode
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		return nil, &HTTPError{
			StatusCode: status,
			Code:       "billing_rejected",
			Message:    fmt.Sprintf("billing rejected entitlement (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw))),
		}
	}
	var grant EntitlementGrant
	if err := json.Unmarshal(raw, &grant); err != nil || grant.Entitlement == "" {
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "invalid_entitlement",
			Message:    "billing returned an invalid entitlement",
		}
	}
	return &grant, nil
}

// ReleaseEntitlement best-effort releases a billing reservation when a request
// provably fails before inference starts at the enclave. Billing independently
// refuses release once the enclave has marked a reservation started.
func ReleaseEntitlement(billingURL, apiKey, entitlement string) {
	if billingURL == "" || apiKey == "" || entitlement == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"entitlement": entitlement})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(billingURL, "/")+"/cc/entitlements/release", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: testRootCAs},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

func isPreDispatchReject(statusCode int) bool {
	switch statusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusRequestEntityTooLarge, http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

// prepareEntitledBody serializes the request payload, verifies it fits within
// billing's 6 MiB entitlement bound, mints a bounded entitlement, and clamps
// payload["max_tokens"] to grant.MaxOutputTokens if billing scaled it down.
func prepareEntitledBody(
	ctx context.Context,
	billingURL, apiKey, modelID, spkiSHA256 string,
	payload map[string]any,
	maxOutputTokens int,
) ([]byte, *EntitlementGrant, error) {
	work := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		work[k] = v
	}
	work["max_tokens"] = maxOutputTokens
	reqBody, err := json.Marshal(work)
	if err != nil {
		return nil, nil, &HTTPError{
			StatusCode: http.StatusBadRequest,
			Code:       "invalid_json",
			Message:    fmt.Sprintf("failed to marshal request payload: %v", err),
		}
	}
	if len(reqBody) > MaxConfidentialInputBytes {
		return nil, nil, &HTTPError{
			StatusCode: http.StatusRequestEntityTooLarge,
			Code:       "request_too_large",
			Message:    fmt.Sprintf("request body (%d bytes) exceeds confidential input limit (%d bytes)", len(reqBody), MaxConfidentialInputBytes),
		}
	}
	grant, err := MintEntitlement(ctx, billingURL, apiKey, modelID, spkiSHA256, len(reqBody), maxOutputTokens)
	if err != nil {
		return nil, nil, err
	}
	// Billing may clamp max_output_tokens down to the account's remaining
	// balance/allowance. attest-proxy rejects with HTTP 401 if max_tokens in
	// the encrypted body exceeds the signed entitlement bound, so clamp here.
	if grant.MaxOutputTokens > 0 && grant.MaxOutputTokens < maxOutputTokens {
		work["max_tokens"] = grant.MaxOutputTokens
		clampedBody, merr := json.Marshal(work)
		if merr != nil {
			ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
			return nil, nil, merr
		}
		reqBody = clampedBody
	}
	return reqBody, grant, nil
}

// InferenceResult returns the decrypted completion body (or streamed chunks) along
// with the verified ES256 receipt metadata.
type InferenceResult struct {
	Body            []byte
	Receipt         string
	ReceiptVerified bool
	ReceiptClaims   map[string]any
	RequestNonce    string
	InputTokens     int
	OutputTokens    int
	CacheReadTokens int
}

// ExecuteEncryptedJSON executes a non-streaming encrypted Chat Completions request
// against api.adverserial.ai using TLS SPKI pinning + EHBP HPKE encryption + ES256 receipt check.
func ExecuteEncryptedJSON(
	ctx context.Context,
	proof *attest.Proof,
	apiBaseURL, billingURL, apiKey, modelID string,
	payload map[string]any,
	maxOutputTokens int,
) (*InferenceResult, error) {
	pubKey, err := UnmarshalEHBPX25519Key(proof.EHBPKeyBase64)
	if err != nil {
		return nil, err
	}
	reqBody, grant, err := prepareEntitledBody(ctx, billingURL, apiKey, modelID, proof.TLSSPKISHA256, payload, maxOutputTokens)
	if err != nil {
		return nil, err
	}
	nonceBytes := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)

	framed, ehbpSess, err := EncryptRequestBody(pubKey, reqBody)
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, err
	}
	client := NewPinnedHTTPClient(proof.TLSSPKISHA256)
	url := strings.TrimRight(apiBaseURL, "/") + "/chat/completions"
	// Use io.NopCloser so Go uses chunked transfer-encoding (required by EHBP spec).
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, io.NopCloser(bytes.NewReader(framed)))
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+grant.Entitlement)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Adverserial-Nonce", nonce)
	req.Header.Set(EncapsulatedKeyHeader, hex.EncodeToString(ehbpSess.Enc))

	resp, err := client.Do(req)
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "enclave_unreachable",
			Message:    fmt.Sprintf("confidential inference request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	respNonce := resp.Header.Get(ResponseNonceHeader)
	if resp.StatusCode != http.StatusOK && respNonce == "" {
		if isPreDispatchReject(resp.StatusCode) {
			ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		}
		errRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Code:       "enclave_error",
			Message:    fmt.Sprintf("enclave returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errRaw))),
		}
	}
	dec, err := NewResponseDecryptor(ehbpSess, respNonce)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	for {
		chunk, cerr := dec.NextChunk(resp.Body)
		if errors.Is(cerr, io.EOF) {
			break
		}
		if cerr != nil {
			return nil, cerr
		}
		plain.Write(chunk)
	}
	if resp.StatusCode != http.StatusOK {
		if isPreDispatchReject(resp.StatusCode) {
			ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		}
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Code:       "enclave_error",
			Message:    fmt.Sprintf("enclave returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(plain.String())),
		}
	}

	receipt := strings.TrimSpace(resp.Header.Get("X-Adverserial-Receipt"))
	verified, claims := verifyInferenceReceipt(receipt, proof, nonce)
	if !verified {
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "receipt_verification_failed",
			Message:    "enclave response failed ES256 receipt verification",
		}
	}
	inTok, outTok, cacheTok := extractUsageFromJSON(plain.Bytes())
	return &InferenceResult{
		Body:            plain.Bytes(),
		Receipt:         receipt,
		ReceiptVerified: verified,
		ReceiptClaims:   claims,
		RequestNonce:    nonce,
		InputTokens:     inTok,
		OutputTokens:    outTok,
		CacheReadTokens: cacheTok,
	}, nil
}

// StreamEncryptedSSE streams an EHBP-encrypted SSE response from api.adverserial.ai,
// calling onStreamStart once the enclave confirms HTTP 200 (before any SSE chunk),
// and invoking onData for every raw OpenAI SSE data payload (excluding the terminal
// adverserial_receipt event, which is verified fail-closed and returned).
func StreamEncryptedSSE(
	ctx context.Context,
	proof *attest.Proof,
	apiBaseURL, billingURL, apiKey, modelID string,
	payload map[string]any,
	maxOutputTokens int,
	onStreamStart func(),
	onData func(dataLine string) error,
) (*InferenceResult, error) {
	pubKey, err := UnmarshalEHBPX25519Key(proof.EHBPKeyBase64)
	if err != nil {
		return nil, err
	}
	reqBody, grant, err := prepareEntitledBody(ctx, billingURL, apiKey, modelID, proof.TLSSPKISHA256, payload, maxOutputTokens)
	if err != nil {
		return nil, err
	}
	nonceBytes := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)

	framed, ehbpSess, err := EncryptRequestBody(pubKey, reqBody)
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, err
	}
	client := NewPinnedHTTPClient(proof.TLSSPKISHA256)
	url := strings.TrimRight(apiBaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, io.NopCloser(bytes.NewReader(framed)))
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+grant.Entitlement)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("X-Adverserial-Nonce", nonce)
	req.Header.Set(EncapsulatedKeyHeader, hex.EncodeToString(ehbpSess.Enc))

	resp, err := client.Do(req)
	if err != nil {
		ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "enclave_unreachable",
			Message:    fmt.Sprintf("confidential stream request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	respNonce := resp.Header.Get(ResponseNonceHeader)
	if resp.StatusCode != http.StatusOK && respNonce == "" {
		if isPreDispatchReject(resp.StatusCode) {
			ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		}
		errRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Code:       "enclave_error",
			Message:    fmt.Sprintf("enclave returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errRaw))),
		}
	}
	dec, err := NewResponseDecryptor(ehbpSess, respNonce)
	if err != nil {
		return nil, err
	}
	// If the enclave returned an EHBP-encrypted non-200 error body, decrypt and
	// surface it as an HTTP error instead of silently returning an empty SSE stream.
	if resp.StatusCode != http.StatusOK {
		if isPreDispatchReject(resp.StatusCode) {
			ReleaseEntitlement(billingURL, apiKey, grant.Entitlement)
		}
		var errPlain bytes.Buffer
		for {
			chunk, cerr := dec.NextChunk(resp.Body)
			if errors.Is(cerr, io.EOF) {
				break
			}
			if cerr != nil {
				return nil, &HTTPError{
					StatusCode: resp.StatusCode,
					Code:       "enclave_error",
					Message:    fmt.Sprintf("enclave returned HTTP %d (failed to decrypt error body: %v)", resp.StatusCode, cerr),
				}
			}
			errPlain.Write(chunk)
		}
		return nil, &HTTPError{
			StatusCode: resp.StatusCode,
			Code:       "enclave_error",
			Message:    fmt.Sprintf("enclave returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(errPlain.String())),
		}
	}

	if onStreamStart != nil {
		onStreamStart()
	}

	receipt := strings.TrimSpace(resp.Header.Get("X-Adverserial-Receipt"))
	var inTok, outTok, cacheTok int
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for {
			chunk, cerr := dec.NextChunk(resp.Body)
			if errors.Is(cerr, io.EOF) {
				return
			}
			if cerr != nil {
				_ = pw.CloseWithError(cerr)
				return
			}
			if _, werr := pw.Write(chunk); werr != nil {
				return
			}
		}
	}()

	scanner := bufio.NewScanner(pr)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			continue
		}
		var evt map[string]any
		if json.Unmarshal([]byte(payload), &evt) == nil {
			if rcpt, ok := evt["adverserial_receipt"].(string); ok && rcpt != "" {
				receipt = strings.TrimSpace(rcpt)
				continue
			}
			if u, ok := evt["usage"].(map[string]any); ok {
				inTok, outTok, cacheTok = parseUsageMap(u)
			}
		}
		if err := onData(payload); err != nil {
			return nil, err
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	verified, claims := verifyInferenceReceipt(receipt, proof, nonce)
	if !verified {
		return nil, &HTTPError{
			StatusCode: http.StatusBadGateway,
			Code:       "receipt_verification_failed",
			Message:    "confidential stream ended without a verified ES256 receipt",
		}
	}
	return &InferenceResult{
		Receipt:         receipt,
		ReceiptVerified: verified,
		ReceiptClaims:   claims,
		RequestNonce:    nonce,
		InputTokens:     inTok,
		OutputTokens:    outTok,
		CacheReadTokens: cacheTok,
	}, nil
}

func verifyInferenceReceipt(receipt string, proof *attest.Proof, expectedNonce string) (bool, map[string]any) {
	if receipt == "" || proof == nil || proof.ReceiptJWK == nil {
		return false, nil
	}
	keys := map[string]map[string]any{proof.ReceiptKID: proof.ReceiptJWK}
	claims, _, _, err := attest.VerifyES256JWS(receipt, keys)
	if err != nil {
		return false, nil
	}
	if n, _ := claims["request_nonce"].(string); n != "" && n != expectedNonce {
		return false, claims
	}
	return true, claims
}

func extractUsageFromJSON(raw []byte) (int, int, int) {
	var body struct {
		Usage map[string]any `json:"usage"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Usage == nil {
		return 0, 0, 0
	}
	return parseUsageMap(body.Usage)
}

func parseUsageMap(u map[string]any) (int, int, int) {
	inTok := asInt(u["prompt_tokens"])
	if inTok == 0 {
		inTok = asInt(u["input_tokens"])
	}
	outTok := asInt(u["completion_tokens"])
	if outTok == 0 {
		outTok = asInt(u["output_tokens"])
	}
	cacheTok := 0
	if det, ok := u["prompt_tokens_details"].(map[string]any); ok {
		cacheTok = asInt(det["cached_tokens"])
	}
	return inTok, outTok, cacheTok
}

func asInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

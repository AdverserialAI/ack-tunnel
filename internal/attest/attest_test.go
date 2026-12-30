package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func signTestJWS(t *testing.T, priv *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid})
	payBytes, _ := json.Marshal(claims)
	hdr := base64.RawURLEncoding.EncodeToString(hdrBytes)
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	signingInput := hdr + "." + pay
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeP256JWK(pub *ecdsa.PublicKey, kid string) map[string]any {
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"kid": kid,
		"x":   base64.RawURLEncoding.EncodeToString(xb),
		"y":   base64.RawURLEncoding.EncodeToString(yb),
	}
}

func startAttestationFixture(t *testing.T, mutateEvidence func(ev map[string]any)) *httptest.Server {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		kid         = "test-receipt-kid"
		composeHash = "d48bd0b6a7c9f39235db95cf8dc0e928b1f1ccad96afcd80fab8965ff38a380f"
		appID       = "5000ed44ddd89ccf6d54225783ba87270df81d1f"
		osHash      = "e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5"
		spki        = "sha256:yvdE3Pldc4r0AbKfU5EoNqK5HWuCyI8C6iaogWCoPZw"
		deployDig   = "sha256:7ad10ff682cfd266cb311e3397f16f08699d2ecf7fd3759d0f9d2d4a5304f6f9"
	)

	ehbpPub := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	eventLogStr, _ := json.Marshal([]map[string]any{
		{"event": "compose-hash", "event_payload": composeHash},
		{"event": "app-id", "event_payload": appID},
		{"event": "os-image-hash", "event_payload": osHash},
	})

	policy := map[string]any{
		"status":                          "active",
		"model_id":                        "adverserial/cyberseek",
		"attested_models":                 []string{"adverserial/cyberseek", "adverserial/cyberglm", "adverserial/cyberkimi"},
		"proxy_version":                   "v0.1.0-rc.34",
		"tls_spki_sha256":                 spki,
		"deployment_configuration_digest": deployDig,
		"receipt_keys":                    map[string]any{kid: makeP256JWK(&priv.PublicKey, kid)},
		"tdx": map[string]any{
			"compose_hash":  composeHash,
			"app_id":        appID,
			"os_image_hash": osHash,
		},
		"allowed_runtime": map[string]any{"minimum_gpu_count": 2},
	}

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/policies/production.json":
			_ = json.NewEncoder(w).Encode(policy)
		case "/attestation":
			nonce := r.URL.Query().Get("nonce")
			ev := map[string]any{
				"nonce":           nonce,
				"tls_spki_sha256": spki,
				"ehbp":            map[string]any{"public_key": ehbpPub},
				// Production attest-proxy returns tdx_event_log as a JSON-encoded string.
				"tdx_event_log": string(eventLogStr),
				"workload": map[string]any{
					"proxy_version":  "v0.1.0-rc.34",
					"compose_digest": deployDig,
				},
				"gpu_evidence": map[string]any{
					"verdict":       "successful",
					"gpus_attested": 2,
				},
			}
			if mutateEvidence != nil {
				mutateEvidence(ev)
			}
			canon, err := CanonicalJSON(ev)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(canon)
			receipt := signTestJWS(t, priv, kid, map[string]any{
				"nonce":           nonce,
				"verdict":         "verified",
				"exp":             time.Now().Add(5 * time.Minute).Unix(),
				"evidence_sha256": "sha256:" + base64.RawURLEncoding.EncodeToString(sum[:]),
				"attested_models": []string{"adverserial/cyberseek", "adverserial/cyberglm", "adverserial/cyberkimi"},
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"evidence":             ev,
				"verification_receipt": receipt,
			})
		case "/audit/latest.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"seq": 10, "verdict": "VERIFIED", "timestamp": time.Now().UTC().Format(time.RFC3339),
				"models_verified": 3, "models_total": 3,
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestVerifyParsesStringTDXEventLogAndPasses(t *testing.T) {
	srv := startAttestationFixture(t, nil)
	defer srv.Close()

	proof, err := VerifyWithClient(context.Background(), srv.Client(), srv.URL+"/v1", srv.URL+"/policies/production.json", srv.URL+"/audit/latest.json")
	if err != nil {
		t.Fatalf("expected valid attestation to pass, got error: %v", err)
	}
	if !proof.Verified {
		t.Fatalf("expected proof.Verified=true")
	}
	if proof.ComposeHash != "d48bd0b6a7c9f39235db95cf8dc0e928b1f1ccad96afcd80fab8965ff38a380f" {
		t.Fatalf("unexpected compose hash: %q", proof.ComposeHash)
	}
	if proof.GPUCount != 2 {
		t.Fatalf("expected GPUCount=2 from gpus_attested, got %d", proof.GPUCount)
	}
}

func TestVerifyFailsClosedOnDriftedComposeHashInStringEventLog(t *testing.T) {
	driftedLog, _ := json.Marshal([]map[string]any{
		{"event": "compose-hash", "event_payload": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"event": "app-id", "event_payload": "5000ed44ddd89ccf6d54225783ba87270df81d1f"},
		{"event": "os-image-hash", "event_payload": "e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5"},
	})
	srv := startAttestationFixture(t, func(ev map[string]any) {
		ev["tdx_event_log"] = string(driftedLog)
	})
	defer srv.Close()

	proof, err := VerifyWithClient(context.Background(), srv.Client(), srv.URL+"/v1", srv.URL+"/policies/production.json", srv.URL+"/audit/latest.json")
	if err == nil || (proof != nil && proof.Verified) {
		t.Fatalf("expected drifted compose_hash to fail closed, got verified=%v err=%v", proof.Verified, err)
	}
	if proof == nil || proof.ComposeHash != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("expected drifted compose_hash parsed from string tdx_event_log, got proof=%+v err=%v", proof, err)
	}
}

func TestVerifyFailsClosedOnMissingEventLogOrTLSOrDevOrStaleGPU(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(ev map[string]any)
		wantInErr string
	}{
		{"missing tdx_event_log", func(ev map[string]any) { delete(ev, "tdx_event_log") }, "measurements did not match"},
		{"missing tls_spki_sha256", func(ev map[string]any) { delete(ev, "tls_spki_sha256") }, "measurements did not match"},
		{"missing ehbp key", func(ev map[string]any) { delete(ev, "ehbp") }, "measurements did not match"},
		{"dev flag true", func(ev map[string]any) { ev["dev"] = true }, "dev=true"},
		{"stale gpu evidence", func(ev map[string]any) { ev["gpu_evidence_stale"] = true }, "measurements did not match"},
		{"insufficient gpu count", func(ev map[string]any) {
			ev["gpu_evidence"] = map[string]any{"verdict": "successful", "gpus_attested": 1}
		}, "measurements did not match"},
		{"drifted app-id", func(ev map[string]any) {
			b, _ := json.Marshal([]map[string]any{
				{"event": "compose-hash", "event_payload": "d48bd0b6a7c9f39235db95cf8dc0e928b1f1ccad96afcd80fab8965ff38a380f"},
				{"event": "app-id", "event_payload": "0000000000000000000000000000000000000000"},
				{"event": "os-image-hash", "event_payload": "e6cd2f2dad00b90830f6e4b647d98056e580590adbf70b3449830c6e69de7ca5"},
			})
			ev["tdx_event_log"] = string(b)
		}, "measurements did not match"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startAttestationFixture(t, tc.mutate)
			defer srv.Close()
			proof, err := VerifyWithClient(context.Background(), srv.Client(), srv.URL+"/v1", srv.URL+"/policies/production.json", srv.URL+"/audit/latest.json")
			if err == nil || (proof != nil && proof.Verified) {
				t.Fatalf("%s: expected fail-closed error, got verified=%v err=%v", tc.name, proof.Verified, err)
			}
			if !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("%s: expected error containing %q, got %q", tc.name, tc.wantInErr, err.Error())
			}
		})
	}
}

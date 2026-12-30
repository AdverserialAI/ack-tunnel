package confidential

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AdverserialAI/ack-tunnel/internal/attest"
)

func TestEHBPRequestEncryptAndResponseDecryptRoundTrip(t *testing.T) {
	// Generate a server X25519 key pair simulating attest-proxy.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte(`{"model":"adverserial/cyberglm","messages":[{"role":"user","content":"ping"}]}`)
	framed, sess, err := EncryptRequestBody(priv.PublicKey().Bytes(), plaintext)
	if err != nil {
		t.Fatal(err)
	}

	// Server side: unwrap 4-byte length prefix and open with HPKE recipient.
	ctLen := binary.BigEndian.Uint32(framed[:4])
	ct := framed[4 : 4+ctLen]
	recip, err := hpke.NewRecipient(sess.Enc, hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hpkeRequestInfo))
	if err != nil {
		t.Fatal(err)
	}
	gotPlain, err := recip.Open(nil, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPlain, plaintext) {
		t.Fatalf("decrypted request mismatch: got %q want %q", gotPlain, plaintext)
	}

	// Server side: derive response AES-256-GCM key/nonce and encrypt 2 framed chunks.
	serverExport, err := recip.Export(hpkeExportLabel, 32)
	if err != nil {
		t.Fatal(err)
	}
	respNonce := make([]byte, 32)
	_, _ = rand.Read(respNonce)
	salt := append(append([]byte{}, sess.Enc...), respNonce...)
	prk, _ := hkdf.Extract(sha256.New, serverExport, salt)
	key, _ := hkdf.Expand(sha256.New, prk, "key", 32)
	base, _ := hkdf.Expand(sha256.New, prk, "nonce", 12)
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)

	var wireResp bytes.Buffer
	chunks := [][]byte{[]byte("chunk-one "), []byte("chunk-two")}
	for seq, ch := range chunks {
		n := make([]byte, 12)
		copy(n, base)
		for i := 0; i < 8; i++ {
			n[11-i] ^= byte(uint64(seq) >> (i * 8))
		}
		encChunk := aead.Seal(nil, n, ch, nil)
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(encChunk)))
		wireResp.Write(lb[:])
		wireResp.Write(encChunk)
	}

	// Client side: decrypt both chunks with ResponseDecryptor.
	dec, err := NewResponseDecryptor(sess, hex.EncodeToString(respNonce))
	if err != nil {
		t.Fatal(err)
	}
	var gotResp bytes.Buffer
	for range chunks {
		pt, err := dec.NextChunk(&wireResp)
		if err != nil {
			t.Fatal(err)
		}
		gotResp.Write(pt)
	}
	if gotResp.String() != "chunk-one chunk-two" {
		t.Fatalf("decrypted response mismatch: %q", gotResp.String())
	}
}

func signReceiptJWS(t *testing.T, priv *ecdsa.PrivateKey, kid, reqNonce string) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid})
	payBytes, _ := json.Marshal(map[string]any{"request_nonce": reqNonce, "verdict": "verified"})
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

func p256JWK(pub *ecdsa.PublicKey, kid string) map[string]any {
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

type mockEnclave struct {
	enclaveSrv   *httptest.Server
	billingSrv   *httptest.Server
	proof        *attest.Proof
	releaseCount atomic.Int32
	lastMaxTok   atomic.Int32
	receiptPriv  *ecdsa.PrivateKey
	ehbpPriv     *ecdh.PrivateKey
}

func newMockEnclave(t *testing.T, billingMaxOut int, handler func(w http.ResponseWriter, reqNonce string, body map[string]any, writeEncrypted func(status int, headerReceipt string, chunks ...[]byte))) *mockEnclave {
	t.Helper()
	ehbpPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hpkePriv, err := hpke.NewDHKEMPrivateKey(ehbpPriv)
	if err != nil {
		t.Fatal(err)
	}
	receiptPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	me := &mockEnclave{receiptPriv: receiptPriv, ehbpPriv: ehbpPriv}

	me.billingSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cc/entitlements":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entitlement":       "ent-test-token",
				"max_output_tokens": billingMaxOut,
			})
		case "/cc/entitlements/release":
			me.releaseCount.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))

	me.enclaveSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encHex := r.Header.Get(EncapsulatedKeyHeader)
		enc, err := hex.DecodeString(encHex)
		if err != nil {
			http.Error(w, "bad enc", http.StatusBadRequest)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		if len(raw) < 4 {
			http.Error(w, "short body", http.StatusBadRequest)
			return
		}
		ctLen := binary.BigEndian.Uint32(raw[:4])
		recip, err := hpke.NewRecipient(enc, hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(hpkeRequestInfo))
		if err != nil {
			http.Error(w, "hpke err", http.StatusBadRequest)
			return
		}
		pt, err := recip.Open(nil, raw[4:4+ctLen])
		if err != nil {
			http.Error(w, "decrypt err", http.StatusBadRequest)
			return
		}
		var body map[string]any
		_ = json.Unmarshal(pt, &body)
		if mt, ok := body["max_tokens"].(float64); ok {
			me.lastMaxTok.Store(int32(mt))
		}
		serverExport, _ := recip.Export(hpkeExportLabel, 32)
		reqNonce := r.Header.Get("X-Adverserial-Nonce")

		writeEncrypted := func(status int, headerReceipt string, chunks ...[]byte) {
			respNonce := make([]byte, 32)
			_, _ = rand.Read(respNonce)
			salt := append(append([]byte{}, enc...), respNonce...)
			prk, _ := hkdf.Extract(sha256.New, serverExport, salt)
			key, _ := hkdf.Expand(sha256.New, prk, "key", 32)
			base, _ := hkdf.Expand(sha256.New, prk, "nonce", 12)
			blk, _ := aes.NewCipher(key)
			aead, _ := cipher.NewGCM(blk)

			w.Header().Set(ResponseNonceHeader, hex.EncodeToString(respNonce))
			if headerReceipt != "" {
				w.Header().Set("X-Adverserial-Receipt", headerReceipt)
			}
			w.WriteHeader(status)
			for seq, ch := range chunks {
				n := make([]byte, 12)
				copy(n, base)
				for i := 0; i < 8; i++ {
					n[11-i] ^= byte(uint64(seq) >> (i * 8))
				}
				ct := aead.Seal(nil, n, ch, nil)
				var lb [4]byte
				binary.BigEndian.PutUint32(lb[:], uint32(len(ct)))
				_, _ = w.Write(lb[:])
				_, _ = w.Write(ct)
			}
		}

		handler(w, reqNonce, body, writeEncrypted)
	}))

	cert := me.enclaveSrv.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	prevRoots := testRootCAs
	testRootCAs = pool
	t.Cleanup(func() {
		testRootCAs = prevRoots
		me.enclaveSrv.Close()
		me.billingSrv.Close()
	})

	spkiSum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	me.proof = &attest.Proof{
		Verified:      true,
		TLSSPKISHA256: "sha256:" + base64.RawURLEncoding.EncodeToString(spkiSum[:]),
		EHBPKeyBase64: base64.RawURLEncoding.EncodeToString(ehbpPriv.PublicKey().Bytes()),
		ReceiptKID:    "kid-1",
		ReceiptJWK:    p256JWK(&receiptPriv.PublicKey, "kid-1"),
	}
	return me
}

func TestExecuteEncryptedJSONClampsMaxTokensToBillingGrant(t *testing.T) {
	var me *mockEnclave
	me = newMockEnclave(t, 1024, func(w http.ResponseWriter, reqNonce string, body map[string]any, writeEncrypted func(int, string, ...[]byte)) {
		rcpt := signReceiptJWS(t, me.receiptPriv, "kid-1", reqNonce)
		respJSON := []byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`)
		writeEncrypted(http.StatusOK, rcpt, respJSON)
	})

	payload := map[string]any{
		"model":    "adverserial/cyberkimi",
		"messages": []any{map[string]any{"role": "user", "content": "ping"}},
	}
	res, err := ExecuteEncryptedJSON(context.Background(), me.proof, me.enclaveSrv.URL+"/v1", me.billingSrv.URL, "sk-test-key", "adverserial/cyberkimi", payload, 8192)
	if err != nil {
		t.Fatalf("ExecuteEncryptedJSON failed: %v", err)
	}
	if !res.ReceiptVerified {
		t.Fatal("expected verified receipt")
	}
	if got := me.lastMaxTok.Load(); got != 1024 {
		t.Fatalf("expected encrypted request max_tokens clamped to billing grant 1024, got %d", got)
	}
}

func TestStreamEncryptedSSESurfacesEncryptedErrorAndReleasesReservation(t *testing.T) {
	me := newMockEnclave(t, 4096, func(w http.ResponseWriter, reqNonce string, body map[string]any, writeEncrypted func(int, string, ...[]byte)) {
		writeEncrypted(http.StatusBadRequest, "", []byte(`{"error":"image_url is not supported on text-only confidential models"}`))
	})

	streamStarted := false
	_, err := StreamEncryptedSSE(
		context.Background(),
		me.proof,
		me.enclaveSrv.URL+"/v1",
		me.billingSrv.URL,
		"sk-test-key",
		"adverserial/cyberkimi",
		map[string]any{"model": "adverserial/cyberkimi", "stream": true, "messages": []any{}},
		4096,
		func() { streamStarted = true },
		func(string) error { return nil },
	)
	if streamStarted {
		t.Fatal("onStreamStart must NOT be called when enclave returns HTTP 400")
	}
	var he *HTTPError
	if !errors.As(err, &he) || he.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected HTTPError 400, got %T: %v", err, err)
	}
	if !strings.Contains(he.Message, "image_url is not supported") {
		t.Fatalf("expected decrypted enclave error message, got %q", he.Message)
	}
	if me.releaseCount.Load() != 1 {
		t.Fatalf("expected billing reservation release to be called once, got %d", me.releaseCount.Load())
	}
}

func TestStreamEncryptedSSEHappyPathAndReceiptFailure(t *testing.T) {
	var me *mockEnclave
	me = newMockEnclave(t, 2048, func(w http.ResponseWriter, reqNonce string, body map[string]any, writeEncrypted func(int, string, ...[]byte)) {
		rcpt := signReceiptJWS(t, me.receiptPriv, "kid-1", reqNonce)
		sse1 := []byte("data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n")
		sse2 := []byte("data: {\"adverserial_receipt\":\"" + rcpt + "\"}\n\ndata: [DONE]\n\n")
		writeEncrypted(http.StatusOK, "", sse1, sse2)
	})

	started := 0
	var chunks []string
	res, err := StreamEncryptedSSE(
		context.Background(),
		me.proof,
		me.enclaveSrv.URL+"/v1",
		me.billingSrv.URL,
		"sk-test-key",
		"adverserial/cyberkimi",
		map[string]any{"model": "adverserial/cyberkimi", "stream": true, "messages": []any{}},
		8192,
		func() { started++ },
		func(d string) error {
			chunks = append(chunks, d)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if started != 1 || len(chunks) != 1 || !res.ReceiptVerified {
		t.Fatalf("unexpected stream state: started=%d chunks=%d verified=%v", started, len(chunks), res.ReceiptVerified)
	}
	if got := me.lastMaxTok.Load(); got != 2048 {
		t.Fatalf("expected clamped max_tokens=2048, got %d", got)
	}

	// Now test missing receipt fails closed.
	meNoRcpt := newMockEnclave(t, 2048, func(w http.ResponseWriter, reqNonce string, body map[string]any, writeEncrypted func(int, string, ...[]byte)) {
		writeEncrypted(http.StatusOK, "", []byte("data: {\"choices\":[{\"delta\":{\"content\":\"unverified\"}}]}\n\ndata: [DONE]\n\n"))
	})
	_, err = StreamEncryptedSSE(
		context.Background(),
		meNoRcpt.proof,
		meNoRcpt.enclaveSrv.URL+"/v1",
		meNoRcpt.billingSrv.URL,
		"sk-test-key",
		"adverserial/cyberkimi",
		map[string]any{"model": "adverserial/cyberkimi", "stream": true, "messages": []any{}},
		2048,
		nil,
		func(string) error { return nil },
	)
	var he *HTTPError
	if !errors.As(err, &he) || he.Code != "receipt_verification_failed" {
		t.Fatalf("expected receipt_verification_failed error, got %v", err)
	}
}

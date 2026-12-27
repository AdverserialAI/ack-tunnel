package confidential

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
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

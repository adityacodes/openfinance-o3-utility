package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

func generateTestKeyPEM(t *testing.T) (jwk.Key, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8 key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	key, err := jwk.Import(priv)
	if err != nil {
		t.Fatalf("import JWK: %v", err)
	}
	return key, string(pemBytes)
}

func TestMessageSignatureEndpoint(t *testing.T) {
	signKey, keyPEM := generateTestKeyPEM(t)
	pubKey, err := signKey.PublicKey()
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	mux := newAPIMux()

	payload := map[string]any{
		"header":        map[string]any{"alg": "PS256", "kid": "sign-kid-1"},
		"body":          map[string]any{"sub": "123456", "name": "Aditya"},
		"signingKeyPEM": keyPEM,
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodGet, "/o3/v1.0/message-signature", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/jwt" {
		t.Fatalf("expected application/jwt, got %s", ct)
	}

	verified, err := jws.Verify(rec.Body.Bytes(), jws.WithKey(jwa.PS256(), pubKey))
	if err != nil {
		t.Fatalf("verify PS256 signature: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(verified, &claims); err != nil {
		t.Fatalf("unmarshal claims: %v", err)
	}
	if claims["sub"] != "123456" {
		t.Fatalf("unexpected sub claim: %v", claims["sub"])
	}
}

func TestMessageEncryptionEndpoint(t *testing.T) {
	signKey, signPEM := generateTestKeyPEM(t)
	signPub, err := signKey.PublicKey()
	if err != nil {
		t.Fatalf("sign public key: %v", err)
	}

	encKey, _ := generateTestKeyPEM(t)
	encPub, err := encKey.PublicKey()
	if err != nil {
		t.Fatalf("enc public key: %v", err)
	}
	_ = encPub.Set(jwk.KeyUsageKey, jwk.ForEncryption.String())
	_ = encPub.Set(jwk.KeyIDKey, "enc-kid-1")

	jwksSet := jwk.NewSet()
	_ = jwksSet.AddKey(encPub)

	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwksSet)
	}))
	defer jwksServer.Close()

	mux := newAPIMux()
	payload := map[string]any{
		"header":        map[string]any{"alg": "PS256", "kid": "sign-kid-1"},
		"body":          map[string]any{"sub": "123456"},
		"signingKeyPEM": signPEM,
		"jwksUrl":       jwksServer.URL,
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodGet, "/o3/v1.0/message-encryption", bytes.NewReader(raw))
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	jweBytes, _ := io.ReadAll(rec.Body)
	plain, err := jwe.Decrypt(jweBytes, jwe.WithKey(jwa.RSA_OAEP_256(), encKey))
	if err != nil {
		t.Fatalf("decrypt JWE: %v", err)
	}
	if _, err := jws.Verify(plain, jws.WithKey(jwa.PS256(), signPub)); err != nil {
		t.Fatalf("verify inner PS256 signature: %v", err)
	}
}

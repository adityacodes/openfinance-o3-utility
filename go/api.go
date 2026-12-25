package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type messageSignatureRequest struct {
	Header           map[string]any `json:"header"`
	Body             map[string]any `json:"body"`
	SigningKeyPEM    string         `json:"signingKeyPEM"`
	SigningKeyPEMAlt string         `json:"signing_key_pem"`
}

func (r *messageSignatureRequest) keyPEM() string {
	if r.SigningKeyPEM != "" {
		return r.SigningKeyPEM
	}
	return r.SigningKeyPEMAlt
}

type messageEncryptionRequest struct {
	Header           map[string]any `json:"header"`
	Body             map[string]any `json:"body"`
	SigningKeyPEM    string         `json:"signingKeyPEM"`
	SigningKeyPEMAlt string         `json:"signing_key_pem"`
	JWKSURL          string         `json:"jwksUrl"`
	JWKSURLAlt       string         `json:"jwks_url"`
}

func (r *messageEncryptionRequest) keyPEM() string {
	if r.SigningKeyPEM != "" {
		return r.SigningKeyPEM
	}
	return r.SigningKeyPEMAlt
}

func (r *messageEncryptionRequest) jwks() string {
	if r.JWKSURL != "" {
		return r.JWKSURL
	}
	return r.JWKSURLAlt
}

func writeJSONError(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"detail": detail})
}

func validateHeader(header map[string]any) (string, string) {
	alg, _ := header["alg"].(string)
	if alg != "PS256" {
		return "", "header.alg must be PS256"
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return "", "header.kid must be a non-empty string"
	}
	return kid, ""
}

func handleMessageSignature(w http.ResponseWriter, r *http.Request) {
	var req messageSignatureRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Invalid JSON body: %v", err))
		return
	}

	if req.Header == nil || req.Body == nil || req.keyPEM() == "" {
		writeJSONError(w, http.StatusBadRequest, "header, body, and signingKeyPEM are required")
		return
	}

	kid, errMsg := validateHeader(req.Header)
	if errMsg != "" {
		writeJSONError(w, http.StatusBadRequest, errMsg)
		return
	}

	jwt, err := encodePS256(req.Body, req.keyPEM(), kid)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Unable to sign JWT: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/jwt")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(jwt))
}

func getEncryptionKey(ctx context.Context, jwksURL string) (jwk.Key, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	set, err := jwk.Fetch(ctx, jwksURL, jwk.WithHTTPClient(client))
	if err != nil {
		return nil, fmt.Errorf("Unable to fetch JWKS: %w", err)
	}

	isEncryptKey := func(k jwk.Key) bool {
		if use, ok := k.KeyUsage(); ok && use == jwk.ForEncryption.String() {
			return true
		}
		if ops, ok := k.KeyOps(); ok {
			for _, op := range ops {
				if op == jwk.KeyOpEncrypt {
					return true
				}
			}
		}
		return false
	}

	var fallback jwk.Key
	for i := range set.Len() {
		k, ok := set.Key(i)
		if !ok || k.KeyType() != jwa.RSA() {
			continue
		}
		if isEncryptKey(k) {
			return k, nil
		}
		if fallback == nil {
			fallback = k
		}
	}

	if fallback == nil {
		return nil, fmt.Errorf("JWKS contains no usable RSA encryption key")
	}
	return fallback, nil
}

func handleMessageEncryption(w http.ResponseWriter, r *http.Request) {
	var req messageEncryptionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Invalid JSON body: %v", err))
		return
	}

	if req.Header == nil || req.Body == nil || req.keyPEM() == "" || req.jwks() == "" {
		writeJSONError(w, http.StatusBadRequest, "header, body, signingKeyPEM, and jwksUrl are required")
		return
	}

	signingKID, errMsg := validateHeader(req.Header)
	if errMsg != "" {
		writeJSONError(w, http.StatusBadRequest, errMsg)
		return
	}

	signedJWT, err := encodePS256(req.Body, req.keyPEM(), signingKID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Unable to create encrypted JWT: %v", err))
		return
	}

	encJWK, err := getEncryptionKey(r.Context(), req.jwks())
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	jwe, err := encryptJWECompact(signedJWT, encJWK)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Unable to create encrypted JWT: %v", err))
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(jwe))
}

func newAPIMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /o3/v1.0/message-signature", handleMessageSignature)
	mux.HandleFunc("GET /o3/v1.0/message-encryption", handleMessageEncryption)
	return mux
}

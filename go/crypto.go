package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

func normalizePEM(keyPEM string) string {
	s := strings.TrimPrefix(keyPEM, "\uFEFF")
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, `\r\n`, "\n")
	s = strings.ReplaceAll(s, `\n`, "\n")
	s = strings.ReplaceAll(s, `\r`, "\n")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.TrimSpace(s)
}

func rewrapSingleLinePEM(normalized string) string {
	idx := strings.Index(normalized, "-----BEGIN ")
	if idx < 0 {
		return normalized
	}
	afterBegin := idx + 11
	endBegin := strings.Index(normalized[afterBegin:], "-----")
	if endBegin < 0 {
		return normalized
	}
	headerEnd := afterBegin + endBegin + 5
	header := normalized[idx:headerEnd]
	rest := normalized[headerEnd:]
	footerIdx := strings.Index(rest, "-----END ")
	if footerIdx < 0 {
		return normalized
	}
	body := strings.ReplaceAll(rest[:footerIdx], " ", "\n")
	body = strings.ReplaceAll(body, "\t", "\n")
	footer := strings.TrimSpace(rest[footerIdx:])
	return header + "\n" + strings.TrimSpace(body) + "\n" + footer + "\n"
}

// encodePS256 creates a compact PS256 JWS using jwx/v3.
func encodePS256(claims map[string]any, keyPEM string, keyID string) (string, error) {
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("serialize claims: %w", err)
	}

	normalized := normalizePEM(keyPEM)
	privateKey, err := jwk.ParseKey([]byte(normalized), jwk.WithPEM(true))
	if err != nil {
		rewrapped := rewrapSingleLinePEM(normalized)
		if rewrapped != normalized {
			if k, err2 := jwk.ParseKey([]byte(rewrapped), jwk.WithPEM(true)); err2 == nil {
				privateKey = k
				err = nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("parse private key (hasBegin=%t hasLiteralNL=%t hasRealNL=%t len=%d): %w",
			strings.Contains(keyPEM, "-----BEGIN"),
			strings.Contains(keyPEM, `\n`),
			strings.Contains(keyPEM, "\n"),
			len(keyPEM),
			err)
	}

	if err := privateKey.Set(jwk.KeyIDKey, keyID); err != nil {
		return "", fmt.Errorf("set signing kid: %w", err)
	}

	hdrs := jws.NewHeaders()
	if err := hdrs.Set(jws.KeyIDKey, keyID); err != nil {
		return "", fmt.Errorf("set JWS kid header: %w", err)
	}

	signed, err := jws.Sign(
		claimsBytes,
		jws.WithKey(jwa.PS256(), privateKey, jws.WithProtectedHeaders(hdrs)),
	)
	if err != nil {
		return "", fmt.Errorf("sign JWS: %w", err)
	}

	return string(signed), nil
}

// encryptJWECompact encrypts plaintext as a compact JWE (RSA-OAEP-256 + A256GCM, cty: JWT) using jwx/v3.
func encryptJWECompact(plaintext string, encKey jwk.Key) (string, error) {
	hdrs := jwe.NewHeaders()
	if err := hdrs.Set(jwe.ContentTypeKey, "JWT"); err != nil {
		return "", fmt.Errorf("set JWE cty header: %w", err)
	}
	if kid, ok := encKey.KeyID(); ok && kid != "" {
		if err := hdrs.Set(jwe.KeyIDKey, kid); err != nil {
			return "", fmt.Errorf("set JWE kid header: %w", err)
		}
	}

	encrypted, err := jwe.Encrypt(
		[]byte(plaintext),
		jwe.WithKey(jwa.RSA_OAEP_256(), encKey),
		jwe.WithContentEncryption(jwa.A256GCM()),
		jwe.WithProtectedHeaders(hdrs),
	)
	if err != nil {
		return "", fmt.Errorf("encrypt JWE: %w", err)
	}

	return string(encrypted), nil
}

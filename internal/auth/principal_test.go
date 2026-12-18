package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signedJWT(secret []byte, claims map[string]any) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	cb, _ := json.Marshal(claims)
	c := base64.RawURLEncoding.EncodeToString(cb)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(h + "." + c))
	return h + "." + c + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func TestPrincipalIdentity(t *testing.T) {
	a := NewAuthenticator("secret-token-0123456789", []byte("jwt-secret"))
	p, err := a.AuthenticatePrincipal("Bearer secret-token-0123456789")
	if err != nil || p.Subject != TokenSubject("secret-token-0123456789") || p.Role != RoleAdmin {
		t.Fatalf("%+v %v", p, err)
	}
	if p.Subject == "secret-token-0123456789" {
		t.Fatal("the token must never be the audit identity")
	}
	p, err = a.AuthenticatePrincipal("Bearer " + signedJWT([]byte("jwt-secret"), map[string]any{"sub": "alice", "role": "promoter", "exp": time.Now().Add(time.Hour).Unix()}))
	if err != nil || p.Subject != "jwt:alice" || p.Role != RolePromoter {
		t.Fatalf("%+v %v", p, err)
	}
	// a token without a subject has no identity to audit, so it is not accepted
	if _, err := a.AuthenticatePrincipal("Bearer " + signedJWT([]byte("jwt-secret"), map[string]any{"role": "admin", "exp": time.Now().Add(time.Hour).Unix()})); err == nil {
		t.Fatal("token without sub accepted")
	}
	for _, h := range []string{"", "Bearer ", "Basic abc", "Bearer wrong"} {
		if _, err := a.AuthenticatePrincipal(h); err == nil {
			t.Errorf("header %q accepted", h)
		}
	}
}

func TestPrincipalTenantClaim(t *testing.T) {
	a := NewAuthenticator("secret-token-0123456789", []byte("jwt-secret"))
	exp := time.Now().Add(time.Hour).Unix()
	p, err := a.AuthenticatePrincipal("Bearer " + signedJWT([]byte("jwt-secret"), map[string]any{"sub": "alice", "role": "admin", "tenant": "acme-1", "exp": exp}))
	if err != nil || p.Tenant != "acme-1" {
		t.Fatalf("tenant claim not carried: %+v %v", p, err)
	}
	p, err = a.AuthenticatePrincipal("Bearer " + signedJWT([]byte("jwt-secret"), map[string]any{"sub": "alice", "role": "admin", "exp": exp}))
	if err != nil || p.Tenant != "" {
		t.Fatalf("untenanted jwt: %+v %v", p, err)
	}
	for _, bad := range []string{"../x", "a b", "-lead", string(make([]byte, 200))} {
		if _, err := a.AuthenticatePrincipal("Bearer " + signedJWT([]byte("jwt-secret"), map[string]any{"sub": "alice", "role": "admin", "tenant": bad, "exp": exp})); err == nil {
			t.Errorf("malformed tenant %q accepted", bad)
		}
	}
	if p, _ := a.AuthenticatePrincipal("Bearer secret-token-0123456789"); p.Tenant != "" {
		t.Errorf("a static token is bound to a tenant: %+v", p)
	}
}

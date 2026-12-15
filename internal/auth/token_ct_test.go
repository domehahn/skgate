package auth

import (
	"os"
	"strings"
	"testing"
)

func TestStaticTokenComparisonExactAndAllTokensConsidered(t *testing.T) {
	a := NewAuthenticator("admin-token-0123456789", nil)
	a.RegisterAPIToken("viewer-token-abcdefghij", RoleViewer)
	a.RegisterAPIToken("runner-token-zzzzzzzzzz", RoleEvaluator)
	for _, bad := range []string{"admin-token-012345678", "admin-token-01234567890", "Admin-token-0123456789", "viewer-token-abcdefghi", "x", "admin-token-0123456789\x00"} {
		if _, err := a.Authenticate("Bearer " + bad); err == nil {
			t.Errorf("token %q authenticated", bad)
		}
	}
	// every registered token must match, whatever its position (no first-match-only or early-exit logic)
	for tok, want := range map[string]Role{"admin-token-0123456789": RoleAdmin, "viewer-token-abcdefghij": RoleViewer, "runner-token-zzzzzzzzzz": RoleEvaluator} {
		if role, err := a.Authenticate("Bearer " + tok); err != nil || role != want {
			t.Errorf("%s: role %v err %v", tok, role, err)
		}
	}
}

// Structural guard: timing cannot be unit-tested reliably, so this pins the implementation choice. The static-token path goes through the
// constant-time matcher, never a map lookup keyed by the presented secret, and the JWT MAC is compared with hmac.Equal.
func TestStaticTokenPathUsesConstantTimeCompare(t *testing.T) {
	src, err := os.ReadFile("auth.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if !strings.Contains(s, "subtle.ConstantTimeCompare") {
		t.Error("auth.go does not use crypto/subtle for token comparison")
	}
	if strings.Contains(s, ", ok := a.apiTokens[") {
		t.Error("static token looked up by map index (not constant time)")
	}
	if !strings.Contains(s, "hmac.Equal") {
		t.Error("JWT HMAC signature must be compared with hmac.Equal")
	}
}

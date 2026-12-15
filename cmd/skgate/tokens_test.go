package main

import (
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/auth"
)

func TestRoleTokensAreDistinctAndLongEnough(t *testing.T) {
	admin := "admin-token-0123456789-abcdef"
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	a, err := buildAuthenticator(admin, "", "", env(map[string]string{"SKGATE_RUNNER_TOKEN": "runner-token-0123456789-abcdef", "SKGATE_AUTHORIZER_TOKEN": "authorizer-token-0123456789-abc"}))
	if err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]auth.Role{admin: auth.RoleAdmin, "runner-token-0123456789-abcdef": auth.RoleRunner, "authorizer-token-0123456789-abc": auth.RoleAuthorizer} {
		if r, err := a.Authenticate("Bearer " + tok); err != nil || r != want {
			t.Fatalf("%q: role %q err %v, want %q", tok, r, err, want)
		}
	}
	for name, m := range map[string]map[string]string{
		"runner equals admin":      {"SKGATE_RUNNER_TOKEN": admin},
		"authorizer equals admin":  {"SKGATE_AUTHORIZER_TOKEN": admin},
		"runner equals authorizer": {"SKGATE_RUNNER_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_AUTHORIZER_TOKEN": "shared-token-0123456789-abcdef"},
		"short runner token":       {"SKGATE_RUNNER_TOKEN": "short"},
	} {
		if _, err := buildAuthenticator(admin, "", "", env(m)); err == nil || !strings.Contains(err.Error(), "SKGATE_") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

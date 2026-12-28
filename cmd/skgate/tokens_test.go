package main

import (
	"strings"
	"testing"

	"github.com/domehahn/skgate/internal/auth"
)

func TestRoleTokensAreDistinctAndLongEnough(t *testing.T) {
	admin := "admin-token-0123456789-abcdef"
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	a, err := buildAuthenticator(admin, "", "", env(map[string]string{"SKGATE_RUNNER_TOKEN": "runner-token-0123456789-abcdef", "SKGATE_AUTHORIZER_TOKEN": "authorizer-token-0123456789-abc", "SKGATE_EVALUATION_ISSUER_TOKEN": "eval-issuer-token-0123456789-ab"}))
	if err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]auth.Role{admin: auth.RoleAdmin, "runner-token-0123456789-abcdef": auth.RoleRunner, "authorizer-token-0123456789-abc": auth.RoleAuthorizer, "eval-issuer-token-0123456789-ab": auth.RoleEvaluationIssuer} {
		if r, err := a.Authenticate("Bearer " + tok); err != nil || r != want {
			t.Fatalf("%q: role %q err %v, want %q", tok, r, err, want)
		}
	}
	for name, m := range map[string]map[string]string{
		"runner equals admin":      {"SKGATE_RUNNER_TOKEN": admin},
		"authorizer equals admin":  {"SKGATE_AUTHORIZER_TOKEN": admin},
		"runner equals authorizer": {"SKGATE_RUNNER_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_AUTHORIZER_TOKEN": "shared-token-0123456789-abcdef"},
		"short runner token":       {"SKGATE_RUNNER_TOKEN": "short"},
		"issuer equals authorizer": {"SKGATE_AUTHORIZER_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_EVALUATION_ISSUER_TOKEN": "shared-token-0123456789-abcdef"},
		"issuer equals admin":      {"SKGATE_EVALUATION_ISSUER_TOKEN": admin},
	} {
		if _, err := buildAuthenticator(admin, "", "", env(m)); err == nil || !strings.Contains(err.Error(), "SKGATE_") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

// The four roles that had no static credential: each env token authenticates as exactly its role, and none may repeat another credential.
func TestEvaluatorPromoterReviewerAndAuditorHaveTheirOwnTokens(t *testing.T) {
	admin := "admin-token-0123456789-abcdef"
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	roles := map[string]struct {
		token string
		role  auth.Role
	}{
		"SKGATE_EVALUATOR_TOKEN":         {"evaluator-token-0123456789-abcd", auth.RoleEvaluator},
		"SKGATE_PROMOTER_TOKEN":          {"promoter-token-0123456789-abcde", auth.RolePromoter},
		"SKGATE_SECURITY_REVIEWER_TOKEN": {"reviewer-token-0123456789-abcde", auth.RoleSecurityReviewer},
		"SKGATE_AUDITOR_TOKEN":           {"auditor-token-0123456789-abcdef", auth.RoleAuditor},
		"SKGATE_VIEWER_TOKEN":            {"viewer-token-0123456789-abcdefg", auth.RoleViewer},
	}
	all := map[string]string{}
	for name, r := range roles {
		all[name] = r.token
	}
	a, err := buildAuthenticator(admin, "", "", env(all))
	if err != nil {
		t.Fatal(err)
	}
	for name, r := range roles {
		got, err := a.Authenticate("Bearer " + r.token)
		if err != nil || got != r.role {
			t.Errorf("%s: role %q err %v, want %q", name, got, err, r.role)
		}
		if auth.HasPermission(got, auth.RoleAdmin) {
			t.Errorf("%s holds the admin permission", name)
		}
	}
	if auth.HasPermission(auth.RoleEvaluator, auth.RolePromoter) || auth.HasPermission(auth.RoleEvaluator, auth.RoleSecurityReviewer) ||
		auth.HasPermission(auth.RolePromoter, auth.RoleEvaluator) || auth.HasPermission(auth.RoleAuditor, auth.RoleEvaluator) {
		t.Error("evaluator, promoter and auditor must not hold each other's permission")
	}
	for _, r := range []auth.Role{auth.RoleEvaluator, auth.RolePromoter, auth.RoleAuditor, auth.RoleSecurityReviewer, auth.RoleRunner, auth.RoleAuthorizer,
		auth.RoleEvaluationIssuer} {
		if auth.HasPermission(auth.RoleViewer, r) {
			t.Errorf("a viewer holds the %s permission", r)
		}
	}
	// none configured: only the admin token exists, exactly as before
	a, err = buildAuthenticator(admin, "", "", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Authenticate("Bearer evaluator-token-0123456789-abcd"); err == nil {
		t.Error("an unconfigured evaluator token authenticated")
	}
	for name, m := range map[string]map[string]string{
		"evaluator equals admin":     {"SKGATE_EVALUATOR_TOKEN": admin},
		"evaluator equals runner":    {"SKGATE_RUNNER_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_EVALUATOR_TOKEN": "shared-token-0123456789-abcdef"},
		"promoter equals evaluator":  {"SKGATE_EVALUATOR_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_PROMOTER_TOKEN": "shared-token-0123456789-abcdef"},
		"reviewer equals authorizer": {"SKGATE_AUTHORIZER_TOKEN": "shared-token-0123456789-abcdef", "SKGATE_SECURITY_REVIEWER_TOKEN": "shared-token-0123456789-abcdef"},
		"auditor equals admin":       {"SKGATE_AUDITOR_TOKEN": admin},
		"short evaluator token":      {"SKGATE_EVALUATOR_TOKEN": "short"},
	} {
		if _, err := buildAuthenticator(admin, "", "", env(m)); err == nil || !strings.Contains(err.Error(), "SKGATE_") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

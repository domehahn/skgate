package admission

import (
	"slices"

	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/semver"
)

// VersionDecision applies the skillspec pre-release contract (docs/prerelease.md, contract version 1, sections 1-3) to an admission request.
// It returns "" when the version check passes, otherwise the deny code and reason. Order: missing version (production only), grammar
// (strict SemVer 2.0.0, no build metadata), pre-release in production (an environment named production/prod or a production gate), pre-release
// in a non-production environment that the policy does not authorize. The configuration rule (3.3) is enforced by policy.Validate.
func VersionDecision(version, environment string, production bool, authorized []string) (string, string) {
	prod := production || policy.IsProductionEnvironment(environment)
	if version == "" {
		if prod {
			return "SKGATE-SUBJECT-VERSION-MISSING", "a production gate needs the subject version to refuse pre-releases"
		}
		return "", ""
	}
	pre, err := semver.IsPrerelease(version)
	switch {
	case err != nil:
		return "SKGATE-SUBJECT-VERSION-INVALID", err.Error()
	case pre && prod:
		return "SKGATE-PRERELEASE-IN-PRODUCTION", "version " + version + " is a pre-release: a production gate admits stable versions only"
	case pre && !slices.Contains(authorized, environment):
		return "SKGATE-PRERELEASE-NOT-AUTHORIZED", "version " + version + " is a pre-release and environment \"" + environment +
			"\" is not authorized for pre-releases (policy assurance.prerelease_environments)"
	}
	return "", ""
}

// SignedVersionDecision applies section 4: a signed version must equal the admitted one; a policy may require that the evidence carries one.
func SignedVersionDecision(signed, version string, require bool) (string, string) {
	if signed != "" && signed != version {
		return "SKGATE-EVIDENCE-SUBJECT-MISMATCH", "the signed evidence names another version than the request"
	}
	if signed == "" && require {
		return "SKGATE-SUBJECT-VERSION-UNSIGNED", "the policy requires the subject version from the signed evidence (subject.version), and it carries none"
	}
	return "", ""
}

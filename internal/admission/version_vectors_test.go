package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/domehahn/skgate/internal/policy"
)

// The shared vectors of the skillspec pre-release contract (skillspec vectors/prerelease-admission.json, contract version 1), vendored
// byte-for-byte. Update both together: the digest pins the copy against silent edits.
const prereleaseVectorsSHA256 = "19135744d4233393456f0dfa556ec0bfcb340476d33357092a9eadef9f0b00ce"

var contractCode = map[string]string{
	"SKGATE-SUBJECT-VERSION-INVALID":   "version-invalid",
	"SKGATE-SUBJECT-VERSION-MISSING":   "version-missing",
	"SKGATE-PRERELEASE-IN-PRODUCTION":  "prerelease-in-production",
	"SKGATE-PRERELEASE-NOT-AUTHORIZED": "prerelease-not-authorized",
	"SKGATE-EVIDENCE-SUBJECT-MISMATCH": "evidence-version-mismatch",
	"SKGATE-SUBJECT-VERSION-UNSIGNED":  "evidence-version-unsigned",
}

func TestSkillspecPrereleaseVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/skillspec-prerelease-admission.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != prereleaseVectorsSHA256 {
		t.Fatalf("vendored vectors changed without updating the pinned digest")
	}
	var doc struct {
		Contract        int      `json:"contract"`
		ProductionNames []string `json:"production_names"`
		Vectors         []struct {
			Name                 string   `json:"name"`
			Version              *string  `json:"version"`
			Environment          string   `json:"environment"`
			Authorized           []string `json:"authorized"`
			ProductionMode       bool     `json:"production_mode"`
			SignedVersion        *string  `json:"signed_version"`
			RequireSignedVersion bool     `json:"require_signed_version"`
			Expect               string   `json:"expect"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Contract != 1 || len(doc.Vectors) < 20 {
		t.Fatalf("unexpected vector file: contract %d, %d vectors", doc.Contract, len(doc.Vectors))
	}
	for _, n := range doc.ProductionNames {
		if !policy.IsProductionEnvironment(n) {
			t.Errorf("%q is a production name in the contract but not in skgate", n)
		}
	}
	for _, v := range doc.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			got := "admit"
			// 3.3: policy.Validate refuses a prerelease_environments entry that is a production environment
			if slices.ContainsFunc(v.Authorized, policy.IsProductionEnvironment) {
				got = "config-production-authorized"
			} else {
				version := ""
				if v.Version != nil {
					version = *v.Version
				}
				code, _ := VersionDecision(version, v.Environment, v.ProductionMode, v.Authorized)
				if code == "" && version != "" {
					signed := ""
					if v.SignedVersion != nil {
						signed = *v.SignedVersion
					}
					code, _ = SignedVersionDecision(signed, version, v.RequireSignedVersion)
				}
				if code != "" {
					got = contractCode[code]
					if got == "" {
						t.Fatalf("code %s has no contract mapping", code)
					}
				}
			}
			if got != v.Expect {
				t.Fatalf("got %s, want %s", got, v.Expect)
			}
		})
	}
}

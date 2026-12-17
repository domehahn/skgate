package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func attestedEvalPolicy(t *testing.T) Policy {
	t.Helper()
	p := evalPolicy(t)
	p.Evaluation.ADPHarness = &ADPHarnessPolicy{DriverDigests: []string{"sha256:" + strings.Repeat("d", 64)}}
	p.Evaluation.ProviderModel = &ProviderModelPolicy{Enabled: true, MaxRequests: 40, MaxInputTokens: 200000, MaxOutputTokens: 30000,
		Attestation: &ModelAttestationPolicy{KeyIDs: []string{"sha256:" + strings.Repeat("f", 64)}, Providers: []AttestedProvider{{
			Provider: "scaleway", Host: "api.scaleway.ai", Project: "11111111-2222-4333-8444-555555555555", ModelRefs: []string{"scaleway/mistral-small"},
			RegistryDigests: []string{strings.Repeat("e", 64)},
		}}}}
	return p
}

func TestModelAttestationPolicyValidates(t *testing.T) {
	p := attestedEvalPolicy(t)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// project may be empty (a provider without projects); attestation is admission policy and does not need issuance enabled
	p.Evaluation.ProviderModel.Attestation.Providers[0].Project = ""
	p.Evaluation.ProviderModel.Enabled, p.Evaluation.ProviderModel.MaxRequests = false, 0
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// the JSON shape of the contract loads strictly
	raw := `{"enabled":false,"max_requests":0,"max_input_tokens":0,"max_output_tokens":0,"attestation":{"key_ids":["sha256:` + strings.Repeat("f", 64) +
		`"],"providers":[{"provider":"scaleway","host":"api.scaleway.ai","project":"","model_refs":["m"],"registry_digests":["` + strings.Repeat("e", 64) + `"]}]}}`
	var pm ProviderModelPolicy
	if err := json.Unmarshal([]byte(raw), &pm); err != nil || pm.Attestation == nil || len(pm.Attestation.Providers) != 1 {
		t.Fatalf("%v %+v", err, pm)
	}
}

func TestModelAttestationPolicyRefusals(t *testing.T) {
	hex := strings.Repeat("e", 64)
	for name, c := range map[string]struct {
		mut  func(p *Policy)
		want string
	}{
		"driver digests empty":    {func(p *Policy) { p.Evaluation.ADPHarness.DriverDigests = nil }, "driver_digests"},
		"driver digest malformed": {func(p *Policy) { p.Evaluation.ADPHarness.DriverDigests = []string{hex} }, "driver_digests"},
		"driver digest uppercase": {func(p *Policy) { p.Evaluation.ADPHarness.DriverDigests = []string{"sha256:" + strings.Repeat("D", 64)} }, "driver_digests"},
		"driver digest twice":     {func(p *Policy) { d := "sha256:" + hex; p.Evaluation.ADPHarness.DriverDigests = []string{d, d} }, "twice"},
		"no key ids":              {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.KeyIDs = nil }, "key_ids"},
		"key id malformed":        {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.KeyIDs = []string{"provider-key"} }, "key_ids"},
		"key id is a runner key":  {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.KeyIDs = []string{p.Evaluation.RunnerKeys[0]} }, "one purpose"},
		"key id is a trusted key": {func(p *Policy) {
			p.Evaluation.ProviderModel.Attestation.KeyIDs = []string{p.Signatures.TrustedKeys[0].ID}
		}, "key_ids"},
		"no providers":        {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers = nil }, "providers"},
		"provider empty":      {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].Provider = "" }, "provider"},
		"host with scheme":    {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].Host = "https://api.scaleway.ai" }, "host"},
		"host with port":      {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].Host = "api.scaleway.ai:443" }, "host"},
		"host empty":          {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].Host = "" }, "host"},
		"project not a uuid":  {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].Project = "my-project" }, "project"},
		"no model refs":       {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].ModelRefs = nil }, "model_refs"},
		"empty model ref":     {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].ModelRefs = []string{""} }, "model_refs"},
		"no registry digests": {func(p *Policy) { p.Evaluation.ProviderModel.Attestation.Providers[0].RegistryDigests = nil }, "registry_digests"},
		"registry digest prefixed": {func(p *Policy) {
			p.Evaluation.ProviderModel.Attestation.Providers[0].RegistryDigests = []string{"sha256:" + hex}
		}, "registry_digests"},
		"registry digest short": {func(p *Policy) {
			p.Evaluation.ProviderModel.Attestation.Providers[0].RegistryDigests = []string{hex[:63]}
		}, "registry_digests"},
	} {
		p := attestedEvalPolicy(t)
		c.mut(&p)
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want an error naming %q)", name, err, c.want)
		}
	}
}

func TestAttestedProviderMatchesExactly(t *testing.T) {
	a := AttestedProvider{Provider: "scaleway", Host: "api.scaleway.ai", Project: "", ModelRefs: []string{"m1", "m2"}, RegistryDigests: []string{"r1"}}
	if !a.Authorizes("scaleway", "api.scaleway.ai", "", "m2", "r1") {
		t.Fatal("exact match refused")
	}
	for _, c := range [][5]string{{"Scaleway", "api.scaleway.ai", "", "m1", "r1"}, {"scaleway", "API.scaleway.ai", "", "m1", "r1"}, {"scaleway", "api.scaleway.ai", "x", "m1", "r1"},
		{"scaleway", "api.scaleway.ai", "", "m3", "r1"}, {"scaleway", "api.scaleway.ai", "", "m1", "r2"}} {
		if a.Authorizes(c[0], c[1], c[2], c[3], c[4]) {
			t.Errorf("%v accepted", c)
		}
	}
}

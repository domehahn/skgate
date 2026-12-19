#!/usr/bin/env python3
"""Mutation check for the Evaluation Issuer and the verified-evaluation derivation.

Breaks each security-relevant check once, requires that the named test selection fails, restores the file byte for byte.
usage: scripts/mutation_check_evaluation.py [--no-postgres]   (the PostgreSQL / two-process mutants need docker and take minutes)
Exit status 0 only if every mutant was killed.
"""
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NO_PG = "--no-postgres" in sys.argv

ADM, API, POL, ATT = "./internal/admission", "./internal/api", "./internal/policy", "./internal/crypto/attestation"
PG_STORE = "./internal/store -run TestParallelConsumersOnlyMaxUsesWin|TestConsumeOnceThenRefused|TestGlobalRevocation"
PG_PROC = "./cmd/skgate -run TestEvaluationAuthorizationSingleUseAcrossTwoSkgateProcessesOnPostgres"

# (name, file, old, new, test selector, needs postgres)
M = [
    ("derive: insufficient coverage counts as executed", "internal/admission/evaluation.go", "case !executedAllRequired || !coverageSufficient:", "case !executedAllRequired:", ADM, False),
    ("derive: complete-and-negative counts as executed", "internal/admission/evaluation.go", "case !passed:", "case false:", ADM, False),
    ("derive: incomplete run counts as executed", "internal/admission/evaluation.go", "case !executedAllRequired || !coverageSufficient:", "case coverageSufficient && false:", ADM, False),
    ("verify: package digest not compared", "internal/admission/evaluation.go", "if ev.Subject.PackageDigest != packageDigest {", "if false {", ADM, False),
    ("verify: tree digest not compared", "internal/admission/evaluation.go", "if ev.Subject.TreeDigest != treeDigest || ev.Subject.ArtifactDigest != treeDigest {", "if false {", ADM, False),
    ("verify: evidence-provider key accepted as verifier", "internal/admission/evaluation.go", "use := attestation.KeyUse{Purpose: attestation.PurposeEvaluationVerifier,", "use := attestation.KeyUse{Purpose: attestation.PurposeEvidenceProvider,", ADM, False),
    ("verify: payload type not bound", "internal/admission/evaluation.go", "use, VerifiedEvaluationPayloadType, 1, now)", 'use, "", 1, now)', ADM, False),
    ("verify: expiry not enforced", "internal/admission/evaluation.go", "if !now.Before(exp) {", "if false {", ADM, False),
    ("verify: verifier_key_id not compared", "internal/admission/evaluation.go", "if ev.VerifierKeyID != res.KeyID {", "if false {", ADM, False),
    ("verify: duplicate members accepted", "internal/admission/evaluation.go", "if err := attestation.RejectDuplicateKeys(res.Payload); err != nil {", "if err := attestation.RejectDuplicateKeys(res.Payload); false && err != nil {", ADM, False),
    ("verify: unknown members accepted", "internal/admission/evaluation.go", "dec.DisallowUnknownFields()", "", ADM, False),
    ("verify: key scope (artifact namespace) ignored", "internal/admission/evaluation.go", "if !attestation.PermitsSubject(p.Signatures.TrustedKeys, res.KeyID, use) {", "if false {", ADM, False),
    ("verify: schema version not checked", "internal/admission/evaluation.go", "if ev.SchemaVersion != verifiedEvaluationSchema {", "if false {", ADM, False),
    ("verify: passed without executed_all_required accepted", "internal/admission/evaluation.go", "if ev.Passed && !ev.ExecutedAllRequired {", "if false {", ADM, False),
    ("verify: executed_all_required not cross-checked with counts", "internal/admission/evaluation.go", "ev.Counts.Required <= 0 || ev.Counts.Executed < ev.Counts.Required", "false", ADM, False),
    ("E07: legacy (non-pipeline) evidence satisfies require_complete", "internal/admission/evaluator.go", "if a.Signed && !a.SemanticallyChecked && (e.Policy.Assurance.RequireComplete || e.Production) {", "if false {", ADM, False),
    ("E07: missing SBOM admitted under require_sbom", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireSBOM && a.SBOMDigest == \"\" {", "if false {", ADM, False),
    ("E07: SBOM bom_digest not recomputed", "internal/admission/evidence.go", "if got := digest.Bytes(canon); got != b.BOMDigest {", "if got := digest.Bytes(canon); false && got != b.BOMDigest {", ADM, False),
    ("E07: SBOM tree binding not checked", "internal/admission/evidence.go", "case treeDigest == \"\" || b.TreeDigest != treeDigest:", "case false:", ADM, False),
    ("E07: SBOM package binding not checked", "internal/admission/evidence.go", "case b.PackageDigest != packageDigest:", "case false:", ADM, False),
    ("E07: unpinned evaluation spec counts in production", "internal/admission/evaluator.go", "if derr == nil && productionGate && !specPinned(e.Policy.Evaluation, res) {", "if false {", ADM, False),
    ("E07: suite digest not part of the pin", "internal/admission/evaluator.go", "return ps.SpecDigest == res.SpecDigest && ps.SuiteDigest == res.SuiteDigest", "return ps.SpecDigest == res.SpecDigest", ADM, False),
    ("E07: production does not require require_sbom", "internal/policy/policy.go", "if !p.Assurance.RequireSBOM {", "if false {", POL, False),
    ("E07: production does not require signatures.required", "internal/policy/policy.go", "if !p.Signatures.Required {\n\t\tmissing", "if false {\n\t\tmissing", POL, False),
    ("E07: production does not require provenance.required", "internal/policy/policy.go", "if !p.Provenance.Required {", "if false {", POL, False),
    ("E07: status ignores a policy change", "internal/api/server.go", "case d.PolicyDigest != admission.PolicyDigest(s.evaluator.Policy):\n\t\t\t// Continuous trust", "case false:\n\t\t\t// Continuous trust", API, False),
    ("E07: consume ignores a policy change", "internal/api/authorization.go", "case d.PolicyDigest != admission.PolicyDigest(s.evaluator.Policy):\n\t\t\twriteErr(w, 409, \"SKGATE-POLICY-CHANGED\", \"the policy changed since the admission decision: re-evaluate the artifact before running it\")", "case false:\n\t\t\twriteErr(w, 409, \"SKGATE-POLICY-CHANGED\", \"x\")", API, False),
    ("admission: failed evaluation does not deny", "internal/admission/evaluator.go", "case res.Check == EvaluationFailed:", "case false:", ADM, False),
    ("admission: incomplete evaluation does not deny", "internal/admission/evaluator.go", "case res.Check == EvaluationSkipped:", "case false:", ADM, False),
    ("admission: missing evaluation not denied", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireEvaluation || req.Evidence.VerifiedEvaluation != nil {", "if e.Policy.Assurance.RequireEvaluation && req.Evidence.VerifiedEvaluation != nil {", ADM, False),
    ("admission: presented evaluation ignored when not required", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireEvaluation || req.Evidence.VerifiedEvaluation != nil {", "if e.Policy.Assurance.RequireEvaluation {", ADM, False),
    ("admission: evaluation replaces require_complete", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireComplete && !a.Complete {", "if e.Policy.Assurance.RequireComplete && !a.Complete && req.Evidence.VerifiedEvaluation == nil {", ADM, False),
    ("purpose: evaluation-verifier not a valid purpose", "internal/crypto/attestation/attestation.go", " || p == PurposeEvaluationVerifier", "", POL, False),
    ("policy: assurance-* allowed as admission environment", "internal/policy/policy.go", "if strings.HasPrefix(e, AssuranceEnvironmentPrefix) {", "if false {", POL, False),
    ("policy: require_evaluation without verifier key accepted", "internal/policy/policy.go", "if n == 0 {", "if false {", POL, False),
    ("issuer: writable workspace not gated", "internal/api/evaluation.go", "if in.WorkspaceWrite && !ev.AllowWorkspaceWrite {", "if false {", API, False),
    ("issuer: revoked artifact still issued", "internal/api/evaluation.go", "if revoked || quarantined {", "if false {", API, False),
    ("issuer: issuable by the production authorizer", "internal/api/server.go", "s.requireRole(auth.RoleEvaluationIssuer,", "s.requireRole(auth.RoleAuthorizer,", API, False),
    ("store(file): single use not enforced", "internal/store/file_auth.go", "if len(mine) >= a.MaxUses {", "if false {", API, False),
    ("store(file): global revocation ignored", "internal/store/file.go", 'revs, err := fs.GetRevocations("")\n\tif err != nil {\n\t\treturn false, err', 'revs, err := fs.GetRevocations(env)\n\tif err != nil {\n\t\treturn false, err', "./internal/store -run TestGlobalRevocation", False),
    ("store(postgres): single use not enforced", "internal/store/postgres_auth.go", "if used >= a.MaxUses {", "if false {", PG_STORE, True),
    ("policy: malformed executable pin accepted", "internal/policy/policy.go", 'if pin.SHA256 != "" && !sha256Pin.MatchString(pin.SHA256) {', "if false {", POL, False),
    ("issuer: more than one use", "internal/api/evaluation.go", "Commands: []string{fp}, MaxUses: 1,", "Commands: []string{fp}, MaxUses: 2,", API, False),
    ("issuer: network allowed", "internal/api/evaluation.go", 'Capabilities: evalCapabilites{Network: "none",', 'Capabilities: evalCapabilites{Network: "allowed",', API, False),
    ("issuer: secrets granted", "internal/api/evaluation.go", "Secrets: []string{},", 'Secrets: []string{"TOKEN"},', API, False),
    ("issuer: authorization carries a production environment", "internal/api/evaluation.go", "Purpose: \"evaluation\", Environment: ev.Environment, Audience: audience,", "Purpose: \"evaluation\", Environment: \"production\", Audience: audience,", API, False),
    ("issuer: timeout limit not carried", "internal/api/evaluation.go", "TimeoutSeconds: ev.Limits.TimeoutSeconds,", "TimeoutSeconds: 0,", API, False),
    ("issuer: execution budget not carried", "internal/api/evaluation.go", "MaxExecutions: ev.Limits.MaxExecutions}, Executables:", "MaxExecutions: 0}, Executables:", API, False),
    ("issuer: not bound to the tree digest", "internal/api/evaluation.go", "ArtifactDigest: in.ArtifactDigest, PackageDigest: in.PackageDigest, SpecDigest", "ArtifactDigest: in.PackageDigest, PackageDigest: in.PackageDigest, SpecDigest", API, False),
    ("issuer: spec not pinned accepted", "internal/api/evaluation.go", "if !pinned(ev.PinnedSpecs, in.SpecDigest, in.SuiteDigest) {", "if false {", API, False),
    ("issuer: unlisted runner key accepted", "internal/api/evaluation.go", "if !slices.Contains(ev.RunnerKeys, in.RunnerKeyID) {", "if false {", API, False),
    ("issuer: spec author may be the artifact author", "internal/api/evaluation.go", "case in.ArtifactAuthor == in.SpecAuthor:", "case false:", API, False),
    ("issuer: requester may be an author", "internal/api/evaluation.go", "case principal.Subject == in.ArtifactAuthor || principal.Subject == in.SpecAuthor:", "case false:", API, False),
    ("issuer: different request for the same run accepted", "internal/api/evaluation.go", "if existing && (len(stored.Commands) != 1 || stored.Commands[0] != fp) {", "if false {", API, False),
    ("store(postgres): single use not enforced across processes", "internal/store/postgres_auth.go", "if used >= a.MaxUses {", "if false {", "./internal/multiproc -run TestSingleUseAuthorizationIsConsumedOnceAcrossProcesses", True),
    ("store(postgres): digest/extra id advisory lock removed", "internal/store/postgres_auth.go", "if err = lockDigest(tx, id); err != nil {", "if false {", "./internal/store -run TestRevocationRace|TestPostgresConsumeWaitsForAnOpenRevocation", True),
    ("semantics: critical count not compared", "internal/admission/evidence.go", "if crit != ev.Scan.CriticalCount ||", "if false ||", ADM, False),
    ("semantics: medium count not compared", "internal/admission/evidence.go", "med != ev.Scan.MediumCount ||", "false ||", ADM, False),
    ("semantics: high count not compared", "internal/admission/evidence.go", "high != ev.Scan.HighCount ||", "false ||", ADM, False),
    ("semantics: low count not compared", "internal/admission/evidence.go", "|| low != ev.Scan.LowCount {", "|| false {", ADM, False),
    ("semantics: a failed check counts as executed", "internal/admission/evidence.go", '\t\tcase "executed":\n\t\tcase "skipped", "failed":', '\t\tcase "executed", "failed":\n\t\tcase "skipped":', ADM, False),
    # cycle 3: pinned executables, stand-in evaluations
    ("policy: evaluation executables not required", "internal/policy/policy.go", "if len(ev.Executables) == 0 || len(ev.Executables) > 32 {", "if false {", POL, False),
    ("policy: executable pin may be a path", "internal/policy/policy.go", "x.Name != filepath.Base(x.Name) ||", "false ||", POL, False),
    ("issuer: pinned executables not carried", "internal/api/evaluation.go", ", Executables: exePins(ev.Executables)},", "},", API, False),
    ("admission: stand-in evaluation counts", "internal/admission/evaluator.go", "case derr == nil && res.HarnessAdapter != ScriptedHarnessAdapter &&", "case false && res.HarnessAdapter != ScriptedHarnessAdapter &&", ADM, False),
    ("admission: stand-in accepted for any environment", "internal/admission/evaluator.go", "slices.Contains(e.Policy.Assurance.StandInEnvironments, req.Environment)", "true", ADM, False),
    ("policy: production accepts stand-in environments", "internal/policy/policy.go", "if len(p.Assurance.StandInEnvironments) > 0 {", "if false {", POL, False),
    ("policy: stand-in environment named production accepted", "internal/policy/policy.go", 'case "production", "prod":\n\t\treturn true', 'case "\x00":\n\t\treturn true', ADM + " " + POL, False),
    # adp-harness: production rests on the ADP agent harness with a real model, never on a purely scripted evaluation
    ("admission: scripted-only evaluation counts for production", "internal/admission/evaluator.go", "res.HarnessAdapter == ScriptedHarnessAdapter && productionGate:", "false && productionGate:", ADM, False),
    ("admission: --production server does not apply the production rule", "internal/admission/evaluator.go", "productionGate := e.Production || policy.IsProductionEnvironment(req.Environment)", "productionGate := policy.IsProductionEnvironment(req.Environment)", ADM, False),
    ("admission: adp-harness without provider model counts", "internal/admission/evaluator.go", "res.HarnessAdapter == ADPHarnessAdapter && res.ModelMode != ProviderModelMode:", "false:", ADM, False),
    ("admission: adp-harness bridge not checked", "internal/admission/evaluator.go", "res.HarnessAdapter == ADPHarnessAdapter && res.Bridge != ADPHarnessBridge:", "false:", ADM, False),
    ("admission: agent bridge accepted for a scripted evaluation", "internal/admission/evaluator.go", "res.HarnessAdapter != ADPHarnessAdapter && res.Bridge != NativeEvaluationBridge:", "res.HarnessAdapter != ADPHarnessAdapter && res.Bridge != NativeEvaluationBridge && res.Bridge != ADPHarnessBridge:", ADM, False),
    # model-call attestation: a provider-model evaluation counts for production only with a pinned driver, attested calls, an authorized provider and runner
    ("admission: attestation rules not applied in production", "internal/admission/evaluator.go", "\t\t\tcase len(adpDenials) > 0:", "\t\t\tcase false:", ADM, False),
    ("admission: unpinned driver accepted", "internal/admission/evaluator.go", 'if res.DriverDigest == "" || !slices.Contains(drivers, res.DriverDigest) {', "if false {", ADM, False),
    ("admission: missing model binding accepted", "internal/admission/evaluator.go", "\tcase b == nil:\n\t\tout = append(", "\tcase b == nil && false:\n\t\tout = append(", ADM, False),
    ("admission: zero attested calls accepted", "internal/admission/evaluator.go", "case b.Calls <= 0 || len(b.AttestationKeyIDs) == 0:", "case b.Calls < 0:", ADM, False),
    ("admission: unlisted attestation key accepted", "internal/admission/evaluator.go", "if !slices.Contains(att.KeyIDs, id) {", "if false {", ADM, False),
    ("admission: unauthorized provider accepted", "internal/admission/evaluator.go", "return p.Authorizes(b.Provider, b.Host, b.Project, b.ModelRef, b.RegistryDigest)", "return true", ADM, False),
    ("admission: unlisted runner accepted", "internal/admission/evaluator.go", 'if res.RunnerKeyID == "" || !slices.Contains(runners, res.RunnerKeyID) {', "if false {", ADM, False),
    ("admission: attestation rules applied outside production", "internal/admission/evaluator.go", "if derr == nil && productionGate && res.HarnessAdapter == ADPHarnessAdapter", "if derr == nil && res.HarnessAdapter == ADPHarnessAdapter", ADM, False),
    ("policy: attested provider host not compared", "internal/policy/policy.go", "a.Provider == provider && a.Host == host && a.Project == project", "a.Provider == provider && a.Project == project", ADM + " " + POL, False),
    ("policy: malformed driver digest accepted", "internal/policy/policy.go", "if !sha256Pin.MatchString(v) {\n\t\t\treturn fmt.Errorf(\"%s[%d]", "if false {\n\t\t\treturn fmt.Errorf(\"%s[%d]", POL, False),
    ("policy: attestation key shared with a runner key", "internal/policy/policy.go", "if p.Evaluation != nil && slices.Contains(p.Evaluation.RunnerKeys, id) {", "if false {", POL, False),
    ("verify: malformed model binding accepted", "internal/admission/evaluation.go", "if err := ev.ModelBinding.validate(); err != nil {", "if err := ev.ModelBinding.validate(); false && err != nil {", ADM, False),
    ("issuer: provider model issued without policy enablement", "internal/api/evaluation.go", "if !ev.ProviderModelEnabled() {", "if false {", API, False),
    ("issuer: provider budget not carried", "internal/api/evaluation.go", "Model: in.Model, ModelBudget: budget,", "Model: in.Model,", API, False),
    ("issuer: model not bound into the run fingerprint", "internal/api/evaluation.go", 'members = append(members, "model:"+evalModelProvider)', "_ = members", API, False),
    ("policy: provider model enabled without a budget", "internal/policy/policy.go", "case pm.Enabled && (pm.MaxRequests <= 0 || pm.MaxInputTokens <= 0 || pm.MaxOutputTokens <= 0):", "case false:", POL, False),
    # cycle 2: production trust registry, atomic revocation at consume, semantic evidence verification, trust bundle rollback protection
    ("production: trust bundle not required", "internal/policy/policy.go", "if !p.Signatures.TrustBundle {\n\t\treturn fmt.Errorf(\"production requires", "if false {\n\t\treturn fmt.Errorf(\"production requires", "./cmd/skgate -run ProductionRefuses", False),
    ("production: inline keys next to a registry accepted", "internal/policy/policy.go", "if p.Signatures.TrustBundle && !p.registryApplied {", "if false {", POL, False),
    ("consume: key/evidence ids not handed to the store", "internal/api/authorization.go", "store.ConsumeInput{ExtraRevocationIDs: extra,", "store.ConsumeInput{", API, False),
    ("store(file): extra revocation ids ignored", "internal/store/file_auth.go", "if slices.Contains(ids, r.Digest) && (r.Environment == \"\" || r.Environment == a.Environment) {", "if r.Digest == a.ArtifactDigest && (r.Environment == \"\" || r.Environment == a.Environment) {", "./internal/store -run TestConsumeRefusedWhenAnExtraIdentifier", False),
    ("store(file): extra quarantine ids ignored", "internal/store/file_auth.go", "if slices.Contains(ids, q.Digest) &&", "if q.Digest == a.ArtifactDigest &&", "./internal/store -run TestConsumeRefusedWhenAnExtraIdentifierIsQuarantined", False),
    ("store(postgres): extra revocation ids not checked in the consume transaction", "internal/store/postgres_auth.go", "for _, id := range append([]string{a.ArtifactDigest}, in.ExtraRevocationIDs...) {", "for _, id := range []string{a.ArtifactDigest} {", "./internal/store -run TestConsumeRefusedWhenAnExtraIdentifier", True),
    ("store(postgres): extra ids not locked (check without lock)", "internal/store/postgres_auth.go", "lockIDs := append([]string{in.ArtifactDigest}, in.ExtraRevocationIDs...)", "lockIDs := []string{in.ArtifactDigest}", "./internal/store -run TestPostgresConsumeWaitsForAnOpenRevocationOfTheEvidenceKey", True),
    ("semantics: complete not re-derived", "internal/admission/evidence.go", "if derived != ev.Complete {", "if false {", ADM, False),
    
    ("semantics: signer key id not compared", "internal/admission/evidence.go", "ev.Pipeline.SignerKeyID != signerKeyID {", "false {", ADM, False),
    ("semantics: duplicate checks make evidence complete", "internal/admission/evidence.go", "if n > 1 || !slices.Contains(pipelineBaseline, id) {", "if false {", ADM, False),
    ("semantics: unrequired check counts as complete", "internal/admission/evidence.go", "if !c.Required {\n\t\t\tderived = false", "if false {\n\t\t\tderived = false", ADM, False),
    
    ("trustbundle: rollback accepted (version equal)", "internal/trustbundle/trustbundle.go", "case v.Bundle.Version <= cur.Version:", "case v.Bundle.Version < cur.Version:", "./internal/trustbundle", False),
    ("trustbundle: fork accepted (previous digest not chained)", "internal/trustbundle/trustbundle.go", "case v.Bundle.PreviousDigest != cur.Digest:", "case false:", "./internal/trustbundle", False),
    ("trustbundle: implicit first install accepted", "internal/trustbundle/trustbundle.go", "case cur == nil && !genesis:", "case false:", "./internal/trustbundle", False),
    ("trustbundle: expired registry accepted", "internal/trustbundle/trustbundle.go", "if !now.Before(exp) {", "if false {", "./internal/trustbundle", False),
    ("trustbundle: genesis over an installed state accepted", "internal/trustbundle/trustbundle.go", "case genesis:\n\t\treturn errors.New(\"--trust-genesis is only valid", "case false:\n\t\treturn errors.New(\"--trust-genesis is only valid", "./internal/trustbundle", False),
    ("trustbundle: not signed by a pinned root accepted", "internal/trustbundle/trustbundle.go", "if rootID == \"\" {", "if false {", "./internal/trustbundle", False),
    ("revocation: evidence key revocation ignored at issuance", "internal/api/server.go", "ids = append(ids, \"key:\"+d.EvidenceKeyID)", "_ = d.EvidenceKeyID", API, False),
]


def run(sel):
    p = subprocess.run(["go", "test", "-count=1"] + shlex.split(sel), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    # a killed run (timeout, coordinator) must still restore the mutated file: SIGTERM/SIGHUP become an exception so the finally blocks run
    import signal
    for sg in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sg, lambda *a: sys.exit(143))
    killed = survived = skipped = 0
    for name, f, old, new, sel, pg in M:
        if os.environ.get('MUT_ONLY') and not any(o in name for o in os.environ['MUT_ONLY'].split('|')):
            continue  # MUT_ONLY=a|b runs only the mutants whose name contains one of the parts
        if pg and NO_PG:
            print(f"SKIP     {name}  (--no-postgres)")
            skipped += 1
            continue
        path = ROOT / f
        orig = path.read_bytes()
        n = orig.decode().count(old)
        if n != 1:
            print(f"BROKEN   {name}: pattern occurs {n} times in {f}")
            survived += 1
            continue
        try:
            path.write_text(orig.decode().replace(old, new))
            rc, tail = run(sel)
        finally:
            path.write_bytes(orig)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived} skipped={skipped}")
    sys.exit(1 if survived else 0)


main()

#!/usr/bin/env python3
"""Mutation check for the Evaluation Issuer and the verified-evaluation derivation.

Breaks each security-relevant check once, requires that the named test selection fails, restores the file byte for byte.
usage: scripts/mutation_check_evaluation.py [--no-postgres]   (the PostgreSQL / two-process mutants need docker and take minutes)
Exit status 0 only if every mutant was killed.
"""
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
    ("admission: failed evaluation does not deny", "internal/admission/evaluator.go", "case res.Check == EvaluationFailed:", "case false:", ADM, False),
    ("admission: incomplete evaluation does not deny", "internal/admission/evaluator.go", "case res.Check == EvaluationSkipped:", "case false:", ADM, False),
    ("admission: missing evaluation not denied", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireEvaluation || req.Evidence.VerifiedEvaluation != nil {", "if e.Policy.Assurance.RequireEvaluation && req.Evidence.VerifiedEvaluation != nil {", ADM, False),
    ("admission: presented evaluation ignored when not required", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireEvaluation || req.Evidence.VerifiedEvaluation != nil {", "if e.Policy.Assurance.RequireEvaluation {", ADM, False),
    ("admission: evaluation replaces require_complete", "internal/admission/evaluator.go", "if e.Policy.Assurance.RequireComplete && !a.Complete {", "if e.Policy.Assurance.RequireComplete && !a.Complete && req.Evidence.VerifiedEvaluation == nil {", ADM, False),
    ("purpose: evaluation-verifier not a valid purpose", "internal/crypto/attestation/attestation.go", " || p == PurposeEvaluationVerifier", "", POL, False),
    ("policy: assurance-* allowed as admission environment", "internal/policy/policy.go", "if strings.HasPrefix(e, AssuranceEnvironmentPrefix) {", "if false {", POL, False),
    ("policy: unpinned evaluation executable accepted", "internal/policy/policy.go", "if !sha256Pin.MatchString(pin.SHA256) {", "if false {", POL, False),
    ("policy: require_evaluation without verifier key accepted", "internal/policy/policy.go", "if n == 0 {", "if false {", POL, False),
    ("issuer: more than one use", "internal/api/evaluation.go", "MaxUses:         1,", "MaxUses:         2,", API, False),
    ("issuer: network allowed", "internal/api/evaluation.go", "AllowNetwork:        false, // and never a network", "AllowNetwork:        true,", API, False),
    ("issuer: secrets allowed", "internal/api/evaluation.go", "AllowedSecrets:      []string{}, // an evaluation never receives a secret", 'AllowedSecrets:      []string{"TOKEN"},', API, False),
    ("issuer: writable workspace not gated", "internal/api/evaluation.go", "if in.WorkspaceWrite && !ev.AllowWorkspaceWrite {", "if false {", API, False),
    ("issuer: unpinned absolute command accepted", "internal/api/evaluation.go", '(strings.Contains(in.Command, "/") && in.Command != pin.Path)', "false", API, False),
    ("issuer: revoked artifact still issued", "internal/api/evaluation.go", "if revoked || quarantined {", "if false {", API, False),
    ("issuer: authorization carries a production environment", "internal/api/evaluation.go", "Environment:     ev.Environment,\n\t\tArtifactDigest:  in.ArtifactDigest,", 'Environment:     "production",\n\t\tArtifactDigest:  in.ArtifactDigest,', API, False),
    ("issuer: timeout limit not enforced", "internal/api/evaluation.go", "in.TimeoutSeconds > ev.MaxTimeoutSeconds ||", "false ||", API, False),
    ("issuer: not bound to the tree digest", "internal/api/evaluation.go", "ArtifactDigest:      in.ArtifactDigest,\n\t\tAllowedCommands:", "ArtifactDigest:      in.PackageDigest,\n\t\tAllowedCommands:", API, False),
    ("issuer: issuable by the production authorizer", "internal/api/server.go", "s.requireRole(auth.RoleEvaluationIssuer,", "s.requireRole(auth.RoleAuthorizer,", API, False),
    ("issuer: different request for the same run accepted", "internal/api/evaluation.go", "p.ArtifactDigest == in.ArtifactDigest && ", "", API, False),
    ("status: evaluation status resolves nothing", "internal/api/server.go", "if strings.HasPrefix(id, evalDecisionIDPrefix) {", "if false {", API, False),
    ("store(file): single use not enforced", "internal/store/file_auth.go", "if len(mine) >= a.MaxUses {", "if false {", API, False),
    ("store(file): global revocation ignored", "internal/store/file.go", 'revs, err := fs.GetRevocations("")\n\tif err != nil {\n\t\treturn false, err', 'revs, err := fs.GetRevocations(env)\n\tif err != nil {\n\t\treturn false, err', "./internal/store -run TestGlobalRevocation", False),
    ("store(postgres): single use not enforced", "internal/store/postgres_auth.go", "if used >= a.MaxUses {", "if false {", PG_STORE, True),
    ("store(postgres): single use not enforced across two skgate processes", "internal/store/postgres_auth.go", "if used >= a.MaxUses {", "if false {", PG_PROC, True),
    ("store(postgres): digest advisory lock removed (consume vs revoke ordering)", "internal/store/postgres_auth.go", "if err = lockDigest(tx, in.ArtifactDigest); err != nil {", "if false {", "./internal/store -run TestRevocationRace", True),
]


def run(sel):
    p = subprocess.run(["go", "test", "-count=1"] + shlex.split(sel), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    killed = survived = skipped = 0
    for name, f, old, new, sel, pg in M:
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

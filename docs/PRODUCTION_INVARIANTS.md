# Production invariants

`skgate serve|evaluate|reassess --production` refuses to start when any of these does not hold. `policy.ValidateProduction` and `cmd/skgate`
check them before any key is read.

## Policy

| invariant | why |
|---|---|
| `assurance.allow_unsigned_evidence` is false | request-body claims are not evidence |
| no stand-in environment | a test environment is not a production environment |
| `trust_bundle` is set (root-signed trust registry) | keys come from a verified, rollback-protected registry |
| `assurance.require_evaluation: true` | no ALLOW without a skeval Verified Evaluation |
| `assurance.require_complete: true` | no ALLOW from incomplete evidence |
| `assurance.require_tree_digest: true` | the signed evidence must name the unpacked tree that skrun binds |
| `assurance.require_sbom: true` | the signed evidence must carry a per-skill SBOM (`skil.skill-bom/v1`) bound to the package and tree digest |
| `signatures.required: true` | a valid evidence signature alone never admits: the artifact signature statement (builder key) is verified too |
| `provenance.required: true` | the in-toto provenance of a builder key about exactly this package digest is verified |
| no `assurance.scripted_evaluation_environments` | scripted (model-less) evaluations are never production evidence (D7) |
| no `assurance.prerelease_environments` | a production gate never admits a SemVer pre-release |

A policy that lacks any of these switches is refused, naming every missing one:

```
production requires assurance.require_evaluation=true, ...: a production policy may not admit without them (docs/PRODUCTION_INVARIANTS.md)
```

## Production baseline

The invariants above are switches. The baseline is a set of admission limits that a production policy may tighten but never weaken. A
production policy below it is refused at start by `serve|evaluate --production` (`ValidateProduction`), before any key is used. Every
violation is named by its rule id. A production evaluator that holds such a policy anyway, for example an embedding that never called
`ValidateProduction`, denies every request with the same rule id and signs nothing (fail closed). Outside production the baseline does not
apply.

| rule id | field | a production policy must | refused, for example |
|---|---|---|---|
| `SKGATE-PRODUCTION-BASELINE-RISK` | `risk.maximum` | be `low` or `medium` | `high`, `critical` |
| `SKGATE-PRODUCTION-BASELINE-DENY` | `capabilities.deny` | contain `arbitrary_shell`, `unrestricted_network` and `unrestricted_secret_access` | `[]`, or one of them left out |
| `SKGATE-PRODUCTION-BASELINE-NETWORK` | `runtime.allow_network` | be `false` | `true` |
| `SKGATE-PRODUCTION-BASELINE-APPROVAL` | `capabilities.approval_required` | contain `external_api` and `filesystem_write`, unless `capabilities.deny` contains them | `[]`, or one of them left out |

Stricter values always pass: a lower ceiling, more denied or more approval-required capabilities, or an approval capability moved to
`deny`. Capability names are matched exactly, as at admission, so `ARBITRARY_SHELL` does not satisfy the rule. The lists are
`policy.ProductionDeniedCapabilities` and `policy.ProductionApprovalCapabilities`; [`examples/production-policy.json`](../examples/production-policy.json)
meets the baseline.

`assurance.review_requires_approval` is not part of the baseline, because neither value weakens admission. With `false`, a skil REVIEW verdict is
a DENY (`SKGATE-ASSURANCE-FAILED`). With `true`, it is `REVIEW_REQUIRED` until a valid signed approval by a trusted approver accepts it. That
approval path is the one the baseline keeps.

A refusal looks like this:

```
production refuses a policy weaker than the production baseline: SKGATE-PRODUCTION-BASELINE-RISK: risk.maximum=critical exceeds the production ceiling medium; ... (docs/PRODUCTION_INVARIANTS.md)
```

## Keys and identity (D8)

* The decision key is in OpenBao Transit: `--decision-key-transit`. `--decision-key-file` is refused.
* An evaluation-authorizer key, when one is configured, is also in Transit: `--evaluation-authorizer-key-transit-key`.
  `--evaluation-authorizer-key-file` is refused.
* `--gate-id` (`^[a-z0-9][a-z0-9._-]{0,63}$`) names the gate. It is signed into every v1.1 decision, every revocation-feed page and every offline
  bundle.

## At admission

The following are denied at every production gate, whatever the policy says:

* scripted evaluations;
* stand-in or unattested provider-model evaluations;
* unpinned drivers;
* unsigned evidence;
* a subject version that is a SemVer 2.0.0 pre-release (`SKGATE-PRERELEASE-IN-PRODUCTION`), is not SemVer 2.0.0
  (`SKGATE-SUBJECT-VERSION-INVALID`) or is missing (`SKGATE-SUBJECT-VERSION-MISSING`); when the signed evidence carries `subject.version`
  it must equal the requested version (`SKGATE-EVIDENCE-SUBJECT-MISMATCH`), so a pre-release cannot be presented as stable;
* evidence without the skil evidence-pipeline members (checks, findings, pipeline profile), so that `complete` cannot be re-derived
  (`SKGATE-EVIDENCE-PIPELINE-REQUIRED`; `require_complete` counts only a derived completeness, in every mode);
* a Verified Evaluation whose `(spec_digest, suite_digest)` is not one of `evaluation.pinned_specs` (`SKGATE-EVALUATION-SPEC-NOT-PINNED`;
  a policy without an evaluation block pins nothing).

None of these rules depends on the artifact kind. A hook package (`subject.artifact_type: hook-package`, admitted only when the policy lists
`hook` in `artifact_kinds`) passes exactly the checks a skill passes; no rule is relaxed for it (docs/DECISION_CONTRACT.md, "Artifact kind").

An SBOM that is present is always verified, in every mode (`SKGATE-EVIDENCE-SBOM-INVALID`): format, binding to the package digest and the
signed `subject.tree_digest`, sorted unique file list with a sha256 each, and `bom_digest` recomputed as skil computes it (sha256 of the
canonical JSON with `bom_digest` set to `""`). `require_sbom` makes its absence a denial (`SKGATE-EVIDENCE-SBOM-MISSING`).

## Continuous trust: a policy change supersedes decisions

A decision is bound to the policy digest it was made under. When the gate enforces another policy revision (any change of the policy,
including keys installed from a new trust-registry version):

* the signed status of the decision is `policy-superseded` (not valid);
* no execution authorization is issued from it and an outstanding one is not consumed (`409 SKGATE-POLICY-CHANGED`);
* skrun aborts a running job at its next status recheck; skwatch re-evaluates the deployed skill under the current policy.

The signed status (`GET /api/v1/decisions/{id}/status`) is readable by the runner role and by the security-reviewer role (the continuous-trust
monitor), not by a viewer. Consume also refuses an authorization whose admission decision is unknown, no longer an ALLOW or expired.

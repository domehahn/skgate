# Evaluation Issuer (assurance mode) and verified evaluations

Requirements: ADP-E07 (production skill supply chain). `complete=true` is reachable only through a real evaluation: skeval runs the skill in a
sandbox, an independent verifier signs the result, skil turns it into the `evaluation` check of the signed evidence, and skgate re-derives that check
itself before it admits anything. This document covers the two skgate parts. skgate never runs an evaluation, never mints evidence and never signs an
admission decision from anything an evaluation produced.

## 1. Evaluation Issuer: a single-use execution authorization for ONE evaluation run

skeval has to execute an artifact nobody has admitted yet. Without a separate path somebody would have to mint a production-shaped authorization for an
unvetted artifact, or the evaluation would be skipped. The issuer is that separate path. It is on only when the policy has an `evaluation` block
(otherwise the endpoint answers `404 SKGATE-EVALUATION-NOT-ENABLED`).

```json
"evaluation": {
  "environment": "assurance-eval",
  "executables": { "dash": { "path": "/usr/bin/dash", "sha256": "sha256:<64 hex>" } },
  "max_timeout_seconds": 120, "max_output_bytes": 1048576, "ttl_seconds": 600
}
```

`POST /api/v1/evaluation-authorizations`, role `evaluation-issuer` (token `SKGATE_EVALUATION_ISSUER_TOKEN`; the admin token also works, the production
`authorizer`, `runner`, `evaluator` and every other role get 403, and the evaluation issuer can do nothing else). Request (the member names are the Go
field names of skeval's `sandbox.IssueRequest`, which is what skeval's HTTP issuer client sends; unknown members are a 400):

```json
{"RunID":"run-1","TaskID":"task-1","ArtifactDigest":"sha256:<tree digest>","PackageDigest":"sha256:<archive digest>",
 "Command":"/usr/bin/dash","WorkspaceWrite":false,"TimeoutSeconds":60,"MaxOutputBytes":65536}
```

Answer `200 {"authorization_id","existing"?,"signed_authorization":<DSSE>}` for a new and for a repeated request alike (skeval's client accepts exactly
200; `existing` tells them apart). The envelope is a normal `application/vnd.skgate.execution-authorization.v1+json` signed with the decision key, so
`skrun exec --production` consumes it unchanged, but it carries exactly:

| field | value |
|---|---|
| `environment` | `policy.evaluation.environment`, always `assurance-*`; such a name is refused as an admission environment by policy validation and `POST /evaluate` answers DENY `SKGATE-ENVIRONMENT-DENIED` |
| `max_uses` | `1` |
| `artifact_digest`, `package_digest` | the tree digest (what skrun binds) and, when given, the archive digest (the key of consume, status and revocation) |
| `commands`, `executables` | the one basename of `Command`, pinned to the path and sha256 of `policy.evaluation.executables`. A command that is not pinned (also another absolute path with the same basename) is `403 SKGATE-COMMAND-NOT-ADMITTED` |
| `runtime_policy` | no network, no secrets, `allow_workspace_write` only if requested AND `policy.evaluation.allow_workspace_write`, timeout and output limits at most `max_timeout_seconds` / `max_output_bytes`, no `resource_limits` |
| `decision_id` | `eval-<id>`: there is NO admission decision behind it. Nothing is stored in the decisions ledger |
| `expires_at` | `ttl_seconds` (default 600, at most 3600) |

Refused: an artifact that is revoked or quarantined in that environment (403), a run id that already has a different authorization (409; the identical
request returns the stored one), digests that are not `sha256:<64 hex>`, limits above the policy. Issuance is audit-logged
(`issue-evaluation-authorization`: authorization id, run, task, tree and package digest, environment, actor).

**Consume, status, complete** are the existing routes (`POST /api/v1/execution-authorizations/{id}/consume|complete`, `GET /api/v1/decisions/{eval-id}/status`,
role `runner`), because they are the routes `skrun exec --production` calls and their single-use machinery is the already tested one: consume is atomic
(file store: flock, PostgreSQL: one transaction with the advisory lock on the digest and unique constraints), idempotent per attempt id and refuses any
other attempt (`409 SKGATE-AUTHORIZATION-CONSUMED`), including from another skgate process or replica. The status of an `eval-` id is looked up from the
authorization (valid / expired / revoked / quarantined / unknown) and is signed and nonce-bound like every status answer.

What it does NOT do (by design): mint or sign an Evaluation Authorization (skeval's `evaluation-authorizer` key is a separate key held by the
assurance authority), check that the spec digest is pinned by policy or that the requester is not the artifact author (the EA, which skeval verifies
itself, carries those bindings; the issuer is told only the artifact, the run and the command), sign evidence, or produce an `ALLOW` decision.

## 2. Verified evaluation as a precondition of ALLOW

`policy.assurance.require_evaluation: true` makes a signed skeval Verified Evaluation a precondition of every ALLOW, in addition to (never instead of)
`require_complete`, `require_tree_digest` and everything else. The request carries it next to the signed evidence:

```json
{"evidence": {"subject_digest": "...", "security_evidence": {<skil DSSE>}, "verified_evaluation": {<skeval DSSE>}}}
```

skgate accepts it only as a DSSE of payload type `application/vnd.skeval.verified-evaluation.v1+json` signed by a trusted key whose **purpose is
`evaluation-verifier`** (`signatures.trusted_keys`; scope environments/tenants/artifact namespaces apply as for every key; key id = the fingerprint, as skeval
signs it). A key has one purpose: the same key material under another purpose (evidence-provider, builder, approver) is refused by policy validation, an
evidence key cannot sign a verified evaluation and a verifier key cannot sign evidence. The payload is parsed strictly (unknown and duplicate members are
refused) and then checked:

| check | refusal code |
|---|---|
| signature, payload type, key purpose and scope, `verifier_key_id == signing key` | `SKGATE-EVALUATION-SIGNATURE-INVALID`, `-SIGNER-SCOPE` |
| `schema_version`, `verified_at` not in the future, `expires_at` present and not passed, flags consistent with counts | `-PAYLOAD-INVALID`, `-EXPIRED` |
| `subject.package_digest` equals the requested subject digest, `subject.tree_digest` and `subject.artifact_digest` equal the **signed** `subject.tree_digest` of the security evidence (evidence without one: refused) | `-SUBJECT-MISMATCH` |
| evidence not signed/valid | `-UNBOUND` |
| none presented although required | `SKGATE-EVALUATION-MISSING` |

The `evaluation` check is then derived exactly as in skeval `EVALUATION_RECORD.md` section 6, and recorded in the decision (`evaluation_check`,
`evaluation_record_digest`):

* `executed_all_required && coverage_sufficient && passed` is `executed`: the requirement is met;
* not all required cases executed, or coverage insufficient, is `skipped`: DENY `SKGATE-EVALUATION-INCOMPLETE`;
* complete but `passed=false` is `failed` (complete and negative): DENY `SKGATE-EVALUATION-FAILED`.

A verified evaluation that IS presented is verified and applied even when `require_evaluation` is off (a failed one still denies). Nothing here lowers
`require_complete`: evidence with `complete=false` is DENY whatever the evaluation says.

## 3. Tests

`internal/admission/evaluation_test.go` (derivation, every refusal, key purposes, tampering, payload types), `internal/api/evaluation_test.go`
(shape of the issued authorization, roles, refusals, idempotency, single use under 16 concurrent consumers, status, revocation, no decision minted),
`internal/policy/evaluation_test.go`, and `cmd/skgate/evaluation_processes_test.go`: two real `skgate serve --production` processes on one real
PostgreSQL (docker, `postgres:16`): 12 concurrent issuances of one run yield one authorization, 24 concurrent consume attempts spread over both
processes yield exactly one winner and one row in `authorization_consumptions`, no row in `decisions`. `scripts/mutation_check_evaluation.py` breaks each check
and requires a test to fail.

## 4. Fixed on the way

The file store's `IsRevoked` / `IsQuarantined` filtered by the queried environment before matching, so a revocation or quarantine WITHOUT an environment
(which applies everywhere, and which consume and the SQL store honour) was ignored by admission, status and issuance on the file store. Test:
`internal/store/global_revocation_test.go`.

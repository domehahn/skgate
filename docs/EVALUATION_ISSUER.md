# Evaluation Issuer (assurance mode) and verified evaluations

Requirements: ADP-E07 (production skill supply chain). `complete=true` is reachable only through a real evaluation: skeval runs the skill in a
sandbox, an independent verifier signs the result, skil turns it into the `evaluation` check of the signed evidence, and skgate re-derives that check
itself before it admits anything. This document covers the two skgate parts. skgate never runs an evaluation, never mints evidence and never signs an
admission decision from anything an evaluation produced.

## 1. Evaluation Authorization issuer (assurance mode)

skeval has to execute an artifact nobody has admitted yet. skgate is the assurance authority for that: it signs the **Evaluation Authorizations** (skeval
`docs/EVALUATION_AUTHORIZATION.md`) that skeval's runner and skrun's native `exec --evaluation` consume. It issues NO execution authorization (an earlier
revision of this PR issued ALLOW-shaped execution authorizations for assurance environments; that bridge is removed: nothing that skrun's production path
could mistake for a production execution is issued for an evaluation, and the consume route refuses records that have no admission decision behind them).

The issuer is on only when the policy has an `evaluation` block and skgate is started with `--evaluation-authorizer-key-file` (a key distinct from the decision
key; skgate refuses to start when they are equal):

```json
"evaluation": {
  "environment": "assurance-eval",
  "pinned_specs": [{"spec_digest": "sha256:..", "suite_digest": "sha256:.."}],
  "runner_keys": ["sha256:<evaluation-runner key id>"],
  "limits": {"timeout_seconds": 60, "max_memory_mb": 512, "max_pids": 128, "max_output_bytes": 1048576, "max_cpu_seconds": 60, "max_executions": 16},
  "allow_workspace_write": false, "ttl_seconds": 600
}
```

`POST /api/v1/evaluation-authorizations`, role `evaluation-issuer` (token `SKGATE_EVALUATION_ISSUER_TOKEN`; the admin token also works; the production
`authorizer`, `runner`, `evaluator` and every other role get 403, and the evaluation issuer can do nothing else):

```json
{"run_id":"run-1","task_id":"task-1","artifact_digest":"sha256:<tree>","package_digest":"sha256:<archive>","spec_digest":"sha256:..","suite_digest":"sha256:..",
 "runner_key_id":"sha256:..","artifact_author":"jwt:alice","spec_author":"jwt:bob","workspace_write":false}
```

Answer `200 {"authorization_id","existing"?,"runner_authorization":<DSSE>,"skrun_authorization":<DSSE>}` (200 for a new and a repeated request alike). Both are
DSSE `application/vnd.skeval.evaluation-authorization.v1+json`, signed by the evaluation-authorizer key, byte-identical twins except `audience`
(`skeval-runner` / `skrun-evaluation`) and `authorization_id`. Payload: `environment` = `policy.evaluation.environment` (always `assurance-*`, never an
admission environment), `purpose: evaluation`, the tree and package digest, the pinned spec and suite digest, the runner key id, task and run id,
`capabilities` (network `none`, no secrets, no production data/host credentials/docker socket, `workspace_write` only if requested AND allowed, model
`scripted`, the policy limits including `max_executions`), `grants` all false, validity `ttl_seconds` (default 600, at most 3600).

Refused (all with a stable code): a specification that the policy does not pin (`SKGATE-EVALUATION-SPEC-NOT-PINNED`); a runner key the policy does not list
(`-RUNNER-NOT-ALLOWED`); the **requester** (the authenticated principal, never a body member) being the artifact author or the spec author, or the two authors being the
same identity (`-SEPARATION`); a writable workspace the policy does not allow; an artifact that is revoked or quarantined (403); a run that already has a
different authorization (409; the identical request returns the stored pair); malformed digests, ids or unknown members (400). Issuance is audit-logged
(`issue-evaluation-authorization`: authorization id, run, task, tree/package/spec digest, runner key, both authors, actor).

skgate keeps no consumption ledger for these: single use is spent by the runner (once) and by skrun (once per execution, `max_executions` of them). No admission
decision is stored or signed, no evidence is minted.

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
| `isolation_bridge` is not `skrun-evaluation-mode` (the removed interim bridge, a fake sandbox, nothing) | `SKGATE-EVALUATION-NON-NATIVE` |

The `evaluation` check is then derived exactly as in skeval `EVALUATION_RECORD.md` section 6, and recorded in the decision (`evaluation_check`,
`evaluation_record_digest`):

* `executed_all_required && coverage_sufficient && passed` is `executed`: the requirement is met;
* not all required cases executed, or coverage insufficient, is `skipped`: DENY `SKGATE-EVALUATION-INCOMPLETE`;
* complete but `passed=false` is `failed` (complete and negative): DENY `SKGATE-EVALUATION-FAILED`.

A verified evaluation that IS presented is verified and applied even when `require_evaluation` is off (a failed one still denies). Nothing here lowers
`require_complete`: evidence with `complete=false` is DENY whatever the evaluation says.

## 3. Tests

`internal/admission/evaluation_test.go` (derivation, every refusal, key purposes, tampering, payload types), `internal/api/evaluation_issuer_test.go`
(the twin pair as skeval verifies it, roles, pinning, runner keys, separation of duties, revocation, idempotency, no decision minted, not consumable as an execution authorization),
`internal/policy/evaluation_test.go`, and `cmd/skgate/evaluation_processes_test.go`: two real `skgate serve --production` processes on one real
PostgreSQL (docker, `postgres:16`): 12 concurrent issuances of one run over both processes yield one authorization, both return the same stored pair, neither will
consume it, no row in `authorization_consumptions` or `decisions`. `scripts/mutation_check_evaluation.py` breaks each check
and requires a test to fail.

## 4. Fixed on the way

The file store's `IsRevoked` / `IsQuarantined` filtered by the queried environment before matching, so a revocation or quarantine WITHOUT an environment
(which applies everywhere, and which consume and the SQL store honour) was ignored by admission, status and issuance on the file store. Test:
`internal/store/global_revocation_test.go`.

## Pinned executables, peak process count (cycle 3, ADP-E07-R004, R005, R020)

* `capabilities.executables` (at least one `{name, sha256}`) lists the binaries, interpreters included, an evaluation may start. skgate writes them from
  `policy.evaluation.executables`; skrun resolves the command, hashes the file and refuses (before a use is spent) anything not pinned by base name and
  sha256; skeval's adapter and verifier refuse a receipt whose `executable_path`/`executable_sha256` is not one of the pins. Only the binary skrun
  starts is pinned: a script started by a pinned shell can call other binaries inside the sandbox (read-only system trees, no network, no secrets), which
  is why the sandbox, not the pin, bounds what they can do.
* `resource_usage.peak_pids` is the peak size of the sandboxed process tree as sampled from /proc every 2 ms (Linux; a lower bound, wrappers included).
  The enforcement of the limit remains RLIMIT_NPROC; skeval refuses a receipt above `max_pids`.

### Not done (honest gaps)

* **Observed denials** (ADP-E07-R005): bubblewrap and the rlimits refuse silently (EACCES/EROFS/ENOSPC), skrun does not see which operation was denied.
  Observing them needs a seccomp user-notification or audit supervisor; until then `denied_actions` in an evaluation receipt is empty by construction and
  no verifier may read an empty list as "nothing was attempted".
* **stub-only network** (ADP-E07-R004, R005): `network: stub-only` is refused at every layer. Offering it needs a stub endpoint inside the sandbox, a
  recorded transcript and a verifier that replays it; none exists.

## Harness adapter and stand-ins (cycle 3, ADP-E07-R004, R020)

The record names what stood in for the agent harness (`model.adapter`) and the signed Verified Evaluation repeats it as `harness_adapter`.

* `skeval-scripted` is skeval's deterministic tool-call harness around the skill's real code in the real sandbox. It is the only adapter that feeds
  production evidence. It is NOT the ADP agent harness: no agent or model decides anything, so the evaluation shows how the skill's code behaves under the
  specified cases, not how an agent that uses the skill behaves.
* `stand-in` (`skeval eval --stand-in`: a test double or fake agent) is labelled in the record. skil fails the `evaluation` check for it (override
  `--allow-stand-in-evaluation`, test only; the hardened signing service never accepts it) and skgate denies it with `SKGATE-EVALUATION-STAND-IN` unless
  `assurance.stand_in_environments` names the (non-production) environment; `--production` refuses a policy that lists any. An unlabelled or unknown
  adapter is treated like a stand-in.
* **Gap:** an evaluation against the real ADP agent harness (adp/harness_runtime.py, a Temporal activity needing model credentials and the cluster) cannot
  run in the evaluation sandbox, which has no network and no secrets by design; no native adapter for it exists. This must be decided by the platform
  owner (what would count as an evaluation of agent behaviour) before such an adapter is built.

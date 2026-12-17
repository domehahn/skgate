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
  "allow_workspace_write": false, "ttl_seconds": 600,
  "provider_model": {"enabled": true, "max_requests": 40, "max_input_tokens": 200000, "max_output_tokens": 30000,
    "attestation": {"key_ids": ["sha256:<model-call attestation key id>"],
                    "providers": [{"provider": "scaleway", "host": "api.scaleway.ai", "project": "<uuid or empty>",
                                   "model_refs": ["<registry model ref>"], "registry_digests": ["<64 hex>"]}]}},
  "adp_harness": {"driver_digests": ["sha256:<pinned agent driver digest>"]}
}
```

`provider_model.attestation` and `adp_harness` are admission policy for production adp-harness evaluations (section 2, "Model-call
attestation"); they do not change issuance. Validation: `key_ids` at least one, each `sha256:<64 hex>`, unique, and never also an
`evaluation.runner_keys` entry or the id of a `signatures.trusted_keys` / `capabilities.approver_keys` key (one key, one purpose); `providers` at
least one; `provider` non-empty; `host` a lowercase DNS host name (no scheme, port or path); `project` a lowercase UUID or empty; `model_refs` at
least one non-empty entry; `registry_digests` at least one, each 64 lowercase hex (no prefix). `adp_harness.driver_digests` at least one,
each `sha256:<64 hex>`, unique. `attestation` may be present with `enabled: false`.

`provider_model` is optional. Absent or `"enabled": false`, only `model: scripted` is issued. With `"enabled": true` every budget value
(`max_requests`, `max_input_tokens`, `max_output_tokens`) must be > 0 (policy validation refuses the policy otherwise; negative values are refused
in any case): it is the hard ceiling skeval's runner meters the real model against. The `evaluation` block serves exactly one assurance environment, so
`provider_model` is per environment by construction.

`POST /api/v1/evaluation-authorizations`, role `evaluation-issuer` (token `SKGATE_EVALUATION_ISSUER_TOKEN`; the admin token also works; the production
`authorizer`, `runner`, `evaluator` and every other role get 403, and the evaluation issuer can do nothing else):

```json
{"run_id":"run-1","task_id":"task-1","artifact_digest":"sha256:<tree>","package_digest":"sha256:<archive>","spec_digest":"sha256:..","suite_digest":"sha256:..",
 "runner_key_id":"sha256:..","artifact_author":"jwt:alice","spec_author":"jwt:bob","workspace_write":false,"model":"scripted"}
```

`model` is optional: absent or `"scripted"` issues a scripted authorization (unchanged); `"provider"` asks for a real model (needed by skeval's
`adp-harness` adapter, which runs the agent cases in the ADP agent harness through a metered loopback model endpoint). A provider authorization is
granted only when `policy.evaluation.provider_model.enabled` is true; it then carries `capabilities.model: "provider"` and
`capabilities.model_budget: {"max_requests", "max_input_tokens", "max_output_tokens"}` copied from the policy (skeval `evalauth.ModelBudget`; a scripted
authorization carries no `model_budget` member). Without the policy switch the request is refused with 403 `SKGATE-EVALUATION-PROVIDER-MODEL-NOT-ENABLED`;
any other `model` value is 400 `SKGATE-EVALUATION-INVALID`. The model is part of the run's one issuance: a provider request for a run that already holds a
scripted authorization (or the reverse) is 409. Nothing else changes in provider mode: network `none`, no secrets, grants all false.

Answer `200 {"authorization_id","existing"?,"runner_authorization":<DSSE>,"skrun_authorization":<DSSE>}` (200 for a new and a repeated request alike). Both are
DSSE `application/vnd.skeval.evaluation-authorization.v1+json`, signed by the evaluation-authorizer key, byte-identical twins except `audience`
(`skeval-runner` / `skrun-evaluation`) and `authorization_id`. Payload: `environment` = `policy.evaluation.environment` (always `assurance-*`, never an
admission environment), `purpose: evaluation`, the tree and package digest, the pinned spec and suite digest, the runner key id, task and run id,
`capabilities` (network `none`, no secrets, no production data/host credentials/docker socket, `workspace_write` only if requested AND allowed, model
`scripted`, or `provider` with `model_budget` as described above, the policy limits including `max_executions`), `grants` all false, validity `ttl_seconds` (default 600, at most 3600).

Refused (all with a stable code): a specification that the policy does not pin (`SKGATE-EVALUATION-SPEC-NOT-PINNED`); a runner key the policy does not list
(`-RUNNER-NOT-ALLOWED`); `model: provider` without `policy.evaluation.provider_model.enabled` (`-PROVIDER-MODEL-NOT-ENABLED`); the **requester** (the authenticated principal, never a body member) being the artifact author or the spec author, or the two authors being the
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
| `harness_adapter` is `stand-in` outside `assurance.stand_in_environments`, empty or unknown | `SKGATE-EVALUATION-STAND-IN` |
| `harness_adapter` is `adp-harness` but `model_mode` is not `provider` | `SKGATE-EVALUATION-PROVIDER-MODEL-REQUIRED` |
| `harness_adapter` is `skeval-scripted` (purely scripted) and the admission is a production one (see below) | `SKGATE-EVALUATION-SCRIPTED-ONLY` |
| production only, `adp-harness` with `model_mode: provider`: `driver_digest` not in `evaluation.adp_harness.driver_digests` | `SKGATE-EVALUATION-DRIVER-NOT-PINNED` |
| production only, same: no `model_binding`, `calls` 0, or no `attestation_key_ids` | `SKGATE-EVALUATION-MODEL-UNATTESTED` |
| production only, same: an `attestation_key_ids` entry not in `evaluation.provider_model.attestation.key_ids`, or provider/host/project/model_ref/registry_digest not matching ONE `providers` entry | `SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED` |
| production only, same: `runner_key_id` not in `evaluation.runner_keys` | `SKGATE-EVALUATION-RUNNER-NOT-ALLOWED` |
| `driver_digest` not `sha256:<64 hex>` or empty; `model_binding` present without `model_mode: provider`, `kind` not `adp-model-call`, `calls` < 0, `registry_digest` not 64 hex, `attestations_digest` not `sha256:<64 hex>`, `attestation_key_ids` malformed, unsorted or duplicated, unknown members | `-PAYLOAD-INVALID` |
| `isolation_bridge` is not the adapter's bridge: `adp-harness-driver` for `adp-harness`, `skrun-evaluation-mode` for every other adapter (the removed interim bridge, a fake sandbox, nothing, or the other adapter's bridge) | `SKGATE-EVALUATION-NON-NATIVE` |

**Production rule.** A production admission must not rest on a stand-in or on a purely scripted evaluation. An admission is a production one when
skgate runs with `--production` (every environment it serves) or the environment is named `production` or `prod` (case-insensitive,
`policy.IsProductionEnvironment`). There only `adp-harness` with `model_mode: provider` (over the `adp-harness-driver` bridge) counts. Outside
production a `skeval-scripted` evaluation (over `skrun-evaluation-mode`) still counts, so staging/test environments keep working with scripted suites.
`require_complete` and `require_evaluation` are unchanged and still apply in full to an adp-harness evaluation.

**Model-call attestation (production).** `model_mode: provider` alone says only that the skeval runner called *some* HTTPS endpoint; a mocked model
API behind `--provider-url` produces the same record. The Verified Evaluation therefore carries `driver_digest` (the record's pinned agent driver,
`""` when none) and `model_binding` (`kind` `adp-model-call`, `provider`, `host`, `project`, `model_ref`, `model`, `registry_digest`, `calls`,
`attestation_key_ids` sorted and unique, `attestations_digest`), present only when every model call was attested by the ADP provider service and
skeval's verifier checked each attestation against its trust roots of purpose `model-provider-attestation` (contract:
agentic-delivery-platform `docs/architecture/model-call-attestation.md`). At a production gate an `adp-harness` evaluation with
`model_mode: provider` (over `adp-harness-driver`) counts only if, in addition to every rule above:

* `driver_digest` is in `evaluation.adp_harness.driver_digests`, else `SKGATE-EVALUATION-DRIVER-NOT-PINNED`;
* `model_binding` is present with `calls` > 0 and at least one attestation key, else `SKGATE-EVALUATION-MODEL-UNATTESTED` (a mocked model API ends here);
* every `attestation_key_ids` entry is in `evaluation.provider_model.attestation.key_ids`, and provider, host, project, model_ref and registry_digest
  match one `providers` entry (exact, case-sensitive; fields from different entries do not combine), else `SKGATE-EVALUATION-PROVIDER-NOT-AUTHORIZED`;
* `runner_key_id` is in `evaluation.runner_keys`, else `SKGATE-EVALUATION-RUNNER-NOT-ALLOWED`.

These are checked after the adapter, model-mode and bridge rules and before the outcome (`-INCOMPLETE`, `-FAILED`); every violated one of the four is
reported. A policy without the corresponding block (`evaluation`, `adp_harness`, `provider_model.attestation`) authorizes nothing, so production fails
closed. The call count is not compared with the model request count in skgate: the Verified Evaluation carries none; skeval's verifier already
requires `len(calls) == Model.Requests`. skgate sees attestation key ids only; the attestation signatures are verified by skeval's verifier. Outside
production none of the four rules applies (unchanged).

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
`internal/policy/evaluation_test.go`, `internal/admission/model_attestation_test.go` (the four model-call attestation codes, a mocked provider model refused in production, the positive
attested case, non-production unchanged, malformed bindings), `internal/policy/model_attestation_policy_test.go`, `internal/admission/adp_harness_test.go` (production rule: adp-harness with a provider model admitted, scripted-only refused in production and on a `--production` server, scripted accepted outside production, adp-harness without a provider model refused), `internal/api/evaluation_provider_model_test.go` (provider authorization only with policy enablement, the budget in both twins, scripted issuance unchanged), and `cmd/skgate/evaluation_processes_test.go`: two real `skgate serve --production` processes on one real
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

* `adp-harness` (skeval >= the adp-harness adapter): the cases were executed by the ADP agent harness (a pinned driver) with a REAL model that the
  skeval runner serves through a metered loopback endpoint (`model_mode: provider`, `requests > 0`, bridge `adp-harness-driver`). It is the adapter a
  production admission rests on. The evaluation authorization for such a run must be `model: provider` (see `provider_model` above).
* `skeval-scripted` is skeval's deterministic tool-call harness around the skill's real code in the real sandbox. It is NOT the ADP agent harness: no
  agent or model decides anything, so the evaluation shows how the skill's code behaves under the specified cases, not how an agent that uses the
  skill behaves. It no longer counts for production (`SKGATE-EVALUATION-SCRIPTED-ONLY`); outside production it still counts.
* `stand-in` (`skeval eval --stand-in`: a test double or fake agent) is labelled in the record. skil fails the `evaluation` check for it (override
  `--allow-stand-in-evaluation`, test only; the hardened signing service never accepts it) and skgate denies it with `SKGATE-EVALUATION-STAND-IN` unless
  `assurance.stand_in_environments` names the (non-production) environment; `--production` refuses a policy that lists any. An unlabelled or unknown
  adapter is treated like a stand-in.
* The earlier gap (no adapter for the real ADP agent harness) is closed by skeval's `adp-harness` adapter: the agent runs in the pinned driver's
  sandbox, the model credentials stay with the skeval runner, and the driver only reaches the runner's metered loopback endpoint.

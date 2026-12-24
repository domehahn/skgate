# Migration: key purposes, execution authorizations, runtime roles

This change is **breaking on purpose**. Three things change for operators.

1. **`signatures.trusted_keys[]` entries need a `purpose`.** A policy file whose keys have none no longer loads: `skgate serve`, `skgate evaluate`
   and `skgate policy validate` refuse it, naming the key.
2. **skrun `--production` needs an execution authorization**, not the admission decision, and a runner token for skgate.
3. **`GET /api/v1/decisions/{id}/status` needs the `runner` role and a `?nonce=`**; its answer is signed (`signed_status`).

Why the first one is breaking: before, any key in `trusted_keys` was believed on security evidence ("passed", "complete", "risk", capabilities),
on build provenance and on signature statements alike. A signature proves who signed, not that the signer may judge. There is no safe default
purpose to infer, so no default is applied.

## 1. Find the affected policies

```sh
# every skgate policy below a tree, valid or not; exits non-zero when any must be upgraded
skgate policy validate --dir /path/to/repos

# one file
skgate policy validate --policy policy.json
```

The error names the file and the key:

```
INVALID /repo/policy.json: signatures.trusted_keys[sha256:65b6...]: missing "purpose" (one of evidence-provider, builder, approver): a valid
signature does not by itself entitle a key to judge evidence; see docs/MIGRATION.md
```

Without the binary, a policy file has `schema_version`, `environments` and `assurance` members:

```sh
grep -rl --include='*.json' '"trusted_keys"' . | xargs grep -L '"purpose"'      # policies whose keys have no purpose
```

Inventory of this workspace when the review was made (`/Users/dominikhahn/dev/workspace/*`):

| Where | State |
|---|---|
| `skgate/examples/production-policy.json` | upgraded in this change |
| `agentic-delivery-platform/scripts/skills/gate_policy.py` (line 29, generates `trusted_keys` from `trust.json` `provenance_signers`) | **needs the change before its skgate pin moves**: provenance signers are `builder` keys; add the skil evidence key as a separate `evidence-provider` entry. Not changed here. |
| `agentic-delivery-platform/tests/fixtures/skgate-contract-policy.json` | no keys, unaffected |
| `skpm-wt-e07/tests/integration/skgate_e2e_test.go` (line 76) | test code that builds `trusted_keys`; add `purpose` |
| `skil/internal/signing/bundle_verification.go` | its own `trusted_keys` map (a different schema), unaffected |

## 2. Upgrade a policy

Decide, per key, what it is allowed to vouch for. Do not copy one value everywhere: that recreates the problem.

| Key signs | purpose |
|---|---|
| the security evidence (skil `SecurityEvidenceV1`) | `evidence-provider` |
| in-toto provenance or the signature statement of the artifact | `builder` |
| approval records for `approval_required` capabilities | `approver` (either in `trusted_keys`, or as before in `capabilities.approver_keys`, where the purpose is implied) |

```json
"signatures": {
  "required": true,
  "trusted_keys": [
    { "id": "skil-prod", "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": "...",
      "scope": { "environments": ["production"], "artifact_namespaces": ["skills/payments"] } },
    { "id": "ci-builder", "purpose": "builder", "algorithm": "ed25519", "public_key_pem": "..." }
  ]
}
```

Rules `skgate policy validate` enforces:

* every key has a known `purpose`; at least one `evidence-provider` unless the (test-only) `allow_unsigned_evidence` is set;
* ids are unique across `trusted_keys` and `capabilities.approver_keys`; **the same key material may appear once**, so one key cannot hold two
  purposes (a key that evidences and approves, or builds and evidences, is refused);
* `scope` is optional; when present it is not empty, its environments are ones the policy serves, its entries are not blank. `artifact_namespaces`
  match the **signed** subject name of the evidence (equal to the namespace, or below `namespace/`); the evidence must carry `subject.name`.
  `tenants` match the `tenant` asserted by the authenticated requester.

If one key currently does both jobs, generate a second key, distribute it to the second signer, and list both. There is no way to keep one key
for two purposes.

Test it before deploying:

```sh
skgate policy validate --policy policy.json
skgate evaluate --policy policy.json --input request.json     # still ALLOW for your known-good artifact
```

## 3. Runtime: skrun, tokens, keys

| Before | After |
|---|---|
| `skrun exec --production --policy <decision> --skgate-status-url ...` | `skrun exec --production --authorization <authz.json> --run-id <id> --skgate-url ... --skgate-key-file <pub or key set>` |
| one admin token everywhere | `SKGATE_RUNNER_TOKEN` for skrun (`SKRUN_SKGATE_TOKEN` / `--skgate-token-file`), `SKGATE_AUTHORIZER_TOKEN` for whoever issues authorizations; both distinct from `SKGATE_API_TOKEN` |
| decision valid for a day, unlimited use | per run, `POST /api/v1/execution-authorizations` (default 5 min, at most 1 h, 1 use) |
| `--skgate-key-file` one hex key | unchanged form still works; a JSON key set adds rotation (`DECISION_CONTRACT.md`) |

A pipeline that used to feed the admission decision to skrun now makes one more call per run:

```sh
decision=$(curl -sf -H "Authorization: Bearer $EVALUATOR" -d @request.json $SKGATE/api/v1/evaluate)      # as before
id=$(echo "$decision" | jq -r .decision_id)
curl -sf -H "Authorization: Bearer $AUTHORIZER" -d "{\"decision_id\":\"$id\",\"run_id\":\"$RUN\",\"commands\":[\"go\"]}" \
  $SKGATE/api/v1/execution-authorizations > authz.json
SKRUN_SKGATE_TOKEN=$RUNNER skrun exec --production --authorization authz.json --run-id "$RUN" --skgate-url $SKGATE ...
```

Database: skgate applies migration 3 (`execution_authorizations`, `authorization_consumptions`) on start. It is additive. **Back up and restore
the consumption ledger with the decisions** (`skgate backup` includes it): restoring only older decisions would re-open spent authorizations.

### 3b. S-18/S-19/NEW-2 additions (all optional, all off by default)

| Policy field | Effect | When to set it |
|---|---|---|
| `assurance.require_tree_digest` | evidence without signed `subject.tree_digest` is DENY | every policy whose artifacts are skil packages run by skrun; re-issue evidence with a skil that records it |
| `assurance.review_requires_approval` | verdict REVIEW becomes REVIEW_REQUIRED / ALLOW with a signed `accept-review-verdict` approval | when single low findings must be acceptable by a human; add the approver keys first; **changes the policy digest**: approvals and decisions made before are stale |
| `runtime.executables` (`{command: {path, sha256}}`), `runtime.require_executable_pins` | pins are signed into every execution authorization | every policy used with `skrun --production`: **skrun now refuses a command without a pin** (override `--allow-unpinned-executables`, not recommended) |

Pins are the resolved path (symlinks evaluated, e.g. `readlink -f $(command -v git)`) and `sha256:<hex>` of that binary; re-pin after every
OS or toolchain update of the runtime hosts. skrun and skgate versions must move together: a skrun before this change rejects authorizations that
carry `package_digest` or `executables` (strict payload parsing), a skgate before it never issues them.

API tokens are compared in constant time (`crypto/subtle`, all registered tokens, no map lookup by secret); nothing to migrate.

## 4. Upgrade tests

* `internal/policy/purpose_test.go` `TestPolicyFileWithoutPurposeIsRefusedByLoadAndUpgrades`: an old file is refused naming the key; the same
  file with `purpose` loads.
* `cmd/skgate/policy_dir_test.go`: `--dir` reports the unmigrated file, accepts the migrated one, ignores unrelated JSON, and the shipped
  examples are valid.
* `skrun/cmd/skrun/e2e_test.go` runs the whole chain with a migrated policy (including pins).
* `skrun/cmd/skrun/e2e_skil_test.go` runs the REAL skil evidence (tree digest, REVIEW verdict) through skgate with an approval to `skrun exec --production --package`.

## 5. Rollback

The safe direction is **forward**. Do not roll back to a skgate release before this change to "make an old policy load again": those releases
(before skgate #4/#5) verified DSSE with the wrong construction, accepted request-body claims as evidence, or let any trusted key vouch for
anything. If an upgrade blocks a deployment:

1. **Roll back the policy, not the binary**: keep this skgate and fix the policy file (add the missing `purpose`). A policy that does not load makes
   `skgate serve` exit (nothing is admitted, nothing is authorized): this is the intended fail-closed state while you fix it.
2. **Roll back skrun** to a build that runs without skgate only in non-production mode (`--policy`, process backend); `--production` has no
   fallback to the admission decision.
3. To stop executions immediately while keeping admissions: revoke the digest (`POST /api/v1/revocations`); consumption and the in-flight
   re-check refuse it within one re-check interval.
4. Migration 3 is additive; leaving its tables in place on a rollback to a skgate that has no authorization API is harmless (the tables are not
   read). Do not drop them: they are the consumption ledger.

## Evaluation Issuer and verified evaluations (additive, nothing breaks)

* New key purpose `evaluation-verifier` (`signatures.trusted_keys`): the only purpose that may sign a skeval Verified Evaluation. It must not share key
  material with any other purpose.
* New optional policy members: `assurance.require_evaluation` (needs at least one `evaluation-verifier` key) and `evaluation` (assurance mode of the issuer:
  `environment` `assurance-*`, `pinned_specs`, `runner_keys`, `limits`; needs `--evaluation-authorizer-key-file`, a key distinct from the decision key). `assurance-*` can no longer appear in `environments`.
* New role `evaluation-issuer` and token `SKGATE_EVALUATION_ISSUER_TOKEN` (distinct from every other token).
* Existing policies and requests are unchanged. See [EVALUATION_ISSUER.md](EVALUATION_ISSUER.md).

# Migration: WP3 production invariants, Transit keys, tenants, revocation feed

These changes are breaking on purpose.

1. **Production policies need `assurance.require_evaluation`, `require_complete` and `require_tree_digest` set to true.** Without them,
   `serve|evaluate|reassess --production` refuses to start. `require_evaluation` needs an `evaluation-verifier` key in the trust registry. See
   [PRODUCTION_INVARIANTS.md](PRODUCTION_INVARIANTS.md).

2. **Production refuses key files (D8).** Replace `--decision-key-file` with:

   ```
   --decision-key-transit <https addr>
   --transit-mount
   --decision-key-transit-key
   ```

   Replace `--evaluation-authorizer-key-file` with `--evaluation-authorizer-key-transit-key`. Give the token in `SKGATE_TRANSIT_TOKEN` or
   `--transit-token-file` (mode 0600; on Windows an owner-only ACL). Also set `--gate-id`. The Transit key must be `ed25519`. Its public key is the one skrun, skpm and the
   revocation-feed consumers pin.

3. **Scripted evaluations (D7).** They are now refused in staging and in every environment except a `dev` environment that the policy lists in
   `assurance.scripted_evaluation_environments: ["dev"]`. Production refuses that switch altogether.

4. **PostgreSQL migrations 5 and 6 run on start.**
   * Migration 5 adds `tenant` to `revocations`, `quarantines` and `promotions` (default `''`, which means every tenant, as before).
   * Migration 6 adds `revocation_events`. It is seeded from the records in force at the first feed read or the first change.

   File stores get `revocation_events.ndjson` the same way.

5. **Tenants.** JWTs may carry a `tenant` claim. Such principals are confined to their tenant; see
   [REVOCATION_FEED.md](REVOCATION_FEED.md#tenant-scoping). A promotion must name the tenant of its decision: `--tenant`, or `tenant` in the body.
   A tenant-bound principal also evaluates only with `tenant` equal to its claim.

6. **Evaluate response.** It gains three members:
   * `signed_decision_v1_1`;
   * `approval_digests`;
   * `approver_key_ids`.

   A client that decodes the whole response strictly must accept them. The v1 `signed_decision` is unchanged.

# Migration: production baseline

Breaking for production only. `serve|evaluate --production` refuse a policy weaker than the production baseline
([PRODUCTION_INVARIANTS.md](PRODUCTION_INVARIANTS.md#production-baseline)). The refusal names each rule id and field. To upgrade, set
`risk.maximum` to `low` or `medium`, add `arbitrary_shell`, `unrestricted_network` and `unrestricted_secret_access` to `capabilities.deny`, set
`runtime.allow_network` to `false`, and list `external_api` and `filesystem_write` in `capabilities.approval_required` (or in `deny`). A policy
change supersedes the decisions made under the old policy digest, as for any policy change. Rollback: there is no switch; production refuses the
weaker policy.

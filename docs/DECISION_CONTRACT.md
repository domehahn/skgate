# Decision Contract v1 (skgate -> skrun)

> **Two different signed objects.** The *admission decision* (this document, first half) says "this artifact digest may be admitted to this
> environment". It is reusable and **authorizes no execution**. An *execution authorization* ("Execution authorization", below) says "this run of
> this admitted artifact may execute these commands, once, until a short expiry". `skrun exec --production` runs only against the second. They have
> different payload types, so neither verifies as the other.

An ALLOW decision that skrun may act on is a **DSSE envelope** signed with an **Ed25519** key held by skgate. The verifier checks the signature over
the **raw payload bytes** carried in the envelope and only then parses them. Nothing is re-marshalled, so the two sides never need to agree on a
canonical JSON form. (The earlier skgate HMAC `DecisionSigner` had no caller and could not be verified by skrun; it is removed.)

## Envelope

```json
{
  "payloadType": "application/vnd.skgate.decision.v1+json",
  "payload": "<standard base64 of the exact payload bytes>",
  "signatures": [{ "keyid": "sha256:<hex of the raw public key>", "sig": "<standard base64 Ed25519 signature>" }]
}
```

Signed message: `PAE(payloadType, payload) = "DSSEv1" SP len(type) SP type SP len(payload) SP payload` (byte lengths, decimal), Ed25519 over the PAE
bytes themselves (no pre-hash), as in `docs/DSSE.md`. `skgate evaluate` and `POST /api/v1/evaluate` return the envelope as `signed_decision`
inside the decision object. skrun accepts either the bare envelope or the whole evaluate response (exactly one of the two forms).

## Payload (`schema_version: "skgate.decision/v1"`)

| field | meaning |
|---|---|
| `schema_version` | `skgate.decision/v1`; any other value is refused |
| `decision_id` | unique id of the decision (random, enforced unique by the store) |
| `decision` | always `ALLOW`; skgate signs nothing else, a verifier refuses anything else |
| `environment` | the environment this decision is for; the consumer compares it with the environment it serves |
| `tenant` | optional; asserted by the authenticated requester (never by the artifact), scopes key authority, carried into the execution authorization |
| `audience` | `skrun` |
| `artifact_digest` | `sha256:<hex>` of what the consumer binds: the digest of the directory it is about to run (skrun `DigestDirectory`), which it recomputes and compares. With skil evidence that carries `subject.tree_digest` it is that tree digest (S-18); otherwise the admitted artifact digest |
| `artifact_kind` | optional. `hook` when the admitted artifact is a hook package; **omitted for a skill** (see "Artifact kind" below). Derived from the signed evidence (`subject.artifact_type`), never from the request |
| `package_digest` | optional; present exactly when `artifact_digest` is a tree digest: the digest of the package archive (the evidence subject, the key of revocation, quarantine and status). skrun with `--package` verifies the archive has it and unpacks to `artifact_digest` |
| `policy_name`, `policy_digest` | the skgate policy the decision was made under |
| `evidence_digest` | digest of the signed security evidence the decision rests on |
| `issued_at`, `expires_at` | RFC 3339 UTC, whole seconds. `expires_at` never exceeds the expiry of the signed evidence, and verifiers refuse a decision whose remaining lifetime exceeds 7 days |
| `issued_by`, `key_id` | issuer name and `sha256:<hex>` of the signing public key |
| `runtime_policy` | exactly the fields of skrun's `policy.Policy` that skgate sets: `schema_version` (`1.0.0`), `artifact_digest`, `allowed_commands`, `allowed_secrets`, `allow_workspace_write`, `allow_network`, `timeout_seconds`, `max_output_bytes`. `runtime_policy.artifact_digest` must equal `artifact_digest` |

The payload has no unknown members and no duplicate members; a verifier refuses both.

## Keys

* skgate: `--decision-key-file` (or `SKGATE_DECISION_KEY_FILE`), a hex Ed25519 private key (64 bytes, or a 32-byte seed), file mode must not allow
  group/other access. **Required with `--production`**; `skgate keygen --out k --pub-out k.pub` creates a pair.
* skrun: `--skgate-key-file` holds the matching **public** key in hex (the `.pub` file, also logged by `skgate serve` as `public_key_hex`).
* Rotation: skrun's `--skgate-key-file` is either the single hex public key or a JSON key set
  `{"keys":[{"key_id":"sha256:..","public_key_hex":"..","not_before":"RFC3339","not_after":"RFC3339","revoked":false}]}`.
  A signature verifies only under a key of the set that is not revoked, is inside its window now **and** was inside it at `issued_at`; the
  `key_id` must equal the id derived from the public key. Procedure: add the new key with `not_before` = cut-over to every skrun, switch skgate
  to the new key, set the old key's `not_after` to the end of its last authorization (at most 1 h), later remove it. A compromised key is set to
  `"revoked": true` and refused at once, whatever it signed.

## Issuance rules

* Only an ALLOW decision made from **verified signed evidence** is signed. Decisions made with the test-only `allow_unsigned_evidence`
  policy switch are never signed, and the switch is refused when the server runs with `--production`.
* A DENY / REVIEW_REQUIRED / REASSESS_REQUIRED decision carries no `signed_decision` and no runtime policy.
* `decision_id` is unique: the file store and the SQL store both reject a second decision with an existing id.

## Execution authorization (`skgate.execution-authorization/v1`)

`POST /api/v1/execution-authorizations` (role `authorizer`; the admin token also works) with
`{"decision_id", "run_id", "task_id"?, "commands":[...], "ttl_seconds"?, "max_uses"?}` returns `{"authorization_id", "signed_authorization": <DSSE>}`.
Payload type `application/vnd.skgate.execution-authorization.v1+json`, same key and DSSE construction as the decision.

skgate issues only when: the decision exists, is a signed `ALLOW`, is not expired; the artifact is neither revoked nor quarantined; the policy
digest still equals the decision's (otherwise re-evaluate, HTTP 409); every command is in the decision's runtime policy **and** in the current
policy; `ttl` is at most one hour (default 5 min) and never beyond the decision; `max_uses` is 1 to 10 (default 1). The request has no field for
tenant, environment or artifact: they come from the decision. One authorization per `(tenant, environment, run_id)`: repeating the identical
request returns the stored authorization (200), a different one for the same run is refused (409).

| payload field | meaning |
|---|---|
| `authorization_id`, `decision_id` | this authorization and the admission decision it derives from |
| `audience` (`skrun`), `environment`, `tenant` | where and for whom |
| `artifact_kind` | `hook` when this authorizes the execution of a hook package, omitted for a skill; copied from the decision |
| `artifact_digest`, `package_digest`, `policy_digest` | `artifact_digest` is what skrun binds (the tree digest when the evidence carries one, as in the decision); `package_digest` the admitted archive digest (omitted when equal); the policy it was admitted under |
| `executables` | optional, sorted by command: `{command, path, sha256}` pins from the policy (`runtime.executables`): the resolved absolute binary skrun must execute for that command. skrun resolves the command (LookPath, symlinks evaluated) and refuses, before consuming, when the path or digest differs; with `runtime.require_executable_pins` issuance is refused for a command without a pin (`SKGATE-EXECUTABLE-NOT-PINNED`) |
| `run_id`, `task_id` | the one run (and task) it is bound to |
| `commands`, `max_uses` | the command basenames it allows (equal to `runtime_policy.allowed_commands`) and the counted uses |
| `issued_at`, `expires_at`, `issued_by`, `key_id` | at most one hour; skgate's signer |
| `runtime_policy` | as in the decision, with `allowed_commands` narrowed to `commands` |

### Consumption (replay and multi-use protection)

`POST /api/v1/execution-authorizations/{id}/consume` (role `runner`) with `{"run_id","attempt_id","artifact_digest","environment"}`. `artifact_digest` here is
the ADMISSION digest: `package_digest` when the authorization has one, else its `artifact_digest` (skgate keys the stored authorization, revocation
and status by the admitted package digest; the signed consumption and status answers carry that same value).
The attempt id (16-128 characters, unguessable) is the idempotency key. Atomically, in one critical section:

1. the authorization exists, is unexpired, and run id, artifact digest and environment equal the stored ones (otherwise 404/410/409);
2. the artifact is not revoked or quarantined (the revocation state is read inside the same critical section; 403);
3. an attempt id already recorded returns the **same** consumption (`replay: true`, same use number), so a lost response or a restarted skrun may
   retry; checked after (2), so a retry after a revocation is refused;
4. otherwise, if `max_uses` distinct attempts are recorded: refused (409 `SKGATE-AUTHORIZATION-CONSUMED`); else the attempt is recorded as use *n*.

Of any number of concurrent callers (goroutines, processes, replicas) at most `max_uses` distinct attempts succeed. Implementation: the file
store holds an exclusive `flock` on `<data-dir>/.store.lock` plus `fsync` of the record (and of the directory on creation); PostgreSQL uses one
transaction with `pg_advisory_xact_lock(hashtext(digest))` (shared with `Revoke` and `Quarantine`, so consumption and revocation of one artifact
are strictly ordered), `SELECT ... FOR UPDATE` on the authorization, and the unique constraints `(authorization_id, attempt_id)` and
`(authorization_id, use_number)` as the last line of defence. State survives restarts. The answer is a signed
`application/vnd.skgate.consumption.v1+json` envelope bound to authorization, run, attempt, artifact, environment and the use number; skrun checks
all of it and runs nothing otherwise.

`POST .../{id}/complete` (runner) records the receipt digest and result of a consumed attempt, once. It is an audit record, not a gate.

### TOCTOU: what remains and what bounds it

Between "consumed" and "the process exits" the world can change. What closes the window:

* **consume-then-run order**: skrun consumes first; a crash after consume spends the use and runs nothing (safe direction);
* **short expiry**: an authorization cannot be consumed more than `ttl` (default 5 min, max 1 h) after issue, and issue itself re-checks revocation;
* **atomic revocation check** inside consume (above): after `Revoke` returns, no consume succeeds (tested on both engines);
* **in-flight re-check**: skrun asks for the signed status every `--recheck-interval` (default 30 s) and aborts the run on `revoked`,
  `quarantined`, `not-allow`, `policy-superseded`, `unknown`, and after 3 consecutive failures to obtain or verify the answer; `expired` does not abort (the
  authorization was valid at start). The window after a revocation is at most one interval plus the request timeout (10 s);
* **maximum runtime**: the policy `timeout_seconds` bounds every run regardless of skgate's availability;
* **post-run receipt**: `complete` and the signed skrun receipt (carrying decision id, authorization id, run id, attempt id, `aborted`) leave an
  audit trail to compare against revocation times.

Not closed: a run that started one instant before a revocation continues until the next re-check; skgate being unreachable during a run is
tolerated for two intervals. Set `--recheck-interval` and `timeout_seconds` to the exposure you accept.

## Status (`GET /api/v1/decisions/{id}/status?nonce=<16-128 chars>`, role `runner`)

Returns `{"decision_id","status","valid","checked_at","signed_status":<DSSE>}`; HTTP 200 (also for non-valid statuses), 404 `unknown`, 503 when the
store cannot answer, 400 without a nonce. Only `signed_status` (payload type `application/vnd.skgate.status.v1+json`) is trusted: it carries
`decision_id`, `status` (`valid`, `revoked`, `quarantined`, `expired`, `not-allow`, `policy-superseded`, `unknown`), `valid`, `artifact_digest`, `environment`, the
caller's `nonce`, `issued_at` and `expires_at = issued_at + 30 s`. A verifier checks the signature, the nonce it just generated, the decision id,
the artifact and environment, and that it is not older than the window (60 s clock skew allowed). An old "valid" answer, an answer for another
decision, an unsigned answer, an unreachable skgate: all mean "do not run".

## What a consumer must check (skrun does)

1. `payloadType` equals the constant; payload is canonical base64; an Ed25519 signature by a key of the key set (active now and at `issued_at`) verifies over the PAE of the raw bytes.
2. Payload parses strictly (no unknown or duplicate members); `schema_version`, `audience == skrun`, and for a decision `decision == ALLOW`.
3. `environment` equals the environment the runtime serves.
4. `issued_at` is not in the future (5 min skew), `expires_at` is in the future and at most 7 days (decision) / 1 hour (authorization) away.
5. `artifact_digest` equals `runtime_policy.artifact_digest` and the digest of the directory about to run; for an authorization also `run_id` equals the run being started and `commands == runtime_policy.allowed_commands`.
6. For an authorization: consume it at skgate and verify the signed proof (above) **before** anything runs.
7. `artifact_kind` is absent (a skill) or `hook`, and equals the kind of what is about to run. A consumer that executes skills refuses a hook
   authorization, a consumer that executes hooks refuses one without the member, and the kind the package itself declares must agree.

## Artifact kind

skillspec `docs/artifact-kinds.md` is the contract; this is skgate's part of it.

* **Source.** The kind is derived from the signed evidence: `subject.artifact_type` `hook-package` is a hook; `skill-package`, the older
  `compiled-skill` and an absent member are a skill; any other value is a denial (`SKGATE-ARTIFACT-KIND-UNKNOWN`). The optional request member
  `artifact_kind` is a claim: when it differs from the derived kind the decision is a denial (`SKGATE-ARTIFACT-KIND-MISMATCH`).
* **Policy.** `artifact_kinds` lists the kinds a policy admits. Without it only skills are admitted; a hook under a policy that does not list
  `hook` is denied (`SKGATE-ARTIFACT-KIND-NOT-ADMITTED`). Listing a kind changes no other rule: a hook passes exactly the checks a skill
  passes, in production the whole production baseline.
* **Decision.** The member `artifact_kind` is signed into v1 and v1.1 with the value `hook` and omitted for a skill. A skill decision is
  therefore unchanged, and a verifier that predates the member (strict parsing) refuses a hook decision.
* **Execution authorization.** `POST /api/v1/execution-authorizations` takes `artifact_kind` (`skill`, the default, or `hook`): what the caller
  is about to execute. It must equal the kind of the decision, in both directions (`403 SKGATE-ARTIFACT-KIND-MISMATCH`). A hook authorization
  is single-use and short (`max_uses` 1, `ttl_seconds` at most 300, else `400 SKGATE-HOOK-AUTHORIZATION-INVALID`) and every command needs an
  executable pin with a `sha256` in `runtime.executables`, whatever `require_executable_pins` says (`403 SKGATE-EXECUTABLE-NOT-PINNED`).
* **Evaluation authorizations** carry no kind. They authorize an evaluation run of a package of either kind in an `assurance-*` environment
  and are never consumable as an execution authorization.

## v1.1: production mode and gate identity (`skgate.decision/v1.1`)

Every signed decision (an ALLOW, the only kind that carries `signed_decision`) also carries a second envelope. The response member is
`signed_decision_v1_1`. It has its own payload type, `application/vnd.skgate.decision.v1.1+json`, and is signed with the same decision key.

The payload contains every v1 member, with the same names and meaning, plus three more:

| member | meaning |
|---|---|
| `production` | `true` only when skgate runs with `--production`. An environment *named* production on a non-production gate is `false`. |
| `gate_id` | the configured identity of the gate (`--gate-id`). It is required in production; a non-production gate without one signs `unnamed-nonproduction-gate`. |
| `key_custody` | `openbao-transit` in production (D8); `file` or `memory` elsewhere |

`schema_version` is `skgate.decision/v1.1`.

v1 is unchanged. skrun and skpm keep verifying `signed_decision`.

A verifier that must tell a production gate from any other gate uses `contract.VerifyV11`. ADP and skvault are such verifiers (E07-R036).
With `RequireProduction`, `VerifyV11` refuses three cases:

* `production: false`;
* a custody other than `openbao-transit`;
* a gate id outside the allowed list.

A verifier must refuse unknown members. It must also check that the signature's key id matches the public key.

Revocation identifiers that invalidate a decision after issuance are listed in [REVOCATION_FEED.md](REVOCATION_FEED.md).

# Decision Contract v1 (skgate -> skrun)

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
| `audience` | `skrun` |
| `artifact_digest` | `sha256:<hex>` of the artifact; the consumer recomputes the digest of the directory it is about to run and compares |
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
* Rotation: deploy the new public key to skrun first, switch skgate, retire the old key after the last decision signed with it has expired
  (at most `--decision-ttl`, default 24h).

## Issuance rules

* Only an ALLOW decision made from **verified signed evidence** is signed. Decisions made with the test-only `allow_unsigned_evidence`
  policy switch are never signed, and the switch is refused when the server runs with `--production`.
* A DENY / REVIEW_REQUIRED / REASSESS_REQUIRED decision carries no `signed_decision` and no runtime policy.
* `decision_id` is unique: the file store and the SQL store both reject a second decision with an existing id.

## Replay and revocation

* Replay: a decision is bound to one artifact digest and one environment and expires; `decision_id` is unique. A verifier that needs
  one-time use must keep its own ledger of consumed ids (skrun does not by default).
* Revocation re-check: `GET /api/v1/decisions/{id}/status` (any authenticated role) returns
  `{"decision_id", "status", "valid", "artifact_digest", "environment", "expires_at", "checked_at"}` with `status` one of `valid`, `revoked`,
  `quarantined`, `expired`, `not-allow` (HTTP 200) or `unknown` (404). A store failure is a 503. Only `valid: true` means the decision may still
  be acted on. skrun uses it when `--skgate-status-url` is given (fail closed: an unreachable or non-`valid` answer refuses the run). The answer
  is only as trustworthy as the channel (TLS plus the bearer token); it is not a signed statement.

## What a consumer must check (skrun does)

1. `payloadType` equals the constant; payload is canonical base64; an Ed25519 signature by the configured key verifies over the PAE of the raw bytes.
2. Payload parses strictly; `schema_version`, `decision == ALLOW`, `audience == skrun`.
3. `environment` equals the environment the runtime serves.
4. `issued_at` is not in the future (5 min skew), `expires_at` is in the future and at most 7 days away.
5. `artifact_digest` equals `runtime_policy.artifact_digest` and the digest of the directory about to run.
6. Optionally the status endpoint above.

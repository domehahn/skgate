# Trust registry: bootstrap, update, rollback protection, revocation, semantic evidence checks

Requirements: ADP-E07-R006, R007, R010, R014, R019, R021, R023, R027 (see the PR).

## 1. Trust roots (no trust on first use)

**`--production` requires the registry** (`serve` and `evaluate`): `Policy.ValidateProduction` refuses a policy without `signatures.trust_bundle: true`, so a production gate never starts from keys listed in the policy file or without the root-signed registry (`--trust-bundle`, `--trust-root-key-file`, `--trust-state`). Without `--production` (tests, development) keys listed in the policy file keep working; that path is not a production path. `--trust-genesis` is idempotent for the very bundle that is installed, so a unit that always passes it restarts cleanly.

A production deployment says `signatures.trust_bundle: true`: the policy then lists
NO key (inline keys next to it are refused), and `skgate serve` refuses to start without

* `--trust-root-key-file`: one or more hex Ed25519 **root** public keys, one per line. This is the only thing trusted out of band (pinned by the operator);
* `--trust-bundle`: the registry, DSSE `application/vnd.skgate.trust-registry.v1+json` signed by a root key: `{version, previous_digest, issued_at, expires_at,
  trusted_keys[], approver_keys[]}` (the same key objects, purposes and scopes as the policy; `evaluation-verifier` keys live here too);
* `--trust-state`: the persistent state `{version, digest}` of the installed registry.

A bundle is applied only if: signed by a pinned root key and not expired; **version strictly greater** than the installed one (rollback protection: an old,
still validly signed registry that trusts a since-removed key is refused); **`previous_digest` equals the installed digest** (a chain: no fork, no skipped or
substituted predecessor); for the very first install there is no state AND the operator passed `--trust-genesis` AND the bundle is version 1 with no
predecessor (an implicit first install, and `--trust-genesis` over an existing state, are refused). The state is written atomically (temp, fsync, rename,
directory fsync) after everything verified. A corrupt state refuses to start. The installed keys are validated exactly like keys of the policy file (one
key, one purpose; separation of evidence/builder/approver/evaluation-verifier). The policy digest changes with the registry, so decisions made under
another registry are re-evaluated (`SKGATE-POLICY-CHANGED`), not trusted. skgate never signs a registry: that is the key ceremony of the root holders.

## 2. Semantic evidence checks

The signature covers what the signer wrote, not that it is consistent. For skil pipeline evidence (members `pipeline`, `checks`, `findings`) skgate
re-derives and refuses `SKGATE-EVIDENCE-SEMANTICS` when: the profile or required-checks policy is unknown; a baseline check is missing, duplicated, optional
or unknown; an outcome is unknown; **`complete` differs from what the checks derive** (every baseline check exactly once, required, executed); the severity
counts differ from the unsuppressed findings; `pipeline.signer_key_id` is not the key that signed. When a Verified Evaluation is presented, the evidence's
`evaluation` check must equal the check skgate derives from it and must be about the same record digest (`SKGATE-EVALUATION-CHECK-MISMATCH`). Legacy evidence
without these members is judged as before. Not verified by skgate: that the scan behind the findings was honest (skil's runner and its signing service are
trusted for that, see skil `docs/EVIDENCE_PIPELINE.md`).

## 3. Revocation, end to end

The revocation ledger (`POST /api/v1/revocations`, role admin) takes, besides package digests, two namespaced identifiers:

| identifier | revokes |
|---|---|
| `<package digest>` | the skill version (as before) |
| `key:<key id>` | an evidence-signing key OR an evaluation-verifier key: nothing it signed is accepted any more |
| `evidence:<evidence digest>` | one piece of evidence |
| `evaluation:<verified-evaluation record digest>` | one verified evaluation |

Effects, all tested: **admission**: DENY `SKGATE-EVIDENCE-KEY-REVOKED` / `-EVIDENCE-REVOKED` / `-EVALUATION-REVOKED`; **execution authorization**: no new one for a decision whose
evidence key or evidence was revoked since (403 `SKGATE-EVIDENCE-REVOKED`); **consume**: refused (403); **runtime kill-switch**: the signed status of the decision
becomes `revoked`, which skrun polls every `--recheck-interval` and aborts the run on. A ledger that cannot answer counts as revoked. Known bound: the window
between a revocation and the next status poll of a run in flight (default 30 s plus the request timeout), as in `DECISION_CONTRACT.md`.

## Revocation is atomic with consumption

`POST /authorizations/{id}/consume` hands the identifiers of the decision's evidence key (`key:<id>`) and evidence (`evidence:<digest>`) to the store
(`ConsumeInput.ExtraRevocationIDs`). The check happens INSIDE the critical section of the consumption: PostgreSQL takes the advisory lock of every identifier
(sorted, the same namespace `Revoke` uses, so there is no deadlock) before it reads the ledger, and the file store checks under its exclusive file lock. A
revocation that returned before a consume committed is therefore always seen, on every replica: there is no window between checking and spending. A ledger
that cannot answer yields a retryable 503, never a verdict. Test: `internal/multiproc.TestKeyRevocationRacingWithConsumeHasNoWindow` (three real processes on
one PostgreSQL, 60 consumes racing a key revocation), `internal/store.TestConsumeRefusedWhenAnExtraIdentifierIsRevoked` (both stores).

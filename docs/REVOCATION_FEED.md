# Revocations: tenant scoping, approval revocation, the signed feed and offline bundles

skgate is the revocation authority (decision D5, see [DECISIONS.md](DECISIONS.md)). This document covers four things:

* what a revocation applies to;
* how consumers follow revocations without trusting the network;
* how an approval is revoked;
* how a consumer may act while offline.

## Identifiers

| identifier | revokes |
|---|---|
| `sha256:<hex>` | the artifact digest |
| `key:<id>` | a key: evidence provider, evaluation verifier or approver |
| `evidence:<digest>` | one signed security evidence |
| `evaluation:<record digest>` | one verified evaluation |
| `approval:<digest>` | one signed approval. The digest is `sha256:<hex>` of its DSSE payload bytes (`admission.ApprovalDigest`), so it does not depend on the signatures. |

A revocation of any identifier that a stored decision rests on invalidates that decision. The decision then:

* reports `revoked` in its signed status;
* gets no new execution authorization;
* refuses consume.

A decision rests on these identifiers:

* its artifact digest;
* its evidence and the evidence key;
* its evaluation record;
* every approval in `approval_digests`, and the approver keys in `approver_key_ids`.

At admission, a revoked approval, or an approval signed by a revoked approver key, is refused with `SKGATE-APPROVAL-REVOKED`. A revocation ledger
that cannot answer also refuses the approval (fail closed).

## Tenant scoping

Revocations, quarantines and promotions carry `tenant` (PostgreSQL migration 5). The rule, `store.TenantApplies(record, question)`, is:

* a record without a tenant applies to every tenant;
* a record of tenant `t` applies to `t` only, never to another tenant;
* a question without a tenant is answered by every record, whatever its tenant. This is fail closed: an untenanted decision may be used by any
  tenant, so any tenant's revocation blocks it.

Admission, status, execution authorization, consume and promotion ask with the decision's tenant.

### Principals and tenants

A JWT can carry a `tenant` claim (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`). A principal bound to a tenant:

* evaluates only for its own tenant (`tenant` in the request must equal the claim; otherwise 403 `SKGATE-TENANT-MISMATCH`);
* revokes, quarantines and promotes only for its own tenant. Its writes are forced to that tenant: it cannot write a global record;
* lists only its own tenant's records and global records;
* cannot read the status of, issue for, or consume another tenant's decision or authorization. It gets 404, so the other tenant's existence is
  not disclosed;
* lifts only its own tenant's quarantines.

Static API tokens and JWTs without a `tenant` claim are operator principals: they see and act on every tenant. The CLI commands `revoke`,
`quarantine` and `promote` take `--tenant`.

## Signed revocation feed: `GET /api/v1/revocations/feed?since=N&nonce=X`

The feed is for skvault, skwatch, skrun, skpm and ADP.

### The ledger

Every `Revoke`, `Quarantine` and lifted quarantine appends an event to an append-only ledger, in the same transaction or file lock as the record
it changes:

* file store: `revocation_events.ndjson`;
* PostgreSQL: table `revocation_events`, migration 6, written under a table lock.

The sequence is gap-free, starting at 1. Each event carries `prev` (the hash of the previous event) and `hash`:

* `hash` = `sha256` over netstrings of `skgate.revocation-feed/v1`, sequence, action, identifier, environment, tenant, record_id, at and prev
  (`revfeed.EventHash`). Any language can recompute it.
* An existing installation seeds the ledger once from the records in force: revocations first, then quarantines.

### Backup and restore

The ledger is part of every backup (`revocation_events`). Restore checks the chain first: a tampered ledger is refused before anything is
removed.

Restoring an older backup puts the ledger back to an older head. Consumers that already followed a newer head then get a 409 (see below), which
`pkg/revfeed` reports as `ErrRollback`. They keep their state, and an operator must reset them deliberately.

### The answer

The answer is `{"head", "through", "signed_feed"}`. `signed_feed` is a DSSE envelope, payload type
`application/vnd.skgate.revocation-feed.v1+json`, signed with the **decision key**. Its payload contains:

* `schema_version`, `gate_id`, `production`;
* `since`, `since_hash` (the hash of event `since`), `through`, `head`, `head_hash`;
* `events` (at most 500);
* the caller's `nonce`;
* `issued_at`, and `expires_at` at most 5 minutes later.

Error responses:

| status | when |
|---|---|
| 400 | no nonce (16 to 128 characters) or a bad `since` |
| 403 | the principal is bound to a tenant (the chain cannot be cut per tenant) |
| 409 | `since` is beyond the head |
| 503 | no decision key, or the store is unavailable |

Any authenticated role may read the feed.

### The verifier: `pkg/revfeed`

`pkg/revfeed` imports nothing internal, so consumers can import it or copy it.

* `Verify(envelope, state, Options{PublicKey, GateID, RequireProduction, Nonce})` returns the next `State`. It refuses:
  * a page not signed by the decision key;
  * another gate, or a non-production gate when production is required;
  * another nonce;
  * an expired page, or one valid for too long;
  * a page that would move the state backwards (`ErrRollback`, also used for a replayed older page);
  * a page that skips events or lies about `through` (`ErrGap`);
  * a page that continues another history, or whose events do not chain or hash (`ErrFork`).

  A refused page never changes the state.
* `Client.Sync` pages until the head with a fresh nonce for each request. It turns a 409 into `ErrRollback`.
* `LoadState` and `SaveState` persist the state atomically with mode 0600.
* `State.Revoked`, `State.Quarantined` and `State.Blocked` answer with skgate's environment and tenant rules.

A consumer must treat any error as "revocation state unknown" and fail closed.

## Offline-decision bundles (E06-R026): `POST /api/v1/offline-bundles`

Offline use must be explicit, verified and time-bound.

### Issuance

skgate issues a bundle only when the policy sets `offline: {"max_ttl_seconds": N}`, with N from 60 to 604800. The caller needs the role
`authorizer` (or `admin`) and sends `{"decision_ids": [...], "ttl_seconds": T}`, with T at most N. Each decision must be:

* a signed ALLOW;
* of the caller's tenant;
* unexpired;
* made under the current policy;
* unrevoked: its artifact, evidence, keys, evaluation and approvals are all unrevoked, and the artifact is not quarantined.

### Content

The bundle is a DSSE envelope, payload type `application/vnd.skgate.offline-bundle.v1+json`, signed with the decision key. It carries:

* `gate_id`, `production`, `policy_digest`;
* `issued_at` and `expires_at`. The bundle never outlives a decision it carries, and never lives more than 7 days;
* `revocation_head` and `revocation_head_hash`;
* the records in force at that head (`revoked`);
* one entry per decision: digest, tree digest, environment, tenant, expiry, the revocation identifiers it rests on, and its signed v1.1
  decision.

### Verifying a bundle: `pkg/offline`

* `Verify(envelope, Options{PublicKey, GateID, RequireProduction, KnownRevocationHead})` refuses:
  * another key, gate or mode;
  * an expired or too long-lived bundle;
  * a bundle older than the revocation state the consumer has already seen (`ErrStale`).
* `Bundle.Allows(digest, env, tenant, now)` admits only:
  * an unexpired entry;
  * of that environment;
  * of that tenant (or untenanted);
  * none of whose identifiers is revoked or quarantined in the bundle's snapshot.

  A consumer that holds a newer `revfeed.State` must also check it.

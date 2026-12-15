# Independent security review of skgate PR #5 and skrun PR #6

Scope: skgate `fix/adp-e07-evidence-identity-contract` at `f524485b`, skrun `feat/skgate-decision-contract-v1` at `77af2503` (the heads that were
under review). The previous author's report was treated as unverified; every claim below was re-derived from the code. Line numbers refer to the
reviewed commits unless a "fixed in" column names the new location. skrun's counterpart is `skrun/docs/SECURITY_REVIEW.md`.

Method: read the code, wrote the failing test or reproduction first, then the fix, then a mutation check for every new check
(`docs/SECURITY_REVIEW_PR5.md#mutation-checks`).

## Findings

Severity: **H** = an attacker (or a mistake) can obtain an execution or an admission they must not get; **M** = weakens a control that exists;
**L** = hygiene. Status: **fixed** = fixed by the commit that adds this file, with a test; **open** = not fixed, with the reason.

| # | Sev | Finding (reviewed commit) | Status |
|---|---|---|---|
| 1 | H | **A valid signature was the only authority test.** One list, `signatures.trusted_keys`, authorised a key to judge security evidence (`internal/admission/evidence.go:93`), to sign the in-toto signature statement (`evaluator.go:205`) and to sign provenance (`evaluator.go:225`). A builder key could therefore also declare "passed, complete, risk low, no capabilities" about any artifact, and an evidence key could vouch for provenance. The separation of approver keys from evidence keys (`policy.go:142-155`) did not cover builder keys. | **fixed** `internal/crypto/attestation/attestation.go` (`TrustedKey.Purpose`, `KeyScope`, `KeysFor`, `VerifyDSSEFor`), `internal/policy/policy.go` (`validateKeys`), call sites `evidence.go`, `evaluator.go`, `approval.go`. Tests `admission/authority_test.go`, `policy/purpose_test.go`. |
| 2 | H | **The admission decision was a bearer token for arbitrary executions.** skrun accepted it as its production policy (`skrun cmd/skrun/main.go:176`, `internal/policy/decision_v1.go:102`): any holder could run any allowed command, any number of times, for 24 h (`MaxLifetime` 7 d, `contract.go:30`), on any run. Nothing tied an execution to a task or run. | **fixed** execution authorization (`internal/contract/authorization.go`, `internal/api/authorization.go`); skrun `exec --production` runs only against one. |
| 3 | H | **No replay or multi-use protection.** `docs/DECISION_CONTRACT.md:56-57` left one-time use to the verifier ("skrun does not by default"). | **fixed** persistent atomic consumption, file store (flock + fsync) and PostgreSQL (row lock, advisory lock, unique constraints). |
| 4 | H | **The PostgreSQL store could not be opened.** No driver is registered anywhere (`internal/store/factory.go:15` calls `sql.Open("postgres", ...)`, `go.mod` has no dependencies), so `--storage postgres` failed at start. | **fixed** `github.com/lib/pq v1.10.9` (the one new dependency; reviewed: pure Go, no cgo). |
| 5 | H | **A fresh PostgreSQL installation failed to migrate.** `Migrate` read `schema_migrations` before creating it (`migrations.go:88`); in PostgreSQL the failed read aborts the transaction and the following DDL dies with "current transaction is aborted". Found by running the real database. Concurrent starters also raced. | **fixed** `migrations.go` (bootstrap inside the transaction under an advisory lock). |
| 6 | M | **The status answer was unauthenticated in effect and unsigned.** Route required `RoleViewer` (`server.go:93`), which `HasPermission` grants to every role (`auth.go:245`); the answer was plain JSON (`server.go:208`) that only TLS and the bearer protected, with no binding to the question (replay of an old "valid"), and it scanned the whole decision table per call (`server.go:176`). | **fixed** runner role only, signed (`application/vnd.skgate.status.v1+json`), bound to decision id, caller nonce and a 30 s window, point lookup. skrun verifies all of it. |
| 7 | M | **One static token was admin for everything** (`auth.go:57`, `main.go:672`): the runtime would have needed the token that can revoke, promote and evaluate. | **fixed** `SKGATE_RUNNER_TOKEN` (consume, status, complete) and `SKGATE_AUTHORIZER_TOKEN` (issue), distinct from each other and from the admin token. **open (L)**: tokens are compared by map lookup, not in constant time (`auth.go:131`); network-timing exploitation of a 24+ character random token is impractical, but a `subtle.ConstantTimeCompare` loop should replace it. |
| 8 | M | **Tenant and subject name were not bound.** The decision payload (`contract.go:47-61`) had no tenant; the signed evidence subject name was never compared with the request. | **fixed** `tenant` is asserted by the authenticated requester, scopes key authority and is signed into the decision and the authorization; the signed subject name must equal the request's (`SKGATE-EVIDENCE-SUBJECT-MISMATCH`). Namespace scope is checked against the **signed** name. |
| 9 | M | **File store: in-process mutex only** (`file.go:19`), so two replicas on one directory could interleave read-modify-write; `Unquarantine` removed the file and then re-appended (`file.go:266`), so a crash lost every quarantine (fails open). | **fixed** `flock` on `.store.lock` for every write, atomic temp-file + rename + directory fsync for rewrites. |
| 10 | M | **skrun: no key rotation or revocation of the verifier key.** One hex key (`decision_v1.go:104`). | **fixed** key sets with validity windows and `revoked` (`skrun internal/policy/keys.go`). |
| 11 | M | **skrun: darwin production sandbox ran nothing.** The Seatbelt profile (`backend_darwin.go:47-59`) lacks the read of `/`; dyld aborts every process (exit 134) on this macOS (Darwin 25.3). The breakout test hid it with a skip (`breakout_test.go:172`). | **fixed** profile line added; the test now fails when a backend exists but cannot run `echo`. |
| 12 | M | **skrun: receipt never carried the decision** (`receipt.go:37` field exists, `runtime.go:66` never set it). | **fixed** receipt carries decision id, authorization id, run id, attempt id, and `aborted`. |
| 13 | M | **skrun: revocation after the start of a run was invisible.** Status was checked once, before. | **fixed** `--recheck-interval` (default 30 s) aborts the run on revocation or after 3 failed re-checks; the policy timeout bounds the rest. |
| 14 | M | **Postgres revoke / consume ordering.** A consume that read "not revoked" could commit after `Revoke` had returned. | **fixed** both take `pg_advisory_xact_lock(hashtext(digest))`; `TestRevocationRace` asserts no consume succeeds after `Revoke` returned, on both engines. |
| 15 | L | `policy validate` could not inventory a tree of policies. | **fixed** `skgate policy validate --dir`. |
| 16 | M | darwin sandbox was wider than its documentation. The profile always allows writing `/private/tmp` and `/tmp` and reading `/private/var`, `/Library`, `/System`, `/usr` (`backend_darwin.go:53-65`), even with `allow_workspace_write=false`; a sandboxed command can leave data for the next run in `/tmp` and read other temp data of the user. Not fixed: narrowing needs a per-run temp directory and an allow-list of dyld paths that must be tested on several macOS releases. Linux (bubblewrap) is not affected (`--tmpfs /tmp`). | **fixed (NEW-1)** see skrun `docs/SECURITY_REVIEW.md` #7: minimal Seatbelt profile, per-run private temp dir, real-sandbox tests. Linux changes are not run on this host. |
| 17 | M | `allowed_commands` was a basename check resolved with `exec.LookPath` on the runtime's PATH. A directory earlier on PATH wins; the sandbox mounts system trees read-only, but PATH itself is not pinned in the authorization. | **fixed (NEW-2)** the execution authorization pins resolved path + sha256 per command (`executables`), skrun refuses a different LookPath result or binary before consuming and again before the start. |
| 18 | L | **open: `risk` mapping** treats the mere absence of findings as `low`; evidence with `scan.status=PASS` but no scanner coverage is `complete=false` only if the policy requires completeness. Documented behaviour of PR #5, unchanged. | **open** (policy owners must set `require_complete`) |

## Answers to the review questions

1. **Signer scope.** `purpose` (mandatory) and `scope` (environments, tenants, artifact namespaces) per key. Evidence only from
   `evidence-provider`, in-toto signature/provenance statements only from `builder`, approvals only from `approver`; a key (by key material, not
   id) may appear once. The threshold counts only keys that are authorised for the environment, tenant and signed subject name.
2. **Bindings.** Signed into the admission decision: artifact digest, policy digest, environment, tenant, audience, evidence digest, validity,
   issuer and key id. Execution authorization adds decision id, run id, task id, commands, max uses, short expiry. skrun verifies artifact digest
   (of the directory it is about to run), environment, audience, run id, commands and expiry; skgate verifies at consume the artifact digest,
   environment, run id, revocation and quarantine. Not verifiable by the consumer and therefore documented, not enforced: the policy digest (skrun
   does not hold the skgate policy) and the tenant (skrun has no tenant of its own; it is carried into the receipt through the authorization id).
3. **Admission versus execution.** Different payload types, different endpoints, different verifiers. Neither verifies as the other (tests in
   both repositories). The admission decision stays reusable; it is no longer enough to run anything.
4. **Replay.** See `DECISION_CONTRACT.md`, "Consumption" and "TOCTOU".
5. **Status.** Authenticated, signed, nonce- and time-bound, runner role; skrun refuses on any failure to obtain or verify it.
6. **Concurrency and PostgreSQL.** Real `postgres:16` in docker, 24 parallel consumers, restart (re-open) and revocation race on both engines,
   plus separate OS processes for the file store. Skipped with an explicit message only without docker.
7. **End to end.** `skrun/cmd/skrun/e2e_test.go` drives a real `skgate serve --production` and the real `skrun exec --production`.
   On this host (darwin/arm64) the Seatbelt sandbox works after fix 11; see the PR description for the exact results. Evidence is the fixture
   generator, not the real skil CLI, because skil issue #130 is still open; the test calls `SKRUN_E2E_EVIDENCE_CMD` instead when it is set.
8. **Migration.** `docs/MIGRATION.md`.

## What was not verified

* The real skil evidence CLI (skil PR #131, `ca3655c`) was exercised for admission only: `internal/admission/real_skil_pipeline_test.go` pins
  evidence produced by `skil evidence emit`. Findings from that run, all fail-closed, none fixed here: (a) the skil subject is the SHA-256 of the
  **package** (`.tgz`), while skrun binds the digest of the **artifact directory** (`artifact.DigestDirectory`); the two never match, so a real
  skil-evidenced package cannot be run by skrun until a mapping (unpack-and-digest in skpm/ADP, or one digest definition) exists; (b) skgate derives
  `passed` only from `verdict == CLEAR`, and skil reports `REVIEW` for a package with one low finding, so that package is DENY (`SKGATE-ASSURANCE-FAILED`);
  (c) without OSV, YARA and an evaluation result skil honestly emits `complete=false`. The end-to-end run in skrun therefore still uses its fixture
  evidence (`SKRUN_E2E_EVIDENCE_CMD` takes the real CLI as soon as (a) is resolved).
* Linux bubblewrap on a real Linux host (no Linux host was available; the Linux backend is unchanged and only its unit tests ran).
* PostgreSQL behaviour under multiple server processes against one database was exercised with goroutines sharing one pool and with re-opened
  stores, not with several skgate processes.
* Clock skew between skgate and skrun beyond the 60 s allowed (`gate.Skew`).
* The ADP repository's `scripts/skills/gate_policy.py` builds `trusted_keys` without purposes; it will fail validation when its skgate pin is moved
  to a release containing this change (see `docs/MIGRATION.md`). It was not changed here.

## Mutation checks

Each new check was disabled in turn (the check replaced by `false` or removed) and the affected tests run; a mutant is "killed" when a test fails.
Result: 70 mutants over both repositories (purpose and scope filters, key-set rules, issue preconditions, role gates, status nonce and freshness,
file and PostgreSQL consume paths, revocation inside consume, idempotency, restart, migration bootstrap, skrun binding/lifetime/key-window checks,
consumption and status verification, monitor, exec ordering), **69 killed, 1 survivor**: removing only the `FOR UPDATE` row lock in the
PostgreSQL consume is equivalent, because the per-digest advisory lock already serialises; removing both locks is killed (the unique constraints
then turn the race into errors). Three first-round survivors were weak tests and were strengthened (multi-round parallel test, multi-replica
file test, token-role unit test, key-window test, `--policy` refusal in the end-to-end test).


## Follow-up (integration review, ADP findings S-18, S-19, NEW-1, NEW-2)

| # | Sev | Finding | Status |
|---|---|---|---|
| 19 | H | **S-18: a real skil-evidenced package could never run in skrun.** skil attests the sha256 of the archive, skrun binds the digest of the unpacked directory. | **fixed** signed `subject.tree_digest` (skil), carried by skgate as `artifact_digest` (+ `package_digest`), verified by skrun (`--package`); golden vector shared by skil and skrun; real end-to-end in skrun `e2e_skil_test.go`. |
| 20 | M | **S-19: a REVIEW verdict (one low finding) was always DENY.** | **fixed without weakening** `assurance.review_requires_approval` + signed `accept-review-verdict` approval; completeness unchanged. Real-evidence tests: REVIEW_REQUIRED, ALLOW, DENY (self-approval, wrong digest). Remaining: no skil CLI yields an evaluation from a real agent runtime, so `complete=true` needs an operator-provided runtime adapter (skil docs). |
| 21 | M | **NEW-2: API tokens were looked up in a map** (not constant time). | **fixed** `crypto/subtle` over fixed-size digests of all registered tokens; JWT MAC already used `hmac.Equal`. Timing itself is not unit-tested, a structural test pins the implementation. |

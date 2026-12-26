# Changelog

## Unreleased: artifact kind `hook`

* New artifact kind `hook` next to `skill` (skillspec `docs/artifact-kinds.md`, operator decision 2026-12-25). The kind is derived from the
  signed evidence (`subject.artifact_type`: `hook-package` is a hook; `skill-package`, `compiled-skill` and an absent member are a skill; any
  other value is denied with `SKGATE-ARTIFACT-KIND-UNKNOWN`).
* New policy member `artifact_kinds`. Without it a policy admits skills only; a hook is denied (`SKGATE-ARTIFACT-KIND-NOT-ADMITTED`) until the
  policy lists `hook`. No other rule depends on the kind: a hook passes exactly the checks a skill passes. The member is omitted when unset,
  so the digest of an existing policy does not change.
* Decisions (v1, v1.1) and execution authorizations carry the signed member `artifact_kind` with the value `hook`. It is **omitted for a
  skill**: skill decisions and authorizations are unchanged. A strict verifier that predates the member refuses a hook decision.
* `POST /api/v1/execution-authorizations` takes `artifact_kind` (`skill` by default). It must be the kind of the admitted artifact, in both
  directions (`SKGATE-ARTIFACT-KIND-MISMATCH`). A hook authorization is single-use, valid for at most 300 seconds, and needs an executable pin
  with a `sha256` for every command (`SKGATE-HOOK-AUTHORIZATION-INVALID`, `SKGATE-EXECUTABLE-NOT-PINNED`).
* The optional request member `artifact_kind` of `POST /api/v1/evaluate` is a claim; a claim that differs from the signed evidence is denied.
* Migration: none for skills. To admit hooks, add `"artifact_kinds": ["skill", "hook"]` to the policy (this changes the policy digest and
  supersedes existing decisions, as every policy change does) and update the consumers of hook decisions (skrun, ADP) first.

## Unreleased: production baseline, no policy downgrade in production

* **breaking.** `serve|evaluate --production` refuse a policy that is weaker than the production baseline (`ValidateProduction`). Each violation
  is named by its rule id:
  * a risk ceiling above `medium` (`SKGATE-PRODUCTION-BASELINE-RISK`);
  * a `capabilities.deny` without `arbitrary_shell`, `unrestricted_network` and `unrestricted_secret_access` (`SKGATE-PRODUCTION-BASELINE-DENY`);
  * `runtime.allow_network: true` (`SKGATE-PRODUCTION-BASELINE-NETWORK`);
  * `external_api` or `filesystem_write` in neither `capabilities.approval_required` nor `capabilities.deny` (`SKGATE-PRODUCTION-BASELINE-APPROVAL`).

  Before, such a policy started as long as it kept the assurance invariants. A production evaluator that holds one anyway denies with the same
  ids (fail closed). Stricter policies are unaffected. See [docs/PRODUCTION_INVARIANTS.md](docs/PRODUCTION_INVARIANTS.md#production-baseline).
* Migration: run `skgate evaluate --production` (or `serve --production`) against the production policy. If it is refused, raise the policy to the
  baseline; `examples/production-policy.json` already meets it. Non-production policies need no change.

## Unreleased: skillspec pre-release contract v1

* **breaking.** Build metadata (`1.2.3+build.4`) is refused everywhere (`SKGATE-SUBJECT-VERSION-INVALID`), as skillspec `docs/prerelease.md`
  1.2 requires: SemVer ignores it for precedence, so one version could name two artifacts. Republish such a package under a new strict version.
* The version checks are `VersionDecision` and `SignedVersionDecision` and pass the shared skillspec vectors
  (`internal/admission/testdata/skillspec-prerelease-admission.json`, digest-pinned).

## Unreleased (earlier): version contract, pre-releases only in authorized non-production environments

* **breaking.** The subject version must be SemVer 2.0.0 (`SKGATE-SUBJECT-VERSION-INVALID`); a production gate (a `--production` server or an
  environment named like production) also needs it (`SKGATE-SUBJECT-VERSION-MISSING`) and never admits a pre-release
  (`SKGATE-PRERELEASE-IN-PRODUCTION`).
* New `assurance.prerelease_environments`: the non-production environments of the policy in which a pre-release may be admitted; every other
  environment denies it (`SKGATE-PRERELEASE-NOT-AUTHORIZED`). Production-named or unserved environments are refused by `Validate`, and
  `ValidateProduction` refuses a policy that lists any.
* The signed skil `subject.version` is read: it must equal the requested version (`SKGATE-EVIDENCE-SUBJECT-MISMATCH`). New
  `assurance.require_signed_version` makes its absence a denial (`SKGATE-SUBJECT-VERSION-UNSIGNED`).
* Migration: callers that sent a non-SemVer version (for example `"1"`) must send the package's SemVer version.

## Unreleased: Windows support for the file store and key custody

* The file store's cross-process lock is real on Windows: `LockFileEx` on `.store.lock` (via `golang.org/x/sys/windows`, the one new
  dependency, maintained by the Go project, pure Go, no cgo). It previously refused every write there. Other non-unix platforms still refuse.
* Key-file privacy per platform (`internal/fsutil`): on unix, unchanged and strict (no group or other mode bits). On Windows, which has no 0600
  mode, the file's DACL is checked: only the owner, the current user, SYSTEM and BUILTIN\Administrators may hold an allow entry; a NULL DACL,
  any other principal or an ACE type that is not understood is refused. `skgate keygen` creates the key with a protected owner-and-SYSTEM DACL
  at creation time. Applies to `--key-file`, `--evaluation-key-file` and `--transit-token-file`.
* Directory fsync after a rename stays a real fsync on unix. On Windows a directory cannot be fsynced, so the step only checks that the
  directory exists. The file itself is still fsynced before the rename, so a crash can lose the rename but never leave a torn file.
  Durability of the rename then depends on NTFS metadata journaling, which is a weaker guarantee than on unix.

## Unreleased: E07, complete evidence at admission and continuous trust on policy change

* **breaking.** Production additionally requires `assurance.require_sbom`, `signatures.required` and `provenance.required`: a valid evidence
  signature alone never admits. `require_sbom` requires the signed skil SBOM (`skil.skill-bom/v1`) bound to package and tree digest; a present
  SBOM is verified in every mode (`bom_digest` recomputed as skil computes it; pinned against real skil 366de44 output).
* **breaking.** `require_complete` (and every `--production` server) counts only a completeness skgate re-derived from the skil pipeline
  members: evidence without them is `SKGATE-EVIDENCE-PIPELINE-REQUIRED`.
* **breaking.** A production gate counts a Verified Evaluation only of a `(spec_digest, suite_digest)` pinned in `evaluation.pinned_specs`
  (`SKGATE-EVALUATION-SPEC-NOT-PINNED`); `suite_digest` is now required in a Verified Evaluation.
* Continuous trust: a decision made under another policy digest has the signed status `policy-superseded`; consume refuses it
  (`409 SKGATE-POLICY-CHANGED`) and also refuses an authorization whose decision is unknown, expired or not an ALLOW.
* The signed decision status is readable by the security-reviewer role (the skwatch monitor) as well as by the runner.

## Unreleased: WP3, production invariants and plumbing

Breaking changes are marked **breaking**. Upgrade steps are in [docs/MIGRATION.md](docs/MIGRATION.md).

### Production invariants

* **breaking.** `ValidateProduction`, and therefore `serve`, `evaluate` and `reassess` with `--production`, refuses a policy unless
  `assurance.require_evaluation`, `require_complete` and `require_tree_digest` are all true. See
  [docs/PRODUCTION_INVARIANTS.md](docs/PRODUCTION_INVARIANTS.md) (E07-R025).
* **breaking (D7).** Scripted (model-less) evaluations are refused as admission evidence in every environment. The one exception is a `dev`
  environment that the policy opts in with `assurance.scripted_evaluation_environments: ["dev"]`. Staging refuses them as well, and production
  refuses the switch itself.

### Decision signing (D8)

* **breaking (D8).** The decision key can be signed through OpenBao Transit: `--decision-key-transit`, `--transit-mount`,
  `--decision-key-transit-key`, `--transit-token-file` or `SKGATE_TRANSIT_TOKEN`, and `--transit-ca-file`. The evaluation-authorizer key works
  the same way: `--evaluation-authorizer-key-transit-key`. In production:
  * key files are refused;
  * Transit and `--gate-id` are required.

  The `store` tooling uses the same flags.
* **Decision Contract v1.1** (`signed_decision_v1_1`): the v1 payload plus `production`, `gate_id` and `key_custody`, signed with the decision
  key. The v1 envelope is unchanged (E07-R036).

### Tenants, approvals and revocations

* **Tenant scoping** for revocations, quarantines, promotions and status (E07-R026):
  * PostgreSQL migration 5;
  * the JWT `tenant` claim;
  * cross-tenant isolation over HTTP;
  * an untenanted question is answered by every record (fail closed);
  * the CLI takes `--tenant`.
* **Approval revocation** (`approval:<digest>`, and `key:<approver>`) at admission. Decisions record the approvals they used
  (`approval_digests`, `approver_key_ids`). A later revocation of those, or of `evaluation:<record digest>`, invalidates the decision at status,
  authorization and consume (E07-R010).
* **Signed revocation feed** `GET /api/v1/revocations/feed`. It is append-only, hash-chained and gap-free (PostgreSQL migration 6) and is part
  of backup and restore. Each page is DSSE-signed with the decision key and nonce-bound, and is valid for 5 minutes. Its verifier and client is
  `pkg/revfeed`, with no internal imports; it refuses rollback, gaps, forks, another gate or key, and stale pages (E06-R021, D5).
* **Offline-decision bundles** (E06-R026): `POST /api/v1/offline-bundles`, only with `policy.offline`. A bundle is signed, expiring and carries a
  revocation snapshot. It is verified with `pkg/offline`.

### Documentation

* [docs/DECISIONS.md](docs/DECISIONS.md) (D5, D7, D8)
* [docs/REVOCATION_FEED.md](docs/REVOCATION_FEED.md)
* the v1.1 section of [docs/DECISION_CONTRACT.md](docs/DECISION_CONTRACT.md)

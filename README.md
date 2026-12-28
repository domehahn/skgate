# skgate

[![CI](https://github.com/domehahn/skgate/actions/workflows/ci.yml/badge.svg)](https://github.com/domehahn/skgate/actions/workflows/ci.yml)
[![Release](https://github.com/domehahn/skgate/actions/workflows/release.yml/badge.svg)](https://github.com/domehahn/skgate/actions/workflows/release.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/domehahn/skgate)](https://goreportcard.com/report/github.com/domehahn/skgate)
[![Go Reference](https://pkg.go.dev/badge/github.com/domehahn/skgate.svg)](https://pkg.go.dev/github.com/domehahn/skgate)
[![Go Version](https://img.shields.io/github/go-mod/go-version/domehahn/skgate)](https://github.com/domehahn/skgate/blob/main/go.mod)
[![License](https://img.shields.io/github/license/domehahn/skgate)](https://github.com/domehahn/skgate/blob/main/LICENSE)
[![Release](https://img.shields.io/github/v/release/domehahn/skgate)](https://github.com/domehahn/skgate/releases)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/domehahn/skgate/badge)](https://scorecard.dev/viewer/?uri=github.com/domehahn/skgate)

`skgate` (**Skill Gate Governance Plane**) is an open, vendor-neutral admission control, policy evaluation, and governance plane for immutable AI agent skill artifacts.

It answers one central question before execution or deployment:

> *May this exact artifact digest be published, promoted, installed, or executed in this environment under this policy?*

`skgate` does **not** scan skills. `skil` produces assurance evidence; `skgate` evaluates whether that evidence satisfies organizational security policy, verifies cryptographic signatures inside the trust boundary, tracks promotions and revocations, and enforces environment-specific admission rules.

```text
skcr ──> skil ──> skgate ──> skpm ──> SkillForge ──> skgate ──> skpm ──> skrun
```

## Features

- **Deterministic Policy Evaluation**: Binds security decisions to immutable `sha256:<digest>` subject identities.
- **Cryptographic Attestation Verification**: Verifies Dead Simple Signing Envelopes (DSSE / in-toto), Sigstore bundles, and GitHub Attestation provenance predicates inside the trust boundary.
- **Durable Dual-Storage**: Supports local fsync-backed NDJSON audit files and PostgreSQL database persistence with embedded SQL schema migrations.
- **OIDC Workload Identity & RBAC**: Standard Bearer API token & OIDC JWT authentication with Role-Based Access Control (`admin`, `evaluator`, `promoter`, `auditor`, `viewer`).
- **Promotion & Revocation Management**: State persistence APIs and CLI commands to promote skills or emergency-revoke artifact digests fail-closed across environments.
- **High Availability & Disaster Recovery**: Built-in `backup` and `restore` state commands, verified multi-replica consistency, zero third-party runtime dependencies.

## Quick start

Go 1.23 or newer is required.

```bash
# Build & Test
go build ./cmd/skgate
go test -race ./...
go vet ./...

# Validate Policy
skgate policy validate --policy examples/production-policy.json

# Local Policy Evaluation
skgate evaluate --policy examples/production-policy.json --input examples/evaluation.json

# Manage Skill Lifecycle (Promotions & Revocations)
skgate promote --digest sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --env production --reason "Release candidate approved"
skgate revoke --digest sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb --env production --reason "CVE-2026-9999 emergency revocation"

# View Active State
skgate promotions --env production
skgate revocations --env production

# Backup & Restore State
skgate backup --data-dir ./data --out backup.json
skgate restore --data-dir ./data --in backup.json

# Environment Doctor Check
skgate doctor --policy examples/production-policy.json --data-dir ./data
```

## Server Deployment

Start the production HTTP admission server:

```bash
export SKGATE_API_TOKEN='your-production-bearer-token'
# decision key and evaluation-authorizer key are ed25519 keys in OpenBao Transit (decision D8); key files are refused in production
export SKGATE_TRANSIT_TOKEN='...'   # or --transit-token-file (mode 0600; on Windows an owner-only ACL)
skgate serve --policy policy.json --production --gate-id prod-eu-1 \
  --decision-key-transit https://openbao.internal:8200 --transit-mount transit --decision-key-transit-key skgate-decision \
  --evaluation-authorizer-key-transit-key skgate-evaluation-authorizer \
  --addr 127.0.0.1:8081 --data-dir ./data
```

The production policy must satisfy [docs/PRODUCTION_INVARIANTS.md](docs/PRODUCTION_INVARIANTS.md). Those invariants include a trust bundle and
`require_evaluation`, `require_complete` and `require_tree_digest`. `examples/production-policy.json` is a starting point that does not satisfy
them by itself. Outside production, `skgate keygen --out decision.key --pub-out decision.key.pub` with `--decision-key-file decision.key` still
works.

The maintainer decisions (D5, D7, D8) are in [docs/DECISIONS.md](docs/DECISIONS.md). The tenant scoping, approval revocation, the signed
revocation feed (`GET /api/v1/revocations/feed`, verifier `pkg/revfeed`) and offline-decision bundles (`pkg/offline`) are in
[docs/REVOCATION_FEED.md](docs/REVOCATION_FEED.md).

Every request needs `Authorization: Bearer ...` (no header is a 401 in every mode); `SKGATE_API_TOKEN` (16+ characters) is required to start in every
mode. A non-production server listens on loopback only unless `--allow-non-loopback` is given. Audit identities (`revoked_by`, `promoted_by`,
`quarantined_by`, `requested_by`) come from the authenticated caller, never from the request body.

### Evidence, approvals, and the decision for skrun

* Assurance facts (passed, complete, risk, capabilities, provider, timestamps) are derived from a **signed skil `SecurityEvidenceV1` envelope**
  verified against the `signatures.trusted_keys` whose `purpose` is `evidence-provider` (a key trusted for another purpose is refused);
  request-body claims are ignored or, if stated, must match (mismatch = DENY). No signed evidence = DENY.
  See [docs/EVIDENCE_AND_IDENTITY.md](docs/EVIDENCE_AND_IDENTITY.md).
* Every trusted key has exactly one `purpose` (`evidence-provider`, `builder`, `approver`, `evaluation-verifier`) and an optional scope (environments, tenants,
  artifact namespaces). **Breaking:** policies whose keys have no purpose do not load; see [docs/MIGRATION.md](docs/MIGRATION.md) and run
  `skgate policy validate --dir <tree>`.
* An evaluation result counts only as a skeval **Verified Evaluation** (`evidence.verified_evaluation`, DSSE `application/vnd.skeval.verified-evaluation.v1+json`) signed by a key
  with purpose `evaluation-verifier`; `assurance.require_evaluation` makes it a precondition of ALLOW and skgate re-derives the `evaluation` check
  (executed / skipped / failed) from it, bound to the package digest and the signed tree digest. See [docs/EVALUATION_ISSUER.md](docs/EVALUATION_ISSUER.md).
* Approvals are signed records by `approver` keys (`capabilities.approver_keys` or `trusted_keys` with that purpose); a string list never approves.
* Every ALLOW from signed evidence carries `signed_decision`, a **Decision Contract v1** envelope (Ed25519 over the raw payload bytes) that
  `skrun` can verify, but that **admission decision authorizes no execution**. A run needs an **execution authorization**
  (`POST /api/v1/execution-authorizations`: per run, short expiry, counted use), which `skrun exec --production` consumes atomically at skgate
  (`POST .../{id}/consume`) before it starts anything. `GET /api/v1/decisions/{id}/status?nonce=` returns a signed, nonce-bound answer.
  Roles: `SKGATE_RUNNER_TOKEN` (consume, status, complete) and `SKGATE_AUTHORIZER_TOKEN` (issue) are separate from `SKGATE_API_TOKEN` (admin).
  A caller that only asks for admission decisions gets `SKGATE_EVALUATOR_TOKEN` (evaluate; read revocations, the signed feed, promotions and
  quarantines): it can neither revoke, quarantine nor promote, so it does not need the admin token. `SKGATE_PROMOTER_TOKEN`,
  `SKGATE_SECURITY_REVIEWER_TOKEN` and `SKGATE_AUDITOR_TOKEN` are the static credentials of the remaining roles. `SKGATE_VIEWER_TOKEN` is for
  a caller that only follows revocations (it reads revocations, the signed feed, promotions and quarantines). Every token is optional,
  at least 16 characters and distinct from every other one; skgate refuses to start otherwise.
  See [docs/DECISION_CONTRACT.md](docs/DECISION_CONTRACT.md), [docs/SECURITY_REVIEW_PR5.md](docs/SECURITY_REVIEW_PR5.md).

### Endpoints

| Endpoint | Method | Required Role | Description |
| :--- | :--- | :--- | :--- |
| `/api/v1/evaluate` | `POST` | `evaluator` / `admin` | Evaluate skill evidence against admission policy |
| `/api/v1/promotions` | `POST` | `promoter` / `admin` | Record skill artifact environment promotion |
| `/api/v1/promotions` | `GET` | `viewer` / `admin` | List active environment promotions |
| `/api/v1/revocations` | `POST` | `admin` | Emergency revoke skill artifact digest |
| `/api/v1/revocations` | `GET` | `viewer` / `admin` | List active environment revocations |
| `/api/v1/decisions` | `GET` | `auditor` / `admin` | Retrieve historical admission audit records |
| `/api/v1/evaluation-authorizations` | `POST` | `evaluation-issuer` / `admin` | Assurance mode: the twin skeval Evaluation Authorizations for ONE evaluation run (no execution authorization, no decision), see [docs/EVALUATION_ISSUER.md](docs/EVALUATION_ISSUER.md) |
| `/api/v1/decisions/{id}/status` | `GET` | any authenticated role | Revocation / expiry re-check of an issued decision |
| `/healthz` | `GET` | *Public* | Liveness probe |
| `/readyz` | `GET` | *Public* | Readiness probe |
| `/metrics` | `GET` | *Public* | Prometheus-compatible evaluation metrics |

## Decision Model

`skgate` emits four deterministic decision outcomes:

- `ALLOW`: All policy rules satisfied; returns bounded effective runtime policy for `skrun`.
- `DENY`: Hard rejection (e.g. signature failure, digest mismatch, revoked artifact, denied capabilities, excessive risk).
- `REVIEW_REQUIRED`: Approval required for requested capability (e.g. `filesystem_write`).
- `REASSESS_REQUIRED`: Evidence is stale or provider version is below minimum threshold.

Every decision binds to an immutable SHA-256 artifact digest and records structured, stable reason codes.

## Toolchain Interop

```text
skcr -> skil -> skgate -> skpm -> SkillForge -> skgate -> skpm -> skrun
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [BUILD_VERIFICATION.md](BUILD_VERIFICATION.md), and [PRODUCTION_READINESS.md](PRODUCTION_READINESS.md).

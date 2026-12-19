# Maintainer decisions

Decisions taken by the maintainers for the supply-chain work (work package WP3). Each one is binding for the code in this repository. The code
that enforces each decision is named, so a reviewer can check it.

## D5: skgate is the promotion and revocation authority

**Decision.** skgate holds the authoritative record of which artifact digests are promoted to an environment and which digests or identifiers are
revoked or quarantined. Other components (skvault, skwatch, skrun, skpm, ADP, SkillForge) do not keep their own revocation lists. They follow
skgate's list.

**What this repository does.**

* Revocations, quarantines and promotions are recorded only through skgate (`POST /api/v1/revocations`, `/quarantines`, `/promotions`, or the
  CLI). The actor always comes from the authenticated principal.
* Every revocation, quarantine and lifted quarantine is an event in an append-only, hash-chained ledger. Consumers follow it through the signed
  feed `GET /api/v1/revocations/feed` with the verifier in `pkg/revfeed`. See [REVOCATION_FEED.md](REVOCATION_FEED.md).
* All of these records are scoped to a tenant. See [REVOCATION_FEED.md](REVOCATION_FEED.md#tenant-scoping).
* What can be revoked: an artifact digest, `key:<id>`, `evidence:<digest>`, `evaluation:<record digest>` and `approval:<digest>`.

**Not done here.** The evaluator does not require a promotion record before it admits an artifact. Whether execution needs a promotion (E06-R020)
remains a follow-up for the supply-chain worker and ADP.

## D7: scripted evaluations are admission evidence only in `dev`

**Decision.** A verified evaluation produced by the model-less `scripted` harness adapter is not admission evidence, with one exception: an
environment named `dev` that the policy explicitly opts in. Staging refuses scripted evaluations too.

**Enforced by:**

* `internal/policy/policy.go`:
  * `AssurancePolicy.ScriptedEvaluationEnvironments`: the only accepted entry is `"dev"`, and only if `dev` is among the policy's
    environments.
  * `Policy.AcceptsScriptedEvaluation`.
  * `ValidateProduction` refuses the switch altogether.
* `internal/admission/evaluator.go`: the scripted-evaluation case denies with `SKGATE-EVALUATION-SCRIPTED-ONLY` in two situations:
  * on a `--production` gate;
  * in every environment the switch does not name.

## D8: decision signing through OpenBao Transit; key files only outside production

**Decision.** The decision key (and the evaluation-authorizer key) can live in OpenBao Transit. A `--production` gate refuses key files.

**Enforced by:**

* `internal/contract/transit.go`: `TransitKeySigner`. It follows the same contract as skil's `TransitSigner`:
  * `GET /v1/{mount}/keys/{key}` reads the key, which must be ed25519; the latest version is pinned.
  * `POST /v1/{mount}/sign/{key}` signs with `key_version`; the answer must be `vault:v<N>:`.
  * Every signature is verified locally before it is used.
  * https is required (plain http only for loopback); redirects are not followed.
* `cmd/skgate/keys.go`, with these flags:
  * `--decision-key-transit <addr>`, `--transit-mount`, `--decision-key-transit-key`;
  * `--evaluation-authorizer-key-transit-key`;
  * `--transit-token-file` (must be mode 0600; on Windows an owner-only ACL) or `SKGATE_TRANSIT_TOKEN`;
  * `--transit-ca-file`.
* `cmd/skgate/main.go`, which enforces the following for `serve`, `evaluate` and `reassess`:
  * with `--production`, `--decision-key-file` and `--evaluation-authorizer-key-file` are refused before any key is read;
  * `--decision-key-transit` and `--gate-id` are required;
  * after loading, the signer must report custody `openbao-transit`.
* The custody is signed into every Decision Contract v1.1 envelope (`key_custody`). A verifier can therefore refuse a production decision that
  was not signed through Transit; `contract.VerifyV11` with `RequireProduction` does exactly that.

A real-OpenBao test exists: `TestTransitSignerAgainstRealOpenBao`. It runs only when `SKGATE_TEST_OPENBAO_ADDR` and `SKGATE_TEST_OPENBAO_TOKEN`
are set; otherwise it is skipped and gives the reason.

# Evidence derivation, approvals and caller identity

## Assurance facts come from signed evidence

The request body is **not** a source of `passed`, `complete`, `risk`, `capabilities`, `provider`, `provider_version` or `completed_at`.
`evidence.security_evidence` must be a DSSE envelope with `payloadType` `application/vnd.skil.security-evidence.v1+json` (skil
`SecurityEvidenceV1`), Ed25519 over the PAE, verified with `attestation.VerifyDSSEFor` against the `signatures.trusted_keys` whose purpose is `evidence-provider` and whose scope admits the
environment, tenant and signed subject name (threshold `signatures.threshold`, counting only such keys). Everything is then derived from the signed payload:

| fact | derivation |
|---|---|
| subject | `subject.digest` must equal the requested subject digest (else DENY `SKGATE-EVIDENCE-SUBJECT-MISMATCH`) |
| passed | `scan.status == "PASS"` and `scan.verdict == "CLEAR"` and `assurance.closure_state != "UNSAFE"` |
| complete | `complete` |
| risk | from the signed finding counts: `critical_count>0` -> `critical`; else `high_count>0` -> `high`; else `medium_count>0` -> `medium`; else `low` |
| capabilities, provider, provider_version | the payload values |
| completed_at / age | `issued_at` (policy `assurance.maximum_age`) |
| validity | `expires_at` is required; evidence at or after it is DENY `SKGATE-EVIDENCE-EXPIRED`. The decision never outlives it |

Claim fields in the request body (`provider`, `provider_version`, `completed_at`, `complete`, `passed`, `risk`, `capabilities`) are optional; when
present they must equal the derived values, otherwise DENY `SKGATE-CLAIM-MISMATCH` (this also covers capability injection). Fields that never had
a trustworthy meaning (`signature_verified`, `signer_identity`, `provenance_verified`, `evidence_digest`, `status`) and the string list
`approvals` are removed; the API rejects them as unknown members. Without signed evidence the answer is DENY `SKGATE-EVIDENCE-UNSIGNED`.
Payloads with duplicate JSON members are refused. `evidence_digest` of the payload is carried into the decision but not recomputed (the signature
covers it).

`policy.assurance.allow_unsigned_evidence` exists for tests only: claims are then taken from the request, decisions are labelled
`evidence_source: "unsigned-test"`, are **never signed** for skrun, and `serve --production` / `evaluate --production` refuse the policy. Use of
the switch is visible in every stored decision.

skil status: the pinned skil produces `SecurityEvidenceV1` only through its library (`internal/evidence`); there is no CLI or public API that
emits the signed envelope. The fixture in `internal/admission/testdata/` was produced by skil's own code (`NewSecurityEvidenceV1` + `SignDSSE`,
commit 944c32c) with the generator saved next to it.

## Approvals

An approval is a DSSE envelope (`application/vnd.skgate.approval.v1+json`) signed by a key with purpose `approver` (`capabilities.approver_keys`, or `trusted_keys` entries with that purpose), whose key material may not
appear under any other purpose (policy validation enforces this). Payload: `approval_id`, `subject_digest`, `environment` (required),
`capability`, `policy_digest` (the digest skgate reports as `policy_digest`), `approved_at`, `expires_at` (required). It counts only if every
binding matches, it is unexpired, and the approver (the id of the approver key that signed) is **not** the authenticated requester. For this to
be enforceable approver key ids must equal the approvers' identities as skgate sees them (`jwt:<sub>`). A requester that cannot be identified
cannot use approvals.

## Caller identity

* Every route requires `Authorization: Bearer ...`; no header is 401 in every mode. There is no anonymous or development role.
* `serve` refuses to start without `SKGATE_API_TOKEN` (at least 16 characters) in every mode.
* A non-production server binds to loopback only (default `127.0.0.1:8081`); `--allow-non-loopback` is the explicit override.
* `revoked_by`, `promoted_by`, `quarantined_by` and the decision's `requested_by` are set from the authenticated principal (`token:<fingerprint>`
  for the static token, `jwt:<sub>` for a JWT; a JWT without `sub` is rejected). A request body that names them is a 400.
* CLI commands act with the local operating-system identity (`cli:<user>`); the `--by` flag no longer exists.

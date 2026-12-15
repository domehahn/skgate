# DSSE verification

skgate verifies DSSE envelopes (https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) strictly:

* The signed message is `PAE(payloadType, payload) = "DSSEv1" SP len(type) SP type SP len(payload) SP payload` (byte lengths).
* **Ed25519** signs the PAE bytes themselves (RFC 8032 hashes internally). It is **not** applied to `SHA-256(PAE)`. skil, go-securesystemslib and the
  other DSSE implementations do it this way. Earlier skgate versions verified Ed25519 over `SHA-256(PAE)` and therefore rejected every skil
  envelope (`SKGATE-DSSE-INVALID`), which made `signatures.required=true` unsatisfiable for skil artifacts.
* **ECDSA P-256** signs `SHA-256(PAE)` (ASN.1 DER), the algorithm's own hash. Nothing else (no RSA, no other curves) is accepted for DSSE.
* The algorithm comes from the **trusted key in the policy** (`signatures.trusted_keys[].algorithm`) and must match the PEM key type. The envelope
  cannot choose or downgrade it. There is no fallback to a second scheme and no hex/raw signature or payload encoding; only standard or URL-safe base64.
* `payloadType` must be exactly `application/vnd.in-toto+json`; a signature made under another type does not verify.
* The verified payload must be an in-toto statement whose `subject[].digest.sha256` equals the subject digest of the evaluated artifact. A valid
  signature for another artifact is not evidence for this one. The same checks apply to DSSE provenance (`provenance.required`); a payload type
  alone is no longer accepted as provenance.

* Limits (fail closed): at most 16 signatures, 64 trusted keys, 1 MiB of payload text. Base64 must be canonical (no whitespace, no non-zero padding bits).
* `signatures.threshold` (default 1): the number of **distinct key materials** that must verify; repeating one signature, or listing one key under two
  ids, does not add up.
* The in-toto statement must not contain duplicate JSON members (parsers disagree on which one wins).
* Key rotation: `not_before` / `not_after` (RFC 3339) per trusted key; during a rotation both keys are listed with overlapping windows, afterwards the
  old one expires and is removed. A malformed bound is a policy error, not "unbounded".

## Policy

```json
"signatures": {
  "required": true,
  "trusted_identities": ["trusted-ci"],          // Sigstore identities, unchanged
  "trusted_keys": [                               // DSSE keys, reviewed
    {"id": "sha256:167b…", "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": "-----BEGIN PUBLIC KEY-----\n…"}
  ]
}
```

`id` must equal the envelope's `keyid` when the envelope names one (an unauthenticated hint, never trusted on its own). `trusted_identities[0]` is no
longer interpreted as a PEM key.

## Migration and re-attestation

* Artifacts signed by skil (Ed25519 over the PAE) now verify unchanged; nothing has to be re-signed.
* A signature created by a tool that signed `SHA-256(PAE)` with Ed25519 is not DSSE-conformant and is rejected. Re-attest it with a conformant signer.
  There is deliberately no legacy mode; if one is ever needed it has to be a separately versioned and reviewed policy schema.
* Policies with `signatures.required=true` that relied on `trusted_identities[0]` being a PEM key must move that key to `trusted_keys` with its algorithm.
* Policies with `provenance.required=true` that accepted DSSE provenance must now provide `trusted_keys` with purpose `builder`.
* Every `trusted_keys` entry needs a `purpose`; see `docs/MIGRATION.md`.

## Test vectors

`internal/crypto/attestation/testdata/`: the PAE example of the protocol document, an envelope created by go-securesystemslib (independent reference
implementation) and a real provenance produced by the pinned skil with its public key.

## Sigstore bundles and GitHub attestations (fail closed)

* A Sigstore bundle that carries its own `publicKeyPem` is accepted only if that key is one of the operator's **pinned** trusted public keys
  (`TrustRoots.TrustedPublicKeys`). A key delivered inside the evidence proves nothing.
* A certificate-based bundle needs configured Fulcio roots **and** non-empty `signatures.trusted_identities`; without either it is rejected.
  Signature and digest are canonical base64 / 64 hex digits (no hex or raw-text fallback).
* The transparency log (Rekor) is **not** verified by this version; a policy that needs it must not rely on Sigstore bundles yet.
* A GitHub attestation is provenance only with a certificate that chains to the configured GitHub attestation roots (code-signing usage), a digest equal to the
  artifact's, and a builder id listed in `provenance.trusted_builders`. A bare JSON claim is never accepted.

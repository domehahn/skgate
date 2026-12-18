# Production invariants

`skgate serve|evaluate|reassess --production` refuses to start when any of these does not hold. `policy.ValidateProduction` and `cmd/skgate`
check them before any key is read.

## Policy

| invariant | why |
|---|---|
| `assurance.allow_unsigned_evidence` is false | request-body claims are not evidence |
| no stand-in environment | a test environment is not a production environment |
| `trust_bundle` is set (root-signed trust registry) | keys come from a verified, rollback-protected registry |
| `assurance.require_evaluation: true` | no ALLOW without a skeval Verified Evaluation |
| `assurance.require_complete: true` | no ALLOW from incomplete evidence |
| `assurance.require_tree_digest: true` | the signed evidence must name the unpacked tree that skrun binds |
| no `assurance.scripted_evaluation_environments` | scripted (model-less) evaluations are never production evidence (D7) |

A policy that lacks any of the three `require_*` switches is refused with:

```
production requires assurance.require_evaluation=true, ...: a production policy may not admit without them (docs/PRODUCTION_INVARIANTS.md)
```

## Keys and identity (D8)

* The decision key is in OpenBao Transit: `--decision-key-transit`. `--decision-key-file` is refused.
* An evaluation-authorizer key, when one is configured, is also in Transit: `--evaluation-authorizer-key-transit-key`.
  `--evaluation-authorizer-key-file` is refused.
* `--gate-id` (`^[a-z0-9][a-z0-9._-]{0,63}$`) names the gate. It is signed into every v1.1 decision, every revocation-feed page and every offline
  bundle.

## At admission

The following are denied at every production gate, whatever the policy says:

* scripted evaluations;
* stand-in or unattested provider-model evaluations;
* unpinned drivers;
* unsigned evidence.

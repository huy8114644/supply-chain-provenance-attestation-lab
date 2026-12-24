# Supply-chain Provenance and Attestation Lab

A local, evidence-driven lab for binding an artifact digest to an SBOM, SLSA-style provenance statement and a detached signature. It demonstrates the verification boundary that a production registry or admission controller must enforce before deployment.

The repository is deliberately self-contained. `fixtures/` contains a deterministic sample artifact, SPDX-like SBOM and in-toto Statement. `supply_chain_lab/` verifies the subject digest, trusted builder, required materials and Ed25519 signature over canonical provenance JSON. `scripts/demo.py` creates an ephemeral key and evidence bundle under the ignored `evidence/local/` directory.

The Ed25519 verifier keeps local tests independent from an external identity provider. It is a testable policy core, not a claim that this repository provides Sigstore Fulcio, Rekor, an OCI registry or a Kubernetes admission controller. The `make verify-cosign` target shows where a real Cosign bundle is verified when the Cosign CLI is installed. Production use still requires keyless identity, transparency-log verification, registry access controls and a deployment admission integration.

## Architecture

```mermaid
flowchart LR
  Artifact[Deterministic artifact] --> Digest[SHA-256 subject digest]
  Artifact --> SBOM[SPDX SBOM]
  Artifact --> Prov[in-toto / SLSA provenance]
  Prov --> Sign[Detached signature]
  Digest & SBOM & Prov & Sign --> Policy[Offline policy verifier]
  Policy -->|verified| Release[Release evidence]
  Policy -->|rejected| Stop[Block promotion]
```

## Quickstart

Requirements are Python 3.11+ and `pip`. Docker is optional for future registry or Cosign integration.

```bash
make setup
make lint
make test
make demo
make tamper-test
```

`make demo` writes only ignored local evidence. `make tamper-test` proves that altered artifacts, altered provenance and malformed signatures are rejected. The fixture is synthetic and contains no credentials, cloud account data or production image.

## Evidence contract

Every accepted bundle must satisfy all of these checks.

- `artifact_sha256` equals the artifact bytes.
- The SBOM and provenance each contain exactly one subject with the same SHA-256 digest.
- The provenance builder equals the trusted builder in `fixtures/policy.json`.
- The provenance contains at least one material.
- The detached signature validates against canonical provenance JSON and the supplied public key.

The verifier emits a JSON result with `status`, artifact digest, builder and material count. A rejection emits `status: rejected` and a reason suitable for a CI log. Do not put private keys, tokens or signed production metadata in the repository.

## Cosign and admission handoff

For a real OCI flow, build and push by immutable digest, generate an SPDX or CycloneDX SBOM, sign the digest with Cosign, attach an in-toto/SLSA provenance bundle, then verify the signature and predicate in the registry or admission layer. The current repository stops at the policy core so the behavior remains reproducible offline. A future adapter can consume Cosign bundles without changing the subject-binding rules tested here.

## Validation and limitations

CI runs Python 3.11–3.13, compilation, tests, demo generation and tamper tests. The suite does not contact an OCI registry, Fulcio, Rekor, Kubernetes API or cloud account. It does not prove SLSA certification. Review the exact commit and evidence artifact before promotion.

MIT licensed. See [LICENSE](LICENSE).

# Registry and admission verification handoff

This lab stops at an offline policy core. A production adapter must preserve the tested subject-binding rules before promotion.

## Required handoff

1. Build and push by immutable image digest.
2. Generate an SPDX or CycloneDX SBOM for that digest.
3. Attach a Cosign signature and an in-toto/SLSA provenance statement.
4. Verify signer identity, transparency-log policy, subject digest, trusted builder, materials and predicate type.
5. Enforce the result in the registry or admission controller before deployment.

The adapter must reject unsigned, tampered, wrong-builder and unsupported-predicate evidence. Keep private keys, credentials and production metadata outside Git. The current repository does not contact an OCI registry, Fulcio, Rekor, Kubernetes API or cloud account.

"""Offline verification of artifact, SBOM, provenance and detached signatures."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_bytes, load_json, sha256_file


class VerificationError(ValueError):
    """Raised when evidence fails the supply-chain policy."""


def _require(mapping: dict[str, Any], key: str) -> Any:
    if key not in mapping:
        raise VerificationError(f"missing required field: {key}")
    return mapping[key]


def _subject_digest(document: dict[str, Any], label: str) -> str:
    subjects = _require(document, "subject")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict):
        raise VerificationError(f"{label}.subject must contain exactly one object")
    digest = _require(subjects[0], "digest")
    if not isinstance(digest, dict) or digest.get("sha256") is None:
        raise VerificationError(f"{label}.subject.digest.sha256 is required")
    value = digest["sha256"]
    if not isinstance(value, str) or len(value) != 64:
        raise VerificationError(f"{label}.subject.digest.sha256 must be a 64-character hex digest")
    return value


def _read_signature(path: Path) -> bytes:
    value = path.read_text(encoding="utf-8").strip()
    try:
        return base64.b64decode(value, validate=True)
    except Exception as error:
        raise VerificationError("signature must be base64") from error


def _read_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except Exception as error:
        raise VerificationError("invalid public key PEM") from error
    if not isinstance(key, Ed25519PublicKey):
        raise VerificationError("public key must be Ed25519")
    return key


def verify_evidence(
    *,
    artifact: Path,
    sbom: Path,
    provenance: Path,
    signature: Path,
    public_key: Path,
    policy: Path,
) -> dict[str, Any]:
    """Verify all evidence and return a machine-readable result.

    The signed payload is the canonical provenance document. This mirrors the
    immutable subject binding used by Cosign/in-toto while keeping the lab
    runnable without a registry or external identity provider.
    """
    policy_doc = load_json(policy)
    sbom_doc = load_json(sbom)
    provenance_doc = load_json(provenance)
    artifact_digest = sha256_file(artifact)
    expected_digest = _require(policy_doc, "artifact_sha256")
    if artifact_digest != expected_digest:
        raise VerificationError(
            f"artifact digest mismatch: expected {expected_digest}, got {artifact_digest}"
        )
    for label, document in (("sbom", sbom_doc), ("provenance", provenance_doc)):
        if _subject_digest(document, label) != artifact_digest:
            raise VerificationError(f"{label} subject does not bind to artifact digest")
    expected_predicate = _require(policy_doc, "required_predicate_type")
    if provenance_doc.get("predicateType") != expected_predicate:
        raise VerificationError("provenance predicate type is not allowed")
    expected_builder = _require(policy_doc, "trusted_builder")
    builder = provenance_doc.get("builder", {}).get("id")
    if builder != expected_builder:
        raise VerificationError(f"untrusted builder: {builder!r}")
    materials = provenance_doc.get("materials")
    if not isinstance(materials, list) or not materials:
        raise VerificationError("provenance.materials must contain at least one material")
    payload = canonical_bytes(provenance_doc)
    try:
        _read_public_key(public_key).verify(_read_signature(signature), payload)
    except InvalidSignature as error:
        raise VerificationError("detached signature verification failed") from error
    return {
        "status": "verified",
        "artifact_sha256": artifact_digest,
        "builder": builder,
        "material_count": len(materials),
        "policy": policy_doc.get("name", "unnamed"),
    }

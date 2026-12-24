from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from supply_chain_lab.canonical import canonical_bytes
from supply_chain_lab.policy import VerificationError, verify_evidence

ROOT = Path(__file__).parents[1]


def bundle(tmp_path: Path) -> dict[str, Path]:
    private = Ed25519PrivateKey.generate()
    public_path = tmp_path / "public.pem"
    public_path.write_bytes(
        private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    provenance = json.loads((ROOT / "fixtures/provenance.json").read_text())
    provenance_path = tmp_path / "provenance.json"
    provenance_path.write_text(json.dumps(provenance))
    signature_path = tmp_path / "signature.b64"
    signature_path.write_text(base64.b64encode(private.sign(canonical_bytes(provenance))).decode())
    return {
        "artifact": ROOT / "fixtures/artifact.txt",
        "sbom": ROOT / "fixtures/sbom.spdx.json",
        "provenance": provenance_path,
        "signature": signature_path,
        "public_key": public_path,
        "policy": ROOT / "fixtures/policy.json",
    }


def test_valid_evidence_is_verified(tmp_path: Path) -> None:
    result = verify_evidence(**bundle(tmp_path))
    assert result["status"] == "verified"
    assert result["material_count"] == 1


@pytest.mark.parametrize("mutation", ["artifact", "builder", "signature"])
def test_tampering_is_rejected(tmp_path: Path, mutation: str) -> None:
    paths = bundle(tmp_path)
    if mutation == "artifact":
        altered = tmp_path / "artifact.txt"
        altered.write_bytes(paths["artifact"].read_bytes() + b"tampered")
        paths["artifact"] = altered
    elif mutation == "builder":
        document = json.loads(paths["provenance"].read_text())
        document["builder"]["id"] = "https://attacker.invalid/builder"
        paths["provenance"].write_text(json.dumps(document))
    else:
        paths["signature"].write_text(base64.b64encode(b"bad").decode())
    with pytest.raises(VerificationError):
        verify_evidence(**paths)


def test_wrong_subject_digest_is_rejected(tmp_path: Path) -> None:
    paths = bundle(tmp_path)
    document = json.loads(paths["sbom"].read_text())
    document["subject"][0]["digest"]["sha256"] = "0" * 64
    altered = tmp_path / "sbom.json"
    altered.write_text(json.dumps(document))
    paths["sbom"] = altered
    with pytest.raises(VerificationError, match="sbom subject"):
        verify_evidence(**paths)


def test_wrong_predicate_type_is_rejected(tmp_path: Path) -> None:
    paths = bundle(tmp_path)
    document = json.loads(paths["provenance"].read_text())
    document["predicateType"] = "https://attacker.invalid/predicate"
    paths["provenance"].write_text(json.dumps(document))
    with pytest.raises(VerificationError, match="predicate type"):
        verify_evidence(**paths)

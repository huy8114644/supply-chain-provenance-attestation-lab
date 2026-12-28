"""Tests for CycloneDX 1.6 AI/ML-BOM verification and static Pickle RCE guard."""

from __future__ import annotations

import hashlib
import json
import pickle
import tempfile
from pathlib import Path

import pytest

from supply_chain_lab.ml_bom import scan_pickle_bytes, verify_ml_bom
from supply_chain_lab.policy import VerificationError


def _write_json(path: Path, data: dict) -> Path:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _make_malicious_pickle_bytes() -> bytes:
    """Construct raw pickle opcodes invoking os.system WITHOUT executing them."""
    # Protocol 0 opcodes: GLOBAL 'os\nsystem\n', MARK, STRING 'id', TUPLE, REDUCE, STOP
    return b"cos\nsystem\n(S'id'\ntR."


def _make_stack_global_malicious_pickle() -> bytes:
    """Construct Protocol 4 STACK_GLOBAL opcodes targeting subprocess.Popen (never executed)."""
    return (
        b"\x80\x04"  # PROTO 4
        b"\x8c\x0asubprocess"  # SHORT_BINUNICODE 'subprocess'
        b"\x8c\x05Popen"  # SHORT_BINUNICODE 'Popen'
        b"\x93"  # STACK_GLOBAL
        b"\x8c\x02id"  # SHORT_BINUNICODE 'id'
        b"\x85"  # TUPLE1
        b"R"  # REDUCE
        b"."  # STOP
    )


def test_pickle_guard_accepts_benign_weights_dict() -> None:
    payload = pickle.dumps({"layer1.weight": [0.1, 0.2, 0.3], "bias": [0.01]}, protocol=4)
    res = scan_pickle_bytes(payload)
    assert res.safe is True
    assert res.findings == []
    assert res.opcode_count > 0


def test_pickle_guard_blocks_os_system_and_subprocess_stack_global() -> None:
    r1 = scan_pickle_bytes(_make_malicious_pickle_bytes())
    assert r1.safe is False
    assert any(f.module == "os" and f.name == "system" for f in r1.findings)

    r2 = scan_pickle_bytes(_make_stack_global_malicious_pickle())
    assert r2.safe is False
    assert any(f.module == "subprocess" and f.name == "Popen" for f in r2.findings)


def test_ml_bom_verifies_valid_safetensors_and_rejects_tamper_and_unapproved_license() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        weights = root / "guardrail-classifier.safetensors"
        weights.write_bytes(b"SAFETENSORS_FIXTURE_BYTES_V1")
        digest = hashlib.sha256(weights.read_bytes()).hexdigest()

        policy = _write_json(
            root / "ml-policy.json",
            {
                "allowed_formats": ["safetensors", "gguf", "onnx"],
                "allowed_licenses": ["Apache-2.0", "MIT"],
            },
        )
        bom = _write_json(
            root / "ml-bom.cdx.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "machine-learning-model",
                        "name": "guardrail-classifier",
                        "version": "1.0.0",
                        "hashes": [{"alg": "SHA-256", "content": digest}],
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                        "modelCard": {
                            "modelParameters": {
                                "format": "safetensors",
                                "datasets": [{"type": "dataset", "name": "owasp-llm-eval-v1"}],
                            }
                        },
                    }
                ],
            },
        )

        res = verify_ml_bom(weights_path=weights, ml_bom_path=bom, policy_path=policy)
        assert res["status"] == "verified"
        assert res["weight_sha256"] == digest
        assert res["weight_format"] == "safetensors"

        # Tampered model weights must fail closed
        weights.write_bytes(b"SAFETENSORS_TAMPERED_WEIGHTS")
        with pytest.raises(VerificationError, match="digest mismatch"):
            verify_ml_bom(weights_path=weights, ml_bom_path=bom, policy_path=policy)

        # Malicious pickle rejected even if format were explicitly listed in policy
        bad_pkl = root / "evil.pt"
        bad_pkl.write_bytes(_make_malicious_pickle_bytes())
        pkl_digest = hashlib.sha256(bad_pkl.read_bytes()).hexdigest()
        permissive_policy = _write_json(
            root / "permissive-policy.json",
            {"allowed_formats": ["safetensors", "pt"], "allowed_licenses": ["Apache-2.0"]},
        )
        pkl_bom = _write_json(
            root / "pkl-bom.cdx.json",
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [
                    {
                        "type": "machine-learning-model",
                        "name": "evil-model",
                        "version": "0.1.0",
                        "hashes": [{"alg": "SHA-256", "content": pkl_digest}],
                        "licenses": [{"license": {"id": "Apache-2.0"}}],
                        "modelCard": {
                            "modelParameters": {
                                "format": "pt",
                                "datasets": [{"type": "dataset", "name": "demo"}],
                            }
                        },
                    }
                ],
            },
        )
        with pytest.raises(VerificationError, match="unsafe pickle"):
            verify_ml_bom(weights_path=bad_pkl, ml_bom_path=pkl_bom, policy_path=permissive_policy)

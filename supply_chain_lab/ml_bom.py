"""CycloneDX 1.6 AI/ML-BOM verification and static Python Pickle RCE opcode guard.

Inspects serialized model weights and metadata deterministically without ever
deserializing untrusted pickle payloads (uses stdlib pickletools.genops only).
"""

from __future__ import annotations

import pickletools
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .canonical import load_json, sha256_file
from .policy import VerificationError

DANGEROUS_PICKLE_GLOBALS: frozenset[tuple[str, str]] = frozenset({
    ("os", "system"),
    ("os", "popen"),
    ("posix", "system"),
    ("posix", "popen"),
    ("nt", "system"),
    ("nt", "popen"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "run"),
    ("builtins", "eval"),
    ("builtins", "exec"),
    ("builtins", "__import__"),
    ("builtins", "compile"),
    ("__builtin__", "eval"),
    ("__builtin__", "exec"),
    ("__builtin__", "__import__"),
    ("importlib", "import_module"),
    ("shutil", "rmtree"),
    ("socket", "socket"),
    ("webbrowser", "open"),
    ("codecs", "decode"),
})

DANGEROUS_MODULES: frozenset[str] = frozenset({
    "os",
    "posix",
    "nt",
    "subprocess",
    "pty",
    "commands",
    "urllib",
    "urllib.request",
    "http.client",
    "requests",
    "socket",
})


@dataclass(frozen=True)
class PickleFinding:
    opcode: str
    position: int
    module: str
    name: str
    reason: str


@dataclass(frozen=True)
class PickleScanResult:
    safe: bool
    opcode_count: int
    findings: list[PickleFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe": self.safe,
            "opcode_count": self.opcode_count,
            "findings": [asdict(f) for f in self.findings],
        }


def scan_pickle_bytes(data: bytes) -> PickleScanResult:
    """Statically disassemble a pickle stream and flag unsafe global/callable imports.

    Never executes or instantiates any object from the payload.
    """
    findings: list[PickleFinding] = []
    string_stack: list[str] = []
    opcode_count = 0

    try:
        for opcode, arg, pos in pickletools.genops(data):
            opcode_count += 1
            opname = opcode.name
            position = pos if pos is not None else -1

            if opname in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "SHORT_BINSTRING", "BINSTRING"}:
                if isinstance(arg, str):
                    string_stack.append(arg)
                    if len(string_stack) > 8:
                        string_stack.pop(0)
            elif opname in {"GLOBAL", "INST"} and isinstance(arg, str):
                parts = arg.split(" ", 1) if " " in arg else arg.split("\n", 1)
                mod = parts[0].strip()
                attr = parts[1].strip() if len(parts) > 1 else ""
                if (mod, attr) in DANGEROUS_PICKLE_GLOBALS or mod in DANGEROUS_MODULES:
                    findings.append(
                        PickleFinding(
                            opcode=opname,
                            position=position,
                            module=mod,
                            name=attr,
                            reason=f"Unsafe pickle callable {mod}.{attr} can execute arbitrary code on load",
                        )
                    )
            elif opname == "STACK_GLOBAL" and len(string_stack) >= 2:
                mod, attr = string_stack[-2], string_stack[-1]
                if (mod, attr) in DANGEROUS_PICKLE_GLOBALS or mod in DANGEROUS_MODULES:
                    findings.append(
                        PickleFinding(
                            opcode=opname,
                            position=position,
                            module=mod,
                            name=attr,
                            reason=f"Unsafe STACK_GLOBAL callable {mod}.{attr} can execute arbitrary code on load",
                        )
                    )
    except (ValueError, IndexError, KeyError, UnicodeDecodeError, struct.error, EOFError) as error:
        findings.append(
            PickleFinding(
                opcode="PARSE_ERROR",
                position=-1,
                module="",
                name="",
                reason=f"Malformed or truncated pickle stream rejected fail-closed: {error}",
            )
        )

    return PickleScanResult(safe=len(findings) == 0, opcode_count=opcode_count, findings=findings)


def scan_pickle_file(path: Path) -> PickleScanResult:
    return scan_pickle_bytes(path.read_bytes())


def verify_ml_bom(
    *,
    weights_path: Path,
    ml_bom_path: Path,
    policy_path: Path,
) -> dict[str, Any]:
    """Verify a CycloneDX 1.6 AI/ML-BOM against local model weights and policy."""
    bom = load_json(ml_bom_path)
    policy = load_json(policy_path)

    if bom.get("bomFormat") != "CycloneDX" or str(bom.get("specVersion", "")) < "1.5":
        raise VerificationError("ML-BOM must use CycloneDX specVersion >= 1.5 (1.6 recommended)")

    components = bom.get("components")
    if not isinstance(components, list) or not components:
        raise VerificationError("ML-BOM must declare at least one machine-learning-model component")

    model = next(
        (c for c in components if isinstance(c, dict) and c.get("type") == "machine-learning-model"),
        None,
    )
    if model is None:
        raise VerificationError("ML-BOM is missing a component with type='machine-learning-model'")

    # 1. Verify cryptographic digest binding to actual weight file
    actual_sha = sha256_file(weights_path)
    hashes = model.get("hashes")
    expected_sha = None
    if isinstance(hashes, list):
        for entry in hashes:
            if isinstance(entry, dict) and entry.get("alg") == "SHA-256":
                expected_sha = entry.get("content")
                break
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise VerificationError("ML-BOM model component requires a 64-char SHA-256 hash")
    if actual_sha != expected_sha:
        raise VerificationError(
            f"model weight digest mismatch: expected {expected_sha}, got {actual_sha}"
        )

    # 2. Verify model format policy & run static pickle RCE guard if pickle/pytorch
    model_card = model.get("modelCard")
    if not isinstance(model_card, dict):
        raise VerificationError("ML-BOM must include a CycloneDX modelCard block")
    model_params = model_card.get("modelParameters")
    if not isinstance(model_params, dict):
        raise VerificationError("modelCard.modelParameters is required")
    datasets = model_params.get("datasets")
    if not isinstance(datasets, list) or not datasets:
        raise VerificationError("modelCard.modelParameters.datasets must record training dataset provenance")

    weight_format = weights_path.suffix.lstrip(".").lower() or str(model_params.get("format", "")).lower()
    allowed_formats = set(policy.get("allowed_formats", ["safetensors", "gguf", "onnx"]))
    if weight_format not in allowed_formats:
        raise VerificationError(
            f"unapproved model weight format '{weight_format}' (allowed: {sorted(allowed_formats)})"
        )

    pickle_scan: dict[str, Any] | None = None
    if weight_format in {"pkl", "pickle", "pt", "pth"}:
        scan = scan_pickle_file(weights_path)
        pickle_scan = scan.to_dict()
        if not scan.safe:
            raise VerificationError(
                f"unsafe pickle deserialization gadget detected: {scan.findings[0].module}.{scan.findings[0].name}"
            )

    # 3. Verify license allowlist
    approved_licenses = set(policy.get("allowed_licenses", []))
    licenses = model.get("licenses")
    declared_ids: list[str] = []
    if isinstance(licenses, list):
        for item in licenses:
            if isinstance(item, dict) and isinstance(item.get("license"), dict):
                lic_id = item["license"].get("id")
                if isinstance(lic_id, str):
                    declared_ids.append(lic_id)
    if approved_licenses and (not declared_ids or not any(lic in approved_licenses for lic in declared_ids)):
        raise VerificationError(
            f"model license {declared_ids} is not in allowed policy {sorted(approved_licenses)}"
        )

    return {
        "status": "verified",
        "model_name": model.get("name"),
        "model_version": model.get("version"),
        "weight_format": weight_format,
        "weight_sha256": actual_sha,
        "licenses": declared_ids,
        "dataset_count": len(datasets),
        "pickle_scan": pickle_scan,
    }

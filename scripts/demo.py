#!/usr/bin/env python3
"""Create and verify a local evidence bundle without cloud credentials."""
from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from supply_chain_lab.canonical import canonical_bytes
from supply_chain_lab.policy import verify_evidence

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "evidence/local"


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    (OUT / "public_key.pem").write_bytes(
        public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    provenance = json.loads((ROOT / "fixtures/provenance.json").read_text())
    (OUT / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    (OUT / "sbom.spdx.json").write_bytes((ROOT / "fixtures/sbom.spdx.json").read_bytes())
    (OUT / "policy.json").write_bytes((ROOT / "fixtures/policy.json").read_bytes())
    signature = private.sign(canonical_bytes(provenance))
    (OUT / "signature.b64").write_text(base64.b64encode(signature).decode() + "\n")
    result = verify_evidence(
        artifact=ROOT / "fixtures/artifact.txt",
        sbom=OUT / "sbom.spdx.json",
        provenance=OUT / "provenance.json",
        signature=OUT / "signature.b64",
        public_key=OUT / "public_key.pem",
        policy=OUT / "policy.json",
    )
    (OUT / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

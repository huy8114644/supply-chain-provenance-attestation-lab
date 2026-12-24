#!/usr/bin/env python3
"""Run the negative tamper checks against a generated local bundle."""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from supply_chain_lab.policy import VerificationError, verify_evidence

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    import subprocess
    subprocess.run(["python3", str(ROOT / "scripts/demo.py")], cwd=ROOT, check=True)
    out = ROOT / "evidence/local"
    with tempfile.TemporaryDirectory() as temp:
        temp_path = Path(temp)
        tampered_artifact = temp_path / "artifact.txt"
        tampered_artifact.write_bytes((ROOT / "fixtures/artifact.txt").read_bytes() + b"tampered\n")
        try:
            verify_evidence(
                artifact=tampered_artifact,
                sbom=out / "sbom.spdx.json",
                provenance=out / "provenance.json",
                signature=out / "signature.b64",
                public_key=out / "public_key.pem",
                policy=out / "policy.json",
            )
        except VerificationError as error:
            print(f"tampered artifact rejected: {error}")
        else:
            raise SystemExit("tampered artifact was accepted")
        unsigned = temp_path / "unsigned.b64"
        unsigned.write_text("\n")
        try:
            verify_evidence(
                artifact=ROOT / "fixtures/artifact.txt",
                sbom=out / "sbom.spdx.json",
                provenance=out / "provenance.json",
                signature=unsigned,
                public_key=out / "public_key.pem",
                policy=out / "policy.json",
            )
        except VerificationError as error:
            print(f"unsigned artifact rejected: {error}")
        else:
            raise SystemExit("unsigned artifact was accepted")
        tampered_provenance = temp_path / "provenance.json"
        document = json.loads((out / "provenance.json").read_text())
        document["builder"]["id"] = "https://attacker.invalid/builder"
        tampered_provenance.write_text(json.dumps(document))
        try:
            verify_evidence(
                artifact=ROOT / "fixtures/artifact.txt",
                sbom=out / "sbom.spdx.json",
                provenance=tampered_provenance,
                signature=out / "signature.b64",
                public_key=out / "public_key.pem",
                policy=out / "policy.json",
            )
        except VerificationError as error:
            print(f"tampered provenance rejected: {error}")
        else:
            raise SystemExit("tampered provenance was accepted")


if __name__ == "__main__":
    main()

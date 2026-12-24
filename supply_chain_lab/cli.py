"""Command line interface for local evidence verification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .policy import VerificationError, verify_evidence


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--provenance", required=True, type=Path)
    parser.add_argument("--signature", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify_evidence(
            artifact=args.artifact,
            sbom=args.sbom,
            provenance=args.provenance,
            signature=args.signature,
            public_key=args.public_key,
            policy=args.policy,
        )
    except (OSError, ValueError, VerificationError) as error:
        print(json.dumps({"status": "rejected", "reason": str(error)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

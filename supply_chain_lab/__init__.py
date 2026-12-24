"""Deterministic artifact supply-chain evidence and policy verification."""

from .policy import VerificationError, verify_evidence

__all__ = ["VerificationError", "verify_evidence"]

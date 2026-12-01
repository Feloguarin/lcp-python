# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""Typed error codes and structured exceptions for deterministic LCP conformance."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class LCPErrorCode(str, Enum):
    """Machine-readable error codes for deterministic conformance grading."""

    # Discovery & HTTP serving errors
    DISCOVERY_NOT_HTTPS = "LCP_DISCOVERY_NOT_HTTPS"
    DISCOVERY_FETCH_FAILED = "LCP_DISCOVERY_FETCH_FAILED"
    CACHE_TTL_EXCEEDED = "LCP_CACHE_TTL_EXCEEDED"
    TERMS_FETCH_FAILED = "LCP_TERMS_FETCH_FAILED"
    TERMS_NOT_STANDALONE = "LCP_TERMS_NOT_STANDALONE"

    # Schema validation errors
    INVALID_JSON = "LCP_INVALID_JSON"
    NOT_OBJECT = "LCP_NOT_OBJECT"
    MISSING_TERMS = "LCP_MISSING_TERMS"
    INVALID_TERMS_URL = "LCP_INVALID_TERMS_URL"
    INVALID_TERMS_FORMAT = "LCP_INVALID_TERMS_FORMAT"
    INVALID_ATR_HASH_FORMAT = "LCP_INVALID_ATR_HASH_FORMAT"
    INVALID_ACCEPTANCE_REQUIRED = "LCP_INVALID_ACCEPTANCE_REQUIRED"
    INVALID_DISPUTE_RESOLUTION = "LCP_INVALID_DISPUTE_RESOLUTION"
    INVALID_CLAUSE_ID_FORMAT = "LCP_INVALID_CLAUSE_ID_FORMAT"
    INVALID_CONTACT = "LCP_INVALID_CONTACT"
    INVALID_URL_SCHEME = "LCP_INVALID_URL_SCHEME"
    INVALID_FIELD_TYPE = "LCP_INVALID_FIELD_TYPE"

    # Cryptographic integrity & Level 3 acceptance errors
    ATR_HASH_MISMATCH = "LCP_ATR_HASH_MISMATCH"
    CLAUSE_ID_MISMATCH = "LCP_CLAUSE_ID_MISMATCH"
    INVALID_SIGNATURE = "LCP_INVALID_SIGNATURE"
    ACCEPTANCE_REQUIRED = "LCP_ACCEPTANCE_REQUIRED"
    ACCEPTANCE_HASH_MISMATCH = "LCP_ACCEPTANCE_HASH_MISMATCH"

    # Buyer Policy Gate errors / flags
    POLICY_TRUST_LEVEL_TOO_LOW = "LCP_POLICY_TRUST_LEVEL_TOO_LOW"
    POLICY_JURISDICTION_DISALLOWED = "LCP_POLICY_JURISDICTION_DISALLOWED"
    POLICY_DISPUTE_METHOD_DISALLOWED = "LCP_POLICY_DISPUTE_METHOD_DISALLOWED"
    POLICY_SPEND_CAP_EXCEEDED = "LCP_POLICY_SPEND_CAP_EXCEEDED"
    POLICY_HUMAN_APPROVAL_REQUIRED = "LCP_POLICY_HUMAN_APPROVAL_REQUIRED"
    POLICY_DISPUTE_CLAUSE_NOT_IN_TERMS = "LCP_POLICY_DISPUTE_CLAUSE_NOT_IN_TERMS"
    POLICY_UNTRUSTED_ARBITRATOR = "LCP_POLICY_UNTRUSTED_ARBITRATOR"

    # Level 4 Escrow & Arbitration errors
    ESCROW_STATE_INVALID = "LCP_ESCROW_STATE_INVALID"
    ESCROW_INSUFFICIENT_FUNDS = "LCP_ESCROW_INSUFFICIENT_FUNDS"
    ESCROW_CONTRACT_NOT_FOUND = "LCP_ESCROW_CONTRACT_NOT_FOUND"
    ARBITRATOR_UNAUTHORIZED = "LCP_ARBITRATOR_UNAUTHORIZED"
    ARBITRATION_INVALID_SPLIT = "LCP_ARBITRATION_INVALID_SPLIT"
    ARBITRATION_INJECTION_DETECTED = "LCP_ARBITRATION_INJECTION_DETECTED"


@dataclass(frozen=True)
class ValidationIssue:
    """A single typed conformance violation or warning."""

    code: LCPErrorCode | str
    field: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code.value if isinstance(self.code, LCPErrorCode) else str(self.code),
            "field": self.field,
            "message": self.message,
        }


class LCPError(Exception):
    """Base exception carrying a deterministic error code and optional structured details."""

    def __init__(
        self,
        code: LCPErrorCode | str,
        message: str,
        field: str = "",
        issues: list[ValidationIssue] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        code_str = code.value if isinstance(code, LCPErrorCode) else str(code)
        super().__init__(f"[{code_str}] {message}")
        self.code = code
        self.message = message
        self.field = field
        self.issues = issues or [ValidationIssue(code=code, field=field, message=message)]
        self.details = details or {}

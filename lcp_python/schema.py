# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP v1 /.well-known/legal-context.json schema, parser, and typed conformance validator."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any
from urllib.parse import urlparse

from lcp_python.crypto import ATR_HASH_RE, CLAUSE_ID_RE
from lcp_python.errors import LCPError, LCPErrorCode, ValidationIssue

KNOWN_TERMS_FORMATS = {"markdown", "json", "plain", "html", "pdf"}
# Matches spec/legal-context.schema.json: absolute HTTPS URL with zero whitespace anywhere.
_HTTPS_URL_RE = re.compile(r"\Ahttps://[^\s]+\Z")


class TrustLevel(IntEnum):
    """LCP Four Levels of Trust (advisory capability tiers)."""

    L1_INFORMATIONAL = 1
    L2_PROVABLE = 2
    L3_SIGNED = 3
    L4_INTEGRATED = 4


def is_valid_https_url(value: Any) -> bool:
    """Return True if value is a strict absolute HTTPS URL with no leading, trailing, or embedded whitespace."""
    if not isinstance(value, str) or not _HTTPS_URL_RE.fullmatch(value):
        return False
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


@dataclass
class DisputeResolutionConfig:
    """LCP Level 4 disputeResolution object from legal-context.json."""

    method: str | None = None
    jurisdiction: str | None = None
    contact: str | None = None
    clause_id: str | None = None
    source: str | None = None
    catalog: str | None = None
    arbitrator_pubkey: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.method is not None:
            out["method"] = self.method
        if self.jurisdiction is not None:
            out["jurisdiction"] = self.jurisdiction
        if self.contact is not None:
            out["contact"] = self.contact
        if self.clause_id is not None:
            out["clauseId"] = self.clause_id
        if self.source is not None:
            out["source"] = self.source
        if self.catalog is not None:
            out["catalog"] = self.catalog
        if self.arbitrator_pubkey is not None:
            out["arbitratorPubkey"] = self.arbitrator_pubkey
        out.update(self.extra)
        return out


@dataclass
class LegalContextDocument:
    """Parsed and validated /.well-known/legal-context.json document."""

    terms: str
    terms_format: str | None = None
    atr_hash: str | None = None
    acceptance_required: bool = False
    dispute_resolution: DisputeResolutionConfig | None = None
    returns: Any = None
    contact: dict[str, Any] | None = None
    api: Any = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def declared_trust_level(self) -> TrustLevel:
        """Compute the highest LCP Trust Level declared by this document's fields."""
        if self.atr_hash and self.acceptance_required and (
            self.dispute_resolution is not None or self.api is not None
        ):
            return TrustLevel.L4_INTEGRATED
        if self.atr_hash and self.acceptance_required:
            return TrustLevel.L3_SIGNED
        if self.atr_hash:
            return TrustLevel.L2_PROVABLE
        return TrustLevel.L1_INFORMATIONAL

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {"terms": self.terms}
        if self.terms_format is not None:
            doc["termsFormat"] = self.terms_format
        if self.atr_hash is not None:
            doc["atrHash"] = self.atr_hash
        if self.acceptance_required:
            doc["acceptanceRequired"] = True
        if self.dispute_resolution is not None:
            doc["disputeResolution"] = self.dispute_resolution.to_dict()
        if self.returns is not None:
            doc["returns"] = self.returns
        if self.contact is not None:
            doc["contact"] = self.contact
        if self.api is not None:
            doc["api"] = self.api
        return doc


def validate_legal_context_dict(data: Any) -> list[ValidationIssue]:
    """Validate a decoded JSON value against spec/legal-context.schema.json and LCP §2.4-2.5.

    Returns a list of typed ValidationIssue items (empty list == valid).
    """
    issues: list[ValidationIssue] = []

    if not isinstance(data, dict):
        return [
            ValidationIssue(
                code=LCPErrorCode.NOT_OBJECT,
                field="$",
                message="legal-context.json root must be a JSON object.",
            )
        ]

    # Required field: terms (strict absolute HTTPS URL, no whitespace)
    if "terms" not in data or data["terms"] is None:
        issues.append(
            ValidationIssue(
                code=LCPErrorCode.MISSING_TERMS,
                field="terms",
                message="Required field 'terms' is missing.",
            )
        )
    elif not is_valid_https_url(data["terms"]):
        issues.append(
            ValidationIssue(
                code=LCPErrorCode.INVALID_TERMS_URL,
                field="terms",
                message=f"'terms' must be an absolute HTTPS URL without whitespace, got: {data['terms']!r}",
            )
        )

    # Optional: termsFormat
    if "termsFormat" in data and data["termsFormat"] is not None:
        tf = data["termsFormat"]
        if not isinstance(tf, str) or not tf.strip():
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_TERMS_FORMAT,
                    field="termsFormat",
                    message="'termsFormat' must be a non-empty string.",
                )
            )

    # Optional: atrHash (0x + 64 hex chars, no trailing newline/whitespace)
    if "atrHash" in data and data["atrHash"] is not None:
        ah = data["atrHash"]
        if not isinstance(ah, str) or not ATR_HASH_RE.fullmatch(ah):
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_ATR_HASH_FORMAT,
                    field="atrHash",
                    message="'atrHash' must match \\A0x[0-9a-fA-F]{64}\\Z.",
                )
            )

    # Optional: acceptanceRequired (boolean)
    if "acceptanceRequired" in data and data["acceptanceRequired"] is not None:
        if not isinstance(data["acceptanceRequired"], bool):
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_ACCEPTANCE_REQUIRED,
                    field="acceptanceRequired",
                    message="'acceptanceRequired' must be a boolean.",
                )
            )

    # Optional: disputeResolution (object; stated elections must be non-blank strings)
    if "disputeResolution" in data and data["disputeResolution"] is not None:
        dr = data["disputeResolution"]
        if not isinstance(dr, dict):
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_DISPUTE_RESOLUTION,
                    field="disputeResolution",
                    message="'disputeResolution' must be a JSON object.",
                )
            )
        else:
            for str_field in ("method", "jurisdiction", "contact", "arbitratorPubkey"):
                if str_field in dr and dr[str_field] is not None:
                    if not isinstance(dr[str_field], str) or not dr[str_field].strip():
                        issues.append(
                            ValidationIssue(
                                code=LCPErrorCode.INVALID_DISPUTE_RESOLUTION,
                                field=f"disputeResolution.{str_field}",
                                message=f"'disputeResolution.{str_field}' must be a non-blank string.",
                            )
                        )
            if "clauseId" in dr and dr["clauseId"] is not None:
                cid = dr["clauseId"]
                if not isinstance(cid, str) or not CLAUSE_ID_RE.fullmatch(cid):
                    issues.append(
                        ValidationIssue(
                            code=LCPErrorCode.INVALID_CLAUSE_ID_FORMAT,
                            field="disputeResolution.clauseId",
                            message="'disputeResolution.clauseId' must match \\Asha256:0x[0-9a-fA-F]{64}\\Z.",
                        )
                    )
            for url_field in ("source", "catalog"):
                if url_field in dr and dr[url_field] is not None:
                    if not is_valid_https_url(dr[url_field]):
                        issues.append(
                            ValidationIssue(
                                code=LCPErrorCode.INVALID_URL_SCHEME,
                                field=f"disputeResolution.{url_field}",
                                message=f"'disputeResolution.{url_field}' must be an absolute HTTPS URL.",
                            )
                        )

    # Optional: contact (must be an object; stated legal/technical fields must be non-blank strings)
    if "contact" in data and data["contact"] is not None:
        contact = data["contact"]
        if not isinstance(contact, dict):
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_CONTACT,
                    field="contact",
                    message="'contact' must be a JSON object.",
                )
            )
        else:
            for c_field in ("legal", "technical"):
                if c_field in contact and contact[c_field] is not None:
                    if not isinstance(contact[c_field], str) or not contact[c_field].strip():
                        issues.append(
                            ValidationIssue(
                                code=LCPErrorCode.INVALID_CONTACT,
                                field=f"contact.{c_field}",
                                message=f"'contact.{c_field}' must be a non-blank string.",
                            )
                        )

    # Optional: returns (string per schema)
    if "returns" in data and data["returns"] is not None:
        if not isinstance(data["returns"], str) or not data["returns"].strip():
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_FIELD_TYPE,
                    field="returns",
                    message="'returns' must be a non-blank string.",
                )
            )

    # Optional: api (HTTPS URL string per schema)
    if "api" in data and data["api"] is not None:
        api_val = data["api"]
        if isinstance(api_val, str):
            if not is_valid_https_url(api_val):
                issues.append(
                    ValidationIssue(
                        code=LCPErrorCode.INVALID_URL_SCHEME,
                        field="api",
                        message="'api' URL must be an absolute HTTPS URL.",
                    )
                )
        else:
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.INVALID_FIELD_TYPE,
                    field="api",
                    message="'api' must be an HTTPS URL string.",
                )
            )

    return issues


def is_legal_context_json(data: Any) -> bool:
    """Single canonical boolean validator shared by the library and CliSubject adapter."""
    return len(validate_legal_context_dict(data)) == 0


def parse_legal_context(raw_input: str | bytes | dict[str, Any]) -> LegalContextDocument:
    """Parse and strictly validate a legal-context.json document, raising LCPError on failure."""
    if isinstance(raw_input, (str, bytes, bytearray)):
        try:
            data = json.loads(raw_input)
        except Exception as exc:
            raise LCPError(
                LCPErrorCode.INVALID_JSON,
                f"Failed to parse legal-context.json: {exc}",
                field="$",
            ) from exc
    else:
        data = raw_input

    issues = validate_legal_context_dict(data)
    if issues:
        first = issues[0]
        raise LCPError(
            code=first.code,
            message=first.message,
            field=first.field,
            issues=issues,
        )

    dr_obj: DisputeResolutionConfig | None = None
    if data.get("disputeResolution") is not None:
        dr_raw = dict(data["disputeResolution"])
        known_dr_keys = {
            "method",
            "jurisdiction",
            "contact",
            "clauseId",
            "source",
            "catalog",
            "arbitratorPubkey",
        }
        dr_obj = DisputeResolutionConfig(
            method=dr_raw.get("method"),
            jurisdiction=dr_raw.get("jurisdiction"),
            contact=dr_raw.get("contact"),
            clause_id=dr_raw.get("clauseId"),
            source=dr_raw.get("source"),
            catalog=dr_raw.get("catalog"),
            arbitrator_pubkey=dr_raw.get("arbitratorPubkey"),
            extra={k: v for k, v in dr_raw.items() if k not in known_dr_keys},
        )

    return LegalContextDocument(
        terms=data["terms"],
        terms_format=data.get("termsFormat"),
        atr_hash=data.get("atrHash"),
        acceptance_required=bool(data.get("acceptanceRequired", False)),
        dispute_resolution=dr_obj,
        returns=data.get("returns"),
        contact=data.get("contact"),
        api=data.get("api"),
        raw=dict(data),
    )

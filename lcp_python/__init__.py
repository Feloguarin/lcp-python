# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""lcp_python: Apache-2.0 Python implementation of the Legal Context Protocol (LCP)."""

from lcp_python.arbitrator import (
    ArbitratorAgent,
    BiasCheckResult,
    DeterministicMockJudge,
    LiveLLMJudge,
    sanitize_untrusted_text,
)
from lcp_python.atr import ATR_VERSION, assemble_atr
from lcp_python.authority import is_within, link_attenuates
from lcp_python.carrier import (
    carrier_op,
    decode_carrier_bytes,
    decode_carrier_json,
    decode_carrier_string,
    encode_carrier_bytes,
    encode_carrier_json,
    encode_carrier_string,
    is_known_carrier_type,
    parse_carrier_string,
)
from lcp_python.crypto import (
    EntityIdentity,
    SignedAcceptanceReceipt,
    compare_atr_hashes,
    compute_atr_hash,
    compute_clause_id,
    create_acceptance_receipt,
    verify_acceptance_receipt,
    verify_atr_hash,
    verify_clause_id,
)
from lcp_python.discovery import (
    DiscoveryResult,
    FixtureTransport,
    HTTPResponse,
    LCPDiscoveryClient,
    LocalMockLCPServer,
    MAX_CACHE_TTL_SECONDS,
)
from lcp_python.errors import LCPError, LCPErrorCode, ValidationIssue
from lcp_python.escrow import (
    ArbitrationVerdict,
    AuditLogEntry,
    ContractStatus,
    DeliveryProof,
    DisputeBrief,
    EscrowService,
    RebuttalBrief,
    SmartContract,
)
from lcp_python.policy import (
    BuyerPolicyConfig,
    LCPBuyerPolicyGate,
    PolicyAction,
    PolicyDecision,
)
from lcp_python.schema import (
    DisputeResolutionConfig,
    LegalContextDocument,
    TrustLevel,
    is_legal_context_json,
    parse_legal_context,
    validate_legal_context_dict,
)

__all__ = [
    "ArbitrationVerdict",
    "ArbitratorAgent",
    "AuditLogEntry",
    "BiasCheckResult",
    "BuyerPolicyConfig",
    "ContractStatus",
    "DeliveryProof",
    "DeterministicMockJudge",
    "DiscoveryResult",
    "DisputeBrief",
    "DisputeResolutionConfig",
    "EntityIdentity",
    "EscrowService",
    "FixtureTransport",
    "HTTPResponse",
    "LCPBuyerPolicyGate",
    "LCPDiscoveryClient",
    "LCPError",
    "LCPErrorCode",
    "LegalContextDocument",
    "LiveLLMJudge",
    "LocalMockLCPServer",
    "MAX_CACHE_TTL_SECONDS",
    "PolicyAction",
    "PolicyDecision",
    "RebuttalBrief",
    "SignedAcceptanceReceipt",
    "SmartContract",
    "TrustLevel",
    "ValidationIssue",
    "compare_atr_hashes",
    "compute_atr_hash",
    "compute_clause_id",
    "create_acceptance_receipt",
    "is_legal_context_json",
    "parse_legal_context",
    "sanitize_untrusted_text",
    "validate_legal_context_dict",
    "verify_acceptance_receipt",
    "verify_atr_hash",
    "verify_clause_id",
]

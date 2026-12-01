# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""Prompt-injection-safe LCP Buyer Policy Gate operating strictly over structured JSON fields."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from lcp_python.discovery import DiscoveryResult
from lcp_python.errors import LCPErrorCode, ValidationIssue
from lcp_python.schema import TrustLevel


class PolicyAction(str, Enum):
    """Deterministic outcome of the LCP Buyer Policy Gate."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"


@dataclass
class BuyerPolicyConfig:
    """Declarative buyer principal policy evaluated strictly over structured LCP fields."""

    min_trust_level: TrustLevel = TrustLevel.L2_PROVABLE
    allowed_jurisdictions: set[str] | None = None
    allowed_dispute_methods: set[str] | None = None
    max_spend: float = 500.0
    human_approval_threshold: float | None = None
    trusted_arbitrators: set[str] | None = None
    require_dispute_clause_in_terms: bool = True


@dataclass
class PolicyDecision:
    """Structured, auditable policy decision with typed error/warning codes."""

    action: PolicyAction
    verified_trust_level: TrustLevel
    advertising_only_dispute_clause: bool = False
    issues: list[ValidationIssue] = field(default_factory=list)
    warnings: list[ValidationIssue] = field(default_factory=list)

    @property
    def approved(self) -> bool:
        return self.action == PolicyAction.APPROVE

    @property
    def requires_human_review(self) -> bool:
        return self.action == PolicyAction.ESCALATE_HUMAN

    @property
    def issue_codes(self) -> list[LCPErrorCode | str]:
        return [i.code for i in self.issues]

    @property
    def warning_codes(self) -> list[LCPErrorCode | str]:
        return [w.code for w in self.warnings]


class LCPBuyerPolicyGate:
    """Prompt-injection-safe Buyer Gate per LCP v1 §4."""

    def __init__(self, policy: BuyerPolicyConfig) -> None:
        self.policy = policy

    @staticmethod
    def _is_dispute_clause_present_in_terms(discovery: DiscoveryResult) -> bool:
        dr = discovery.document.dispute_resolution
        if dr is None:
            return True

        terms_lower = discovery.terms_text.lower()

        if discovery.clause_text:
            clause_norm = " ".join(discovery.clause_text.split()).lower()
            terms_norm = " ".join(discovery.terms_text.split()).lower()
            if clause_norm and clause_norm in terms_norm:
                return True

        if dr.clause_id and dr.clause_id.lower() in terms_lower:
            return True

        markers: list[str] = []
        if dr.method:
            markers.append(dr.method.lower())
        if dr.jurisdiction:
            markers.append(dr.jurisdiction.lower())
        if markers and all(m in terms_lower for m in markers):
            return True

        return False

    def evaluate(
        self,
        discovery: DiscoveryResult,
        commitment_amount: float,
    ) -> PolicyDecision:
        doc = discovery.document
        trust_level = discovery.verified_trust_level
        issues: list[ValidationIssue] = []
        warnings: list[ValidationIssue] = list(discovery.warnings)

        if trust_level < self.policy.min_trust_level:
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.POLICY_TRUST_LEVEL_TOO_LOW,
                    field="trust_level",
                    message=(
                        f"Verified LCP trust level L{int(trust_level)} is below "
                        f"required minimum L{int(self.policy.min_trust_level)}."
                    ),
                )
            )

        if commitment_amount > self.policy.max_spend:
            issues.append(
                ValidationIssue(
                    code=LCPErrorCode.POLICY_SPEND_CAP_EXCEEDED,
                    field="commitment_amount",
                    message=(
                        f"Commitment {commitment_amount} exceeds max_spend "
                        f"{self.policy.max_spend}."
                    ),
                )
            )

        dr = doc.dispute_resolution
        if self.policy.allowed_jurisdictions is not None:
            jurisdiction = dr.jurisdiction if dr else None
            if jurisdiction not in self.policy.allowed_jurisdictions:
                issues.append(
                    ValidationIssue(
                        code=LCPErrorCode.POLICY_JURISDICTION_DISALLOWED,
                        field="disputeResolution.jurisdiction",
                        message=(
                            f"Jurisdiction {jurisdiction!r} is not in allowed_jurisdictions "
                            f"{sorted(self.policy.allowed_jurisdictions)}."
                        ),
                    )
                )

        if self.policy.allowed_dispute_methods is not None:
            method = dr.method if dr else None
            if method not in self.policy.allowed_dispute_methods:
                issues.append(
                    ValidationIssue(
                        code=LCPErrorCode.POLICY_DISPUTE_METHOD_DISALLOWED,
                        field="disputeResolution.method",
                        message=(
                            f"Dispute method {method!r} is not in allowed_dispute_methods "
                            f"{sorted(self.policy.allowed_dispute_methods)}."
                        ),
                    )
                )

        if self.policy.trusted_arbitrators is not None and dr is not None:
            if dr.arbitrator_pubkey not in self.policy.trusted_arbitrators:
                issues.append(
                    ValidationIssue(
                        code=LCPErrorCode.POLICY_UNTRUSTED_ARBITRATOR,
                        field="disputeResolution.arbitratorPubkey",
                        message="Advertised arbitratorPubkey is not in buyer's trusted_arbitrators.",
                    )
                )

        advertising_only = False
        if dr is not None and not self._is_dispute_clause_present_in_terms(discovery):
            advertising_only = True
            clause_issue = ValidationIssue(
                code=LCPErrorCode.POLICY_DISPUTE_CLAUSE_NOT_IN_TERMS,
                field="disputeResolution",
                message=(
                    "Dispute resolution clause is advertised in legal-context.json "
                    "but does not appear in the downloaded terms document (advertising, not agreement)."
                ),
            )
            warnings.append(clause_issue)
            if self.policy.require_dispute_clause_in_terms:
                issues.append(clause_issue)

        if issues:
            return PolicyDecision(
                action=PolicyAction.REJECT,
                verified_trust_level=trust_level,
                advertising_only_dispute_clause=advertising_only,
                issues=issues,
                warnings=warnings,
            )

        if (
            self.policy.human_approval_threshold is not None
            and commitment_amount > self.policy.human_approval_threshold
        ):
            escalation_issue = ValidationIssue(
                code=LCPErrorCode.POLICY_HUMAN_APPROVAL_REQUIRED,
                field="commitment_amount",
                message=(
                    f"Commitment {commitment_amount} exceeds autonomous signing threshold "
                    f"{self.policy.human_approval_threshold}; human review required."
                ),
            )
            return PolicyDecision(
                action=PolicyAction.ESCALATE_HUMAN,
                verified_trust_level=trust_level,
                advertising_only_dispute_clause=advertising_only,
                issues=[escalation_issue],
                warnings=warnings,
            )

        return PolicyDecision(
            action=PolicyAction.APPROVE,
            verified_trust_level=trust_level,
            advertising_only_dispute_clause=advertising_only,
            issues=[],
            warnings=warnings,
        )

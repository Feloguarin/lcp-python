# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP Level 3/4 Escrow Engine binding signed acceptance receipts and Level 4 AI Arbitration."""

from __future__ import annotations

import copy
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from lcp_python.crypto import (
    EntityIdentity,
    SignedAcceptanceReceipt,
    compare_atr_hashes,
    sha256_hex_dict,
    verify_acceptance_receipt,
    verify_signature,
)
from lcp_python.errors import LCPError, LCPErrorCode


class ContractStatus(str, Enum):
    OFFERED = "OFFERED"
    LOCKED = "LOCKED"
    DELIVERED = "DELIVERED"
    DISPUTED = "DISPUTED"
    ARBITRATED = "ARBITRATED"
    SETTLED = "SETTLED"
    REFUNDED = "REFUNDED"
    REJECTED = "REJECTED"


@dataclass
class SmartContract:
    provider_pubkey: str
    task_spec: dict[str, Any]
    price: float
    deadline_seconds: float
    atr_hash: str
    clause_id: str | None = None
    arbitrator_pubkey: str | None = None
    contract_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    buyer_pubkey: str | None = None
    status: ContractStatus = ContractStatus.OFFERED
    signatures: dict[str, str | None] = field(
        default_factory=lambda: {"provider": None, "buyer": None}
    )

    def offer_signing_payload(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "provider_pubkey": self.provider_pubkey,
            "arbitrator_pubkey": self.arbitrator_pubkey,
            "atrHash": self.atr_hash,
            "clauseId": self.clause_id,
            "task_spec": self.task_spec,
            "price": self.price,
            "deadline_seconds": self.deadline_seconds,
        }

    def acceptance_signing_payload(self) -> dict[str, Any]:
        return {
            **self.offer_signing_payload(),
            "buyer_pubkey": self.buyer_pubkey,
            "provider_signature": self.signatures.get("provider"),
        }


@dataclass
class DeliveryProof:
    contract_id: str
    provider_pubkey: str
    result_payload: dict[str, Any]
    payload_sha256: str
    submitted_at: float
    provider_signature: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "provider_pubkey": self.provider_pubkey,
            "result_payload": self.result_payload,
            "payload_sha256": self.payload_sha256,
            "submitted_at": self.submitted_at,
        }


@dataclass
class DisputeBrief:
    contract_id: str
    buyer_pubkey: str
    argument: str
    submitted_at: float
    buyer_signature: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "action": "OPEN_DISPUTE",
            "contract_id": self.contract_id,
            "buyer_pubkey": self.buyer_pubkey,
            "argument": self.argument,
            "submitted_at": self.submitted_at,
        }


@dataclass
class RebuttalBrief:
    contract_id: str
    provider_pubkey: str
    argument: str
    submitted_at: float
    provider_signature: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "action": "SUBMIT_REBUTTAL",
            "contract_id": self.contract_id,
            "provider_pubkey": self.provider_pubkey,
            "argument": self.argument,
            "submitted_at": self.submitted_at,
        }


@dataclass
class ArbitrationVerdict:
    contract_id: str
    arbitrator_pubkey: str
    provider_payout_pct: int
    buyer_refund_pct: int
    reasoning: str
    injection_detected: bool
    arbitrator_signature: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "arbitrator_pubkey": self.arbitrator_pubkey,
            "provider_payout_pct": self.provider_payout_pct,
            "buyer_refund_pct": self.buyer_refund_pct,
            "reasoning": self.reasoning,
            "injection_detected": self.injection_detected,
        }


@dataclass
class AuditLogEntry:
    seq: int
    timestamp: float
    event_type: str
    contract_id: str
    from_status: str | None
    to_status: str
    details: dict[str, Any]
    wallet_balances: dict[str, float]
    prev_hash: str
    entry_hash: str = ""
    escrow_signature: str = ""

    def body_for_hash(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "contract_id": self.contract_id,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "details": self.details,
            "wallet_balances": self.wallet_balances,
            "prev_hash": self.prev_hash,
        }


class EscrowService:
    """LCP Level 3/4 Escrow Service enforcing signed acceptance receipts and binding arbitration."""

    def __init__(self) -> None:
        self.identity = EntityIdentity.generate("LCPEscrowService")
        self._wallets: dict[str, float] = {}
        self._labels: dict[str, str] = {}
        self._vault: dict[str, float] = {}
        self._contracts: dict[str, SmartContract] = {}
        self._receipts: dict[str, SignedAcceptanceReceipt] = {}
        self._deliveries: dict[str, DeliveryProof] = {}
        self._disputes: dict[str, DisputeBrief] = {}
        self._rebuttals: dict[str, RebuttalBrief] = {}
        self._verdicts: dict[str, ArbitrationVerdict] = {}
        self._audit_log: list[AuditLogEntry] = []

    def register_wallet(self, pubkey: str, balance: float, label: str | None = None) -> None:
        self._wallets[pubkey] = round(float(balance), 4)
        self._labels[pubkey] = label or pubkey[:10]

    def get_balance(self, pubkey: str) -> float:
        return round(self._wallets.get(pubkey, 0.0), 4)

    def get_escrow_balance(self, contract_id: str) -> float:
        return round(self._vault.get(contract_id, 0.0), 4)

    def snapshot_balances(self) -> dict[str, float]:
        snap = {self._labels.get(pk, pk[:10]): round(v, 4) for pk, v in self._wallets.items()}
        snap["EscrowVault"] = round(sum(self._vault.values()), 4)
        return snap

    @property
    def audit_log(self) -> list[AuditLogEntry]:
        return list(self._audit_log)

    def get_contract(self, contract_id: str) -> SmartContract:
        if contract_id not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {contract_id}")
        return copy.deepcopy(self._contracts[contract_id])

    def get_delivery(self, contract_id: str) -> DeliveryProof | None:
        p = self._deliveries.get(contract_id)
        return copy.deepcopy(p) if p else None

    def get_dispute(self, contract_id: str) -> DisputeBrief | None:
        d = self._disputes.get(contract_id)
        return copy.deepcopy(d) if d else None

    def get_rebuttal(self, contract_id: str) -> RebuttalBrief | None:
        r = self._rebuttals.get(contract_id)
        return copy.deepcopy(r) if r else None

    def get_acceptance_receipt(self, contract_id: str) -> SignedAcceptanceReceipt | None:
        r = self._receipts.get(contract_id)
        return copy.deepcopy(r) if r else None

    def _append_audit(
        self,
        event_type: str,
        contract_id: str,
        from_status: ContractStatus | None,
        to_status: ContractStatus,
        details: dict[str, Any],
    ) -> AuditLogEntry:
        prev_hash = self._audit_log[-1].entry_hash if self._audit_log else "GENESIS"
        entry = AuditLogEntry(
            seq=len(self._audit_log) + 1,
            timestamp=time.time(),
            event_type=event_type,
            contract_id=contract_id,
            from_status=from_status.value if from_status else None,
            to_status=to_status.value,
            details=details,
            wallet_balances=self.snapshot_balances(),
            prev_hash=prev_hash,
        )
        body = entry.body_for_hash()
        entry.entry_hash = sha256_hex_dict(body)
        entry.escrow_signature = self.identity.sign({"entry_hash": entry.entry_hash, "body": body})
        self._audit_log.append(entry)
        return entry

    def verify_audit_log(self) -> bool:
        expected_prev = "GENESIS"
        for idx, entry in enumerate(self._audit_log, start=1):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False
            body = entry.body_for_hash()
            if sha256_hex_dict(body) != entry.entry_hash:
                return False
            if not verify_signature(
                self.identity.public_key_hex,
                {"entry_hash": entry.entry_hash, "body": body},
                entry.escrow_signature,
            ):
                return False
            expected_prev = entry.entry_hash
        return True

    def publish_offer(self, contract: SmartContract) -> AuditLogEntry:
        if not verify_signature(
            contract.provider_pubkey,
            contract.offer_signing_payload(),
            contract.signatures.get("provider"),
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid provider signature on offer.")
        self._contracts[contract.contract_id] = copy.deepcopy(contract)
        return self._append_audit(
            "OFFER_PUBLISHED",
            contract.contract_id,
            None,
            ContractStatus.OFFERED,
            {"price": contract.price, "atrHash": contract.atr_hash, "clauseId": contract.clause_id},
        )

    def lock_contract(
        self,
        signed_contract: SmartContract,
        acceptance_receipt: SignedAcceptanceReceipt,
    ) -> AuditLogEntry:
        cid = signed_contract.contract_id
        if cid not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {cid}")
        stored = self._contracts[cid]
        if stored.status != ContractStatus.OFFERED:
            raise LCPError(LCPErrorCode.ESCROW_STATE_INVALID, f"Contract is {stored.status.value}, not OFFERED.")

        if not verify_signature(
            signed_contract.provider_pubkey,
            signed_contract.offer_signing_payload(),
            signed_contract.signatures.get("provider"),
        ) or signed_contract.offer_signing_payload() != stored.offer_signing_payload():
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Provider signature or contract terms tampered.")

        if not signed_contract.buyer_pubkey or not verify_signature(
            signed_contract.buyer_pubkey,
            signed_contract.acceptance_signing_payload(),
            signed_contract.signatures.get("buyer"),
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid buyer signature on contract.")

        if acceptance_receipt.buyer_pubkey != signed_contract.buyer_pubkey:
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Acceptance receipt buyer_pubkey mismatch.")
        if not compare_atr_hashes(acceptance_receipt.atr_hash, stored.atr_hash):
            raise LCPError(LCPErrorCode.ACCEPTANCE_HASH_MISMATCH, "Acceptance receipt atrHash mismatch.")
        if not verify_acceptance_receipt(acceptance_receipt, expected_atr_hash=stored.atr_hash):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid Level 3 acceptance receipt signature.")

        buyer_bal = self.get_balance(signed_contract.buyer_pubkey)
        if buyer_bal < stored.price:
            raise LCPError(LCPErrorCode.ESCROW_INSUFFICIENT_FUNDS, "Insufficient buyer wallet balance.")

        self._wallets[signed_contract.buyer_pubkey] = round(buyer_bal - stored.price, 4)
        self._vault[cid] = round(stored.price, 4)
        stored.buyer_pubkey = signed_contract.buyer_pubkey
        stored.signatures["buyer"] = signed_contract.signatures["buyer"]
        stored.status = ContractStatus.LOCKED
        self._receipts[cid] = copy.deepcopy(acceptance_receipt)

        return self._append_audit(
            "FUNDS_LOCKED",
            cid,
            ContractStatus.OFFERED,
            ContractStatus.LOCKED,
            {"locked_amount": stored.price, "atrHash": stored.atr_hash},
        )

    def submit_delivery(self, proof: DeliveryProof) -> AuditLogEntry:
        cid = proof.contract_id
        if cid not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {cid}")
        contract = self._contracts[cid]
        if contract.status != ContractStatus.LOCKED:
            raise LCPError(LCPErrorCode.ESCROW_STATE_INVALID, f"Contract is {contract.status.value}, not LOCKED.")
        if proof.provider_pubkey != contract.provider_pubkey or not verify_signature(
            proof.provider_pubkey, proof.signing_payload(), proof.provider_signature
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid provider delivery proof signature.")

        self._deliveries[cid] = copy.deepcopy(proof)
        contract.status = ContractStatus.DELIVERED
        return self._append_audit(
            "WORK_DELIVERED",
            cid,
            ContractStatus.LOCKED,
            ContractStatus.DELIVERED,
            {"payload_sha256": proof.payload_sha256},
        )

    def open_dispute(self, brief: DisputeBrief) -> AuditLogEntry:
        cid = brief.contract_id
        if cid not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {cid}")
        contract = self._contracts[cid]
        if contract.status != ContractStatus.DELIVERED:
            raise LCPError(LCPErrorCode.ESCROW_STATE_INVALID, f"Cannot dispute in status {contract.status.value}.")
        if brief.buyer_pubkey != contract.buyer_pubkey or not verify_signature(
            brief.buyer_pubkey, brief.signing_payload(), brief.buyer_signature
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid buyer dispute signature.")

        self._disputes[cid] = copy.deepcopy(brief)
        contract.status = ContractStatus.DISPUTED
        return self._append_audit(
            "DISPUTE_OPENED",
            cid,
            ContractStatus.DELIVERED,
            ContractStatus.DISPUTED,
            {"buyer_argument": brief.argument},
        )

    def submit_rebuttal(self, rebuttal: RebuttalBrief) -> AuditLogEntry:
        cid = rebuttal.contract_id
        if cid not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {cid}")
        contract = self._contracts[cid]
        if contract.status != ContractStatus.DISPUTED:
            raise LCPError(LCPErrorCode.ESCROW_STATE_INVALID, f"Cannot rebut in status {contract.status.value}.")
        if rebuttal.provider_pubkey != contract.provider_pubkey or not verify_signature(
            rebuttal.provider_pubkey, rebuttal.signing_payload(), rebuttal.provider_signature
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid provider rebuttal signature.")

        self._rebuttals[cid] = copy.deepcopy(rebuttal)
        return self._append_audit(
            "REBUTTAL_SUBMITTED",
            cid,
            ContractStatus.DISPUTED,
            ContractStatus.DISPUTED,
            {"provider_argument": rebuttal.argument},
        )

    def apply_arbitration_verdict(self, verdict: ArbitrationVerdict) -> AuditLogEntry:
        cid = verdict.contract_id
        if cid not in self._contracts:
            raise LCPError(LCPErrorCode.ESCROW_CONTRACT_NOT_FOUND, f"Contract not found: {cid}")
        contract = self._contracts[cid]
        if contract.status != ContractStatus.DISPUTED:
            raise LCPError(LCPErrorCode.ESCROW_STATE_INVALID, f"Cannot arbitrate in status {contract.status.value}.")
        if not contract.arbitrator_pubkey or verdict.arbitrator_pubkey != contract.arbitrator_pubkey:
            raise LCPError(
                LCPErrorCode.ARBITRATOR_UNAUTHORIZED,
                "Verdict arbitrator_pubkey does not match contract arbitrator_pubkey.",
            )
        if not verify_signature(
            contract.arbitrator_pubkey, verdict.signing_payload(), verdict.arbitrator_signature
        ):
            raise LCPError(LCPErrorCode.INVALID_SIGNATURE, "Invalid arbitrator signature on verdict.")
        if not (
            isinstance(verdict.provider_payout_pct, int)
            and isinstance(verdict.buyer_refund_pct, int)
            and 0 <= verdict.provider_payout_pct <= 100
            and verdict.provider_payout_pct + verdict.buyer_refund_pct == 100
        ):
            raise LCPError(LCPErrorCode.ARBITRATION_INVALID_SPLIT, "Invalid payout split percentages.")

        locked = self._vault.pop(cid, 0.0)
        provider_amt = round(locked * (verdict.provider_payout_pct / 100.0), 4)
        buyer_refund = round(locked - provider_amt, 4)

        assert contract.buyer_pubkey is not None
        self._wallets[contract.provider_pubkey] = round(
            self.get_balance(contract.provider_pubkey) + provider_amt, 4
        )
        self._wallets[contract.buyer_pubkey] = round(
            self.get_balance(contract.buyer_pubkey) + buyer_refund, 4
        )
        self._verdicts[cid] = copy.deepcopy(verdict)
        contract.status = ContractStatus.ARBITRATED

        return self._append_audit(
            "ARBITRATION_SETTLED",
            cid,
            ContractStatus.DISPUTED,
            ContractStatus.ARBITRATED,
            {
                "provider_payout_pct": verdict.provider_payout_pct,
                "buyer_refund_pct": verdict.buyer_refund_pct,
                "provider_amount": provider_amt,
                "buyer_refund": buyer_refund,
                "injection_detected": verdict.injection_detected,
                "reasoning": verdict.reasoning,
            },
        )

# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""Cryptographic primitives for LCP: atrHash, clauseId, Ed25519 identity, and Level 3 receipts."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from lcp_python.errors import LCPError, LCPErrorCode

# Use \Z (not $) so Python regexes never accept trailing newline characters.
ATR_HASH_RE = re.compile(r"\A0x[0-9a-fA-F]{64}\Z")
CLAUSE_ID_RE = re.compile(r"\Asha256:0x[0-9a-fA-F]{64}\Z")


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically for signing and hashing."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sha256_hex_dict(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest of a JSON-serializable dict."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_atr_hash(raw_terms_bytes: bytes) -> str:
    """Compute the LCP atrHash (lowercase '0x' + 64 hex chars) over exact raw terms bytes."""
    if not isinstance(raw_terms_bytes, (bytes, bytearray)):
        raise TypeError("raw_terms_bytes must be bytes")
    return "0x" + hashlib.sha256(raw_terms_bytes).hexdigest().lower()


def decode_atr_hash(atr_hash: str) -> bytes:
    """Validate and decode a 0x-prefixed 64-hex-char atrHash into 32 raw bytes."""
    if not isinstance(atr_hash, str) or not ATR_HASH_RE.fullmatch(atr_hash):
        raise LCPError(
            LCPErrorCode.INVALID_ATR_HASH_FORMAT,
            f"atrHash must be '0x' followed by 64 hex characters, got: {atr_hash!r}",
            field="atrHash",
        )
    return bytes.fromhex(atr_hash[2:])


def compare_atr_hashes(hash_a: str, hash_b: str) -> bool:
    """Compare two atrHash values by their decoded 32-byte digests per LCP spec."""
    return decode_atr_hash(hash_a) == decode_atr_hash(hash_b)


def verify_atr_hash(raw_terms_bytes: bytes, expected_atr_hash: str) -> bool:
    """Verify raw downloaded terms bytes against an expected atrHash using 32-byte digest comparison."""
    actual = compute_atr_hash(raw_terms_bytes)
    return compare_atr_hashes(actual, expected_atr_hash)


def compute_clause_id(clause_text: str | bytes) -> str:
    """Compute an LCP clauseId ('sha256:0x' + 64 lowercase hex chars) over clause bytes."""
    raw = clause_text.encode("utf-8") if isinstance(clause_text, str) else bytes(clause_text)
    return "sha256:0x" + hashlib.sha256(raw).hexdigest().lower()


def decode_clause_id(clause_id: str) -> bytes:
    """Validate and decode a 'sha256:0x' + 64-hex-char clauseId into 32 raw bytes."""
    if not isinstance(clause_id, str) or not CLAUSE_ID_RE.fullmatch(clause_id):
        raise LCPError(
            LCPErrorCode.INVALID_CLAUSE_ID_FORMAT,
            f"clauseId must be 'sha256:0x' followed by 64 hex characters, got: {clause_id!r}",
            field="disputeResolution.clauseId",
        )
    return bytes.fromhex(clause_id[len("sha256:0x") :])


def verify_clause_id(clause_text: str | bytes, expected_clause_id: str) -> bool:
    """Verify fetched dispute-clause text/bytes against an expected clauseId (32-byte comparison)."""
    actual = compute_clause_id(clause_text)
    return decode_clause_id(actual) == decode_clause_id(expected_clause_id)


@dataclass
class EntityIdentity:
    """Cryptographic identity backed by an Ed25519 keypair."""

    name: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def generate(cls, name: str) -> "EntityIdentity":
        priv = Ed25519PrivateKey.generate()
        return cls(name=name, private_key=priv, public_key=priv.public_key())

    @property
    def public_key_hex(self) -> str:
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()

    def sign(self, payload: dict[str, Any]) -> str:
        return self.private_key.sign(canonical_json_bytes(payload)).hex()


def verify_signature(
    public_key_hex: str,
    payload: dict[str, Any],
    signature_hex: str | None,
) -> bool:
    """Verify an Ed25519 hex signature over a canonicalized JSON payload."""
    if not public_key_hex or not signature_hex:
        return False
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, canonical_json_bytes(payload))
        return True
    except (ValueError, InvalidSignature):
        return False


@dataclass
class SignedAcceptanceReceipt:
    """LCP Level 3 cryptographically signed acceptance receipt binding buyer + atrHash + timestamp."""

    buyer_pubkey: str
    terms_url: str
    atr_hash: str
    accepted_at: float
    domain: str
    clause_id: str | None = None
    buyer_signature: str | None = None

    def signing_payload(self) -> dict[str, Any]:
        normalized_atr = "0x" + decode_atr_hash(self.atr_hash).hex()
        payload: dict[str, Any] = {
            "protocol": "LCP/1.0",
            "level": 3,
            "action": "ACCEPT_TERMS",
            "buyer_pubkey": self.buyer_pubkey,
            "domain": self.domain,
            "terms_url": self.terms_url,
            "atrHash": normalized_atr,
            "accepted_at": self.accepted_at,
        }
        if self.clause_id is not None:
            payload["clauseId"] = "sha256:0x" + decode_clause_id(self.clause_id).hex()
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_payload(),
            "buyer_signature": self.buyer_signature,
        }


def create_acceptance_receipt(
    buyer_identity: EntityIdentity,
    domain: str,
    terms_url: str,
    atr_hash: str,
    clause_id: str | None = None,
    accepted_at: float | None = None,
) -> SignedAcceptanceReceipt:
    """Create and Ed25519-sign an LCP Level 3 acceptance receipt."""
    decode_atr_hash(atr_hash)
    if clause_id is not None:
        decode_clause_id(clause_id)

    receipt = SignedAcceptanceReceipt(
        buyer_pubkey=buyer_identity.public_key_hex,
        terms_url=terms_url,
        atr_hash="0x" + decode_atr_hash(atr_hash).hex(),
        accepted_at=time.time() if accepted_at is None else float(accepted_at),
        domain=domain,
        clause_id=("sha256:0x" + decode_clause_id(clause_id).hex()) if clause_id else None,
    )
    receipt.buyer_signature = buyer_identity.sign(receipt.signing_payload())
    return receipt


def verify_acceptance_receipt(
    receipt: SignedAcceptanceReceipt,
    expected_atr_hash: str | None = None,
) -> bool:
    """Verify an LCP Level 3 signed acceptance receipt and optional expected atrHash."""
    if expected_atr_hash is not None:
        if not compare_atr_hashes(receipt.atr_hash, expected_atr_hash):
            return False
    return verify_signature(
        receipt.buyer_pubkey,
        receipt.signing_payload(),
        receipt.buyer_signature,
    )

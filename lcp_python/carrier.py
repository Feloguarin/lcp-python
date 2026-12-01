# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP §8.1/§8.2 carrier codec matching @integraledger/lcp-binding-core."""

from __future__ import annotations

import re
from typing import Any

from lcp_python.crypto import ATR_HASH_RE
from lcp_python.errors import LCPError

KNOWN_CARRIER_TYPES = frozenset({"sha256", "ipfs", "ar", "url"})
_HEX_RE = re.compile(r"\A[0-9a-fA-F]*\Z")


def is_known_carrier_type(value: Any) -> bool:
    return isinstance(value, str) and value in KNOWN_CARRIER_TYPES


def parse_carrier_string(arg: Any) -> dict[str, str] | None:
    """Structurally parse an 'lcp:<type>:<value>' string without restricting type."""
    if not isinstance(arg, str) or not arg.startswith("lcp:"):
        return None
    rest = arg[len("lcp:") :]
    if ":" not in rest:
        raise LCPError("carrier/malformed", f"Malformed LCP carrier string: {arg!r}")
    type_seg, val_seg = rest.split(":", 1)
    if not type_seg or not val_seg:
        raise LCPError("carrier/malformed", f"Empty type or value segment in carrier: {arg!r}")
    return {"type": type_seg, "value": val_seg}


def _validate_ref(ref: Any, *, fold_sha256: bool) -> dict[str, str]:
    if not isinstance(ref, dict):
        raise LCPError("carrier/malformed", "Carrier reference must be a JSON object.")
    t = ref.get("type")
    v = ref.get("value")
    if not is_known_carrier_type(t):
        raise LCPError("carrier/unknown-type", f"Unknown carrier type: {t!r}")
    if not isinstance(v, str) or v == "":
        raise LCPError("carrier/empty-value", "Carrier reference value cannot be empty.")
    if t == "sha256":
        if not ATR_HASH_RE.fullmatch(v):
            raise LCPError("carrier/bad-sha256", f"Invalid sha256 carrier value: {v!r}")
        if fold_sha256:
            v = "0x" + v[2:].lower()
    return {"type": t, "value": v}


def encode_carrier_string(ref: Any) -> str:
    validated = _validate_ref(ref, fold_sha256=True)
    return f"lcp:{validated['type']}:{validated['value']}"


def decode_carrier_string(arg: Any) -> dict[str, str] | None:
    parsed = parse_carrier_string(arg)
    if parsed is None:
        return None
    if not is_known_carrier_type(parsed["type"]):
        return None
    if parsed["type"] == "sha256" and not ATR_HASH_RE.fullmatch(parsed["value"]):
        raise LCPError("carrier/bad-sha256", f"Invalid sha256 carrier value: {parsed['value']!r}")
    return parsed


def encode_carrier_json(ref: Any) -> dict[str, dict[str, str]]:
    validated = _validate_ref(ref, fold_sha256=True)
    return {"legalContext": validated}


def decode_carrier_json(arg: Any) -> dict[str, str] | None:
    if not isinstance(arg, dict):
        return None
    lc = arg.get("legalContext")
    if not isinstance(lc, dict):
        return None
    t = lc.get("type")
    v = lc.get("value")
    if not isinstance(t, str) or not isinstance(v, str):
        return None
    if not is_known_carrier_type(t):
        return None
    if v == "":
        raise LCPError("carrier/empty-value", "Carrier reference value cannot be empty.")
    if t == "sha256" and not ATR_HASH_RE.fullmatch(v):
        raise LCPError("carrier/bad-sha256", f"Invalid sha256 carrier value: {v!r}")
    return {"type": t, "value": v}


def encode_carrier_bytes(ref: Any) -> str:
    if not isinstance(ref, dict) or ref.get("type") != "sha256":
        raise LCPError("carrier/no-byte-form", "Only 'sha256' carrier references have a 32-byte form.")
    validated = _validate_ref(ref, fold_sha256=True)
    return validated["value"]


def decode_carrier_bytes(arg: Any) -> dict[str, str]:
    if not isinstance(arg, str) or not arg.startswith("0x"):
        raise LCPError("carrier/bad-hex", "Byte carrier must be a 0x-prefixed hex string.")
    hex_body = arg[2:]
    if len(hex_body) % 2 != 0 or not _HEX_RE.fullmatch(hex_body):
        raise LCPError("carrier/bad-hex", "Byte carrier contains invalid hex characters or odd length.")
    if len(hex_body) != 64:
        raise LCPError("carrier/bad-byte-length", f"Byte carrier must be 32 bytes (64 hex chars), got {len(hex_body) // 2}.")
    return {"type": "sha256", "value": "0x" + hex_body.lower()}


def carrier_op(req: dict[str, Any]) -> Any:
    """Dispatch a conformance carrier operation."""
    op = req.get("op")
    arg = req.get("arg")
    if op == "isKnownType":
        return is_known_carrier_type(arg)
    if op == "parseString":
        return parse_carrier_string(arg)
    if op == "encodeString":
        return encode_carrier_string(arg)
    if op == "decodeString":
        return decode_carrier_string(arg)
    if op == "encodeJson":
        return encode_carrier_json(arg)
    if op == "decodeJson":
        return decode_carrier_json(arg)
    if op == "encodeBytes":
        return encode_carrier_bytes(arg)
    if op == "decodeBytes":
        return decode_carrier_bytes(arg)
    raise LCPError(f"carrier/unknown-op:{op}", f"Unknown carrier op: {op!r}")

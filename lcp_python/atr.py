# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP ATR v0.3 deterministic assembler matching @integraledger/lcp-kernel assemble()."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from lcp_python.crypto import compute_atr_hash
from lcp_python.errors import LCPError

ATR_VERSION = "0.3"
MAX_SAFE_INTEGER = 9007199254740991  # 2**53 - 1
MAX_ARRAY_INDEX = 4294967294  # 2**32 - 2

RESERVED_SLOTS = frozenset({"atrVersion", "lcp", "atr"})
_LCP_REF_RE = re.compile(r"\Alcp:sha256:0x[0-9a-fA-F]{64}\Z")


def _is_array_index(key: str) -> bool:
    """Return True iff key is an ECMA-262 canonical array index (0 <= n <= 2**32 - 2)."""
    if not key or not key.isascii() or not key.isdigit():
        return False
    if len(key) > 1 and key[0] == "0":
        return False
    return int(key) <= MAX_ARRAY_INDEX


def _js_quote_string(value: str) -> str:
    """Serialize a Python str identically to ECMA-262 well-formed JSON.stringify."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or 0xD800 <= code <= 0xDFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _validate_numbers(value: Any, *, in_caps: bool) -> None:
    """Enforce ATR numeric safety rules recursively over a slot value."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, (int, float)):
        if in_caps:
            raise LCPError(
                "assemble/caps-raw-number",
                "Raw JSON numbers are forbidden inside the 'caps' slot; use decimal strings.",
                field="caps",
            )
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            raise LCPError(
                "assemble/unrepresentable-number",
                "Non-finite numbers are not representable in an ATR.",
            )
        if abs(value) > MAX_SAFE_INTEGER:
            raise LCPError(
                "assemble/unrepresentable-number",
                f"Number {value} exceeds JS safe-integer bound (+/-{MAX_SAFE_INTEGER}).",
            )
        return
    if isinstance(value, list):
        for item in value:
            _validate_numbers(item, in_caps=in_caps)
        return
    if isinstance(value, dict):
        for v in value.values():
            _validate_numbers(v, in_caps=in_caps)


def _js_stringify(value: Any) -> str:
    """Serialize a JSON value matching ECMA-262 JSON.stringify key order and escaping."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) <= MAX_SAFE_INTEGER:
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return _js_quote_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_js_stringify(item) for item in value) + "]"
    if isinstance(value, dict):
        # ECMA-262 OwnPropertyKeys: array-index keys ascending first, then other keys in insertion order.
        index_keys = sorted((k for k in value if _is_array_index(k)), key=int)
        other_keys = [k for k in value if not _is_array_index(k)]
        ordered_keys = index_keys + other_keys
        pairs = [f"{_js_quote_string(k)}:{_js_stringify(value[k])}" for k in ordered_keys]
        return "{" + ",".join(pairs) + "}"
    raise LCPError("assemble/unsupported-value", f"Unsupported value type: {type(value).__name__}")


def assemble_atr(slots: Any) -> dict[str, str]:
    """Assemble an ATR v0.3 JSON record from ordered slots and compute its atrHash."""
    if not isinstance(slots, list):
        raise LCPError("assemble/slot-shape", "Input slots must be a JSON array.")

    record: dict[str, Any] = {"atrVersion": ATR_VERSION}
    seen: set[str] = set()

    for entry in slots:
        if not isinstance(entry, dict) or not isinstance(entry.get("slot"), str):
            raise LCPError("assemble/slot-shape", "Each slot entry must be an object with a string 'slot'.")

        slot_name: str = entry["slot"]
        if slot_name in RESERVED_SLOTS:
            raise LCPError(
                "assemble/reserved-slot",
                f"Slot name {slot_name!r} is reserved.",
                field=slot_name,
            )
        if _is_array_index(slot_name):
            raise LCPError(
                "assemble/numeric-slot",
                f"Top-level slot name {slot_name!r} cannot be an array index.",
                field=slot_name,
            )
        if slot_name in seen:
            raise LCPError(
                "assemble/duplicate-slot",
                f"Duplicate slot name: {slot_name!r}.",
                field=slot_name,
            )

        has_value = "value" in entry
        has_ref = "ref" in entry
        if has_value == has_ref:
            raise LCPError(
                "assemble/slot-shape",
                f"Slot {slot_name!r} must specify exactly one of 'value' or 'ref'.",
                field=slot_name,
            )

        if has_ref:
            ref_val = entry["ref"]
            if not isinstance(ref_val, str) or not _LCP_REF_RE.fullmatch(ref_val):
                raise LCPError(
                    "assemble/bad-ref",
                    f"Invalid LCP reference in slot {slot_name!r}: {ref_val!r}",
                    field=slot_name,
                )
            slot_val: Any = ref_val
        else:
            slot_val = entry["value"]
            _validate_numbers(slot_val, in_caps=(slot_name == "caps"))

        seen.add(slot_name)
        record[slot_name] = slot_val

    if "terms" not in record or not isinstance(record["terms"], str) or not record["terms"]:
        raise LCPError("assemble/missing-terms", "ATR requires a non-empty 'terms' slot.", field="terms")
    if "id" not in record or not isinstance(record["id"], str) or not record["id"]:
        raise LCPError("assemble/missing-id", "ATR requires a non-empty 'id' slot.", field="id")

    file_str = _js_stringify(record)
    atr_bytes = file_str.encode("utf-8")
    return {
        "file": file_str,
        "hash": compute_atr_hash(atr_bytes),
    }

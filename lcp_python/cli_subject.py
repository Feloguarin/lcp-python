"""LCP CliSubject stdio adapter.

Reads one JSON SubjectRequest from stdin, writes one JSON SubjectResponse to stdout.
Routes all diagnostics and tracebacks to stderr.
"""

from __future__ import annotations

import json
import math
import re
import sys
import traceback
import unicodedata
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from lcp_python.atr import assemble_atr
from lcp_python.authority import is_within, link_attenuates
from lcp_python.carrier import carrier_op
from lcp_python.crypto import compute_atr_hash
from lcp_python.errors import LCPError
from lcp_python.schema import is_legal_context_json

_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


def decode_byte_input(inp: Any) -> bytes:
    if not isinstance(inp, dict):
        raise LCPError("byteInput/unknown-encoding", "Input must be an object")
    encoding = inp.get("encoding")
    if encoding not in ("utf8", "hex"):
        raise LCPError("byteInput/unknown-encoding", f"Unknown encoding: {encoding!r}")
    data = inp.get("data")
    if not isinstance(data, str):
        raise LCPError("byteInput/bad-data", "Data must be a string")
    if encoding == "utf8":
        return data.encode("utf-8")
    if not data.startswith("0x"):
        raise LCPError("byteInput/bad-hex", "Hex data must start with lowercase 0x")
    hex_body = data[2:]
    if len(hex_body) % 2 != 0 or not _HEX_RE.match(hex_body):
        raise LCPError("byteInput/bad-hex", "Invalid hex characters or odd length")
    return bytes.fromhex(hex_body)


def normalize_terms(text: str) -> str:
    text = unicodedata.normalize("NFC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return (text.rstrip("\n") + "\n") if text else ""


def _jcs_encode(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise LCPError("jcs/non-finite", "Non-finite float not allowed in JCS")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_encode(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 sorts keys by UTF-16 code units.
        sorted_keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        pairs = [f"{json.dumps(k, ensure_ascii=False)}:{_jcs_encode(value[k])}" for k in sorted_keys]
        return "{" + ",".join(pairs) + "}"
    raise LCPError("jcs/unsupported-type", f"Unsupported type: {type(value).__name__}")


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    cls = req.get("class")
    inp = req.get("input")

    if cls == "byteInput":
        return {"output": decode_byte_input(inp).hex()}

    if cls == "hashAtr":
        return {"output": compute_atr_hash(decode_byte_input(inp))}

    if cls == "assemble":
        return {"output": assemble_atr(inp)}

    if cls == "termsNormalize":
        if not isinstance(inp, str):
            return {"error": "termsNormalize/bad-input"}
        return {"output": normalize_terms(inp)}

    if cls == "schema":
        if "schema" not in req or req["schema"] is None:
            return {"error": "schema/missing"}
        validator = Draft202012Validator(req["schema"], format_checker=FormatChecker())
        return {"output": bool(validator.is_valid(inp))}

    if cls == "legalContext":
        return {"output": is_legal_context_json(inp)}

    if cls == "jcs":
        return {"output": _jcs_encode(inp)}

    if cls == "carrier":
        return {"output": carrier_op(inp)}

    if cls == "isWithin":
        return {"output": is_within(inp.get("child"), inp.get("parent"))}

    if cls == "linkAttenuates":
        return {"output": link_attenuates(inp.get("link"), inp.get("parent"))}

    return {"error": f"unimplemented-class:{cls}"}


def main() -> None:
    try:
        raw = sys.stdin.read()
        req = json.loads(raw)
        resp = handle_request(req)
    except LCPError as exc:
        resp = {"error": exc.code}
    except Exception as exc:  # pragma: no cover
        traceback.print_exc(file=sys.stderr)
        resp = {"error": f"subject/internal-error:{type(exc).__name__}"}

    sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()

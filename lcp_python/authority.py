# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""LCP ATA-2/ATA-3 authority bounds attenuation and delegation link checks."""

from __future__ import annotations

import re
from typing import Any

KNOWN_BOUND_KEYS = frozenset(
    {"jurisdictions", "caps", "disputeMethods", "forbiddenClauseCategories"}
)
_UINT_STR_RE = re.compile(r"\A[0-9]+\Z")


def _parse_caps(caps: Any) -> dict[str, int] | None:
    """Validate a caps dict of decimal-integer base-unit strings -> arbitrary-precision ints."""
    if not isinstance(caps, dict):
        return None
    parsed: dict[str, int] = {}
    for currency, raw_amount in caps.items():
        if not isinstance(currency, str) or not isinstance(raw_amount, str):
            return None
        if not _UINT_STR_RE.fullmatch(raw_amount):
            return None
        parsed[currency] = int(raw_amount)
    return parsed


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def is_within(child: Any, parent: Any) -> bool:
    """ATA-2 meet-semilattice containment: True iff child bounds are no wider than parent bounds.

    - jurisdictions, disputeMethods: subset (child <= parent)
    - caps: currency subset and decimal-integer amount <= parent
    - forbiddenClauseCategories: superset (child >= parent)
    - Unknown keys fail closed (False).
    """
    if not isinstance(child, dict) or not isinstance(parent, dict):
        return False

    if any(k not in KNOWN_BOUND_KEYS for k in child) or any(
        k not in KNOWN_BOUND_KEYS for k in parent
    ):
        return False

    # Validate caps format whenever present on either side.
    child_caps = _parse_caps(child["caps"]) if "caps" in child else None
    if "caps" in child and child_caps is None:
        return False
    parent_caps = _parse_caps(parent["caps"]) if "caps" in parent else None
    if "caps" in parent and parent_caps is None:
        return False

    # 1. jurisdictions (subset)
    if "jurisdictions" in parent:
        if "jurisdictions" not in child:
            return False
        if not _is_str_list(parent["jurisdictions"]) or not _is_str_list(child["jurisdictions"]):
            return False
        if not set(child["jurisdictions"]).issubset(set(parent["jurisdictions"])):
            return False

    # 2. disputeMethods (subset)
    if "disputeMethods" in parent:
        if "disputeMethods" not in child:
            return False
        if not _is_str_list(parent["disputeMethods"]) or not _is_str_list(child["disputeMethods"]):
            return False
        if not set(child["disputeMethods"]).issubset(set(parent["disputeMethods"])):
            return False

    # 3. caps (currency subset + integer <=)
    if parent_caps is not None:
        if child_caps is None:
            return False
        for currency, amount in child_caps.items():
            if currency not in parent_caps or amount > parent_caps[currency]:
                return False

    # 4. forbiddenClauseCategories (superset — child must forbid at least everything parent forbids)
    if "forbiddenClauseCategories" in parent:
        if "forbiddenClauseCategories" not in child:
            return False
        if not _is_str_list(parent["forbiddenClauseCategories"]) or not _is_str_list(
            child["forbiddenClauseCategories"]
        ):
            return False
        if not set(parent["forbiddenClauseCategories"]).issubset(
            set(child["forbiddenClauseCategories"])
        ):
            return False

    return True


def link_attenuates(link: Any, parent: Any) -> bool:
    """ATA-3 delegation gate at issuance: parent permits delegation, depth attenuates, bounds within."""
    if not isinstance(link, dict) or not isinstance(parent, dict):
        return False
    p_sub = parent.get("credentialSubject")
    l_sub = link.get("credentialSubject")
    if not isinstance(p_sub, dict) or not isinstance(l_sub, dict):
        return False

    # Absent delegable defaults to False (non-delegable).
    if p_sub.get("delegable", False) is not True:
        return False

    p_depth = p_sub.get("maxDepth")
    l_depth = l_sub.get("maxDepth")
    if p_depth is not None:
        if isinstance(p_depth, bool) or not isinstance(p_depth, int) or p_depth <= 0:
            return False
        # Omitting maxDepth under a depth-bounded parent is an escalation.
        if l_depth is None or isinstance(l_depth, bool) or not isinstance(l_depth, int):
            return False
        if l_depth < 0 or l_depth > p_depth - 1:
            return False

    return is_within(l_sub.get("bounds", {}), p_sub.get("bounds", {}))

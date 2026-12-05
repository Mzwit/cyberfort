"""Scheme-aware version comparison. Unparseable versions return None so callers mark `needs_review`
rather than guessing `affected` (architecture doc §6, rule 2)."""
from __future__ import annotations

import re

_NUMERIC = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-+~_ ]?(.*))?$", re.IGNORECASE)
_PRE = re.compile(r"^(alpha|beta|rc|pre|preview|dev|a|b)\.?(\d*)$", re.IGNORECASE)
_PRE_RANK = {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "pre": 3, "preview": 3, "rc": 4}


def parse(v: str | None) -> tuple | None:
    """Return a comparable key, or None if the version is not something we can order reliably."""
    if v is None:
        return None
    s = v.strip()
    if not s or s in {"*", "-"}:
        return None
    m = _NUMERIC.match(s)
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    if len(nums) > 8:
        return None
    while len(nums) > 1 and nums[-1] == 0:  # 1.2 == 1.2.0 == 1.2.0.0
        nums.pop()
    rest = (m.group(2) or "").strip()
    if not rest:
        return (tuple(nums), 1, 0)  # releases sort after pre-releases of the same number
    p = _PRE.match(rest)
    if p:
        return (tuple(nums), 0, _PRE_RANK[p.group(1).lower()] * 1000 + int(p.group(2) or 0))
    if re.fullmatch(r"(build|r|patch|p|update|u)?[\s.]*\d+", rest, re.IGNORECASE):
        return (tuple(nums), 2, int(re.sub(r"\D", "", rest)))  # post-release builds
    return None


def compare(a: str | None, b: str | None) -> int | None:
    ka, kb = parse(a), parse(b)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


def in_range(version: str, *, exact: str | None = None, start_incl: str | None = None,
             start_excl: str | None = None, end_incl: str | None = None, end_excl: str | None = None) -> bool | None:
    """True/False when decidable, None when any needed comparison is impossible."""
    if exact is not None:
        c = compare(version, exact)
        return None if c is None else c == 0
    checks = [(start_incl, lambda c: c >= 0), (start_excl, lambda c: c > 0),
              (end_incl, lambda c: c <= 0), (end_excl, lambda c: c < 0)]
    if all(bound is None for bound, _ in checks):
        return None  # "all versions" criteria need product-level evidence; the matcher handles that
    for bound, ok in checks:
        if bound is None:
            continue
        c = compare(version, bound)
        if c is None:
            return None
        if not ok(c):
            return False
    return True

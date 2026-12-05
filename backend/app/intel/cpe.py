"""CPE 2.3 formatted-string parsing (NISTIR 7695 §6.2) and name normalisation."""
from __future__ import annotations

import re
from dataclasses import dataclass

_FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language",
           "sw_edition", "target_sw", "target_hw", "other")


@dataclass(frozen=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str


def parse(s: str) -> Cpe | None:
    if not s.startswith("cpe:2.3:"):
        return None
    out, cur, i, body = [], [], 0, s[8:]
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(body[i + 1])
            i += 2
            continue
        if ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    if len(out) != len(_FIELDS):
        return None
    return Cpe(*out)


def norm(name: str | None) -> str:
    """Normalise a vendor/product to CPE style: lowercase, separators to underscores."""
    if not name:
        return ""
    n = name.lower().strip()
    n = re.sub(r"[\s\-./]+", "_", n)
    n = re.sub(r"[^a-z0-9_+]", "", n)
    return re.sub(r"_+", "_", n).strip("_")

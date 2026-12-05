"""Explainable 0-100 risk score (architecture doc §6). Every factor is returned for storage."""
from __future__ import annotations

WEIGHTS = {"cvss": 0.35, "kev": 0.25, "epss": 0.15, "exposure": 0.10, "criticality": 0.10, "no_patch": 0.05}
_EXPOSURE = {"network": 1.0, "adjacent_network": 0.6, "adjacent": 0.6, "local": 0.3, "physical": 0.1}


def score(*, cvss: float | None, kev: bool, epss_percentile: float | None, attack_vector: str | None,
          criticality: float = 0.5, patch_known: bool = True, mitigation: float = 0.0) -> tuple[float, dict]:
    factors = {
        "cvss": (cvss / 10.0) if cvss is not None else 0.5,  # unknown CVSS -> neutral, flagged below
        "kev": 1.0 if kev else 0.0,
        "epss": epss_percentile if epss_percentile is not None else 0.0,
        "exposure": _EXPOSURE.get((attack_vector or "").lower(), 0.5),
        "criticality": max(0.0, min(1.0, criticality)),
        "no_patch": 0.0 if patch_known else 1.0,
    }
    raw = sum(WEIGHTS[k] * v for k, v in factors.items()) - mitigation
    value = round(100 * max(0.0, min(1.0, raw)), 1)
    explain = {
        "weights": WEIGHTS, "factors": factors, "mitigation_discount": mitigation,
        "notes": [n for n, c in (("cvss_unknown", cvss is None), ("epss_unknown", epss_percentile is None)) if c],
    }
    return value, explain

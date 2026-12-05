"""Time-based train/validation/test split.

Random splits overstate detection quality for malware because near-identical variants land on
both sides; training on the past and testing on the future is the honest setting. Samples are
de-duplicated by hash before splitting, so no file appears in two splits.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


class SplitError(ValueError):
    pass


@dataclass(frozen=True)
class Split:
    train: np.ndarray
    val: np.ndarray
    test: np.ndarray
    val_start: str
    test_start: str

    def describe(self, y: np.ndarray) -> dict:
        def d(idx):
            return {"n": len(idx), "malicious": int(y[idx].sum()), "benign": int((y[idx] == 0).sum())}

        return {
            "method": "time",
            "val_start": self.val_start,
            "test_start": self.test_start,
            "train": d(self.train),
            "val": d(self.val),
            "test": d(self.test),
        }


def time_split(first_seen: np.ndarray, y: np.ndarray, val_frac: float = 0.15, test_frac: float = 0.15) -> Split:
    """Chooses cut dates at the quantiles of `first_seen`; every sample on a cut date goes to the later
    split so the boundary never straddles a day."""
    if not (0 < val_frac < 1 and 0 < test_frac < 1 and val_frac + test_frac < 1):
        raise SplitError("fractions must be in (0, 1) and sum below 1")
    days = np.sort(first_seen)
    n = len(days)
    val_start = days[int(n * (1 - val_frac - test_frac))]
    test_start = days[int(n * (1 - test_frac))]
    if not val_start < test_start:
        raise SplitError("not enough distinct first_seen dates for a time split")
    train = np.flatnonzero(first_seen < val_start)
    val = np.flatnonzero((first_seen >= val_start) & (first_seen < test_start))
    test = np.flatnonzero(first_seen >= test_start)
    for name, idx in (("train", train), ("val", val), ("test", test)):
        if len(idx) == 0 or len(np.unique(y[idx])) < 2:
            raise SplitError(f"{name} split needs both classes (got {len(idx)} samples)")
    return Split(train, val, test, str(val_start), str(test_start))

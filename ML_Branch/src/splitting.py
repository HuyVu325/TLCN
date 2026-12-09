"""Chronological splits.

Training/validation and testbed calibrate/held-out splits are always by time,
never random.  The split boundary is placed *between distinct timestamps*, so
``max(train_timestamp) < min(validation_timestamp)`` is guaranteed even when
millions of flows share the same second.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd


class SplitError(ValueError):
    """The requested chronological split is impossible."""


@dataclass(frozen=True)
class TimeSplit:
    train_mask: np.ndarray
    validation_mask: np.ndarray
    cutoff_utc: pd.Timestamp
    n_train: int
    n_validation: int
    requested_fraction: float
    actual_fraction: float
    train_start: pd.Timestamp
    train_end: pd.Timestamp
    validation_start: pd.Timestamp
    validation_end: pd.Timestamp


def time_split(
    timestamps: pd.Series,
    validation_fraction: float,
    *,
    source: str = "<memory>",
) -> TimeSplit:
    """Split a timezone-aware timestamp series into earlier/later parts.

    The validation fraction is approximate: the boundary is moved to the
    nearest gap between distinct timestamps (ties stay on one side) so the
    two parts never overlap in time.
    """
    if isinstance(validation_fraction, bool) or not 0.0 < float(
        validation_fraction
    ) < 1.0:
        raise SplitError("validation_fraction must be strictly between 0 and 1")
    if not isinstance(timestamps, pd.Series):
        timestamps = pd.Series(timestamps)
    if len(timestamps) < 2:
        raise SplitError(f"{source}: need at least 2 rows for a time split")
    if not isinstance(timestamps.dtype, pd.DatetimeTZDtype):
        raise SplitError(
            f"{source}: timestamps must be timezone-aware before splitting "
            f"(got {timestamps.dtype})"
        )
    if timestamps.isna().any():
        raise SplitError(f"{source}: timestamps contain NaT; cannot split")

    n = len(timestamps)
    order = timestamps.sort_values(kind="mergesort")
    grouped = order.groupby(order, sort=True).size()
    if len(grouped) < 2:
        raise SplitError(
            f"{source}: all timestamps are identical; a strict chronological "
            f"split is impossible"
        )

    target_validation = float(validation_fraction) * n
    cumulative = grouped.cumsum().to_numpy()
    # Boundary after unique timestamp i -> validation has n - cumulative[i].
    validation_counts = n - cumulative[:-1]
    best = int(np.argmin(np.abs(validation_counts - target_validation)))
    cutoff = pd.Timestamp(grouped.index[best + 1])

    train_mask = (timestamps < cutoff).to_numpy(dtype=bool)
    validation_mask = ~train_mask
    n_train = int(train_mask.sum())
    n_validation = int(validation_mask.sum())
    if n_train == 0 or n_validation == 0:
        raise SplitError(
            f"{source}: time split produced an empty part "
            f"(train={n_train}, validation={n_validation})"
        )

    train_ts = timestamps[train_mask]
    validation_ts = timestamps[validation_mask]
    train_end = train_ts.max()
    validation_start = validation_ts.min()
    if not train_end < validation_start:
        raise SplitError(
            f"{source}: time split overlaps at boundary "
            f"({train_end} >= {validation_start})"
        )

    return TimeSplit(
        train_mask=train_mask,
        validation_mask=validation_mask,
        cutoff_utc=pd.Timestamp(cutoff),
        n_train=n_train,
        n_validation=n_validation,
        requested_fraction=float(validation_fraction),
        actual_fraction=n_validation / n,
        train_start=train_ts.min(),
        train_end=train_end,
        validation_start=validation_start,
        validation_end=validation_ts.max(),
    )

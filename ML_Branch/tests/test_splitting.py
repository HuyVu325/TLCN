from __future__ import annotations

import pandas as pd
import pytest

from src.splitting import SplitError, time_split


def _ts(values: list[int]) -> pd.Series:
    return pd.Series(pd.to_datetime(values, unit="s", utc=True))


def test_time_split_is_strict_and_chronological():
    timestamps = _ts(list(range(100)))
    split = time_split(timestamps, 0.2)
    assert split.n_train + split.n_validation == 100
    assert not (split.train_mask & split.validation_mask).any()
    assert split.train_mask.sum() == 80
    assert split.validation_mask.sum() == 20
    assert split.train_end < split.validation_start
    assert split.cutoff_utc == split.validation_start
    assert split.actual_fraction == pytest.approx(0.2)


def test_time_split_handles_duplicate_timestamps():
    timestamps = _ts([0, 0, 1, 1, 1, 2, 2])
    split = time_split(timestamps, 0.5)
    assert split.train_end < split.validation_start
    assert split.n_train + split.n_validation == len(timestamps)
    assert set(timestamps[split.train_mask]) & set(timestamps[split.validation_mask]) == set()


def test_time_split_requires_two_distinct_timestamps():
    with pytest.raises(SplitError, match="identical"):
        time_split(_ts([1, 1, 1]), 0.2)


def test_time_split_requires_timezone_aware_or_two_rows():
    naive = pd.Series(pd.to_datetime([0, 1], unit="s"))
    with pytest.raises(SplitError, match="timezone-aware"):
        time_split(naive, 0.2)
    with pytest.raises(SplitError, match="at least 2"):
        time_split(_ts([1]), 0.2)

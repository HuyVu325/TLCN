from __future__ import annotations

from pathlib import Path

import pytest

from src.prepare_training import (
    PrepareError,
    prepare_mode_a,
    prepare_mode_b,
)
from tests.helpers import make_project


def test_prepare_mode_a_verifies_day_map_and_manifest(tmp_path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=40
    )
    result = prepare_mode_a(config)
    assert result["mode"] == "A"
    assert len(result["files"]) == 1
    assert result["files"][0]["file"].endswith("Monday-synthetic.csv")
    report = config.resolve_path("paths.processed_dir") / "prepare_mode_A.json"
    assert report.is_file()


def test_prepare_mode_b_requires_extractor_command(tmp_path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=40
    )
    with pytest.raises(PrepareError, match="extractor.command"):
        prepare_mode_b(config)

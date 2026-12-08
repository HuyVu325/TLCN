from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import load_config  # noqa: E402
from src.synthetic import synthetic_flows  # noqa: E402


@pytest.fixture(scope="session")
def project_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def project_config():
    return load_config(ROOT / "config.yaml")


@pytest.fixture
def flows():
    return synthetic_flows(
        120,
        seed=7,
        labels={"BENIGN": 100, "DoS Hulk": 20},
        day="monday",
    )


@pytest.fixture
def benign_flows():
    return synthetic_flows(100, seed=8, labels={"BENIGN": 100}, day="monday")

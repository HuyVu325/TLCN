"""Fake CICFlowMeter used only by tests: copies a prepared CSV to --output."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--template", required=True)
    args = parser.parse_args()
    if "bad" in Path(args.input).name:
        print("simulated extractor failure", file=sys.stderr)
        return 3
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    shutil.copy(args.template, output / "flows.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

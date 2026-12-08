#!/usr/bin/env python
"""Survey CICIDS2017 relabel CSVs before training.

Examples
--------
    python scripts/survey_data.py --self-check
    python scripts/survey_data.py --config config.yaml
    python scripts/survey_data.py --allow-missing --output reports/survey.json

The output (console + JSON) lists raw columns, the first rows, every actual
Label value with counts, row counts and timestamp weekdays.  Use it to fill
``dataset.attack_mapping`` and ``dataset.column_aliases`` deliberately.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import ConfigError, ensure_project_dirs, load_config  # noqa: E402
from src.daymap import DayMapError, load_day_map  # noqa: E402
from src.features import (  # noqa: E402
    FeatureError,
    extra_aliases_from_config,
    ignored_columns_from_config,
)
from src.logging_utils import setup_logging  # noqa: E402
from src.survey import (  # noqa: E402
    SurveyError,
    SurveySettings,
    format_survey_summary,
    run_self_check,
    survey_dataset,
    write_survey_report,
)

logger = logging.getLogger("survey_data")


def _settings_from_config(config, sample_rows: int) -> SurveySettings:
    settings = SurveySettings(
        label_column=str(config.get("dataset.label_column")),
        timestamp_column=str(config.get("dataset.timestamp_column")),
        source_timezone=str(config.get("dataset.source_timezone")),
        dayfirst=bool(config.get("dataset.dayfirst")),
        timestamp_formats=tuple(config.get("dataset.timestamp_formats")),
        extra_aliases=extra_aliases_from_config(config),
        ignored_columns=ignored_columns_from_config(config),
        allow_extra_columns=bool(config.get("preprocessing.allow_extra_columns")),
        sample_rows=sample_rows,
    )
    settings.timestamp_settings()  # fail early on bad timezone/formats
    return settings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--day-map", default=None, help="Override paths.day_map")
    parser.add_argument("--raw-dir", default=None, help="Override paths.raw_dir")
    parser.add_argument(
        "--output",
        default=None,
        help="Output JSON path (default: <reports_dir>/data_survey.json)",
    )
    parser.add_argument(
        "--sample-rows",
        type=int,
        default=5,
        help="Number of first data rows to include (default: 5)",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Survey files that exist even if some configured files are missing",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Generate a synthetic Mon/Tue dataset in a temp dir and survey it",
    )
    parser.add_argument(
        "--log-level", default="INFO", help="DEBUG, INFO, WARNING, ERROR"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)

    if args.self_check:
        try:
            result = run_self_check()
        except Exception as exc:  # self-check is a smoke test: report clearly
            logger.exception("Survey self-check failed")
            print(f"SELF-CHECK FAILED: {exc}", file=sys.stderr)
            return 1
        print(format_survey_summary(result))
        print("SELF-CHECK PASSED")
        return 0

    try:
        config = load_config(args.config)
        settings = _settings_from_config(config, max(0, args.sample_rows))

        day_map_path = (
            Path(args.day_map).expanduser().resolve()
            if args.day_map
            else config.resolve_path("paths.day_map")
        )
        raw_dir = (
            Path(args.raw_dir).expanduser().resolve()
            if args.raw_dir
            else config.resolve_path("paths.raw_dir")
        )

        day_map = load_day_map(
            day_map_path, raw_dir, require_exists=not args.allow_missing
        )
        if not day_map.all_files():
            print(
                f"ERROR: no files configured in {day_map_path}. Fill in the "
                f"actual relabel CSV filenames under {raw_dir}.",
                file=sys.stderr,
            )
            return 2

        result = survey_dataset(
            day_map,
            settings,
            allow_missing=args.allow_missing,
            config_hash=config.hash(),
        )

        output = (
            Path(args.output).expanduser().resolve()
            if args.output
            else config.resolve_path("paths.reports_dir") / "data_survey.json"
        )
        ensure_project_dirs(config)
        written = write_survey_report(result, output)

        print(format_survey_summary(result))
        print(f"\nJSON survey written to {written}")
        return 1 if result.get("errors") else 0
    except (ConfigError, DayMapError, SurveyError, FeatureError, OSError) as exc:
        logger.error("Survey failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

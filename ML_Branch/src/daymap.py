"""Day -> actual CSV filename mapping.

The real CICIDS2017 relabel filenames are never hard-coded.  ``day_map.yaml``
supports this shape (recommended)::

    days:
      monday:
        - Monday-WorkingHours.pcap_ISCX_relabel.csv
      tuesday:
        - Tuesday-WorkingHours.pcap_ISCX_relabel.csv

A scalar value or a direct weekday mapping (without the ``days:`` wrapper) is
also accepted.  File paths are relative to ``paths.raw_dir``; absolute paths
and ``..`` are rejected.  One file cannot be assigned to two different days.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Iterable, Mapping

import yaml

from src.config import WEEKDAYS

_DAY_ALIASES = {
    "mon": "monday",
    "tue": "tuesday",
    "tues": "tuesday",
    "wed": "wednesday",
    "thu": "thursday",
    "thur": "thursday",
    "thurs": "thursday",
    "fri": "friday",
}


class DayMapError(ValueError):
    """Malformed or incomplete day map."""


@dataclass(frozen=True)
class DayMap:
    path: Path
    raw_dir: Path
    days: Mapping[str, tuple[Path, ...]]

    def files_for(self, day: str) -> tuple[Path, ...]:
        key = self._normalise_day(day)
        return self.days.get(key, ())

    def all_files(self) -> tuple[Path, ...]:
        files: list[Path] = []
        for day in WEEKDAYS:
            files.extend(self.days.get(day, ()))
        return tuple(files)

    def relative_path(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.raw_dir.resolve()).as_posix()
        except ValueError:
            return str(path)

    def as_dict(self) -> dict[str, list[str]]:
        return {
            day: [self.relative_path(p) for p in files]
            for day, files in self.days.items()
        }

    @staticmethod
    def _normalise_day(day: str) -> str:
        key = str(day).strip().casefold()
        key = _DAY_ALIASES.get(key, key)
        if key not in WEEKDAYS:
            raise DayMapError(
                f"Unknown weekday {day!r}; expected one of {', '.join(WEEKDAYS)}"
            )
        return key


def _normalise_day_key(raw: Any) -> str:
    return DayMap._normalise_day(str(raw))


def _extract_filenames(value: Any, *, day: str, path: Path) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        if "files" not in value:
            raise DayMapError(
                f"{path}: day {day!r} mapping must contain a 'files' list"
            )
        return _extract_filenames(value["files"], day=day, path=path)
    if isinstance(value, list):
        result: list[str] = []
        for item in value:
            if isinstance(item, str):
                result.append(item)
            elif isinstance(item, Mapping) and isinstance(item.get("file"), str):
                result.append(item["file"])
            else:
                raise DayMapError(
                    f"{path}: entries for {day!r} must be filenames or "
                    f"{{file: ...}} mappings"
                )
        return result
    raise DayMapError(
        f"{path}: invalid value for day {day!r}; expected a filename or list"
    )


def load_day_map(
    day_map_path: str | Path,
    raw_dir: str | Path,
    *,
    require_exists: bool = True,
    allowed_days: Iterable[str] = WEEKDAYS,
) -> DayMap:
    """Load and validate ``day_map.yaml``.

    ``allowed_days`` limits which weekdays may appear (default Mon–Fri).
    ``require_exists`` validates that every configured file exists under
    ``raw_dir``; use false for a preliminary survey of a partial dataset.
    """
    map_path = Path(day_map_path).expanduser().resolve()
    raw_root = Path(raw_dir).expanduser().resolve()
    if not map_path.exists():
        raise DayMapError(f"Day map not found: {map_path}")
    try:
        with map_path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise DayMapError(f"Cannot parse day map {map_path}: {exc}") from exc
    if data is None:
        raise DayMapError(f"Day map is empty: {map_path}")
    if not isinstance(data, Mapping):
        raise DayMapError(f"Day map must be a mapping: {map_path}")

    if "days" in data:
        days_data = data["days"]
        if not isinstance(days_data, Mapping):
            raise DayMapError(f"{map_path}: 'days' must be a mapping")
        extras = set(data) - {"days", "notes", "source_timezone"}
        if extras:
            raise DayMapError(
                f"{map_path}: unexpected top-level key(s): "
                f"{', '.join(sorted(map(str, extras)))}"
            )
    else:
        days_data = data

    allowed = {str(d).strip().casefold() for d in allowed_days}
    unknown = {
        str(day) for day in days_data if str(day).strip().casefold() not in allowed
        and not str(day).strip().casefold() in _DAY_ALIASES
    }
    if unknown:
        raise DayMapError(
            f"{map_path}: unsupported day key(s): {', '.join(sorted(unknown))}. "
            f"Allowed: {', '.join(sorted(allowed))}"
        )

    days: dict[str, tuple[Path, ...]] = {day: () for day in WEEKDAYS}
    seen: dict[Path, str] = {}
    seen_days: set[str] = set()
    missing: list[str] = []

    for raw_day, value in days_data.items():
        day = _normalise_day_key(raw_day)
        if day in seen_days:
            raise DayMapError(
                f"{map_path}: weekday {day!r} is listed more than once "
                f"(including aliases)"
            )
        seen_days.add(day)
        if day not in allowed:
            raise DayMapError(
                f"{map_path}: day {raw_day!r} is not allowed by this command"
            )
        filenames = _extract_filenames(value, day=day, path=map_path)
        resolved_files: list[Path] = []

        for filename in filenames:
            name = filename.strip()
            if not name:
                raise DayMapError(f"{map_path}: empty filename for {day!r}")
            rel = Path(name)
            if (
                rel.is_absolute()
                or PureWindowsPath(name).is_absolute()
                or ".." in rel.parts
            ):
                raise DayMapError(
                    f"{map_path}: filename must be relative to raw_dir and must "
                    f"not contain '..': {name!r}"
                )
            if rel.suffix.lower() != ".csv":
                raise DayMapError(
                    f"{map_path}: day map files must be .csv: {name!r}"
                )
            full = (raw_root / rel).resolve()
            if not full.is_relative_to(raw_root):
                raise DayMapError(
                    f"{map_path}: {name!r} resolves outside raw_dir {raw_root}"
                )
            if full in seen and seen[full] != day:
                raise DayMapError(
                    f"{map_path}: file {name!r} is assigned to both "
                    f"{seen[full]!r} and {day!r}"
                )
            if full in seen:
                raise DayMapError(
                    f"{map_path}: file {name!r} is listed twice under {day!r}"
                )
            seen[full] = day
            if require_exists and not full.is_file():
                missing.append(f"{day}: {name}")
            resolved_files.append(full)

        days[day] = tuple(resolved_files)

    if missing:
        raise DayMapError(
            f"{map_path}: {len(missing)} configured file(s) do not exist under "
            f"{raw_root}: " + "; ".join(missing)
        )

    return DayMap(path=map_path, raw_dir=raw_root, days=days)

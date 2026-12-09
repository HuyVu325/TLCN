"""Shared report helpers: atomic JSON, Markdown tables and REPORT_NOTES auto blocks."""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

AUTO_SECTIONS: dict[str, tuple[str, str]] = {
    "cicids": ("<!-- AUTO:CICIDS_START -->", "<!-- AUTO:CICIDS_END -->"),
    "testbed": ("<!-- AUTO:TESTBED_START -->", "<!-- AUTO:TESTBED_END -->"),
    "windows": ("<!-- AUTO:WINDOWS_START -->", "<!-- AUTO:WINDOWS_END -->"),
}


class ReportingError(ValueError):
    """A report file is missing its auto-update markers."""


def utc_now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def write_json_atomic(path: str | Path, payload: Mapping[str, Any]) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return destination


def markdown_table(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    header_line = "| " + " | ".join(str(h) for h in headers) + " |"
    separator = "|" + "|".join("---" for _ in headers) + "|"
    body = ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join([header_line, separator, *body])


def update_auto_section(
    report_path: str | Path,
    section: str,
    markdown: str,
) -> Path:
    """Replace the content between ``<!-- AUTO:<SECTION>_START/END -->`` markers."""
    if section not in AUTO_SECTIONS:
        raise ReportingError(f"Unknown auto report section {section!r}")
    start, end = AUTO_SECTIONS[section]
    path = Path(report_path)
    if not path.exists():
        raise ReportingError(f"Report file not found: {path}")
    text = path.read_text(encoding="utf-8")
    if start not in text or end not in text:
        raise ReportingError(
            f"Report file {path} is missing markers {start!r}/{end!r}; add them "
            f"before relying on automatic updates"
        )
    before, remainder = text.split(start, 1)
    _old, after = remainder.split(end, 1)
    updated = f"{before}{start}\n{markdown.strip()}\n{end}{after}"
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(updated, encoding="utf-8")
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return path

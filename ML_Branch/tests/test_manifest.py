from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from src.manifest import (
    ManifestError,
    load_manifest,
    parse_manifest_text,
    sha256_file,
)


def test_sha256_file_matches_hashlib(tmp_path: Path):
    path = tmp_path / "x.bin"
    path.write_bytes(b"hello world")
    assert sha256_file(path) == hashlib.sha256(b"hello world").hexdigest()


def test_parse_and_verify_manifest(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    first = raw / "a.csv"
    second = raw / "b b.csv"
    first.write_text("a\n1\n", encoding="utf-8")
    second.write_text("b\n2\n", encoding="utf-8")

    manifest = tmp_path / "MANIFEST.sha256"
    manifest.write_text(
        "# comment\n"
        f"{sha256_file(first)}  ./a.csv\n"
        f"{sha256_file(second)} *./b b.csv\n",
        encoding="utf-8",
    )
    loaded = load_manifest(manifest)
    assert loaded.entries["a.csv"] == sha256_file(first)
    assert loaded.entries["b b.csv"] == sha256_file(second)
    assert loaded.verify(first, raw) == sha256_file(first)
    assert loaded.verify(second, raw) == sha256_file(second)


def test_manifest_detects_changed_file(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    file = raw / "a.csv"
    file.write_text("a\n1\n", encoding="utf-8")
    manifest = tmp_path / "MANIFEST.sha256"
    manifest.write_text(f"{sha256_file(file)}  ./a.csv\n", encoding="utf-8")
    loaded = load_manifest(manifest)
    file.write_text("a\n2\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="Hash mismatch"):
        loaded.verify(file, raw)


def test_manifest_missing_entry_and_bad_format(tmp_path: Path):
    raw = tmp_path / "raw"
    raw.mkdir()
    file = raw / "a.csv"
    file.write_text("a\n", encoding="utf-8")
    manifest = tmp_path / "MANIFEST.sha256"
    manifest.write_text(f"{sha256_file(file)}  ./other.csv\n", encoding="utf-8")
    loaded = load_manifest(manifest)
    with pytest.raises(ManifestError, match="No manifest entry"):
        loaded.verify(file, raw)

    with pytest.raises(ManifestError, match="expected"):
        parse_manifest_text("not a manifest line\n")


def test_manifest_conflicting_duplicate_entries():
    digest_a = "a" * 64
    digest_b = "b" * 64
    with pytest.raises(ManifestError, match="conflicting"):
        parse_manifest_text(f"{digest_a}  ./x.csv\n{digest_b}  x.csv\n")


def test_missing_manifest_file(tmp_path: Path):
    with pytest.raises(ManifestError, match="Manifest not found"):
        load_manifest(tmp_path / "missing.sha256")

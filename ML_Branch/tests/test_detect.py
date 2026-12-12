from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from src.detect import detect_once, load_state
from src.es_writer import EsWriter
from src.synthetic import synthetic_flows, write_runtime_style_csv
from src.train import run_training
from tests.helpers import make_project

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeIlm:
    def put_lifecycle(self, **kwargs):
        pass


class FakeIndices:
    def __init__(self):
        self.templates = []

    def put_index_template(self, **kwargs):
        self.templates.append(kwargs)


class FakeClient:
    def __init__(self):
        self.docs = {}
        self.ilm = FakeIlm()
        self.indices = FakeIndices()

    def bulk(self, operations):
        items = []
        for position in range(0, len(operations), 2):
            meta = operations[position]["index"]
            body = operations[position + 1]
            self.docs[(meta["_index"], meta["_id"])] = body
            items.append({"index": {"_id": meta["_id"], "status": 201}})
        return {"errors": False, "items": items}


def _project(tmp_path: Path, *, write_all_scores: bool = True):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path,
        benign_per_day=120,
        write_all_scores=write_all_scores,
    )
    run_training(config)
    return config


def _write_batch(config, name: str, rows: int = 12, old: bool = True) -> Path:
    frame = synthetic_flows(rows, seed=77, labels={"BENIGN": rows}, day="monday")
    path = config.resolve_path("paths.runtime_flows_dir") / name
    write_runtime_style_csv(frame, path)
    if old:
        stamp = time.time() - 3600
        os.utime(path, (stamp, stamp))
    return path


def _writer(config) -> EsWriter:
    return EsWriter(config, client=FakeClient(), sleep=lambda _: None)


def test_detect_writes_flow_and_alert_documents_and_state(tmp_path):
    config = _project(tmp_path)
    _write_batch(config, "batch1.csv")
    writer = _writer(config)
    results = detect_once(config, writer=writer)
    assert len(results) == 1
    result = results[0]
    assert result["status"] == "success"
    assert result["rows_scored"] == 12
    assert "inference_ms" in result["timings"]
    assert "es_write_ms" in result["timings"]

    flow_docs = [
        (key, body) for key, body in writer._client.docs.items()
        if key[0].startswith("ids-ml-flows-")
    ]
    alert_docs = [
        (key, body) for key, body in writer._client.docs.items()
        if key[0].startswith("ids-ml-alerts-")
    ]
    assert len(flow_docs) == 12
    assert all(body["source"] == "ml" for _key, body in flow_docs)
    assert all(body["detector"] == "isolation_forest" for _key, body in flow_docs)
    assert all(body["category"] is None for _key, body in flow_docs)
    assert all(body["attack_type"] is None for _key, body in flow_docs)
    assert all(len(key[1]) == 64 for key, _body in flow_docs)
    assert all(body["is_anomaly"] for _key, body in alert_docs)
    for _key, body in flow_docs:
        assert body["flow_start_time"].endswith("Z")
        assert body["flow_end_time"].endswith("Z")
        assert isinstance(body["protocol"], int)
        assert body["score_margin"] == pytest.approx(
            body["anomaly_score"] - body["threshold"]
        )

    state = load_state(config)
    assert "batch1.csv" in state["files"]
    assert state["files"]["batch1.csv"]["status"] == "success"
    timings = config.resolve_path("runtime.timings_file")
    assert timings.read_text(encoding="utf-8").strip()


def test_detect_is_idempotent_even_without_state(tmp_path):
    config = _project(tmp_path)
    _write_batch(config, "batch.csv")
    writer = _writer(config)
    detect_once(config, writer=writer)
    first_keys = set(writer._client.docs)
    first_count = len(writer._client.docs)

    assert detect_once(config, writer=writer) == []
    assert set(writer._client.docs) == first_keys

    # Simulate a lost/removed state file: deterministic _id must prevent duplicates.
    config.resolve_path("runtime.state_file").unlink()
    detect_once(config, writer=writer)
    assert len(writer._client.docs) == first_count


def test_detect_skips_file_that_is_still_being_written(tmp_path):
    config = _project(tmp_path)
    path = _write_batch(config, "fresh.csv", old=False)
    writer = _writer(config)
    results = detect_once(config, writer=writer, max_files=1)
    assert results == []
    assert not writer._client.docs
    assert "fresh.csv" not in load_state(config)["files"]

    stamp = time.time() - 3600
    os.utime(path, (stamp, stamp))
    results = detect_once(config, writer=writer, max_files=1)
    assert len(results) == 1
    assert results[0]["status"] == "success"


def test_detect_continues_after_bad_files(tmp_path):
    config = _project(tmp_path)
    flows_dir = config.resolve_path("paths.runtime_flows_dir")
    flows_dir.mkdir(parents=True, exist_ok=True)
    empty = flows_dir / "empty.csv"
    empty.write_bytes(b"")
    malformed = flows_dir / "malformed.csv"
    malformed.write_text("Flow ID,Src IP\n1,1.2.3.4\n", encoding="utf-8")
    for path in (empty, malformed):
        stamp = time.time() - 3600
        os.utime(path, (stamp, stamp))
    _write_batch(config, "good.csv")

    writer = _writer(config)
    results = detect_once(config, writer=writer)
    statuses = {result["file"]: result["status"] for result in results}
    assert statuses["empty.csv"] == "failed"
    assert statuses["malformed.csv"] == "failed"
    assert statuses["good.csv"] == "success"
    assert len([key for key in writer._client.docs if key[0].startswith("ids-ml-flows-")]) == 12


def test_write_all_scores_false_skips_flows_index(tmp_path):
    config = _project(tmp_path, write_all_scores=False)
    _write_batch(config, "batch.csv")
    writer = _writer(config)
    detect_once(config, writer=writer)
    flow_docs = [key for key in writer._client.docs if key[0].startswith("ids-ml-flows-")]
    alert_docs = [key for key in writer._client.docs if key[0].startswith("ids-ml-alerts-")]
    assert flow_docs == []
    assert all(writer._client.docs[key]["is_anomaly"] for key in alert_docs)


def test_detect_with_context_features(tmp_path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path, benign_per_day=120, context_enabled=True
    )
    run_training(config)
    _write_batch(config, "batch-context.csv")
    writer = _writer(config)
    results = detect_once(config, writer=writer)
    assert len(results) == 1
    assert results[0]["status"] == "success"
    flow_docs = [
        body for key, body in writer._client.docs.items()
        if key[0].startswith("ids-ml-flows-")
    ]
    assert len(flow_docs) == 12
    assert all("category" in body and body["category"] is None for body in flow_docs)


def test_detect_with_window_model(tmp_path):
    config, _raw, _day_map, _manifest = make_project(
        tmp_path,
        benign_per_day=120,
        context_enabled=True,
        window_enabled=True,
    )
    run_training(config)
    _write_batch(config, "batch-window.csv")
    writer = _writer(config)
    results = detect_once(config, writer=writer)
    assert len(results) == 1
    assert results[0]["status"] == "success"
    assert "window_documents" in results[0]
    window_docs = [
        body for key, body in writer._client.docs.items()
        if body.get("detection_unit") == "window"
    ]
    for body in window_docs:
        assert body["detector"].startswith("isolation_forest_window_")
        assert body["src_ip"]
        assert body["is_anomaly"] is True


def test_detect_parses_runtime_timestamps_as_utc(tmp_path, monkeypatch):
    """CICFlowMeter runtime timestamps are UTC, not dataset.source_timezone."""
    monkeypatch.setenv("IDS_RUNTIME_TIMEZONE", "UTC")
    config = _project(tmp_path)
    flows_dir = config.resolve_path("paths.runtime_flows_dir")
    flows_dir.mkdir(parents=True, exist_ok=True)

    frame = synthetic_flows(12, seed=77, labels={"BENIGN": 12}, day="monday")
    frame["Timestamp"] = "11/12/2026 10:19:54"
    path = flows_dir / "runtime-utc.csv"
    write_runtime_style_csv(frame, path)
    stamp = time.time() - 3600
    os.utime(path, (stamp, stamp))

    writer = _writer(config)
    results = detect_once(config, writer=writer)
    assert [result["status"] for result in results] == ["success"]

    flow_docs = [
        body for key, body in writer._client.docs.items()
        if key[0].startswith("ids-ml-flows-")
    ]
    assert len(flow_docs) == 12
    assert {body["flow_start_time"] for body in flow_docs} == {
        "2026-12-11T10:19:54Z"
    }

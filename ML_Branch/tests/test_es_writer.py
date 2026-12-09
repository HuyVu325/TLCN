from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from src.config import Config, load_config
from src.es_writer import (
    EsWriter,
    deterministic_id,
    ilm_policy,
    index_template,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class FakeIlm:
    def __init__(self):
        self.policies = {}

    def put_lifecycle(self, **kwargs):
        self.policies[kwargs["name"]] = kwargs["policy"]


class FakeIndices:
    def __init__(self):
        self.templates = []

    def put_index_template(self, **kwargs):
        self.templates.append(kwargs)


class FakeClient:
    def __init__(self):
        self.docs = {}
        self.fail_first = 0
        self.unavailable = False
        self.bulk_calls = 0
        self.ilm = FakeIlm()
        self.indices = FakeIndices()

    def bulk(self, operations):
        if self.unavailable:
            raise ConnectionError("Elasticsearch is down")
        self.bulk_calls += 1
        items = []
        errors = False
        for position in range(0, len(operations), 2):
            meta = operations[position]["index"]
            body = operations[position + 1]
            if self.fail_first > 0:
                self.fail_first -= 1
                errors = True
                items.append(
                    {"index": {"_id": meta["_id"], "status": 503, "error": {}}}
                )
            else:
                self.docs[(meta["_index"], meta["_id"])] = body
                items.append({"index": {"_id": meta["_id"], "status": 201}})
        return {"errors": errors, "items": items}


def _config(tmp_path: Path) -> Config:
    data = copy.deepcopy(load_config(PROJECT_ROOT / "config.yaml").as_dict())
    data["runtime"]["spool_dir"] = str(tmp_path / "spool")
    data["elasticsearch"]["retry"].update(
        {
            "max_attempts": 2,
            "initial_backoff_seconds": 0.001,
            "max_backoff_seconds": 0.001,
        }
    )
    data["elasticsearch"]["bulk_chunk_size"] = 2
    return Config(data, tmp_path / "config.yaml")


def _doc(doc_id: str = "abc") -> dict:
    return {
        "_id": doc_id,
        "@timestamp": "2026-01-01T00:00:00Z",
        "flow_start_time": "2026-01-01T00:00:00Z",
        "flow_end_time": "2026-01-01T00:00:01Z",
        "src_ip": "192.168.1.1",
        "dst_ip": "10.0.0.1",
        "src_port": 1234,
        "dst_port": 80,
        "protocol": 6,
        "flow_id": "flow-1",
        "source": "ml",
        "detector": "isolation_forest",
        "model_version": "v1",
        "extractor_version": None,
        "batch_file": "batch.csv",
        "anomaly_score": 1.0,
        "threshold": 0.5,
        "is_anomaly": True,
        "score_margin": 0.5,
        "category": None,
        "attack_type": None,
        "inference_ms": 1.0,
    }


def test_deterministic_id_is_stable_and_distinct():
    first = deterministic_id("flow", "2017-07-03T12:00:00Z", "v1")
    assert first == deterministic_id("flow", "2017-07-03T12:00:00Z", "v1")
    assert first != deterministic_id("flow", "2017-07-03T12:00:01Z", "v1")
    assert len(first) == 64


def test_index_template_is_explicit_and_has_required_fields(tmp_path):
    config = _config(tmp_path)
    template = index_template(config, "ids-ml-alerts")
    assert template["template"]["mappings"]["dynamic"] is False
    properties = template["template"]["mappings"]["properties"]
    for field in (
        "@timestamp",
        "flow_start_time",
        "flow_end_time",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "flow_id",
        "model_version",
        "extractor_version",
        "batch_file",
        "anomaly_score",
        "threshold",
        "is_anomaly",
        "score_margin",
        "category",
        "attack_type",
        "detection_unit",
        "window_seconds",
        "window_flow_count",
        "window_unique_dst_ips",
        "window_unique_dst_ports",
    ):
        assert field in properties
    assert properties["src_ip"]["type"] == "ip"
    assert properties["protocol"]["type"] == "integer"
    assert "index.lifecycle.name" in template["template"]["settings"]
    assert ilm_policy(config)["policy"]["phases"]["delete"]


def test_writer_sets_up_templates_and_writes_documents(tmp_path):
    client = FakeClient()
    writer = EsWriter(_config(tmp_path), client=client, sleep=lambda _: None)
    assert writer.ensure_ready() is True
    assert client.indices.templates
    assert client.ilm.policies

    results = writer.write_documents("ids-ml-flows", [_doc("one"), _doc("two")])
    assert sum(result.succeeded for result in results) == 2
    assert len(client.docs) == 2
    assert client.docs[("ids-ml-flows", "one")]["src_ip"] == "192.168.1.1"


def test_writing_same_document_twice_does_not_duplicate(tmp_path):
    client = FakeClient()
    writer = EsWriter(_config(tmp_path), client=client, sleep=lambda _: None)
    writer.write_documents("ids-ml-flows", [_doc("same")])
    writer.write_documents("ids-ml-flows", [_doc("same")])
    assert len(client.docs) == 1


def test_retry_recovers_transient_failure(tmp_path):
    client = FakeClient()
    client.fail_first = 1
    writer = EsWriter(_config(tmp_path), client=client, sleep=lambda _: None)
    results = writer.write_documents("ids-ml-flows", [_doc("one")])
    assert sum(result.succeeded for result in results) == 1
    assert sum(result.failed for result in results) == 0
    assert client.docs


def test_spool_when_es_unavailable_and_resend(tmp_path):
    config = _config(tmp_path)
    client = FakeClient()
    client.unavailable = True
    writer = EsWriter(config, client=client, sleep=lambda _: None)
    results = writer.write_documents("ids-ml-alerts", [_doc("spooled")])
    assert sum(result.spooled for result in results) == 1
    spool_files = list((tmp_path / "spool").glob("spool_*.jsonl"))
    assert len(spool_files) == 1
    assert "spooled" in spool_files[0].read_text(encoding="utf-8")

    client.unavailable = False
    summary = writer.resend_spool()
    assert summary["documents"] == 1
    assert not list((tmp_path / "spool").glob("spool_*.jsonl"))
    assert ("ids-ml-alerts", "spooled") in client.docs


def test_permanent_failure_spools_without_losing_document(tmp_path):
    config = _config(tmp_path)
    client = FakeClient()
    client.fail_first = 10_000
    writer = EsWriter(config, client=client, sleep=lambda _: None)
    results = writer.write_documents("ids-ml-alerts", [_doc("lost?")])
    assert sum(result.spooled for result in results) == 1
    contents = list((tmp_path / "spool").glob("spool_*.jsonl"))
    assert contents
    payload = json.loads(contents[0].read_text(encoding="utf-8").splitlines()[0])
    assert payload["document"]["_id"] == "lost?"

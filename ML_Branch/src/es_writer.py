"""Elasticsearch 8.x writer with explicit mappings, retries and a local spool.

* Index templates are created explicitly: dynamic mapping is disabled and every
  field used by the ML branch is typed.
* Bulk writes retry failed documents with exponential backoff.
* When Elasticsearch is unavailable, documents are appended to JSONL spool
  files under ``runtime.spool_dir`` and retried on a later batch.  Deterministic
  ``_id`` values make re-sending idempotent.
* Credentials/hosts come from config + environment (``src.config.es_client_settings``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from src.config import Config, es_client_settings

logger = logging.getLogger("es_writer")


class EsWriterError(ValueError):
    """Invalid writer configuration or unrecoverable spool error."""


def deterministic_id(flow_id: str, flow_start_time: str, model_version: str) -> str:
    """``hash(flow_id, flow_start_time, model_version)`` → stable ES ``_id``."""
    payload = f"{flow_id}|{flow_start_time}|{model_version}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _field_mapping() -> dict[str, Any]:
    properties: dict[str, Any] = {
        "@timestamp": {"type": "date"},
        "flow_start_time": {"type": "date"},
        "flow_end_time": {"type": "date"},
        "src_ip": {"type": "ip"},
        "dst_ip": {"type": "ip"},
        "src_port": {"type": "integer"},
        "dst_port": {"type": "integer"},
        "protocol": {"type": "integer"},
        "flow_id": {"type": "keyword", "ignore_above": 512},
        "source": {"type": "keyword"},
        "detector": {"type": "keyword"},
        "model_version": {"type": "keyword"},
        "extractor_version": {"type": "keyword"},
        "batch_file": {"type": "keyword"},
        "anomaly_score": {"type": "double"},
        "threshold": {"type": "double"},
        "is_anomaly": {"type": "boolean"},
        "score_margin": {"type": "double"},
        "category": {"type": "keyword"},
        "attack_type": {"type": "keyword"},
        "inference_ms": {"type": "double"},
        "detection_unit": {"type": "keyword"},
        "window_seconds": {"type": "integer"},
        "window_flow_count": {"type": "integer"},
        "window_unique_dst_ips": {"type": "integer"},
        "window_unique_dst_ports": {"type": "integer"},
    }
    return {"dynamic": False, "properties": properties}


def index_template(config: Config, prefix: str) -> dict[str, Any]:
    """Composable index template with an explicit mapping (no dynamic fields)."""
    es = config.section("elasticsearch")
    template = {
        "index_patterns": [f"{prefix}-*"],
        "priority": 500,
        "template": {
            "settings": {
                "number_of_shards": int(es["number_of_shards"]),
                "number_of_replicas": int(es["number_of_replicas"]),
                "index.lifecycle.name": str(es["ilm_policy"]),
            },
            "mappings": _field_mapping(),
        },
        "_meta": {
            "managed_by": "hybrid-ids-ml",
            "source": "ml",
            "detector": "isolation_forest",
        },
    }
    return template


def ilm_policy(config: Config) -> dict[str, Any]:
    es = config.section("elasticsearch")
    return {
        "policy": {
            "phases": {
                "delete": {
                    "min_age": f"{int(es['ilm_min_age_days'])}d",
                    "actions": {"delete": {}},
                }
            }
        }
    }


def _index_name(config: Config, prefix: str, when: datetime | None = None) -> str:
    if not bool(config.get("elasticsearch.index_date_suffix")):
        return prefix
    when = when or datetime.now(timezone.utc)
    return f"{prefix}-{when:%Y.%m.%d}"


@dataclass
class WriteResult:
    index: str
    attempted: int
    succeeded: int
    failed: int
    spooled: int
    elapsed_ms: float
    error: str | None = None


class EsWriter:
    """Bulk writer with retry/backoff and JSONL spooling."""

    def __init__(
        self,
        config: Config,
        *,
        client: Any | None = None,
        sleep: Any = time.sleep,
    ):
        self.config = config
        self._client = client
        self._sleep = sleep
        self.spool_dir = config.resolve_path("runtime.spool_dir")
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        self.chunk_size = int(config.get("elasticsearch.bulk_chunk_size"))
        retry = config.section("elasticsearch.retry")
        self.max_attempts = int(retry["max_attempts"])
        self.initial_backoff = float(retry["initial_backoff_seconds"])
        self.max_backoff = float(retry["max_backoff_seconds"])
        self.alerts_prefix = str(config.get("elasticsearch.alerts_index"))
        self.flows_prefix = str(config.get("elasticsearch.flows_index"))
        self._spool_counter = 0

    # -- client / setup ---------------------------------------------------
    @property
    def client(self) -> Any | None:
        if self._client is None:
            try:
                from elasticsearch import Elasticsearch

                self._client = Elasticsearch(**es_client_settings(self.config))
            except Exception as exc:  # connection is attempted lazily by ES
                logger.warning("Cannot construct Elasticsearch client: %s", exc)
                self._client = None
        return self._client

    def alerts_index(self, when: datetime | None = None) -> str:
        return _index_name(self.config, self.alerts_prefix, when)

    def flows_index(self, when: datetime | None = None) -> str:
        return _index_name(self.config, self.flows_prefix, when)

    def ensure_ready(self) -> bool:
        client = self.client
        if client is None:
            return False
        policy_name = str(self.config.get("elasticsearch.ilm_policy"))
        try:
            client.ilm.put_lifecycle(
                name=policy_name, policy=ilm_policy(self.config)["policy"]
            )
            for prefix in (self.alerts_prefix, self.flows_prefix):
                template = index_template(self.config, prefix)
                client.indices.put_index_template(
                    name=f"{prefix}-template",
                    index_patterns=template["index_patterns"],
                    template=template["template"],
                    priority=template["priority"],
                    meta=template["_meta"],
                )
            logger.info("Elasticsearch ILM/index templates are ready")
            return True
        except Exception as exc:
            logger.warning(
                "Elasticsearch is not ready; documents will be spooled on failure",
                extra={"error": str(exc)},
            )
            return False

    # -- bulk -------------------------------------------------------------
    def _bulk_once(
        self, index: str, documents: Sequence[Mapping[str, Any]]
    ) -> tuple[int, list[dict[str, Any]], str | None]:
        """Send one bulk request; return (successes, failed docs, error)."""
        client = self._client
        if client is None:
            return 0, [dict(doc) for doc in documents], "no Elasticsearch client"
        operations: list[Any] = []
        for document in documents:
            doc_id = str(document["_id"])
            body = {key: value for key, value in document.items() if key != "_id"}
            operations.append({"index": {"_index": index, "_id": doc_id}})
            operations.append(body)
        try:
            response = client.bulk(operations=operations)
        except Exception as exc:
            return 0, [dict(doc) for doc in documents], f"{type(exc).__name__}: {exc}"

        body = getattr(response, "body", response)
        if not isinstance(body, Mapping):
            return 0, [dict(doc) for doc in documents], "unexpected bulk response"
        items = body.get("items", [])
        if not body.get("errors"):
            return len(documents), [], None
        failed: list[dict[str, Any]] = []
        succeeded = 0
        for position, item in enumerate(items):
            result = item.get("index", {}) if isinstance(item, Mapping) else {}
            status = int(result.get("status", 0))
            if status and status < 300 and not result.get("error"):
                succeeded += 1
            else:
                if position < len(documents):
                    failed.append(dict(documents[position]))
        if len(items) != len(documents):
            # Defensive: treat anything not explicitly acknowledged as failed.
            failed = [dict(doc) for doc in documents]
            succeeded = 0
        return succeeded, failed, None

    def _write_with_retry(
        self, index: str, documents: Sequence[Mapping[str, Any]]
    ) -> tuple[int, list[dict[str, Any]], str | None]:
        pending = [dict(doc) for doc in documents]
        succeeded = 0
        last_error: str | None = None
        for attempt in range(self.max_attempts):
            ok, failed, error = self._bulk_once(index, pending)
            succeeded += ok
            pending = failed
            last_error = error
            if not pending:
                return succeeded, [], None
            if attempt + 1 < self.max_attempts:
                delay = min(
                    self.initial_backoff * (2**attempt), self.max_backoff
                )
                logger.warning(
                    "Elasticsearch bulk write failed; retrying",
                    extra={
                        "attempt": attempt + 1,
                        "retry_in_s": delay,
                        "failed": len(pending),
                        "error": error,
                    },
                )
                self._sleep(delay)
        return succeeded, pending, last_error

    def write_documents(
        self, index: str, documents: Iterable[Mapping[str, Any]]
    ) -> list[WriteResult]:
        docs = [dict(doc) for doc in documents]
        if not docs:
            return []
        results: list[WriteResult] = []
        for start in range(0, len(docs), self.chunk_size):
            chunk = docs[start : start + self.chunk_size]
            started = time.perf_counter()
            succeeded, failed, error = self._write_with_retry(index, chunk)
            spooled = 0
            if failed:
                spooled = self.spool_documents(index, failed)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            result = WriteResult(
                index=index,
                attempted=len(chunk),
                succeeded=succeeded,
                failed=len(failed),
                spooled=spooled,
                elapsed_ms=elapsed_ms,
                error=error,
            )
            results.append(result)
            logger.info(
                "Elasticsearch bulk chunk finished",
                extra={
                    "index": index,
                    "attempted": result.attempted,
                    "succeeded": result.succeeded,
                    "failed": result.failed,
                    "spooled": result.spooled,
                    "es_write_ms": round(result.elapsed_ms, 3),
                    "error": result.error,
                },
            )
        return results

    # -- spool ------------------------------------------------------------
    def spool_documents(
        self, index: str, documents: Sequence[Mapping[str, Any]]
    ) -> int:
        if not documents:
            return 0
        self._spool_counter += 1
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        filename = self.spool_dir / (
            f"spool_{stamp}_{os.getpid()}_{self._spool_counter}.jsonl"
        )
        temporary = filename.with_name(filename.name + ".tmp")
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                for document in documents:
                    handle.write(
                        json.dumps(
                            {"_index": index, "document": document},
                            ensure_ascii=False,
                            default=str,
                        )
                        + "\n"
                    )
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, filename)
        except OSError as exc:
            logger.error("Cannot spool Elasticsearch documents: %s", exc)
            raise EsWriterError(f"Cannot spool Elasticsearch documents: {exc}") from exc
        finally:
            if temporary.exists():
                temporary.unlink(missing_ok=True)
        logger.warning(
            "Elasticsearch unavailable: documents spooled locally",
            extra={"spool_file": str(filename), "documents": len(documents)},
        )
        return len(documents)

    def resend_spool(self) -> dict[str, int]:
        """Try to re-send every JSONL spool file; delete files only on success."""
        summary = {"files": 0, "documents": 0, "failed": 0}
        if self.client is None:
            return summary
        for spool_file in sorted(self.spool_dir.glob("spool_*.jsonl")):
            try:
                entries = [
                    json.loads(line)
                    for line in spool_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
            except (OSError, json.JSONDecodeError) as exc:
                logger.error("Cannot read spool file %s: %s", spool_file, exc)
                continue
            if not entries:
                spool_file.unlink(missing_ok=True)
                continue
            summary["files"] += 1

            grouped: dict[str, list[dict[str, Any]]] = {}
            for entry in entries:
                grouped.setdefault(str(entry["_index"]), []).append(dict(entry["document"]))

            remaining: list[dict[str, Any]] = []
            for index, documents in grouped.items():
                success, failed, _error = self._write_with_retry(index, documents)
                summary["documents"] += success
                remaining.extend(
                    {"_index": index, "document": document} for document in failed
                )

            if remaining:
                temporary = spool_file.with_name(spool_file.name + ".tmp")
                temporary.write_text(
                    "\n".join(
                        json.dumps(item, ensure_ascii=False, default=str)
                        for item in remaining
                    )
                    + "\n",
                    encoding="utf-8",
                )
                os.replace(temporary, spool_file)
                summary["failed"] += len(remaining)
                logger.warning(
                    "Some spooled documents could not be re-sent",
                    extra={"spool_file": str(spool_file), "failed": len(remaining)},
                )
            else:
                spool_file.unlink(missing_ok=True)
                logger.info("Spool file re-sent and removed", extra={"spool_file": str(spool_file)})
        return summary

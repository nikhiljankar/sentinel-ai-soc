"""Tenant-scoped search and query for security events (P2.7).

Provides a unified search interface that uses OpenSearch when a client is
configured and available, and falls back to the tenant-scoped SQLite store
otherwise. Search outages never block durable ingestion: ingestion writes to
SQLite and the outbox independently of search indexing.

All searches are tenant-scoped: every query includes a tenant filter, and
cross-tenant results are never returned.
"""

from typing import Any

from backend.database.connection import get_connection
from backend.events.storage import EventQuery, OpenSearchEventArchive


class SearchError(Exception):
    """Search service failure."""


class EventSearcher:
    def __init__(self, opensearch_client=None, *, index_name=None):
        self._opensearch = opensearch_client
        self._index_name = index_name

    def search(self, *, tenant_id, source_id=None, start=None, end=None,
               severity=None, limit=50, offset=0) -> dict[str, Any]:
        if not tenant_id or not isinstance(tenant_id, str):
            raise SearchError("tenant_id is required")
        if not isinstance(limit, int) or limit < 1 or limit > 1000:
            raise SearchError("limit must be between 1 and 1000")
        if not isinstance(offset, int) or offset < 0:
            raise SearchError("offset must be non-negative")

        if self._opensearch is not None:
            try:
                return self._search_opensearch(
                    tenant_id=tenant_id, source_id=source_id, start=start,
                    end=end, severity=severity, limit=limit, offset=offset,
                )
            except Exception:
                return self._search_sqlite(
                    tenant_id=tenant_id, source_id=source_id, start=start,
                    end=end, severity=severity, limit=limit, offset=offset,
                )
        return self._search_sqlite(
            tenant_id=tenant_id, source_id=source_id, start=start,
            end=end, severity=severity, limit=limit, offset=offset,
        )

    def _search_opensearch(self, *, tenant_id, source_id, start, end,
                           severity, limit, offset) -> dict[str, Any]:
        archive = OpenSearchEventArchive(self._opensearch, index_name=self._opensearch_index_name())
        query = EventQuery(
            tenant_id=tenant_id, source_id=source_id, start=start, end=end,
            severity=severity, limit=limit,
        )
        results = archive.search(query)
        events = []
        for doc in results:
            if isinstance(doc, dict):
                events.append(doc)
        return {"count": len(events), "events": events, "backend": "opensearch"}

    def _opensearch_index_name(self):
        if self._index_name:
            return self._index_name
        try:
            from backend.events.storage import OPENSEARCH_INDEX_NAME
            return OPENSEARCH_INDEX_NAME
        except Exception:
            return "sentinel-security-events-v1"

    def _search_sqlite(self, *, tenant_id, source_id, start, end,
                       severity, limit, offset) -> dict[str, Any]:
        connection = get_connection()
        try:
            clauses = ["tenant_id=?", "record_kind='normalized'"]
            values = [tenant_id]
            if source_id:
                clauses.append("source_id=?")
                values.append(source_id)
            if start:
                clauses.append("ingested_at>=?")
                values.append(start)
            if end:
                clauses.append("ingested_at<=?")
                values.append(end)
            if severity:
                clauses.append("severity=?")
                values.append(severity)

            sql = ("SELECT * FROM security_events WHERE " + " AND ".join(clauses)
                   + " ORDER BY ingested_at DESC, event_id DESC LIMIT ? OFFSET ?")
            values.extend([limit, offset])
            rows = connection.execute(sql, values).fetchall()

            count_sql = ("SELECT COUNT(*) FROM security_events WHERE " + " AND ".join(clauses))
            count_values = values[:-2]
            total = connection.execute(count_sql, count_values).fetchone()[0]

            events = [self._row_to_event_dict(row) for row in rows]
            return {"count": len(events), "total": total, "events": events, "backend": "sqlite"}
        finally:
            connection.close()

    @staticmethod
    def _row_to_event_dict(row) -> dict[str, Any]:
        import json
        return {
            "event_id": row["event_id"],
            "ingestion_id": row["ingestion_id"],
            "tenant_id": row["tenant_id"],
            "schema_version": row["schema_version"],
            "record_kind": row["record_kind"],
            "source": {
                "source_id": row["source_id"],
                "source_instance_id": row["source_instance_id"],
                "product": row["source_product"],
                "product_version": row["source_product_version"],
                "connector_id": row["connector_id"],
                "workload_id": row["workload_id"],
            },
            "source_event_id": row["source_event_id"],
            "event_time": row["event_time"],
            "time_quality": row["time_quality"],
            "observed_at": row["observed_at"],
            "ingested_at": row["ingested_at"],
            "correlation_id": row["correlation_id"],
            "idempotency_key": row["idempotency_key"],
            "normalizer_version": row["normalizer_version"],
            "original_source": json.loads(row["original_source_json"]),
            "provenance": json.loads(row["provenance_json"]),
            "payload": json.loads(row["payload_json"]),
            "raw_payload_ref": row["raw_payload_ref"],
            "retention": {"class": row["retention_class"], "policy": row["retention_class"]},
        }
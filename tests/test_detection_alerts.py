"""Phase 3.6 detection engine and alert lifecycle tests (temporary databases)."""
import hashlib
import json
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from test_event_ingestion import _body, _credential, _db, _signed_headers

from backend.database.migrations import LATEST_SCHEMA_VERSION, migrate
from backend.detections import service as detection_service
from backend.detections.engine import (
    ENGINE_VERSION,
    RuleEvaluationError,
    evaluate,
    resolve_field,
)
from backend.detections.rules import RULES, SEVERITIES, DetectionRule
from backend.events.synthetic import build_synthetic_event

AUTH_RULE = "drl_sentinel_auth_login_failure"
HIGH_SEVERITY_RULE = "drl_sentinel_generic_severity_high"


def _event_body(idempotency_key=None, **overrides):
    """Build a synthetic event as bytes with payload-level overrides applied."""
    value = build_synthetic_event(
        idempotency_key=idempotency_key or "synthetic-" + uuid.uuid4().hex)
    value.update(overrides)
    return json.dumps(value, separators=(",", ":")).encode()


def _alert_ids(client, headers):
    response = client.get("/api/v1/tenants/tenant_default/alerts", headers=headers)
    assert response.status_code == 200, response.text
    return [alert["alert_id"] for alert in response.json()["alerts"]]


def test_rule_catalog_is_versioned_deterministic_and_documented():
    catalog = detection_service.rule_catalog()
    assert [rule["rule_id"] for rule in catalog] == sorted(rule["rule_id"] for rule in catalog)
    assert len({rule["rule_id"] for rule in catalog}) == len(catalog)
    for rule in catalog:
        assert rule["version"] >= 1 and isinstance(rule["version"], int)
        assert rule["enabled"] is True
        assert rule["alert_severity"] in SEVERITIES
        assert rule["description"] and rule["rationale"] and rule["title"]
        assert rule["engine"] == ENGINE_VERSION
    def fields_of(node):  # conditions may nest all/any groups and not (imported Sigma rules)
        if "field" in node:
            return {node["field"]}
        (kind, items), = node.items()
        return fields_of(items) if kind == "not" else set().union(*(fields_of(item) for item in items))

    for rule in RULES:
        assert all(field.startswith(("payload.", "event.", "fields.")) for field in fields_of(rule.condition))


def test_engine_matches_and_non_matches_are_deterministic():
    context = {"event": {"time_quality": "source"},
               "payload": {"category": "authentication", "outcome": "failure",
                           "severity": {"normalized": 3}, "extensions": {"source_fields": {}}}}
    rule = next(item for item in RULES if item.rule_id == AUTH_RULE)
    matched, clauses = evaluate(rule, context)
    assert matched is True
    assert {entry["field"] for entry in clauses} == {"payload.category", "payload.outcome"}
    assert evaluate(rule, context) == (matched, clauses)  # deterministic

    non_matching = {"event": {"time_quality": "source"},
                    "payload": {"category": "malware", "outcome": "success",
                                "severity": {"normalized": 1}}}
    matched, _ = evaluate(rule, non_matching)
    assert matched is False

    # Missing fields resolve to None and simply do not match.
    assert resolve_field(context, "payload.extensions.missing") is None
    assert resolve_field(context, "payload.severity.normalized") == 3

    # A rule with a non-numeric value on a numeric operator fails closed.
    broken = DetectionRule(
        rule_id="drl_unit_broken", version=1, enabled=True, alert_severity="low",
        title="broken", description="d", rationale="r",
        condition={"all": [{"field": "payload.severity.normalized", "op": "gte", "value": "four"}]},
    )
    try:
        evaluate(broken, context)
    except RuleEvaluationError:
        pass
    else:
        raise AssertionError("non-numeric gte comparison must fail evaluation")


def test_ingestion_creates_versioned_alerts_with_evidence_and_dedup(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()  # authentication / failure / medium severity
    headers = _signed_headers(credential["key_id"], private_key, "tenant_default", raw_body)
    accepted = client.post("/api/v1/tenants/tenant_default/events", content=raw_body, headers=headers)
    assert accepted.status_code == 202, accepted.text
    detection = accepted.json()["detection"]
    assert detection["detection_status"] == "processed"
    assert detection["matched_rule_ids"] == [AUTH_RULE]
    assert detection["alerts_created"] == 1

    user_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    alert = client.get("/api/v1/tenants/tenant_default/alerts", headers=user_headers).json()["alerts"][0]
    assert alert["rule"] == {"rule_id": AUTH_RULE, "version": 2}
    assert alert["status"] == "new" and alert["severity"] == "info"
    assert alert["acknowledged_at"] is None and alert["resolved_at"] is None
    assert alert["rationale"]["engine"] == ENGINE_VERSION
    assert alert["rationale"]["detection_rationale"]
    assert len(alert["finding_refs"]) == 1
    finding_id = alert["finding_refs"][0]["finding_id"]
    findings = client.get("/api/v1/tenants/tenant_default/findings", headers=user_headers)
    assert findings.status_code == 200 and len(findings.json()) == 1
    finding = findings.json()[0]
    assert finding["finding_id"] == finding_id
    assert finding["status"] == "new"
    assert finding["schema_version"] == "1.0.0"
    assert {item["kind"] for item in finding["evidence_refs"]} == {"event", "evidence"}
    connection = _db(database_path)
    try:
        try:
            connection.execute(
                """INSERT INTO detection_alert_findings
                   (tenant_id,alert_id,finding_id,relation_role,linked_at)
                   VALUES('tenant_b',?,?, 'related','2099-01-01')""",
                (alert["alert_id"], finding_id),
            )
        except sqlite3.IntegrityError:
            connection.rollback()
        else:
            raise AssertionError("cross-tenant alert/finding link was accepted")
    finally:
        connection.close()
    assert {entry["field"] for entry in alert["rationale"]["matched_conditions"]} == {
        "payload.category", "payload.outcome"}
    evidence = alert["evidence"]
    assert evidence["event_id"] == accepted.json()["event_id"]
    assert evidence["ingestion_id"] == accepted.json()["ingestion_id"]
    assert evidence["raw_payload_ref"] == accepted.json()["raw_payload_ref"]
    assert evidence["source"]["workload_id"] == credential["workload_id"]
    assert evidence["source"]["product"] == "sentinel-synthetic"

    # Duplicate ingestion of the same event must never create a second alert.
    duplicate = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert duplicate.status_code == 202 and duplicate.json()["duplicate"] is True
    assert "detection" not in duplicate.json()
    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 1
    assert connection.execute(
        "SELECT COUNT(*) FROM detection_alert_transitions WHERE from_status IS NULL AND to_status='new'"
    ).fetchone()[0] == 1
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.alert.duplicate'"
    ).fetchone()[0] == 0  # duplicate ingest short-circuits before detection
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.evaluated' AND outcome='success'"
    ).fetchone()[0] == 1
    connection.close()


def test_supporting_finding_link_is_tenant_scoped_idempotent_and_audited(api_env, tmp_path):
    client, token, database_path = api_env
    credential, key = _credential(tmp_path)
    peer_credential, peer_key = _credential(tmp_path, tenant_id="tenant_b")

    def ingest(tenant, collector, signer, name):
        body = _body(idempotency_key=name)
        response = client.post(
            f"/api/v1/tenants/{tenant}/events", content=body,
            headers=_signed_headers(collector["key_id"], signer, tenant, body),
        )
        assert response.status_code == 202, response.text
        return response.json()

    primary = ingest("tenant_default", credential, key, "analyst-link-primary")
    supporting = ingest("tenant_default", credential, key, "analyst-link-supporting")
    peer = ingest("tenant_b", peer_credential, peer_key, "analyst-link-peer")
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    alerts = client.get("/api/v1/tenants/tenant_default/alerts", headers=headers).json()["alerts"]
    alert = next(item for item in alerts if item["evidence"]["event_id"] == primary["event_id"])
    base = f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}"
    finding_id = supporting["detection"]["finding_ids"][0]
    link = f"{base}/findings/{finding_id}"
    reason = {"reason": "Same analyst investigation"}
    read_only = {**headers, "Authorization": f"Bearer {token('subject-ro')}"}
    assert client.request("PUT", link, headers=read_only, json=reason).status_code == 403
    assert client.request("PUT", link, headers=headers, json={"reason": "  "}).status_code == 422
    peer_id = peer["detection"]["finding_ids"][0]
    denied = client.request("PUT", f"{base}/findings/{peer_id}", headers=headers, json=reason)
    absent = client.request("PUT", f"{base}/findings/fin_missing", headers=headers, json=reason)
    assert denied.status_code == absent.status_code == 404
    assert denied.json() == absent.json()

    headers["X-Request-ID"] = "analyst-finding-link"
    response = client.request("PUT", link, headers=headers, json=reason)
    assert response.status_code == 200, response.text
    assert response.json() == {"finding_id": finding_id, "relation_role": "supporting"}
    retry = client.request("PUT", link, headers=headers, json={"reason": "Duplicate analyst request"})
    assert retry.status_code == 200 and retry.json() == response.json()
    assert client.request("PUT", f"{base}/findings/{alert['finding_refs'][0]['finding_id']}",
                      headers=headers, json=reason).json()["relation_role"] == "primary"
    assert response.json() in client.get(base, headers=headers).json()["finding_refs"]
    page = client.get("/api/v1/tenants/tenant_default/alerts", headers=headers).json()["alerts"]
    listed = next(item for item in page if item["alert_id"] == alert["alert_id"])
    assert response.json() in listed["finding_refs"]
    assert client.request("DELETE", link, headers=headers).status_code == 405
    trace_headers = {**headers, "X-Request-ID": "analyst-evidence-trace"}
    finding = client.get(f"/api/v1/tenants/tenant_default/findings/{finding_id}",
                         headers=trace_headers)
    assert finding.status_code == 200
    refs = {item["kind"]: item["id"] for item in finding.json()["evidence_refs"]}
    assert refs == {"event": supporting["event_id"], "evidence": supporting["raw_payload_ref"]}
    event = client.get(f"/api/v1/tenants/tenant_default/events/{refs['event']}",
                       headers=trace_headers)
    assert event.status_code == 200 and event.json()["raw_payload_ref"] == refs["evidence"]
    assert client.get(f"/api/v1/tenants/tenant_default/events/{peer['event_id']}",
                      headers=trace_headers).status_code == 404

    with _db(database_path) as connection:
        audits = connection.execute(
            """SELECT actor_id,request_id,reason FROM audit_events
               WHERE action='finding.alert.linked' AND actor_type='user'"""
        ).fetchall()
        assert [tuple(row) for row in audits] == [
            ("user_a", "analyst-finding-link", f"finding_id={finding_id}; Same analyst investigation"),
        ]
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events WHERE action='finding.alert.link.denied' "
            "AND tenant_id='tenant_default' AND outcome='denied'"
        ).fetchone()[0] == 2
        reads = connection.execute(
            """SELECT action,resource_id,outcome FROM audit_events
               WHERE tenant_id='tenant_default' AND request_id='analyst-evidence-trace'"""
        ).fetchall()
        assert {tuple(row) for row in reads} == {
            ("finding.read", finding_id, "success"),
            ("event.read", refs["event"], "success"),
            ("event.read.not_found", peer["event_id"], "denied"),
        }
        raw = connection.execute(
            "SELECT body,sha256 FROM raw_event_payloads WHERE tenant_id=? AND evidence_id=?",
            ("tenant_default", refs["evidence"]),
        ).fetchone()
        assert hashlib.sha256(raw["body"]).hexdigest() == raw["sha256"]


def test_multi_rule_matching_and_non_matching_events(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    path = "/api/v1/tenants/tenant_default/events"
    headers_user = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}

    high = _event_body(idempotency_key="smoke-high")
    high_document = json.loads(high)
    high_document["source_payload"]["severity"] = "high"
    high_body = json.dumps(high_document, separators=(",", ":")).encode()
    accepted = client.post(path, content=high_body, headers=_signed_headers(
        credential["key_id"], private_key, "tenant_default", high_body))
    assert accepted.status_code == 202
    assert accepted.json()["detection"]["matched_rule_ids"] == [AUTH_RULE, HIGH_SEVERITY_RULE]
    assert accepted.json()["detection"]["alerts_created"] == 2

    quiet = _event_body(idempotency_key="smoke-quiet")
    quiet_document = json.loads(quiet)
    quiet_document["source_payload"].update({"category": "malware", "outcome": "success",
                                             "severity": "low"})
    quiet_body = json.dumps(quiet_document, separators=(",", ":")).encode()
    accepted = client.post(path, content=quiet_body, headers=_signed_headers(
        credential["key_id"], private_key, "tenant_default", quiet_body))
    assert accepted.status_code == 202
    assert accepted.json()["detection"] == {
        "engine": ENGINE_VERSION, "matched_rule_ids": [],
        "finding_ids": [], "alerts_created": 0, "detection_status": "processed"}

    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 2
    connection.close()


def test_malformed_events_never_reach_detection_or_create_alerts(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    path = "/api/v1/tenants/tenant_default/events"
    malformed = b'{"schema_version":"1.0.0","idempotency_key":"bad","source_payload":{}}'
    assert client.post(path, content=malformed, headers=_signed_headers(
        credential["key_id"], private_key, "tenant_default", malformed)).status_code == 422
    oversized = b"{" + b" " * (256 * 1024 + 1)
    assert client.post(path, content=oversized, headers=_signed_headers(
        credential["key_id"], private_key, "tenant_default", oversized)).status_code == 413
    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM security_events").fetchone()[0] == 0
    connection.close()


def test_detection_failure_does_not_break_ingestion(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    import backend.detections.service as detection_module
    monkeypatch.setattr(detection_module, "evaluate", lambda rule, context: (_ for _ in ()).throw(
        RuntimeError("injected engine failure")))
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202, accepted.text
    assert accepted.json()["detection"] == {
        "engine": ENGINE_VERSION, "matched_rule_ids": [], "alerts_created": 0,
        "detection_status": "skipped_on_error"}
    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action='detection.error' AND outcome='failure'"
    ).fetchone()[0] >= 1
    assert connection.execute(
        "SELECT COUNT(*) FROM security_events WHERE record_kind='normalized'"
    ).fetchone()[0] == 1
    connection.close()


def test_alert_lifecycle_transitions_history_and_append_only(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    user_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    alert_id = _alert_ids(client, user_headers)[0]
    base = f"/api/v1/tenants/tenant_default/alerts/{alert_id}"

    missing = client.post("/api/v1/tenants/tenant_default/alerts/alr_missing/acknowledge",
                          headers=user_headers, json={"reason": "analyst triage"})
    assert missing.status_code == 404
    with _db(database_path) as connection:
        assert connection.execute(
            "SELECT reason FROM audit_events WHERE tenant_id='tenant_default' "
            "AND action='alert.transition.denied' AND resource_id='alr_missing'"
        ).fetchone()[0] == "alert_not_found_in_tenant"

    blank_reason = client.post(base + "/acknowledge", headers=user_headers, json={"reason": "   "})
    assert blank_reason.status_code == 422
    resolved_too_early = client.post(base + "/resolve", headers=user_headers, json={"reason": "skipping triage"})
    assert resolved_too_early.status_code == 409
    assert client.post(base + "/reopen", headers=user_headers, json={"reason": "Not resolved"}).status_code == 409
    acknowledged = client.post(base + "/acknowledge", headers=user_headers, json={"reason": "analyst triage"})
    assert acknowledged.status_code == 200, acknowledged.text
    assert acknowledged.json()["status"] == "acknowledged"
    assert acknowledged.json()["acknowledged_at"] is not None
    double_acknowledge = client.post(base + "/acknowledge", headers=user_headers, json={"reason": "again"})
    assert double_acknowledge.status_code == 409
    resolved = client.post(base + "/resolve", headers=user_headers, json={"reason": "closed as expected noise"})
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
    unresolve = client.post(base + "/acknowledge", headers=user_headers, json={"reason": "reopen"})
    assert unresolve.status_code == 409

    reason = {"reason": "New evidence since closure"}
    assert client.post(base + "/reopen", headers=user_headers, json={"reason": " "}).status_code == 422
    peer = {"Authorization": f"Bearer {token('subject-b')}", "X-Tenant-ID": "tenant_b"}
    readonly = {**user_headers, "Authorization": f"Bearer {token('subject-ro')}"}
    assert client.post(base + "/reopen", headers=readonly, json=reason).status_code == 403
    assert client.post(base.replace("/tenant_default/", "/tenant_b/") + "/reopen",
                       headers=peer, json=reason).status_code == 404

    def fail_audit(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled audit write failure")

    with monkeypatch.context() as context:
        context.setattr(detection_service, "_audit", fail_audit)
        assert client.post(base + "/reopen", headers=user_headers, json=reason).status_code == 503
    assert client.get(base, headers=user_headers).json()["status"] == "resolved"
    closed_history = client.get(base + "/history", headers=user_headers).json()["transitions"]
    assert len(closed_history) == 3

    def reopen(_attempt):
        return client.post(base + "/reopen", headers=user_headers, json=reason)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reopen, range(2)))
    assert sorted(result.status_code for result in results) == [200, 409]
    reopened = next(result.json() for result in results if result.status_code == 200)
    assert reopened["status"] == "new"
    assert reopened["acknowledged_at"] is None and reopened["resolved_at"] is None
    assert reopened["finding_refs"] == resolved.json()["finding_refs"]
    history = client.get(base + "/history", headers=user_headers).json()["transitions"]
    assert [(item["from_status"], item["to_status"]) for item in history] == [
        (None, "new"), ("new", "acknowledged"), ("acknowledged", "resolved"), ("resolved", "new")]
    assert history[:3] == closed_history
    assert history[-1]["reason"] == reason["reason"]
    assert client.post(base + "/acknowledge", headers=user_headers, json=reason).status_code == 200
    assert client.post(base + "/resolve", headers=user_headers, json=reason).status_code == 200

    connection = _db(database_path)
    try:
        connection.execute(
            "UPDATE detection_alert_transitions SET reason='tampered' WHERE alert_id=?", (alert_id,))
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("alert transition history must be append-only")
    audit_actions = {row[0] for row in connection.execute(
        "SELECT action FROM audit_events WHERE resource_id=?", (alert_id,))}
    assert {"alert.acknowledged", "alert.resolved", "alert.reopened",
            "alert.transition.denied"} <= audit_actions
    connection.close()


def test_finding_lifecycle_requires_reason_and_explicit_reopen(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    finding = client.get("/api/v1/tenants/tenant_default/findings", headers=headers).json()[0]
    finding_id = finding["finding_id"]
    base = f"/api/v1/tenants/tenant_default/findings/{finding_id}"

    assert client.post(base + "/transitions", headers=headers,
                       json={"to_status": "active", "reason": " "}).status_code == 422
    active = client.post(base + "/transitions", headers=headers,
                         json={"to_status": "active", "reason": "analyst review started"})
    assert active.status_code == 200 and active.json()["status"] == "active"
    resolved = client.post(base + "/transitions", headers=headers,
                           json={"to_status": "resolved", "reason": "benign activity"})
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
    assert client.post(base + "/transitions", headers=headers,
                       json={"to_status": "active", "reason": "reopen"}).status_code == 409
    reopened = client.post(base + "/reopen", headers=headers,
                           json={"reason": "new evidence received"})
    assert reopened.status_code == 200 and reopened.json()["status"] == "active"

    history = client.get(base + "/history", headers=headers)
    assert history.status_code == 200
    assert [(row["from_status"], row["to_status"]) for row in history.json()] == [
        (None, "new"), ("new", "active"), ("active", "resolved"), ("resolved", "active")]
    assert history.json()[-1]["actor_id"] == "user_a"
    readonly_headers = {"Authorization": f"Bearer {token('subject-ro')}",
                        "X-Tenant-ID": "tenant_default"}
    assert client.post(base + "/transitions", headers=readonly_headers,
                       json={"to_status": "resolved", "reason": "not allowed"}).status_code == 403
    cross_tenant_headers = {"Authorization": f"Bearer {token('subject-b')}",
                            "X-Tenant-ID": "tenant_b"}
    assert client.get(base, headers=cross_tenant_headers).status_code == 404
    connection = _db(database_path)
    try:
        connection.execute(
            "UPDATE finding_transitions SET reason='tampered' WHERE finding_id=?", (finding_id,))
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("finding transition history must be append-only")
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE resource_type='finding' AND resource_id=?",
        (finding_id,),
    ).fetchone()[0] >= 3
    connection.close()


def test_finding_status_guard_requires_history_and_audit_and_rolls_back(api_env, tmp_path, monkeypatch):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    finding = client.get("/api/v1/tenants/tenant_default/findings", headers=headers).json()[0]
    finding_id = finding["finding_id"]

    connection = _db(database_path)
    try:
        for values in (("active", "2099-01-01T00:00:00Z"),):
            try:
                connection.execute(
                    "UPDATE findings SET status=?,status_changed_at=? "
                    "WHERE tenant_id='tenant_default' AND finding_id=?",
                    (*values, finding_id),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
            else:
                raise AssertionError("status update without history/audit was accepted")

        stamp = "2099-01-01T00:00:00Z"
        connection.execute(
            """INSERT INTO finding_transitions
               (tenant_id,transition_id,finding_id,from_status,to_status,actor_type,actor_id,
                reason,authorization_ref,occurred_at)
               VALUES('tenant_default','ftr_no_audit',?,'new','active','user','user_a',
                      'direct write',NULL,?)""",
            (finding_id, stamp),
        )
        try:
            connection.execute(
                "UPDATE findings SET status='active',status_changed_at=? "
                "WHERE tenant_id='tenant_default' AND finding_id=?",
                (stamp, finding_id),
            )
        except sqlite3.IntegrityError:
            connection.rollback()
        else:
            raise AssertionError("status update with history but no audit was accepted")

        connection.execute(
            """CREATE TRIGGER test_reject_finding_transition
               BEFORE INSERT ON finding_transitions WHEN NEW.from_status IS NOT NULL
               BEGIN SELECT RAISE(ABORT,'injected transition insert failure'); END"""
        )
        connection.commit()
    finally:
        connection.close()

    base = f"/api/v1/tenants/tenant_default/findings/{finding_id}"
    rejected_transition = client.post(
        base + "/transitions", headers=headers,
        json={"to_status": "active", "reason": "analyst review"},
    )
    assert rejected_transition.status_code == 409
    connection = _db(database_path)
    connection.execute("DROP TRIGGER test_reject_finding_transition")
    connection.commit()
    connection.close()

    def fail_audit(*args, **kwargs):
        raise sqlite3.IntegrityError("injected audit insert failure")

    with monkeypatch.context() as patcher:
        patcher.setattr("backend.findings.service.append_event_audit", fail_audit)
        rejected_audit = client.post(
            base + "/transitions", headers=headers,
            json={"to_status": "active", "reason": "analyst review"},
        )
    assert rejected_audit.status_code == 409

    accepted_transition = client.post(
        base + "/transitions", headers=headers,
        json={"to_status": "active", "reason": "analyst review"},
    )
    assert accepted_transition.status_code == 200
    assert accepted_transition.json()["status"] == "active"
    assert accepted_transition.json()["status_changed_at"] == client.get(
        base + "/history", headers=headers
    ).json()[-1]["occurred_at"]

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM finding_transitions WHERE finding_id=?", (finding_id,)
    ).fetchone()[0] == 2  # initial creation plus the one committed transition
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE resource_type='finding' AND "
        "resource_id=? AND action='finding.transitioned'", (finding_id,),
    ).fetchone()[0] == 1
    connection.close()


def test_finding_status_guard_uses_current_grants_and_tenant_scope(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    finding_id = client.get(
        "/api/v1/tenants/tenant_default/findings", headers=headers).json()[0]["finding_id"]

    connection = _db(database_path)
    # The seeded user has an active tenant_admin grant but no legacy role row.
    connection.execute(
        "DELETE FROM membership_roles WHERE tenant_id='tenant_default' AND user_id='user_a'")
    connection.commit()
    connection.close()

    finding_path = f"/api/v1/tenants/tenant_default/findings/{finding_id}"
    for endpoint, payload, target in (
        ("/transitions", {"to_status": "active", "reason": "authorized review"}, "active"),
        ("/transitions", {"to_status": "resolved", "reason": "authorized review"}, "resolved"),
        ("/reopen", {"reason": "authorized reopen"}, "active"),
    ):
        response = client.post(finding_path + endpoint, headers=headers,
                               json=payload)
        assert response.status_code == 200, response.text
        assert response.json()["status"] == target

    connection = _db(database_path)
    # Retain a stale legacy role record, revoke the only current default-tenant
    # grant, then add a live grant for this user in another tenant.
    connection.execute(
        "INSERT INTO membership_roles(tenant_id,user_id,role_id) "
        "VALUES('tenant_default','user_a','role_default_tenant_admin')")
    connection.execute(
        "UPDATE membership_role_grants SET revoked_at='2026-01-01T00:00:00Z',"
        "revoked_by='user_a',revoke_reason='test revocation' WHERE id='grant_a'")
    connection.execute(
        "INSERT INTO tenant_memberships(tenant_id,user_id,status) "
        "VALUES('tenant_b','user_a','active')")
    connection.execute(
        "INSERT INTO membership_role_grants"
        "(id,tenant_id,user_id,role_id,source_kind,source_key) "
        "VALUES('grant_a_tenant_b','tenant_b','user_a','role_b_admin','administrator','test:tenant-b')")
    connection.commit()
    before_status = connection.execute(
        "SELECT status,status_changed_at FROM findings WHERE tenant_id='tenant_default' AND finding_id=?",
        (finding_id,),
    ).fetchone()
    before_transitions = connection.execute(
        "SELECT COUNT(*) FROM finding_transitions WHERE tenant_id='tenant_default' AND finding_id=?",
        (finding_id,),
    ).fetchone()[0]
    before_finding_audits = connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' "
        "AND resource_type='finding' AND resource_id=? AND action IN "
        "('finding.transitioned','finding.reopened')", (finding_id,),
    ).fetchone()[0]
    assert connection.execute(
        "SELECT COUNT(*) FROM membership_role_grants WHERE tenant_id='tenant_b' "
        "AND user_id='user_a' AND revoked_at IS NULL",).fetchone()[0] == 1
    connection.close()

    # Current application authorization rejects the revoked default-tenant
    # grant despite both a stale legacy role and an active grant in tenant_b.
    denied = client.post(finding_path + "/transitions", headers=headers,
                         json={"to_status": "resolved", "reason": "must be denied"})
    assert denied.status_code == 403

    # Exercise the database guard directly with matching transition and audit
    # rows. The outer transaction must roll them back when authorization fails.
    connection = _db(database_path)
    stamp = "2099-01-01T00:00:00Z"
    connection.execute("BEGIN IMMEDIATE")
    connection.execute(
        """INSERT INTO finding_transitions
           (tenant_id,transition_id,finding_id,from_status,to_status,actor_type,actor_id,
            reason,authorization_ref,occurred_at)
           VALUES('tenant_default','ftr_v10_stale_legacy',?,'active','resolved','user',
                  'user_a','forged review','req_v10_stale',?)""", (finding_id, stamp))
    connection.execute(
        """INSERT INTO audit_events
           (tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
            request_id,outcome,reason)
           VALUES('tenant_default','aud_v10_stale_legacy','user','user_a',
                  'finding.transitioned','finding',?,'req_v10_stale','success',
                  'transition_active_to_resolved: forged review')""", (finding_id,))
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "UPDATE findings SET status='resolved',status_changed_at=? "
            "WHERE tenant_id='tenant_default' AND finding_id=?", (stamp, finding_id))
    connection.rollback()

    # Remove the stale legacy row to isolate the cross-tenant grant case.
    connection.execute("DELETE FROM membership_roles WHERE tenant_id='tenant_default' AND user_id='user_a'")
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")
    connection.execute(
        """INSERT INTO finding_transitions
           (tenant_id,transition_id,finding_id,from_status,to_status,actor_type,actor_id,
            reason,authorization_ref,occurred_at)
           VALUES('tenant_default','ftr_v10_cross_tenant',?,'active','resolved','user',
                  'user_a','forged review','req_v10_cross',?)""", (finding_id, stamp))
    connection.execute(
        """INSERT INTO audit_events
           (tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
            request_id,outcome,reason)
           VALUES('tenant_default','aud_v10_cross_tenant','user','user_a',
                  'finding.transitioned','finding',?,'req_v10_cross','success',
                  'transition_active_to_resolved: forged review')""", (finding_id,))
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "UPDATE findings SET status='resolved',status_changed_at=? "
            "WHERE tenant_id='tenant_default' AND finding_id=?", (stamp, finding_id))
    connection.rollback()

    after_status = connection.execute(
        "SELECT status,status_changed_at FROM findings WHERE tenant_id='tenant_default' AND finding_id=?",
        (finding_id,),
    ).fetchone()
    assert tuple(after_status) == tuple(before_status)
    assert connection.execute(
        "SELECT COUNT(*) FROM finding_transitions WHERE tenant_id='tenant_default' AND finding_id=?",
        (finding_id,),
    ).fetchone()[0] == before_transitions
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_default' "
        "AND resource_type='finding' AND resource_id=? AND action IN "
        "('finding.transitioned','finding.reopened')", (finding_id,),
    ).fetchone()[0] == before_finding_audits
    connection.close()


def test_concurrent_finding_and_alert_transitions_have_one_winner(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    alert = client.get("/api/v1/tenants/tenant_default/alerts", headers=headers).json()["alerts"][0]
    finding_id = alert["finding_refs"][0]["finding_id"]

    def transition_finding(status):
        return client.post(
            f"/api/v1/tenants/tenant_default/findings/{finding_id}/transitions",
            headers=headers, json={"to_status": status, "reason": f"concurrent {status}"},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        finding_statuses = list(pool.map(transition_finding, ("active", "active")))
    assert sorted(finding_statuses) == [200, 409]

    def acknowledge(reason):
        return client.post(
            f"/api/v1/tenants/tenant_default/alerts/{alert['alert_id']}/acknowledge",
            headers=headers, json={"reason": reason},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        alert_statuses = list(pool.map(acknowledge, ("first concurrent ack", "second concurrent ack")))
    assert sorted(alert_statuses) == [200, 409]

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM finding_transitions WHERE finding_id=?", (finding_id,)
    ).fetchone()[0] == 2
    assert connection.execute(
        "SELECT COUNT(*) FROM detection_alert_transitions WHERE alert_id=?",
        (alert["alert_id"],),
    ).fetchone()[0] == 2
    connection.close()



def test_finding_alert_workflow_rolls_back_as_a_unit(api_env, tmp_path, monkeypatch):
    client, _, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()

    def fail_link(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled link failure")

    monkeypatch.setattr("backend.findings.service.link_finding_to_alert", fail_link)
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    assert accepted.json()["detection"]["detection_status"] == "skipped_on_error"
    connection = _db(database_path)
    assert connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM finding_transitions").fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM detection_alert_findings").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action IN "
        "('finding.created','finding.alert.linked','detection.alert.created')"
    ).fetchone()[0] == 0
    connection.close()


def test_v8_upgrade_preserves_existing_alert_and_finding_rows(api_env, tmp_path):
    client, _, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    connection = _db(database_path)
    before = (
        connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0],
        connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
    )
    assert before == (1, 1)
    connection.execute("DROP TRIGGER detection_alert_findings_no_update")
    connection.execute("DROP TRIGGER detection_alert_findings_no_delete")
    connection.execute("DROP TABLE detection_alert_findings")
    connection.execute("DELETE FROM schema_migrations WHERE version=8")
    connection.commit()
    assert migrate(connection) == LATEST_SCHEMA_VERSION
    assert (
        connection.execute("SELECT COUNT(*) FROM detection_alerts").fetchone()[0],
        connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
    ) == before
    assert connection.execute(
        "SELECT COUNT(*) FROM detection_alert_findings"
    ).fetchone()[0] == 0
    connection.close()


def test_tenant_isolation_and_unauthorized_alert_access(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    raw_body = _body()
    accepted = client.post(
        "/api/v1/tenants/tenant_default/events", content=raw_body,
        headers=_signed_headers(credential["key_id"], private_key, "tenant_default", raw_body))
    assert accepted.status_code == 202
    tenant_a_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}
    tenant_b_headers = {"Authorization": f"Bearer {token('subject-b')}", "X-Tenant-ID": "tenant_b"}
    read_only_headers = {"Authorization": f"Bearer {token('subject-ro')}", "X-Tenant-ID": "tenant_default"}
    alert_id = _alert_ids(client, tenant_a_headers)[0]

    assert client.get(
        "/api/v1/tenants/tenant_default/alerts", headers=tenant_b_headers).status_code == 404
    assert client.get(
        f"/api/v1/tenants/tenant_default/alerts/{alert_id}", headers=tenant_b_headers).status_code == 404
    assert client.get(
        f"/api/v1/tenants/tenant_default/alerts/{alert_id}/history", headers=tenant_b_headers).status_code == 404
    assert client.post(
        f"/api/v1/tenants/tenant_default/alerts/{alert_id}/acknowledge",
        headers=tenant_b_headers, json={"reason": "cross tenant"}).status_code == 404
    assert client.get(
        "/api/v1/tenants/tenant_default/alerts", headers=read_only_headers).status_code == 403
    assert client.post(
        f"/api/v1/tenants/tenant_default/alerts/{alert_id}/resolve",
        headers=read_only_headers, json={"reason": "no permission"}).status_code == 403

    connection = _db(database_path)
    assert connection.execute(
        "SELECT COUNT(*) FROM detection_alerts WHERE tenant_id='tenant_b'").fetchone()[0] == 0
    assert connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE tenant_id='tenant_b' AND action='authorization.denied'"
    ).fetchone()[0] >= 1
    connection.close()


def test_alert_filters_and_rule_catalog_endpoint(api_env, tmp_path):
    client, token, database_path = api_env
    credential, private_key = _credential(tmp_path)
    path = "/api/v1/tenants/tenant_default/events"
    high = _event_body(idempotency_key="filter-high")
    high_document = json.loads(high)
    high_document["source_payload"]["severity"] = "high"
    high_body = json.dumps(high_document, separators=(",", ":")).encode()
    assert client.post(path, content=high_body, headers=_signed_headers(
        credential["key_id"], private_key, "tenant_default", high_body)).status_code == 202
    user_headers = {"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"}

    assert client.get(
        "/api/v1/tenants/tenant_default/alerts?severity=info", headers=user_headers).json()["count"] == 1
    assert client.get(
        "/api/v1/tenants/tenant_default/alerts?severity=high", headers=user_headers).json()["count"] == 1
    assert client.get(
        f"/api/v1/tenants/tenant_default/alerts?rule_id={AUTH_RULE}", headers=user_headers).json()["count"] == 1
    assert client.get(
        "/api/v1/tenants/tenant_default/alerts?rule_id=drl_sentinel_generic_severity_high",
        headers=user_headers).json()["count"] == 1
    assert client.get(
        "/api/v1/tenants/tenant_default/alerts?status=acknowledged", headers=user_headers).json()["count"] == 0
    long_filter = "x" * 65
    assert client.get(
        f"/api/v1/tenants/tenant_default/alerts?severity={long_filter}", headers=user_headers).status_code == 422
    assert client.get(
        "/api/v1/tenants/tenant_default/alerts?limit=0", headers=user_headers).status_code == 422

    catalog = client.get("/api/v1/tenants/tenant_default/detection-rules", headers=user_headers)
    assert catalog.status_code == 200
    rules = catalog.json()["rules"]
    from backend.detections.rules import all_rules
    assert {rule["rule_id"] for rule in rules} == {rule.rule_id for rule in all_rules()}
    assert all(rule["description"] and rule["rationale"] for rule in rules)

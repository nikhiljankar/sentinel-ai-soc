import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

from test_api_security import auth
from test_event_ingestion import _body, _credential, _db, _signed_headers

from backend.cases import service


def test_investigation_draft_permissions_tenant_scope_and_history(api_env):
    client, token, database_path = api_env
    route = "/api/v1/tenants/tenant_default/cases"
    analyst = {**auth(token("subject-a")), "X-Request-ID": "draft-case"}
    peer = auth(token("subject-b"), tenant="tenant_b")
    readonly = auth(token("subject-ro"))
    payload = {"title": "Inspect authentication activity"}

    assert client.post(route, headers=readonly, json=payload).status_code == 403
    assert client.post(route, headers=analyst, json={"title": "  "}).status_code == 422
    assert client.post(route, headers=analyst, json={**payload, "case_type": "incident"}).status_code == 422
    created = client.post(route, headers=analyst, json=payload)
    assert created.status_code == 201, created.text
    draft = created.json()
    assert (draft["case_type"], draft["status"], draft["created_by"]) == ("investigation", "draft", "user_a")
    case_id = draft["case_id"]
    assert client.get(f"{route}/{case_id}", headers=analyst).json() == draft
    assert client.get(f"{route}/{case_id}", headers=readonly).status_code == 403
    peer_route = route.replace("/tenant_default/", "/tenant_b/")
    invisible_case = client.get(f"{peer_route}/{case_id}", headers=peer)
    missing_case = client.get(f"{peer_route}/cas_missing", headers=peer)
    assert invisible_case.status_code == missing_case.status_code == 404
    assert invisible_case.json() == missing_case.json()
    assert client.request("DELETE", f"{route}/{case_id}", headers=analyst).status_code == 405
    with closing(_db(database_path)) as connection:
        rows = connection.execute(
            "SELECT action, actor_id, outcome FROM audit_events WHERE request_id='draft-case'"
        ).fetchall()
        assert {tuple(row) for row in rows} == {
            ("case.draft.created", "user_a", "success"),
            ("case.draft.read", "user_a", "success"),
        }


def test_investigation_creation_rolls_back_if_audit_fails(api_env, monkeypatch):
    client, token, database_path = api_env

    def fail_audit(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled case audit failure")

    monkeypatch.setattr(service, "append_event_audit", fail_audit)
    result = client.post("/api/v1/tenants/tenant_default/cases",
                         headers=auth(token("subject-a")), json={"title": "Roll back this draft"})
    assert result.status_code == 503
    with closing(_db(database_path)) as connection:
        assert connection.execute("SELECT count(*) FROM investigation_cases").fetchone()[0] == 0


def test_case_alert_link_preserves_tenant_scope_and_alert_read_permissions(api_env, tmp_path):
    client, token, database_path = api_env
    analyst = auth(token("subject-a"))
    evidence = _body()
    for tenant in ("tenant_default", "tenant_b"):
        collector, signing_key = _credential(tmp_path, tenant_id=tenant)
        response = client.post(
            f"/api/v1/tenants/{tenant}/events", content=evidence,
            headers=_signed_headers(collector["key_id"], signing_key, tenant, evidence),
        )
        assert response.status_code == 202, response.text
    with closing(_db(database_path)) as connection:
        alerts = dict(connection.execute("SELECT tenant_id,alert_id FROM detection_alerts"))
        for permission in ("cases:read", "cases:link"):
            connection.execute(
                "INSERT INTO role_permissions(role_id,permission_code) VALUES('role_default_read_only',?)",
                (permission,),
            )
        connection.commit()
    root = "/api/v1/tenants/tenant_default/cases"
    draft = client.post(root, headers=analyst, json={"title": "Trace alert to findings"})
    assert draft.status_code == 201
    case_id = draft.json()["case_id"]
    links = f"{root}/{case_id}/alerts"
    own_alert, peer_alert = alerts["tenant_default"], alerts["tenant_b"]
    reason = {"reason": "This alert initiated the investigation"}
    denied = client.request("PUT", f"{links}/{peer_alert}", headers=analyst, json=reason)
    absent = client.request("PUT", f"{links}/alr_missing", headers=analyst, json=reason)
    assert denied.status_code == absent.status_code == 404
    assert denied.json() == absent.json()

    case_reader = auth(token("subject-ro"))
    assert client.get(f"{root}/{case_id}", headers=case_reader).status_code == 200
    assert client.get(links, headers=case_reader).status_code == 403
    assert client.request("PUT", f"{links}/{own_alert}", headers=case_reader, json=reason).status_code == 403
    first = client.request("PUT", f"{links}/{own_alert}", headers=analyst, json=reason)
    assert first.status_code == 200, first.text
    assert first.json()["alert_id"] == own_alert
    retry = client.request("PUT", f"{links}/{own_alert}", headers=analyst, json=reason)
    assert retry.status_code == 200 and retry.json() == first.json()
    assert client.get(links, headers=analyst).json() == [first.json()]
    assert client.get(f"{links}?offset=1", headers=analyst).json() == []
    with closing(_db(database_path)) as connection:
        assert connection.execute(
            "SELECT count(*) FROM audit_events WHERE action='case.alert.linked' AND resource_id=?",
            (case_id,),
        ).fetchone()[0] == 1


def test_case_disposition_preserves_history_and_rejects_stale_or_unauthorized_writes(api_env, monkeypatch):
    client, token, database_path = api_env
    analyst = auth(token("subject-a"))
    root = "/api/v1/tenants/tenant_default/cases"
    draft = client.post(root, headers=analyst, json={"title": "Review authentication alert"}).json()
    case_url = f"{root}/{draft['case_id']}"
    transitions = f"{case_url}/transitions"

    def change(status, revision, reason):
        return client.post(transitions, headers=analyst,
                           json={"status": status, "revision": revision, "reason": reason})

    open_request = {"status": "open", "revision": 1, "reason": "Begin analyst review"}
    with closing(_db(database_path)) as connection:
        connection.execute(
            "INSERT INTO role_permissions(role_id,permission_code) VALUES('role_default_read_only','cases:read')"
        )
        connection.commit()
    assert client.post(transitions, json=open_request, headers=auth(token("subject-ro"))).status_code == 403
    assert client.post(
        transitions.replace("/tenant_default/", "/tenant_b/"), json=open_request,
        headers=auth(token("subject-b"), tenant="tenant_b"),
    ).status_code == 404
    assert change("closed", 1, "Skip triage").status_code == 409
    assert change("incident", 1, "Escalate").status_code == 422
    assert change("open", 1, "  ").status_code == 422

    def fail_audit(*args, **kwargs):
        raise sqlite3.IntegrityError("controlled disposition audit failure")

    with monkeypatch.context() as patch:
        patch.setattr(service, "append_event_audit", fail_audit)
        assert change("open", 1, "Begin analyst review").status_code == 503
    assert client.get(case_url, headers=analyst).json() == draft

    with ThreadPoolExecutor(max_workers=2) as pool:
        writes = list(pool.map(lambda _: change(**open_request), range(2)))
    assert sorted(write.status_code for write in writes) == [200, 409]
    assert change("closed", 2, "Activity matched authorized maintenance").json()["revision"] == 3
    reopened = change("open", 3, "Review new evidence")
    assert reopened.status_code == 200, reopened.text
    assert reopened.json()["revision"] == 4
    assert client.get(case_url, headers=analyst).json() == reopened.json()
    assert change("cancelled", 4, "Duplicate investigation").status_code == 200
    assert change("open", 5, "Try to reopen a cancelled case").status_code == 409
    with closing(_db(database_path)) as connection:
        history = connection.execute(
            """SELECT actor_id, occurred_at, reason FROM audit_events
               WHERE action='case.transitioned' AND resource_id=? ORDER BY reason""",
            (draft["case_id"],),
        ).fetchall()
    assert len(history) == 4
    assert all(actor == "user_a" and occurred_at for actor, occurred_at, _ in history)
    assert {row[2] for row in history} == {
        "draft -> open (revision 2): Begin analyst review",
        "open -> closed (revision 3): Activity matched authorized maintenance",
        "closed -> open (revision 4): Review new evidence",
        "open -> cancelled (revision 5): Duplicate investigation",
    }

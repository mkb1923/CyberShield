"""V10 workbench (entity graph, handover, post-incident review), evidence file
store, approval governance (separation of duties, expiry, inbox), playbook
versions and the compliance workspace."""

# ruff: noqa: F811
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256

import sqlalchemy as sa

from tests.test_access import client, login, m, pw, send_lines, ssh  # noqa: F401


def incident(cl, ip="192.0.2.140", account="ada"):
    send_lines(cl, ssh("00:00", 12, ip=ip, account=account))
    return cl.get("/api/incidents").json()["items"][0]["id"]


def add(cl, name, role):
    r = cl.post("/api/users", json=dict(name=name, password=pw, role=role))
    assert r.is_success, r.text


def as_user(name):
    from fastapi.testclient import TestClient

    from tests.test_access import headers

    other = TestClient(m.app, headers=headers)
    login(other, name)
    return other


def test_entity_graph_uses_only_stored_evidence(client):
    from app.schema_v4 import links

    login(client)
    iid = incident(client)
    g = client.get(f"/api/incidents/{iid}/graph").json()
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"alert", "ip", "account"} <= kinds
    values = {(n["kind"], n["value"]) for n in g["nodes"]}
    assert ("ip", "192.0.2.140") in values and ("account", "ada") in values
    with m.db.connect() as c:
        stored = set(c.scalars(sa.select(links.c.raw_id)))
    for edge in g["edges"]:
        assert edge["event_count"] >= 1 and set(edge["evidence"]) <= stored
    pair = next(
        x
        for x in g["edges"]
        if {x["source"], x["target"]} == {"account:ada", "ip:192.0.2.140"}
    )
    # ssh(..., 12) is one "message repeated 12 times" line: one stored event.
    assert pair["relation"] == "same_event" and pair["event_count"] == 1
    assert client.get("/api/incidents/999999/graph").status_code == 404


def test_handover_summary_json_and_markdown(client):
    login(client)
    iid = incident(client)
    client.post(f"/api/incidents/{iid}/tasks", json=dict(title="Parolayı sıfırla"))
    h = client.get(f"/api/incidents/{iid}/handover").json()
    assert h["incident"] == iid and h["alerts"] >= 1
    assert [t["title"] for t in h["open_tasks"]] == ["Parolayı sıfırla"]
    assert any(x["value"] == "192.0.2.140" for x in h["top_entities"])
    md = client.get(f"/api/incidents/{iid}/handover?format=md")
    assert md.headers["content-type"].startswith("text/markdown")
    assert (
        "Parolayı sıfırla" in md.text
        and "attachment" in md.headers["content-disposition"]
    )


def test_post_incident_review_lifecycle(client):
    login(client)
    iid = incident(client)
    body = dict(
        summary="Kaba kuvvet", root_cause="Zayıf parola", actions=["MFA zorunlu"]
    )
    assert client.put(f"/api/incidents/{iid}/review", json=body).status_code == 200
    final = dict(body, status="final")
    assert client.put(f"/api/incidents/{iid}/review", json=final).status_code == 409
    due = client.get("/api/reviews/due").json()["items"]
    assert not any(x["kind"] == "post_incident_review" and x["ref"] == iid for x in due)
    r = client.patch(
        f"/api/incidents/{iid}",
        json=dict(
            status="resolved", resolution="Parola değiştirildi", verdict="true_positive"
        ),
    )
    assert r.is_success, r.text
    due = client.get("/api/reviews/due").json()["items"]
    assert any(x["kind"] == "post_incident_review" and x["ref"] == iid for x in due)
    assert client.put(f"/api/incidents/{iid}/review", json=final).status_code == 200
    assert client.put(f"/api/incidents/{iid}/review", json=body).status_code == 409
    got = client.get(f"/api/incidents/{iid}/review").json()["review"]
    assert got["status"] == "final" and got["actions"] == ["MFA zorunlu"]
    due = client.get("/api/reviews/due").json()["items"]
    assert not any(x["kind"] == "post_incident_review" and x["ref"] == iid for x in due)


def test_evidence_files_hash_manifest_access_and_integrity(client):
    from app.governance import files

    login(client)
    iid = incident(client)
    data = b"<script>alert(1)</script>\x00binary"
    url = f"/api/incidents/{iid}/evidence/files?name=capture.pcap&category=network"
    r = client.post(url, content=data, headers={"content-type": "text/html"})
    assert r.status_code == 201, r.text
    fid = r.json()["id"]
    assert r.json()["sha256"] == sha256(data).hexdigest()
    one = client.get(f"/api/incidents/{iid}/evidence/manifest").json()
    two = client.get(f"/api/incidents/{iid}/evidence/manifest").json()
    assert one["manifest_sha256"] == two["manifest_sha256"]
    assert one["files"][0]["sha256"] == sha256(data).hexdigest()
    assert "content" not in one["files"][0]
    got = client.get(f"/api/evidence/{fid}")
    assert got.content == data
    # Never rendered: forced download, opaque type, sandboxed.
    assert got.headers["content-type"] == "application/octet-stream"
    assert got.headers["content-disposition"].startswith("attachment")
    assert got.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in got.headers["content-security-policy"]
    log = client.get(f"/api/evidence/{fid}/access").json()
    assert log[0]["actor"] == "root" and log[0]["action"] == "download"
    # Validation.
    bad = f"/api/incidents/{iid}/evidence/files?name=../etc/passwd"
    assert client.post(bad, content=b"x").status_code == 422
    big = f"/api/incidents/{iid}/evidence/files?name=big.bin"
    assert client.post(big, content=b"x" * (5 * 1024 * 1024 + 1)).status_code == 413
    assert client.post(big + "&category=exe", content=b"x").status_code == 422
    # Tampering with stored content is detected on download.
    with m.db.begin() as c:
        c.execute(files.update().where(files.c.id == fid).values(content=b"changed"))
    assert client.get(f"/api/evidence/{fid}").status_code == 409
    # Soft delete keeps the manifest entry.
    assert client.delete(f"/api/evidence/{fid}").is_success
    assert client.get(f"/api/evidence/{fid}").status_code == 404
    after = client.get(f"/api/incidents/{iid}/evidence/manifest").json()
    assert (
        after["files"][0]["removed_at"]
        and after["manifest_sha256"] != one["manifest_sha256"]
    )


def test_viewer_cannot_download_or_upload_evidence(client):
    login(client)
    iid = incident(client)
    fid = client.post(
        f"/api/incidents/{iid}/evidence/files?name=a.txt", content=b"abc"
    ).json()["id"]
    add(client, "vera", "Viewer")
    viewer = as_user("vera")
    assert viewer.get(f"/api/incidents/{iid}/evidence/manifest").is_success
    assert viewer.get(f"/api/evidence/{fid}").status_code == 403
    up = viewer.post(f"/api/incidents/{iid}/evidence/files?name=b.txt", content=b"x")
    assert up.status_code == 403
    assert viewer.get("/api/approvals").status_code == 403


def run_needing_approval(cl, iid):
    pb = next(
        p
        for p in cl.get("/api/playbooks").json()
        if p["name"] == "Kaba kuvvet incelemesi"
    )
    cl.patch(f"/api/incidents/{iid}", json=dict(severity="Kritik"))
    run = cl.post(
        f"/api/playbooks/{pb['id']}/run", json=dict(incident=iid, dry_run=True)
    ).json()
    assert run["status"] == "waiting_approval", run
    return run["id"]


def test_separation_of_duties_and_inbox(client):
    login(client)
    iid = incident(client)
    add(client, "selin", "Admin")
    assert client.put(
        "/api/governance",
        json=dict(separation_of_duties=True, approval_hours=24, review_days=90),
    ).is_success
    rid = run_needing_approval(client, iid)
    inbox = client.get("/api/approvals").json()["items"]
    mine = next(x for x in inbox if x["kind"] == "playbook" and x["id"] == rid)
    assert mine["requested_by"] == "root" and mine["can_approve"] is False
    assert mine["expires_at"] and not mine["expired"]
    r = client.post(f"/api/playbooks/runs/{rid}/approve")
    assert r.status_code == 403 and "ayrılığı" in r.json()["detail"]
    other = as_user("selin")
    entry = next(
        x for x in other.get("/api/approvals").json()["items"] if x["id"] == rid
    )
    assert entry["can_approve"] is True
    assert (
        other.post(f"/api/playbooks/runs/{rid}/approve").json()["status"] == "completed"
    )


def test_approval_expiry_fails_run_and_retry_waits_again(client):
    from app.schema_v9 import playbook_runs

    login(client)
    iid = incident(client)
    rid = run_needing_approval(client, iid)
    old = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    with m.db.begin() as c:
        log = c.scalar(sa.select(playbook_runs.c.log).where(playbook_runs.c.id == rid))
        log = [dict(x, at=old) if x.get("result") == "waiting" else x for x in log]
        c.execute(
            playbook_runs.update().where(playbook_runs.c.id == rid).values(log=log)
        )
    r = client.post(f"/api/playbooks/runs/{rid}/approve")
    assert r.status_code == 409 and "süresi" in r.json()["detail"]
    with m.db.connect() as c:
        run = c.execute(
            sa.select(playbook_runs).where(playbook_runs.c.id == rid)
        ).first()
    assert run.status == "failed" and run.log[-1]["result"] == "expired"
    assert (
        client.post(f"/api/playbooks/runs/{rid}/retry").json()["status"]
        == "waiting_approval"
    )
    assert (
        client.post(f"/api/playbooks/runs/{rid}/approve").json()["status"]
        == "completed"
    )


def test_playbook_versions_increment(client):
    login(client)
    pb = client.get("/api/playbooks").json()[0]
    body = {k: pb[k] for k in ("name", "description", "trigger", "steps", "enabled")}
    before = client.get(f"/api/playbooks/{pb['id']}/versions").json()
    assert client.post("/api/playbooks", json=body).is_success
    assert client.post("/api/playbooks", json=dict(body, enabled=False)).is_success
    after = client.get(f"/api/playbooks/{pb['id']}/versions").json()
    assert len(after) == len(before) + 2
    assert (
        after[0]["version"] == after[1]["version"] + 1 and after[0]["enabled"] is False
    )
    assert after[0]["saved_by"] == "root"


def test_compliance_workspace_records_tasks_and_export(client):
    login(client)
    past = str(date.today() - timedelta(days=1))
    rec = dict(
        owner="CISO",
        status="in_progress",
        review_due=past,
        notes="Yıllık gözden geçirme",
        evidence=["docs/SECURITY.md"],
    )
    assert client.put("/api/compliance/controls/access", json=rec).is_success
    assert client.put("/api/compliance/controls/nope", json=rec).status_code == 404
    tid = client.post(
        "/api/compliance/controls/access/tasks",
        json=dict(title='=HYPERLINK("x")', owner="BT", due=past),
    ).json()["id"]
    ws = client.get("/api/compliance/workspace").json()
    ctl = next(x for x in ws["controls"] if x["id"] == "access")
    assert ctl["record"]["owner"] == "CISO" and ctl["review_overdue"]
    assert ctl["tasks"][0]["overdue"] and "sertifika" in ws["disclaimer"]
    due = client.get("/api/reviews/due").json()["items"]
    assert {"compliance_review", "remediation_task"} <= {
        x["kind"] for x in due if x.get("overdue")
    }
    rec["notes"] = "=1+1"
    client.put("/api/compliance/controls/access", json=rec)
    csv_text = client.get("/api/compliance/export?format=csv").text
    assert csv_text.startswith("# ") and "'=1+1" in csv_text
    md = client.get("/api/compliance/export?format=md").text
    assert "| " in md and "sertifika" in md
    assert client.patch(
        f"/api/compliance/tasks/{tid}", json=dict(state="done")
    ).is_success
    ws = client.get("/api/compliance/workspace").json()
    ctl = next(x for x in ws["controls"] if x["id"] == "access")
    assert ctl["tasks"][0]["state"] == "done" and not ctl["tasks"][0]["overdue"]
    add(client, "ali", "Analyst")
    assert (
        as_user("ali").put("/api/compliance/controls/access", json=rec).status_code
        == 403
    )


def test_audit_verification_history_needs_postgres(client):
    login(client)
    assert client.post("/api/audit/verifications").status_code == 501
    h = client.get("/api/audit/verifications").json()
    assert h["items"] == [] and h["warnings"] and "tam koruma" in h["limitation"]

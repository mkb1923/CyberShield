import { ui } from "./i18n";
/* V10 screens: investigation workbench, approval inbox, governance, evidence
   files, compliance workspace, correlation settings, connectors and audit
   verification history. All texts come from t() keys (TR/EN). */
import { FormEvent, useMemo, useState } from "react";
import { call, download, short, upload, useResource } from "./api";
import { t } from "./t";
import { Empty, Failure, Loading, Panel, Stat } from "./ui";

type Msg = { ok?: string; err?: string };
const message = (e: unknown) => (e instanceof Error ? e.message : t("common.error"));

function Note({ m }: { m: Msg }) {
  if (m.err) return <p role="alert" className="bad">{m.err}</p>;
  if (m.ok) return <p role="status">{m.ok}</p>;
  return null;
}

/* ---------- Entity graph ---------- */
type GNode = { id: string; kind: string; value: string; event_count: number; rule?: string; first: string; last: string };
type GEdge = { source: string; target: string; event_count: number; evidence: number[]; relation: string };
type Graph = { observed?: { raw_id: number; at: string; action: string; outcome: string; host: string; account: string; src_ip: string; detections: {alert_id: number; rule: string}[] }[]; observed_truncated?: boolean; nodes: GNode[]; edges: GEdge[]; events_considered: number; truncated: boolean; basis: string };
const KINDS = ["alert", "account", "ip", "host"] as const;

function layout(nodes: GNode[], w: number, h: number) {
  const pos: Record<string, [number, number]> = {};
  const rings: Record<string, number> = { alert: 0.18, account: 0.42, ip: 0.42, host: 0.42 };
  const groups = KINDS.map((k) => nodes.filter((n) => n.kind === k));
  const outer = groups.slice(1).flat();
  const inner = groups[0].length > 1 ? rings.alert : 0;
  groups[0].forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(1, groups[0].length);
    pos[n.id] = [w / 2 + Math.cos(a) * w * inner, h / 2 + Math.sin(a) * h * inner];
  });
  outer.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(1, outer.length) + 0.3;
    pos[n.id] = [w / 2 + Math.cos(a) * w * rings[n.kind], h / 2 + Math.sin(a) * h * rings[n.kind]];
  });
  return pos;
}

export function EntityGraph({ id }: { id: number }) {
  const { data, error, reload } = useResource<Graph>(`incidents/${id}/graph`, [id], false);
  const [pick, setPick] = useState<string>();
  const nodes = useMemo(() => (data ? data.nodes.slice(0, 60) : []), [data]);
  const pos = useMemo(() => layout(nodes, 640, 360), [nodes]);
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  if (!data.nodes.length) return <Empty>{t("wb.graph.empty")}</Empty>;
  const edges = data.edges.filter((e) => pos[e.source] && pos[e.target]);
  const chosen = pick ? data.nodes.find((n) => n.id === pick) : undefined;
  const linked = pick ? edges.filter((e) => e.source === pick || e.target === pick) : [];
  return (
    <div className="graph" data-no-translate>
      {!!data.observed?.length && <details>
        <summary>{ui("corr.observed")} ({data.observed.length}{data.observed_truncated ? "+" : ""})</summary>
        <ol className="observations">{data.observed.map(x => <li key={x.raw_id}>
          <time dateTime={x.at}>{x.at}</time> · #{x.raw_id} <b>{[x.action, x.outcome].filter(Boolean).join(" · ")}</b>
          <div>{[x.account, x.host, x.src_ip].filter(Boolean).join(" · ")}</div>
          <small>{x.detections.map(d => "#" + d.alert_id + " " + d.rule).join(" · ")}</small>
        </li>)}</ol>
      </details>}
      <svg viewBox="0 0 640 360" role="img" aria-label={t("wb.graph.title")}>
        {edges.map((e) => (
          <line
            key={e.source + e.target}
            x1={pos[e.source][0]}
            y1={pos[e.source][1]}
            x2={pos[e.target][0]}
            y2={pos[e.target][1]}
            className={"edge " + e.relation + (pick && (e.source === pick || e.target === pick) ? " on" : "")}
            strokeWidth={Math.min(6, 1 + Math.log2(e.event_count))}
          />
        ))}
        {nodes.map((n) => (
          <g key={n.id} transform={`translate(${pos[n.id][0]},${pos[n.id][1]})`} className={"node " + n.kind + (pick === n.id ? " on" : "")} onClick={() => setPick(pick === n.id ? undefined : n.id)} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setPick(n.id)}>
            <circle r={n.kind === "alert" ? 9 : 7} />
            <text y={-12} textAnchor="middle">{n.kind === "alert" ? "#" + n.value : n.value.slice(0, 22)}</text>
          </g>
        ))}
      </svg>
      <p className="legend">
        {KINDS.map((k) => <span key={k} className={"lg " + k}>{t(("wb.kind." + k) as "wb.kind.ip")}</span>)}
      </p>
      <small>{t("wb.graph.basis")} · {t("wb.graph.events", { n: data.events_considered })}{data.truncated ? " · " + t("wb.graph.truncated") : ""}{data.nodes.length > 60 ? " · " + t("wb.graph.first", { n: 60 }) : ""}</small>
      {chosen && (
        <div className="pick">
          <b>{t(("wb.kind." + chosen.kind) as "wb.kind.ip")}: {chosen.value}</b> {chosen.rule && <span className="muted">{chosen.rule}</span>}
          <p>{t("wb.graph.node", { n: chosen.event_count, a: short(chosen.first), b: short(chosen.last) })}</p>
          <ul>
            {linked.slice(0, 12).map((e) => {
              const other = e.source === chosen.id ? e.target : e.source;
              return <li key={other}><span className="mono">{other}</span> · {t("wb.graph.edge", { n: e.event_count })} · <span className="mono">{e.evidence.slice(0, 5).map((x) => "#" + x).join(" ")}</span></li>;
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

/* ---------- Handover, review, evidence files ---------- */
type Handover = { alerts: number; evidence_events: number; pending_approvals: number; open_tasks: { id: number; title: string }[]; top_entities: { kind: string; value: string; events: number }[]; markdown: string };
type Review = { status: "draft" | "final"; summary: string; root_cause: string; detection_gap: string; went_well: string; improvements: string; actions: string[]; author: string; updated_at: string };
type EvFile = { id: number; name: string; category: string; size: number; sha256: string; added_by: string; added_at: string; removed_at: string | null; description: string | null };
const CATEGORIES = ["log", "network", "endpoint", "identity", "email", "malware_sample", "document", "screenshot", "other"];

function HandoverPanel({ id }: { id: number }) {
  const { data, error, reload } = useResource<Handover>(`incidents/${id}/handover`, [id], false);
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <>
      <div className="stats inner">
        <Stat label={t("wb.ho.alerts")} value={data.alerts} />
        <Stat label={t("wb.ho.events")} value={data.evidence_events} />
        <Stat label={t("wb.ho.tasks")} value={data.open_tasks.length} />
        <Stat label={t("wb.ho.approvals")} value={data.pending_approvals} tone={data.pending_approvals ? "warn" : undefined} />
      </div>
      <pre className="handover">{data.markdown}</pre>
      <div className="row">
        <button className="ghost" onClick={reload}>{t("common.refresh")}</button>
        <button className="ghost" onClick={() => void download(`incidents/${id}/handover?format=md`, `handover-${id}.md`).catch((e) => setM({ err: message(e) }))}>{t("wb.ho.download")}</button>
        <button className="ghost" onClick={() => void navigator.clipboard.writeText(data.markdown).then(() => setM({ ok: t("wb.ho.copied") }), (e) => setM({ err: message(e) }))}>{t("wb.ho.copy")}</button>
      </div>
      <Note m={m} />
    </>
  );
}

function ReviewPanel({ id, canEdit }: { id: number; canEdit: boolean }) {
  const { data, error, reload } = useResource<{ review: Review | null }>(`incidents/${id}/review`, [id], false);
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  const r = data.review;
  const locked = r?.status === "final" || !canEdit;
  const fields = ["summary", "root_cause", "detection_gap", "went_well", "improvements"] as const;
  async function save(e: FormEvent<HTMLFormElement>, status: "draft" | "final") {
    e.preventDefault();
    const f = new FormData(e.currentTarget.form || (e.currentTarget as unknown as HTMLFormElement));
    const body: Record<string, unknown> = { status };
    fields.forEach((k) => (body[k] = String(f.get(k) || "")));
    body.actions = String(f.get("actions") || "").split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 30);
    try {
      await call(`incidents/${id}/review`, "PUT", body);
      setM({ ok: status === "final" ? t("wb.rv.finalized") : t("wb.rv.saved") });
      reload();
    } catch (err) {
      setM({ err: message(err) });
    }
  }
  return (
    <form onSubmit={(e) => void save(e, "draft")} className="review">
      {r && <small>{t("wb.rv.meta", { s: t(r.status === "final" ? "wb.rv.final" : "wb.rv.draft"), a: r.author, d: short(r.updated_at) })}</small>}
      {fields.map((k) => (
        <label key={k}>
          {t(("wb.rv." + k) as "wb.rv.summary")}
          <textarea name={k} maxLength={4000} defaultValue={r?.[k] || ""} disabled={locked} rows={2} />
        </label>
      ))}
      <label>
        {t("wb.rv.actions")}
        <textarea name="actions" defaultValue={(r?.actions || []).join("\n")} disabled={locked} rows={3} />
      </label>
      {!locked && (
        <div className="row">
          <button className="primary">{t("wb.rv.saveDraft")}</button>
          <button type="button" className="ghost" onClick={(e) => void save(e as unknown as FormEvent<HTMLFormElement>, "final")}>{t("wb.rv.finalize")}</button>
        </div>
      )}
      <small>{t("wb.rv.hint")}</small>
      <Note m={m} />
    </form>
  );
}

function EvidenceFiles({ id, role }: { id: number; role: string }) {
  const { data, error, reload } = useResource<{ files: EvFile[]; manifest_sha256: string; note: string }>(`incidents/${id}/evidence/manifest`, [id], false);
  const [m, setM] = useState<Msg>({});
  const [busy, setBusy] = useState(false);
  const analyst = role !== "Viewer";
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const file = f.get("file");
    if (!(file instanceof File) || !file.size) return setM({ err: t("wb.ev.pick") });
    setBusy(true);
    try {
      const safe = file.name.replace(/[^\w .()@+-]/g, "_").replace(/^\.+/, "").slice(0, 200) || "evidence.bin";
      const q = new URLSearchParams({ name: safe, category: String(f.get("category")), description: String(f.get("description") || "") });
      const out = await upload<{ sha256: string }>(`incidents/${id}/evidence/files?${q}`, file);
      setM({ ok: t("wb.ev.stored", { h: out.sha256.slice(0, 16) }) });
      form.reset();
      reload();
    } catch (err) {
      setM({ err: message(err) });
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {analyst && (
        <form className="inline" onSubmit={(e) => void send(e)}>
          <input type="file" name="file" aria-label={t("wb.ev.file")} />
          <select name="category" aria-label={t("wb.ev.category")}>{CATEGORIES.map((c) => <option key={c} value={c}>{t(("wb.cat." + c) as "wb.cat.log")}</option>)}</select>
          <input name="description" maxLength={500} placeholder={t("wb.ev.desc")} aria-label={t("wb.ev.desc")} />
          <button className="primary" disabled={busy}>{t("wb.ev.upload")}</button>
        </form>
      )}
      {!data.files.length ? (
        <Empty>{t("wb.ev.none")}</Empty>
      ) : (
        <div className="tablewrap">
          <table>
            <thead><tr><th>{t("wb.ev.name")}</th><th>{t("wb.ev.category")}</th><th>{t("wb.ev.size")}</th><th>{ui("SHA-256")}</th><th>{t("wb.ev.added")}</th><th /></tr></thead>
            <tbody>
              {data.files.map((x) => (
                <tr key={x.id} className={x.removed_at ? "removed" : ""}>
                  <td>{x.name}{x.description && <small className="muted"> · {x.description}</small>}</td>
                  <td>{t(("wb.cat." + x.category) as "wb.cat.log")}</td>
                  <td>{(x.size / 1024).toFixed(1)} {ui("KiB")}</td>
                  <td className="mono" title={x.sha256}>{x.sha256.slice(0, 16)}…</td>
                  <td>{x.added_by} · {short(x.added_at)}</td>
                  <td>
                    {x.removed_at ? t("wb.ev.removed") : (
                      <>
                        {analyst && <button className="ghost small" onClick={() => void download(`evidence/${x.id}`, `evidence-${x.id}-${x.name}`).then(reload, (e) => setM({ err: message(e) }))}>{t("wb.ev.download")}</button>}
                        {role === "Admin" && <button className="ghost small danger" onClick={() => void call(`evidence/${x.id}`, "DELETE").then(reload, (e) => setM({ err: message(e) }))}>{t("wb.ev.remove")}</button>}
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <small>{t("wb.ev.manifest")}: <span className="mono">{data.manifest_sha256}</span> · {t("wb.ev.note")}</small>
      <Note m={m} />
    </>
  );
}

export function IncidentWorkbench({ id, role }: { id: number; role: string }) {
  const [tab, setTab] = useState<"graph" | "handover" | "review" | "files">("graph");
  return (
    <div data-no-translate>
      <Panel title={t("wb.title")} tip={t("wb.tip")}>
        <div className="tabs" role="tablist">
          {(["graph", "handover", "review", "files"] as const).map((k) => (
            <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : "ghost"} onClick={() => setTab(k)}>{t(("wb.tab." + k) as "wb.tab.graph")}</button>
          ))}
        </div>
        {tab === "graph" ? <EntityGraph id={id} /> : tab === "handover" ? <HandoverPanel id={id} /> : tab === "review" ? <ReviewPanel id={id} canEdit={role !== "Viewer"} /> : <EvidenceFiles id={id} role={role} />}
      </Panel>
    </div>
  );
}

/* ---------- Approval inbox, reviews due, governance ---------- */
type Approval = { kind: "playbook" | "response"; id: number; title: string; incident: number | null; target?: string; requested_by: string; requested_at: string | null; expires_at: string | null; expired: boolean; can_approve: boolean };
type Due = { kind: string; ref: number | string; title?: string; owner?: string; due?: string; overdue: boolean };

export function ApprovalInbox() {
  const { data, error, reload } = useResource<{ items: Approval[]; governance: { separation_of_duties: boolean; approval_hours: number } }>("approvals");
  const due = useResource<{ items: Due[] }>("reviews/due");
  const [m, setM] = useState<Msg>({});
  async function act(a: Approval, verb: "approve" | "reject") {
    const path = a.kind === "playbook" ? `playbooks/runs/${a.id}/${verb === "approve" ? "approve" : "cancel"}` : `response/actions/${a.id}/${verb}`;
    try {
      await call(path, "POST", a.kind === "response" && verb === "reject" ? { reason: t("ap.rejectReason") } : undefined);
      setM({ ok: t("ap.done") });
    } catch (e) {
      setM({ err: message(e) });
    }
    reload();
  }
  return (
    <div data-no-translate>
      <Panel title={t("ap.title")} tip={t("ap.tip")} actions={<button className="ghost" onClick={reload}>{t("common.refresh")}</button>}>
        {error ? <Failure error={error} retry={reload} /> : !data ? <Loading /> : !data.items.length ? <Empty>{t("ap.none")}</Empty> : (
          <ul className="inbox">
            {data.items.map((a) => (
              <li key={a.kind + a.id} className={a.expired ? "expired" : ""}>
                <b>{t(a.kind === "playbook" ? "ap.playbook" : "ap.response")}</b> · {a.kind === "response" ? ui(a.title) : a.title}{a.target ? " → " + a.target : ""}
                {a.incident ? <> · <a href={"#incidents/" + a.incident}>#{a.incident}</a></> : null}
                <span className="muted"> · {t("ap.by", { u: a.requested_by || "—" })}{a.expires_at ? " · " + t(a.expired ? "ap.expired" : "ap.expires", { d: short(a.expires_at) }) : ""}</span>
                <span className="row">
                  {a.can_approve ? (
                    <>
                      <button className="primary small" onClick={() => void act(a, "approve")}>{t("ap.approve")}</button>
                      <button className="ghost small danger" onClick={() => void act(a, "reject")}>{t(a.kind === "playbook" ? "ap.cancel" : "ap.reject")}</button>
                    </>
                  ) : <small>{t("ap.cannot")}</small>}
                </span>
              </li>
            ))}
          </ul>
        )}
        {data?.governance && <small>{t(data.governance.separation_of_duties ? "ap.sod.on" : "ap.sod.off")} · {t("ap.window", { h: data.governance.approval_hours })}</small>}
        <Note m={m} />
      </Panel>
      <Panel title={t("due.title")} tip={t("due.tip")}>
        {due.error ? <Failure error={due.error} retry={due.reload} /> : !due.data ? <Loading /> : !due.data.items.length ? <Empty>{t("due.none")}</Empty> : (
          <ul>
            {due.data.items.map((x) => (
              <li key={x.kind + x.ref} className={x.overdue ? "bad" : ""}>
                {t(("due." + x.kind) as "due.compliance_review")} · {x.kind === "post_incident_review" ? <a href={"#incidents/" + x.ref}>#{x.ref}</a> : <span className="mono">{x.title || x.ref}</span>}
                {x.owner ? " · " + x.owner : ""}{x.due ? " · " + x.due : ""}{x.overdue ? " · " + t("due.overdue") : ""}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

export function GovernanceSettings() {
  const { data, error, reload } = useResource<{ separation_of_duties: boolean; approval_hours: number; review_days: number }>("governance", [], false);
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <div data-no-translate>
      <Panel title={t("gov.title")} tip={t("gov.tip")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            void call("governance", "PUT", { separation_of_duties: f.get("sod") === "on", approval_hours: Number(f.get("hours")), review_days: Number(f.get("days")) })
              .then(() => { setM({ ok: t("common.saved") }); reload(); }, (err) => setM({ err: message(err) }));
          }}
        >
          <label className="check"><input type="checkbox" name="sod" defaultChecked={data.separation_of_duties} /> {t("gov.sod")}</label>
          <label>{t("gov.hours")}<input type="number" name="hours" min={1} max={168} defaultValue={data.approval_hours} /></label>
          <label>{t("gov.days")}<input type="number" name="days" min={30} max={365} defaultValue={data.review_days} /></label>
          <button className="primary">{t("common.save")}</button>
          <Note m={m} />
        </form>
      </Panel>
    </div>
  );
}

/* ---------- Compliance workspace ---------- */
type CTask = { id: number; title: string; owner: string | null; due: string | null; state: string; overdue: boolean };
type CRecord = { owner: string | null; status: string; review_due: string | null; notes: string | null; evidence: string[] };
type CControl = { id: string; title: string; iso: string[]; nist: string[]; cis: string[]; privacy?: string[]; status: string; note: string; record: CRecord | null; review_overdue: boolean; tasks: CTask[] };
const CSTATUS = ["not_started", "in_progress", "implemented", "not_applicable"];

function ControlRow({ c, admin, reload }: { c: CControl; admin: boolean; reload: () => void }) {
  const [m, setM] = useState<Msg>({});
  const r = c.record;
  return (
    <details className={"control" + (c.review_overdue ? " overdue" : "")}>
      <summary>
        <b>{ui(c.title)}</b> <span className="mono">{[...c.iso, ...c.nist, ...c.cis, ...(c.privacy || [])].join(" · ")}</span>
        <span className="muted"> · {t("cw.platform")}: {t(("cw.cap." + c.status) as "cw.cap.partial")} · {t("cw.org")}: {t(("cw.st." + (r?.status || "not_started")) as "cw.st.not_started")}{c.review_overdue ? " · " + t("due.overdue") : ""}</span>
      </summary>
      <p>{c.note}</p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const f = new FormData(e.currentTarget);
          void call(`compliance/controls/${c.id}`, "PUT", {
            owner: String(f.get("owner") || ""), status: String(f.get("status")), review_due: f.get("review_due") || null,
            notes: String(f.get("notes") || ""), evidence: String(f.get("evidence") || "").split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 20),
          }).then(() => { setM({ ok: t("common.saved") }); reload(); }, (err) => setM({ err: message(err) }));
        }}
      >
        <fieldset disabled={!admin}>
          <label>{t("cw.owner")}<input name="owner" maxLength={100} defaultValue={r?.owner || ""} /></label>
          <label>{t("cw.status")}<select name="status" defaultValue={r?.status || "not_started"}>{CSTATUS.map((s) => <option key={s} value={s}>{t(("cw.st." + s) as "cw.st.not_started")}</option>)}</select></label>
          <label>{t("cw.review")}<input type="date" name="review_due" defaultValue={r?.review_due || ""} /></label>
          <label>{t("cw.notes")}<textarea name="notes" maxLength={4000} rows={2} defaultValue={r?.notes || ""} /></label>
          <label>{t("cw.evidence")}<textarea name="evidence" rows={2} defaultValue={(r?.evidence || []).join("\n")} /></label>
          {admin && <button className="primary">{t("common.save")}</button>}
        </fieldset>
      </form>
      <h4>{t("cw.tasks")}</h4>
      {!c.tasks.length ? <Empty>{t("cw.noTasks")}</Empty> : (
        <ul>
          {c.tasks.map((x) => (
            <li key={x.id} className={x.overdue ? "bad" : x.state === "done" ? "muted" : ""}>
              {x.title} {x.owner && "· " + x.owner} {x.due && "· " + x.due} · {t(x.state === "done" ? "cw.done" : "cw.open")}
              {admin && <button className="ghost small" onClick={() => void call(`compliance/tasks/${x.id}`, "PATCH", { state: x.state === "done" ? "open" : "done" }).then(reload, (e) => setM({ err: message(e) }))}>{t(x.state === "done" ? "cw.reopen" : "cw.complete")}</button>}
            </li>
          ))}
        </ul>
      )}
      {admin && (
        <form className="inline" onSubmit={(e) => {
          e.preventDefault();
          const form = e.currentTarget, f = new FormData(form);
          void call(`compliance/controls/${c.id}/tasks`, "POST", { title: String(f.get("title")), owner: String(f.get("owner") || ""), due: f.get("due") || null })
            .then(() => { form.reset(); reload(); }, (err) => setM({ err: message(err) }));
        }}>
          <input name="title" required minLength={3} maxLength={200} placeholder={t("cw.taskTitle")} aria-label={t("cw.taskTitle")} />
          <input name="owner" maxLength={100} placeholder={t("cw.owner")} aria-label={t("cw.owner")} />
          <input type="date" name="due" aria-label={t("cw.due")} />
          <button className="ghost">{t("cw.addTask")}</button>
        </form>
      )}
      <Note m={m} />
    </details>
  );
}

export function ComplianceWorkspace({ admin }: { admin: boolean }) {
  const { data, error, reload } = useResource<{ disclaimer: string; controls: CControl[] }>("compliance/workspace", [], false);
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  const get = (f: "csv" | "md") => void download(`compliance/export?format=${f}`, `CyberShield-compliance.${f}`).catch((e) => setM({ err: message(e) }));
  return (
    <div data-no-translate>
      <Panel title={t("cw.title")} tip={t("cw.tip")} actions={admin ? <><button className="ghost" onClick={() => get("csv")}>{ui("CSV")}</button><button className="ghost" onClick={() => get("md")}>{ui("Markdown")}</button></> : undefined}>
        <p className="muted">{ui(data.disclaimer)}</p>
        {data.controls.map((c) => <ControlRow key={c.id} c={c} admin={admin} reload={reload} />)}
        <Note m={m} />
      </Panel>
    </div>
  );
}

/* ---------- Correlation V4 settings and rule quality ---------- */
type CorrCfg = { pressure_minutes: number; pressure_failures: number; pressure_followup: number; pressure_peers: number;  cooldown_minutes: number; min_active_days: number; host_baseline: number; behavior_weight: number;  enabled: string[]; window_hours: number; accounts_threshold: number; admin_threshold: number; risk_threshold: number; recurring_days: number; recurring_threshold: number; baseline_days: number; baseline_factor: number; baseline_min: number; available: { rule: string; title: string }[] };
type Quality = { items: { rule: string; title?: string; triggers: number; reviewed: number; confirmed: number; false_positive_reports: number; analyst_precision: number | null; suppressed: number; deduplicated: number }[]; qualifier?: string; sample_note?: string };
type Supp = { id: number; rule: string; dimension: string; group_key: string; reason: string; created_by: string; until: string; hits: number };
const NUMS = ["pressure_minutes", "pressure_failures", "pressure_followup", "pressure_peers", "cooldown_minutes", "min_active_days", "host_baseline", "behavior_weight", "window_hours", "accounts_threshold", "admin_threshold", "risk_threshold", "recurring_days", "recurring_threshold", "baseline_days", "baseline_factor", "baseline_min"] as const;

export function CorrelationPanel({ admin }: { admin: boolean }) {
  const cfg = useResource<CorrCfg>("correlations/config", [], false);
  const quality = useResource<Quality>("rules/quality", [], false);
  const supp = useResource<{ items: Supp[] } | Supp[]>("suppressions", [], false);
  const [m, setM] = useState<Msg>({});
  const items = supp.data ? (Array.isArray(supp.data) ? supp.data : supp.data.items) : [];
  return (
    <div data-no-translate>
      <Panel title={t("corr.title")} tip={t("corr.tip")}>
        {cfg.error ? <Failure error={cfg.error} retry={cfg.reload} /> : !cfg.data ? <Loading /> : (
          <form onSubmit={(e) => {
            e.preventDefault();
            const f = new FormData(e.currentTarget);
            const body: Record<string, unknown> = { enabled: cfg.data!.available.map((x) => x.rule).filter((r) => f.get("r_" + r) === "on") };
            NUMS.forEach((k) => (body[k] = Number(f.get(k))));
            void call("correlations/config", "PUT", body).then(() => { setM({ ok: t("common.saved") }); cfg.reload(); }, (err) => setM({ err: message(err) }));
          }}>
            <fieldset disabled={!admin}>
              <div className="checks">
                {cfg.data.available.map((x) => <label key={x.rule} className="check"><input type="checkbox" name={"r_" + x.rule} defaultChecked={cfg.data!.enabled.includes(x.rule)} /> {x.rule === "auth_pressure" ? ui("corr.pressure") : ui(x.title)}</label>)}
              </div>
              <div className="grid3">
                {NUMS.map((k) => <label key={k}>{t(("corr." + k) as "corr.window_hours")}<input type="number" step={k === "baseline_factor" ? 0.5 : 1} name={k} defaultValue={cfg.data![k]} /></label>)}
              </div>
              {admin && <button className="primary">{t("common.save")}</button>}
            </fieldset>
            {!cfg.data.enabled.length && <small>{t("corr.off")}</small>}
          </form>
        )}
        <Note m={m} />
      </Panel>
      <Panel title={t("corr.quality")} tip={t("corr.qualityTip")}>
        {quality.error ? <Failure error={quality.error} retry={quality.reload} /> : !quality.data ? <Loading /> : !quality.data.items.length ? <Empty>{t("corr.noData")}</Empty> : (
          <div className="tablewrap">
            <table>
              <thead><tr><th>{t("corr.rule")}</th><th>{t("corr.triggers")}</th><th>{t("corr.reviewed")}</th><th>{t("corr.confirmed")}</th><th>{t("corr.fp")}</th><th>{t("corr.precision")}</th><th>{t("corr.dedup")}</th><th>{t("corr.suppressed")}</th></tr></thead>
              <tbody>
                {quality.data.items.map((x) => (
                  <tr key={x.rule}><td>{x.title ? ui(x.title) : x.rule}</td><td>{x.triggers}</td><td>{x.reviewed}</td><td>{x.confirmed}</td><td>{x.false_positive_reports}</td><td>{x.analyst_precision == null ? "—" : Math.round(x.analyst_precision * 100) + "%"}</td><td>{x.deduplicated}</td><td>{x.suppressed}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {quality.data?.qualifier && <small>{quality.data.qualifier}</small>}
      </Panel>
      <Panel title={t("corr.supp")}>
        {supp.error ? <Failure error={supp.error} retry={supp.reload} /> : !supp.data ? <Loading /> : !items.length ? <Empty>{t("corr.noSupp")}</Empty> : (
          <ul>
            {items.map((s) => (
              <li key={s.id}>
                <b>{s.rule}</b> · {s.dimension}={s.group_key} · {s.reason} <span className="muted">· {s.created_by} · {t("corr.until", { d: short(s.until) })} · {t("corr.hits", { n: s.hits })}</span>
                {admin && <button className="ghost small" onClick={() => void call(`suppressions/${s.id}`, "DELETE").then(supp.reload, (e) => setM({ err: message(e) }))}>{t("corr.lift")}</button>}
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}

/* ---------- Connectors and batch error reports ---------- */
type Connector = { kind: string; title: string; builtin: boolean; format: string | null; sample: string | null };
export function ConnectorCatalog() {
  const { data, error, reload } = useResource<{ items: Connector[]; limits: Record<string, number | string>; signature: { required: boolean; window_seconds: number; scheme: string } }>("connectors", [], false);
  const [batch, setBatch] = useState("");
  const [report, setReport] = useState<{ total: number; errors: number; by_reason: Record<string, number>; lines: { line: number; error: string }[] }>();
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <div data-no-translate>
      <Panel title={t("con.title")} tip={t("con.tip")}>
        <div className="tablewrap">
          <table>
            <thead><tr><th>{t("con.kind")}</th><th>{t("con.name")}</th><th>{t("con.format")}</th><th>{t("con.sample")}</th></tr></thead>
            <tbody>{data.items.map((c) => <tr key={c.kind}><td className="mono">{c.kind}</td><td>{ui(c.title)}</td><td>{c.format ? ui(c.format) : t("con.builtin")}</td><td className="mono">{c.sample || "—"}</td></tr>)}</tbody>
          </table>
        </div>
        <small>{t("con.limits", { b: data.limits.body_bytes, l: data.limits.lines, s: data.limits.max_skew_seconds })} · {t(data.signature.required ? "con.sig.req" : "con.sig.opt", { w: data.signature.window_seconds })}</small>
      </Panel>
      <Panel title={t("con.errors")}>
        <form className="inline" onSubmit={(e) => {
          e.preventDefault();
          void call<typeof report>(`batches/${batch.trim()}/errors`).then((r) => { setReport(r); setM({}); }, (err) => { setReport(undefined); setM({ err: message(err) }); });
        }}>
          <input value={batch} onChange={(e) => setBatch(e.target.value)} pattern="[0-9a-f-]{32,36}" required placeholder={t("con.batch")} aria-label={t("con.batch")} />
          <button className="ghost">{t("con.show")}</button>
        </form>
        {report && (
          <>
            <p>{t("con.summary", { e: report.errors, n: report.total })}</p>
            <ul>{Object.entries(report.by_reason).map(([k, v]) => <li key={k}>{k}: {v}</li>)}</ul>
            {report.lines.length > 0 && <p className="mono">{report.lines.slice(0, 50).map((x) => x.line).join(", ")}</p>}
          </>
        )}
        <Note m={m} />
      </Panel>
    </div>
  );
}

/* ---------- Audit verification history ---------- */
type Verif = { id: number; at: string; intact: boolean; checked: number; broken_at: number | null; trigger: string; actor: string | null };
export function AuditVerifications() {
  const { data, error, reload } = useResource<{ items: Verif[]; warnings: string[]; limitation: string }>("audit/verifications", [], false);
  const [m, setM] = useState<Msg>({});
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <div data-no-translate>
      <Panel title={t("av.title")} tip={t("av.tip")} actions={<button className="ghost" onClick={() => void call("audit/verifications", "POST").then(() => { setM({ ok: t("av.done") }); reload(); }, (e) => setM({ err: message(e) }))}>{t("av.now")}</button>}>
        {data.warnings.map((w) => <p key={w} className="warn">{ui(w)}</p>)}
        {!data.items.length ? <Empty>{t("av.none")}</Empty> : (
          <ul>
            {data.items.slice(0, 15).map((v) => (
              <li key={v.id} className={v.intact ? "" : "bad"}>
                {short(v.at)} · {t(v.intact ? "av.intact" : "av.broken", { n: v.broken_at ?? "" })} · {t("av.checked", { n: v.checked })} · {t(v.trigger === "scheduled" ? "av.scheduled" : "av.manual")}{v.actor ? " · " + v.actor : ""}
              </li>
            ))}
          </ul>
        )}
        <small>{t("av.limitation")}</small>
        <Note m={m} />
      </Panel>
    </div>
  );
}

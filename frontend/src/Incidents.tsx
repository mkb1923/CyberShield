import { IncidentWorkbench } from "./Workbench";
import { FormEvent, useEffect, useState } from "react";
import { IncidentWorkspace } from "./V9";
import { Alert, Mitre, Risk, SEVERITIES, STATE_LABEL, VERDICT_LABEL, ACTION_STATE, call, download, dt, qs, short, useResource } from "./api";
import { Empty, Field, Pager, Panel, RiskBar, RiskBreakdown, Sev, State, View, useConfirm } from "./ui";

type Item = {
  id: number;
  title: string;
  status: string;
  owner: string | null;
  severity: string;
  severity_override: string | null;
  risk: number | null;
  first_seen: string;
  last_seen: string;
  updated: string;
  groups: string[][];
  kind: string;
  alert_count: number;
  reopened: number;
  verdict: string | null;
  rule: string;
  rule_title: string;
  confidence: number | null;
};
type List = { items: Item[]; total: number; page: number; size: number; owners: string[] };
type Detail = {
  incident: Item & { resolution: string | null; created_by: string | null };
  alerts: Alert[];
  history: { id: number; actor: string; detail: string; at: string; kind: string | null }[];
  evidence: number[];
  events: { raw_id: number; occurred_at: string; src_ip: string | null; account: string | null; host: string | null; action: string; outcome: string; raw: string; kind: string }[];
  items: { id: number; kind: string; raw_id: number | null; label: string; content: string | null; added_by: string; added_at: string; removed_at: string | null; removed_by: string | null }[];
  responses: { id: number; action: string; target: string | null; status: string; requested_by: string; requested_at: string; reason: string }[];
  timeline: { at: string; kind: string; actor: string; text: string }[];
  mitre: Mitre[];
  recommendations: string[];
  risk: Risk & { alert?: number };
  transitions: string[];
};

const KIND: Record<string, string> = {
  detection: "Tespit",
  status: "Durum",
  reopened: "Yeniden açma",
  owner: "Atama",
  note: "Not",
  severity: "Önem",
  resolution: "Çözüm",
  verdict: "Değerlendirme",
  evidence: "Kanıt",
  correlation: "Korelasyon",
  response: "Yanıt",
  created: "Oluşturma",
  update: "Güncelleme",
};
const NEXT_LABEL: Record<string, string> = {
  investigating: "İncelemeye al",
  contained: "Kontrol altına alındı",
  resolved: "Çözüldü olarak işaretle",
  closed: "Kapat",
  open: "Açık durumuna döndür",
};

function Investigation({ id, owners, canEdit, role, onChange }: { id: number; owners: string[]; canEdit: boolean; role: string; onChange: () => void }) {
  const { data, error, reload } = useResource<Detail>("incidents/" + id, [id]);
  const [tab, setTab] = useState("Özet");
  const [msg, setMsg] = useState("");
  const confirm = useConfirm();
  async function patch(body: Record<string, unknown>) {
    await call("incidents/" + id, "PATCH", body);
    setMsg("Kaydedildi");
    await reload();
    onChange();
  }
  function transition(next: string) {
    const terminal = next === "resolved" || next === "closed";
    const reopen = data && ["resolved", "closed"].includes(data.incident.status) && !terminal;
    let note = "";
    let resolution = data?.incident.resolution || "";
    let verdict = data?.incident.verdict || "";
    confirm.ask({
      title: NEXT_LABEL[next] + "?",
      confirm: NEXT_LABEL[next],
      danger: next === "closed",
      body: (
        <div className="form">
          <p>
            Durum <b>{STATE_LABEL[data!.incident.status]}</b> → <b>{STATE_LABEL[next]}</b>. Bağlı {data!.alerts.length} alarmın durumu da güncellenir.
          </p>
          {terminal && (
            <>
              <Field label="Çözüm özeti (zorunlu)">
                <textarea defaultValue={resolution} maxLength={4000} onChange={(e) => (resolution = e.target.value)} />
              </Field>
              <Field label="Değerlendirme" tip="Tespit performansı istatistiklerinde kullanılır.">
                <select defaultValue={verdict} onChange={(e) => (verdict = e.target.value)}>
                  <option value="">Seçilmedi</option>
                  {Object.entries(VERDICT_LABEL).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </Field>
            </>
          )}
          <Field label={reopen ? "Yeniden açma gerekçesi (zorunlu)" : "Not (isteğe bağlı)"}>
            <input maxLength={2000} onChange={(e) => (note = e.target.value)} />
          </Field>
        </div>
      ),
      run: () => patch({ status: next, note, ...(terminal ? { resolution, verdict: verdict || undefined } : {}) }),
    });
  }
  return (
    <aside className="drawer" aria-label={"Vaka " + id}>
      {confirm.node}
      <View data={data} error={error} retry={reload}>
        {(d) => {
          const inc = d.incident;
          return (
            <>
              <header className="drawerhead">
                <div>
                  <small>
                    VAKA #{inc.id} · {inc.kind === "manual" ? "Manuel · " + (inc.created_by || "") : "Otomatik"}
                    {inc.reopened ? " · " + inc.reopened + " kez yeniden açıldı" : ""}
                  </small>
                  <h2>{inc.title}</h2>
                  <div className="row">
                    <Sev value={inc.severity} />
                    <State value={inc.status} />
                    <span className="muted">Sorumlu: {inc.owner || "Atanmamış"}</span>
                    {inc.verdict && <span className="tag">{VERDICT_LABEL[inc.verdict]}</span>}
                  </div>
                </div>
                <div className="tools">
                  <button className="ghost" onClick={() => download(`incidents/${inc.id}/report?format=pdf`, `CyberShield-incident-${inc.id}.pdf`).catch((e) => setMsg(e.message))}>
                    PDF rapor
                  </button>
                  <a className="ghost button" href="#incidents">
                    Kapat ✕
                  </a>
                </div>
              </header>
              {canEdit && (
                <div className="actionsbar">
                  {d.transitions.map((s) => (
                    <button key={s} className={s === "closed" ? "ghost danger" : "ghost"} onClick={() => transition(s)}>
                      {NEXT_LABEL[s]}
                    </button>
                  ))}
                  <select aria-label="Sorumlu" value={inc.owner || ""} onChange={(e) => void patch({ owner: e.target.value }).catch((er) => setMsg(er.message))}>
                    <option value="">Atanmamış</option>
                    {owners.map((o) => (
                      <option key={o}>{o}</option>
                    ))}
                  </select>
                  <select aria-label="Önem derecesi" value={inc.severity_override || ""} onChange={(e) => void patch({ severity: e.target.value, note: "Önem derecesi elle değiştirildi" }).catch((er) => setMsg(er.message))} title="Boş bırakılırsa bağlı alarmların en yüksek önemi kullanılır">
                    <option value="">Önem: otomatik ({inc.severity})</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        Önem: {s}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {msg && <p role="status" className="note">{msg}</p>}
              <nav className="tabs" role="tablist">
                {["Özet", "Çalışma alanı", "İnceleme masası", "Zaman çizelgesi", "Kanıt", "Alarmlar", "Yanıt"].map((t) => (
                  <button key={t} role="tab" aria-selected={tab === t} onClick={() => setTab(t)}>
                    {t}
                    {t === "Alarmlar" ? " (" + d.alerts.length + ")" : t === "Kanıt" ? " (" + (d.evidence.length + d.items.filter((x) => !x.removed_at).length) + ")" : ""}
                  </button>
                ))}
              </nav>
              {tab === "Özet" && (
                <div className="stack">
                  <Panel title={"Risk değerlendirmesi" + (d.risk.alert ? " · alarm #" + d.risk.alert : "")} tip="Vakadaki en yüksek riskli alarmın bağlamsal risk puanı ve her bileşenin açıklaması. Liste görünümündeki risk, güncellik düşüşü uygulanmamış kayıtlı en yüksek puandır.">
                    <RiskBreakdown risk={d.risk} />
                  </Panel>
                  <Panel title="Neden tespit edildi">
                    {d.alerts.map((a) => (
                      <p key={a.id}>
                        <Sev value={a.severity} /> <b>{a.title}</b> · güven %{a.confidence ?? "—"} — {a.details?.explanation || "Açıklama yok."}
                      </p>
                    ))}
                  </Panel>
                  <div className="grid g2">
                    <Panel title="MITRE ATT&CK" tip="Kurallara elle atanmış sezgisel eşleme; doğrulanmış istihbarat değildir.">
                      {!d.mitre.length ? (
                        <Empty>Eşleme yok.</Empty>
                      ) : (
                        <ul className="mitre">
                          {d.mitre.map((t) => (
                            <li key={t.id}>
                              <b className="mono">{t.id}</b> {t.name} <small>{t.tactic}</small>
                            </li>
                          ))}
                        </ul>
                      )}
                    </Panel>
                    <Panel title="Önerilen savunma adımları">
                      <ol className="recs">
                        {d.recommendations.map((r) => (
                          <li key={r}>{r}</li>
                        ))}
                      </ol>
                    </Panel>
                  </div>
                  <Panel title="Varlıklar ve zaman">
                    <ul className="kv">
                      {inc.groups.map(([k, v]) => (
                        <li key={k + v}>
                          <span>{k === "src_ip" ? "Kaynak IP" : k === "account" ? "Hesap" : k}</span>
                          <b className="mono">{v}</b>
                          {k === "src_ip" && <a href={"#intel/ip/" + v}>İstihbarat</a>}
                        </li>
                      ))}
                      <li>
                        <span>İlk görülme</span>
                        <b>{dt(inc.first_seen)}</b>
                      </li>
                      <li>
                        <span>Son görülme</span>
                        <b>{dt(inc.last_seen)}</b>
                      </li>
                    </ul>
                    {inc.resolution && (
                      <p>
                        <b>Çözüm özeti:</b> {inc.resolution}
                      </p>
                    )}
                  </Panel>
                  {canEdit && (
                    <Panel title="Not ekle">
                      <form
                        className="inline"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const f = e.currentTarget;
                          const note = String(new FormData(f).get("note") || "");
                          void patch({ note }).then(() => f.reset()).catch((er) => setMsg(er.message));
                        }}
                      >
                        <input name="note" required maxLength={2000} placeholder="İnceleme notu" aria-label="İnceleme notu" />
                        <button className="primary">Ekle</button>
                      </form>
                    </Panel>
                  )}
                </div>
              )}
              {tab === "Çalışma alanı" && <IncidentWorkspace id={id} canEdit={canEdit} changed={reload} />}
              {tab === "İnceleme masası" && <IncidentWorkbench id={id} role={role} />}
              {tab === "Zaman çizelgesi" && (
                <ol className="timeline">
                  {d.timeline.map((t, i) => (
                    <li key={i} className={"k-" + t.kind}>
                      <time>{dt(t.at)}</time>
                      <span className="tag">{KIND[t.kind] || t.kind}</span>
                      <b>{t.actor}</b>
                      <p>{t.text}</p>
                    </li>
                  ))}
                </ol>
              )}
              {tab === "Kanıt" && (
                <div className="stack">
                  {canEdit && (
                    <Panel title="Kanıt ekle" tip="Not veya olay kimliği ile kanıt ekleyin. Kanıtlar silinmez; kaldırılanlar geçmişte kalır.">
                      <form
                        className="form grid g3"
                        onSubmit={(e: FormEvent<HTMLFormElement>) => {
                          e.preventDefault();
                          const f = e.currentTarget;
                          const data = Object.fromEntries(new FormData(f));
                          void call("incidents/" + id + "/evidence", "POST", { label: data.label, content: data.content, raw_id: data.raw_id ? Number(data.raw_id) : undefined })
                            .then(() => {
                              f.reset();
                              setMsg("Kanıt eklendi");
                              return reload();
                            })
                            .catch((er) => setMsg(er.message));
                        }}
                      >
                        <Field label="Başlık">
                          <input name="label" required maxLength={200} />
                        </Field>
                        <Field label="Olay no (isteğe bağlı)">
                          <input name="raw_id" type="number" min={1} />
                        </Field>
                        <Field label="İçerik">
                          <input name="content" maxLength={4000} />
                        </Field>
                        <button className="primary">Kanıt ekle</button>
                      </form>
                    </Panel>
                  )}
                  <Panel title="Analist kanıtları">
                    {!d.items.length ? (
                      <Empty>Analist kanıtı yok.</Empty>
                    ) : (
                      <ul className="evidence">
                        {d.items.map((x) => (
                          <li key={x.id} className={x.removed_at ? "removed" : ""}>
                            <b>{x.label}</b> {x.raw_id && <span className="mono">olay #{x.raw_id}</span>} <span className="muted">{x.added_by} · {short(x.added_at)}</span>
                            {x.content && <p>{x.content}</p>}
                            {x.removed_at ? (
                              <small>Kaldırıldı: {x.removed_by}</small>
                            ) : (
                              canEdit && (
                                <button
                                  className="ghost small"
                                  onClick={() =>
                                    confirm.ask({ title: "Kanıt kaldırılsın mı?", body: "Kayıt geçmişte kalır, listede kaldırıldı olarak görünür.", confirm: "Kaldır", danger: true, run: async () => {
                                      await call(`incidents/${id}/evidence/${x.id}`, "DELETE");
                                      await reload();
                                    } })
                                  }
                                >
                                  Kaldır
                                </button>
                              )
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </Panel>
                  <Panel title={"Otomatik kanıt olayları · " + d.evidence.length} tip="Alarmları tetikleyen ham log satırları (en yeni 50).">
                    {!d.events.length ? (
                      <Empty>Bağlı olay yok.</Empty>
                    ) : (
                      <div className="events">
                        {d.events.map((x) => (
                          <details key={x.raw_id}>
                            <summary>
                              <span className="mono">#{x.raw_id}</span> {short(x.occurred_at)} · {x.kind} · {x.src_ip || "—"} · {x.account || ""} · {x.action} · <span className={"outcome " + x.outcome}>{x.outcome}</span>
                            </summary>
                            <pre>{x.raw}</pre>
                          </details>
                        ))}
                      </div>
                    )}
                  </Panel>
                </div>
              )}
              {tab === "Alarmlar" && (
                <table className="table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Kural</th>
                      <th>Önem</th>
                      <th>Güven</th>
                      <th>Risk</th>
                      <th>Gözlem</th>
                      <th>Tekrar</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.alerts.map((a) => (
                      <tr key={a.id}>
                        <td>{a.id}</td>
                        <td>
                          {a.title}
                          <br />
                          <small className="muted">{a.details?.explanation}</small>
                        </td>
                        <td>
                          <Sev value={a.severity} score={a.score} />
                        </td>
                        <td>{a.confidence ?? "—"}%</td>
                        <td>
                          <RiskBar risk={a.risk_now} compact />
                        </td>
                        <td>
                          {a.observed}/{a.threshold}
                        </td>
                        <td>{a.duplicates || 0}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {tab === "Yanıt" && (
                <div className="stack">
                  {canEdit && <RequestAction incident={id} groups={inc.groups} done={reload} />}
                  {!d.responses.length ? (
                    <Empty>Bu vaka için yanıt eylemi yok.</Empty>
                  ) : (
                    <table className="table">
                      <thead>
                        <tr>
                          <th>#</th>
                          <th>Eylem</th>
                          <th>Hedef</th>
                          <th>Durum</th>
                          <th>Talep</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.responses.map((x) => (
                          <tr key={x.id}>
                            <td>{x.id}</td>
                            <td>{x.action}</td>
                            <td className="mono">{x.target || "—"}</td>
                            <td>
                              <span className={"tag a-" + x.status}>{ACTION_STATE[x.status] || x.status}</span>
                            </td>
                            <td>
                              {x.requested_by} · {short(x.requested_at)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
            </>
          );
        }}
      </View>
    </aside>
  );
}

export function RequestAction({ incident, groups, done }: { incident?: number; groups?: string[][]; done: () => void }) {
  const [msg, setMsg] = useState("");
  const ip = groups?.find((g) => g[0] === "src_ip")?.[1] || "";
  const account = groups?.find((g) => g[0] === "account")?.[1] || "";
  const [action, setAction] = useState("flag_ip");
  return (
    <Panel title="Yanıt eylemi talep et" tip="Dry-run açıkken hiçbir eylem uygulanmaz. Yıkıcı eylemler (IP kısıtlaması, hesap koruması) Admin onayı bekler.">
      <form
        className="form grid g4"
        onSubmit={(e) => {
          e.preventDefault();
          const data = Object.fromEntries(new FormData(e.currentTarget));
          void call<{ id: number }>("response/actions", "POST", { ...data, incident })
            .then((r) => {
              setMsg("Eylem #" + r.id + " kaydedildi");
              done();
            })
            .catch((er) => setMsg(er.message));
        }}
      >
        <Field label="Eylem">
          <select name="action" value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="flag_ip">IP'yi izleme listesine al</option>
            <option value="restrict_ip">Geçici IP kısıtlaması (onaylı)</option>
            <option value="protect_account">Hesap koruma (onaylı)</option>
            <option value="notify_admins">Yöneticileri bilgilendir</option>
            <option value="generate_report">İnceleme raporu</option>
          </select>
        </Field>
        <Field label="Hedef">
          <input key={action} name="target" defaultValue={action === "protect_account" ? account : action.endsWith("_ip") ? ip : ""} maxLength={255} />
        </Field>
        <Field label="Gerekçe">
          <input name="reason" required minLength={3} maxLength={500} />
        </Field>
        <button className="primary">Talep et</button>
      </form>
      {msg && <p role="status" className="note">{msg}</p>}
    </Panel>
  );
}

function NewIncident({ done }: { done: (id: number) => void }) {
  const [error, setError] = useState("");
  return (
    <Panel title="Manuel vaka oluştur" tip="Tespit dışı bildirimler için. Mevcut alarm numaralarını virgülle girerek bu vakaya bağlayabilirsiniz.">
      <form
        className="form grid g4"
        onSubmit={(e) => {
          e.preventDefault();
          const d = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
          const alerts = (d.alerts || "").split(",").map((x) => Number(x.trim())).filter(Boolean);
          setError("");
          void call<{ id: number }>("incidents", "POST", { title: d.title, severity: d.severity, description: d.description, ip: d.ip || undefined, account: d.account || undefined, host: d.host || undefined, alerts })
            .then((r) => done(r.id))
            .catch((er) => setError(er.message));
        }}
      >
        <Field label="Başlık">
          <input name="title" required minLength={3} maxLength={200} />
        </Field>
        <Field label="Önem">
          <select name="severity" defaultValue="Orta">
            {SEVERITIES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </Field>
        <Field label="IP">
          <input name="ip" maxLength={64} />
        </Field>
        <Field label="Hesap">
          <input name="account" maxLength={255} />
        </Field>
        <Field label="Sunucu">
          <input name="host" maxLength={255} />
        </Field>
        <Field label="Bağlanacak alarmlar">
          <input name="alerts" placeholder="12, 15" />
        </Field>
        <Field label="Açıklama">
          <input name="description" maxLength={4000} />
        </Field>
        <button className="primary">Oluştur</button>
      </form>
      {error && <p role="alert" className="error">{error}</p>}
    </Panel>
  );
}

export default function Incidents({ role, route }: { role: string; route: string }) {
  const chosen = Number(route.split("/")[1]) || undefined;
  const [filters, setFilters] = useState<Record<string, string>>({ status: "active", sort: "updated" });
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const path = "incidents?" + qs({ ...filters, page, size: 25 });
  const { data, error, reload } = useResource<List>(path, [path]);
  const canEdit = role !== "Viewer";
  useEffect(() => setPage(1), [filters]);
  function set(k: string, v: string) {
    setFilters((f) => ({ ...f, [k]: v }));
  }
  return (
    <div className={"page" + (chosen ? " with-drawer" : "")}>
      <div className="pagehead">
        <div>
          <small>CYBERSHIELD / INCIDENTS</small>
          <h1>Vaka yönetimi</h1>
        </div>
        <div className="tools">
          <button className="ghost" onClick={() => download("incidents/export?" + qs({ format: "csv", status: filters.status, severity: filters.severity, q: filters.q }), "CyberShield-incidents.csv").catch(() => undefined)}>
            CSV
          </button>
          <button className="ghost" onClick={() => download("incidents/export?" + qs({ format: "json", status: filters.status, severity: filters.severity, q: filters.q }), "CyberShield-incidents.json").catch(() => undefined)}>
            JSON
          </button>
          {canEdit && (
            <button className="primary" onClick={() => setCreating(!creating)}>
              {creating ? "Vazgeç" : "Yeni vaka"}
            </button>
          )}
        </div>
      </div>
      {creating && (
        <NewIncident
          done={(id) => {
            setCreating(false);
            void reload();
            location.hash = "incidents/" + id;
          }}
        />
      )}
      <div className="filters">
        <input type="search" placeholder="Başlık, IP, hesap, sorumlu veya vaka no" aria-label="Vaka ara" defaultValue={filters.q} onChange={(e) => set("q", e.target.value)} />
        <select aria-label="Durum" value={filters.status || ""} onChange={(e) => set("status", e.target.value)}>
          <option value="active">Aktif (çözülmemiş)</option>
          <option value="">Tüm durumlar</option>
          {Object.entries(STATE_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
        <select aria-label="Önem" value={filters.severity || ""} onChange={(e) => set("severity", e.target.value)}>
          <option value="">Tüm önem dereceleri</option>
          {SEVERITIES.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select aria-label="Sorumlu" value={filters.owner || ""} onChange={(e) => set("owner", e.target.value)}>
          <option value="">Tüm sorumlular</option>
          <option value="-">Atanmamış</option>
          {data?.owners.map((o) => (
            <option key={o}>{o}</option>
          ))}
        </select>
        <select aria-label="Sıralama" value={filters.sort} onChange={(e) => set("sort", e.target.value)}>
          <option value="updated">Son güncellenen</option>
          <option value="risk">En yüksek risk</option>
          <option value="last_seen">Son etkinlik</option>
          <option value="id">Vaka no</option>
        </select>
      </div>
      <div className="split">
        <View data={data} error={error} retry={reload}>
          {(d) =>
            !d.items.length ? (
              <Empty>Eşleşen vaka yok.</Empty>
            ) : (
              <div className="tablewrap">
                <table className="table cases">
                  <thead>
                    <tr>
                      <th>Vaka</th>
                      <th>Önem</th>
                      <th>Risk</th>
                      <th>Durum</th>
                      <th className="wide-only">Alarm</th>
                      <th className="wide-only">Sorumlu</th>
                      <th>Son etkinlik</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((x) => (
                      <tr key={x.id} aria-selected={chosen === x.id} onClick={() => (location.hash = "incidents/" + x.id)}>
                        <td>
                          <a href={"#incidents/" + x.id}>#{x.id}</a> {x.title}
                          {x.kind === "manual" && <span className="tag">Manuel</span>}
                        </td>
                        <td>
                          <Sev value={x.severity} />
                        </td>
                        <td>{x.risk ?? "—"}</td>
                        <td>
                          <State value={x.status} />
                        </td>
                        <td className="wide-only">{x.alert_count}</td>
                        <td className="wide-only">{x.owner || <span className="muted">Atanmamış</span>}</td>
                        <td title={dt(x.last_seen)}>{short(x.last_seen)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Pager page={d.page} size={d.size} total={d.total} go={setPage} />
              </div>
            )
          }
        </View>
        {chosen && <Investigation key={chosen} id={chosen} owners={data?.owners || []} canEdit={canEdit} role={role} onChange={reload} />}
      </div>
    </div>
  );
}

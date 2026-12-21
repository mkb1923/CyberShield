import { ui } from "./i18n";
import { useState } from "react";
import { ACTION_STATE, SEVERITIES, call, dt, qs, useResource } from "./api";
import { Field, Pager, Panel, View, useConfirm } from "./ui";
import { RequestAction } from "./Incidents";

type Action = { id: number; title: string; action: string; target: string | null; status: string; dry_run: boolean; reason: string; requested_by: string; requested_at: string; decided_by: string | null; decided_at: string | null; incident: number | null; alert: number | null; result: Record<string, unknown> | null };
type Page = { items: Action[]; total: number; page: number; size: number; pending: number; dry_run: boolean };
type Policy = { id: number; name: string; enabled: boolean; action: string; title: string; disruptive: boolean; min_severity: string; min_confidence: number; rules: string[]; updated_by: string | null };
type Settings = { stop: {active:boolean; actor?:string; reason?:string; at?:string}; dry_run: boolean; protected_networks: string[] };

function Policies({ admin }: { admin: boolean }) {
  const { data, error, reload } = useResource<Policy[]>("response/policies", [], false);
  const [msg, setMsg] = useState("");
  return (
    <Panel title={ui("Yanıt politikaları")} tip={ui("Yeni veya güncellenen alarm, önem ve güven koşullarını karşılarsa politika bir eylem talep eder. Yıkıcı eylemler hiçbir zaman otomatik uygulanmaz.")}>
      <View data={data} error={error} retry={reload}>
        {(d) => (
          <table className="table">
            <thead>
              <tr>
                <th>{ui("Politika")}</th>
                <th>{ui("Eylem")}</th>
                <th>{ui("En az önem")}</th>
                <th>{ui("En az güven")}</th>
                <th>{ui("Kurallar")}</th>
                <th>{ui("Etkin")}</th>
                {admin && <th></th>}
              </tr>
            </thead>
            <tbody>
              {d.map((p) => (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td>
                    {ui(p.title)} {p.disruptive && <span className="tag a-pending_approval" title={ui("Admin onayı gerekir")}>{ui("Onaylı")}</span>}
                  </td>
                  {admin ? (
                    <>
                      <td>
                        <select form={"p" + p.id} name="min_severity" defaultValue={ui(p.min_severity)} aria-label={ui("En az önem")}>
                          {SEVERITIES.map((s) => (
                            <option key={s} value={s}>{ui(s)}</option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <input form={"p" + p.id} name="min_confidence" type="number" min={0} max={100} defaultValue={p.min_confidence} aria-label={ui("En az güven")} />
                      </td>
                      <td>
                        <input form={"p" + p.id} name="rules" defaultValue={p.rules.join(", ")} placeholder={ui("tümü")} aria-label={ui("Kurallar")} />
                      </td>
                      <td>
                        <input form={"p" + p.id} name="enabled" type="checkbox" defaultChecked={p.enabled} aria-label={ui("Etkin")} />
                      </td>
                      <td>
                        <form
                          id={"p" + p.id}
                          onSubmit={(e) => {
                            e.preventDefault();
                            const f = new FormData(e.currentTarget);
                            void call("response/policies/" + p.id, "PUT", {
                              enabled: f.get("enabled") === "on",
                              min_severity: f.get("min_severity"),
                              min_confidence: Number(f.get("min_confidence")),
                              rules: String(f.get("rules") || "").split(/[\s,]+/).filter(Boolean),
                            })
                              .then(() => {
                                setMsg(p.name + " " + ui("kaydedildi"));
                                return reload();
                              })
                              .catch((er) => setMsg(er.message));
                          }}
                        >
                          <button className="ghost small">{ui("Kaydet")}</button>
                        </form>
                      </td>
                    </>
                  ) : (
                    <>
                      <td>{ui(p.min_severity)}</td>
                      <td>{p.min_confidence}</td>
                      <td>{p.rules.join(", ") || ui("tümü")}</td>
                      <td>{p.enabled ? ui("Evet") : ui("Hayır")}</td>
                    </>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </View>
      {msg && <p role="status" className="note">{msg}</p>}
    </Panel>
  );
}

function Mode({ reloadAll }: { reloadAll: () => void }) {
  const { data, error, reload } = useResource<Settings>("response/settings", [], false);
  const confirm = useConfirm();
  const [reason, setReason] = useState("");
  const [nets, setNets] = useState<string>();
  return (
    <Panel title={ui("Yanıt modu ve kilitlenme koruması")} tip={ui("Korunan ağlar, tespit izin listesi ve son 7 günde CyberShield'a giriş yapılan IP'ler hiçbir zaman kısıtlanamaz.")}>
      {confirm.node}
      <View data={data} error={error} retry={reload}>
        {(s) => (
          <div className="grid g2">
            <div>
              <p>
                {ui("Mod:")} <b className={s.dry_run ? "ok" : "warn"}>{s.dry_run ? ui("Dry-run (simülasyon)") : ui("Etkin")}</b>
              </p>
              <p className="muted">{s.dry_run ? ui("Politikalar yalnız ne yapılacağını kaydeder; hiçbir değişiklik uygulanmaz.") : ui("Yıkıcı olmayan eylemler uygulanır; IP kısıtlaması ve hesap koruması Admin onayı bekler.")}</p>
              <form className="stack" onSubmit={e=>{
                e.preventDefault();
                const label = ui(s.stop.active ? "corr.resume" : "corr.stop");
                confirm.ask({title:label,body:<p>{reason}</p>,confirm:label,danger:true,run:async()=>{
                  await call("response/stop","PUT",{active:!s.stop.active, reason}); setReason(""); await reload(); reloadAll();
                }});
              }}>
                {s.stop.active && <strong role="alert" className="error">{ui("corr.stop")} · {s.stop.actor} · {s.stop.reason}</strong>}
                <label>{ui("Gerekçe")}<input name="stop_reason" minLength={3} maxLength={250} required value={reason} onChange={e=>setReason(e.target.value)} /></label>
                <button className="danger" disabled={reason.trim().length<3}>{s.stop.active?ui("corr.resume"):ui("corr.stop")}</button>
              </form>
              <button disabled={s.stop.active}
                className={s.dry_run ? "danger" : "primary"}
                onClick={() =>
                  confirm.ask({
                    title: s.dry_run ? ui("Yanıt eylemleri etkinleştirilsin mi?") : ui("Dry-run moduna dönülsün mü?"),
                    body: s.dry_run ? (
                      <p>{ui("İzleme listesi ve yönetici bildirimleri otomatik uygulanacak. Yıkıcı eylemler yine onay bekler. CyberShield dış sistemleri değiştirmez.")}</p>
                    ) : (
                      <p>{ui("Bundan sonra tüm eylemler yalnız simüle edilir. Bekleyen onaylar onaylansa da uygulanmaz.")}</p>
                    ),
                    confirm: s.dry_run ? ui("Etkinleştir") : ui("Dry-run'a geç"),
                    danger: s.dry_run,
                    run: async () => {
                      await call("response/settings", "PUT", { dry_run: !s.dry_run, protected_networks: s.protected_networks });
                      await reload();
                      reloadAll();
                    },
                  })
                }
              >
                {s.dry_run ? ui("Eylemleri etkinleştir") : ui("Dry-run'a geç")}
              </button>
            </div>
            <form
              className="form"
              onSubmit={(e) => {
                e.preventDefault();
                const list = String(new FormData(e.currentTarget).get("nets") || "").split(/[\s,]+/).filter(Boolean);
                void call("response/settings", "PUT", { dry_run: s.dry_run, protected_networks: list })
                  .then(() => {
                    setNets("Kaydedildi");
                    return reload();
                  })
                  .catch((er) => setNets(er.message));
              }}
            >
              <Field label={ui("Korunan ağlar (CIDR)")} tip={ui("Yönetim ağları, VPN çıkışları ve iş ortağı adresleri.")}>
                <textarea name="nets" defaultValue={s.protected_networks.join("\n")} rows={4} />
              </Field>
              <button className="ghost">{ui("Kaydet")}</button>
              {nets && <p role="status" className="note">{nets}</p>}
            </form>
          </div>
        )}
      </View>
    </Panel>
  );
}

export default function ResponseCenter({ role }: { role: string }) {
  const admin = role === "Admin";
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const path = "response/actions?" + qs({ status, page, size: 25 });
  const { data, error, reload } = useResource<Page>(path, [path]);
  const confirm = useConfirm();
  function decide(a: Action, verb: "approve" | "reject" | "rollback") {
    const text = { approve: ui("Onayla"), reject: ui("Reddet"), rollback: ui("Geri al") }[verb];
    let reason = "";
    confirm.ask({
      title: `${ui(a.title)} · ${text}?`,
      danger: verb !== "reject",
      confirm: text,
      body: (
        <div className="form">
          <p>
            {ui("Hedef:")} <b className="mono">{a.target || "—"}</b> {ui("· Talep:")} {a.requested_by} · {a.reason}
          </p>
          {verb === "approve" && a.action === "restrict_ip" && <p className="muted">{ui("Onay, IP'yi 24 saatlik dışa aktarılabilir blok listesine ekler. Korunan ağlar ve son 7 günde konsola giriş yapan adresler reddedilir.")}</p>}
          {verb === "reject" && (
            <Field label={ui("Gerekçe")}>
              <input maxLength={500} onChange={(e) => (reason = e.target.value)} />
            </Field>
          )}
        </div>
      ),
      run: async () => {
        await call(`response/actions/${a.id}/${verb}`, "POST", verb === "reject" ? { reason } : undefined);
        await reload();
      },
    });
  }
  return (
    <div className="page">
      {confirm.node}
      <div className="pagehead">
        <div>
          <small>{ui("CYBERSHIELD / RESPONSE")}</small>
          <h1>{ui("Otomatik yanıt")}</h1>
        </div>
        {data && (
          <div className="tools">
            <span className={"live " + (data.dry_run ? "connecting" : "live")}>{data.dry_run ? ui("Dry-run açık") : ui("Eylemler etkin")}</span>
            <span className="tag a-pending_approval">{data.pending} {ui("onay bekliyor")}</span>
          </div>
        )}
      </div>
      {admin && <Mode reloadAll={reload} />}
      {role !== "Viewer" && <RequestAction done={reload} />}
      <Panel
        title={ui("Yanıt geçmişi")}
        actions={
          <select aria-label={ui("Durum")} value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">{ui("Tüm durumlar")}</option>
            {Object.entries(ACTION_STATE).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        }
      >
        <View data={data} error={error} retry={reload} empty={(d) => !d.items.length}>
          {(d) => (
            <>
              <table className="table">
                <thead>
                  <tr>
                    <th>#</th>
                    <th>{ui("Eylem")}</th>
                    <th>{ui("Hedef")}</th>
                    <th>{ui("Durum")}</th>
                    <th>{ui("Vaka")}</th>
                    <th>{ui("Talep")}</th>
                    <th>{ui("Karar")}</th>
                    {admin && <th></th>}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((a) => (
                    <tr key={a.id}>
                      <td className="nowrap">{a.id}</td>
                      <td>
                        {ui(a.title)}
                        <br />
                        <small className="muted">{a.reason}</small>
                      </td>
                      <td className="mono">{a.target || "—"}</td>
                      <td>
                        <span className={"tag a-" + a.status}>{ACTION_STATE[a.status] || a.status}</span>
                        {a.result && ("safeguard" in a.result || "note" in a.result) && <small className="muted"> {String(a.result.safeguard || a.result.note)}</small>}
                      </td>
                      <td>{a.incident ? <a href={"#incidents/" + a.incident}>#{a.incident}</a> : "—"}</td>
                      <td>
                        {a.requested_by}
                        <br />
                        <small className="muted">{dt(a.requested_at)}</small>
                      </td>
                      <td>{a.decided_by ? a.decided_by + " · " + dt(a.decided_at) : "—"}</td>
                      {admin && (
                        <td className="nowrap">
                          {a.status === "pending_approval" && (
                            <>
                              <button className="ghost small" onClick={() => decide(a, "approve")}>
                                {ui("Onayla")}
                              </button>
                              <button className="ghost small" onClick={() => decide(a, "reject")}>
                                {ui("Reddet")}
                              </button>
                            </>
                          )}
                          {a.status === "executed" && (a.action === "flag_ip" || a.action === "restrict_ip") && (
                            <button className="ghost small" onClick={() => decide(a, "rollback")}>
                              {ui("Geri al")}
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
              <Pager page={d.page} size={d.size} total={d.total} go={setPage} />
            </>
          )}
        </View>
      </Panel>
      <Policies admin={admin} />
      {admin && (
        <p className="muted">
          {ui("Onaylı IP kısıtlamaları")} <a href="/api/response/blocklist">{ui("/api/response/blocklist")}</a> {ui("adresinden düz metin olarak alınabilir; güvenlik duvarına aktarmak operatörün kontrolündedir.")}
        </p>
      )}
    </div>
  );
}

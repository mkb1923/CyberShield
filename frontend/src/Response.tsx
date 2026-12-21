import { useState } from "react";
import { ACTION_STATE, SEVERITIES, call, dt, qs, useResource } from "./api";
import { Field, Pager, Panel, View, useConfirm } from "./ui";
import { RequestAction } from "./Incidents";

type Action = { id: number; title: string; action: string; target: string | null; status: string; dry_run: boolean; reason: string; requested_by: string; requested_at: string; decided_by: string | null; decided_at: string | null; incident: number | null; alert: number | null; result: Record<string, unknown> | null };
type Page = { items: Action[]; total: number; page: number; size: number; pending: number; dry_run: boolean };
type Policy = { id: number; name: string; enabled: boolean; action: string; title: string; disruptive: boolean; min_severity: string; min_confidence: number; rules: string[]; updated_by: string | null };
type Settings = { dry_run: boolean; protected_networks: string[] };

function Policies({ admin }: { admin: boolean }) {
  const { data, error, reload } = useResource<Policy[]>("response/policies", [], false);
  const [msg, setMsg] = useState("");
  return (
    <Panel title="Yanıt politikaları" tip="Yeni veya güncellenen alarm, önem ve güven koşullarını karşılarsa politika bir eylem talep eder. Yıkıcı eylemler hiçbir zaman otomatik uygulanmaz.">
      <View data={data} error={error} retry={reload}>
        {(d) => (
          <table className="table">
            <thead>
              <tr>
                <th>Politika</th>
                <th>Eylem</th>
                <th>En az önem</th>
                <th>En az güven</th>
                <th>Kurallar</th>
                <th>Etkin</th>
                {admin && <th></th>}
              </tr>
            </thead>
            <tbody>
              {d.map((p) => (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td>
                    {p.title} {p.disruptive && <span className="tag a-pending_approval" title="Admin onayı gerekir">Onaylı</span>}
                  </td>
                  {admin ? (
                    <>
                      <td>
                        <select form={"p" + p.id} name="min_severity" defaultValue={p.min_severity} aria-label="En az önem">
                          {SEVERITIES.map((s) => (
                            <option key={s}>{s}</option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <input form={"p" + p.id} name="min_confidence" type="number" min={0} max={100} defaultValue={p.min_confidence} aria-label="En az güven" />
                      </td>
                      <td>
                        <input form={"p" + p.id} name="rules" defaultValue={p.rules.join(", ")} placeholder="tümü" aria-label="Kurallar" />
                      </td>
                      <td>
                        <input form={"p" + p.id} name="enabled" type="checkbox" defaultChecked={p.enabled} aria-label="Etkin" />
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
                                setMsg(p.name + " kaydedildi");
                                return reload();
                              })
                              .catch((er) => setMsg(er.message));
                          }}
                        >
                          <button className="ghost small">Kaydet</button>
                        </form>
                      </td>
                    </>
                  ) : (
                    <>
                      <td>{p.min_severity}</td>
                      <td>{p.min_confidence}</td>
                      <td>{p.rules.join(", ") || "tümü"}</td>
                      <td>{p.enabled ? "Evet" : "Hayır"}</td>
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
  const [nets, setNets] = useState<string>();
  return (
    <Panel title="Yanıt modu ve kilitlenme koruması" tip="Korunan ağlar, tespit izin listesi ve son 7 günde CyberShield'a giriş yapılan IP'ler hiçbir zaman kısıtlanamaz.">
      {confirm.node}
      <View data={data} error={error} retry={reload}>
        {(s) => (
          <div className="grid g2">
            <div>
              <p>
                Mod: <b className={s.dry_run ? "ok" : "warn"}>{s.dry_run ? "Dry-run (simülasyon)" : "Etkin"}</b>
              </p>
              <p className="muted">{s.dry_run ? "Politikalar yalnız ne yapılacağını kaydeder; hiçbir değişiklik uygulanmaz." : "Yıkıcı olmayan eylemler uygulanır; IP kısıtlaması ve hesap koruması Admin onayı bekler."}</p>
              <button
                className={s.dry_run ? "danger" : "primary"}
                onClick={() =>
                  confirm.ask({
                    title: s.dry_run ? "Yanıt eylemleri etkinleştirilsin mi?" : "Dry-run moduna dönülsün mü?",
                    body: s.dry_run ? (
                      <p>İzleme listesi ve yönetici bildirimleri otomatik uygulanacak. Yıkıcı eylemler yine onay bekler. CyberShield dış sistemleri değiştirmez.</p>
                    ) : (
                      <p>Bundan sonra tüm eylemler yalnız simüle edilir. Bekleyen onaylar onaylansa da uygulanmaz.</p>
                    ),
                    confirm: s.dry_run ? "Etkinleştir" : "Dry-run'a geç",
                    danger: s.dry_run,
                    run: async () => {
                      await call("response/settings", "PUT", { dry_run: !s.dry_run, protected_networks: s.protected_networks });
                      await reload();
                      reloadAll();
                    },
                  })
                }
              >
                {s.dry_run ? "Eylemleri etkinleştir" : "Dry-run'a geç"}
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
              <Field label="Korunan ağlar (CIDR)" tip="Yönetim ağları, VPN çıkışları ve iş ortağı adresleri.">
                <textarea name="nets" defaultValue={s.protected_networks.join("\n")} rows={4} />
              </Field>
              <button className="ghost">Kaydet</button>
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
    const text = { approve: "Onayla", reject: "Reddet", rollback: "Geri al" }[verb];
    let reason = "";
    confirm.ask({
      title: `${a.title} · ${text}?`,
      danger: verb !== "reject",
      confirm: text,
      body: (
        <div className="form">
          <p>
            Hedef: <b className="mono">{a.target || "—"}</b> · Talep: {a.requested_by} · {a.reason}
          </p>
          {verb === "approve" && a.action === "restrict_ip" && <p className="muted">Onay, IP'yi 24 saatlik dışa aktarılabilir blok listesine ekler. Korunan ağlar ve son 7 günde konsola giriş yapan adresler reddedilir.</p>}
          {verb === "reject" && (
            <Field label="Gerekçe">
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
          <small>CYBERSHIELD / RESPONSE</small>
          <h1>Otomatik yanıt</h1>
        </div>
        {data && (
          <div className="tools">
            <span className={"live " + (data.dry_run ? "connecting" : "live")}>{data.dry_run ? "Dry-run açık" : "Eylemler etkin"}</span>
            <span className="tag a-pending_approval">{data.pending} onay bekliyor</span>
          </div>
        )}
      </div>
      {admin && <Mode reloadAll={reload} />}
      {role !== "Viewer" && <RequestAction done={reload} />}
      <Panel
        title="Yanıt geçmişi"
        actions={
          <select aria-label="Durum" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">Tüm durumlar</option>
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
                    <th>Eylem</th>
                    <th>Hedef</th>
                    <th>Durum</th>
                    <th>Vaka</th>
                    <th>Talep</th>
                    <th>Karar</th>
                    {admin && <th></th>}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((a) => (
                    <tr key={a.id}>
                      <td>{a.id}</td>
                      <td>
                        {a.title}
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
                                Onayla
                              </button>
                              <button className="ghost small" onClick={() => decide(a, "reject")}>
                                Reddet
                              </button>
                            </>
                          )}
                          {a.status === "executed" && (a.action === "flag_ip" || a.action === "restrict_ip") && (
                            <button className="ghost small" onClick={() => decide(a, "rollback")}>
                              Geri al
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
          Onaylı IP kısıtlamaları <a href="/api/response/blocklist">/api/response/blocklist</a> adresinden düz metin olarak alınabilir; güvenlik duvarına aktarmak operatörün kontrolündedir.
        </p>
      )}
    </div>
  );
}

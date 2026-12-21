import { ui } from "./i18n";
import { useState } from "react";
import { SEVERITIES, call, dt, qs, short, useResource } from "./api";
import { Empty, Field, Pager, Panel, Sev, State, View, useConfirm } from "./ui";

type Ioc = { id: number; kind: string; value: string; provenance: string; source: string; confidence: number; severity: string; description: string | null; active: boolean; created_by: string; expires: string | null; hits: number; last_seen: string | null };
type Page = { items: Ioc[]; total: number; page: number; size: number };
type Asset = { id: number; kind: string; value: string; criticality: string; label: string | null };
type Mitre = { catalog_version?:string; source?:string; techniques: { configured_rules:string[]; revoked?:boolean; deprecated?:boolean; description?:string; id: string; name: string; tactic: string; rules: string[]; alerts: number }[]; mapping: string };
type Sources = { sources: { name: string; provenance: string; configured: boolean }[]; counts: { provenance: string; source: string; active: number }[]; external: boolean };
type IpContext = {
  ip: string;
  indicators: Ioc[];
  verified: boolean;
  reputation: { location: string | null; risk: number | null; source: string } | null;
  history: { events: number; first: string | null; last: string | null; alerts: { id: number; title: string; severity: string; status: string; occurred_at: string }[] };
};

const CRIT: Record<string, string> = { critical: ui("Kritik"), high: ui("Yüksek"), medium: ui("Orta"), low: ui("Düşük") };

function IpLookup({ initial }: { initial: string }) {
  const [ip, setIp] = useState(initial);
  const { data, error } = useResource<IpContext>(ip ? "intel/ip/" + encodeURIComponent(ip) : null, [ip], false);
  return (
    <Panel title={ui("IP bağlamı")} tip={ui("Doğrulanmış göstergeler, yerel itibar kaynağı ve CyberShield geçmişi. Dış servis sorgulanmaz.")}>
      <form
        className="inline"
        onSubmit={(e) => {
          e.preventDefault();
          const v = String(new FormData(e.currentTarget).get("ip") || "").trim();
          setIp(v);
          location.hash = "intel/ip/" + v;
        }}
      >
        <input name="ip" defaultValue={initial} placeholder="192.0.2.10" aria-label={ui("IP adresi")} />
        <button className="primary">{ui("Sorgula")}</button>
      </form>
      {ip && error && <p role="alert" className="error">{error}</p>}
      {ip && data && (
        <div className="grid g3">
          <div>
            <h3>{ui("Değerlendirme")}</h3>
            <p>
              {data.verified ? (
                <span className="tag v-verified">{ui("Doğrulanmış istihbarat eşleşmesi")}</span>
              ) : data.indicators.length ? (
                <span className="tag v-heuristic">{ui("Yalnız sezgisel işaret")}</span>
              ) : (
                <span className="tag">{ui("Gösterge eşleşmesi yok")}</span>
              )}
            </p>
            {data.indicators.map((i) => (
              <p key={i.id}>
                {i.kind} {i.value} · {i.source} {ui("· güven")} {i.confidence} · {i.provenance === "verified" ? ui("doğrulanmış") : "sezgisel"}
              </p>
            ))}
            <p className="muted">{ui("İtibar:")} {data.reputation ? `${data.reputation.location ?? "konum yok"} · risk ${data.reputation.risk ?? "—"}/10 (${data.reputation.source})` : "yerel itibar verisi yok"}</p>
          </div>
          <div>
            <h3>{ui("Geçmiş")}</h3>
            <p>
              {data.history.events} {ui("olay ·")} {dt(data.history.first)} – {dt(data.history.last)}
            </p>
          </div>
          <div>
            <h3>{ui("İlgili alarmlar")}</h3>
            {!data.history.alerts.length ? (
              <Empty>{ui("Alarm yok.")}</Empty>
            ) : (
              <ul className="list">
                {data.history.alerts.map((a) => (
                  <li key={a.id}>
                    <Sev value={a.severity} /> <a href={"#incidents/" + a.id}>#{a.id}</a> {a.title} <State value={a.status} />
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </Panel>
  );
}

function Indicators({ canEdit }: { canEdit: boolean }) {
  const [filters, setFilters] = useState<Record<string, string>>({ active: "true" });
  const [page, setPage] = useState(1);
  const path = "intel/iocs?" + qs({ ...filters, page, size: 25 });
  const { data, error, reload } = useResource<Page>(path, [path]);
  const [msg, setMsg] = useState("");
  const confirm = useConfirm();
  return (
    <Panel title={ui("Tehdit göstergeleri (IOC)")} tip={ui("Doğrulanmış göstergeler alarm üretir. Sezgisel göstergeler CyberShield yanıtlarından gelir ve yalnız risk puanına küçük bir katkı ekler.")}>
      {confirm.node}
      {canEdit && (
        <form
          className="form grid g4"
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            const d = Object.fromEntries(new FormData(f)) as Record<string, string>;
            setMsg("");
            void call("intel/iocs", "POST", { ...d, confidence: Number(d.confidence), days: d.days ? Number(d.days) : null })
              .then(() => {
                f.reset();
                setMsg(ui("Gösterge kaydedildi"));
                return reload();
              })
              .catch((er) => setMsg(er.message));
          }}
        >
          <Field label={ui("Tür")}>
            <select name="kind">
              <option value="ip">{ui("IP")}</option>
              <option value="network">{ui("Ağ (CIDR)")}</option>
              <option value="sha256">SHA-256</option><option value="sha1">SHA-1</option><option value="md5">MD5</option>
              <option value="domain">{ui("Alan adı")}</option>
              <option value="url">{ui("URL parçası")}</option>
              <option value="user_agent">{ui("User-Agent")}</option>
              <option value="account">{ui("Hesap")}</option>
            </select>
          </Field>
          <Field label={ui("Değer")}>
            <input name="value" required maxLength={512} />
          </Field>
          <Field label={ui("Kaynak")}>
            <input name="source" defaultValue="analyst" maxLength={100} />
          </Field>
          <Field label={ui("Güven (0–100)")}>
            <input name="confidence" type="number" min={0} max={100} defaultValue={80} />
          </Field>
          <Field label={ui("Önem")}>
            <select name="severity" defaultValue="Yüksek">
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{ui(s)}</option>
              ))}
            </select>
          </Field>
          <Field label={ui("Geçerlilik (gün)")}>
            <input name="days" type="number" min={1} max={3650} defaultValue={90} />
          </Field>
          <Field label={ui("Açıklama")}>
            <input name="description" maxLength={500} />
          </Field>
          <button className="primary">{ui("Ekle")}</button>
        </form>
      )}
      {msg && <p role="status" className="note">{msg}</p>}
      <div className="filters">
        <input type="search" placeholder={ui("Değer ara")} aria-label={ui("Gösterge ara")} onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))} />
        <select aria-label={ui("Köken")} onChange={(e) => setFilters((f) => ({ ...f, provenance: e.target.value }))}>
          <option value="">{ui("Tüm kökenler")}</option>
          <option value="verified">{ui("Doğrulanmış")}</option>
          <option value="heuristic">{ui("Sezgisel")}</option>
        </select>
        <select aria-label={ui("Etkinlik")} value={filters.active} onChange={(e) => setFilters((f) => ({ ...f, active: e.target.value }))}>
          <option value="true">{ui("Etkin")}</option>
          <option value="false">{ui("Pasif")}</option>
          <option value="">{ui("Tümü")}</option>
        </select>
      </div>
      <View data={data} error={error} retry={reload} empty={(d) => !d.items.length}>
        {(d) => (
          <>
            <table className="table">
              <thead>
                <tr>
                  <th>{ui("Gösterge")}</th>
                  <th>{ui("Köken")}</th>
                  <th>{ui("Kaynak")}</th>
                  <th>{ui("Önem")}</th>
                  <th>{ui("Güven")}</th>
                  <th>{ui("Eşleşme")}</th>
                  <th>{ui("Bitiş")}</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((i) => (
                  <tr key={i.id} className={i.active ? "" : "muted"}>
                    <td className="mono">
                      {i.kind}: {i.value}
                      {i.description && <small className="muted"> · {i.description}</small>}
                    </td>
                    <td>
                      <span className={"tag v-" + i.provenance}>{i.provenance === "verified" ? ui("Doğrulanmış") : ui("Sezgisel")}</span>
                    </td>
                    <td>{i.source}</td>
                    <td>
                      <Sev value={i.severity} />
                    </td>
                    <td>{i.confidence}</td>
                    <td>
                      {i.hits} {i.last_seen && <small className="muted">· {short(i.last_seen)}</small>}
                    </td>
                    <td>{i.expires ? short(i.expires) : ui("Süresiz")}</td>
                    <td>
                      {canEdit && i.active && (
                        <button className="ghost small" onClick={() => confirm.ask({ title: ui("Gösterge pasifleştirilsin mi?"), body: <p className="mono">{i.kind}: {i.value}</p>, confirm: ui("Pasifleştir"), danger: true, run: async () => { await call(`intel/iocs/${i.id}/deactivate`, "POST"); await reload(); } })}>
                          {ui("Pasifleştir")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager page={d.page} size={d.size} total={d.total} go={setPage} />
          </>
        )}
      </View>
    </Panel>
  );
}

function Assets({ admin }: { admin: boolean }) {
  const { data, error, reload } = useResource<Asset[]>("assets");
  const [msg, setMsg] = useState("");
  const confirm = useConfirm();
  return (
    <Panel title={ui("Varlık önemi")} tip={ui("Kritik hesap, sunucu ve ağlar risk puanına +0/+5/+10/+15 ekler.")}>
      {confirm.node}
      {admin && (
        <form
          className="form grid g4"
          onSubmit={(e) => {
            e.preventDefault();
            const f = e.currentTarget;
            void call("assets", "POST", Object.fromEntries(new FormData(f)))
              .then(() => {
                f.reset();
                setMsg(ui("Varlık kaydedildi"));
                return reload();
              })
              .catch((er) => setMsg(er.message));
          }}
        >
          <Field label={ui("Tür")}>
            <select name="kind">
              <option value="account">{ui("Hesap")}</option>
              <option value="host">{ui("Sunucu")}</option>
              <option value="ip">{ui("IP")}</option>
              <option value="network">{ui("Ağ")}</option>
            </select>
          </Field>
          <Field label={ui("Değer")}>
            <input name="value" required maxLength={255} />
          </Field>
          <Field label={ui("Önem")}>
            <select name="criticality" defaultValue="high">
              {Object.entries(CRIT).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </Field>
          <Field label={ui("Etiket")}>
            <input name="label" maxLength={100} />
          </Field>
          <button className="primary">{ui("Ekle")}</button>
        </form>
      )}
      {msg && <p role="status" className="note">{msg}</p>}
      <View data={data} error={error} retry={reload} empty={(d) => !d.length}>
        {(d) => (
          <table className="table compact">
            <thead>
              <tr>
                <th>{ui("Tür")}</th>
                <th>{ui("Değer")}</th>
                <th>{ui("Önem")}</th>
                <th>{ui("Etiket")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {d.map((a) => (
                <tr key={a.id}>
                  <td>{ASSET_KINDS[a.kind] ?? a.kind}</td>
                  <td className="mono">{a.value}</td>
                  <td>
                    <Sev value={CRIT[a.criticality]} />
                  </td>
                  <td>{a.label}</td>
                  <td>
                    {admin && (
                      <button className="ghost small" onClick={() => confirm.ask({ title: ui("Varlık silinsin mi?"), body: <p className="mono">{a.value}</p>, confirm: ui("Sil"), danger: true, run: async () => { await call("assets/" + a.id, "DELETE"); await reload(); } })}>
                        {ui("Sil")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </View>
    </Panel>
  );
}

export default function Intel({ role, route }: { role: string; route: string }) {
  const ip = route.startsWith("intel/ip/") ? decodeURIComponent(route.slice(9)) : "";
  const mitre = useResource<Mitre>("intel/mitre", [], false);
  const sources = useResource<Sources>("intel/sources", [], false);
  const [imported, setImported] = useState("");
  return (
    <div className="page">
      <div className="pagehead">
        <div>
          <small>{ui("CYBERSHIELD / INTELLIGENCE")}</small>
          <h1>{ui("Tehdit istihbaratı")}</h1>
        </div>
      </div>
      <IpLookup key={ip} initial={ip} />
      {role !== "Viewer" && <History />}
      {role === "Admin" && <CatalogTools reload={mitre.reload} />}
      <Indicators canEdit={role !== "Viewer"} />
      <div className="grid g2">
        <Panel title={ui("MITRE ATT&CK kapsamı")} tip={ui("Kurallara elle atanmış teknikler ve bu tekniklere bağlı alarm sayıları. Sezgisel sınıflandırmadır.")}>
          {mitre.data?.catalog_version && <p>{mitre.data.source} · {mitre.data.catalog_version}</p>}
          <View data={mitre.data} error={mitre.error} retry={mitre.reload}>
            {(d) => (
              <table className="table compact">
                <thead>
                  <tr>
                    <th>{ui("Teknik")}</th>
                    <th>{ui("Taktik")}</th>
                    <th>{ui("Alarm")}</th>
                  </tr>
                </thead>
                <tbody>
                  {d.techniques.map((t) => (
                    <tr key={t.id}>
                      <td>
                        <details><summary><b className="mono">{t.id}</b> {t.name} · {ui("Etkin")} {t.configured_rules.length}</summary>
                          <p>{t.description}</p><small>{t.configured_rules.join(", ")}</small>
                        </details>
                      </td>
                      <td>{t.tactic}</td>
                      <td>{t.alerts}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </View>
        </Panel>
        <Panel title={ui("İstihbarat kaynakları")} tip={ui("Çekirdek uygulama ücretli API anahtarı gerektirmez. Dış servislere veri gönderilmez.")}>
          <View data={sources.data} error={sources.error} retry={sources.reload}>
            {(d) => (
              <>
                <ul className="health">
                  {d.sources.map((s) => (
                    <li key={s.name} className={s.configured ? "ok" : "off"}>
                      <i aria-hidden />
                      <b>{ui(s.name)}</b>
                      <span>{s.configured ? ui("Yapılandırıldı") : ui("Yapılandırılmadı")} · {s.provenance === "verified" ? ui("doğrulanmış") : "sezgisel"}</span>
                    </li>
                  ))}
                </ul>
                <p className="muted">{ui("Etkin göstergeler:")} {d.counts.map((c) => `${c.source} ${c.active}`).join(" · ") || "yok"}</p>
                {role === "Admin" && (
                  <>
                    <button className="ghost" onClick={() => void call<{ imported: number }>("intel/reload", "POST").then((r) => { setImported(r.imported + ui(" gösterge içe aktarıldı")); void sources.reload(); }).catch((e) => setImported(e.message))}>
                      {ui("INTEL_FILE dosyasını yeniden yükle")}
                    </button>
                    {imported && <p role="status" className="note">{imported}</p>}
                  </>
                )}
              </>
            )}
          </View>
        </Panel>
      </div>
      <Assets admin={role === "Admin"} />
    </div>
  );
}

const ASSET_KINDS: Record<string, string> = { account: ui("Hesap"), host: ui("Sunucu"), ip: "IP", network: ui("Ağ") };

type Observation = { at:string; alert:number; incident:number; rule:string; score:number; decayed:number; factors:{factor:string;value:number;text:string}[] };
function History(){
  const [data,setData]=useState<{items:Observation[];truncated:boolean}>();
  const [error,setError]=useState("");
  return <Panel title={ui("corr.history")}>
    <form className="inline" onSubmit={async e=>{
      e.preventDefault(); setError(""); setData(undefined);
      const params=new URLSearchParams(Object.fromEntries(new FormData(e.currentTarget)) as Record<string,string>);
      try {setData(await call("risk/history?"+params));}catch(e){setError((e as Error).message);}
    }}>
      <select aria-label={ui("Tür")} name="kind">{["account","host","src_ip","asset"].map(x=><option key={x}>{x}</option>)}</select>
      <input name="value" aria-label={ui("Değer")} maxLength={255} required />
      <button className="primary">{ui("Ara")}</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {data && <div className="observations">
      <b>{data.items.length} {data.truncated && ui("corr.partial")}</b>
      {data.items.map((x,i)=><details key={i}>
        <summary>{dt(x.at)} · {x.rule} #{x.alert} · <meter min={0} max={100} value={x.score}/> {x.score} → {x.decayed}</summary>
        <a href={"#incidents/"+x.incident}>#{x.incident}</a>
        {x.factors.map(f=><p key={f.factor}>{f.value} · {f.text}</p>)}
      </details>)}
    </div>}
  </Panel>;
}

function CatalogTools({reload}:{reload:()=>unknown}){
  const [message,setMessage]=useState("");
  const [list,setList]=useState<string>();
  return <details>
    <summary>ATT&CK · {ui("corr.allow")}</summary>
    <form className="inline" onSubmit={async e=>{
      e.preventDefault();
      const file=new FormData(e.currentTarget).get("catalog") as File;
      if(file.size>1048576){setMessage(ui("Dosya 1 MiB sınırını aşıyor")); return;}
      try {
        const result=await call<{version:string;entries:number}>("intel/attack-catalog","PUT",JSON.parse(await file.text()));
        setMessage(result.version+" · "+result.entries); reload();
      } catch(e){setMessage((e as Error).message);}
    }}>
      <input name="catalog" type="file" required accept=".json" />
      <button className="primary">{ui("corr.catalog")}</button>
    </form>
    <button className="ghost" onClick={async()=>{
      try {setList((await call<{values:string[]}>("intel/hash-exempt")).values.join("\n"));}catch(e){setMessage((e as Error).message);}
    }}>{ui("corr.allow")}</button>
    {list!==undefined && <form className="stack" onSubmit={async e=>{
      e.preventDefault();
      try {const r=await call<{values:string[]}>("intel/hash-exempt","PUT",{values:list.split(/\s+/).filter(Boolean)});
        setList(r.values.join("\n")); setMessage(ui("common.saved"));}
      catch(e){setMessage((e as Error).message);}
    }}>
      <textarea aria-label={ui("corr.allow")} value={list} onChange={e=>setList(e.target.value)} rows={4}/>
      <button className="primary">{ui("common.save")}</button>
    </form>}
    <p role="status">{message}</p>
  </details>;
}

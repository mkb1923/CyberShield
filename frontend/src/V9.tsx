/* V9 screens: organizations, assets, threat hunting, detection rules,
   playbooks, incident workspace, log sources and notification settings.
   Every figure shown here comes from the API; nothing is generated client-side. */
import { Fragment, useEffect, useState, FormEvent, ReactNode } from "react";
import { ApiError, SEVERITIES, call, download, dt, qs, short, useResource } from "./api";
import { Bars, Empty, Field, Pager, Panel, Sev, State, Stat, View, useConfirm } from "./ui";

const msg = (e: unknown) => (e instanceof Error ? e.message : "İşlem başarısız");
const form = (e: FormEvent<HTMLFormElement>) => Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
const local = (d: Date) => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);

async function postDownload(path: string, body: unknown, name: string) {
  const res = await fetch("/api/" + path, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF": "1" }, body: JSON.stringify(body) });
  if (res.status === 401) window.dispatchEvent(new Event("expired"));
  if (!res.ok) throw new ApiError((await res.json().catch(() => ({}))).detail || "İndirme başarısız", res.status);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}

/* ---------- Shell helpers ---------- */

type Org = { id: number; name: string; demo: boolean; role: string };

export function OrgSwitch() {
  const { data } = useResource<{ current: number; items: Org[] }>("orgs", [], false);
  const [error, setError] = useState("");
  if (!data || data.items.length < 2) {
    const one = data?.items[0];
    return one ? <span className="org" title="Kurum">{one.name}{one.demo ? " · DEMO" : ""}</span> : null;
  }
  return (
    <label className="org">
      <span className="sr">Kurum</span>
      <select
        aria-label="Kurum değiştir"
        value={data.current}
        onChange={async (e) => {
          try {
            await call("orgs/switch", "POST", { org: Number(e.target.value) });
            location.hash = "#dashboard";
            location.reload();
          } catch (err) {
            setError(msg(err));
          }
        }}
      >
        {data.items.map((o) => (
          <option key={o.id} value={o.id}>
            {o.name}
            {o.demo ? " · DEMO" : ""} ({o.role})
          </option>
        ))}
      </select>
      {error && <span role="alert" className="error">{error}</span>}
    </label>
  );
}

export function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState(() => localStorage.getItem("cs-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("cs-theme", theme);
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "dark" ? "light" : "dark"))];
}

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
export function GlobalSearch() {
  return (
    <form
      role="search"
      className="globalsearch"
      onSubmit={(e) => {
        e.preventDefault();
        const v = String(new FormData(e.currentTarget).get("q") || "").trim();
        if (!v) return;
        if (/^#?\d+$/.test(v)) location.hash = "#incidents/" + v.replace("#", "");
        else if (IPV4.test(v) || (v.includes(":") && /^[0-9a-f:]+$/i.test(v))) location.hash = "#intel/ip/" + encodeURIComponent(v);
        else location.hash = "#hunt/" + encodeURIComponent(v);
        e.currentTarget.reset();
      }}
    >
      <input name="q" aria-label="Genel arama: vaka numarası, IP adresi veya hesap/host" placeholder="Ara: #vaka, IP, hesap…" maxLength={200} />
    </form>
  );
}

/* ---------- Assets ---------- */

type Asset = {
  id: number; kind: string; value: string; name: string; category: string; os: string | null; owner: string | null;
  environment: string; tags: string[] | null; criticality: string; label: string | null; demo?: boolean;
  last_seen: string | null; events_7d: number; alerts: number; open_incidents: number; risk: number; status: string;
};
const STATUS: Record<string, [string, string]> = { at_risk: ["Riskte", "crit"], watch: ["İzleniyor", "high"], healthy: ["Sağlıklı", "low"], unknown: ["Veri yok", ""] };
const CATS = ["server", "workstation", "network", "webapp", "database", "cloud", "identity", "custom"];
const CAT_LABEL: Record<string, string> = { server: "Sunucu", workstation: "İş istasyonu", network: "Ağ", webapp: "Web uygulaması", database: "Veritabanı", cloud: "Bulut", identity: "Kimlik", custom: "Diğer" };
const CRIT: Record<string, string> = { critical: "Kritik", high: "Yüksek", medium: "Orta", low: "Düşük" };

function AssetForm({ asset, done }: { asset?: Asset; done: () => void }) {
  const [error, setError] = useState("");
  return (
    <form
      className="form grid g4"
      onSubmit={async (e) => {
        e.preventDefault();
        const f = form(e);
        const body = { ...f, tags: (f.tags || "").split(",").map((t) => t.trim()).filter(Boolean) };
        try {
          await call(asset ? "assets/" + asset.id : "assets", asset ? "PUT" : "POST", body);
          done();
        } catch (err) {
          setError(msg(err));
        }
      }}
    >
      <Field label="Tür">
        <select name="kind" defaultValue={asset?.kind || "host"}>
          <option value="host">Host</option><option value="ip">IP</option><option value="account">Hesap</option><option value="network">Ağ (CIDR)</option>
        </select>
      </Field>
      <Field label="Değer"><input name="value" required maxLength={255} defaultValue={asset?.value} /></Field>
      <Field label="Ad"><input name="name" maxLength={150} defaultValue={asset?.name} /></Field>
      <Field label="Kategori">
        <select name="category" defaultValue={asset?.category || "server"}>{CATS.map((c) => <option key={c} value={c}>{CAT_LABEL[c]}</option>)}</select>
      </Field>
      <Field label="Kritiklik">
        <select name="criticality" defaultValue={asset?.criticality || "medium"}>{Object.entries(CRIT).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
      </Field>
      <Field label="İşletim sistemi"><input name="os" maxLength={100} defaultValue={asset?.os || ""} /></Field>
      <Field label="Sahip"><input name="owner" maxLength={100} defaultValue={asset?.owner || ""} /></Field>
      <Field label="Ortam">
        <select name="environment" defaultValue={asset?.environment || "production"}>
          <option value="production">Üretim</option><option value="staging">Hazırlık</option><option value="development">Geliştirme</option><option value="test">Test</option>
        </select>
      </Field>
      <Field label="Etiketler (virgülle)"><input name="tags" defaultValue={(asset?.tags || []).join(", ")} /></Field>
      <Field label="Not"><input name="label" maxLength={100} defaultValue={asset?.label || ""} /></Field>
      <div className="formactions"><button className="primary">{asset ? "Güncelle" : "Varlık ekle"}</button></div>
      {error && <p role="alert" className="error">{error}</p>}
    </form>
  );
}

function AssetDetail({ id, admin }: { id: number; admin: boolean }) {
  const { data, error, reload } = useResource<{ asset: Asset; timeline: Record<string, string | null>[]; alerts: { id: number; rule: string; severity: string; occurred_at: string; risk: number; status: string; incident: number }[] }>("assets/" + id, [id]);
  const [edit, setEdit] = useState(false);
  const confirm = useConfirm();
  return (
    <View data={data} error={error} retry={reload}>
      {(d) => (
        <div className="stack">
          {confirm.node}
          <p><a href="#assets">‹ Varlık listesi</a></p>
          <Panel
            title={d.asset.name + " · " + d.asset.value}
            actions={admin && <>
              <button className="ghost" onClick={() => setEdit(!edit)}>{edit ? "Vazgeç" : "Düzenle"}</button>
              <button className="ghost danger" onClick={() => confirm.ask({ title: "Varlığı sil", body: "Bu varlık envanterden kaldırılacak. Olay ve alarm kayıtları silinmez.", confirm: "Sil", danger: true, run: async () => { await call("assets/" + id, "DELETE"); location.hash = "#assets"; } })}>Sil</button>
            </>}
          >
            {edit ? <AssetForm asset={d.asset} done={() => { setEdit(false); void reload(); }} /> : (
              <div className="stats inner">
                <Stat label="Durum" value={STATUS[d.asset.status]?.[0] || d.asset.status} tone={STATUS[d.asset.status]?.[1]} />
                <Stat label="Risk" value={d.asset.risk} hint="Açık vakalardaki en yüksek alarm riski" />
                <Stat label="7 gün olay" value={d.asset.events_7d} hint={"Son görülme: " + dt(d.asset.last_seen)} />
                <Stat label="Alarm / açık vaka" value={d.asset.alerts + " / " + d.asset.open_incidents} />
                <Stat label="Kategori · ortam" value={CAT_LABEL[d.asset.category] || d.asset.category} hint={d.asset.environment + " · " + (d.asset.os || "OS belirtilmemiş")} />
                <Stat label="Kritiklik · sahip" value={CRIT[d.asset.criticality]} hint={(d.asset.owner || "sahip yok") + ((d.asset.tags || []).length ? " · " + d.asset.tags!.join(", ") : "")} />
              </div>
            )}
          </Panel>
          <div className="grid g2">
            <Panel title={"İlgili alarmlar (" + d.alerts.length + ")"}>
              {!d.alerts.length ? <Empty>Bu varlıkla ilişkili alarm yok.</Empty> : (
                <table className="table compact"><thead><tr><th>#</th><th>Kural</th><th>Önem</th><th>Vaka</th><th>Zaman</th></tr></thead>
                  <tbody>{d.alerts.map((a) => <tr key={a.id}><td>{a.id}</td><td>{a.rule}</td><td><Sev value={a.severity} score={a.risk} /></td><td><a href={"#incidents/" + a.incident}>#{a.incident}</a> <State value={a.status} /></td><td>{short(a.occurred_at)}</td></tr>)}</tbody></table>
              )}
            </Panel>
            <Panel title="Olay zaman çizelgesi (son 100)">
              {!d.timeline.length ? <Empty>Bu varlık için olay yok{d.asset.kind === "network" ? " (ağ varlıkları olaylarla doğrudan eşleşmez)" : ""}.</Empty> : (
                <table className="table compact"><thead><tr><th>Zaman</th><th>İşlem</th><th>Sonuç</th><th>IP</th><th>Hesap</th><th>Host</th></tr></thead>
                  <tbody>{d.timeline.map((x) => <tr key={x.raw_id}><td>{short(x.occurred_at)}</td><td>{x.action}</td><td>{x.outcome}</td><td className="mono">{x.src_ip}</td><td>{x.account}</td><td>{x.host}</td></tr>)}</tbody></table>
              )}
            </Panel>
          </div>
        </div>
      )}
    </View>
  );
}

function AssetImport({ done }: { done: () => void }) {
  const [note, setNote] = useState("");
  return (
    <form className="inline" onSubmit={async (e) => {
      e.preventDefault();
      const f = new FormData(e.currentTarget);
      const file = f.get("file") as File;
      setNote("");
      if (!file || file.size > 1048576) return setNote("CSV dosyası en fazla 1 MiB olmalı");
      const res = await fetch("/api/assets/import?update=" + (f.get("update") === "on"), { method: "POST", headers: { "Content-Type": "text/csv", "X-CSRF": "1" }, body: file });
      const data = await res.json().catch(() => ({}));
      if (res.ok) { setNote(`${data.created} yeni, ${data.updated} güncellendi, ${data.skipped} atlandı`); done(); }
      else if (data.detail?.rows) setNote("Hiçbir satır alınmadı. Hatalı satırlar: " + data.detail.rows.map((r: { line: number; error: string }) => r.line + " (" + r.error + ")").join(", "));
      else setNote(data.detail || "İçe aktarma başarısız");
    }}>
      <input type="file" name="file" accept=".csv,text/csv" required aria-label="Varlık CSV dosyası" />
      <label><input type="checkbox" name="update" /> Var olanları güncelle</label>
      <button className="ghost">CSV içe aktar</button>
      <small className="muted">Sütunlar: kind, value, name, category, criticality, os, owner, environment, tags (; ile), label</small>
      {note && <p role="status" className="note">{note}</p>}
    </form>
  );
}

export function Assets({ admin, route }: { admin: boolean; route: string }) {
  const id = Number(route.split("/")[1]) || 0;
  const [filter, setFilter] = useState({ category: "", q: "" });
  const [adding, setAdding] = useState(false);
  const { data, error, reload } = useResource<Asset[]>(id ? null : "assets?" + qs(filter), [filter.category, filter.q, id]);
  return (
    <div className="page">
      <div className="pagehead"><div><small>CYBERSHIELD / ASSETS</small><h1>Varlık envanteri</h1></div>
        {admin && !id && <div className="tools"><button className="primary" onClick={() => setAdding(!adding)}>{adding ? "Vazgeç" : "Varlık ekle"}</button></div>}
      </div>
      {id ? <AssetDetail id={id} admin={admin} /> : (
        <div className="stack">
          {adding && <Panel title="Yeni varlık"><AssetForm done={() => { setAdding(false); void reload(); }} /><AssetImport done={reload} /></Panel>}
          <form className="inline" onSubmit={(e) => { e.preventDefault(); const f = form(e); setFilter({ category: f.category, q: f.q }); }}>
            <select name="category" aria-label="Kategori" defaultValue=""><option value="">Tüm kategoriler</option>{CATS.map((c) => <option key={c} value={c}>{CAT_LABEL[c]}</option>)}</select>
            <input name="q" aria-label="Ad veya değer" placeholder="Ad veya değer" maxLength={60} />
            <button>Filtrele</button>
          </form>
          <View data={data} error={error} retry={reload} empty={(d) => !d.length}>
            {(d) => (
              <div className="tablewrap"><table className="table">
                <thead><tr><th>Ad</th><th>Değer</th><th>Kategori</th><th>Kritiklik</th><th>Ortam</th><th>Sahip</th><th>Durum</th><th>Risk</th><th>Alarm</th><th>Açık vaka</th><th>Son görülme</th></tr></thead>
                <tbody>{d.map((a) => (
                  <tr key={a.id}>
                    <td><a href={"#assets/" + a.id}>{a.name}</a>{a.demo && <span className="tag">DEMO</span>}</td>
                    <td className="mono">{a.value}</td><td>{CAT_LABEL[a.category] || a.category}</td><td>{CRIT[a.criticality]}</td><td>{a.environment}</td><td>{a.owner || "—"}</td>
                    <td><span className={"tag " + (STATUS[a.status]?.[1] || "")}>{STATUS[a.status]?.[0] || a.status}</span></td>
                    <td>{a.risk}</td><td>{a.alerts}</td><td>{a.open_incidents}</td><td>{short(a.last_seen)}</td>
                  </tr>
                ))}</tbody>
              </table></div>
            )}
          </View>
        </div>
      )}
    </div>
  );
}

/* ---------- Threat hunting ---------- */

type Cond = { field: string; op: string; value: string };
type HuntRow = { raw_id: number; occurred_at: string; src_ip: string | null; account: string | null; host: string | null; action: string | null; outcome: string | null; kind?: string };
type HuntResult = { total: number; page: number; size: number; items: HuntRow[]; timeline: { t: string; n: number }[]; unit: string };
type SavedSearch = { id: number; name: string; query: Record<string, unknown>; shared: boolean; owner: string };
const FIELDS: Record<string, string> = { src_ip: "Kaynak IP", account: "Hesap", host: "Host", action: "İşlem", outcome: "Sonuç" };
const OPS: Record<string, string> = { eq: "eşittir", neq: "eşit değil", contains: "içerir", in: "listede (virgülle)", cidr: "CIDR içinde", exists: "dolu" };

export function Hunt({ role, route }: { role: string; route: string }) {
  const seed = decodeURIComponent(route.split("/").slice(1).join("/"));
  const [conds, setConds] = useState<Cond[]>(seed ? [{ field: "account", op: "contains", value: seed }] : [{ field: "action", op: "eq", value: "" }]);
  const [match, setMatch] = useState("all");
  const [range, setRange] = useState(() => ({ start: local(new Date(Date.now() - 7 * 864e5)), end: local(new Date()) }));
  const [result, setResult] = useState<HuntResult>();
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [picked, setPicked] = useState<number[]>([]);
  const [page, setPage] = useState(1);
  const saved = useResource<SavedSearch[]>("hunt/saved", [], false);
  const analyst = role !== "Viewer";
  const query = (p = page) => ({
    conditions: conds.filter((c) => c.op === "exists" || c.value.trim()).map((c) => ({ field: c.field, op: c.op, value: c.value.trim() })),
    match,
    start: new Date(range.start).toISOString(),
    end: new Date(range.end).toISOString(),
    page: p,
    size: 50,
  });
  async function search(p = 1) {
    setError(""); setNote(""); setPage(p);
    try {
      setResult(await call<HuntResult>("hunt/search", "POST", query(p)));
      setPicked([]);
    } catch (e) { setError(msg(e)); }
  }
  useEffect(() => { if (seed) void search(1); /* run the global-search query once */ // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seed]);
  function load(s: SavedSearch) {
    const q = s.query as { conditions?: Cond[]; match?: string };
    setConds((q.conditions || []).map((c) => ({ ...c, value: Array.isArray(c.value) ? c.value.join(", ") : String(c.value ?? "") })));
    setMatch(q.match || "all");
    setNote("“" + s.name + "” yüklendi; zaman aralığını seçip arayın.");
  }
  return (
    <div className="page">
      <div className="pagehead"><div><small>CYBERSHIELD / HUNTING</small><h1>Tehdit avı</h1></div></div>
      <div className="grid g3x">
        <Panel title="Sorgu" tip="Koşullar parametreli sorgulara çevrilir; ham SQL kabul edilmez. En fazla 10 koşul ve 366 gün.">
          <form className="stack" onSubmit={(e) => { e.preventDefault(); void search(1); }}>
            {conds.map((c, i) => (
              <div className="inline" key={i}>
                <select aria-label="Alan" value={c.field} onChange={(e) => setConds(conds.map((x, j) => (j === i ? { ...x, field: e.target.value } : x)))}>{Object.entries(FIELDS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
                <select aria-label="İşleç" value={c.op} onChange={(e) => setConds(conds.map((x, j) => (j === i ? { ...x, op: e.target.value } : x)))}>{Object.entries(OPS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
                {c.op !== "exists" && <input aria-label="Değer" value={c.value} maxLength={2000} onChange={(e) => setConds(conds.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />}
                <button type="button" className="ghost" aria-label="Koşulu kaldır" onClick={() => setConds(conds.filter((_, j) => j !== i))}>✕</button>
              </div>
            ))}
            <div className="inline">
              <button type="button" className="ghost" disabled={conds.length >= 10} onClick={() => setConds([...conds, { field: "src_ip", op: "eq", value: "" }])}>+ Koşul</button>
              <select aria-label="Eşleşme" value={match} onChange={(e) => setMatch(e.target.value)}><option value="all">Tümü (VE)</option><option value="any">Herhangi biri (VEYA)</option></select>
            </div>
            <div className="inline">
              <Field label="Başlangıç"><input type="datetime-local" required value={range.start} onChange={(e) => setRange({ ...range, start: e.target.value })} /></Field>
              <Field label="Bitiş"><input type="datetime-local" required value={range.end} onChange={(e) => setRange({ ...range, end: e.target.value })} /></Field>
            </div>
            <div className="inline">
              <button className="primary">Ara</button>
              <button type="button" className="ghost" disabled={!result} onClick={() => postDownload("hunt/search?format=csv", query(1), "CyberShield-hunt.csv").catch((e) => setError(msg(e)))}>CSV</button>
            </div>
          </form>
          {analyst && (
            <form className="inline" onSubmit={async (e) => {
              e.preventDefault();
              const f = form(e);
              try { await call("hunt/saved", "POST", { name: f.name, shared: f.shared === "on", query: query(1) }); setNote("Arama kaydedildi"); void saved.reload(); } catch (err) { setError(msg(err)); }
            }}>
              <input name="name" required minLength={2} maxLength={100} placeholder="Arama adı" aria-label="Arama adı" />
              <label><input type="checkbox" name="shared" /> Paylaşılan</label>
              <button className="ghost">Kaydet</button>
            </form>
          )}
          {error && <p role="alert" className="error">{error}</p>}
          {note && <p role="status" className="note">{note}</p>}
        </Panel>
        <Panel title="Kayıtlı aramalar">
          {!saved.data?.length ? <Empty>Kayıtlı arama yok.</Empty> : (
            <ul className="list">{saved.data.map((s) => (
              <li key={s.id}>
                <button className="link" onClick={() => load(s)}>{s.name}</button> <small className="muted">{s.owner}{s.shared ? " · paylaşılan" : ""}</small>
                {analyst && <button className="ghost" aria-label={s.name + " sil"} onClick={async () => { try { await call("hunt/saved/" + s.id, "DELETE"); void saved.reload(); } catch (e) { setError(msg(e)); } }}>Sil</button>}
              </li>
            ))}</ul>
          )}
        </Panel>
      </div>
      {result && (
        <div className="stack">
          <Panel title={"Zaman çizelgesi · " + result.total.toLocaleString("tr-TR") + " olay"}>
            {result.timeline.length ? <Bars title="Eşleşen olaylar" data={result.timeline.map((x) => ({ n: x.n }))} series={[["n", "info", "Olay"]]} labels={result.timeline.map((x) => (result.unit === "day" ? x.t.slice(0, 10) : x.t.slice(5, 16)))} /> : <Empty>Eşleşen olay yok.</Empty>}
          </Panel>
          <Panel title="Sonuçlar" actions={analyst && picked.length > 0 && <ToIncident ids={picked} />}>
            {!result.items.length ? <Empty>Eşleşen olay yok.</Empty> : (
              <>
                <div className="tablewrap"><table className="table compact">
                  <thead><tr>{analyst && <th><span className="sr">Seç</span></th>}<th>Zaman</th><th>IP</th><th>Hesap</th><th>Host</th><th>İşlem</th><th>Sonuç</th></tr></thead>
                  <tbody>{result.items.map((x) => (
                    <tr key={x.raw_id}>
                      {analyst && <td><input type="checkbox" aria-label={"Olay " + x.raw_id} checked={picked.includes(x.raw_id)} onChange={(e) => setPicked(e.target.checked ? [...picked, x.raw_id].slice(0, 100) : picked.filter((p) => p !== x.raw_id))} /></td>}
                      <td>{short(x.occurred_at)}</td>
                      <td className="mono">{x.src_ip ? <a href={"#intel/ip/" + x.src_ip}>{x.src_ip}</a> : "—"}</td>
                      <td>{x.account || "—"}</td><td>{x.host || "—"}</td><td>{x.action || "—"}</td><td>{x.outcome || "—"}</td>
                    </tr>
                  ))}</tbody>
                </table></div>
                <Pager page={result.page} size={result.size} total={result.total} go={(p) => void search(p)} />
              </>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}

function ToIncident({ ids }: { ids: number[] }) {
  const [error, setError] = useState("");
  return (
    <form className="inline" onSubmit={async (e) => {
      e.preventDefault();
      const f = form(e);
      try {
        const r = await call<{ id: number }>("hunt/incident", "POST", { title: f.title, severity: f.severity, raw_ids: ids });
        location.hash = "#incidents/" + r.id;
      } catch (err) { setError(msg(err)); }
    }}>
      <input name="title" required minLength={3} maxLength={200} placeholder={ids.length + " olaydan vaka başlığı"} aria-label="Vaka başlığı" />
      <select name="severity" aria-label="Önem" defaultValue="Orta">{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
      <button className="primary">Vaka oluştur</button>
      {error && <span role="alert" className="error">{error}</span>}
    </form>
  );
}

/* ---------- Detection rules ---------- */

type CustomRule = { key: string; version: number; enabled: boolean; author: string; note: string | null; created_at?: string; definition: Record<string, unknown> & { title: string; severity: string; category: string }; alerts_30d?: number };
type RuleStat = { rule: string; alerts: number; confidence: number; closed: number; false_positive: number; true_positive: number; precision: number | null; suppressed: number };
const TEMPLATE = {
  key: "ornek_kural",
  title: "Örnek: tek IP'den çok sayıda başarısız giriş",
  description: "",
  category: "custom",
  severity: "Orta",
  mitre: ["T1110"],
  conditions: [{ field: "outcome", op: "eq", value: "failure" }],
  match: "all",
  group_by: "src_ip",
  distinct: null,
  threshold: 10,
  window_seconds: 300,
};
const SAMPLE_EVENTS = JSON.stringify(Array.from({ length: 10 }, (_, i) => ({ occurred_at: new Date(Date.UTC(2026, 0, 1, 10, 0, i * 5)).toISOString(), src_ip: "192.0.2.10", account: "user" + i, action: "login", outcome: "failure" })), null, 1);

function RuleEditor({ initial, done }: { initial?: CustomRule; done: () => void }) {
  const [text, setText] = useState(JSON.stringify(initial?.definition || TEMPLATE, null, 2));
  const [events, setEvents] = useState(SAMPLE_EVENTS);
  const [out, setOut] = useState("");
  const [error, setError] = useState("");
  function parse() {
    try { return JSON.parse(text); } catch { throw new Error("Kural tanımı geçerli JSON değil"); }
  }
  return (
    <div className="grid g2">
      <div className="stack">
        <Field label="Kural tanımı (bildirimsel JSON, çalıştırılabilir kod kabul edilmez)"><textarea className="mono" rows={18} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} /></Field>
        <form className="inline" onSubmit={async (e) => {
          e.preventDefault();
          setError("");
          try { await call("rules/custom", "POST", { definition: parse(), enabled: true, note: form(e).note || "" }); done(); } catch (err) { setError(msg(err)); }
        }}>
          <input name="note" maxLength={300} placeholder="Sürüm notu" aria-label="Sürüm notu" />
          <button className="primary">Yeni sürüm yayımla</button>
        </form>
      </div>
      <div className="stack">
        <Field label="Sentetik test olayları (JSON dizi; hiçbir şey kaydedilmez)"><textarea className="mono" rows={12} value={events} onChange={(e) => setEvents(e.target.value)} spellCheck={false} /></Field>
        <button className="ghost" onClick={async () => {
          setError(""); setOut("");
          try {
            const r = await call<{ matched_events: number; alerts: { group: string; observed: number }[] }>("rules/custom/test", "POST", { definition: parse(), events: JSON.parse(events) });
            setOut(r.matched_events + " olay koşullarla eşleşti · " + (r.alerts.length ? r.alerts.map((a) => a.group + " → " + a.observed).join(", ") + " için alarm üretilirdi" : "alarm üretilmezdi"));
          } catch (err) { setError(err instanceof SyntaxError ? "Test olayları geçerli JSON değil" : msg(err)); }
        }}>Test et</button>
        {out && <p role="status" className="note">{out}</p>}
        {error && <p role="alert" className="error">{error}</p>}
      </div>
    </div>
  );
}

function Versions({ rule, admin, done }: { rule: string; admin: boolean; done: () => void }) {
  const { data, error, reload } = useResource<CustomRule[]>("rules/custom/" + rule, [rule], false);
  return (
    <View data={data} error={error} retry={reload}>
      {(d) => (
        <table className="table compact"><thead><tr><th>Sürüm</th><th>Durum</th><th>Yazar</th><th>Not</th><th>Zaman</th><th /></tr></thead>
          <tbody>{d.map((v, i) => (
            <tr key={v.version}><td>v{v.version}{i === 0 && " (güncel)"}</td><td>{v.enabled ? "Etkin" : "Devre dışı"}</td><td>{v.author}</td><td>{v.note || "—"}</td><td>{short(v.created_at)}</td>
              <td>{admin && i > 0 && <button className="ghost" onClick={async () => { await call("rules/custom/" + rule + "/rollback/" + v.version, "POST"); void reload(); done(); }}>Bu sürüme dön</button>}</td></tr>
          ))}</tbody></table>
      )}
    </View>
  );
}

export function Rules({ admin }: { admin: boolean }) {
  const custom = useResource<{ items: CustomRule[]; builtin: { key: string; title: string; category: string }[] }>("rules/custom", [], false);
  const stats = useResource<{ days: number; items: RuleStat[] }>("rules/stats", [], false);
  const policy = useResource<{ version: number; config: Record<string, unknown> & { disabled: string[] } }>("rules", [], false);
  const [editing, setEditing] = useState<CustomRule | "new">();
  const [history, setHistory] = useState("");
  const [error, setError] = useState("");
  async function toggleBuiltin(key: string) {
    if (!policy.data) return;
    const cur = policy.data.config.disabled || [];
    const config = { ...policy.data.config, disabled: cur.includes(key) ? cur.filter((k) => k !== key) : [...cur, key] };
    try { policy.setData(await call("rules", "PUT", config)); } catch (e) { setError(msg(e)); }
  }
  const statFor = (rule: string) => stats.data?.items.find((s) => s.rule === rule);
  return (
    <div className="page">
      <div className="pagehead"><div><small>CYBERSHIELD / DETECTION RULES</small><h1>Tespit kuralları</h1></div>
        {admin && <div className="tools"><button className="primary" onClick={() => setEditing(editing ? undefined : "new")}>{editing ? "Düzenleyiciyi kapat" : "Yeni özel kural"}</button></div>}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="stack">
        {editing && <Panel title={editing === "new" ? "Yeni özel kural" : editing.key + " · yeni sürüm"}><RuleEditor initial={editing === "new" ? undefined : editing} done={() => { setEditing(undefined); void custom.reload(); }} /></Panel>}
        <Panel title="Özel kurallar" tip="Her kaydetme yeni bir sürüm oluşturur; eski sürümlere geri dönülebilir. Alarm adları custom:<kurum>:<anahtar> biçimindedir.">
          <View data={custom.data} error={custom.error} retry={custom.reload}>
            {(d) => !d.items.length ? <Empty>Henüz özel kural yok.</Empty> : (
              <table className="table"><thead><tr><th>Anahtar</th><th>Başlık</th><th>Önem</th><th>Sürüm</th><th>Durum</th><th>30 gün alarm</th><th /></tr></thead>
                <tbody>{d.items.map((r) => (
                  <Fragment key={r.key}>
                    <tr><td className="mono">{r.key}</td><td>{r.definition.title}</td><td><Sev value={r.definition.severity} /></td><td>v{r.version}</td><td>{r.enabled ? "Etkin" : "Devre dışı"}</td><td>{r.alerts_30d}</td>
                      <td className="tools">
                        <button className="ghost" onClick={() => setHistory(history === r.key ? "" : r.key)}>Sürümler</button>
                        {admin && <button className="ghost" onClick={() => setEditing(r)}>Düzenle</button>}
                        {admin && <button className="ghost" onClick={async () => { try { await call("rules/custom/" + r.key + "/toggle", "POST"); void custom.reload(); } catch (e) { setError(msg(e)); } }}>{r.enabled ? "Devre dışı bırak" : "Etkinleştir"}</button>}
                      </td></tr>
                    {history === r.key && <tr><td colSpan={7}><Versions rule={r.key} admin={admin} done={custom.reload} /></td></tr>}
                  </Fragment>
                ))}</tbody></table>
            )}
          </View>
        </Panel>
        <Panel title={"Yerleşik kurallar ve etkinlik (" + (stats.data?.days || 30) + " gün)"} tip="Kesinlik = gerçek pozitif / (gerçek + yanlış pozitif), yalnız analist kararı verilmiş vakalardan hesaplanır.">
          <View data={custom.data} error={custom.error} retry={custom.reload}>
            {(d) => (
              <table className="table compact"><thead><tr><th>Kural</th><th>Kategori</th><th>Alarm</th><th>Ort. güven</th><th>Kapanan</th><th>GP / YP</th><th>Kesinlik</th><th>Bastırılan tekrar</th><th>Durum</th></tr></thead>
                <tbody>{d.builtin.map((b) => {
                  const s = statFor(b.key);
                  const off = policy.data?.config.disabled?.includes(b.key);
                  return (
                    <tr key={b.key}><td>{b.title} <small className="muted mono">{b.key}</small></td><td>{b.category}</td><td>{s?.alerts ?? 0}</td><td>{s ? s.confidence : "—"}</td><td>{s?.closed ?? 0}</td><td>{s ? s.true_positive + " / " + s.false_positive : "—"}</td><td>{s?.precision != null ? Math.round(s.precision * 100) + "%" : "—"}</td><td>{s?.suppressed ?? 0}</td>
                      <td>{admin ? <button className="ghost" onClick={() => void toggleBuiltin(b.key)}>{off ? "Devre dışı · etkinleştir" : "Etkin · kapat"}</button> : off ? "Devre dışı" : "Etkin"}</td></tr>
                  );
                })}</tbody></table>
            )}
          </View>
        </Panel>
      </div>
    </div>
  );
}

/* ---------- Playbooks ---------- */

type PbStep = { type: string; title: string; action?: string | null; when?: { field: string; op: string; value: string | number | string[] } | null };
type Playbook = { id: number; name: string; description: string | null; enabled: boolean; trigger: { rules: string[]; min_severity: string }; steps: PbStep[] };
const PB_ACTIONS = ["notify_admins", "flag_ip", "restrict_ip", "protect_account", "generate_report"];

function PlaybookEditor({ initial, done }: { initial?: Playbook; done: () => void }) {
  const [steps, setSteps] = useState<PbStep[]>(initial?.steps || [{ type: "task", title: "" }]);
  const [error, setError] = useState("");
  const set = (i: number, v: Partial<PbStep>) => setSteps(steps.map((x, j) => (j === i ? { ...x, ...v } : x)));
  return (
    <form className="stack" onSubmit={async (e) => {
      e.preventDefault();
      const f = form(e);
      setError("");
      const body = {
        name: f.name,
        description: f.description || "",
        enabled: f.enabled === "on",
        trigger: { rules: (f.rules || "").split(",").map((x) => x.trim()).filter(Boolean), min_severity: f.min_severity },
        steps: steps.map((x) => ({
          type: x.type,
          title: x.title,
          action: x.type === "response" ? x.action || "notify_admins" : null,
          when: x.when && String(x.when.value).trim() ? { ...x.when, value: x.when.field === "risk" ? Number(x.when.value) : x.when.op === "in" ? String(x.when.value).split(",").map((v) => v.trim()) : String(x.when.value) } : null,
        })),
      };
      try { await call("playbooks", "POST", body); done(); } catch (err) { setError(msg(err)); }
    }}>
      <div className="form grid g4">
        <Field label="Ad (aynı adla kaydetmek günceller)"><input name="name" required minLength={3} maxLength={100} defaultValue={initial?.name} readOnly={!!initial} /></Field>
        <Field label="Açıklama"><input name="description" maxLength={500} defaultValue={initial?.description || ""} /></Field>
        <Field label="Tetikleyen kurallar (virgülle, boş = tümü)"><input name="rules" defaultValue={(initial?.trigger.rules || []).join(", ")} /></Field>
        <Field label="En düşük önem"><select name="min_severity" defaultValue={initial?.trigger.min_severity || "Orta"}>{SEVERITIES.map((x) => <option key={x}>{x}</option>)}</select></Field>
      </div>
      <label><input type="checkbox" name="enabled" defaultChecked={initial?.enabled ?? true} /> Etkin</label>
      <ol className="stack">{steps.map((x, i) => (
        <li key={i} className="inline">
          <select aria-label="Adım türü" value={x.type} onChange={(e) => set(i, { type: e.target.value })}>{Object.entries(STEP).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
          <input aria-label="Adım başlığı" required minLength={2} maxLength={200} value={x.title} onChange={(e) => set(i, { title: e.target.value })} placeholder="Adım başlığı" />
          {x.type === "response" && <select aria-label="Yanıt eylemi" value={x.action || "notify_admins"} onChange={(e) => set(i, { action: e.target.value })}>{PB_ACTIONS.map((a) => <option key={a}>{a}</option>)}</select>}
          <select aria-label="Koşul alanı" value={x.when?.field || ""} onChange={(e) => set(i, { when: e.target.value ? { field: e.target.value, op: x.when?.op || "gte", value: x.when?.value ?? "" } : null })}>
            <option value="">Koşulsuz</option><option value="severity">Önem</option><option value="risk">Risk</option><option value="rule">Kural</option><option value="asset_criticality">Varlık kritikliği</option>
          </select>
          {x.when && <>
            <select aria-label="Koşul işleci" value={x.when.op} onChange={(e) => set(i, { when: { ...x.when!, op: e.target.value } })}><option value="gte">≥</option><option value="eq">=</option><option value="in">listede</option></select>
            <input aria-label="Koşul değeri" value={Array.isArray(x.when.value) ? x.when.value.join(", ") : String(x.when.value)} onChange={(e) => set(i, { when: { ...x.when!, value: e.target.value } })} />
          </>}
          <button type="button" className="ghost" aria-label="Yukarı taşı" disabled={i === 0} onClick={() => { const n = [...steps]; [n[i - 1], n[i]] = [n[i], n[i - 1]]; setSteps(n); }}>↑</button>
          <button type="button" className="ghost" aria-label="Adımı kaldır" disabled={steps.length < 2} onClick={() => setSteps(steps.filter((_, j) => j !== i))}>✕</button>
        </li>
      ))}</ol>
      <div className="inline">
        <button type="button" className="ghost" disabled={steps.length >= 25} onClick={() => setSteps([...steps, { type: "task", title: "" }])}>+ Adım</button>
        <button className="primary">Kaydet</button>
      </div>
      <p className="muted">Yanıt adımları her zaman mevcut onay akışından geçer; IP kısıtlama ve hesap koruma yönetici onayı ister.</p>
      {error && <p role="alert" className="error">{error}</p>}
    </form>
  );
}
type Run = { id: number; playbook: number; name: string; incident: number; status: string; dry_run: boolean; position: number; log: { step: number; title: string; result: string; detail?: string; at: string }[]; started_by: string; started_at: string; finished_at: string | null };
const RUN_STATE: Record<string, string> = { running: "Çalışıyor", waiting_approval: "Onay bekliyor", completed: "Tamamlandı", failed: "Başarısız", cancelled: "İptal edildi" };
const STEP: Record<string, string> = { task: "Görev", note: "Not", notify: "Bildirim", escalate: "Yükseltme", response: "Yanıt eylemi", approval: "Onay" };

function RunLog({ run }: { run: Run }) {
  return <ol className="runlog">{run.log.map((l, i) => <li key={i}><b>{l.title}</b> · {l.result}{l.detail ? " · " + l.detail : ""} <small className="muted">{short(l.at)}</small></li>)}</ol>;
}

export function Playbooks({ role }: { role: string }) {
  const pbs = useResource<Playbook[]>("playbooks");
  const runs = useResource<Run[]>("playbooks/runs");
  const [error, setError] = useState("");
  const [open, setOpen] = useState(0);
  const [editing, setEditing] = useState<Playbook | "new">();
  const admin = role === "Admin";
  async function act(path: string) {
    setError("");
    try { await call(path, "POST"); void runs.reload(); } catch (e) { setError(msg(e)); }
  }
  return (
    <div className="page">
      <div className="pagehead"><div><small>CYBERSHIELD / PLAYBOOKS</small><h1>Savunma playbook'ları</h1></div>
        {admin && <div className="tools"><button className="primary" onClick={() => setEditing(editing ? undefined : "new")}>{editing ? "Düzenleyiciyi kapat" : "Yeni playbook"}</button></div>}
      </div>
      <p className="muted">Playbook'lar yalnız tanımlı, savunma amaçlı adımlar içerir; keyfi komut çalıştırılamaz. Varsayılan çalıştırma kuru çalıştırmadır (simülasyon). Yanıt eylemleri mevcut onay akışından geçer.</p>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="stack">
        {editing && <Panel title={editing === "new" ? "Yeni playbook" : editing.name + " · düzenle"}><PlaybookEditor key={editing === "new" ? "new" : editing.id} initial={editing === "new" ? undefined : editing} done={() => { setEditing(undefined); void pbs.reload(); }} /></Panel>}
        <Panel title="Playbook'lar">
          <View data={pbs.data} error={pbs.error} retry={pbs.reload} empty={(d) => !d.length}>
            {(d) => (
              <div className="cards">{d.map((p) => (
                <article key={p.id} className="card">
                  <h3>{p.name} {!p.enabled && <span className="tag">Devre dışı</span>} {admin && <button className="ghost small" onClick={() => setEditing(p)}>Düzenle</button>}</h3>
                  <p className="muted">{p.description}</p>
                  <small>Tetik: {p.trigger.rules.join(", ") || "tüm kurallar"} · en az {p.trigger.min_severity}</small>
                  <ol>{p.steps.map((s, i) => <li key={i}>{STEP[s.type] || s.type}: {s.title}{s.action ? " (" + s.action + ")" : ""}</li>)}</ol>
                  {role !== "Viewer" && (
                    <form className="inline" onSubmit={async (e) => {
                      e.preventDefault();
                      const f = form(e);
                      setError("");
                      try { await call("playbooks/" + p.id + "/run", "POST", { incident: Number(f.incident), dry_run: f.live !== "on" }); void runs.reload(); } catch (err) { setError(msg(err)); }
                    }}>
                      <input name="incident" type="number" min={1} required placeholder="Vaka #" aria-label="Vaka numarası" />
                      {admin && <label title="Gerçek çalıştırma: yanıt eylemleri yine onay gerektirir"><input type="checkbox" name="live" /> Gerçek</label>}
                      <button className="ghost">Çalıştır</button>
                    </form>
                  )}
                </article>
              ))}</div>
            )}
          </View>
        </Panel>
        <Panel title="Çalıştırma geçmişi">
          <View data={runs.data} error={runs.error} retry={runs.reload}>
            {(d) => !d.length ? <Empty>Henüz çalıştırma yok.</Empty> : (
              <table className="table"><thead><tr><th>#</th><th>Playbook</th><th>Vaka</th><th>Mod</th><th>Durum</th><th>Adım</th><th>Başlatan</th><th /></tr></thead>
                <tbody>{d.map((r) => (
                  <Fragment key={r.id}>
                    <tr><td>{r.id}</td><td>{r.name}</td><td><a href={"#incidents/" + r.incident}>#{r.incident}</a></td><td>{r.dry_run ? "Kuru çalıştırma" : "Gerçek"}</td><td>{RUN_STATE[r.status] || r.status}</td><td>{r.position}</td><td>{r.started_by} · {short(r.started_at)}</td>
                      <td className="tools">
                        <button className="ghost" onClick={() => setOpen(open === r.id ? 0 : r.id)}>Günlük</button>
                        {admin && r.status === "waiting_approval" && <button className="ghost" onClick={() => void act("playbooks/runs/" + r.id + "/approve")}>Onayla</button>}
                        {admin && r.status === "failed" && <button className="ghost" onClick={() => void act("playbooks/runs/" + r.id + "/retry")}>Yeniden dene</button>}
                        {admin && ["running", "waiting_approval"].includes(r.status) && <button className="ghost danger" onClick={() => void act("playbooks/runs/" + r.id + "/cancel")}>İptal</button>}
                      </td></tr>
                    {open === r.id && <tr><td colSpan={8}><RunLog run={r} /></td></tr>}
                  </Fragment>
                ))}</tbody></table>
            )}
          </View>
        </Panel>
      </div>
    </div>
  );
}

/* ---------- Incident workspace ---------- */

type Workspace = {
  priority: string; tags: string[]; escalated: boolean; merged_into: number | null;
  sla: { due: string; overdue: boolean; breached: boolean; remaining_minutes: number | null };
  tasks: { id: number; title: string; done: boolean; done_by: string | null; source: string | null }[];
  links: { id: number; relation: string; other: number; title: string; status: string }[];
  assets: { id: number; name: string; value: string; criticality: string }[];
  activity: { occurred_at: string; action: string; outcome: string; src_ip: string | null; account: string | null; host: string | null }[];
  metrics: { time_to_detect_minutes: number | null; time_to_acknowledge_minutes: number | null; time_to_close_minutes: number | null };
  playbooks: { id: number; name: string }[];
};
const mins = (m: number | null) => (m == null ? "—" : m < 120 ? m + " dk" : (m / 60).toFixed(1) + " sa");

export function IncidentWorkspace({ id, canEdit, changed }: { id: number; canEdit: boolean; changed: () => void }) {
  const { data, error, reload } = useResource<Workspace>("incidents/" + id + "/workspace", [id]);
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<unknown>, done = "") {
    setNote("");
    try { await fn(); setNote(done); void reload(); changed(); } catch (e) { setNote(msg(e)); }
  }
  const box = (children: ReactNode, onSubmit: (f: Record<string, string>) => Promise<unknown>, done: string) => (
    <form className="inline" onSubmit={(e) => { e.preventDefault(); const f = form(e); const el = e.currentTarget; void run(() => onSubmit(f), done).then(() => el.reset()); }}>{children}</form>
  );
  return (
    <View data={data} error={error} retry={reload}>
      {(d) => (
        <div className="stack">
          {note && <p role="status" className="note">{note}</p>}
          <div className="stats inner">
            <Stat label="Öncelik" value={d.priority} hint={d.escalated ? "Yükseltildi" : ""} tone={d.priority === "P1" ? "crit" : ""} />
            <Stat label="SLA" value={d.sla.overdue ? "Gecikti" : d.sla.remaining_minutes != null ? mins(d.sla.remaining_minutes) + " kaldı" : d.sla.breached ? "Aşıldı" : "Karşılandı"} tone={d.sla.overdue ? "crit" : ""} hint={"Hedef: " + dt(d.sla.due)} />
            <Stat label="Tespit süresi" value={mins(d.metrics.time_to_detect_minutes)} tip="İlk olaydan ilk alarma kadar geçen süre" />
            <Stat label="Onay süresi" value={mins(d.metrics.time_to_acknowledge_minutes)} />
            <Stat label="Kapanış süresi" value={mins(d.metrics.time_to_close_minutes)} />
          </div>
          {d.merged_into && <p className="note">Bu vaka <a href={"#incidents/" + d.merged_into}>#{d.merged_into}</a> altında birleştirildi.</p>}
          {canEdit && !d.merged_into && (
            <Panel title="Sınıflandırma">
              {box(<>
                <select name="priority" aria-label="Öncelik" defaultValue={d.priority}>{["P1", "P2", "P3", "P4"].map((p) => <option key={p}>{p}</option>)}</select>
                <input name="tags" aria-label="Etiketler" defaultValue={d.tags.join(", ")} placeholder="Etiketler (virgülle)" />
                <button className="ghost">Kaydet</button>
              </>, (f) => call("incidents/" + id + "/meta", "PATCH", { priority: f.priority, tags: f.tags.split(",").map((t) => t.trim()).filter(Boolean) }), "Sınıflandırma kaydedildi")}
              {box(<><input name="reason" required minLength={3} maxLength={1000} placeholder="Yükseltme gerekçesi" aria-label="Yükseltme gerekçesi" /><button className="ghost">Yükselt</button></>, (f) => call("incidents/" + id + "/escalate", "POST", { reason: f.reason }), "Vaka yükseltildi; yöneticiler bilgilendirildi")}
              {box(<><input name="into" type="number" min={1} required placeholder="Hedef vaka #" aria-label="Birleştirilecek vaka" /><input name="note" required minLength={3} maxLength={1000} placeholder="Birleştirme notu" aria-label="Birleştirme notu" /><button className="ghost danger">Bu vakayı birleştir</button></>, (f) => call("incidents/" + id + "/merge", "POST", { into: Number(f.into), note: f.note }), "Vaka birleştirildi")}
            </Panel>
          )}
          <div className="grid g2">
            <Panel title={"Kontrol listesi (" + d.tasks.filter((t) => t.done).length + "/" + d.tasks.length + ")"}>
              {!d.tasks.length ? <Empty>Görev yok.</Empty> : (
                <ul className="list">{d.tasks.map((t) => (
                  <li key={t.id}><label><input type="checkbox" checked={t.done} disabled={!canEdit} onChange={() => void run(() => call("incidents/" + id + "/tasks/" + t.id, "PATCH", { done: !t.done }))} /> {t.title}</label>
                    <small className="muted">{t.source ? " · " + t.source : ""}{t.done_by ? " · " + t.done_by : ""}</small></li>
                ))}</ul>
              )}
              {canEdit && box(<><input name="title" required minLength={2} maxLength={200} placeholder="Yeni görev" aria-label="Yeni görev" /><button className="ghost">Ekle</button></>, (f) => call("incidents/" + id + "/tasks", "POST", { title: f.title }), "")}
            </Panel>
            <Panel title="Bağlantılı vakalar">
              {!d.links.length ? <Empty>Bağlantı yok.</Empty> : (
                <ul className="list">{d.links.map((l) => (
                  <li key={l.id}><a href={"#incidents/" + l.other}>#{l.other}</a> {l.title} <State value={l.status} /> <small className="muted">{l.relation}</small>
                    {canEdit && <button className="ghost" aria-label="Bağlantıyı kaldır" onClick={() => void run(() => call("incidents/" + id + "/links/" + l.id, "DELETE"))}>✕</button>}</li>
                ))}</ul>
              )}
              {canEdit && box(<>
                <input name="other" type="number" min={1} required placeholder="Vaka #" aria-label="Bağlanacak vaka" />
                <select name="relation" aria-label="İlişki"><option value="related">İlişkili</option><option value="duplicate">Yinelenen</option><option value="caused_by">Neden olan</option></select>
                <button className="ghost">Bağla</button>
              </>, (f) => call("incidents/" + id + "/links", "POST", { other: Number(f.other), relation: f.relation }), "")}
            </Panel>
            <Panel title="İç yorum">
              {canEdit ? box(<><input name="text" required maxLength={4000} placeholder="Yalnız ekip içi görünür" aria-label="İç yorum" /><button className="ghost">Yorum ekle</button></>, (f) => call("incidents/" + id + "/comments", "POST", { text: f.text }), "Yorum eklendi; zaman çizelgesinde görünür") : <Empty>Yorum eklemek için Analist rolü gerekir.</Empty>}
            </Panel>
            <Panel title="Önerilen playbook'lar">
              {!d.playbooks.length ? <Empty>Bu vakaya uyan playbook yok.</Empty> : (
                <ul className="list">{d.playbooks.map((p) => (
                  <li key={p.id}>{p.name} {canEdit && <button className="ghost" onClick={() => void run(() => call("playbooks/" + p.id + "/run", "POST", { incident: id, dry_run: true }), "Kuru çalıştırma başlatıldı; görevler listeye eklendi")}>Kuru çalıştır</button>}</li>
                ))}</ul>
              )}
            </Panel>
            <Panel title={"İlgili varlıklar (" + d.assets.length + ")"}>
              {!d.assets.length ? <Empty>Envanterde eşleşen varlık yok.</Empty> : <ul className="list">{d.assets.map((a) => <li key={a.id}><a href={"#assets/" + a.id}>{a.name}</a> <span className="mono">{a.value}</span> · {CRIT[a.criticality]}</li>)}</ul>}
            </Panel>
            <Panel title="Kullanıcı / kaynak etkinliği (son olaylar)">
              {!d.activity.length ? <Empty>Etkinlik yok.</Empty> : (
                <table className="table compact"><tbody>{d.activity.slice(0, 30).map((x, i) => <tr key={i}><td>{short(x.occurred_at)}</td><td>{x.action}</td><td>{x.outcome}</td><td className="mono">{x.src_ip}</td><td>{x.account}</td></tr>)}</tbody></table>
              )}
            </Panel>
          </div>
        </div>
      )}
    </View>
  );
}

/* ---------- Log sources ---------- */

type Source = { id: number; name: string; kind: string; description: string | null; last_seen: string | null; events: number; failures: number; disabled: boolean; health: string; active_keys: number; failed_batches: number };
const HEALTH: Record<string, [string, string]> = { ok: ["Sağlıklı", "low"], stale: ["Sessiz", "high"], waiting: ["Veri bekleniyor", ""], disabled: ["Devre dışı", "crit"] };

export function Sources({ admin }: { admin: boolean }) {
  const { data, error, reload } = useResource<Source[]>("sources");
  const [token, setToken] = useState("");
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<{ token?: string } | unknown>) {
    setNote(""); setToken("");
    try { const r = (await fn()) as { token?: string }; if (r?.token) setToken(r.token); void reload(); } catch (e) { setNote(msg(e)); }
  }
  return (
    <Panel title="Log kaynakları" tip="Her kaynak kendi kapsamlı anahtarını kullanır. Döndürmede eski anahtar 60 dakika daha geçerlidir.">
      <View data={data} error={error} retry={reload}>
        {(d) => !d.length ? <Empty>Kayıtlı kaynak yok.</Empty> : (
          <table className="table compact"><thead><tr><th>Ad</th><th>Tür</th><th>Sağlık</th><th>Son veri</th><th>Olay</th><th>Hatalı satır</th><th>Başarısız iş</th><th>Anahtar</th>{admin && <th />}</tr></thead>
            <tbody>{d.map((s) => (
              <tr key={s.id}><td>{s.name}</td><td>{s.kind}</td><td><span className={"tag " + HEALTH[s.health]?.[1]}>{HEALTH[s.health]?.[0] || s.health}</span></td><td>{short(s.last_seen)}</td><td>{s.events}</td><td>{s.failures}</td>
                <td>{s.failed_batches ? <a href="#logs" onClick={() => window.dispatchEvent(new CustomEvent("shield:failed"))}>{s.failed_batches}</a> : 0}</td><td>{s.active_keys}</td>
                {admin && <td className="tools"><button className="ghost" onClick={() => void run(() => call("sources/" + s.id + "/rotate", "POST"))}>Anahtarı döndür</button><button className="ghost" onClick={() => void run(() => call("sources/" + s.id + "/disable", "POST"))}>{s.disabled ? "Etkinleştir" : "Devre dışı bırak"}</button></td>}</tr>
            ))}</tbody></table>
        )}
      </View>
      {admin && (
        <form className="inline" onSubmit={(e) => { e.preventDefault(); const f = form(e); const el = e.currentTarget; void run(() => call("sources", "POST", f)).then(() => el.reset()); }}>
          <input name="name" required minLength={2} maxLength={100} pattern="[\w .:@/-]+" placeholder="Kaynak adı" aria-label="Kaynak adı" />
          <select name="kind" aria-label="Kaynak türü">{["linux", "windows", "nginx", "json", "syslog", "csv", "apache", "auditd", "firewall", "vpn", "cloudtrail", "gcp_audit", "app_auth"].map((k) => <option key={k}>{k}</option>)}</select>
          <input name="description" maxLength={300} placeholder="Açıklama" aria-label="Açıklama" />
          <button className="ghost">Kaynak ekle</button>
        </form>
      )}
      {token && <p role="status" className="note">Yeni anahtar (yalnız bir kez gösterilir): <code className="mono">{token}</code></p>}
      {note && <p role="alert" className="error">{note}</p>}
    </Panel>
  );
}

export function RetryBatch({ batch, done }: { batch: string; done: () => void }) {
  const [state, setState] = useState("");
  return (
    <span className="inline">
      <button className="ghost" disabled={state === "busy"} onClick={async (e) => {
        e.preventDefault();
        setState("busy");
        try { await call("batches/" + encodeURIComponent(batch) + "/retry", "POST"); setState("İş yeniden kuyruğa alındı"); done(); } catch (err) { setState(msg(err)); }
      }}>İşi yeniden dene</button>
      {state && state !== "busy" && <small role="status">{state}</small>}
    </span>
  );
}

/* ---------- Notification settings ---------- */

type Prefs = { min_severity: string; assignments: boolean; sla: boolean };
type Channel = { id: number; kind: string; name: string; target: string; min_severity: string; enabled: boolean };
type Delivery = { id: number; channel: number; status: string; attempts: number; error: string | null; created_at: string };

export function NotificationSettings({ admin }: { admin: boolean }) {
  const prefs = useResource<Prefs>("notifications/prefs", [], false);
  const chans = useResource<{ items: Channel[]; deliveries: Delivery[]; external_enabled: boolean }>(admin ? "notifications/channels" : null, [], false);
  const [note, setNote] = useState("");
  async function run(fn: () => Promise<unknown>, done: string) {
    setNote("");
    try { await fn(); setNote(done); void chans.reload(); } catch (e) { setNote(msg(e)); }
  }
  return (
    <div className="stack">
      <Panel title="Bildirim tercihlerim">
        <View data={prefs.data} error={prefs.error} retry={prefs.reload}>
          {(p) => (
            <form className="inline" onSubmit={(e) => { e.preventDefault(); const f = form(e); void run(() => call("notifications/prefs", "PUT", { min_severity: f.min_severity, assignments: f.assignments === "on", sla: f.sla === "on" }), "Tercihler kaydedildi"); }}>
              <Field label="En düşük önem"><select name="min_severity" defaultValue={p.min_severity}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
              <label><input type="checkbox" name="assignments" defaultChecked={p.assignments} /> Atamalar</label>
              <label><input type="checkbox" name="sla" defaultChecked={p.sla} /> SLA ihlalleri</label>
              <button className="ghost">Kaydet</button>
            </form>
          )}
        </View>
      </Panel>
      {admin && (
        <Panel title="Harici kanallar (webhook / e-posta)" tip="Kanallar varsayılan olarak kapalıdır. Gönderim için hem kanalın etkin olması hem de sunucuda CS_EXTERNAL_NOTIFICATIONS=1 ayarı gerekir. Webhook hedefleri yalnız HTTPS, 443 ve genel IP adresleri olabilir.">
          <View data={chans.data} error={chans.error} retry={chans.reload}>
            {(d) => (
              <div className="stack">
                <p className={d.external_enabled ? "note" : "muted"}>{d.external_enabled ? "Harici gönderim sunucuda açık." : "Harici gönderim sunucuda kapalı; teslimatlar kuyrukta bekler, gönderilmez."}</p>
                {!d.items.length ? <Empty>Kanal yok.</Empty> : (
                  <table className="table compact"><thead><tr><th>Ad</th><th>Tür</th><th>Hedef</th><th>En düşük önem</th><th>Durum</th><th /></tr></thead>
                    <tbody>{d.items.map((c) => <tr key={c.id}><td>{c.name}</td><td>{c.kind}</td><td className="mono">{c.target}</td><td>{c.min_severity}</td><td>{c.enabled ? "Etkin" : "Kapalı"}</td>
                      <td><button className="ghost" onClick={() => void run(() => call("notifications/channels/" + c.id + "/toggle", "POST"), "")}>{c.enabled ? "Kapat" : "Etkinleştir"}</button></td></tr>)}</tbody></table>
                )}
                <form className="inline" onSubmit={(e) => { e.preventDefault(); const f = form(e); const el = e.currentTarget; void run(() => call("notifications/channels", "POST", { ...f, enabled: false }), "Kanal eklendi (kapalı)").then(() => el.reset()); }}>
                  <select name="kind" aria-label="Kanal türü"><option value="webhook">Webhook</option><option value="email">E-posta</option></select>
                  <input name="name" required minLength={2} maxLength={100} placeholder="Ad" aria-label="Kanal adı" />
                  <input name="target" required minLength={3} maxLength={500} placeholder="https://… veya e-posta" aria-label="Hedef" />
                  <select name="min_severity" aria-label="En düşük önem" defaultValue="Kritik">{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select>
                  <button className="ghost">Kanal ekle</button>
                </form>
                <h3>Teslimat geçmişi</h3>
                {!d.deliveries.length ? <Empty>Teslimat yok.</Empty> : (
                  <table className="table compact"><thead><tr><th>#</th><th>Kanal</th><th>Durum</th><th>Deneme</th><th>Hata</th><th>Zaman</th></tr></thead>
                    <tbody>{d.deliveries.map((x) => <tr key={x.id}><td>{x.id}</td><td>{x.channel}</td><td>{x.status}</td><td>{x.attempts}</td><td>{x.error || "—"}</td><td>{short(x.created_at)}</td></tr>)}</tbody></table>
                )}
                {d.deliveries.some((x) => x.status === "failed") && <button className="ghost" onClick={() => void run(() => call("notifications/retry", "POST"), "Başarısız teslimatlar yeniden kuyruğa alındı")}>Başarısız teslimatları yeniden dene</button>}
              </div>
            )}
          </View>
          {note && <p role="status" className="note">{note}</p>}
        </Panel>
      )}
      {!admin && note && <p role="status" className="note">{note}</p>}
    </div>
  );
}

/* ---------- Compliance mapping ---------- */

type Control = { id: string; title: string; iso: string[]; nist: string[]; cis: string[]; status: string; note: string };
const CSTATE: Record<string, [string, string]> = { implemented: ["Karşılanıyor", "low"], partial: ["Kısmi", "high"], missing: ["Eksik", "crit"] };

export function Compliance() {
  const { data, error, reload } = useResource<{ disclaimer: string; summary: Record<string, number>; evidence: Record<string, number | null>; controls: Control[] }>("compliance", [], false);
  return (
    <Panel title="Kontrol eşlemesi (ISO 27001 · NIST CSF · CIS)" tip="Platform yeteneklerinin kontrollerle öz değerlendirme eşlemesi.">
      <View data={data} error={error} retry={reload}>
        {(d) => (
          <div className="stack">
            <p className="muted">{d.disclaimer}</p>
            <p>
              {Object.entries(d.summary).map(([k, v]) => <span key={k} className={"tag " + CSTATE[k][1]}>{CSTATE[k][0]}: {v}</span>)}{" "}
              <small className="muted">Kanıt: son 24 sa {d.evidence.events_24h} olay · {d.evidence.sources} kaynak · {d.evidence.custom_rules} özel kural · 30 günde {d.evidence.audit_records_30d} denetim kaydı · log saklama {d.evidence.retention_days} gün · denetim saklama {d.evidence.audit_days} gün</small>
            </p>
            <table className="table compact"><thead><tr><th>Alan</th><th>ISO/IEC 27001</th><th>NIST CSF 2.0</th><th>CIS v8</th><th>Durum</th><th>Açıklama</th></tr></thead>
              <tbody>{d.controls.map((c) => <tr key={c.id}><td>{c.title}</td><td>{c.iso.join(", ")}</td><td>{c.nist.join(", ")}</td><td>{c.cis.join(", ")}</td><td><span className={"tag " + CSTATE[c.status][1]}>{CSTATE[c.status][0]}</span></td><td>{c.note}</td></tr>)}</tbody></table>
          </div>
        )}
      </View>
    </Panel>
  );
}

/* ---------- Audit search, export and hash-chain verification ---------- */

export function AuditTools<T>({ onResults }: { onResults: (rows: T[]) => void }) {
  const [filter, setFilter] = useState<Record<string, string>>({});
  const [note, setNote] = useState("");
  const [chain, setChain] = useState<{ checked: number; intact: boolean; broken_at: number | null; head: string }>();
  const params = (f: Record<string, string>) => qs({ ...f, start: f.start ? new Date(f.start).toISOString() : "", end: f.end ? new Date(f.end).toISOString() : "" });
  return (
    <div className="stack">
      <form className="inline" onSubmit={async (e) => {
        e.preventDefault();
        const f = form(e);
        setFilter(f); setNote("");
        try { onResults(await call<T[]>("audit?" + params(f))); } catch (err) { setNote(msg(err)); }
      }}>
        <input name="q" placeholder="Ara (işlem, hedef)" aria-label="Denetim kaydında ara" maxLength={100} />
        <input name="actor" placeholder="Kullanıcı" aria-label="Kullanıcı" maxLength={50} />
        <select name="category" aria-label="Kategori" defaultValue=""><option value="">Tüm kategoriler</option>{["access", "rules", "incident", "playbook", "hunt", "asset", "ingestion", "notification"].map((c) => <option key={c}>{c}</option>)}</select>
        <input name="start" type="datetime-local" aria-label="Başlangıç" />
        <input name="end" type="datetime-local" aria-label="Bitiş" />
        <button>Ara</button>
        <button type="button" className="ghost" onClick={() => download("audit/export?" + params(filter), "CyberShield-audit.csv").catch((e) => setNote(msg(e)))}>CSV</button>
        <button type="button" className="ghost" onClick={async () => { setNote(""); try { setChain(await call("audit/verify")); } catch (e) { setNote(msg(e)); } }}>Bütünlüğü doğrula</button>
      </form>
      {chain && (
        <p role="status" className={chain.intact ? "note" : "error"}>
          {chain.intact ? `Hash zinciri sağlam · ${chain.checked} kayıt doğrulandı.` : `Hash zinciri ${chain.broken_at}. kayıtta bozuk: kayıt değiştirilmiş, silinmiş veya sırası bozulmuş.`}{" "}
          <small className="mono">Baş özet: {chain.head}</small>
        </p>
      )}
      {note && <p role="alert" className="error">{note}</p>}
    </div>
  );
}

/* ---------- Dashboard: SLA and analyst workload ---------- */

type Sla = { active: number; overdue_count: number; compliance: number | null; closed: number; closed_within_sla: number; overdue: { id: number; title: string; severity: string; owner: string | null; due: string }[]; workload: { owner: string | null; active: number; overdue: number }[] };

export function SlaWorkload() {
  const { data, error, reload } = useResource<Sla>("sla");
  return (
    <div className="grid g3">
      <Panel title="SLA durumu (son 90 gün)" tip="Hedef süreler önem derecesine göre ayarlardan gelir. Uyum oranı yalnız kapanmış vakalardan hesaplanır.">
        <View data={data} error={error} retry={reload}>
          {(d) => (
            <div className="stack">
              <div className="stats inner">
                <Stat label="Geciken vaka" value={d.overdue_count} tone={d.overdue_count ? "crit" : ""} hint={d.active + " aktif vaka"} />
                <Stat label="SLA uyumu" value={d.compliance == null ? "—" : d.compliance + "%"} hint={d.closed_within_sla + " / " + d.closed + " kapanan vaka"} />
              </div>
              {d.overdue.length > 0 && <ul className="list">{d.overdue.slice(0, 5).map((x) => <li key={x.id}><a href={"#incidents/" + x.id}>#{x.id}</a> {x.title} <Sev value={x.severity} /> <small className="muted">{x.owner || "atanmamış"} · hedef {short(x.due)}</small></li>)}</ul>}
            </div>
          )}
        </View>
      </Panel>
      <Panel className="span2" title="Analist iş yükü" tip="Aktif (çözülmemiş) ana vakaların sorumluya göre dağılımı.">
        <View data={data} error={error} retry={reload}>
          {(d) => !d.workload.length ? <Empty>Aktif vaka yok.</Empty> : (
            <table className="table compact"><thead><tr><th>Sorumlu</th><th>Aktif vaka</th><th>Geciken</th></tr></thead>
              <tbody>{d.workload.map((w) => <tr key={w.owner || "-"}><td>{w.owner || <i>Atanmamış</i>}</td><td>{w.active}</td><td className={w.overdue ? "crit" : ""}>{w.overdue}</td></tr>)}</tbody></table>
          )}
        </View>
      </Panel>
    </div>
  );
}

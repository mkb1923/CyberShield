import { ui } from "./i18n";
import { useEffect, useState } from "react";
import { Alert, SEVERITIES, call, download, dt, qs, short, useResource } from "./api";
import { Empty, Field, Panel, RiskBar, RiskBreakdown, Sev, State, Tip, View } from "./ui";

type Policy = { version: number; config: Record<string, number | boolean | string[]> };
type Catalog = Record<string, { title: string; category: string }>;

const GROUPS: [string, string, [string, string, string][]][] = [
  [
    "Kimlik doğrulama",
    "Kaba kuvvet, parola püskürtme, kimlik bilgisi doldurma ve yeni kaynak girişleri.",
    [
      ["window_seconds", "Pencere (saniye)", "Kimlik doğrulama ve 401/403 kuralları için kayan pencere."],
      ["failures", "Başarısız giriş eşiği", "Aynı IP veya hesapta pencere içinde bu sayıya ulaşınca kaba kuvvet alarmı."],
      ["distinct_accounts", "Farklı hesap (püskürtme)", "Aynı IP'den bu kadar farklı hesapta başarısız giriş."],
      ["brute_weight", "Kaba kuvvet puanı", "Kural ağırlığı (0–80)."],
      ["spray_weight", "Parola püskürtme puanı", "Kural ağırlığı (0–80)."],
      ["success_weight", "Başarı sonrası kritik puan", "Kritik kurallar en az 75 alır."],
      ["stuffing_accounts", "Doldurma: farklı hesap", "Dağıtık kimlik bilgisi doldurma için hesap eşiği."],
      ["stuffing_ips", "Doldurma: farklı IP", "Saldırının dağıtık sayılması için en az IP sayısı."],
      ["stuffing_weight", "Doldurma puanı", ""],
      ["new_source_history", "Yeni kaynak: geçmiş giriş", "Hesabın bilinen IP'lerden en az bu kadar başarılı girişi olmalı."],
      ["new_source_weight", "Yeni kaynak puanı", ""],
    ],
  ],
  [
    "Web ve istek analizi",
    "SQLi/XSS/dizin geçişi imzaları, istek seli, yetkisiz erişim ve hassas yol taraması.",
    [
      ["web_weight", "Web saldırısı puanı", ""],
      ["web_min_signal", "İmza sinyal eşiği", "Tek zayıf gösterge alarm üretmez; kategori sinyal toplamı bu değere ulaşmalı (yanlış pozitif azaltma)."],
      ["request_window_seconds", "İstek penceresi (saniye)", ""],
      ["request_threshold", "İstek seli eşiği", "Aynı IP'den pencere içindeki HTTP istek sayısı."],
      ["flood_weight", "İstek seli puanı", ""],
      ["unauthorized_threshold", "401/403 eşiği", ""],
      ["unauthorized_weight", "Yetkisiz erişim puanı", ""],
      ["probe_threshold", "Hassas yol eşiği", "Pencere içinde denenen farklı hassas yol sayısı."],
      ["probe_weight", "Tarama puanı", ""],
    ],
  ],
  [
    "İstihbarat, anomali ve korelasyon",
    "",
    [
      ["ioc_weight", "Gösterge eşleşmesi puanı", "Yalnız doğrulanmış göstergeler alarm üretir."],
      ["anomaly_weight", "Anomali puanı", ""],
      ["anomaly_min_volume", "Anomali en az hacim", "Isolation Forest sapması bu saatlik hacmin altında alarm üretmez."],
      ["correlation_seconds", "Korelasyon penceresi (saniye)", "Ortak IP/hesap paylaşan alarmlar bu süre içinde aynı vakada birleşir. 0 kapatır."],
    ],
  ],
];
const LIMITS: Record<string, [number, number]> = {
  window_seconds: [1, 86400], failures: [2, 10000], distinct_accounts: [2, 10000], success_weight: [75, 80],
  web_min_signal: [10, 100], request_window_seconds: [1, 3600], request_threshold: [10, 1000000],
  unauthorized_threshold: [2, 100000], probe_threshold: [2, 1000], stuffing_accounts: [3, 100000],
  stuffing_ips: [2, 100000], new_source_history: [1, 1000], anomaly_min_volume: [1, 1000000], correlation_seconds: [0, 604800],
};

function Rules() {
  const { data, error, reload, setData } = useResource<Policy>("rules", [], false);
  const [msg, setMsg] = useState("");
  return (
    <Panel title={ui("Tespit kuralları") + (data ? ui(" · sürüm ") + data.version : "")} tip={ui("Her kayıt yeni bir sürüm oluşturur; sonraki işlenen log partisinden itibaren geçerlidir. Serbest ifade veya SQL kabul edilmez.")}>
      <View data={data} error={error} retry={reload}>
        {(p) => (
          <form
            key={p.version}
            className="form"
            onSubmit={async (ev) => {
              ev.preventDefault();
              const f = new FormData(ev.currentTarget);
              const config: Record<string, unknown> = {};
              Object.entries(p.config).forEach(([k, v]) => {
                config[k] = Array.isArray(v) ? String(f.get(k) || "").split(/[\s,]+/).filter(Boolean) : Number(f.get(k));
              });
              setMsg("");
              try {
                setData(await call<Policy>("rules", "PUT", config));
                setMsg(ui("Yeni sürüm kaydedildi."));
              } catch (e) {
                setMsg("Kaydedilemedi: " + (e instanceof Error ? e.message : ""));
              }
            }}
          >
            {GROUPS.map(([title, desc, fields]) => (
              <fieldset key={title}>
                <legend>{ui(title)}</legend>
                {desc && <p className="muted">{ui(desc)}</p>}
                <div className="grid g4">
                  {fields.map(([k, label, tip]) => (
                    <Field key={k} label={ui(label)} tip={tip ? ui(tip) : undefined}>
                      <input name={k} type="number" required defaultValue={Number(p.config[k])} min={(LIMITS[k] || [0, 80])[0]} max={(LIMITS[k] || [0, 80])[1]} />
                    </Field>
                  ))}
                </div>
              </fieldset>
            ))}
            <fieldset>
              <legend>{ui("İzin listesi")}</legend>
              <Field label={ui("Tespit dışı ağlar (CIDR, virgülle)")} tip={ui("İzleme sistemleri, tarayıcılar gibi bilinen meşru kaynaklar. Tüm dedektörler bu kaynakları atlar ve bu adreslere IP kısıtlaması uygulanamaz.")}>
                <input name="allowlist" defaultValue={(p.config.allowlist as string[]).join(", ")} placeholder="10.0.0.0/8, 192.0.2.10" />
              </Field>
            </fieldset>
            <button className="primary">{ui("Yeni sürümü kaydet")}</button>
            {msg && <p role="status" className="note">{msg}</p>}
          </form>
        )}
      </View>
    </Panel>
  );
}

type Finding = { raw_id: number; src_ip: string; training: number; reason: string; score: number; occurred_at: string };
type Cluster = { src_ip: string | null; reason: string; events: number; score: number; occurred_at: string };
type Analysis = { latest: Finding | null; findings: Finding[]; clusters: Cluster[]; ips: { src_ip: string; events: number; location: string | null; reputation: number | null; first: string; last: string }[] };

function Insights() {
  const { data, error, reload } = useResource<Analysis>("insights");
  return (
    <Panel title={ui("Anomali analizi ve IP geçmişi")} tip={ui("Isolation Forest modeli, en az 48 IP-saat örneğinden sonra saat, hacim ve konum sıklığından sapmayı ölçer.")}>
      <View data={data} error={error} retry={reload}>
        {(d) => (
          <div className="grid g2">
            <div>
              <h3>{ui("Son anomali kümeleri")}</h3>
              <p className="muted">
                {!d.latest ? ui("Henüz analiz edilmiş olay yok.") : d.latest.training < 48 ? ui("Model bekliyor · ") + d.latest.training + "/48 geçmiş IP-saat örneği" : ui("Eğitim örneği · ") + d.latest.training}
              </p>
              {!d.clusters.length ? (
                <Empty>{ui("Bulgu yok.")}</Empty>
              ) : (
                <ul className="list">
                  {d.clusters.map((f, i) => (
                    <li key={i}>
                      <span className="mono">{f.src_ip || "IP yok"}</span> · {f.events} {ui("olay · en yüksek sapma")} {Number(f.score).toFixed(2)} {ui("· son")} {short(f.occurred_at)}
                      <br />
                      <small className="muted">{f.reason}</small>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h3>{ui("En çok olay görülen 20 kaynak")}</h3>
              {!d.ips.length ? (
                <Empty>{ui("IP kaydı yok.")}</Empty>
              ) : (
                <table className="table compact">
                  <thead>
                    <tr>
                      <th>{ui("IP")}</th>
                      <th>{ui("Olay")}</th>
                      <th>{ui("Konum")}</th>
                      <th>{ui("İtibar")}</th>
                      <th>{ui("Aralık")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.ips.map((x, i) => (
                      <tr key={i}>
                        <td className="mono">
                          <a href={"#intel/ip/" + x.src_ip}>{x.src_ip}</a>
                        </td>
                        <td>{x.events}</td>
                        <td>{x.location ?? "bilinmiyor"}</td>
                        <td>{x.reputation ?? "bilinmiyor"}</td>
                        <td>
                          {x.first.slice(0, 10)} – {x.last.slice(0, 10)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}
      </View>
    </Panel>
  );
}

function AlertRow({ a }: { a: Alert }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr onClick={() => setOpen(!open)} aria-expanded={open} className="clickable">
        <td>
          <Sev value={a.severity} score={a.score} />
        </td>
        <td>
          <button className="detail-toggle" aria-expanded={open}>{ui(a.title)}</button>
          <br />
          <small className="muted">{a.details?.explanation}</small>
        </td>
        <td className="mono">{a.group_key}</td>
        <td>{a.confidence ?? "—"}%</td>
        <td>
          <RiskBar risk={a.risk_now} compact />
        </td>
        <td>
          <a href={"#incidents/" + a.incident} onClick={(e) => e.stopPropagation()}>
            #{a.incident}
          </a>{" "}
          <State value={a.status} />
        </td>
        <td title={dt(a.occurred_at)}>{short(a.occurred_at)}</td>
      </tr>
      {open && (
        <tr className="expanded">
          <td colSpan={7}>
            <div className="grid g3">
              <div>
                <h3>{ui("Risk bileşenleri")}</h3>
                <RiskBreakdown risk={a.risk_now} />
              </div>
              <div>
                <h3>{ui("Kanıt ve kaynak")}</h3>
                <ul className="kv">
                  <li>
                    <span>{ui("Boyut")}</span>
                    <b>{a.dimension === "src_ip" ? ui("Kaynak IP") : a.dimension === "account" ? ui("Hesap") : a.dimension}</b>
                  </li>
                  <li>
                    <span>{ui("Gözlem / eşik")}</span>
                    <b>
                      {a.observed} / {a.threshold}
                    </b>
                  </li>
                  <li>
                    <span>{ui("Bastırılan tekrar")}</span>
                    <b>{a.duplicates || 0}</b>
                  </li>
                  <li>
                    <span>{ui("Tespit")}</span>
                    <b>{dt(a.detected_at)}</b>
                  </li>
                  <li>
                    <span>{ui("Kural sürümü")}</span>
                    <b>{a.version}</b>
                  </li>
                  <li>
                    <span>{ui("İstihbarat")}</span>
                    <b>{a.details?.intel === "verified" ? ui("Doğrulanmış gösterge") : ui("Sezgisel tespit")}</b>
                  </li>
                </ul>
                {a.details?.anomaly_score != null && <p>
                  <b>{ui("corr.deviation")} {a.details.anomaly_score}/100</b> · {ui("corr.coverage")} {a.details.coverage_pct}% ({a.details.history_days}/{a.details.learning_days})
                </p>}
                {a.rule.startsWith("corr_") && !!a.details?.evidence?.length && <details>
                  <summary>{ui("corr.witnesses")} · {a.details.group_count} {(a.details.evidence_truncated || a.details.raw_links_truncated) && ui("corr.partial")}</summary>
                  <ol className="observations" data-no-translate>{a.details.evidence.map(x =>
                    <li key={x.alert_id + ":" + x.source}>#{x.alert_id} · {x.rule} · {x.source}<div>{dt(x.first)}{x.last && x.last !== x.first ? " – " + dt(x.last) : ""}</div></li>
                  )}</ol>
                </details>}
                {a.details?.signatures && a.details.signatures.length > 0 && <p>{ui("İmzalar:")} {a.details.signatures.join(", ")}</p>}
                {a.details?.samples && a.details.samples.length > 0 && <pre>{a.details.samples.join("\n")}</pre>}
                <p className="muted">{ui("Kanıt satırları:")} {a.evidence.slice(0, 40).join(", ")}{a.evidence.length > 40 ? " …" : ""}</p>
              </div>
              <div>
                <h3>
                  {ui("MITRE ATT&CK")} <Tip text="Sezgisel eşleme" />
                </h3>
                {!a.mitre.length ? <p className="muted">{ui("Eşleme yok.")}</p> : a.mitre.map((t) => <p key={t.id}><b className="mono">{t.id}</b> {t.name} <small>{t.tactic}</small></p>)}
                <h3>{ui("Önerilen adımlar")}</h3>
                <ol className="recs">
                  {a.recommendations.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ol>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export default function Threats({ admin }: { admin: boolean }) {
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [items, setItems] = useState<Alert[]>();
  const [error, setError] = useState("");
  const [more, setMore] = useState(false);
  const catalog = useResource<Catalog>("catalog", [], false).data;
  const query = qs(filters);
  async function load(before?: number) {
    setError("");
    try {
      const page = await call<Alert[]>("alerts?" + qs({ ...filters, before }));
      setItems((old) => (before ? [...(old || []), ...page] : page));
      setMore(page.length === 50);
    } catch (e) {
      setError(e instanceof Error ? e.message : ui("Hata"));
    }
  }
  useEffect(() => {
    void load();
    const fn = () => void load();
    window.addEventListener("shield:refresh", fn);
    return () => window.removeEventListener("shield:refresh", fn);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);
  const set = (k: string, v: string) => setFilters((f) => ({ ...f, [k]: v }));
  return (
    <div className="page">
      <div className="pagehead">
        <div>
          <small>{ui("CYBERSHIELD / THREATS")}</small>
          <h1>{ui("Tehditler")}</h1>
        </div>
        <div className="tools">
          <button className="ghost" onClick={() => download("alerts/export?format=csv" + (filters.rule ? "&rule=" + filters.rule : ""), "CyberShield-alerts.csv").catch((e) => setError(e.message))}>
            {ui("CSV")}
          </button>
          <button className="ghost" onClick={() => download("alerts/export?format=json" + (filters.rule ? "&rule=" + filters.rule : ""), "CyberShield-alerts.json").catch((e) => setError(e.message))}>
            {ui("JSON")}
          </button>
          <button className="ghost" onClick={() => load()}>
            {ui("Alarmları yenile")}
          </button>
        </div>
      </div>
      <div className="filters">
        <input type="search" aria-label={ui("Kaynak ara")} placeholder={ui("IP, hesap veya anahtar")} onChange={(e) => set("q", e.target.value)} />
        <select aria-label={ui("Kural")} value={filters.rule || ""} onChange={(e) => set("rule", e.target.value)}>
          <option value="">{ui("Tüm kurallar")}</option>
          {catalog &&
            Object.entries(catalog)
              .filter(([k]) => k !== "manual_report")
              .map(([k, v]) => (
                <option key={k} value={k}>
                  {ui(v.title)}
                </option>
              ))}
        </select>
        <select aria-label={ui("Önem")} value={filters.severity || ""} onChange={(e) => set("severity", e.target.value)}>
          <option value="">{ui("Tüm önem dereceleri")}</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{ui(s)}</option>
          ))}
        </select>
        <select aria-label={ui("Vaka durumu")} value={filters.status || ""} onChange={(e) => set("status", e.target.value)}>
          <option value="">{ui("Tüm durumlar")}</option>
          <option value="open">{ui("Açık")}</option>
          <option value="investigating">{ui("İnceleniyor")}</option>
          <option value="contained">{ui("Kontrol altında")}</option>
          <option value="resolved">{ui("Çözüldü")}</option>
          <option value="closed">{ui("Kapalı")}</option>
        </select>
        <select aria-label={ui("En az risk")} value={filters.min_risk || ""} onChange={(e) => set("min_risk", e.target.value)}>
          <option value="">{ui("Tüm riskler")}</option>
          <option value="75">{ui("Risk ≥ 75")}</option>
          <option value="50">{ui("Risk ≥ 50")}</option>
          <option value="25">{ui("Risk ≥ 25")}</option>
        </select>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {!items ? (
        !error && <p className="placeholder">{ui("Yükleniyor…")}</p>
      ) : !items.length ? (
        <Empty>{ui("Henüz alarm yok.")}</Empty>
      ) : (
        <div className="tablewrap">
          <table className="table">
            <thead>
              <tr>
                <th>{ui("Önem")}</th>
                <th>{ui("Tespit ve açıklama")}</th>
                <th>{ui("Kaynak")}</th>
                <th>{ui("Güven")}</th>
                <th>{ui("Risk")}</th>
                <th>{ui("Vaka")}</th>
                <th>{ui("Son olay")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((a) => (
                <AlertRow key={a.id} a={a} />
              ))}
            </tbody>
          </table>
          {more && (
            <button className="ghost" onClick={() => load(items.at(-1)?.id)}>
              {ui("Daha fazla")}
            </button>
          )}
        </div>
      )}
      <Insights />
      {admin && <Rules />}
    </div>
  );
}

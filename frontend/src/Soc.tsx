import { incidentTitle, number, ui, locale as languageTag } from "./i18n";
import { t } from "./t";
import { useState } from "react";
import { ago, short, useResource } from "./api";
import { SlaWorkload } from "./V9";
import { CopyValue, Bars, Donut, Empty, HBars, Line, Panel, Sev, Stat, State, View } from "./ui";

type Trend = { t: string; Kritik: number; Yüksek: number; Orta: number; Düşük: number; n: number; risk_max: number; risk_avg: number; failures: number; successes: number; events: number };
type Service = { ok: boolean; at: string | null; age_seconds: number | null; detail: Record<string, unknown> | null };
export type Health = {
  status: string;
  database: { ok: boolean; ms?: number };
  cache: { ok: boolean; ms?: number };
  services: Record<string, Service>;
  queue: { queued: number; failed: number; done: number; oldest_queued_seconds: number | null };
  uptime_seconds: number;
  version: string;
};
type Overview = {
  range: string;
  generated_at: string;
  aggregation?: { source: "rollup" | "raw"; fresh: boolean; events: number; counted: number };
  counters: Record<string, number>;
  severity: Record<string, number>;
  incident_status: Record<string, number>;
  trend: Trend[];
  bucket: string;
  targets: { accounts: { name: string; count: number }[]; hosts: { name: string; count: number }[]; sources: { name: string; count: number; risk: number }[] };
  detection: { rule: string; title: string; alerts: number; avg_confidence: number; suppressed: number; true_positive: number; false_positive: number }[];
  pipeline: { batches: number; lines: number; latency_avg_s: number | null; latency_p95_s: number | null; events_last_hour: number };
  resolution: { opened: number; resolved: number; mttr_hours: number | null; false_positive: number };
  recent: { id: number; rule: string; title: string; severity: string; score: number; risk_now: number; group_key: string; occurred_at: string; status: string; parent: number | null; confidence: number | null }[];
  feed: { raw_id: number; occurred_at: string; src_ip: string | null; account: string | null; host: string | null; action: string; outcome: string; kind: string }[];
  health: Health;
};

const RANGES: [string, string][] = [
  ["1h", "1 saat"],
  ["24h", "24 saat"],
  ["7d", "7 gün"],
  ["30d", "30 gün"],
];
const SEV_SERIES: [string, string, string][] = [
  ["Kritik", "crit", "Kritik"],
  ["Yüksek", "high", "Yüksek"],
  ["Orta", "med", "Orta"],
  ["Düşük", "low", "Düşük"],
];

function label(t: string, bucket: string) {
  const d = new Date(t);
  return bucket === "day" ? d.toLocaleDateString(languageTag(), { day: "2-digit", month: "2-digit" }) : d.toLocaleTimeString(languageTag(), { hour: "2-digit", minute: "2-digit" });
}

export function HealthStrip({ health }: { health: Health }) {
  const items: [string, boolean, string][] = [
    ["Veritabanı", health.database.ok, health.database.ok ? health.database.ms + " ms" : ui("erişilemiyor")],
    ["Redis", health.cache.ok, health.cache.ok ? health.cache.ms + " ms" : ui("erişilemiyor")],
    ...Object.entries(health.services).map(([k, s]) => [k === "worker" ? ui("Log işleyici") : k === "insights" ? ui("Anomali analizi") : k, s.ok, s.age_seconds === null ? ui("Veri yok") : Math.round(s.age_seconds) + ui(" sn önce")] as [string, boolean, string]),
    ["Kuyruk", health.queue.failed === 0 && (health.queue.oldest_queued_seconds || 0) < 60, health.queue.queued + " " + ui("Bekliyor") + " · " + health.queue.failed + ui(" başarısız")],
  ];
  return (
    <ul className="health">
      {items.map(([name, ok, text]) => (
        <li key={name} className={ok ? "ok" : "bad"}>
          <i aria-hidden />
          <b>{ui(name)}</b>
          <span>{text}</span>
        </li>
      ))}
    </ul>
  );
}

function Activity({rows,labels}:{rows:Trend[];labels:string[]}) {
  const [index,select] = useState<number>();
  const visible = Math.min(index ?? rows.length-1,rows.length-1);
  const peak = Math.max(1,...rows.map(row=>row.events));
  if(!rows.length || !rows.some(row=>row.events))return <Empty>{ui("Veri yok")}</Empty>;
  const points=rows.map((r,i)=>[i*600/Math.max(1,rows.length-1),134-130*r.events/peak]);
  const path=points.map(p=>p.join(",")).join(" ");
  const [x,y]=points[visible];
  const summary=labels[visible]+" · "+number(rows[visible].events)+" "+ui("Olay");
  return <figure className="activity" dir="ltr">
    <div className="activity-head"><span>{ui("En yüksek")} {number(peak)}</span><bdi>{summary}</bdi></div>
    <div className="plot">
      <svg viewBox="0 0 600 136" preserveAspectRatio="none" role="img" aria-label={summary}>
        {[4,36,69,101,134].map(v=><path key={v} stroke="var(--line)" d={`M0 ${v}H600`} />)}
        <polygon points={"0,134 "+path+" 600,134"} fill="var(--accent)" opacity=".13"/>
        <polyline points={path} stroke="var(--accent)" fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        <path d={`M${x} 0V134`} stroke="var(--accent)" strokeDasharray="4 3"/>
        <circle cx={x} cy={y} r="4" fill="var(--accent)" />
      </svg>
      <input type="range" min={0} max={rows.length-1} value={visible} aria-label={ui("Olay hacmi")} aria-valuetext={summary}
        onChange={e=>select(Number(e.target.value))} onPointerMove={e=>{
          const box=e.currentTarget.getBoundingClientRect();
          select(Math.max(0,Math.round((e.clientX-box.left)/box.width*(rows.length-1))));
        }}/>
    </div>
    <figcaption>{[0,.25,.5,.75,1].map(f=><span key={f}>{labels[Math.round((rows.length-1)*f)]}</span>)}</figcaption>
  </figure>
}

function Priority() {
  const {data,error,reload}=useResource<{items:{id:number;kind:string;title:string;severity:string;risk:number|null}[]}>("incidents?status=active&sort=risk&size=5");
  return <Panel title={ui("Öncelikli vakalar")} actions={<a href="#incidents">{ui("Tümü")}</a>}>
    <View data={data} error={error} retry={reload} empty={d=>!d.items.length}>{d=>
      <div className="priority">{d.items.map(i=><a key={i.id} href={"#incidents/"+i.id}>
        <bdi>#{i.id}</bdi><span title={incidentTitle(i.title,i.kind)}>{incidentTitle(i.title,i.kind)}</span><Sev value={i.severity} score={i.risk}/></a>)}</div>}
    </View>
  </Panel>
}

export default function Soc({ live }: { live: string }) {
  const [range, setRange] = useState("24h");
  const { data, error, reload } = useResource<Overview>("soc/overview?range=" + range, [range]);
  return (
    <div className="page overview">
      <div className="pagehead">
        <div>
          <small>{ui("CYBERSHIELD / SOC")}</small>
          <h1>{ui("Güvenlik operasyonları")}</h1>
        </div>
        <div className="tools">
          {data && <small className="fresh">{ui("Son güncelleme")} · {short(data.generated_at)}</small>}
          <span className={"live " + live} role="status">
            {live === "live" ? ui("Canlı") : live === "offline" ? ui("Bağlantı yok · yeniden deneniyor") : ui("Bağlanıyor")}
          </span>
          <div className="segmented" role="group" aria-label={ui("Zaman aralığı")}>
            {RANGES.map(([k, l]) => (
              <button key={k} aria-pressed={range === k} onClick={() => setRange(k)}>
                {ui(l)}
              </button>
            ))}
          </div>
          <button className="ghost" onClick={reload}>
            {ui("Yenile")}
          </button>
        </div>
      </div>
      <View data={data} error={error} retry={reload}>
        {(d) => {
          const c = d.counters;
          const labels = d.trend.map((x) => label(x.t, d.bucket));
          const offenses = d.detection;
          return (
            <>
              <div className="stats metrics">
                <a href="#incidents/critical"><Stat label={ui("Kritik açık vaka")} value={number(c.critical_open)} tone="crit" /></a>
                <a href="#incidents"><Stat label={ui("Aktif vaka")} value={number(c.active_incidents)}/></a>
                <a href="#threats"><Stat label={ui("Alarm")} value={number(c.alerts)} tone="high"/></a>
                <a href="#logs"><Stat label={ui("Olay")} value={number(c.events)}/></a>
                <Stat label={ui("Başarısız giriş")} value={number(c.failed_logins)}/>
                <a href="#response"><Stat label={ui("Onay bekleyen yanıt")} value={number(c.pending_approvals)}/></a>
              </div>
              <div className="grid g3">
                <Panel className="span2" title={ui("Olay hacmi")} actions={<a href="#logs">{ui("Loglar")}</a>}>
                  <Activity key={d.range} rows={d.trend} labels={labels}/>
                </Panel>
                <Panel title={ui("Önem dağılımı")} tip={ui("Seçili aralıktaki alarmlar.")}>
                  <Donut label={ui("Önem dağılımı")} parts={SEV_SERIES.map(([k,cls,l])=>({label:l,value:d.severity[k]||0,cls}))}/>
                </Panel>
              </div>
              <div className="grid g3">
                <Panel className="span2" title={ui("Alarm eğilimi ve risk")} tip={ui("Alarmlar tespit zamanına göre gruplanır. Çizgi, her dilimdeki en yüksek bağlamsal risk puanıdır.")}>
                  {d.trend.some((x) => x.n) ? (
                    <>
                      <Bars data={d.trend as unknown as Record<string, number>[]} series={SEV_SERIES} labels={labels} title={ui("Önem derecesine göre alarm sayısı")} />
                      <div className="riskline">
                        <span>{ui("En yüksek risk")}</span>
                        <Line values={d.trend.map((x) => x.risk_max)} title={ui("Dilim başına en yüksek risk")} cls="risk" />
                      </div>
                    </>
                  ) : (
                    <Empty>{ui("Bu aralıkta alarm yok.")}</Empty>
                  )}
                </Panel>
                <Priority/>
              </div>
              <div className="grid g3">
                <Panel title={ui("Kimlik doğrulama etkinliği")} tip={ui("login, 4624 ve 4625 olayları. Linux tekrar sayıları ayrı olay olarak değil, tek kayıt olarak gösterilir.")}>
                  {d.trend.some((x) => x.failures || x.successes) ? (
                    <Bars data={d.trend as unknown as Record<string, number>[]} series={[["failures", "crit", "Başarısız"], ["successes", "ok", "Başarılı"]]} labels={labels} height={90} title={ui("Giriş denemeleri")} />
                  ) : (
                    <Empty>{ui("Bu aralıkta giriş olayı yok.")}</Empty>
                  )}
                </Panel>
                <Panel title={ui("En çok hedeflenen hesaplar")} tip={ui("Başarısız sonuçlu olaylarda en sık görülen hesaplar.")}>
                  <HBars items={d.targets.accounts} />
                </Panel>
                <Panel title={ui("En çok alarm üreten kaynaklar")}>
                  <HBars items={d.targets.sources.map((x) => ({ name: x.name, count: x.count, extra: <small className="muted">{ui("risk")} {x.risk}</small> }))} />
                </Panel>
              </div>
              <div className="grid g3">
                <Panel className="span2" title={ui("Son alarmlar")} actions={<a href="#threats">{ui("Tümü")}</a>}>
                  {!d.recent.length ? (
                    <Empty>{ui("Henüz alarm yok.")}</Empty>
                  ) : (
                    <table className="table">
                      <thead>
                        <tr>
                          <th>{ui("Önem")}</th>
                          <th>{ui("Kural")}</th>
                          <th>{ui("Kaynak")}</th>
                          <th>{ui("Güven")}</th>
                          <th>{ui("Risk")}</th>
                          <th>{ui("Vaka")}</th>
                          <th>{ui("Son olay")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.recent.map((a) => (
                          <tr key={a.id}>
                            <td>
                              <Sev value={a.severity} />
                            </td>
                            <td>{ui(a.title)}</td>
                            <td className="mono"><CopyValue value={a.group_key}/></td>
                            <td>{a.confidence ?? "—"}%</td>
                            <td>{a.risk_now}</td>
                            <td>
                              <a href={"#incidents/" + (a.parent || a.id)}>#{a.parent || a.id}</a> <State value={a.status} />
                            </td>
                            <td title={a.occurred_at}>{ago(a.occurred_at)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </Panel>
                <Panel title={ui("En fazla alarm üreten kurallar")} tip={ui("Seçili aralıkta kurala göre alarm sayısı.")}>
                  {!offenses.length ? (
                    <Empty>{ui("Alarm yok")}</Empty>
                  ) : (
                    <ul className="offenses">
                      {offenses.map((x) => (
                        <li key={x.rule}>
                          <span>{ui(x.title) + " · " + x.alerts}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <h3>{ui("Vakalar")}</h3>
                  {!d.recent.length ? (
                    <Empty>{ui("Vaka yok")}</Empty>
                  ) : (
                    <ul className="links">
                      {[...new Set(d.recent.map((a) => a.parent || a.id))].slice(0, 5).map((id) => (
                        <li key={id}>
                          <a href={"#incidents/" + id}>{ui("Vaka #")}{id}</a>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
              </div>
              <div className="grid g3">
                <Panel title={ui("Tespit performansı")} tip={ui("Kural başına alarm, ortalama güven, bastırılan tekrarlar ve analist değerlendirmeleri (gerçek/yanlış pozitif).")}>
                  {!d.detection.length ? (
                    <Empty>{ui("Bu aralıkta tespit yok.")}</Empty>
                  ) : (
                    <table className="table compact">
                      <thead>
                        <tr>
                          <th>{ui("Kural")}</th>
                          <th>{ui("Alarm")}</th>
                          <th>{ui("Güven")}</th>
                          <th title={ui("Bastırılan tekrar")}>{ui("Tekrar")}</th>
                          <th title={ui("Gerçek / yanlış pozitif")}>{ui("GP/YP")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.detection.map((x) => (
                          <tr key={x.rule}>
                            <td>{ui(x.title)}</td>
                            <td>{x.alerts}</td>
                            <td>{x.avg_confidence}%</td>
                            <td>{x.suppressed}</td>
                            <td>
                              {x.true_positive}/{x.false_positive}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </Panel>
                <Panel title={ui("Vaka çözümü")} tip={ui("Seçili aralıkta açılan ve çözülen/kapatılan ana vakalar. Ortalama çözüm süresi tespit anından kapanışa kadardır.")}>
                  <div className="stats inner">
                    <Stat label={ui("Açılan")} value={d.resolution.opened} />
                    <Stat label={ui("Çözülen")} value={d.resolution.resolved} />
                    <Stat label={ui("Ort. çözüm")} value={d.resolution.mttr_hours === null ? "—" : d.resolution.mttr_hours + ui(" sa")} />
                    <Stat label={ui("Yanlış pozitif")} value={d.resolution.false_positive} />
                  </div>
                  <ul className="kv">
                    {Object.entries(d.incident_status).map(([k, v]) => (
                      <li key={k}>
                        <State value={k} />
                        <b>{v}</b>
                      </li>
                    ))}
                  </ul>
                </Panel>
                <Panel title={ui("Sistem durumu")} actions={<a href="#system">{ui("Ayrıntı")}</a>}>
                  <HealthStrip health={d.health} />
                  <p className="muted">
                    {ui("İşlem gecikmesi ort.")} {d.pipeline.latency_avg_s ?? "—"} {ui("sn · p95")} {d.pipeline.latency_p95_s ?? "—"} {ui("sn ·")} {d.pipeline.batches} {ui("parti · son saatte")} {d.pipeline.events_last_hour} {ui("olay")}
                  </p>
                </Panel>
              </div>
              <Panel title={ui("Canlı olay akışı")} tip={ui("En son ayrıştırılan 25 olay. Yeni loglar geldiğinde otomatik yenilenir.")} actions={<a href="#logs">{ui("Loglar")}</a>}>
                {!d.feed.length ? (
                  <Empty>{ui("Henüz olay yok. Loglar ekranından veya kaynak anahtarıyla log gönderin.")}</Empty>
                ) : (
                  <div className="feed">
                    {d.feed.map((x) => (
                      <div key={x.raw_id} className={x.outcome === "failure" ? "bad" : ""}>
                        <time>{short(x.occurred_at)}</time>
                        <span className="tag">{x.kind}</span>
                        <b>{x.action}</b>
                        <span className="mono">{x.src_ip || "—"}</span>
                        <span>{x.account || x.host || ""}</span>
                        <span className={"outcome " + x.outcome}>{x.outcome}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
              <SlaWorkload />
              <p className="muted foot">
                {ui("Veriler")} {short(d.generated_at)} {ui("itibarıyla kayıtlı uygulama verisinden hesaplandı.")}{" "}
                {d.aggregation && (
                  <span data-no-translate>
                    {d.aggregation.source === "rollup" ? t("agg.rollup", { n: d.aggregation.counted }) : t("agg.raw")}
                    {!d.aggregation.fresh && " · " + t("agg.stale", { a: d.aggregation.counted, b: d.aggregation.events })}
                  </span>
                )}
              </p>
            </>
          );
        }}
      </View>
    </div>
  );
}

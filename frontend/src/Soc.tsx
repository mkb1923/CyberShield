import { t } from "./t";
import { useState } from "react";
import { ago, short, useResource } from "./api";
import { SlaWorkload } from "./V9";
import { Bars, Donut, Empty, HBars, Line, Panel, Sev, Stat, State, View } from "./ui";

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
  return bucket === "day" ? d.toLocaleDateString("tr-TR", { day: "2-digit", month: "2-digit" }) : d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" });
}

export function HealthStrip({ health }: { health: Health }) {
  const items: [string, boolean, string][] = [
    ["Veritabanı", health.database.ok, health.database.ok ? health.database.ms + " ms" : "erişilemiyor"],
    ["Redis", health.cache.ok, health.cache.ok ? health.cache.ms + " ms" : "erişilemiyor"],
    ...Object.entries(health.services).map(([k, s]) => [k === "worker" ? "Log işleyici" : k === "insights" ? "Anomali analizi" : k, s.ok, s.age_seconds === null ? "sinyal yok" : "sinyal " + Math.round(s.age_seconds) + " sn önce"] as [string, boolean, string]),
    ["Kuyruk", health.queue.failed === 0 && (health.queue.oldest_queued_seconds || 0) < 60, health.queue.queued + " bekleyen · " + health.queue.failed + " başarısız"],
  ];
  return (
    <ul className="health">
      {items.map(([name, ok, text]) => (
        <li key={name} className={ok ? "ok" : "bad"}>
          <i aria-hidden />
          <b>{name}</b>
          <span>{text}</span>
        </li>
      ))}
    </ul>
  );
}

export default function Soc({ live }: { live: string }) {
  const [range, setRange] = useState("24h");
  const { data, error, reload } = useResource<Overview>("soc/overview?range=" + range, [range]);
  return (
    <div className="page">
      <div className="pagehead">
        <div>
          <small>CYBERSHIELD / SOC</small>
          <h1>Güvenlik operasyonları</h1>
        </div>
        <div className="tools">
          <span className={"live " + live} role="status">
            {live === "live" ? "Canlı" : live === "offline" ? "Bağlantı yok · yeniden deneniyor" : "Bağlanıyor"}
          </span>
          <div className="segmented" role="group" aria-label="Zaman aralığı">
            {RANGES.map(([k, l]) => (
              <button key={k} aria-pressed={range === k} onClick={() => setRange(k)}>
                {l}
              </button>
            ))}
          </div>
          <button className="ghost" onClick={reload}>
            Yenile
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
              <div className="stats">
                <Stat label="Kritik açık vaka" value={c.critical_open} tone={c.critical_open ? "crit" : ""} hint={c.unassigned + " atanmamış aktif vaka"} tip="Durumu çözülmemiş ve önem derecesi Kritik olan ana vakalar." />
                <Stat label="Aktif vaka" value={c.active_incidents} hint={"Açık · inceleniyor · kontrol altında"} />
                <Stat label="Alarm" value={c.alerts} hint={"Seçili aralıkta tespit edilen"} />
                <Stat label="Olay" value={c.events.toLocaleString("tr-TR")} hint={c.unique_sources + " farklı kaynak IP"} />
                <Stat label="Başarısız giriş" value={c.failed_logins.toLocaleString("tr-TR")} hint={c.successful_logins + " başarılı giriş"} />
                <Stat label="Onay bekleyen yanıt" value={c.pending_approvals} tone={c.pending_approvals ? "high" : ""} hint={<a href="#response">Yanıt merkezine git</a>} />
              </div>
              <div className="grid g3">
                <Panel className="span2" title="Alarm eğilimi ve risk" tip="Alarmlar tespit zamanına göre gruplanır. Çizgi, her dilimdeki en yüksek bağlamsal risk puanıdır.">
                  {d.trend.some((x) => x.n) ? (
                    <>
                      <Bars data={d.trend as unknown as Record<string, number>[]} series={SEV_SERIES} labels={labels} title="Önem derecesine göre alarm sayısı" />
                      <div className="riskline">
                        <span>En yüksek risk</span>
                        <Line values={d.trend.map((x) => x.risk_max)} title="Dilim başına en yüksek risk" cls="risk" />
                      </div>
                    </>
                  ) : (
                    <Empty>Bu aralıkta alarm yok.</Empty>
                  )}
                </Panel>
                <Panel title="Önem dağılımı" tip="Seçili aralıktaki alarmlar.">
                  <Donut label="Önem dağılımı" parts={SEV_SERIES.map(([k, cls, l]) => ({ label: l, value: d.severity[k] || 0, cls }))} />
                </Panel>
              </div>
              <div className="grid g3">
                <Panel title="Kimlik doğrulama etkinliği" tip="login, 4624 ve 4625 olayları. Linux tekrar sayıları ayrı olay olarak değil, tek kayıt olarak gösterilir.">
                  {d.trend.some((x) => x.failures || x.successes) ? (
                    <Bars data={d.trend as unknown as Record<string, number>[]} series={[["failures", "crit", "Başarısız"], ["successes", "low", "Başarılı"]]} labels={labels} height={90} title="Giriş denemeleri" />
                  ) : (
                    <Empty>Bu aralıkta giriş olayı yok.</Empty>
                  )}
                </Panel>
                <Panel title="En çok hedeflenen hesaplar" tip="Başarısız sonuçlu olaylarda en sık görülen hesaplar.">
                  <HBars items={d.targets.accounts} />
                </Panel>
                <Panel title="En çok alarm üreten kaynaklar">
                  <HBars items={d.targets.sources.map((x) => ({ name: x.name, count: x.count, extra: <small className="muted">risk {x.risk}</small> }))} />
                </Panel>
              </div>
              <div className="grid g3">
                <Panel className="span2" title="Son alarmlar" actions={<a href="#threats">Tümü</a>}>
                  {!d.recent.length ? (
                    <Empty>Henüz alarm yok.</Empty>
                  ) : (
                    <table className="table">
                      <thead>
                        <tr>
                          <th>Önem</th>
                          <th>Kural</th>
                          <th>Kaynak</th>
                          <th>Güven</th>
                          <th>Risk</th>
                          <th>Vaka</th>
                          <th>Son olay</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.recent.map((a) => (
                          <tr key={a.id}>
                            <td>
                              <Sev value={a.severity} />
                            </td>
                            <td>{a.title}</td>
                            <td className="mono">{a.group_key}</td>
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
                <Panel title="Top Offenses" tip="Seçili aralıkta kurala göre alarm sayısı.">
                  {!offenses.length ? (
                    <Empty>Alarm yok</Empty>
                  ) : (
                    <ul className="offenses">
                      {offenses.map((x) => (
                        <li key={x.rule}>
                          <span>{x.title + " · " + x.alerts}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  <h3>Recent Incidents</h3>
                  {!d.recent.length ? (
                    <Empty>Vaka yok</Empty>
                  ) : (
                    <ul className="links">
                      {[...new Set(d.recent.map((a) => a.parent || a.id))].slice(0, 5).map((id) => (
                        <li key={id}>
                          <a href={"#incidents/" + id}>Vaka #{id}</a>
                        </li>
                      ))}
                    </ul>
                  )}
                </Panel>
              </div>
              <div className="grid g3">
                <Panel title="Tespit performansı" tip="Kural başına alarm, ortalama güven, bastırılan tekrarlar ve analist değerlendirmeleri (gerçek/yanlış pozitif).">
                  {!d.detection.length ? (
                    <Empty>Bu aralıkta tespit yok.</Empty>
                  ) : (
                    <table className="table compact">
                      <thead>
                        <tr>
                          <th>Kural</th>
                          <th>Alarm</th>
                          <th>Güven</th>
                          <th title="Bastırılan tekrar">Tekrar</th>
                          <th title="Gerçek / yanlış pozitif">GP/YP</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.detection.map((x) => (
                          <tr key={x.rule}>
                            <td>{x.title}</td>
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
                <Panel title="Vaka çözümü" tip="Seçili aralıkta açılan ve çözülen/kapatılan ana vakalar. Ortalama çözüm süresi tespit anından kapanışa kadardır.">
                  <div className="stats inner">
                    <Stat label="Açılan" value={d.resolution.opened} />
                    <Stat label="Çözülen" value={d.resolution.resolved} />
                    <Stat label="Ort. çözüm" value={d.resolution.mttr_hours === null ? "—" : d.resolution.mttr_hours + " sa"} />
                    <Stat label="Yanlış pozitif" value={d.resolution.false_positive} />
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
                <Panel title="Sistem durumu" actions={<a href="#system">Ayrıntı</a>}>
                  <HealthStrip health={d.health} />
                  <p className="muted">
                    İşlem gecikmesi ort. {d.pipeline.latency_avg_s ?? "—"} sn · p95 {d.pipeline.latency_p95_s ?? "—"} sn · {d.pipeline.batches} parti · son saatte {d.pipeline.events_last_hour} olay
                  </p>
                </Panel>
              </div>
              <Panel title="Canlı olay akışı" tip="En son ayrıştırılan 25 olay. Yeni loglar geldiğinde otomatik yenilenir." actions={<a href="#logs">Loglar</a>}>
                {!d.feed.length ? (
                  <Empty>Henüz olay yok. Loglar ekranından veya kaynak anahtarıyla log gönderin.</Empty>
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
                Veriler {short(d.generated_at)} itibarıyla kayıtlı uygulama verisinden hesaplandı.{" "}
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

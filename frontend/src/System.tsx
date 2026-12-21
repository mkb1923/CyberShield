import { useResource } from "./api";
import { HealthStrip, Health } from "./Soc";
import { Panel, Stat, View } from "./ui";

type Details = Health & {
  requests: { window_seconds: number; requests: number; per_minute: number; errors_5xx: number; client_errors: number; error_rate: number; p50_ms: number | null; p95_ms: number | null; p99_ms: number | null; slowest: { route: string; count: number; avg_ms: number; errors: number }[]; lifetime_requests: number; lifetime_errors: number };
};

export default function System() {
  const { data, error, reload } = useResource<Details>("health/details");
  return (
    <div className="page">
      <div className="pagehead">
        <div>
          <small>CYBERSHIELD / SYSTEM</small>
          <h1>Sistem sağlığı</h1>
        </div>
        <div className="tools">
          <button className="ghost" onClick={reload}>
            Yenile
          </button>
        </div>
      </div>
      <View data={data} error={error} retry={reload}>
        {(d) => (
          <>
            <div className="stats">
              <Stat label="Genel durum" value={d.status === "ok" ? "Sağlıklı" : d.status === "degraded" ? "Kısıtlı" : "Erişilemiyor"} tone={d.status === "ok" ? "okay" : "crit"} hint={"Sürüm " + d.version + " · çalışma " + Math.round(d.uptime_seconds / 60) + " dk"} />
              <Stat label="İstek / dk" value={d.requests.per_minute} hint={"Son " + d.requests.window_seconds / 60 + " dk · " + d.requests.requests + " istek"} tip="Bu API sürecinin bellek içi ölçümü." />
              <Stat label="p95 gecikme" value={d.requests.p95_ms === null ? "—" : d.requests.p95_ms + " ms"} hint={"p50 " + (d.requests.p50_ms ?? "—") + " · p99 " + (d.requests.p99_ms ?? "—") + " ms"} />
              <Stat label="5xx hata oranı" value={(d.requests.error_rate * 100).toFixed(2) + "%"} tone={d.requests.errors_5xx ? "crit" : ""} hint={d.requests.client_errors + " istemci hatası (4xx)"} />
              <Stat label="Kuyruk" value={d.queue.queued} hint={d.queue.failed + " başarısız · en eski " + (d.queue.oldest_queued_seconds ?? 0) + " sn"} tone={d.queue.failed ? "high" : ""} />
            </div>
            <div className="grid g2">
              <Panel title="Bileşenler" tip="Log işleyici her 10 sn, anomali analizi her 30 sn sinyal yazar. 60/120 sn'den eski sinyal arıza sayılır.">
                <HealthStrip health={d} />
                <pre className="mono small">{JSON.stringify(Object.fromEntries(Object.entries(d.services).map(([k, v]) => [k, v.detail])), null, 2)}</pre>
              </Panel>
              <Panel title="En yavaş uç noktalar" tip="Son 5 dakika, ortalama süreye göre.">
                {!d.requests.slowest.length ? (
                  <p className="muted">Ölçüm yok.</p>
                ) : (
                  <table className="table compact">
                    <thead>
                      <tr>
                        <th>Uç nokta</th>
                        <th>İstek</th>
                        <th>Ort. ms</th>
                        <th>5xx</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.requests.slowest.map((r) => (
                        <tr key={r.route}>
                          <td className="mono">{r.route}</td>
                          <td>{r.count}</td>
                          <td>{r.avg_ms}</td>
                          <td>{r.errors}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Panel>
            </div>
            <p className="muted">Prometheus biçimi: /api/metrics (Admin). Canlılık: /api/health (oturumsuz, ayrıntı içermez).</p>
          </>
        )}
      </View>
    </div>
  );
}

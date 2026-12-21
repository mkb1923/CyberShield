import { ui } from "./i18n";
import { useState } from "react";
import { download } from "./api";
import { Field, Panel } from "./ui";
import { Compliance } from "./V9";
import { ComplianceWorkspace } from "./Workbench";

export default function Reports({ admin = false }: { admin?: boolean }) {
  const today = new Date().toISOString().slice(0, 10);
  const monthAgo = new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
  const [busy, wait] = useState(""),
    [error, fail] = useState("");
  async function get(path: string, name: string, key: string) {
    wait(key);
    fail("");
    try {
      await download(path, name);
    } catch (e) {
      fail(e instanceof Error ? e.message : String(e));
    } finally {
      wait("");
    }
  }
  return (
    <div className="page">
      <div className="pagehead">
        <div>
          <small>{ui("CYBERSHIELD / REPORTS")}</small>
          <h1>{ui("Raporlar")}</h1>
        </div>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="grid g2">
        <Panel title={ui("Özet raporları")} tip={ui("Tüm sayılar seçilen dönemde kayıtlı uygulama verisinden hesaplanır. Dönem olay zamanına göredir (UTC, iki gün dahil, en fazla 366 gün).")}>
          <form
            className="form grid g2"
            onSubmit={(ev) => {
              ev.preventDefault();
              const p = new URLSearchParams();
              new FormData(ev.currentTarget).forEach((v, k) => p.set(k, String(v)));
              void get("reports/summary?" + p, `CyberShield-${p.get("kind")}-${p.get("start")}-${p.get("end")}.${p.get("format")}`, "summary");
            }}
          >
            <Field label={ui("Rapor")}>
              <select name="kind">
                <option value="executive">{ui("Yönetici özeti")}</option>
                <option value="threats">{ui("Tehdit özeti")}</option>
                <option value="risk">{ui("Risk değerlendirmesi")}</option>
                <option value="activity">{ui("Güvenlik etkinliği")}</option>
              </select>
            </Field>
            <Field label={ui("Biçim")}>
              <select name="format">
                <option value="pdf">{ui("PDF")}</option>
                <option value="csv">{ui("CSV")}</option>
                <option value="json">{ui("JSON")}</option>
              </select>
            </Field>
            <Field label={ui("Başlangıç")}>
              <input required type="date" name="start" defaultValue={monthAgo} />
            </Field>
            <Field label={ui("Bitiş")}>
              <input required type="date" name="end" defaultValue={today} />
            </Field>
            <button className="primary" disabled={!!busy}>
              {busy === "summary" ? ui("Hazırlanıyor…") : ui("Raporu indir")}
            </button>
          </form>
        </Panel>
        <Panel title={ui("Vaka raporu")} tip={ui("Son görülme tarihine göre · UTC · İki tarih de dahil · En fazla 10.000 vaka")}>
          <form
            className="form grid g2"
            onSubmit={(ev) => {
              ev.preventDefault();
              const params = new URLSearchParams();
              new FormData(ev.currentTarget).forEach((v, k) => params.set(k, String(v)));
              void get("reports?" + params, "CyberShield-" + params.get("start") + "-" + params.get("end") + "." + params.get("format"), "cases");
            }}
          >
            <Field label={ui("Başlangıç")}>
              <input required type="date" name="start" defaultValue={today} />
            </Field>
            <Field label={ui("Bitiş")}>
              <input required type="date" name="end" defaultValue={today} />
            </Field>
            <Field label={ui("Biçim")}>
              <select name="format">
                <option value="pdf">{ui("PDF")}</option>
                <option value="csv">{ui("CSV")}</option>
              </select>
            </Field>
            <button className="primary" disabled={!!busy}>
              {busy === "cases" ? ui("Hazırlanıyor…") : ui("Raporu indir")}
            </button>
          </form>
        </Panel>
      </div>
      <Panel title={ui("Veri dışa aktarma")} tip={ui("CSV hücrelerinde formül başlangıçları etkisizleştirilir.")}>
        <div className="row">
          <button className="ghost" onClick={() => void get("alerts/export?format=csv", "CyberShield-alerts.csv", "a")}>
            {ui("Alarmlar · CSV")}
          </button>
          <button className="ghost" onClick={() => void get("alerts/export?format=json", "CyberShield-alerts.json", "b")}>
            {ui("Alarmlar · JSON")}
          </button>
          <button className="ghost" onClick={() => void get("incidents/export?format=csv", "CyberShield-incidents.csv", "c")}>
            {ui("Vakalar · CSV")}
          </button>
          <button className="ghost" onClick={() => void get("incidents/export?format=json", "CyberShield-incidents.json", "d")}>
            {ui("Vakalar · JSON")}
          </button>
        </div>
      </Panel>
      <Compliance />
      <ComplianceWorkspace admin={admin} />
    </div>
  );
}

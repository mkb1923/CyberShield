import { ui } from "./i18n";
import { useEffect, useState } from "react";
import { call, dt } from "./api";
import { Panel, useConfirm } from "./ui";

type Key = { id: string; kind: string; expires: string; revoked: string | null };

export function Keys() {
  const [keys, set] = useState<Key[]>(),
    [secret, show] = useState(""),
    [error, fail] = useState(""),
    [busy, wait] = useState(false);
  const confirm = useConfirm();
  async function refresh() {
    set(await call<Key[]>("keys"));
  }
  useEffect(() => {
    refresh().catch((e) => fail(String(e)));
  }, []);
  async function change(path: string, method: string) {
    wait(true);
    fail("");
    show("");
    try {
      const result = await call<{ token?: string }>(path, method);
      show(result.token || "");
      await refresh();
    } catch (e) {
      fail(e instanceof Error ? e.message : String(e));
    } finally {
      wait(false);
    }
  }
  return (
    <Panel title={ui("Log kaynağı anahtarları")} tip={ui("Yalnızca seçilen kaynağa log yazabilir. Geçerlilik süresi 30 gündür. Değer yalnız bir kez gösterilir; veritabanında özeti tutulur.")}>
      {confirm.node}
      <form
        className="inline"
        id="anahtar"
        onSubmit={(e) => {
          e.preventDefault();
          void change("keys?kind=" + new FormData(e.currentTarget).get("kind"), "POST");
        }}
      >
        <select name="kind" aria-label={ui("Kaynak")}>
          {["json", "windows", "linux", "nginx"].map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
        <button className="primary" disabled={busy}>
          {ui("Anahtar oluştur")}
        </button>
      </form>
      {secret && (
        <div className="secret">
          {ui("Şimdi kopyalayın. Bu değer tekrar gösterilmez.")}
          <pre>{secret}</pre>
          <button className="ghost" onClick={() => show("")}>
            {ui("Gizle")}
          </button>
        </div>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {!keys ? (
        !error && "Yükleniyor…"
      ) : !keys.length ? (
        <p className="muted">{ui("Henüz anahtar yok.")}</p>
      ) : (
        <table className="table compact">
          <thead>
            <tr>
              <th>{ui("Kaynak")}</th>
              <th>{ui("Kimlik")}</th>
              <th>{ui("Bitiş")}</th>
              <th>{ui("Durum")}</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.id}>
                <td>{k.kind}</td>
                <td className="mono">{k.id.slice(0, 12)}</td>
                <td>{dt(k.expires)}</td>
                <td>
                  {k.revoked ? (
                    "İptal edildi"
                  ) : Date.parse(k.expires) <= Date.now() ? (
                    "Süresi doldu"
                  ) : (
                    <button
                      className="ghost small"
                      disabled={busy}
                      onClick={() => confirm.ask({ title: ui("Anahtar iptal edilsin mi?"), body: <p className="mono">{k.kind} · {k.id.slice(0, 12)}</p>, confirm: ui("İptal et"), danger: true, run: () => change("keys/" + k.id, "DELETE") })}
                    >
                      {ui("İptal et")}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Panel>
  );
}

import { useState, useEffect, FormEvent, ReactNode } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import { Keys } from "./Operations";
import Logs from "./Logs";
import Soc from "./Soc";
import Incidents from "./Incidents";
import Threats from "./Threats";
import Intel from "./Intel";
import ResponseCenter from "./Response";
import Reports from "./Reports";
import System from "./System";
import { call, short, useLive } from "./api";
import { currentLanguage, startTranslation } from "./i18n";
import { MfaStep, QueueMonitor, ReauthDialog, Security } from "./V10";
import { ApprovalInbox, AuditVerifications, ConnectorCatalog, CorrelationPanel, GovernanceSettings } from "./Workbench";
import { AuditTools, Assets, GlobalSearch, Hunt, NotificationSettings, OrgSwitch, Playbooks, Rules, useTheme } from "./V9";

type User = { id: string; name: string; role: string; active: boolean };
type Entry = {
  id: number;
  actor: string;
  action: string;
  target: string;
  status: number;
  at: string;
  ip: string;
};

export const api = call;

const PAGES: [string, string, string][] = [
  ["dashboard", "Dashboard", "Gösterge paneli"],
  ["incidents", "Incidents", "Vakalar"],
  ["threats", "Threats", "Tehditler"],
  ["hunt", "Hunting", "Tehdit avı"],
  ["logs", "Logs & Events", "Loglar ve olaylar"],
  ["assets", "Assets", "Varlıklar"],
  ["rules", "Detection Rules", "Tespit kuralları"],
  ["playbooks", "Playbooks", "Playbook'lar"],
  ["response", "Response", "Yanıt"],
  ["intel", "Intelligence", "İstihbarat"],
  ["reports", "Reports", "Raporlar"],
  ["system", "System", "Sistem"],
  ["settings", "Settings", "Ayarlar"],
];

type Notice = { id: number; incident: number; message: string; seen: string | null; at: string };

function Bell() {
  const [data, setData] = useState<{ items: Notice[]; unread: number }>();
  const [open, setOpen] = useState(false);
  async function load() {
    try {
      setData(await call("notifications"));
    } catch {
      /* the header stays usable when notifications fail */
    }
  }
  useEffect(() => {
    void load();
    window.addEventListener("shield:refresh", load);
    return () => window.removeEventListener("shield:refresh", load);
  }, []);
  return (
    <div className="bell">
      <button className="ghost" aria-expanded={open} aria-label={"Bildirimler, " + (data?.unread || 0) + " okunmamış"} onClick={() => setOpen(!open)}>
        Bildirimler {data?.unread ? <span className="count">{data.unread}</span> : null}
      </button>
      {open && (
        <div className="popover" role="dialog" aria-label="Bildirimler">
          {!data?.items.length ? (
            <p className="muted">Bildirim yok.</p>
          ) : (
            <>
              {!!data.unread && (
                <button className="ghost small" onClick={() => void call("read?through=" + Math.max(...data.items.map((n) => n.id)), "POST").then(load)}>
                  Görüntülenenleri okundu işaretle
                </button>
              )}
              <ul>
                {data.items.map((n) => (
                  <li key={n.id} className={n.seen ? "" : "unread"}>
                    <a href={"#incidents/" + n.incident} onClick={() => setOpen(false)}>
                      #{n.incident}
                    </a>{" "}
                    {n.message} <small className="muted">{short(n.at)}</small>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Shell({ user, route, children, logout, busy }: { user: User; route: string; children: (live: string) => ReactNode; logout: () => void; busy: boolean }) {
  const live = useLive();
  const current = route.slice(1).split("/")[0] || "dashboard";
  const [theme, toggleTheme] = useTheme();
  const lang = currentLanguage();
  // Switching language reloads the page so every screen renders cleanly in it.
  const setLang = (next: string) => {
    localStorage.setItem("cs-lang", next);
    location.reload();
  };
  return (
    <div className="app">
      <ReauthDialog />
      <a className="skip" href="#main">İçeriğe geç</a>
      <aside className="side">
        {brand}
        <nav className="jump" aria-label="Ana menü">
          {PAGES.map(([key, en, tr]) => (
            <a key={key} aria-current={current === key ? "page" : undefined} href={"#" + key} data-no-translate>
              {lang === "tr" ? tr : en}
            </a>
          ))}
        </nav>
      </aside>
      <div className="mainwrap">
      <header className="top">
        <GlobalSearch />
        <div className="me">
          <OrgSwitch />
          <button className="ghost" aria-label={theme === "dark" ? "Açık temaya geç" : "Koyu temaya geç"} onClick={toggleTheme}>
            {theme === "dark" ? "☀" : "☾"}
          </button>
          <button className="ghost" aria-label={lang === "tr" ? "Arayüz dili: English" : "Interface language: Türkçe"} data-no-translate onClick={() => setLang(lang === "tr" ? "en" : "tr")}>
            {lang === "tr" ? "EN" : "TR"}
          </button>
          <span className={"dot " + live} title={live === "live" ? "Canlı bağlantı" : "Canlı bağlantı yok"} />
          <Bell />
          <b>
            {user.name} · {user.role}
          </b>
          <button className="ghost" disabled={busy} onClick={logout}>
            Çıkış
          </button>
        </div>
      </header>
      <main className="content" id="main" tabIndex={-1}>{children(live)}</main>
      </div>
    </div>
  );
}
const brand = (
  <strong>
    <svg
      width="30"
      height="34"
      viewBox="0 0 30 34"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
    >
      <path d="M15 2 28 7v9q0 10-13 16Q2 26 2 16V7Z" />
      <path d="m9 16 4 4 8-9" />
    </svg>
    Cyber<span>Shield</span>
  </strong>
);
function App() {
  const [route, go] = useState(location.hash);
  useEffect(() => {
    const sync = () => go(location.hash);
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  const page = route.slice(1).split("/")[0] || "dashboard";

  const [user, setUser] = useState<User | null>(null),
    [busy, setBusy] = useState(true),
    [error, setError] = useState(""),
    [note, setNote] = useState("");
  const [users, setUsers] = useState<User[]>([]),
    [logs, setLogs] = useState<Entry[]>([]),
    [days, setDays] = useState(90);
  const [tab, setTab] = useState("Kullanıcılar"),
    [edit, setEdit] = useState<User>(),
    [ready, setReady] = useState(false),
    [sso, setSso] = useState(false),
    [challenge, setChallenge] = useState("");
  function clear() {
    setUser(null);
    setReady(false);
    setUsers([]);
    setLogs([]);
    setEdit(undefined);
    setTab("Kullanıcılar");
    setNote("");
  }
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNote("");
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Bağlantı hatası");
    } finally {
      setBusy(false);
    }
  }
  async function load(t: string) {
    setReady(false);
    if (t === "Kullanıcılar") setUsers(await api<User[]>("users"));
    else if (t === "Denetim kayıtları") setLogs(await api<Entry[]>("audit"));
    else if (t === "Bildirimler" || t === "Güvenlik") void 0;
    else
      setDays(
        (await api<{ retention_days: number }>("settings")).retention_days,
      );
    setReady(true);
  }
  async function enter(u: User | { mfa_required: true; challenge: string }) {
    if ("mfa_required" in u) {
      setChallenge(u.challenge);
      return;
    }
    setChallenge("");
    setUser(u);
    if (u.role === "Admin") await load("Kullanıcılar");
  }
  useEffect(() => {
    window.addEventListener("expired", clear);
    const toSecurity = () => {
      location.hash = "#settings";
      setTab("Güvenlik");
      setReady(true);
    };
    window.addEventListener("shield:mfa-setup", toSecurity);
    void run(async () => {
      try {
        const params = new URLSearchParams(location.search);
        const callback = location.pathname === "/oidc/callback";
        if (callback) history.replaceState(null, "", "/");
        setSso((await api<{enabled: boolean}>("oidc/status")).enabled);
        if (callback) {
          await enter(await api<User>("oidc/callback","POST", {code:params.get("code"), state:params.get("state")}));
          return;
        }
        await enter(await api<User>("me"));
      } catch (e) {
        if (!(e instanceof Error && e.message === "Oturum gerekli")) throw e;
      }
    });
    return () => {
      window.removeEventListener("expired", clear);
      window.removeEventListener("shield:mfa-setup", toSecurity);
    };
  }, []);
  useEffect(() => {
    if (!user) return;
    const timer = setInterval(() => {
      api<User>("me").catch(() => setError("Oturum doğrulanamadı"));
    }, 60000);
    let next = 0;
    function activity(event: Event) {
      if (!event.isTrusted || document.hidden || Date.now() < next) return;
      next = Date.now() + 30000;
      void api("activity", "POST").catch(() => setError("Oturum yenilenemedi"));
    }
    const events = ["pointerdown", "pointermove", "keydown", "wheel", "touchmove"];
    events.forEach((name) => window.addEventListener(name, activity, { passive: true }));
    return () => {
      clearInterval(timer);
      events.forEach((name) => window.removeEventListener(name, activity));
    };
  }, [user]);
  const status = (
    <div role="status">
      {busy ? "Yükleniyor…" : error ? <em>{error}</em> : note}
    </div>
  );
  const password = (
    <label>
      Parola
      <input
        name="password"
        type="password"
        required={!edit}
        minLength={12}
        maxLength={128}
        autoComplete={user ? "new-password" : "current-password"}
        placeholder={edit ? "Değişmeyecekse boş bırakın" : "12–128 karakter"}
      />
    </label>
  );
  if (!user)
    return (
      <main className="login">
        <section>
          {brand}
          <h1>Güvenli giriş</h1>
          <p>Güvenlik operasyonları merkezi</p>
          {challenge ? (
            <MfaStep<User> challenge={challenge} done={(u) => void enter(u)} back={() => setChallenge("")} />
          ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const data = Object.fromEntries(new FormData(e.currentTarget));
              void run(async () =>
                enter(await api<User>("login", "POST", data)),
              );
            }}
          >
            <label>
              Kullanıcı adı
              <input
                name="name"
                autoComplete="username"
                required
                minLength={3}
                maxLength={50}
              />
            </label>
            {password}
            <button disabled={busy}>Oturum aç →</button>
            {sso && <a href="/api/oidc/start">Kurumsal giriş · SSO</a>}
            {status}
          </form>
          )}
        </section>
      </main>
    );
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget,
      data = Object.fromEntries(new FormData(form));
    void run(async () => {
      if (edit)
        await api("users/" + edit.id, "PATCH", {
          role: data.role,
          active: data.active === "on",
          password: data.password || undefined,
        });
      else await api("users", "POST", data);
      form.reset();
      setEdit(undefined);
      if (edit?.id === user?.id) {
        clear();
        setNote("Hesabınız değişti. Tekrar giriş yapın.");
        return;
      }
      await load(tab);
      setNote("Kullanıcı kaydedildi");
    });
  }
  const admin = user.role === "Admin";
  return (
    <Shell
      user={user}
      route={route}
      busy={busy}
      logout={() =>
        run(async () => {
          await api("logout", "POST");
          clear();
        })
      }
    >
      {(live: string) =>
        page === "logs" ? (
          <>
            <Logs admin={admin} />
            <ConnectorCatalog />
          </>
        ) : page === "threats" ? (
          <Threats admin={admin} />
        ) : page === "incidents" ? (
          <Incidents key="incidents" role={user.role} route={route.slice(1)} />
        ) : page === "intel" ? (
          <Intel role={user.role} route={route.slice(1)} />
        ) : page === "response" ? (
          <>
            {user.role !== "Viewer" && <ApprovalInbox />}
            <ResponseCenter role={user.role} />
          </>
        ) : page === "reports" ? (
          <Reports admin={admin} />
        ) : page === "system" ? (
          <>
            <System />
            {admin && <QueueMonitor />}
            {admin && <AuditVerifications />}
          </>
        ) : page === "assets" ? (
          <Assets admin={admin} route={route.slice(1)} />
        ) : page === "hunt" ? (
          <Hunt key={route} role={user.role} route={route.slice(1)} />
        ) : page === "rules" ? (
          <>
            <Rules admin={admin} />
            <CorrelationPanel admin={admin} />
          </>
        ) : page === "playbooks" ? (
          <Playbooks role={user.role} />
        ) : page !== "settings" ? (
          <Soc live={live} />
        ) : (
          <div className="page settings">
            <small>CYBERSHIELD / SETTINGS</small>
        <h1>
          {user.role === "Admin" ? "Erişim ve sistem yönetimi" : "Hesabım"}
        </h1>
        {user.role !== "Admin" ? (
          <section>
            Oturum açık · {user.name} · {user.role}
            <p>Logları ve olayları Logs & Events ekranından inceleyebilirsiniz.</p>
            {status}
            <NotificationSettings admin={false} />
          </section>
        ) : null}
        {user.role !== "Admin" ? (
          <Security admin={false} />
        ) : (
          <>
            <nav>
              {["Kullanıcılar", "Denetim kayıtları", "Log saklama", "Bildirimler", "Güvenlik"].map((t) => (
                <button
                  aria-pressed={tab === t}
                  disabled={busy}
                  key={t}
                  onClick={() =>
                    run(async () => {
                      setTab(t);
                      setEdit(undefined);
                      await load(t);
                    })
                  }
                >
                  {t}
                </button>
              ))}
            </nav>
            {status}
            {!ready ? (
              !busy && (
                <button onClick={() => run(() => load(tab))}>
                  Yeniden dene
                </button>
              )
            ) : tab === "Kullanıcılar" ? (
              <div className="grid">
                <section>
                  <h2>Kullanıcılar · {users.length}</h2>
                  {!users.length ? (
                    "Kayıt bulunamadı"
                  ) : (
                    <table>
                      <thead>
                        <tr>
                          {["Hesap", "Rol", "Durum", "İşlem"].map((x) => (
                            <th key={x}>{x}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {users.map((u) => (
                          <tr key={u.id}>
                            <td>{u.name}</td>
                            <td>{u.role}</td>
                            <td>
                              <span className={u.active ? "ok" : ""}>
                                {u.active ? "● Aktif" : "Kapalı"}
                              </span>
                            </td>
                            <td>
                              <button
                                disabled={busy}
                                onClick={() => setEdit(u)}
                              >
                                Düzenle
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </section>
                <section>
                  <h2>{edit ? "Hesabı düzenle" : "Yeni kullanıcı"}</h2>
                  <form key={edit?.id || "new"} onSubmit={save}>
                    <label>
                      Kullanıcı adı
                      <input
                        name="name"
                        required
                        disabled={!!edit}
                        defaultValue={edit?.name}
                        minLength={3}
                        maxLength={50}
                      />
                    </label>
                    <label>
                      Rol
                      <select name="role" defaultValue={edit?.role || "Viewer"}>
                        {["Viewer", "Analyst", "Admin"].map((x) => (
                          <option key={x}>{x}</option>
                        ))}
                      </select>
                    </label>
                    {password}
                    {edit && (
                      <>
                        <label>
                          <input
                            type="checkbox"
                            name="active"
                            defaultChecked={edit.active}
                          />{" "}
                          Aktif hesap
                        </label>
                        <p>
                          Kaydettiğinizde bu kullanıcının oturumları kapanır.
                        </p>
                      </>
                    )}
                    <button disabled={busy}>Kaydet</button>
                    {edit && (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => setEdit(undefined)}
                      >
                        İptal
                      </button>
                    )}
                  </form>
                </section>
              </div>
            ) : tab === "Bildirimler" ? (
              <NotificationSettings admin />
            ) : tab === "Güvenlik" ? (
              <>
                <Security admin />
                <GovernanceSettings />
              </>
            ) : tab === "Log saklama" ? (
              <section>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void run(async () => {
                      await api("settings", "PUT", { retention_days: days });
                      setNote("Süre kaydedildi");
                    });
                  }}
                >
                  <label>
                    Saklama süresi (gün)
                    <input
                      type="number"
                      min="1"
                      max="3650"
                      required
                      value={days || ""}
                      onChange={(e) => setDays(Number(e.target.value))}
                    />
                  </label>
                  <p>
                    Ham loglar, olaylar ve bağlı alarmlar bu süreden sonra
                    saatlik olarak temizlenir. Denetim kayıtları kapsam dışıdır.
                  </p>
                  <button disabled={busy}>Kaydet</button>
                </form>
              </section>
            ) : (
              <section>
                <h2>Denetim kayıtları</h2>
                <AuditTools<Entry> onResults={setLogs} />
                {!logs.length ? (
                  "Kayıt yok"
                ) : (
                  <table>
                    <thead>
                      <tr>
                        {[
                          "Zaman",
                          "Kullanıcı",
                          "İşlem",
                          "Hedef",
                          "IP",
                          "HTTP",
                        ].map((x) => (
                          <th key={x}>{x}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {logs.map((l) => (
                        <tr key={l.id}>
                          <td>{new Date(l.at).toLocaleString("tr-TR")}</td>
                          <td>{l.actor}</td>
                          <td>{l.action}</td>
                          <td>{l.target}</td>
                          <td>{l.ip}</td>
                          <td className={l.status < 400 ? "ok" : "bad"}>
                            {l.status}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {logs.length > 0 && logs.length % 50 === 0 && (
                  <button
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const more = await api<Entry[]>(
                          "audit?before=" + logs.at(-1)?.id,
                        );
                        setLogs([...logs, ...more]);
                        if (!more.length) setNote("En eski kayda ulaşıldı");
                      })
                    }
                  >
                    Daha eski kayıtlar
                  </button>
                )}
              </section>
            )}
          </>
        )}
            {admin && tab === "Kullanıcılar" && <Keys />}
          </div>
        )
      }
    </Shell>
  );
}
if (currentLanguage() === "en") startTranslation();
createRoot(document.getElementById("root")!).render(<App />);



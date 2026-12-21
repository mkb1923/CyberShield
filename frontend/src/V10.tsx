import { ui } from "./i18n";
import { FormEvent, useEffect, useRef, useState } from "react";
import { call, useResource } from "./api";
import { locale, t } from "./t";
import { Empty, Failure, Loading, Panel, Stat } from "./ui";

const when = (epoch?: number | null) => (epoch ? new Date(epoch * 1000).toLocaleString(locale()) : "—");
const fd = (e: FormEvent<HTMLFormElement>) => Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;

/** Global dialog answering requestReauth() from api.ts. */
export function ReauthDialog() {
  const ref = useRef<HTMLDialogElement>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    function open(e: Event) {
      resolver.current = (e as CustomEvent).detail;
      setError("");
      ref.current?.showModal();
    }
    window.addEventListener("shield:reauth", open);
    return () => window.removeEventListener("shield:reauth", open);
  }, []);
  function finish(ok: boolean) {
    resolver.current?.(ok);
    resolver.current = null;
    ref.current?.close();
  }
  return (
    <dialog ref={ref} className="confirm" aria-labelledby="reauth-title" data-no-translate onCancel={() => finish(false)}>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const data = fd(e);
          setBusy(true);
          try {
            await call("reauth", "POST", { password: data.password, ...(data.code ? { code: data.code } : {}) });
            finish(true);
          } catch (err) {
            setError(err instanceof Error ? err.message : ui("Hata"));
          } finally {
            setBusy(false);
          }
        }}
      >
        <h2 id="reauth-title">{t("reauth.title")}</h2>
        <p>{t("reauth.text")}</p>
        <label>
          {t("sec.password")}
          <input name="password" type="password" required autoComplete="current-password" autoFocus />
        </label>
        <label>
          {t("sec.code")}
          <input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={24} />
        </label>
        {error && <p role="alert" className="error">{error}</p>}
        <div className="row">
          <button type="button" className="ghost" onClick={() => finish(false)}>
            {t("common.cancel")}
          </button>
          <button disabled={busy}>{t("reauth.ok")}</button>
        </div>
      </form>
    </dialog>
  );
}

/** Second login step; shown when the password step answers mfa_required. */
export function MfaStep<U>({ challenge, done, back }: { challenge: string; done: (u: U) => void; back: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form
      data-no-translate
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError("");
        try {
          done(await call<U>("login/mfa", "POST", { challenge, code: fd(e).code.trim() }));
        } catch (err) {
          setError(err instanceof Error ? err.message : ui("Hata"));
        } finally {
          setBusy(false);
        }
      }}
    >
      <h2>{t("login.mfa")}</h2>
      <p>{t("login.mfa.text")}</p>
      <label>
        {t("sec.code")}
        <input name="code" required autoFocus inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={24} />
      </label>
      <button disabled={busy}>{t("login.verify")}</button>
      <button type="button" className="ghost" onClick={back}>
        {t("login.back")}
      </button>
      <div role="status">{error && <em>{error}</em>}</div>
    </form>
  );
}

type Mfa = { enabled: boolean; recovery_remaining: number; required: boolean; session_verified: boolean; available: boolean };
type Session = { id: string; created: number; last_seen: number; ip: string; agent: string; mfa: boolean; current: boolean };
type Policy = { mfa_required: boolean; session_idle: number; session_lifetime: number; members: number; mfa_enrolled: number };

function Codes({ codes }: { codes: string[] }) {
  return (
    <div>
      <p>
        <strong>{t("sec.mfa.codes")}</strong>
      </p>
      <pre className="mono codes">{codes.join("\n")}</pre>
    </div>
  );
}

function MfaPanel() {
  const { data, error, reload } = useResource<Mfa>("mfa", [], false);
  const [setup, setSetup] = useState<{ secret: string; uri: string }>();
  const [codes, setCodes] = useState<string[]>();
  const [msg, setMsg] = useState("");
  async function act(fn: () => Promise<void>) {
    setMsg("");
    try {
      await fn();
      reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : ui("Hata"));
    }
  }
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <Panel title={t("sec.mfa")}>
      {data.required && !data.session_verified && <p className="warn">{t("sec.mfa.required")}</p>}
      {!data.available && <p className="warn">{t("sec.mfa.unavailable")}</p>}
      <p>{data.enabled ? t("sec.mfa.on", { n: data.recovery_remaining }) : t("sec.mfa.off")}</p>
      {codes && <Codes codes={codes} />}
      {!data.enabled && !setup && data.available && (
        <form onSubmit={(e) => { e.preventDefault(); const p = fd(e).password; void act(async () => setSetup(await call("mfa/setup", "POST", { password: p }))); }}>
          <label>
            {t("sec.password")}
            <input name="password" type="password" required autoComplete="current-password" />
          </label>
          <button>{t("sec.mfa.start")}</button>
        </form>
      )}
      {!data.enabled && setup && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const code = fd(e).code;
            void act(async () => {
              const r = await call<{ recovery_codes: string[] }>("mfa/enable", "POST", { code });
              setCodes(r.recovery_codes);
              setSetup(undefined);
              window.dispatchEvent(new Event("shield:refresh"));
            });
          }}
        >
          <p>{t("sec.mfa.secret")}</p>
          <code className="mono secret">{setup.secret.replace(/(.{4})/g, "$1 ").trim()}</code>
          <p>
            {t("sec.mfa.uri")}: <a href={setup.uri}>{ui("otpauth://…")}</a>
          </p>
          <label>
            {t("sec.mfa.confirm")}
            <input name="code" required inputMode="numeric" autoComplete="one-time-code" pattern="\d{6}" maxLength={6} />
          </label>
          <button>{t("common.save")}</button>
        </form>
      )}
      {data.enabled && (
        <div className="row">
          <button className="ghost" onClick={() => act(async () => setCodes((await call<{ recovery_codes: string[] }>("mfa/recovery", "POST")).recovery_codes))}>
            {t("sec.mfa.regen")}
          </button>
          {!data.required && (
            <form
              className="row"
              onSubmit={(e) => {
                e.preventDefault();
                const d = fd(e);
                void act(async () => {
                  await call("mfa/disable", "POST", { password: d.password, code: d.code });
                  setCodes(undefined);
                });
              }}
            >
              <input name="password" type="password" required placeholder={t("sec.password")} aria-label={t("sec.password")} />
              <input name="code" required placeholder={t("sec.code")} aria-label={t("sec.code")} minLength={6} maxLength={24} />
              <button className="danger">{t("sec.mfa.disable")}</button>
            </form>
          )}
        </div>
      )}
      {msg && <p role="alert" className="error">{msg}</p>}
    </Panel>
  );
}

function SessionsPanel() {
  const { data, error, reload } = useResource<Session[]>("sessions", [], false);
  const [msg, setMsg] = useState("");
  async function act(fn: () => Promise<unknown>) {
    try {
      await fn();
      reload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : ui("Hata"));
    }
  }
  return (
    <Panel
      title={t("sec.sessions")}
      actions={
        <button className="ghost" onClick={() => act(() => call("sessions/revoke-others", "POST"))}>
          {t("sec.sessions.others")}
        </button>
      }
    >
      {error ? (
        <Failure error={error} retry={reload} />
      ) : !data ? (
        <Loading />
      ) : (
        <table>
          <thead>
            <tr>
              <th>{t("sec.started")}</th>
              <th>{t("sec.seen")}</th>
              <th>{t("sec.address")}</th>
              <th>{t("sec.device")}</th>
              <th>{ui("MFA")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.id}>
                <td>{when(s.created)}</td>
                <td>{when(s.last_seen)}</td>
                <td className="mono">{s.ip || "—"}</td>
                <td title={s.agent}>{s.agent.slice(0, 40) || "—"}</td>
                <td>{s.mfa ? "✓" : "—"}</td>
                <td>{s.current ? <em>{t("sec.current")}</em> : <button className="ghost" onClick={() => act(() => call("sessions/" + s.id, "DELETE"))}>{t("sec.revoke")}</button>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {msg && <p role="alert" className="error">{msg}</p>}
    </Panel>
  );
}

function PolicyPanel() {
  const { data, error, reload } = useResource<Policy>("orgs/security", [], false);
  const [msg, setMsg] = useState("");
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <Panel title={t("sec.policy")}>
      <p>{t("sec.policy.members", { enrolled: data.mfa_enrolled, total: data.members })}</p>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          const d = new FormData(e.currentTarget);
          setMsg("");
          try {
            await call("orgs/security", "PUT", {
              mfa_required: d.get("mfa_required") === "on",
              session_idle: Number(d.get("session_idle")),
              session_lifetime: Number(d.get("session_lifetime")),
            });
            setMsg(t("sec.saved"));
            reload();
          } catch (err) {
            setMsg(err instanceof Error ? err.message : ui("Hata"));
          }
        }}
      >
        <label className="check">
          <input type="checkbox" name="mfa_required" defaultChecked={data.mfa_required} /> {t("sec.policy.mfa")}
        </label>
        <label>
          {t("sec.policy.idle")}
          <input type="number" name="session_idle" min={300} max={86400} defaultValue={data.session_idle} required />
        </label>
        <label>
          {t("sec.policy.life")}
          <input type="number" name="session_lifetime" min={900} max={604800} defaultValue={data.session_lifetime} required />
        </label>
        <button>{t("common.save")}</button>
      </form>
      <button
        className="danger"
        onClick={async () => {
          try {
            const r = await call<{ revoked: number }>("orgs/sessions/revoke", "POST");
            setMsg(`${t("sec.saved")} (${r.revoked})`);
          } catch (err) {
            setMsg(err instanceof Error ? err.message : ui("Hata"));
          }
        }}
      >
        {t("sec.policy.revoke")}
      </button>
      {msg && <p role="status">{msg}</p>}
    </Panel>
  );
}

export function Security({ admin }: { admin: boolean }) {
  return (
    <div className="grid" data-no-translate>
      <MfaPanel />
      <SessionsPanel />
      {admin && <PolicyPanel />}
    </div>
  );
}

type Batch = { id: string; kind: string; total: number; attempts: number; received: string; lease_owner: string | null; lease_until: string | null; last_error: string | null; lease_expired?: boolean };
type Queue = {
  counts: Record<"queued" | "processing" | "done" | "failed", number>;
  oldest_queued_seconds: number | null;
  lines_last_hour: number;
  limit: number;
  lease_seconds: number;
  max_attempts: number;
  processing: Batch[];
  queued: Batch[];
  dead_letter: Batch[];
  workers: { id: string; ok: boolean; age_seconds: number; detail: Record<string, number> }[];
};

function Batches({ items, retry }: { items: Batch[]; retry?: (id: string) => void }) {
  if (!items.length) return <Empty>{t("q.none")}</Empty>;
  return (
    <table>
      <thead>
        <tr>
          <th>{ui("ID")}</th>
          <th>{t("q.kind")}</th>
          <th>{t("q.lines")}</th>
          <th>{t("q.attempts")}</th>
          <th>{t("q.received")}</th>
          <th>{t("q.lease")}</th>
          <th>{t("q.error")}</th>
          {retry && <th />}
        </tr>
      </thead>
      <tbody>
        {items.map((b) => (
          <tr key={b.id}>
            <td className="mono">{b.id.slice(0, 8)}</td>
            <td>{b.kind}</td>
            <td>{b.total}</td>
            <td>{b.attempts}</td>
            <td>{new Date(b.received).toLocaleString(locale())}</td>
            <td className="mono">
              {b.lease_owner || "—"} {b.lease_expired && <em>({t("q.expired")})</em>}
            </td>
            <td>{b.last_error || "—"}</td>
            {retry && (
              <td>
                <button className="ghost" onClick={() => retry(b.id)}>
                  {t("q.retry")}
                </button>
              </td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function QueueMonitor() {
  const { data, error, reload } = useResource<Queue>("queue");
  const [msg, setMsg] = useState("");
  useEffect(() => {
    const id = setInterval(reload, 10000);
    return () => clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  if (error) return <Failure error={error} retry={reload} />;
  if (!data) return <Loading />;
  return (
    <div data-no-translate>
      <Panel title={t("q.title")} actions={<button className="ghost" onClick={reload}>{t("common.refresh")}</button>}>
        <div className="stats">
          <Stat label={t("q.queued")} value={data.counts.queued} />
          <Stat label={t("q.processing")} value={data.counts.processing} />
          <Stat label={t("q.done")} value={data.counts.done} />
          <Stat label={t("q.failed")} value={data.counts.failed} tone={data.counts.failed ? "bad" : undefined} />
        </div>
        <p>
          {data.oldest_queued_seconds !== null && t("q.oldest", { s: data.oldest_queued_seconds }) + " · "}
          {t("q.hour", { n: data.lines_last_hour })}
        </p>
        <small>{t("q.limit", { n: data.limit, l: data.lease_seconds, a: data.max_attempts })}</small>
      </Panel>
      <Panel title={t("q.workers")}>
        {data.workers.length ? (
          <ul>
            {data.workers.map((w) => (
              <li key={w.id}>
                <span className="mono">{w.id}</span> · {w.ok ? t("q.healthy") : t("q.stale")} · {Math.round(w.age_seconds)} {ui("s")}
              </li>
            ))}
          </ul>
        ) : (
          <Empty>{t("q.none")}</Empty>
        )}
      </Panel>
      <Panel title={t("q.processing")}>
        <Batches items={data.processing} />
      </Panel>
      <Panel title={t("q.failed")}>
        <Batches
          items={data.dead_letter}
          retry={async (id) => {
            try {
              await call(`batches/${id}/retry`, "POST");
              reload();
            } catch (e) {
              setMsg(e instanceof Error ? e.message : ui("Hata"));
            }
          }}
        />
        {msg && <p role="alert">{msg}</p>}
      </Panel>
    </div>
  );
}

import { Icon } from "./icons";
import { number, ui } from "./i18n";
import { ReactNode, useEffect, useRef, useState } from "react";
import { Risk, STATE_LABEL } from "./api";

const LEVEL: Record<string, string> = { Kritik: "crit", Yüksek: "high", Orta: "med", Düşük: "low" };

export function Sev({ value, score }: { value: string; score?: number | null }) {
  return (
    <span className={"sev " + (LEVEL[value] || "low")} title={ui("Önem derecesi") + ": " + ui(value)}>
      {ui(value)}
      {score !== undefined && score !== null && <b>{score}</b>}
    </span>
  );
}

export function State({ value }: { value: string }) {
  return <span className={"state s-" + value}>{STATE_LABEL[value] || value}</span>;
}

export function Tip({ text }: { text: string }) {
  return (
    <span className="tip" tabIndex={0} role="note" aria-label={text} data-tip={text}>
      ?
    </span>
  );
}

export function Panel({ title, tip, actions, children, className }: { title?: ReactNode; tip?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={"panel " + (className || "")}>
      {(title || actions) && (
        <header>
          <h2>
            {title}
            {tip && <Tip text={tip} />}
          </h2>
          {actions && <div className="tools">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Loading({ label = ui("Yükleniyor…") }: { label?: string }) {
  return (
    <div className="placeholder" role="status" aria-live="polite">
      <span className="skeleton" aria-hidden />
      {label}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="placeholder empty">{children}</div>;
}

export function Failure({ error, retry }: { error: string; retry?: () => void }) {
  return (
    <div className="placeholder failure" role="alert">
      {error}
      {retry && (
        <button className="ghost" onClick={retry}>
          {ui("Yeniden dene")}
        </button>
      )}
    </div>
  );
}

/** Loading / error / empty wrapper. */
export function View<T>({ data, error, retry, empty, children }: { data: T | undefined; error: string; retry?: () => void; empty?: (d: T) => boolean; children: (d: T) => ReactNode }) {
  if (error && data === undefined) return <Failure error={error} retry={retry} />;
  if (data === undefined) return <Loading />;
  return (
    <>
      {error && <Failure error={ui("Son yenileme başarısız: ") + error} retry={retry} />}
      {empty && empty(data) ? <Empty>{ui("Kayıt yok.")}</Empty> : children(data)}
    </>
  );
}

export function Stat({ label, value, hint, tone, tip }: { label: string; value: ReactNode; hint?: ReactNode; tone?: string; tip?: string }) {
  return (
    <div className={"stat " + (tone || "")}>
      <span>
        {label}
        {tip && <Tip text={tip} />}
      </span>
      <b>{typeof value==="number"?number(value):value}</b>
      {hint && <small>{hint}</small>}
    </div>
  );
}

export function Pager({ page, size, total, go }: { page: number; size: number; total: number; go: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <nav className="pager" aria-label={ui("Sayfalama")}>
      <span>
        {number(total === 0 ? 0 : (page - 1) * size + 1)}–{number(Math.min(total, page * size))} / {number(total)}
      </span>
      <button className="ghost" disabled={page <= 1} onClick={() => go(page - 1)}>
        {ui("‹ Önceki")}
      </button>
      <span>
        {ui("Sayfa")} {page}/{pages}
      </span>
      <button className="ghost" disabled={page >= pages} onClick={() => go(page + 1)}>
        {ui("Sonraki ›")}
      </button>
    </nav>
  );
}

type Confirm = { title: string; body: ReactNode; confirm: string; danger?: boolean; run: () => Promise<unknown> | void };

/** Promise-free confirmation dialog built on the native <dialog> element. */
export function useConfirm() {
  const [req, setReq] = useState<Confirm>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    if (req && ref.current && !ref.current.open) ref.current.showModal();
  }, [req]);
  function close() {
    ref.current?.close();
    setReq(undefined);
    setError("");
  }
  const node = req ? (
    <dialog ref={ref} className="confirm" onClose={close} aria-labelledby="confirm-title">
      <h3 id="confirm-title">{req.title}</h3>
      <div>{req.body}</div>
      {error && <p role="alert" className="error">{error}</p>}
      <footer>
        <button className="ghost" onClick={close} disabled={busy}>
          {ui("Vazgeç")}
        </button>
        <button
          className={req.danger ? "danger" : "primary"}
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setError("");
            try {
              await req.run();
              close();
            } catch (e) {
              setError(e instanceof Error ? e.message : ui("İşlem başarısız"));
            } finally {
              setBusy(false);
            }
          }}
        >
          {busy ? ui("İşleniyor…") : req.confirm}
        </button>
      </footer>
    </dialog>
  ) : null;
  return { ask: setReq, node };
}

export function RiskBar({ risk, compact }: { risk: Risk; compact?: boolean }) {
  const cls = { critical: "crit", high: "high", medium: "med", low: "low" }[risk.category.key] || "low";
  return (
    <div className={"riskbar " + cls} title={"Risk " + risk.score + "/100 · " + ui(risk.category.label)}>
      <div>
        <i style={{ width: risk.score + "%" }} />
      </div>
      <b>{risk.score}</b>
      {!compact && <span>{ui(risk.category.label)}</span>}
    </div>
  );
}

const FACTOR: Record<string, string> = {
  detection: ui("Tespit puanı"),
  confidence: ui("Güven"),
  asset: ui("Varlık önemi"),
  history: ui("Geçmiş"),
  correlation: ui("Korelasyon"),
  watchlist: ui("İzleme listesi"),
  recency: ui("Güncellik"),
};

export function RiskBreakdown({ risk }: { risk: Risk }) {
  return (
    <div className="breakdown">
      <RiskBar risk={risk} />
      <table>
        <tbody>
          {risk.components.map((c, i) => (
            <tr key={i}>
              <th>{FACTOR[c.factor] || c.factor}</th>
              <td className={c.value > 0 && c.factor !== "detection" ? "up" : c.value < 0 ? "down" : ""}>
                {c.factor === "detection" ? c.value : (c.value > 0 ? "+" : "") + c.value}
              </td>
              <td>{c.text}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <small>{ui("Risk modeli v3 · 0–100 · Düşük 0–24 · Orta 25–49 · Yüksek 50–74 · Kritik 75–100")}</small>
    </div>
  );
}

/** Stacked vertical bars. series: [key, className, label] */
export function Bars({ data, series, labels, height = 120, title }: { data: Record<string, number>[]; series: [string, string, string][]; labels: string[]; height?: number; title: string }) {
  const max = Math.max(1, ...data.map((d) => series.reduce((s, [k]) => s + (d[k] || 0), 0)));
  const w = 100 / Math.max(1, data.length);
  return (
    <figure className="chart" aria-label={title}>
      <svg viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" role="img" aria-label={title}>
        {[0.25, 0.5, 0.75].map((f) => (
          <line key={f} x1="0" x2="100" y1={height * f} y2={height * f} className="gridline" />
        ))}
        {data.map((d, i) => {
          let y = height;
          return (
            <g key={i}>
              <title>{labels[i] + " · " + series.map(([k, , l]) => ui(l) + " " + (d[k] || 0)).join(" · ")}</title>
              {series.map(([k, cls]) => {
                const h = ((d[k] || 0) / max) * (height - 4);
                y -= h;
                return h > 0 ? <rect key={k} className={cls} x={i * w + w * 0.15} width={w * 0.7} y={y} height={h} /> : null;
              })}
            </g>
          );
        })}
      </svg>
      <figcaption>
        <span>{labels[0]}</span>
        <span>{labels[Math.floor(labels.length / 2)]}</span>
        <span>{labels.at(-1)}</span>
      </figcaption>
      <div className="legend">
        {series.map(([k, cls, l]) => (
          <span key={k}>
            <i className={cls} />
            {ui(l)}
          </span>
        ))}
        <span className="muted">{ui("En yüksek")} {max}</span>
      </div>
    </figure>
  );
}

export function Line({ values, height = 60, title, cls = "line" }: { values: number[]; height?: number; title: string; cls?: string }) {
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${(i / Math.max(1, values.length - 1)) * 100},${height - (v / max) * (height - 6) - 3}`).join(" ");
  return (
    <svg className={"spark " + cls} viewBox={`0 0 100 ${height}`} preserveAspectRatio="none" role="img" aria-label={title}>
      <title>{title}</title>
      <polyline points={pts} fill="none" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

export function Donut({ parts, label }: { parts: { label: string; value: number; cls: string }[]; label: string }) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  let offset = 0;
  return (
    <div className="donut">
      <svg viewBox="0 0 42 42" role="img" aria-label={label}>
        <circle cx="21" cy="21" r="15.9" className="track" />
        {parts.map((p) => {
          const len = total ? (100 * p.value) / total : 0;
          const el = <circle key={p.label} cx="21" cy="21" r="15.9" className={p.cls} pathLength="100" strokeDasharray={`${len} ${100 - len}`} strokeDashoffset={-offset}><title>{ui(p.label)} · {p.value}</title></circle>;
          offset += len;
          return el;
        })}
        <text x="21" y="23" textAnchor="middle">
          {number(total)}
        </text>
      </svg>
      <ul>
        {parts.map((p) => (
          <li key={p.label}>
            <i className={p.cls} />
            {ui(p.label)}
            <b>{number(p.value)}</b>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function HBars({ items, unit = "" }: { items: { name: string; count: number; extra?: ReactNode }[]; unit?: string }) {
  const max = Math.max(1, ...items.map((x) => x.count));
  if (!items.length) return <Empty>{ui("Veri yok.")}</Empty>;
  return (
    <ul className="hbars">
      {items.map((x) => (
        <li key={x.name}>
          <span title={x.name}>{x.name}</span>
          <div>
            <i style={{ width: (100 * x.count) / max + "%" }} />
          </div>
          <b>
            {x.count}
            {unit}
          </b>
          {x.extra}
        </li>
      ))}
    </ul>
  );
}

export function Field({ label, children, tip }: { label: string; children: ReactNode; tip?: string }) {
  return (
    <label className="field">
      <span>
        {label}
        {tip && <Tip text={tip} />}
      </span>
      {children}
    </label>
  );
}


export function CopyValue({value}:{value:string}) {
  const [state,setState]=useState("");
  return <button className="copy-value" title={state||ui("Kopyala")} onClick={async e=>{
    e.stopPropagation();
    try{await navigator.clipboard.writeText(value);setState(ui("Kopyalandı"));}
    catch{setState(ui("İşlem başarısız"));}
  }}><bdi dir="ltr">{value}</bdi><Icon name="copy"/><span role="status">{state}</span></button>;
}

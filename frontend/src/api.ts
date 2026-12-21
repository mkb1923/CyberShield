import { ui, locale as languageTag } from "./i18n";
import { useEffect, useRef, useState } from "react";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(ui(message));
    this.status = status;
  }
}

let reauthWaiter: Promise<boolean> | null = null;

/** Ask the user to re-authenticate (ReauthDialog answers); one dialog at a time. */
export function requestReauth(): Promise<boolean> {
  if (!reauthWaiter)
    reauthWaiter = new Promise<boolean>((resolve) =>
      window.dispatchEvent(new CustomEvent("shield:reauth", { detail: resolve })),
    ).finally(() => {
      reauthWaiter = null;
    });
  return reauthWaiter;
}

export async function call<T>(path: string, method = "GET", body?: unknown, retried = false): Promise<T> {
  let res: Response;
  try {
    res = await fetch("/api/" + path, {
      method,
      headers: { "Content-Type": "application/json", "X-CSRF": "1" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(ui("Sunucuya ulaşılamadı"), 0);
  }
  if (res.status === 401 && path !== "login" && path !== "login/mfa" && path !== "reauth")
    window.dispatchEvent(new Event("expired"));
  if (res.status === 403 && res.headers.get("x-cs-reauth") && !retried) {
    if (res.headers.get("x-cs-reauth")==="oidc") { window.location.assign("/api/oidc/start"); throw new Error("OIDC"); }
    if (await requestReauth()) return call<T>(path, method, body, true);
  }
  if (res.status === 403 && res.headers.get("x-cs-mfa-setup")) window.dispatchEvent(new Event("shield:mfa-setup"));
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const detail = typeof data.detail === "string" ? data.detail : ui("İstek başarısız (") + res.status + ")";
    throw new ApiError(detail, res.status);
  }
  const type = res.headers.get("content-type") || "";
  return (type.includes("json") ? res.json() : res.text()) as Promise<T>;
}

/** Raw-body upload (evidence files): the bytes are sent as they are. */
export async function upload<T>(path: string, file: File): Promise<T> {
  let res: Response;
  try {
    res = await fetch("/api/" + path, {
      method: "POST",
      headers: { "Content-Type": file.type || "application/octet-stream", "X-CSRF": "1" },
      body: file,
    });
  } catch {
    throw new ApiError(ui("Sunucuya ulaşılamadı"), 0);
  }
  if (res.status === 401) window.dispatchEvent(new Event("expired"));
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new ApiError(typeof data.detail === "string" ? data.detail : ui("Yükleme başarısız (") + res.status + ")", res.status);
  }
  return res.json() as Promise<T>;
}

export async function download(path: string, name: string) {
  const res = await fetch("/api/" + path);
  if (res.status === 401) window.dispatchEvent(new Event("expired"));
  if (!res.ok) throw new ApiError((await res.json().catch(() => ({}))).detail || "İndirme başarısız", res.status);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}

export function qs(params: Record<string, string | number | undefined | null | boolean>) {
  const p = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  });
  return p.toString();
}

/** Load data, track loading/error and reload on demand or on live changes. */
export function useResource<T>(path: string | null, deps: unknown[] = [], live = true) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const seq = useRef(0);
  async function reload() {
    if (!path) return;
    const n = ++seq.current;
    setLoading(true);
    try {
      const value = await call<T>(path);
      if (n === seq.current) {
        setData(value);
        setError("");
      }
    } catch (e) {
      if (n === seq.current) setError(e instanceof Error ? e.message : ui("Hata"));
    } finally {
      if (n === seq.current) setLoading(false);
    }
  }
  useEffect(() => {
    void reload();
    if (!live) return;
    const fn = () => void reload();
    window.addEventListener("shield:refresh", fn);
    return () => window.removeEventListener("shield:refresh", fn);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps]);
  return { data, error, loading, reload, setData };
}

/**
 * One shared WebSocket per tab. Change signals are coalesced (at most one
 * refresh per 2 s) so bursts of events do not flood the API rate limit.
 */
export function useLive() {
  const [state, setState] = useState<"connecting" | "live" | "offline">("connecting");
  useEffect(() => {
    let socket: WebSocket | undefined;
    let timer = 0;
    let pending = 0;
    let last = 0;
    let done = false;
    function emit() {
      pending = 0;
      last = Date.now();
      window.dispatchEvent(new Event("shield:refresh"));
      window.dispatchEvent(new Event("alertsChanged"));
    }
    function signal() {
      if (pending) return;
      pending = window.setTimeout(emit, Math.max(0, 2000 - (Date.now() - last)));
    }
    function start() {
      socket = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/api/live");
      socket.onmessage = () => {
        setState("live");
        signal();
      };
      socket.onclose = () => {
        if (done) return;
        setState("offline");
        timer = window.setTimeout(start, 4000);
      };
    }
    start();
    return () => {
      done = true;
      clearTimeout(timer);
      clearTimeout(pending);
      socket?.close();
    };
  }, []);
  return state;
}

export const dt = (s?: string | null) => (s ? new Date(s).toLocaleString(languageTag()) : "—");
export const short = (s?: string | null) =>
  s ? new Date(s).toLocaleString(languageTag(), { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : "—";
export function ago(s?: string | null) {
  if (!s) return "—";
  const sec = Math.round((Date.now() - +new Date(s)) / 1000);
  const fmt = new Intl.RelativeTimeFormat(languageTag(), {style:"short"});
  if (sec < 60) return fmt.format(-sec, "second");
  if (sec < 3600) return fmt.format(-Math.round(sec / 60), "minute");
  if (sec < 86400) return fmt.format(-Math.round(sec / 3600), "hour");
  return fmt.format(-Math.round(sec / 86400), "day");
}

export const SEVERITIES = ["Kritik", "Yüksek", "Orta", "Düşük"] as const;
export const STATE_LABEL: Record<string, string> = {
  open: ui("Açık"),
  investigating: ui("İnceleniyor"),
  contained: ui("Kontrol altında"),
  resolved: ui("Çözüldü"),
  closed: ui("Kapalı"),
};
export const VERDICT_LABEL: Record<string, string> = {
  true_positive: ui("Gerçek pozitif"),
  false_positive: ui("Yanlış pozitif"),
  benign: ui("Zararsız"),
  undetermined: ui("Belirsiz"),
};
export const ACTION_STATE: Record<string, string> = {
  simulated: ui("Simüle (dry-run)"),
  pending_approval: ui("Onay bekliyor"),
  executed: ui("Uygulandı"),
  rejected: ui("Reddedildi"),
  rolled_back: ui("Geri alındı"),
  blocked: ui("Koruma engelledi"),
  failed: ui("Başarısız"),
};

export type RiskComponent = { factor: string; value: number; text: string };
export type Risk = { score: number; category: { key: string; label: string }; components: RiskComponent[] };
export type Mitre = { id: string; name: string; tactic: string };
export type Alert = {
  id: number;
  rule: string;
  title: string;
  category: string;
  dimension: string;
  group_key: string;
  occurred_at: string;
  detected_at: string | null;
  version: number;
  observed: number;
  threshold: number;
  score: number;
  severity: string;
  confidence: number | null;
  duplicates: number | null;
  status: string;
  incident: number;
  parent: number | null;
  first_seen: string;
  last_seen: string;
  risk: { ip_reputation: number | null; anomaly: number | null; weight: number; excess: number };
  risk_now: Risk;
  details: { evidence_truncated?:boolean; raw_links_truncated?:boolean; group_count?:number; anomaly_score?: number; coverage_pct?: number; history_days?: number; learning_days?: number; evidence?: {alert_id:number; first:string; last?:string; source:string; rule:string}[]; explanation?: string; signatures?: string[]; samples?: string[]; intel?: string } | null;
  mitre: Mitre[];
  recommendations: string[];
  evidence: number[];
};

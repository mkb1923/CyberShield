/// <reference types="vite/client" />
import english from "./locales/en.json";

import languages from "./languages.json";
export { languages };
type Language = keyof typeof languages;
const supported = (code: string): code is Language => Object.hasOwn(languages, code);
function detect(): Language {
  const saved = localStorage.getItem("cs-lang");
  if (saved && supported(saved)) return saved;
  for (const tag of navigator.languages || [navigator.language]) {
    const code = tag.toLowerCase().split("-")[0];
    if (supported(code)) return code;
  }
  return "en";
}
const language = detect();
export const currentLanguage = () => language;
export const locale = () => language === "zh" ? "zh-Hans" : language === "en" ? "en-GB" : language;
const sources = import.meta.glob<Record<string,string>>(["./locales/*.json","!./locales/en.json"], { import: "default" });
const fallback: Record<string,string> = english;
let messages = fallback;
export async function initialize() {
  if (language !== "en") {
    try { messages = await sources[`./locales/${language}.json`](); }
    catch { console.warn("Language pack unavailable. Using English."); }
  }
  document.documentElement.lang = locale();
  document.documentElement.dir = language === "ar" ? "rtl" : "ltr";
  document.title = "CyberShield · SOC";
}
export function ui(source: string) {
  const key = source.trim();
  const text = Object.hasOwn(messages,key) ? messages[key] : fallback[key];
  if (!text || typeof text !== "string") return source;
  return source.replace(key, () => text);
}
export function selectLanguage(code: string) {
  if (supported(code) && code !== language) {
    localStorage.setItem("cs-lang",code);
    location.reload();
  }
}
const numbers = new Intl.NumberFormat(locale());
export const number = (value:number) => numbers.format(value);

// Translate only the catalogue prefix of generated titles. The suffix is evidence.
export function incidentTitle(title:string, kind:string) {
  if (kind === "manual") return title;
  const [rule,...rest]=title.split(" · ");
  return [ui(rule),...rest].join(" · ");
}
export function notification(message:string) {
  const sla=/^Vaka #(\d+) SLA süresini aştı$/.exec(message);
  if(sla) return ui("Vaka")+" #"+sla[1]+" · "+ui("SLA süresini aştı");
  if(message.startsWith("Öncelikli yanıt · ")) return ui("Öncelikli yanıt")+message.slice("Öncelikli yanıt".length);
  return message;
}

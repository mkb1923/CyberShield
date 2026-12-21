import { ui, locale as languageTag } from "./i18n";
import { useEffect, useState } from "react";
import { RetryBatch, Sources } from "./V9";

type Row = {
  id:number; batch:string; line:number; kind:string; state:string; raw:string;
  error:string|null; occurred_at:string|null; src_ip:string|null; action:string|null;
  outcome:string|null; account:string|null;
};
type Page = {items:Row[]; before:number|null};
const sources = <><option value="linux">{ui("Linux auth.log")}</option><option value="nginx">{ui("Nginx access")}</option>
  <option value="windows">{ui("Windows Security JSON")}</option><option value="json">{ui("Genel JSON")}</option>
  <option value="syslog">{ui("Syslog")}</option><option value="apache">{ui("Apache access")}</option><option value="auditd">{ui("Linux auditd")}</option>
  <option value="firewall">{ui("Firewall (UFW/iptables)")}</option><option value="vpn">{ui("VPN (OpenVPN)")}</option>
  <option value="cloudtrail">{ui("AWS CloudTrail")}</option><option value="gcp_audit">{ui("GCP Audit")}</option><option value="app_auth">{ui("App auth JSON")}</option></>;

async function request<T>(url:string,init?:RequestInit):Promise<T>{
  const response=await fetch("/api/"+url,init);
  if(response.status===401) window.dispatchEvent(new Event("expired"));
  const data=await response.json().catch(()=>null);
  if(!response.ok || !data) throw Error(ui(typeof data?.detail==="string" ? data.detail : "İstek başarısız"));
  return data;
}

export default function Logs({admin}:{admin:boolean}){
  const [page,setPage]=useState<Page>();
  const [query,setQuery]=useState(new URLSearchParams());
  const [error,setError]=useState("");
  const [message,setMessage]=useState("");
  const [sending,setSending]=useState(false);
  const [batch,setBatch]=useState("");
  const [notice,setNotice]=useState("");
  useEffect(()=>{
    let active=true;
    let timer:number;
    setPage(undefined);
    setError("");
    async function refresh(){
      try{
        const result=await request<Page>("logs?"+query);
        if(!active)return;
        setPage(result);
        if(result.items.some(row=>row.state==="queued")) timer=window.setTimeout(refresh,2000);
      }catch(e){if(active)setError(String(e))}
    }
    void refresh();
    return ()=>{active=false;clearTimeout(timer)};
  },[query]);
  return <section className="events">
    <small>{ui("CYBERSHIELD / LOGS & EVENTS")}</small>
    <h1>{ui("Loglar ve olaylar")}</h1>
    <Sources admin={admin}/>
    {admin && <details><summary>{ui("Dosyadan log al")}</summary>
      <p>{ui("UTF-8 · En fazla 1 MiB ve 5000 satır. Her JSON nesnesi ayrı satırda olmalı.")}</p>
      <form onSubmit={async ev=>{
        ev.preventDefault();
        const form=new FormData(ev.currentTarget);
        const file=form.get("file") as File;
        setSending(true);setMessage("");
        try{
          if(file.size>1048576)throw Error("Dosya 1 MiB sınırını aşıyor");
          const params=new URLSearchParams({kind:String(form.get("kind")),zone:String(form.get("zone"))});
          if(form.get("reference"))params.set("reference",String(form.get("reference")));
          const result=await request<{id:string;total:number}>("ingest?"+params,{method:"POST",headers:{"X-CSRF":"1"},body:file});
          setBatch(result.id);
          setMessage(result.total+ui(" satır kabul edildi · ")+result.id);
          setQuery(new URLSearchParams({batch:result.id}));
        }catch(e){setMessage(String(e))}finally{setSending(false)}
      }}>
        <label>{ui("Kaynak")}<select name="kind">{sources}</select></label>
        <label>{ui("Kaynak saat dilimi")}<input name="zone" required defaultValue={Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"}/></label>
        <label>{ui("Referans tarihi (isteğe bağlı)")}<input type="date" name="reference"/></label>
        <label>{ui("Dosya")}<input required type="file" name="file"/></label>
        <button disabled={sending}>{sending?ui("Gönderiliyor…"):ui("Yükle")}</button>
      </form>
      <p role="status">{message}</p>
    </details>}
    <form key={batch} onSubmit={ev=>{
      ev.preventDefault();
      const params=new URLSearchParams();
      new FormData(ev.currentTarget).forEach((value,key)=>{
        if(value)params.set(key,key==="start"||key==="end"?new Date(String(value)).toISOString():String(value));
      });
      setQuery(params);
    }}>
      <label>{ui("Ham metinde ara")}<input name="q" maxLength={200}/></label>
      <label>{ui("Kaynak")}<select name="kind"><option value="">{ui("Tümü")}</option>{sources}</select></label>
      <label>{ui("İşleme durumu")}<select name="status"><option value="">{ui("Tümü")}</option><option value="parsed">{ui("Ayrıştırıldı")}</option>
      <option value="pending">{ui("Bekliyor")}</option><option value="error">{ui("Hatalı satır")}</option><option value="failed">{ui("İş başarısız")}</option></select></label>
      <label>{ui("Alım kimliği")}<input name="batch" defaultValue={batch}/></label>
      <label>{ui("IP")}<input name="ip"/></label><label>{ui("Hesap")}<input name="account"/></label>
      <label>{ui("İşlem")}<input name="action"/></label><label>{ui("Sonuç")}<input name="outcome"/></label>
      <label>{ui("Başlangıç (yerel)")}<input name="start" type="datetime-local"/></label>
      <label>{ui("Bitiş (yerel)")}<input name="end" type="datetime-local"/></label>
      <button>{ui("Ara")}</button><button type="button" onClick={ev=>{ev.currentTarget.form?.reset();setBatch("");setQuery(new URLSearchParams())}}>{ui("Temizle")}</button>
    </form>
    {notice&&<p role="status" className="note">{notice}</p>}
    {error?<p role="alert">{error}</p>:!page?<p>{ui("Yükleniyor…")}</p>:!page.items.length?<p>{ui("Kayıt bulunamadı.")}</p>:page.items.map(row=>{
      const {raw,...event}=row;
      return <details key={row.id}>
        <summary><span>{row.kind} · #{row.line}</span> {row.occurred_at?new Date(row.occurred_at).toLocaleString(languageTag()):row.error || (row.state==="failed"?ui("İş başarısız"):ui("Bekliyor"))} {[row.src_ip,row.account,row.action,row.outcome].filter(Boolean).join(" · ")}</summary>
        {admin&&row.state==="failed"&&<RetryBatch batch={row.batch} done={()=>{setNotice(ui("İş ")+row.batch+ui(" yeniden kuyruğa alındı"));setQuery(new URLSearchParams(query))}}/>}
        <h3>{ui("Ham satır")}</h3><pre>{raw}</pre>
        <h3>{row.occurred_at?ui("Ayrıştırılmış olay"):ui("Alım bilgileri")}</h3><pre>{JSON.stringify(event,null,2)}</pre>
      </details>
    })}
    <nav>{query.has("before")&&<button onClick={()=>{const p=new URLSearchParams(query);p.delete("before");setQuery(p)}}>{ui("İlk sayfa")}</button>}
    {page?.before&&<button onClick={()=>{const p=new URLSearchParams(query);p.set("before",String(page.before));setQuery(p)}}>{ui("Sonraki sayfa")}</button>}</nav>
  </section>
}


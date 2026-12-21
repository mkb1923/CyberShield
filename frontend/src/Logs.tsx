import { useEffect, useState } from "react";
import { RetryBatch, Sources } from "./V9";

type Row = {
  id:number; batch:string; line:number; kind:string; state:string; raw:string;
  error:string|null; occurred_at:string|null; src_ip:string|null; action:string|null;
  outcome:string|null; account:string|null;
};
type Page = {items:Row[]; before:number|null};
const sources = <><option value="linux">Linux auth.log</option><option value="nginx">Nginx access</option>
  <option value="windows">Windows Security JSON</option><option value="json">Genel JSON</option>
  <option value="syslog">Syslog</option><option value="apache">Apache access</option><option value="auditd">Linux auditd</option>
  <option value="firewall">Firewall (UFW/iptables)</option><option value="vpn">VPN (OpenVPN)</option>
  <option value="cloudtrail">AWS CloudTrail</option><option value="gcp_audit">GCP Audit</option><option value="app_auth">App auth JSON</option></>;

async function request<T>(url:string,init?:RequestInit):Promise<T>{
  const response=await fetch("/api/"+url,init);
  if(response.status===401) window.dispatchEvent(new Event("expired"));
  const data=await response.json().catch(()=>null);
  if(!response.ok || !data) throw Error(data?.detail || "İstek tamamlanamadı");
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
    <small>CYBERSHIELD / LOGS & EVENTS</small>
    <h1>Loglar ve olaylar</h1>
    <Sources admin={admin}/>
    {admin && <details><summary>Dosyadan log al</summary>
      <p>UTF-8 · En fazla 1 MiB ve 5000 satır. Her JSON nesnesi ayrı satırda olmalı.</p>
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
          setMessage(result.total+" satır kabul edildi · "+result.id);
          setQuery(new URLSearchParams({batch:result.id}));
        }catch(e){setMessage(String(e))}finally{setSending(false)}
      }}>
        <label>Kaynak<select name="kind">{sources}</select></label>
        <label>Kaynak saat dilimi<input name="zone" required defaultValue={Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"}/></label>
        <label>Referans tarihi (isteğe bağlı)<input type="date" name="reference"/></label>
        <label>Dosya<input required type="file" name="file"/></label>
        <button disabled={sending}>{sending?"Gönderiliyor…":"Yükle"}</button>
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
      <label>Ham metinde ara<input name="q" maxLength={200}/></label>
      <label>Kaynak<select name="kind"><option value="">Tümü</option>{sources}</select></label>
      <label>İşleme durumu<select name="status"><option value="">Tümü</option><option value="parsed">Ayrıştırıldı</option>
      <option value="pending">Bekliyor</option><option value="error">Hatalı satır</option><option value="failed">İş başarısız</option></select></label>
      <label>Alım kimliği<input name="batch" defaultValue={batch}/></label>
      <label>IP<input name="ip"/></label><label>Hesap<input name="account"/></label>
      <label>İşlem<input name="action"/></label><label>Sonuç<input name="outcome"/></label>
      <label>Başlangıç (yerel)<input name="start" type="datetime-local"/></label>
      <label>Bitiş (yerel)<input name="end" type="datetime-local"/></label>
      <button>Ara</button><button type="button" onClick={ev=>{ev.currentTarget.form?.reset();setBatch("");setQuery(new URLSearchParams())}}>Temizle</button>
    </form>
    {notice&&<p role="status" className="note">{notice}</p>}
    {error?<p role="alert">{error}</p>:!page?<p>Yükleniyor…</p>:!page.items.length?<p>Kayıt bulunamadı.</p>:page.items.map(row=>{
      const {raw,...event}=row;
      return <details key={row.id}>
        <summary><span>{row.kind} · #{row.line}</span> {row.occurred_at?new Date(row.occurred_at).toLocaleString("tr-TR"):row.error || (row.state==="failed"?"İş başarısız":"Bekliyor")} {[row.src_ip,row.account,row.action,row.outcome].filter(Boolean).join(" · ")}</summary>
        {admin&&row.state==="failed"&&<RetryBatch batch={row.batch} done={()=>{setNotice("İş "+row.batch+" yeniden kuyruğa alındı");setQuery(new URLSearchParams(query))}}/>}
        <h3>Ham satır</h3><pre>{raw}</pre>
        <h3>{row.occurred_at?"Ayrıştırılmış olay":"Alım bilgileri"}</h3><pre>{JSON.stringify(event,null,2)}</pre>
      </details>
    })}
    <nav>{query.has("before")&&<button onClick={()=>{const p=new URLSearchParams(query);p.delete("before");setQuery(p)}}>İlk sayfa</button>}
    {page?.before&&<button onClick={()=>{const p=new URLSearchParams(query);p.set("before",String(page.before));setQuery(p)}}>Sonraki sayfa</button>}</nav>
  </section>
}


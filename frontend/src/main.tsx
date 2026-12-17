import {Guide} from "./Guide"
import {AlarmTable,Drawer,terms,message} from "./Soc"
import { useState, useEffect, FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import {Dashboard,Keys} from "./Operations";import Logs from "./Logs";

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

export async function api<T>(
  path: string,
  method = "GET",
  body?: unknown,
): Promise<T> {
  const res = await fetch("/api/" + path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRF": "1" },
    body: JSON.stringify(body),
  });
  if (res.status === 401 && path !== "login")
    window.dispatchEvent(new Event("expired"));
  if (!res.ok)
    throw Error(
      String((await res.json().catch(() => ({}))).detail || "İstek tamamlanamadı").replace(/.*object Object.*/,"Girdiğiniz değerleri kontrol edin."),
    );
  return res.json();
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
 const pages=["Genel bakış","Kayıtlar ve olaylar","Tehditler","Vakalar","Raporlar","Ayarlar"]
 const routes=["dashboard","logs","threats","incidents","reports","settings"]
 const [route,go]=useState(location.hash)
 useEffect(()=>{const sync=()=>go(location.hash);window.addEventListener("hashchange",sync);return()=>window.removeEventListener("hashchange",sync)},[])
 const page=routes.indexOf(route.slice(1).split("/")[0])
 
  const [user, setUser] = useState<User | null>(null),
    [busy, setBusy] = useState(true),
    [error, setError] = useState(""),
    [note, setNote] = useState("");
  const [users, setUsers] = useState<User[]>([]),
    [logs, setLogs] = useState<Entry[]>([]),
    [days, setDays] = useState(90);
  const [tab, setTab] = useState("Kullanıcılar"),
    [edit, setEdit] = useState<User>(),
    [ready, setReady] = useState(false);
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
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }
  async function load(t: string) {
    setReady(false);
    if (t === "Kullanıcılar") setUsers(await api<User[]>("users"));
    else if (t === "Denetim kayıtları") setLogs(await api<Entry[]>("audit"));
    else
      setDays(
        (await api<{ retention_days: number }>("settings")).retention_days,
      );
    setReady(true);
  }
  async function enter(u: User) {
    setUser(u);
    if (u.role === "Admin") await load("Kullanıcılar");
  }
  useEffect(() => {
    window.addEventListener("expired", clear);
    void run(async () => {
      try {
        await enter(await api<User>("me"));
      } catch (e) {
        if (!(e instanceof Error && e.message === "Oturum gerekli")) throw e;
      }
    });
    return () => window.removeEventListener("expired", clear);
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
            <label>TOTP veya kurtarma kodu<input name="otp" autoComplete="one-time-code" maxLength={32}/></label>
            <button disabled={busy}>Oturum aç →</button>
            {status}
          </form>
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
  return (
    <>
      <header>
        {brand}
        <b>
          {user.name} · {terms[user.role]}
        </b>
        <button
          disabled={busy}
          onClick={() =>
            run(async () => {
              await api("logout", "POST");
              clear();
            })
          }
        >
          Çıkış
        </button>
        <details><summary>TOTP kur</summary><form onSubmit={e=>{e.preventDefault()
 const password=String(new FormData(e.currentTarget).get("password")||"")
 e.currentTarget.reset()
 void run(async()=>{
 if(!password)return
 const {seed}=await api<{seed:string}>("totp","POST",{password})
 const otp=prompt("Doğrulayıcıya zaman tabanlı anahtarı ekleyin ve kodu yazın. "+seed)
 if(otp){const {codes}=await api<{codes:string[]}>("totp","POST",{password,otp});showCodes(codes)}
 })}}><input name="password" type="password" required autoComplete="current-password" placeholder="Mevcut parola"/><button>Kur</button></form></details>
        <details><summary>Kurtarma</summary>
        <form onSubmit={e=>{
          e.preventDefault()
          const form=new FormData(e.currentTarget)
          e.currentTarget.reset()
          const name=String(form.get("target")||"").trim()
          const password=String(form.get("password"))
          void run(async()=>{
            if(name){
              if(!confirm(name+" için TOTP kapatılacak ve tüm oturumlar sonlandırılacak. Onaylıyor musunuz?"))return
              await api("totp/reset","POST",{name,password})
              alert("TOTP kapatıldı. Kullanıcı yeniden kurmalı.")
              if(name.toLowerCase()===user.name)clear()
            }else{
              const otp=prompt("Önceki kurtarma kodları iptal edilecek. Yeni TOTP kodunuzu yazın.")
              if(otp)showCodes((await api<{codes:string[]}>("totp/renew","POST",{password,otp})).codes)
            }
          })
        }}>
        <input name="password" type="password" required autoComplete="current-password" placeholder="Kendi parolanız"/>
        {user.role==="Admin"&&<label>TOTP sıfırlamak için kullanıcı adı (kendi kodlarınızı yenilemek için boş bırakın)<input name="target"/></label>}
        <button>Devam</button></form></details>
      </header>
      <main>
        <nav className="jump">{pages.map((name,i)=><a key={name} aria-current={Math.max(page,0)===i?"page":undefined} href={"#"+routes[i]}>{name}</a>)}</nav>
 {page===1?<Logs admin={user.role==="Admin"}/>:page===2?<Threats admin={user.role==="Admin"}/>:page===4?<Reports/>:page!==5?<Dashboard key={route} role={terms[user.role]} incidents={page===3}/>:<>
 {user.role==="Admin"&&<Keys/>}<small>CYBERSHIELD / AYARLAR</small>
        <h1>
          {user.role === "Admin" ? "Erişim ve sistem yönetimi" : "Hesabım"}
        </h1>
        {user.role !== "Admin" ? (
          <section>
            Oturum açık · {user.name} · {terms[user.role]}
            <p>Logları ve olayları Logs & Events ekranından inceleyebilirsiniz.</p>
            {status}
          </section>
        ) : (
          <>
            <nav>
              {["Kullanıcılar", "Denetim kayıtları", "Kayıt saklama"].map((t) => (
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
                            <td>{terms[u.role]}</td>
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
                          <option key={x} value={x}>{terms[x]}</option>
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
            ) : tab === "Kayıt saklama" ? (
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
                    Denetim kayıtları kapsam dışıdır. Otomatik temizleme 2.
                    aşamada etkinleşecek.
                  </p>
                  <button disabled={busy}>Kaydet</button>
                </form>
              </section>
            ) : (
              <section>
                <h2>Denetim kayıtları</h2>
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
                          <td>{l.actor==="anonymous"?"Anonim":l.actor}</td>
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
      </>} </main>
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);


type Alarm = {
  id:number; rule:string; dimension:string; group_key:string; occurred_at:string;
  version:number; observed:number; threshold:number; score:number; severity:string;
  risk:{ip_reputation:number|null;anomaly:number|null;weight:number; excess:number}; evidence:number[];
};
type Policy = {version:number; config:Record<string,number>};
export const labels:Record<string,string> = {
 listed_ip:"Zararlı IP listesi",web_denied:"Tekrarlanan erişim reddi",web_scan:"Dizin taraması",web_path:"Şüpheli yol",
  window_seconds:"Pencere (saniye)", failures:"Başarısız giriş", distinct_accounts:"Farklı hesap",
  brute_weight:"Kaba kuvvet puanı", spray_weight:"Parola püskürtme puanı",
  success_weight:"Başarı sonrası kritik puan",
  brute_force:"Kaba kuvvet", password_spraying:"Parola püskürtme",
  success_after_failures:"Başarısız denemelerden sonra başarılı giriş"
};

function Threats({admin}:{admin:boolean}) {
  const [selected,pick]=useState<number>()
  const [items,setItems]=useState<Alarm[]>();
  const active=items?.find(x=>x.id===selected)
  const [policy,setPolicy]=useState<Policy>();
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(false);
  async function refresh(before?:number) {
    setBusy(true);
    setError("");
    try {
      const page=await api<Alarm[]>(before ? "alerts?before="+before : "alerts");
      setItems(old=>before ? [...(old||[]),...page] : page);
      setMore(page.length===50);
    } catch(e){setError(message(e))}
    finally {setBusy(false)}
  }
  useEffect(()=>{const update=()=>void refresh();window.addEventListener("alertsChanged",update);return ()=>window.removeEventListener("alertsChanged",update)},[]); const [more,setMore]=useState(false);
  useEffect(()=>{
    void refresh();
    if(admin) void api<Policy>("rules").then(setPolicy).catch(e=>setError(message(e)));
  },[admin]);
  return <section className="events">
    <Insights/><small>CYBERSHIELD / TEHDİTLER</small>
    <h1>Tehditler</h1>
    {policy && <details><summary>Kurallar · sürüm {policy.version}</summary>
      <form key={policy.version} onSubmit={async ev=>{
        ev.preventDefault();
        const data=new FormData(ev.currentTarget);
        const config=Object.fromEntries(Object.keys(policy.config).map(k=>[k,Number(data.get(k))]));
        setError("");
        try {setPolicy(await api<Policy>("rules","PUT",config))}
        catch {setError("Kural kaydedilemedi. Alanları ve yetkinizi kontrol edin.")}
      }}>
        {Object.entries(policy.config).map(([k,v])=><label key={k}>{labels[k]}
          <input name={k} type="number" required defaultValue={v}
            min={k==="success_weight"?75:k.endsWith("weight")?0:k==="window_seconds"?1:2}
            max={k.endsWith("weight")?80:k==="window_seconds"?86400:10000}/>
        </label>)}
        <button>Yeni sürümü kaydet</button>
      </form>
    </details>}
    <button disabled={busy} onClick={()=>refresh()}>{busy?"Yükleniyor…":"Alarmları yenile"}</button>
    {error && <p role="alert">{error}</p>}
    {items&&<AlarmTable rows={items.map(x=>({id:x.id,title:labels[x.rule]||x.rule,source:x.group_key,score:x.score,severity:x.severity,time:x.occurred_at}))} select={pick}/>}
    {active&&[active].map(x=><Drawer key={x.id} close={()=>pick(undefined)} title={"#"+x.id+" · "+(labels[x.rule]||x.rule)}><Guide rule={x.rule}/>
      <p>{x.severity} · {x.score}/100 · {x.group_key} · {new Date(x.occurred_at).toLocaleString("tr-TR")}</p>
      <p>{x.dimension==="account"?"Hesap":"IP"} · {x.observed} {x.rule==="password_spraying"?"farklı hesap":"başarısız giriş"} · Eşik {x.threshold} · Kural sürümü {x.version}</p>
      <p>Ağırlık {x.risk.weight} + eşik aşımı {x.risk.excess} · IP riski {x.risk.ip_reputation??"bilinmiyor"} · Anomali {x.risk.anomaly??"bilinmiyor"}</p>
      <p>Kanıt satırları · {x.evidence.join(", ")}</p>
      <a href={"#incidents/"+x.id}>Bağlı vakayı aç →</a></Drawer>)}
    {more && <button disabled={busy} onClick={()=>refresh(items?.at(-1)?.id)}>Daha fazla</button>}
  </section>
}



function Reports(){
 const [result,show]=useState("Henüz rapor oluşturulmadı.")
 const today=new Date().toISOString().slice(0,10)
 const [busy,wait]=useState(false),[error,fail]=useState("")
 return <section className="events"><small>CYBERSHIELD / RAPORLAR</small><h1>Vaka raporu</h1>
 <p>Son görülme tarihine göre · UTC · İki tarih de dahil · En fazla 10.000 vaka</p>
 <form onSubmit={async ev=>{
 ev.preventDefault()
 const params=new URLSearchParams()
 new FormData(ev.currentTarget).forEach((v,k)=>params.set(k,String(v)))
 wait(true);fail("");show("")
 try{
 const res=await fetch("/api/reports?"+params)
 if(res.status===401)window.dispatchEvent(new Event("expired"))
 if(!res.ok){const detail=(await res.json()).detail;throw Error(typeof detail==="string"?detail:"Tarih aralığını kontrol edin.")}
 show(res.headers.get("X-Report-Count")==="0"?"Bu aralıkta vaka yok.":"Rapor hazırlandı.")
 const a=document.createElement("a");a.href=URL.createObjectURL(await res.blob());a.download="CyberShield-"+params.get("start")+"-"+params.get("end")+"."+params.get("format");a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000)
 }catch(e){fail(message(e))}finally{wait(false)}
 }}>
 <label>Başlangıç<input required type="date" name="start" defaultValue={today}/></label><label>Bitiş<input required type="date" name="end" defaultValue={today}/></label>
 <label>Biçim<select name="format"><option value="pdf">PDF</option><option value="csv">CSV</option></select></label>
 <button disabled={busy}>{busy?"Hazırlanıyor…":"Raporu indir"}</button></form><p role="status">{result}</p>{error&&<p role="alert">{error}</p>}</section>
}
type Finding={raw_id:number,src_ip:string,training:number,reason:string,score:number,occurred_at:string}
type Analysis={latest:Finding|null,findings:Finding[],ips:{src_ip:string,events:number,location:string|null,reputation:number|null,first:string,last:string}[]}
function Insights(){
 const [data,set]=useState<Analysis>(),[error,fail]=useState("")
 useEffect(()=>{
 const update=()=>api<Analysis>("insights").then(x=>{set(x);fail("")}).catch(e=>fail(message(e)))
 void update()
 let socket:WebSocket,timer:number,done=false
 function start(){
 socket=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/api/live")
 socket.onmessage=()=>{void update();window.dispatchEvent(new Event("alertsChanged"))}
 socket.onclose=()=>{if(!done)timer=window.setTimeout(start,4000)}
 }
 start()
 return()=>{done=true;clearTimeout(timer);socket.close()}
 },[])
 return <details><summary>Anomali analizi ve IP istihbaratı</summary>{error&&<p role="alert">{error}</p>}
 {!data?!error&&"Yükleniyor…":<>
 <h3>Anomali modeli · Son 30 bulgu</h3>
 {!data.latest?"Henüz analiz edilmiş olay yok.":data.latest.training<48?"Model bekliyor · "+data.latest.training+"/48 geçmiş IP-saat örneği":"Eğitim örneği · "+data.latest.training}
 {!data.findings.length&&<p>Bulgu yok.</p>}
 {data.findings.map(f=><p key={f.raw_id}>#{f.raw_id} · {f.occurred_at.slice(0,10)} · {f.src_ip||"IP yok"} · Sapma {f.score} · {f.reason}</p>)}
 <h3>IP geçmişi · En çok olay görülen 20 kaynak</h3>
 {!data.ips.length&&"IP kaydı yok."}
 {data.ips.map((x,i)=><p key={i}>{x.src_ip} · {x.events} olay · {x.first.slice(0,10)} – {x.last.slice(0,10)} · Konum {x.location??"bilinmiyor"} · İtibar riski {x.reputation??"bilinmiyor"}</p>)}
 </>}</details>
}
import "./soc.css";




function showCodes(codes:string[]){
  alert("Her kod tek kullanımlıktır. Şimdi güvenli bir yere kaydedin. Tekrar gösterilmeyecek.\n\n"+codes.join("\n"))
}

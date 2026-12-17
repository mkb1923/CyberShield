import {Guide} from "./Guide"
import {useEffect,useState} from "react"
import {api,labels} from "./main"
type Case={id:number,rule:string,status:string,owner:string|null,groups:string[][],first_seen:string,last_seen:string,updated:string,severity:string,score:number,observed:number}
type Board={timeline:{raw_id:number,occurred_at:string,action:string,src_ip:string}[],items:Case[],owners:string[],events:number,failures:number,ips:{src_ip:string,location:string|null,score:number}[],unread:number,notifications:{id:number,incident:number,message:string,seen:string|null,at:string}[]}
type Detail={chain:{src_ip:string,occurred_at:string,kind:string,rule:string,id:number,raw_id:number}[],history:{actor:string,detail:string,at:string,id:number}[],evidence:number[]}
const states:Record<string,string>={open:"Açık",investigating:"İnceleniyor",closed:"Kapalı"}
import {date,levels,Severity,MapView,Graphs,AlarmTable,Drawer,terms,message} from "./Soc"
function Incident({x,owners,edit,reload}:{x:Case,owners:string[],edit:boolean,reload:()=>void}){
 const [info,set]=useState<Detail>(),[error,fail]=useState(""),[busy,wait]=useState(false)
 const path="incidents/"+x.id
 useEffect(()=>{api<Detail>(path).then(set).catch(e=>fail(message(e)))},[path,x.updated])
 return <div className="case"><Guide rule={x.rule}/>
 <p>İlk görülme · {date(x.first_seen)}　 Son görülme · {date(x.last_seen)}<br/>{x.groups.map(g=>[terms[g[0]]||g[0],g[1]].join(" = ")).join(" · ")}　 {x.observed} {x.rule==="password_spraying"?"farklı hesap":x.rule==="listed_ip"?"olay":x.rule.startsWith("web_")?"istek":"başarısız giriş"}</p>
 {error&&<p role="alert">{error}</p>}
 {info?<><details open><summary>Saldırı zinciri · aynı IP</summary>{info.chain.map(i=><p key={i.id+"-"+i.raw_id}>{date(i.occurred_at)} · {i.src_ip} · {i.kind} · <a href={"#incidents/"+i.id}>#{i.id} {labels[i.rule]||i.rule}</a></p>)}</details><details><summary>Kanıt kayıtları ({info.evidence.length})</summary><pre>{info.evidence.join(", ")}</pre></details>
 {edit&&<form key={x.status+x.owner} onSubmit={async e=>{
 e.preventDefault();const form=e.currentTarget;fail("");wait(true)
 try{await api(path,"PATCH",Object.fromEntries(new FormData(form)));form.reset();set(await api<Detail>(path));reload()}catch(err){fail(message(err))}finally{wait(false)}
 }}>
 <label>Durum<select name="status" defaultValue={x.status} disabled={x.status==="closed"}>{Object.entries(states).map(([k,v])=><option value={k} key={k}>{v}</option>)}</select></label>
 <label>Sorumlu<select name="owner" defaultValue={x.owner||""}><option value="">Atanmamış</option>{owners.map(n=><option key={n}>{n}</option>)}</select></label>
 <label>Vaka notu<input name="note" maxLength={2000}/></label><button disabled={busy}>Kaydet</button></form>}
 <b>Vaka geçmişi</b>{!info.history.length&&<p>Henüz değişiklik yok.</p>}{info.history.map(h=><p key={h.id}>{date(h.at)} · {h.actor} · {h.detail.replace(/\b(open|investigating|closed) → (open|investigating|closed)\b/g,(_,a,b)=>states[a]+" → "+states[b])}</p>)}</>:!error&&"Yükleniyor…"}
 </div>
}
export function Dashboard({role,incidents}:{role:string,incidents:boolean}){
 const [data,set]=useState<Board>(),[err,fail]=useState(""),[live,connect]=useState(false),[filter,select]=useState(""),[chosen,open]=useState<number|undefined>(Number(location.hash.split("/")[1])),[status,scope]=useState(""),[query,search]=useState("")
 function reload(){api<Board>("dashboard").then(b=>{set(b);fail("")}).catch(e=>fail(message(e)))}
 useEffect(()=>{
 let done=false,socket:WebSocket,timer:number
 function start(){
 socket=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/api/live")
 socket.onmessage=()=>{connect(true);reload();window.dispatchEvent(new Event("alertsChanged"))}
 socket.onclose=()=>{if(!done){connect(false);reload();timer=window.setTimeout(start,4000)}}
 }
 reload();start();return()=>{done=true;clearTimeout(timer);socket.close()}
 },[])
 if(!data)return <section><p role={err?"alert":"status"}>{err||"Panel yükleniyor…"}</p> <button onClick={reload}>Yenile</button></section>
 const {items,notifications}=data
 const filtered=items.filter(x=>(!filter||x.severity===filter)&&(!status||x.status===status)&&[x.id,x.owner,labels[x.rule],...x.groups.flat()].join(" ").toLowerCase().includes(query.toLowerCase()))
 const hours=Array.from({length:24},(_,i)=>new Date(Date.now()-(23-i)*3600000).setMinutes(0,0,0))
 const trend=(list:Case[])=>hours.map(h=>list.filter(x=>+new Date(x.last_seen)>=h&&+new Date(x.last_seen)<h+3600000).length)
 const current=items.find(x=>x.id===chosen)
 const table=<AlarmTable rows={filtered.map(x=>({id:x.id,title:labels[x.rule]||x.rule,source:x.groups.map(g=>g[1]).join(", "),score:x.score,severity:x.severity,time:x.last_seen,state:states[x.status]}))} select={open}/>
 return <section className="events board" id="panel">
 <small>OPERASYON MERKEZİ · {live?"CANLI":"YENİDEN BAĞLANIYOR"}</small>
 <Health/>
 <h1>{incidents?"Vaka yönetimi":"Güvenlik paneli"}</h1>
 {err&&<p role="alert">{err}</p>}
 <details><summary>Bildirimler · {data.unread} okunmamış</summary>
 {!notifications.length?"Bildirim yok":<>{!!data.unread&&<button onClick={()=>api("read?through="+Math.max(...notifications.map(n=>n.id)),"POST").then(reload).catch(e=>fail(message(e)))}>Görüntülenenleri okundu işaretle</button>}
 {notifications.map(n=><p key={n.id}><button onClick={()=>{select("");scope("");search("");open(n.incident);location.hash="incidents/"+n.incident}}>#{n.incident}</button> {n.seen?"":"● "}{n.message.replace(/^Yeni alarm · (\w+)$/,(_,rule)=>"Yeni alarm · "+(labels[rule]||rule))} · {date(n.at)}</p>)}</>}</details>
 <div className="cards">{levels.map((l,i)=>{
 const group=items.filter(x=>x.severity===l),counts=trend(group)
 return <button key={l} className={"level"+i} aria-pressed={filter===l} onClick={()=>select(filter===l?"":l)}><Severity index={i}/>{l} <b>{group.length}</b><svg preserveAspectRatio="none" viewBox="0 0 120 22" aria-label="Son 24 saat">{counts.map((v,j)=><rect key={j} x={j*5} y={21-20*v/Math.max(...counts,1)} width="3" height={20*v/Math.max(...counts,1)} fill="currentColor"/>)}</svg></button>})}</div>
 {incidents?<><h2 id="vakalar">Vakalar · {filtered.length}</h2>
 <div className="filters"><input type="search" placeholder="IP, hesap, vaka no veya kural" aria-label="Vaka ara" value={query} onChange={e=>search(e.target.value)}/><select aria-label="Durum" value={status} onChange={e=>scope(e.target.value)}><option value="">Tüm durumlar</option>{Object.entries(states).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></div>
 {table}
 </>:<>
 <h2>Alarmlar · {filter||"Tümü"} · {filtered.length}</h2>{table}
 <div className="stats"><span>Olay · 24 saat <b>{data.events}</b></span><span>Başarısız giriş · 24 saat <b>{data.failures}</b></span><span>Aktif vaka <b>{items.filter(x=>x.status!=="closed").length}</b></span></div>
 <div className="overview"><Graphs counts={levels.map(l=>items.filter(x=>x.severity===l).length)} hours={hours} trend={trend(items)}/><MapView ips={data.ips}/></div>
 <div className="metrics">
 <div><h3>Kural dağılımı</h3>{!filtered.length&&"Alarm yok"}{Object.entries(labels).map(([k,v])=>({v,n:filtered.filter(x=>x.rule===k).length})).filter(a=>a.n).sort((a,b)=>b.n-a.n).map(a=><p key={a.v}>{a.v} · {a.n}</p>)}</div>
 <div><h3>Son vakalar</h3>{!filtered.length&&"Vaka yok"}{filtered.slice(0,5).map(x=><p key={x.id}><a href={"#incidents/"+x.id}>#{x.id} · {states[x.status]}</a> · {date(x.updated)}</p>)}</div>
 <div><h3>Son olaylar</h3>{!data.timeline.length&&"Kayıt yok"}{data.timeline.map(x=><p key={x.raw_id}>{date(x.occurred_at)} · {terms[x.action]||x.action} · {x.src_ip}</p>)}</div></div>
 </>}
 {current&&<Drawer close={()=>{open(undefined);if(location.hash.includes("/"))history.replaceState(null,"","#incidents")}} title={"#"+current.id+" · "+(labels[current.rule]||current.rule)}>
 <p>{current.severity} · {current.score}/100 · {states[current.status]} · {current.owner||"Atanmamış"}</p>
 <Incident key={current.id} x={current} owners={data.owners} edit={role!=="Viewer"} reload={reload}/></Drawer>}
 {!!chosen&&!current&&<p role="alert">Vaka bulunamadı.</p>}</section>
}

type Key={id:string,kind:string,expires:string,revoked:string|null}
export function Keys(){
 const [keys,set]=useState<Key[]>(),[secret,show]=useState(""),[error,fail]=useState(""),[busy,wait]=useState(false)
 async function refresh(){set(await api<Key[]>("keys"))}
 useEffect(()=>{refresh().catch(e=>fail(message(e)))},[])
 async function change(path:string,method:string){
 wait(true);fail("");show("")
 try{const result=await api<{token?:string}>(path,method);show(result.token||"");await refresh()}catch(e){fail(message(e))}finally{wait(false)}
 }
 return <section className="events" id="anahtar"><h2>Kayıt kaynağı anahtarları</h2><p>Yalnızca seçilen kaynağa kayıt yazabilir. Geçerlilik süresi 30 gündür.</p>
 <form onSubmit={e=>{e.preventDefault();void change("keys?kind="+new FormData(e.currentTarget).get("kind"),"POST")}}><label>Kaynak<select name="kind">{["json","windows","linux","nginx"].map(k=><option key={k}>{k}</option>)}</select></label><button disabled={busy}>Anahtar oluştur</button></form>
 {secret&&<div>Şimdi kopyalayın. Bu değer tekrar gösterilmez.<pre>{secret}</pre><button onClick={()=>show("")}>Gizle</button></div>}
 {error&&<p role="alert">{error}</p>}
 {!keys?!error&&"Yükleniyor…":!keys.length?"Henüz anahtar yok.":keys.map(k=><p key={k.id}>{k.kind} · {k.id.slice(0,12)} · Bitiş {date(k.expires)}　{k.revoked?"İptal edildi":Date.parse(k.expires)<=Date.now()?"Süresi doldu":<button disabled={busy} onClick={()=>confirm(k.id.slice(0,12)+" anahtarı iptal edilsin mi?")&&change("keys/"+k.id,"DELETE")}>İptal et</button>}</p>)}</section>
}



function Health(){
 const [h,set]=useState<{queue:Record<string,number>,workers:Record<string,boolean>,sources:{kind:string,last:string,stale:boolean}[]}>()
 useEffect(()=>{function load(){api<NonNullable<typeof h>>("health").then(set).catch(()=>set(undefined))}load();const id=setInterval(load,30000);return()=>clearInterval(id)},[])
 return <details><summary>Sistem sağlığı {h?h.sources.filter(s=>s.stale).map(s=>"⚠ "+s.kind+" 15 dakikadır sessiz ").join(""):"· veri bekleniyor"}</summary>
 {h&&<><p>Kuyruk {h.queue.queued||0} · Hatalı {h.queue.failed||0}</p>{Object.entries(h.workers).map(([k,v])=><p key={k}>{k} · {v?"çalışıyor":"son 60 saniyede sinyal yok"}</p>)}
 {!h.sources.length&&"Henüz log yok"}{h.sources.map(s=><p key={s.kind}>{s.kind} · Son log {date(s.last)}</p>)}</>}</details>
}

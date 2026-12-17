import {useState,useEffect,useRef,ReactNode} from "react"
import world from "./world"

export const levels=["Kritik","Yüksek","Orta","Düşük"]
export const date=(s:string)=>new Date(/(Z|[+-]\d\d:\d\d)$/.test(s)?s:s+"Z").toLocaleString("tr-TR")
export const terms:Record<string,string>={Admin:"Yönetici",Analyst:"Analist",Viewer:"İzleyici",login:"Oturum açma",failure:"Başarısız",success:"Başarılı",account:"Hesap",ip:"IP",src_ip:"Kaynak IP",request:"İstek",unknown:"Bilinmiyor",anonymous:"Anonim",http_request:"HTTP isteği"}
export function message(e:unknown){
 return e instanceof Error && !(e instanceof TypeError) && !/^(Failed|Network|Error|Unexpected)/.test(e.message)?e.message:"İstek tamamlanamadı. Bağlantınızı kontrol edip tekrar deneyin."
}
export function Severity({index}:{index:number}){
 const paths=["M8 2h8l6 6v8l-6 6H8l-6-6V8z M12 7v6m0 4v.1","M12 3 2 21h20Z M12 10v4m0 3v.1","M3 12l9-9 9 9-9 9z M8 12h8","M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6"]
 return <svg className="symbol" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round"><path d={paths[index]}/></svg>
}
export type Row={id:number,severity:string,score:number,title:string,source:string,time:string,state?:string}
export function AlarmTable({rows,select}:{rows:Row[],select:(id:number)=>void}){
 const [sort,set]=useState<{key:keyof Row,dir:number}>({key:"time",dir:-1})
 const columns:[keyof Row,string][]=[["id","No"],["severity","Önem"],["title","Alarm"],["source","IP / Hesap"],["score","Puan"],["time","Zaman"]]
 if(rows[0]?.state)columns.push(["state","Durum"])
 function value(r:Row){const k=sort.key;return k==="severity"?4-levels.indexOf(r.severity):k==="time"?Date.parse(r.time):r[k]??""}
 const ordered=[...rows].sort((a,b)=>{
 const x=value(a),y=value(b)
 return sort.dir*(typeof x==="number"?x-Number(y):x.localeCompare(String(y),"tr",{numeric:true}))||b.id-a.id
 })
 if(!rows.length)return <p className="empty">Alarm yok</p>
 return <div className="scroll"><table className="alarms" aria-label="Alarmlar"><thead><tr>{columns.map(([k,label])=><th key={k} aria-sort={sort.key===k?sort.dir===1?"ascending":"descending":"none"}><button onClick={()=>set({key:k,dir:k===sort.key?-sort.dir:1})}>{label} {sort.key===k?sort.dir===1?"↑":"↓":"↕"}</button></th>)}</tr></thead>
 <tbody>{ordered.map(r=><tr key={r.id} onClick={()=>select(r.id)}><td><button aria-label={"Alarm ayrıntısı "+r.id}>#{r.id}</button></td><td><span className={"pill level"+levels.indexOf(r.severity)}>{r.severity}</span></td><td>{r.title}</td><td>{r.source}</td><td><strong>{r.score}</strong></td><td>{date(r.time)}</td>{r.state&&<td>{r.state}</td>}</tr>)}</tbody></table></div>
}
export function Drawer({close,children,title}:{close:()=>void,children:ReactNode,title:string}){
 const ref=useRef<HTMLDialogElement>(null)
 useEffect(()=>{const d=ref.current!;d.showModal();return()=>d.close()},[])
 return <dialog ref={ref} aria-label={title} onCancel={close} onClick={e=>{if(e.target===ref.current)close()}}><article><button className="dismiss" onClick={close}>Kapat ×</button><small>ALARM AYRINTISI</small><h2>{title}</h2>{children}</article></dialog>
}
type Source={src_ip:string,location:string|null,score:number}
export function MapView({ips}:{ips:Source[]}){
 const located=ips.map(ip=>{
 const key=ip.location?.trim().toLowerCase()
 const country=key&&key!=="-99"?world.find(c=>[c.code,c.iso,c.name,c.en].some(n=>n?.toLowerCase()===key)):undefined
 return {...ip,country}
 })
 const active=new Set(located.map(x=>x.country).filter(Boolean))
 return <div className="atlas"><h3>Saldırı kaynakları <small>En riskli 5 aktif IP</small></h3>
 <svg viewBox="0 0 360 180" role="img" aria-label="Ülke bazında saldırı kaynakları">
 {world.map(c=><path key={c.iso+c.name} d={c.path} fill={active.has(c)?"#16a6bf":"#253e58"} stroke="#0d1b2c" strokeWidth=".35" fillRule="evenodd"/>)}
 {Array.from(active).map(c=>c&&<g key={c.iso} transform={"translate("+c.x+" "+c.y+")"}><title>{c.name+" · "+located.filter(x=>x.country===c).map(x=>x.src_ip).join(", ")}</title><circle r="7" fill="#ff695f55"/><circle r="2.8" fill="#ff756a" stroke="white" strokeWidth=".8"/></g>)}</svg>
 {!active.size&&<div className="empty">{ips.length?"Ülke bilgisi bulunamadı.":"Aktif kaynak yok."}</div>}
 {located.map(x=><div className="source" key={x.src_ip}><code>{x.src_ip}</code><span>{x.country?.name||x.location||"Konum yok"}</span><b>{x.score} puan</b></div>)}</div>
}
export function Graphs({counts,hours,trend}:{counts:number[],hours:number[],trend:number[]}){
 const total=counts.reduce((a,b)=>a+b,0),max=Math.max(...trend,1)
 const point=(v:number,i:number)=>[12+i*12,85-v*72/max].join(",")
 return <div className="graphs"><div><h3>Alarm eğilimi <small>Son görülme · 24 saat</small></h3>
 {trend.some(Boolean)?<svg viewBox="0 0 310 110" role="img" aria-label="Saatlik alarm sayıları">
 <defs><linearGradient id="area" x2="0" y2="1"><stop stopColor="#35d7ff" stopOpacity=".35"/><stop offset="1" stopColor="#35d7ff" stopOpacity="0"/></linearGradient></defs>
 {[13,37,61,85].map(y=><path key={y} d={"M12 "+y+"h276"} stroke="#283a50"/>)}
 <polygon points={"12,85 "+trend.map(point).join(" ")+" 288,85"} fill="url(#area)"/>
 <polyline points={trend.map(point).join(" ")} fill="none" stroke="#48daff" strokeWidth="2"/>
 {trend.map((v,i)=><g key={i}><circle cx={12+i*12} cy={85-v*72/max} r={v?3:2} fill="#6ae0ff"><title>{date(new Date(hours[i]).toISOString())+" · "+v+" alarm"}</title></circle>{(i%5===0||i===23)&&<text x={12+i*12} y="103">{new Date(hours[i]).getHours()}:00</text>}{v===max&&<text x={12+i*12} y="8">{v}</text>}</g>)}</svg>:<p className="empty">Son 24 saatte alarm yok.</p>}</div>
 <div><h3>Önem dağılımı</h3>{total?<div className="ring"><svg viewBox="0 0 100 100" aria-label={total+" alarm"}>{counts.map((n,i)=>n?<circle key={i} className={"level"+i} cx="50" cy="50" r="41" fill="none" stroke="currentColor" strokeWidth="10" pathLength="100" transform="rotate(-90 50 50)" strokeDasharray={100*n/total+" 100"} strokeDashoffset={-100*counts.slice(0,i).reduce((a,b)=>a+b,0)/total}/>:null)}<text x="50" y="55" style={{fontSize:16}}>{total}</text></svg><div>{levels.map((l,i)=><div key={l} className={"level"+i}>● {l} · {counts[i]}</div>)}</div></div>:<p className="empty">Dağılım için alarm yok.</p>}</div></div>
}


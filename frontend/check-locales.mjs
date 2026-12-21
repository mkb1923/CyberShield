import {readFileSync,readdirSync} from "node:fs";
const read = file=>readFileSync(file,"utf8");
const dir="src/locales/";
const base=JSON.parse(read(dir+"en.json"));
const slots=s=>(s.match(/\{\w+\}/g)||[]).sort().join();
const errors=[];
for(const name of Object.keys(JSON.parse(read("src/languages.json")))){
 const messages=JSON.parse(read(dir+name+".json"));
 for(const [key,value] of Object.entries(base)){
  if(!messages[key]?.trim()||slots(value)!==slots(messages[key]))errors.push([name,key]);
 }
}
for(const f of readdirSync("src").filter(x=>/\.tsx?$/.test(x))){
 for(const [,key] of read("src/"+f).matchAll(/\b(?:ui|t)\("([^"]+)"[),]/g)){
  if(!base[key.trim()])errors.push([f,key]);
 }
}
if(errors.length){ console.error(errors.slice(0,20));process.exit(1); }
console.log(Object.keys(base).length,"keys checked");

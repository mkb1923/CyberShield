// Run only against an isolated installation with the standard E2E admin.
import { chromium } from "playwright";
import assert from "node:assert/strict";
import fs from "node:fs";
const {ORIGIN, E2E_PASSWORD, CHROMIUM_PATH, DEMO_ORG, SHOTS}=process.env;
assert(ORIGIN && E2E_PASSWORD);
const browser=await chromium.launch({executablePath:CHROMIUM_PATH});
const page=await browser.newPage({locale:"en-GB",viewport:{width:1440,height:900}});
page.setDefaultTimeout(12000);
const errors=[];
page.on("pageerror",e=>errors.push(e.message));
page.on("console",m=>{if(m.type()==="error"&&!m.text().includes("401")) errors.push(m.text().slice(0,100))});
page.on("response",r=>{if(r.status()>=400&&!(r.status()===401&&r.url().endsWith("/me")))errors.push(new URL(r.url()).pathname+" "+r.status())});
async function shot(name) {
 if(SHOTS) await page.screenshot({path:SHOTS+"/"+name+".png"});
}
async function ready() {
 await page.waitForSelector(".metrics .stat");
 await page.waitForSelector(".priority, .overview .empty");
 await page.evaluate(()=>document.fonts.ready);
}
try {
 await page.goto(ORIGIN);
 await page.fill('[name=name]','ci_admin');
 await page.fill('[name=password]',E2E_PASSWORD);
 await page.click('.login form button');
 await ready();
 if(DEMO_ORG){
   await Promise.all([page.waitForEvent("load"),page.selectOption(".org select",DEMO_ORG)]);
   await ready();
 }
 const localeList = await page.locator(".language option").evaluateAll(ns=>ns.map(n=>n.value));
 assert.equal(localeList.length,10);
 for(const lang of localeList){
   if(await page.inputValue(".language")!==lang){
     await Promise.all([page.waitForEvent("load"),page.selectOption(".language",lang)]);
     await ready();
   }
   const dict=JSON.parse(fs.readFileSync(new URL("../../frontend/src/locales/"+lang+".json",import.meta.url)));
   assert.equal(await page.textContent("h1"),dict["Güvenlik operasyonları"]);
   assert.equal(await page.getAttribute("html","dir"),lang==="ar"?"rtl":"ltr");
   for(const theme of ["dark","light"]){
     if(await page.getAttribute("html","data-theme")!==theme) await page.click(".me button:has(.icon):not([title]) >> nth=0");
     await page.waitForSelector('html[data-theme="'+theme+'"]');
     for(const [width,height] of [[1920,1080],[1366,768],[768,1024],[390,844],[1440,900]]){
       await page.setViewportSize({width,height});
       await page.waitForFunction(n=>!!document.querySelector(".side")?.inert===n,width<=900);
       const issues=await page.evaluate(()=>{
         const result=[];
         if(document.documentElement.scrollWidth>innerWidth+1)result.push("page overflow "+document.documentElement.scrollWidth);
         for(const node of document.querySelectorAll(".jump a, .metrics .stat, .tools button, .pagehead, .panel>header, .legend, .top, .donut")){
           if(node.clientWidth&&node.scrollWidth>node.clientWidth+3)result.push(node.className+" "+(node.scrollWidth-node.clientWidth));
         }
         return result;
       });
       if(issues.length) errors.push([lang,theme,width,issues]);
       if(width===390&&lang==="ar")await shot("Arabic-Mobile-"+theme);
     }
     if(["en","ar","ja","tr"].includes(lang))await shot(lang+"-"+theme);
     console.log(lang,theme,"checked");
   }
 }
 await page.reload();await ready();
 assert.equal(await page.inputValue(".language"),localeList.at(-1));
 assert.equal(await page.getAttribute("html","data-theme"),"light");
 console.log("issues",JSON.stringify(errors).slice(0,1800));
 assert.equal(errors.length,0);
} finally {await browser.close()}

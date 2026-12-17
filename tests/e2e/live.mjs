import { chromium } from "playwright";
import assert from "node:assert/strict";

const origin = "http://localhost:8080";
const browser = await chromium.launch();
try {
  const page = await browser.newPage({viewport:{width:1440,height:900}});
  page.setDefaultTimeout(15000);
  await page.goto(origin);
  await page.fill('[name=name]', 'ci_admin');
  await page.fill('[name=password]', process.env.E2E_PASSWORD);
  const connected = page.waitForEvent('websocket', ws=>ws.url().endsWith('/api/live'))
    .then(ws=>ws.waitForEvent('framereceived'));
  await page.getByRole('button',{name:/Oturum aç/}).click();
  await connected;
  await page.getByText('Alarm yok').first().waitFor();
  const rects = await page.locator('.jump a').evaluateAll(nodes=>nodes.map(n=>n.getBoundingClientRect().toJSON()));
  assert.equal(rects.length,6);
  assert(rects.every(r=>r.top===rects[0].top && r.left>=0 && r.right<=1440));
  const line = new Date().toISOString()+' srv sshd: Failed password for ada from 192.0.2.41 port 22';
  const start = performance.now();
  const response = await page.request.post(origin+'/api/ingest?kind=linux',{
    headers:{Origin:origin,'X-CSRF':'1','Content-Type':'text/plain'},
    data:Array(10).fill(line).join('\n')
  });
  assert.equal(response.status(),202);
  assert.equal((await response.json()).total,10);
  await page.getByText('Kaba kuvvet · 1',{exact:true}).waitFor({timeout:10000});
  await page.locator('a[href^="#incidents/"]').first().waitFor({timeout:10000});
  const ms = performance.now()-start;
  console.log('Ingest to dashboard (ms)',Math.round(ms));
  assert(ms<=10000);
  const table=page.getByRole("table",{name:"Alarmlar"});
  await table.getByRole("button",{name:/Puan/}).click();
  await table.locator('th[aria-sort="ascending"]').waitFor();
  await table.locator('tbody tr').first().click();
  const detail=page.getByRole("dialog");
  await detail.getByText(/Kanıt kayıtları/).waitFor();
  await page.keyboard.press("Escape");
  await detail.waitFor({state:"hidden"});
  await page.locator(".ring circle").first().waitFor();
  await page.locator(".graphs polyline").waitFor();
  await page.locator(".atlas path").first().waitFor();
  await page.locator(".jump a").nth(2).click();
  await page.getByRole('heading',{name:'Tehditler'}).waitFor();
  await table.locator("tbody tr").first().click();
  await detail.getByText(/Kanıt satırları/).waitFor();
  await detail.getByText("Bağlı vakayı aç",{exact:false}).click();
  await detail.getByText(/Kanıt kayıtları/).waitFor();
  await detail.getByRole("button",{name:/Kapat/}).click();
  for (const i of [1,4,5,0]) {
    await page.locator(".jump a").nth(i).click();
    await page.getByRole("heading",{name:["Güvenlik paneli","Kayıtlar ve olaylar","Tehditler","Vaka yönetimi","Vaka raporu","Erişim ve sistem yönetimi"][i],exact:true}).waitFor();
    await page.getByRole("navigation").first().getByText(["Genel bakış","Kayıtlar ve olaylar","Tehditler","Vakalar","Raporlar","Ayarlar"][i]).first().waitFor();
  }
  await page.locator(".atlas g circle").first().waitFor({timeout:30000});
  assert.match(await page.locator(".atlas .source").first().innerText(),/Türkiye/);
  const next=await page.request.post(origin+'/api/ingest?kind=linux',{
    headers:{Origin:origin,'X-CSRF':'1','Content-Type':'text/plain'},
    data:Array(15).fill(line.replace('ada','deniz').replace('192.0.2.41','192.0.2.42')).join('\n')
  });
  assert.equal(next.status(),202);
  await table.locator('tbody tr').nth(1).waitFor();
  const scores=async()=> (await table.locator("tbody strong").allTextContents()).map(Number);
  await table.getByRole("button",{name:/Puan/}).click();
  const ascending=await scores();
  assert(ascending[0]<ascending[1]);
  await table.getByRole("button",{name:/Puan/}).click();
  assert.deepEqual(await scores(),ascending.reverse());
  await page.setViewportSize({width:390,height:844});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await table.locator('tbody tr').first().click();
  await detail.getByText(/Kanıt kayıtları/).waitFor();
  await detail.evaluate(d=>Promise.all(d.getAnimations().map(a=>a.finished)));
  assert(await detail.evaluate(d=>d.offsetWidth<=innerWidth && d.scrollWidth<=d.clientWidth));
  await page.keyboard.press("Escape");
  await page.route("**/api/logs*",route=>route.abort());
  await page.locator(".jump a").nth(1).click();
  await page.getByRole("alert").filter({hasText:"Bağlantınızı"}).waitFor();
  await page.unroute("**/api/logs*");
  await page.getByRole("button",{name:"Ara",exact:true}).click();
  await page.locator("details summary").filter({hasText:"Başarısız"}).first().waitFor();
} finally {
  await browser.close();
}






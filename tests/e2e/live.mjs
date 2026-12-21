import { chromium } from "playwright";
import assert from "node:assert/strict";

const origin = process.env.ORIGIN || "http://localhost:18080";
const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
try {
  const page = await browser.newPage({locale:"tr-TR",viewport:{width:1440,height:900}});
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
  // Sidebar navigation: one column, every entry visible without scrolling.
  assert.equal(rects.length,13);
  assert(rects.every(r=>r.left===rects[0].left && r.top>=0 && r.bottom<=900 && r.right<=260));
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
} finally {
  await browser.close();
}

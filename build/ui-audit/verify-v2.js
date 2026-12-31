const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const key = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../config.json'), 'utf8')).api_key;
const out = path.resolve(__dirname, 'final-shots');

(async () => {
  const b = await chromium.launch({ executablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', headless: true });
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.addInitScript(k => { localStorage.setItem('wb2api.key', k); localStorage.setItem('wb2api.theme', 'dark'); }, key);
  const p = await ctx.newPage();
  const errs = [];
  p.on('pageerror', e => errs.push(String(e.message || e)));
  await p.goto('http://127.0.0.1:18766/panel/#accounts', { waitUntil: 'domcontentloaded' });
  await p.waitForTimeout(2000);
  for (const v of ['packages', 'models', 'usage', 'points', 'taskscenter', 'logs', 'config']) {
    await p.click(`.nav a[data-view="${v}"]`);
    await p.waitForTimeout(v === 'packages' ? 3500 : 1600);
    const m = await p.evaluate(() => ({ w: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, h: document.documentElement.scrollHeight }));
    console.log('desktop', v, JSON.stringify(m));
    await p.screenshot({ path: path.join(out, `v2-dark-${v}.png`) });
  }
  await p.click('.nav a[data-view="packages"]');
  await p.waitForTimeout(1200);
  const cards = await p.locator('#pkSummary .pk-card').count();
  if (cards > 1) {
    await p.locator('#pkSummary .pk-card').nth(1).click();
    await p.waitForTimeout(200);
  }
  console.log('pk cards:', cards, 'selected title:', await p.locator('#pkDetailTitle').textContent(), 'detail tables:', await p.locator('#pkDetail table').count());
  await p.screenshot({ path: path.join(out, 'v2-dark-packages-switched.png') });
  console.log('desktop errors:', errs);

  // Light theme package check
  await p.click('#btnTheme');
  await p.waitForTimeout(300);
  await p.screenshot({ path: path.join(out, 'v2-light-packages.png') });

  const mc = await b.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  await mc.addInitScript(k => { localStorage.setItem('wb2api.key', k); localStorage.setItem('wb2api.theme', 'dark'); }, key);
  const mp = await mc.newPage();
  const merrs = [];
  mp.on('pageerror', e => merrs.push(String(e)));
  await mp.goto('http://127.0.0.1:18766/panel/#packages', { waitUntil: 'domcontentloaded' });
  await mp.waitForTimeout(3000);
  for (const v of ['accounts', 'packages', 'models', 'usage', 'config', 'logs']) {
    await mp.evaluate(view => { document.querySelector(`.nav a[data-view="${view}"]`)?.click(); window.scrollTo(0, 0); }, v);
    await mp.waitForTimeout(1200);
    const m = await mp.evaluate(() => ({ w: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
    console.log('mobile', v, JSON.stringify(m), m.w > m.cw + 1 ? 'OVERFLOW' : 'OK');
    if (v === 'packages' || v === 'models') await mp.screenshot({ path: path.join(out, `v2-mobile-${v}.png`) });
  }
  console.log('mobile errors:', merrs);
  await b.close();
})().catch(e => { console.error(e); process.exit(1); });

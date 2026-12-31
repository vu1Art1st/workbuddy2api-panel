const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..', '..');
const panelDir = path.join(root, 'internal', 'panel');
const out = path.join(__dirname, 'final-shots');
fs.mkdirSync(out, { recursive: true });
const apiKey = JSON.parse(fs.readFileSync(path.join(root, 'config.json'), 'utf8')).api_key;

const types = { 'index.html': 'text/html', 'app.js': 'text/javascript', 'theme.css': 'text/css', 'mobile.css': 'text/css', 'mobile.js': 'text/javascript' };

async function attachLocal(page) {
  await page.route(url => url.hostname === '127.0.0.1' && url.port === '17863' && (url.pathname === '/panel' || url.pathname.startsWith('/panel/')), async route => {
    const url = route.request().url();
    const clean = url.split('?')[0];
    for (const [name, ct] of Object.entries(types)) {
      if (clean === 'http://127.0.0.1:17863/panel/' + name) {
        return route.fulfill({ status: 200, contentType: ct, body: fs.readFileSync(path.join(panelDir, name), 'utf8') });
      }
    }
    if (clean === 'http://127.0.0.1:17863/panel/' || clean === 'http://127.0.0.1:17863/panel') {
      return route.fulfill({ status: 200, contentType: 'text/html', body: fs.readFileSync(path.join(panelDir, 'index.html'), 'utf8') });
    }
    return route.continue();
  });
}

(async () => {
  const browser = await chromium.launch({ executablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', headless: true });
  const views = ['accounts', 'models', 'packages', 'usage', 'points', 'taskscenter', 'config', 'logs'];

  for (const theme of ['dark', 'light']) {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await ctx.addInitScript(({ k, t }) => { localStorage.setItem('wb2api.key', k); localStorage.setItem('wb2api.theme', t); }, { k: apiKey, t: theme });
    const page = await ctx.newPage();
    await attachLocal(page);
    const errs = [];
    page.on('pageerror', e => errs.push(String(e.message || e)));
    await page.goto('http://127.0.0.1:17863/panel/#accounts', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2200);
    for (const v of views) {
      await page.click(`.nav a[data-view="${v}"]`);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(v === 'packages' ? 3000 : 1500);
      const m = await page.evaluate(() => ({
        docW: document.documentElement.scrollWidth,
        cw: document.documentElement.clientWidth,
        h: document.documentElement.scrollHeight,
        visibleBoxes: [...document.querySelectorAll('.view:not([hidden]) .box')].filter(b => b.offsetParent !== null).length,
      }));
      console.log(theme, v, JSON.stringify(m));
      if (m.docW > m.cw + 1) console.log('OVERFLOW!', theme, v);
      if (theme === 'dark' || v === 'accounts' || v === 'config') await page.screenshot({ path: path.join(out, `${theme}-${v}.png`) });
    }

    // Pure UI interaction checks
    await page.click('.nav a[data-view="accounts"]');
    await page.waitForTimeout(1200);
    await page.click('#btnBatchMenu');
    console.log('batch menu open:', await page.locator('#batchMenu').isVisible());
    await page.keyboard.press('Escape');
    await page.click('#btnBatchMenu');
    await page.click('.topbar #ttl');
    await page.click('.more-btn >> nth=0');
    console.log('row more menu visible:', await page.locator('.row-more-menu').isVisible());
    await page.screenshot({ path: path.join(out, `${theme}-accounts-moremenu.png`) });
    await page.keyboard.press('Escape');
    await page.click('.topbar #ttl');
    await page.fill('#accSearch', 'secgxx');
    await page.waitForTimeout(200);
    console.log('search filtered rows:', await page.locator('#accBody tr').count());
    await page.fill('#accSearch', '');

    await page.click('.nav a[data-view="config"]');
    await page.waitForTimeout(800);
    await page.click('[data-cfg-sec="schedule"]');
    await page.locator('input[name="checkin_enabled"]').evaluate(el => el.click());
    await page.waitForTimeout(100);
    console.log('cfg dirty text:', await page.locator('#cfgDirtyText').textContent());
    await page.screenshot({ path: path.join(out, `${theme}-config-schedule.png`) });
    // reload via button triggers loadConfig (GET only, restores draft without saving)
    await page.click('#btnCfgReload');
    await page.waitForTimeout(400);

    await page.click('.nav a[data-view="logs"]');
    await page.waitForTimeout(1200);
    await page.click('[data-log-tab="term"]');
    await page.waitForTimeout(200);
    await page.screenshot({ path: path.join(out, `${theme}-logs-term.png`) });
    console.log('pageErrors', theme, errs.length ? errs : 'none');
    await ctx.close();
  }

  // Mid-size 1100px check
  const midCtx = await browser.newContext({ viewport: { width: 1100, height: 850 } });
  await midCtx.addInitScript(k => localStorage.setItem('wb2api.key', k), apiKey);
  const mp = await midCtx.newPage();
  await attachLocal(mp);
  await mp.goto('http://127.0.0.1:17863/panel/#accounts', { waitUntil: 'domcontentloaded' });
  await mp.waitForTimeout(2200);
  console.log('1100px accounts docW/clientW:', await mp.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]));
  await mp.screenshot({ path: path.join(out, 'mid-accounts.png') });
  await midCtx.close();

  // Mobile 390px check all 8 views
  const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  await mctx.addInitScript(k => { localStorage.setItem('wb2api.key', k); localStorage.setItem('wb2api.theme', 'dark'); }, apiKey);
  const mb = await mctx.newPage();
  await attachLocal(mb);
  const mErrs = [];
  mb.on('pageerror', e => mErrs.push(String(e.message || e)));
  await mb.goto('http://127.0.0.1:17863/panel/#accounts', { waitUntil: 'domcontentloaded' });
  await mb.waitForTimeout(2200);
  for (const v of views) {
    await mb.evaluate(view => {
      document.querySelector(`.nav a[data-view="${view}"]`)?.click();
      window.scrollTo(0, 0);
    }, v);
    await mb.waitForTimeout(1200);
    const m = await mb.evaluate(() => ({ docW: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
    console.log('mobile', v, JSON.stringify(m), m.docW > m.cw + 1 ? 'OVERFLOW!' : 'OK');
    if (v === 'accounts' || v === 'config' || v === 'logs') await mb.screenshot({ path: path.join(out, `mobile-${v}.png`) });
  }
  console.log('mobile errors:', mErrs.length ? mErrs : 'none');
  await mctx.close();
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });

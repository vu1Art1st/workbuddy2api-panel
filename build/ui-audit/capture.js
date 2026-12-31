const fs = require('fs');
const path = require('path');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '..', '..');
const out = path.join(__dirname, 'shots');
fs.mkdirSync(out, { recursive: true });
const cfg = JSON.parse(fs.readFileSync(path.join(root, 'config.json'), 'utf8'));

const views = ['accounts', 'usage', 'points', 'packages', 'taskscenter', 'models', 'config', 'logs'];

(async () => {
  const browser = await chromium.launch({
    executablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    headless: true,
    args: ['--disable-gpu'],
  });
  const results = [];
  for (const theme of ['dark', 'light']) {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
    await context.addInitScript(({ key, theme }) => {
      localStorage.setItem('wb2api.key', key);
      localStorage.setItem('wb2api.theme', theme);
    }, { key: cfg.api_key, theme });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(String(e.message || e)));
    await page.goto('http://127.0.0.1:17863/panel/#accounts', { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(2500);
    for (const v of views) {
      await page.evaluate(view => {
        document.querySelector(`.nav a[data-view="${view}"]`)?.click();
        window.scrollTo(0, 0);
      }, v);
      await page.waitForTimeout(v === 'packages' || v === 'models' ? 6500 : 3500);
      const metrics = await page.evaluate(view => {
        const sec = document.getElementById('view-' + view);
        const headers = [...sec.querySelectorAll('.box > header')].map(h => {
          const kids = [...h.children].filter(el => !el.classList.contains('grow'));
          let overlaps = 0;
          for (let i = 0; i < kids.length; i++) {
            for (let j = i + 1; j < kids.length; j++) {
              const a = kids[i].getBoundingClientRect(), b = kids[j].getBoundingClientRect();
              if (a.width && b.width && a.right > b.left + 1 && b.right > a.left + 1 && a.bottom > b.top + 1 && b.bottom > a.top + 1) overlaps++;
            }
          }
          const h3 = h.querySelector('h3');
          const hr = h3 ? h3.getBoundingClientRect() : null;
          return {
            title: h3 ? h3.childNodes[0]?.textContent?.trim() : '',
            headerH: Math.round(h.getBoundingClientRect().height),
            h3Lines: hr ? Math.round(hr.height / 19) : 0,
            btnCount: h.querySelectorAll('button').length,
            controlCount: h.querySelectorAll('button,select,input').length,
            childCount: kids.length,
            wraps: hr ? Math.round(hr.height) > 24 : false,
            overlaps,
          };
        });
        const tables = [...sec.querySelectorAll('table')].map(t => {
          const wrap = t.closest('.tbl-wrap');
          return {
            cols: t.querySelectorAll('thead th').length,
            rows: t.querySelectorAll('tbody tr').length,
            minWidth: Math.round(t.getBoundingClientRect().width),
            scrollWidth: t.scrollWidth,
            wrapClientWidth: wrap ? wrap.clientWidth : 0,
            overflowsX: wrap ? t.scrollWidth > wrap.clientWidth + 1 : false,
          };
        });
        const clipped = [...sec.querySelectorAll('.note, .hint, td, .kpi .k, .kpi .s, th')].filter(el => {
          const s = getComputedStyle(el);
          return el.scrollWidth > el.clientWidth + 2 && s.overflow !== 'visible';
        }).length;
        return {
          view,
          docWidth: document.documentElement.scrollWidth,
          clientWidth: document.documentElement.clientWidth,
          docHeight: document.documentElement.scrollHeight,
          boxes: sec.querySelectorAll('.box').length,
          kpis: sec.querySelectorAll('.stat, .kpi').length,
          headers,
          tables,
          clippedCount: clipped,
        };
      }, v);
      results.push({ theme, ...metrics });
      await page.screenshot({ path: path.join(out, `${theme}-${v}-viewport.png`) });
      if (theme === 'dark') {
        await page.screenshot({ path: path.join(out, `dark-${v}-full.png`), fullPage: true });
      }
      console.log(theme, v, 'height=' + metrics.docHeight, 'overflowX=' + (metrics.docWidth > metrics.clientWidth), 'tablesOverflow=' + metrics.tables.filter(t => t.overflowsX).length + '/' + metrics.tables.length, 'clipped=' + metrics.clippedCount, 'badHeaders=' + JSON.stringify(metrics.headers.filter(h => h.wraps || h.overlaps || h.headerH > 70)));
    }
    console.log('pageErrors', theme, errors);
    await context.close();
  }

  // Mobile spot checks
  const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true });
  await mctx.addInitScript(key => {
    localStorage.setItem('wb2api.key', key);
    localStorage.setItem('wb2api.theme', 'dark');
  }, cfg.api_key);
  const mp = await mctx.newPage();
  await mp.goto('http://127.0.0.1:17863/panel/#accounts', { waitUntil: 'domcontentloaded' });
  await mp.waitForTimeout(2500);
  for (const v of ['accounts', 'usage', 'config', 'logs']) {
    await mp.evaluate(view => {
      document.querySelector(`.nav a[data-view="${view}"]`)?.click();
      window.scrollTo(0, 0);
    }, v);
    await mp.waitForTimeout(2500);
    const m = await mp.evaluate(() => ({
      docWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
      navVisible: (() => { const r = document.getElementById('navDrawer').getBoundingClientRect(); return { x: Math.round(r.x), w: Math.round(r.width) }; })(),
    }));
    console.log('mobile', v, JSON.stringify(m));
    await mp.screenshot({ path: path.join(out, `mobile-${v}.png`) });
  }
  await mctx.close();
  fs.writeFileSync(path.join(out, 'metrics.json'), JSON.stringify(results, null, 2));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });

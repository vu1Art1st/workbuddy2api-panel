const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const out = path.resolve(__dirname, '../ui-demos/shots');
fs.mkdirSync(out, { recursive: true });

(async () => {
  const browser = await chromium.launch({
    executablePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    headless: true,
  });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errs = [];
  page.on('pageerror', e => errs.push(String(e.message || e)));
  const views = ['accounts', 'models', 'packages', 'usage', 'points', 'taskscenter', 'config', 'logs'];
  for (const style of ['a', 'b', 'c']) {
    for (const theme of ['dark', 'light']) {
      for (const view of views) {
        await page.goto(`http://127.0.0.1:18765/demo.html?style=${style}&theme=${theme}&view=${view}`, { waitUntil: 'networkidle' });
        await page.waitForTimeout(120);
        const m = await page.evaluate(() => {
          const all = [...document.querySelectorAll('.content *')];
          let outOfDoc = 0;
          for (const el of all) {
            const r = el.getBoundingClientRect();
            if (r.width > 0 && r.right > document.documentElement.clientWidth + 2) {
              let p = el.parentElement, insideScroll = false;
              while (p && p !== document.body) {
                const s = getComputedStyle(p);
                if ((s.overflowX === 'auto' || s.overflowX === 'scroll') && p.scrollWidth > p.clientWidth) { insideScroll = true; break; }
                p = p.parentElement;
              }
              if (!insideScroll) outOfDoc++;
            }
          }
          return {
            docW: document.documentElement.scrollWidth,
            cw: document.documentElement.clientWidth,
            h: document.documentElement.scrollHeight,
            outOfDoc,
            hasContent: document.querySelector('.content')?.innerText.length || 0,
          };
        });
        if (m.docW > m.cw + 1 || m.outOfDoc > 0 || m.hasContent < 40) console.log('ISSUE', style, theme, view, JSON.stringify(m));
        if (theme === 'dark' || (view === 'accounts' && style === 'c') || (view === 'config' && style === 'c') || (view === 'models' && style === 'c')) {
          await page.screenshot({ path: path.join(out, `${style}-${theme}-${view}.png`), fullPage: view === 'taskscenter' || view === 'config' });
        }
      }
    }
  }
  await page.goto('http://127.0.0.1:18765/demo.html?style=b&theme=dark&view=taskscenter');
  await page.click('[data-action="task-scan"]');
  await page.waitForTimeout(700);
  console.log('task scan rows:', await page.locator('.task-row').count());
  await page.click('[data-action="task-run"]');
  console.log('task done after run:', await page.locator('.pill.ok', { hasText: '已完成' }).count());
  await page.goto('http://127.0.0.1:18765/demo.html?style=c&theme=light&view=config');
  await page.click('[data-action="cfg-jump"][data-sec="schedule"]');
  await page.locator('input[data-cfg="checkin_enabled"]').evaluate(el => el.click());
  console.log('dirty text:', await page.locator('#cfgDirtyText').textContent());
  await page.screenshot({ path: path.join(out, 'c-light-config-schedule.png') });
  await page.goto('http://127.0.0.1:18765/demo.html?style=a&theme=dark&view=logs');
  await page.click('[data-action="log-tab"][data-tab="term"]');
  await page.screenshot({ path: path.join(out, 'a-dark-logs-term.png') });
  await page.click('[data-action="log-tab"][data-tab="credits"]');
  console.log('credit rows:', await page.locator('.tbl tbody tr').count());
  const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const mp = await mctx.newPage();
  mp.on('pageerror', e => errs.push('mobile:' + String(e.message || e)));
  for (const style of ['a', 'b', 'c']) {
    for (const view of ['accounts', 'models', 'packages', 'config', 'logs']) {
      await mp.goto(`http://127.0.0.1:18765/demo.html?style=${style}&theme=dark&view=${view}`, { waitUntil: 'networkidle' });
      const m = await mp.evaluate(() => ({ docW: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
      if (m.docW > m.cw + 1) console.log('MOBILE OVERFLOW', style, view, m);
      if (style === 'b' && view === 'accounts') await mp.screenshot({ path: path.join(out, 'mobile-b-accounts.png') });
    }
  }
  console.log('PAGE ERRORS:', errs.length ? errs : 'none');
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });

import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';

// Use an installed Chromium browser and a synthetic page. No live sites or extension data.
const browser = await chromium.launch({
  channel: process.env.BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : 'chrome'),
});
try {
  for (const path of [process.env.BASELINE, 'dist/content-script.js'].filter(Boolean)) {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('https://example.test/', route => route.fulfill({
      contentType: 'text/html',
      body: '<body><span id="tick"></span><div id="large"></div></body>',
    }));
    await page.goto('https://example.test/');
    await page.evaluate(() => {
      document.querySelector('#large').textContent = 'abcdefgh '.repeat(500000);
      window.scans = 0;
      window.reports = [];
      const query = document.querySelectorAll.bind(document);
      document.querySelectorAll = selector => {
        if (selector === 'form') window.scans++;
        return query(selector);
      };
      window.chrome.runtime = {
        id: 'test',
        sendMessage: async msg => window.reports.push(msg),
        onMessage: { addListener: fn => window.receive = fn },
      };
      window.chrome.storage = {
        local: { get: async () => ({ settings: {} }) },
      };
    });
    const session = await page.context().newCDPSession(page);
    await session.send('HeapProfiler.collectGarbage');
    const heap = async () => (await session.send('Runtime.getHeapUsage')).usedSize;
    const start = await heap();
    const startedAt = await page.evaluate(() => performance.now());
    await page.addScriptTag({ path });
    let peak = start;
    for (let i = 0; i < 10; i++) {
      await page.evaluate(i => document.querySelector('#tick').textContent = String(i), i);
      await page.waitForTimeout(520);
      peak = Math.max(peak, await heap());
    }
    const count = await page.evaluate(() => window.scans);
    console.log(path, { scans: count, sampledHeapIncreaseMB: (peak - start) / 1e6 });
    assert.deepEqual(errors, []);
    if (path === process.env.BASELINE) {
      await page.close();
      continue;
    }
    const elapsed = await page.evaluate(start => performance.now() - start, startedAt);
    assert.ok(count >= 2 && count <= 1 + Math.floor(elapsed / 2500), `${count} scans in ${elapsed} ms`);
    await page.evaluate(() => {
      window.receive({ type: 'PROTECTION_CHANGED', payload: false }, {}, () => {});
      document.body.innerHTML = 'x'.repeat(16378) + 'urgent <b>action required</b> ' +
        'no immediate action required. Immediate action required.' +
        '<article>temporary suspension notice</article><form><input type="password"></form>';
    });
    await page.waitForTimeout(600);
    assert.equal(await page.evaluate(() => window.scans), count, 'automatic scans should stop when disabled');
    const inspect = () => page.evaluate(() => {
      let result;
      window.receive({ type: 'INSPECT_PAGE_DOM' }, {}, response => result = response.data);
      return result;
    });
    const signals = await inspect();
    assert.deepEqual(signals.detectedUrgentPhrases.sort(), ['immediate action required', 'urgent action required']);
    assert.equal(signals.passwordFieldCount, 1);
    assert.equal(await page.evaluate(() => window.reports.length), 0);
    await page.evaluate(() => {
      window.receive({ type: 'PROTECTION_CHANGED', payload: true }, {}, () => {});
      document.querySelector('form').action = 'https://other.test/login';
    });
    await page.waitForFunction(() => window.reports.some(m => m.payload.domSignals.hasCrossOriginForm), null, { timeout: 5000 });
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('visibilitychange'));
      document.querySelector('form').action = 'https://another.test/login';
    });
    const hiddenCount = await page.evaluate(() => window.scans);
    await page.waitForTimeout(2700);
    assert.equal(await page.evaluate(() => window.scans), hiddenCount);
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    assert.equal(await page.evaluate(() => window.scans), hiddenCount + 1);
    assert.deepEqual(errors, []);
    console.log('Content checks passed');
  }
} finally {
  await browser.close();
}

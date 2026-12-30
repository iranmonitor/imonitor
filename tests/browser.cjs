/* Run only against a disposable Linux guest. Requires Playwright for Node and Chromium.
 * Forward loopback port 16543 to the isolated guest panel. Supply an ephemeral
 * admin password in a private file.
 * IMONITOR_ACCEPT_DISPOSABLE=1 node tests/browser.cjs after credentials.txt screenshots/
 * 'before' runs the subset supported on the pre-upgrade checkout.
 * 'after' can also exercise the guest-only tests/browser-peer.sh fixture.
 * Set IMONITOR_BROWSER_GRE=1 for bounded speed sessions, and
 * IMONITOR_BROWSER_OBSERVER=1 to add, verify and remove a read-only check.
 * IMONITOR_BROWSER_ALL=1 also visits all administrative sections, including the
 * backup path picker and the server health view. Keep the guest offline.
 * Run within 300 seconds of guest startup. No real installation may be used.
 */
'use strict';
const { chromium } = require('playwright');
const { mkdirSync, readFileSync, existsSync } = require('node:fs');
const { resolve } = require('node:path');
const assert = require('node:assert/strict');

const [mode, auth, out] = process.argv.slice(2);
assert.equal(process.env.IMONITOR_ACCEPT_DISPOSABLE, '1', 'A disposable guest is required');
assert(['before', 'after'].includes(mode) && auth && out);
const baseline = mode === 'before';
const base = 'http://127.0.0.1:16543';
const username = 'admin', password = readFileSync(auth, 'utf8').trimEnd();
assert(username && password);
mkdirSync(out, { recursive: true });

const sizes = {
  desktop: { width: 1440, height: 1000 },
  tablet: { width: 820, height: 1180 },
  mobile: { width: 390, height: 844 }
};
const problems = [];
const chrome = process.env.IMONITOR_BROWSER || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
async function run() {
  const browser = await chromium.launch({
    headless: true,
    executablePath: existsSync(chrome) ? chrome : undefined,
    args: ['--disk-cache-size=1048576', '--disable-background-networking', '--no-first-run']
  });
  try {
    const context = await browser.newContext({ viewport: sizes.desktop, serviceWorkers: 'block' });
    await context.route('**/*', route => {
      const url = new URL(route.request().url());
      return url.origin === base ? route.continue() : route.abort();
    });
    const page = await context.newPage();
    let frames = 0;
    let connections = 0;
    page.on('websocket', socket => {
      if (socket.url() !== base.replace('http:', 'ws:') + '/api/v1/events') return;
      connections++;
      socket.on('framereceived', event => {
        if (typeof event.payload === 'string' && JSON.parse(event.payload).type === 'event') frames++;
      });
    });
    page.setDefaultNavigationTimeout(60000);
    page.setDefaultTimeout(15000);
    page.on('pageerror', error => problems.push('page error ' + new URL(page.url()).pathname + ' ' + error.name));
    page.on('console', msg => {
      if (msg.type() === 'error') problems.push('browser error ' + new URL(page.url()).pathname + ' ' + new URL(msg.location().url || page.url(),base).pathname + ' line ' + msg.location().lineNumber +
        ' ' + msg.text().replaceAll(password, '[redacted]').replace(/[a-zA-Z0-9+\/_=-]{24,}/g, '[redacted]').slice(0, 210));
    });
    page.on('response', response => {
      if (response.status() >= 400) problems.push(response.status() + ' ' + new URL(response.url()).pathname);
    });
    page.on('requestfailed', req => {
      if (req.failure()?.errorText !== 'net::ERR_ABORTED')
        console.log('Failed request', new URL(req.url()).pathname, req.failure()?.errorText);
    });
    const visible = selector => page.locator(selector).first().waitFor({ state: 'visible' });
    const visit = async (key, lang = 'en') => {
      const resp = await page.goto(base + '/admin/' + key + '?lang=' + lang, { waitUntil: 'domcontentloaded' });
      assert.equal(resp.status(), 200, key);
      if (key !== 'login') await visible('[data-workspace-section="' + (key || 'overview') + '"]');
    };
    const snap = async (name, size = 'desktop') => {
      await page.setViewportSize(sizes[size]);
      await page.evaluate(() => document.fonts.ready);
      await page.waitForTimeout(350);
      const report = await page.evaluate(() => ({
        theme: document.body.classList.contains('light') ? 'light' : 'dark',
        width: document.documentElement.clientWidth,
        overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        tokens: document.body.innerText.includes('@@')
      }));
      const label = name + '-' + size + '-' + report.theme;
      if (report.overflow > 1 || report.tokens) problems.push(label + ' layout ' + JSON.stringify(report));
      await page.screenshot({ path: resolve(out, label + '.png'), animations: 'disabled' });
      console.log(label, JSON.stringify(report));
    };
    await visit('login');
    if (!baseline) assert.equal(await page.locator('.auth-brand p').textContent(), 'Live service status and network health');
    await snap('login');
    await snap('login', 'mobile');
    await page.setViewportSize(sizes.desktop);
    await page.locator('input[name=username]').fill(username);
    await page.locator('input[name=password]').fill(password);
    await page.locator('form[action="/admin/login"] button[type=submit]').click();
    await visible('[data-workspace-section="overview"]');
    await visible('.tour-overlay');
    await page.keyboard.press('Escape');
    await page.locator('.tour-overlay').waitFor({ state: 'detached' });
    if (!baseline && process.env.IMONITOR_BROWSER_GRE === '1') {
      await visit('tunnels');
      try {
        await require('./browser-speed.cjs')({ page, visible, snap });
      } catch (err) {
        await snap('speed-check');
        problems.push('speed ' + err.message.split('\n')[0] + ' ' + err.stack.split('\n').find(row => row.includes('browser-speed.cjs:')));
        console.log('Speed issues', JSON.stringify(problems));
      }
      await page.setViewportSize(sizes.desktop);
    }
    await visit('');
    if (!baseline) {
      await visible('.ov');
      await page.waitForFunction(() => !document.querySelector('#ov-chart .ov-loading'));
      await page.locator('#ov-range').selectOption('300');
      await page.waitForFunction(() => !document.querySelector('#ov-chart .ov-loading, #ov-servers .ov-loading, #ov-alert-feed .ov-loading'));
      await page.waitForFunction(() => document.querySelector('#ov-server').textContent !== '—');
      assert.equal(await page.locator('#ov-alerts').count(), 1);
      assert.equal(await page.locator('#ov-alert-feed').count(), 1);
      await visible('[data-live-status][data-state=connected]');
      // A page restored from the browser back-forward cache must subscribe anew.
      const prior = connections;
      const before = frames;
      await page.evaluate(() => {
        dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
        dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
      });
      await visible('[data-live-status][data-state=connected]');
      for (let i=0; i<40 && frames <= before; ++i) await page.waitForTimeout(250);
      assert(connections === prior + 1 && frames > before, 'WebSocket resume with fresh events');
      console.log('Verified single WebSocket reconnection after page restoration');
    }
    await snap('overview');
    await snap('overview', 'tablet');
    await snap('overview', 'mobile');
    await page.setViewportSize(sizes.desktop);
    if (!baseline) {
      await page.locator('[data-theme-switch]').first().click();
      await page.locator('#ov-range').selectOption('900');
      await page.locator('[data-ov=plot][data-id=resources]').click();
      await page.waitForFunction(() => !document.querySelector('#ov-chart .ov-loading'));
      await snap('overview');
      await page.keyboard.press('Control+k');
      await visible('#quick-search');
      await page.locator('#quick-search input').fill('tunnels');
      await visible('#search-results [aria-selected]');
      await page.keyboard.press('Escape');
      await page.locator('[data-theme-switch]').first().click();
    }
    await page.locator('[data-nav=tunnels]').first().click();
    await visible('[data-tunnel-wizard]');
    await snap('tunnels');
    await snap('tunnels', 'tablet');
    await snap('tunnels', 'mobile');
    await page.setViewportSize(sizes.desktop);
    if (!baseline && process.env.IMONITOR_BROWSER_OBSERVER === '1') {
      const id = 'observer-' + Date.now();
      const next = page.locator('[data-wizard-next]');
      await page.locator('[data-mode-select=advanced]').click();
      await page.locator('#monitorLabel').fill('Guest GRE observer');
      await page.locator('#tunnelCreationMode').selectOption('0');
      await page.locator('#tunnelOuterRemote').fill('192.0.2.2');
      await next.click();
      await page.locator('[data-tunnel-preset=custom]').click();
      await page.locator('#tunnelProtocolSelect').selectOption('gre');
      await next.click();
      await page.locator('#tunnelInnerLocal').fill('10.73.0.1/30');
      await page.locator('#tunnelInnerPeer').fill('10.73.0.2');
      await page.locator('#monitorCheckId').fill(id);
      await page.locator('#tunnelInterfaceInput').fill('qa-gre0');
      await next.click();
      const validate = page.waitForResponse(r => r.url().endsWith('/tunnels/validate'));
      await next.click();
      assert((await validate).ok(), 'tunnel preflight');
      await visible('[data-review] dd');
      await snap('review');
      const saved = page.waitForResponse(r => r.url().endsWith('/api/v1/tunnels') && r.request().method() === 'POST');
      await page.locator('[data-wizard-save]').click();
      const response = await saved;
      assert(response.ok(), 'tunnel creation');
      const result = (await response.json()).data;
      assert.equal(result.auto_create_interface, false);
      assert.equal(result.id, id);
      await page.waitForFunction(() => document.querySelector('[data-validation]').textContent.includes('Tunnel peer responded.'), null, {timeout: 35000});
      console.log('Verified wizard, saved read-only GRE monitor, received interface-bound reply');
      const deleted = await context.request.delete(base + '/api/v1/tunnels/' + id, {headers: {'X-iMonitor-Request':'1'}});
      assert(deleted.ok(), 'delete observer');
    }
    await visit('monitors');
    await snap('monitoring');
    const analytics = page.locator('[data-open-analytics]').first();
    if (await analytics.count()) {
      if (!baseline) {
        const filter = page.locator('input.imt-search').first();
        await filter.fill('no-such-qa-monitor');
        await visible('.imt-empty');
        await filter.fill('');
        await page.locator('.imt-sort').first().click();
        await page.locator('.imt-toolbar').getByRole('button', {name:'Columns'}).first().click();
        await visible('.imt-popup');
        await page.keyboard.press('Escape');
        await page.locator('.imt-popup').waitFor({state:'detached'});
      }
      const history = page.waitForResponse(r => r.url().includes('/monitors/history.json'));
      await analytics.click();
      await visible('#monitorAnalyticsModal');
      assert((await history).ok());
      await snap('analytics');
      await page.keyboard.press('Escape');
      await page.locator('#monitorAnalyticsModal').waitFor({ state: 'hidden' });
    }
    if (!baseline) {
      await visit('api');
      await visible('#api-reference .api-route');
      await page.locator('#api-search').fill('/auth/me');
      await page.locator('.api-route').filter({hasText: '/auth/me'}).first().click();
      const me = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/auth/me');
      await page.getByRole('button', {name:'Send request'}).click();
      assert((await me).ok());
      console.log('Verified interactive request /auth/me');
      await page.locator('#api-search').fill('');
      await page.evaluate(() => window.scrollTo(0, 0));
      await snap('api');
      await snap('api', 'mobile');
      await page.locator('[data-toggle-nav]').click();
      await visible('#workspace-nav[role=dialog]');
      await snap('navigation', 'mobile');
      await page.keyboard.press('Escape');
      await visit('tunnels', 'fa');
      await page.waitForTimeout(850);
      await snap('tunnels-fa', 'mobile');
      if (process.env.IMONITOR_BROWSER_ALL === '1') {
        for (const section of ['folders','notifications','backups','network-controls','forwarding','source-ip','sockets','panel-settings','guide','server-health']) {
          await visit(section);
          if (section === 'backups') {
            // Select two directories and repeat one. No actual job is submitted.
            await page.setViewportSize(sizes.desktop);
            for (const path of ['/tmp', '/etc', '/tmp']) {
              await page.locator('#backupBrowserRows [data-pick="' + path + '"]').click();
            }
            const selected = await page.locator('#backupSelectedPaths').inputValue();
            assert.equal(selected, '/tmp\n/etc');
            assert.equal(await page.locator('#backupJobSourcePaths').inputValue(), selected);
          }
          for (const size of Object.keys(sizes)) {
            await page.setViewportSize(sizes[size]);
            await page.waitForTimeout(250);
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
            if (overflow > 1) problems.push(section + ' ' + size + ' overflow ' + overflow);
          }
          console.log('Checked responsive layout', section);
        }
      }
    }
    await context.close();
  } finally {
    await browser.close();
    console.log('Issues', JSON.stringify(problems));
  }
  if (!baseline) assert.equal(problems.length, 0);
}

run().catch(err => {
  console.error(err.name, err.message.split('\n')[0].replaceAll(password, '[redacted]'), err.stack?.split('\n').find(row => row.includes('browser.cjs:')));
  process.exitCode = 1;
});

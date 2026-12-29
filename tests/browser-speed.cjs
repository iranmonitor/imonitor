// Called by browser.cjs in the isolated guest. Both tests are bandwidth
// limited. The second listener is ephemeral and bound to the peer outer IP.
'use strict';
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');

module.exports = async function testSpeed({page, snap, visible}) {
  assert.equal(process.env.IMONITOR_ACCEPT_DISPOSABLE, '1');
  assert.equal(new URL(page.url()).origin, 'http://127.0.0.1:16543');
  const dialog = page.locator('#tunnelDiagnosticsModal');
  const field = name => dialog.locator('.speed-form [name="' + name + '"]');
  const checked = 'gre-sample';
  const posted = [];
  const record = request => {
    if (request.url().endsWith('/tunnel-diagnostics/start') && request.method() === 'POST')
      posted.push(new URLSearchParams(request.postData()));
  };
  const fit = async () => {
    const overflow = await dialog.locator('.dialog-card').evaluate(el => el.scrollWidth - el.clientWidth);
    assert(overflow <= 1, 'speed modal horizontal overflow: ' + overflow);
  };
  const test = async (path, peer) => {
    await field('path').selectOption(path);
    assert((await dialog.locator('.speed-hint').innerText()).includes(peer));
    const next = page.waitForResponse(r => r.url().endsWith('/tunnel-diagnostics/start'));
    await dialog.locator('#tunnelDiagRun').click();
    const response = await next;
    assert.equal(response.status(), 200, path + ' start request');
    const job = await response.json();
    assert.equal(job.check_id, checked);
    assert.equal(job.path, path);
    assert.equal(job.bandwidth_mbps, 5);
    const status = dialog.locator('.speed-run span');
    await visible('#tunnelDiagnosticsModal [data-stop]');
    await dialog.locator('.speed-run [data-state="completed"], .speed-run [data-state="failed"]').waitFor({timeout: 65000});
    assert.equal(await status.getAttribute('data-state'), 'completed', path + ' transfer');
    assert((await dialog.locator('.speed-summary').innerText()).includes(peer));
    const onDownload = page.waitForEvent('download');
    await dialog.locator('[data-export]').click();
    const file = await onDownload;
    const [result] = JSON.parse(readFileSync(await file.path(), 'utf8'));
    assert.equal(result.job_id, job.job_id);
    assert.equal(result.path_verified, true, path + ' verification');
    assert.equal(result.inner_probe, peer);
    for (const direction of ['upload', 'download']) {
      const sample = result[direction];
      assert(sample.avg_mbps > 0 && sample.bytes > 0 && sample.samples.length > 0, path + ' ' + direction);
      console.log('Verified speed', path, direction, JSON.stringify({
        bytes: sample.bytes, mbps: sample.avg_mbps, seconds: sample.seconds,
        intervalSamples: sample.samples.length
      }));
    }
    assert(!(await dialog.locator('.speed-warning').isVisible()));
    assert.equal(await dialog.locator('.speed-transfers article').count(), 2);
    await fit();
  };
  page.on('request', record);
  try {
    await page.locator('[data-nav="speed"]').first().click();
    await visible('#tunnelDiagnosticsModal .speed-form');
    assert.equal(posted.length, 0, 'opening speed tests must not start a traffic session');
    await field('check_id').selectOption(checked);
    await field('transport').selectOption('udp');
    assert.equal(await field('streams').inputValue(), '1');
    assert(await field('streams').isDisabled());
    await field('bandwidth_mbps').fill('0');
    assert(await field('bandwidth_mbps').evaluate(el => el.validity.rangeUnderflow));
    await field('transport').selectOption('tcp');
    await field('streams').selectOption('1');
    await field('duration').fill('3');
    await field('bandwidth_mbps').fill('5');
    await test('tunnel', '10.73.0.2');
    await snap('speed');
    await snap('speed', 'tablet');
    await fit();
    await dialog.locator('.speed-panel').scrollIntoViewIfNeeded();
    await snap('speed', 'mobile');
    await fit();
    await page.setViewportSize({width: 1440, height: 1000});
    await test('direct', '192.0.2.2');
    const comparisons = dialog.locator('.speed-records input[type=checkbox]');
    await comparisons.nth(1).waitFor();
    await comparisons.nth(0).check();
    await comparisons.nth(1).check();
    assert.equal(await dialog.locator('.speed-bars').count(), 2);
    await dialog.locator('.speed-comparison').scrollIntoViewIfNeeded();
    await snap('speed-compare');
    await field('path').selectOption('tunnel');
    await dialog.locator('#tunnelDiagRun').click();
    await dialog.locator('[data-stop]').click();
    await dialog.locator('.speed-run [data-state="cancelled"]').waitFor({timeout: 30000});
    assert.equal(posted.at(-1).get('action'), 'cancel');
    await page.keyboard.press('Escape');
    await dialog.waitFor({state: 'hidden'});
    await page.locator('[data-open-tunnel-diagnostics][data-check-id="' + checked + '"]').first().click();
    assert.equal(await field('check_id').inputValue(), checked);
    await page.keyboard.press('Escape');
    await dialog.waitFor({state: 'hidden'});
  } finally {
    page.off('request', record);
  }
};

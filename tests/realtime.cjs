// Deterministic browser transport tests. Run with node --test tests/realtime.cjs.
'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require.resolve('../src/ui/realtime.js'), 'utf8');

function page({ supported = true } = {}) {
  const window = new EventTarget(), document = new EventTarget();
  const badge = { dataset: {} };
  const intervals = new Map(), timers = new Map(), requests = [], sockets = [];
  let id = 0;
  Object.assign(window, {
    location: { href: 'https://node.invalid:9443/admin/tunnels?lang=en' },
    setTimeout(fn, delay) { timers.set(++id, { fn, delay }); return id; },
    clearTimeout(key) { timers.delete(key); },
    setInterval(fn) { intervals.set(++id, fn); return id; },
    clearInterval(key) { intervals.delete(key); }
  });
  Object.assign(document, {
    documentElement: { lang: 'en' }, hidden: false,
    querySelectorAll() { return [badge]; }
  });
  class Socket extends EventTarget {
    static OPEN = 1;
    constructor(url) {
      super();
      assert.equal(url, 'wss://node.invalid:9443/api/v1/events');
      this.readyState = 0;
      this.sent = [];
      sockets.push(this);
    }
    open() { this.readyState = 1; this.dispatchEvent(new Event('open')); }
    close() { this.readyState = 3; this.dispatchEvent(new Event('close')); }
    send(data) { this.sent.push(JSON.parse(data)); }
    receive(data) {
      this.dispatchEvent(Object.assign(new Event('message'), { data: JSON.stringify(data) }));
    }
  }
  const fetch = async path => {
    requests.push(path);
    return { ok: true, json: async () => [] };
  };
  const context = { window, document, URL, navigator: { onLine: true }, fetch };
  if (supported) context.WebSocket = window.WebSocket = Socket;
  vm.runInNewContext(source, context);
  return {
    subscribe: window.iMonitorLive.subscribe,
    window, document, sockets, badge, requests, timers, intervals,
    retry() {
      const [key, { fn, delay }] = timers.entries().next().value;
      timers.delete(key);
      fn();
      return delay;
    }
  };
}

test('one socket, independent listeners, reference counting, page cleanup', () => {
  const p = page();
  const data = [];
  const off1 = p.subscribe('system', () => { throw new Error('isolated callback'); });
  const off2 = p.subscribe('system', sample => data.push(sample.cpu_percent));
  const off3 = p.subscribe('checks', () => {});
  assert.equal(p.sockets.length, 1);
  const ws = p.sockets[0];
  ws.open();
  assert.deepEqual(ws.sent, [{ op: 'subscribe', topics: ['system', 'checks'] }]);
  ws.receive({ type: 'subscribed', topics: ['system', 'checks'] });
  assert.equal(p.badge.dataset.state, 'connected');
  ws.receive({ type: 'event', topic: 'system', data: { cpu_percent: 12 } });
  assert.deepEqual(data, [12]);
  off1();
  assert.equal(ws.sent.length, 1);
  off2();
  assert.deepEqual(ws.sent.at(-1), { op: 'unsubscribe', topics: ['system'] });
  off3();
  off3();
  assert.equal(ws.readyState, 3);
  assert.equal(p.intervals.size + p.timers.size, 0);
});

test('bounded exponential retry, fallback stops after reconnect, stale socket ignored', () => {
  const p = page();
  let polls = 0, messages = 0;
  const off = p.subscribe('speed:diag-job', () => messages++, () => { polls++; }, 1500);
  const ws = p.sockets[0];
  ws.open();
  ws.close();
  assert.equal(p.badge.dataset.state, 'fallback');
  assert.equal(polls, 1);
  const first = p.retry();
  p.sockets[1].close();
  const second = p.retry();
  assert.ok(first >= 800 && first <= 960 && second > first && second <= 1920);
  p.sockets[2].open();
  p.sockets[2].receive({ type: 'subscribed', topics: ['speed:diag-job'] });
  assert.equal(p.intervals.size, 1); // only heartbeat watchdog
  ws.receive({ type: 'event', topic: 'speed:diag-job' });
  assert.equal(messages, 0);
  p.sockets[2].receive({ type: 'event', topic: 'speed:diag-job' });
  assert.equal(messages, 1);
  p.document.hidden = true;
  p.document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(p.intervals.size + p.timers.size, 0);
  p.document.hidden = false;
  p.document.dispatchEvent(new Event('visibilitychange'));
  assert.equal(p.sockets.length, 4);
  off();
});

test('HTTP fallback shares a single check read when WebSocket is unavailable', async () => {
  const p = page({ supported: false });
  const updates = [];
  const off1 = p.subscribe('checks', () => updates.push(1));
  const off2 = p.subscribe('checks', () => updates.push(2));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(p.requests, ['/admin/live/checks']);
  assert.deepEqual(updates, [1, 2]);
  off1();
  off2();
  assert.equal(p.intervals.size + p.timers.size, 0);
});

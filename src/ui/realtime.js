(() => {
  'use strict';
  // One connection per document. Topics reference-count their subscribers.
  // The server also coalesces updates across all connected documents.
  if (window.iMonitorLive) return;
  const topics = new Map();
  const labels = document.documentElement.lang === 'fa'
    ? { connecting: 'در حال اتصال', connected: 'زنده', fallback: 'به‌روزرسانی دوره‌ای', offline: 'قطع ارتباط' }
    : { connecting: 'Connecting', connected: 'Live', fallback: 'Polling', offline: 'Disconnected' };
  let socket = null;
  let attempts = 0;
  let reconnect = 0;
  let watchdog = 0;
  let lastSignal = 0;
  let opened = 0;
  let paused = false;

  function state(value) {
    document.querySelectorAll('[data-live-status]').forEach(el => {
      if (value == null) {
        el.hidden = true;
        return;
      }
      el.hidden = false;
      el.dataset.state = value;
      if (el.textContent !== labels[value]) el.textContent = labels[value];
    });
  }

  function notify(entry, data) {
    for (const { listener } of entry.receivers) {
      // Isolate individual widget failures from the connection and other views.
      try {
        Promise.resolve(listener(data)).catch(() => {});
      } catch (_) { /* the widget owns recovery */ }
    }
  }

  function transmit(op, names) {
    if (names.length && socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ op, topics: names }));
    }
  }

  function fallback(entry) {
    if (entry.timer || paused || document.hidden || !entry.receivers.size) return;
    const poll = async () => {
      if (entry.live || entry.pending || document.hidden || paused || !entry.receivers.size) return;
      entry.pending = true;
      try {
        if (entry.name === 'checks') {
          const response = await fetch('/admin/live/checks', {
            credentials: 'same-origin', cache: 'no-store', headers: { 'X-Requested-With': 'fetch' }
          });
          if (!response.ok) throw new Error('checks unavailable');
          const data = await response.json();
          if (!entry.live && Array.isArray(data)) notify(entry, data);
        } else {
          const receiver = [...entry.receivers].find(item => item.poll);
          if (receiver) await receiver.poll();
        }
      } catch (_) {
        if (!socket) state('offline');
      } finally {
        entry.pending = false;
      }
    };
    entry.timer = window.setInterval(poll, entry.interval);
    poll();
  }

  function resumed(entry) {
    entry.live = true;
    entry.last = Date.now();
    window.clearInterval(entry.timer);
    entry.timer = 0;
  }

  function retry() {
    if (reconnect || paused || !topics.size || document.hidden) return;
    const canPoll = [...topics.values()].some(entry =>
      entry.name === 'checks' || [...entry.receivers].some(item => item.poll));
    state(navigator.onLine && canPoll ? 'fallback' : 'offline');
    for (const entry of topics.values()) {
      entry.live = false;
      fallback(entry);
    }
    const delay = Math.min(30000, 800 * (2 ** Math.min(6, attempts++)));
    reconnect = window.setTimeout(() => {
      reconnect = 0;
      connect();
    }, Math.round(delay * (1 + Math.random() * 0.2)));
  }

  function disconnect() {
    window.clearTimeout(reconnect);
    window.clearInterval(watchdog);
    reconnect = watchdog = 0;
    const previous = socket;
    socket = null;
    previous?.close();
    for (const entry of topics.values()) {
      window.clearInterval(entry.timer);
      entry.timer = 0;
      entry.live = false;
    }
    state(null);
  }

  function connect() {
    if (socket || paused || reconnect || document.hidden || !topics.size) return;
    if (!navigator.onLine || !window.WebSocket) return retry();
    if (attempts === 0) state('connecting');
    const url = new URL('/api/v1/events', window.location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws;
    try {
      ws = new WebSocket(url.href);
    } catch (_) {
      return retry();
    }
    socket = ws;
    lastSignal = Date.now();
    opened = 0;
    watchdog = window.setInterval(() => {
      if (ws !== socket) return;
      if (Date.now() - lastSignal > (opened ? 48000 : 6500)) {
        disconnect();
        retry();
        return;
      }
      // A stalled sampler is independent of the connection heartbeat.
      for (const entry of topics.values()) {
        if (entry.live && /^(speed:|system)/.test(entry.name) &&
            Date.now() - entry.last > Math.max(5000, 2 * entry.interval)) {
          entry.live = false;
          fallback(entry);
          state('fallback');
        }
      }
    }, 1000);
    ws.addEventListener('open', () => {
      if (ws !== socket) return;
      opened = lastSignal = Date.now();
      transmit('subscribe', [...topics.keys()]);
    });
    ws.addEventListener('message', message => {
      if (ws !== socket) return;
      let packet;
      try {
        packet = JSON.parse(message.data);
      } catch (_) {
        ws.close(1000);
        return;
      }
      lastSignal = Date.now();
      if (lastSignal - opened > 10000) attempts = 0;
      if (packet.type === 'error') {
        state('fallback');
        for (const entry of topics.values()) {
          if (packet.topic && packet.topic !== entry.name) continue;
          entry.live = false;
          fallback(entry);
        }
        return;
      }
      if (packet.type === 'subscribed') {
        for (const name of packet.topics) {
          const entry = topics.get(name);
          if (entry && !entry.live) resumed(entry);
        }
      } else if (packet.type === 'event') {
        const entry = topics.get(packet.topic);
        if (entry) {
          resumed(entry);
          notify(entry, packet.data);
        }
      }
      if ([...topics.values()].every(entry => entry.live)) state('connected');
    });
    ws.addEventListener('close', () => {
      if (socket !== ws) return;
      window.clearInterval(watchdog);
      socket = null;
      retry();
    });
  }

  function subscribe(name, listener, poll, interval = 5000) {
    let entry = topics.get(name);
    const receiver = { listener, poll };
    if (!entry) {
      entry = { name, receivers: new Set(), live: false, pending: false, timer: 0, interval: Math.max(1000, interval) };
      topics.set(name, entry);
      transmit('subscribe', [name]);
    }
    entry.receivers.add(receiver);
    if (reconnect) fallback(entry);
    connect();
    return () => {
      if (!entry.receivers.delete(receiver) || entry.receivers.size) return;
      window.clearInterval(entry.timer);
      topics.delete(name);
      if (topics.size) transmit('unsubscribe', [name]);
      else disconnect();
    };
  }

  document.addEventListener('visibilitychange', () => document.hidden ? disconnect() : connect());
  window.addEventListener('pagehide', () => { paused = true; disconnect(); });
  window.addEventListener('pageshow', () => { paused = false; connect(); });
  window.addEventListener('online', () => {
    window.clearTimeout(reconnect);
    attempts = reconnect = 0;
    connect();
  });
  window.addEventListener('offline', () => { disconnect(); retry(); });
  window.iMonitorLive = Object.freeze({ subscribe });
  state(null);
})();

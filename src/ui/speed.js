(() => {
  'use strict';

  const modal = document.getElementById('tunnelDiagnosticsModal');
  if (!modal) return;
  const root = modal.querySelector('.speed-workspace');
  const fa = document.documentElement.lang === 'fa';
  const t = (en, persian) => fa ? persian : en;
  const missing = '—';
  const labels = {
    upload: t('Upload', 'ارسال'), download: t('Download', 'دریافت'),
    both: t('Upload then download', 'ارسال سپس دریافت'),
    tunnel: t('Through tunnel', 'از طریق تونل'), direct: t('Direct to peer', 'مستقیم به همتا'),
    completed: t('Completed', 'تکمیل شد'), failed: t('Failed', 'ناموفق'),
    running: t('Running', 'در حال اجرا'), cancelling: t('Stopping…', 'در حال توقف…'),
    cancelled: t('Cancelled', 'لغو شد'), skipped: t('Skipped', 'رد شد'),
    pending: t('Waiting', 'در انتظار'), preparing: t('Preparing…', 'در حال آماده‌سازی…'),
    ready: t('Ready', 'آماده'), ping: t('Checking latency', 'بررسی تأخیر'),
    average: t('Average', 'میانگین'), minimum: t('Minimum', 'کمینه'), peak: t('Peak', 'اوج'),
    latency: t('Latency', 'تأخیر'), jitter: t('Jitter', 'نوسان تأخیر'),
    loss: t('Packet loss', 'اتلاف بسته'), transferred: t('Transferred', 'حجم انتقال'),
    streams: t('Streams', 'جریان‌ها'), history: t('Test history', 'تاریخچه تست‌ها'),
    export: t('Export JSON', 'دریافت JSON'), refresh: t('Refresh', 'به‌روزرسانی'),
    cancel: t('Stop test', 'توقف تست'), start: t('Start test', 'شروع تست'),
    duration: t('Duration', 'مدت'), compare: t('Compare', 'مقایسه'),
    error: t('Error', 'خطا'),
    network: t('The server did not respond. Check your connection and try again.', 'پاسخی از سرور دریافت نشد. اتصال خود را بررسی و دوباره تلاش کنید.'),
  };
  const directions = ['upload', 'download'];
  const valid = Number.isFinite;
  const fmt = (value, unit = '') => valid(value) ? `${value.toLocaleString('en-US', {maximumFractionDigits: 2})}${unit}` : missing;
  const bytes = n => {
    if (!valid(n)) return missing;
    const i = Math.max(0, Math.min(4, Math.floor(Math.log2(Math.max(1, n)) / 10)));
    return fmt(n / 1024 ** i, ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][i]);
  };
  const name = key => Object.hasOwn(labels, key) ? labels[key] : key || missing;
  const active = job => job?.status === 'running' || job?.status === 'cancelling';
  const join = parts => parts.filter(Boolean).join(' · ');
  const when = job => job.started_at_unix ? new Date(job.started_at_unix * 1000).toLocaleString(fa ? 'fa-IR' : undefined) : missing;
  const options = keys => keys.map(k => `<option value="${k}">${name(k)}</option>`).join('');
  const route = job => join([name(job.path), job.protocol, job.profile, job.transport?.toUpperCase()]);
  const endpoint = job => join([job.label || job.check_id, route(job), when(job)]);
  const settings = job => join([name(job.direction), fmt(job.duration, ' s'), `${labels.streams} ${fmt(job.streams)}`,
    job.bandwidth_mbps > 0 ? fmt(job.bandwidth_mbps, ' Mbps') : t('Uncapped', 'نامحدود')]);
  const $ = selector => root.querySelector(selector);
  const element = (kind, className, text) => {
    const node = document.createElement(kind);
    node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const button = (label, fn, cls = '') => {
    const el = element('button', 'ghost ' + cls, label);
    el.type = 'button';
    el.addEventListener('click', fn);
    return el;
  };

  // Only localised constants go into this template. Peer names, addresses,
  // job results and errors are always rendered as text.
  root.innerHTML = `
    <form class="speed-form">
      <fieldset>
        <label>${t('Managed connection', 'اتصال مدیریت‌شده')}<select name="check_id" required></select></label>
        <label>${t('Path', 'مسیر')}<select name="path">${options(['tunnel','direct'])}</select></label>
        <label>${t('Transport', 'انتقال')}<select name="transport"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
        <label>${t('Direction', 'جهت')}<select name="direction">${options(['both','upload','download'])}</select></label>
        <label>${t('Seconds per way', 'ثانیه در هر جهت')}<input dir="ltr" name="duration" required type="number" min="1" max="15" value="10"></label>
        <label>${labels.streams}<select name="streams"><option>1</option><option>2</option><option>3</option><option selected>4</option></select></label>
        <label>${t('Limit (Mbps)', 'سقف (Mbps)')}<input dir="ltr" name="bandwidth_mbps" required type="number" min="0" max="10000" value="0"></label>
      </fieldset>
      <div class="speed-row">
        <div class="speed-hint"><strong></strong><small></small></div>
        <button type="submit" id="tunnelDiagRun">${labels.start}</button>
        <button type="button" class="ghost ghost--danger" data-stop hidden>${labels.cancel}</button>
      </div>
    </form>
    <div class="speed-warning" role="alert" hidden></div>
    <section class="speed-result" hidden>
      <div class="speed-row">
        <div class="speed-summary"><bdi></bdi><small></small><small></small></div>
        <button class="ghost" type="button" data-export>${labels.export}</button>
      </div>
      <div class="speed-run">
        <span role="status"></span>
        <progress aria-label="${t('Test progress','پیشرفت تست')}"></progress>
        <bdi dir="ltr"></bdi>
      </div>
      <div class="speed-errors" role="alert" hidden></div>
      <div class="speed-panel">
        <div class="speed-meter">
          <svg viewBox="0 0 190 112" aria-hidden="true" fill="none" stroke-width="9">
            <path d="M13 95A82 82 0 0 1 177 95" stroke="var(--border)"/>
            <path d="M13 95A82 82 0 0 1 177 95" pathLength="100" stroke-dasharray="100" stroke-dashoffset="100"/>
          </svg>
          <div><bdi dir="ltr"></bdi><small>Mbps</small></div>
          <span dir="ltr">0</span><span dir="ltr"></span>
          <strong></strong>
        </div>
        <div class="speed-graph">
          <div class="speed-row"><span class="speed-up">↑ ${labels.upload}</span><span class="speed-down">↓ ${labels.download}</span><small>Mbps</small></div>
          <canvas aria-label="${t('Throughput by second. Samples are listed below.', 'سرعت بر حسب ثانیه. نمونه‌ها در پایین آمده‌اند.')}" role="img"></canvas>
          <output aria-live="off"></output>
        </div>
      </div>
      <small class="speed-ack">${t('Live upload counts bytes sent. The final upload rate uses bytes confirmed by the peer.', 'ارسال زنده بر پایه بایت‌های ارسالی است. سرعت نهایی از بایت‌های تأییدشده توسط همتا به دست می‌آید.')}</small>
      <div class="speed-stats"></div>
      <div class="speed-transfers"></div>
      <details class="speed-breakdown">
        <summary>${t('Endpoint usage and samples', 'مصرف منابع و نمونه‌ها')}</summary>
        <div class="speed-resources"></div>
        <div class="speed-samples" dir="ltr"></div>
      </details>
    </section>
    <section class="speed-history">
      <div class="speed-row">
        <h4>${labels.history}</h4>
        <button type="button" class="ghost" data-refresh>${labels.refresh}</button>
        <button type="button" class="ghost" data-export-many hidden>${labels.export}</button>
      </div>
      <p class="speed-history-message" role="status"></p>
      <div class="speed-comparison"></div>
      <div class="speed-records"></div>
    </section>`;

  const form = $('.speed-form');
  const fields = form.elements;
  const peers = new Map();
  function updatePeers() {
    const before = fields.check_id.value;
    fields.check_id.replaceChildren();
    peers.clear();
    for (const trigger of document.querySelectorAll('[data-open-tunnel-diagnostics][data-check-id]')) {
      const info = trigger.dataset;
      if (peers.has(info.checkId) || info.speedEnabled === 'false') continue;
      peers.set(info.checkId, info);
      fields.check_id.add(new Option(join([info.checkLabel, info.checkId]), info.checkId));
    }
    if (before) fields.check_id.value = before;
  }

  let visible = false;
  let current = null;
  let posting = false;
  let stopping = false;
  let records = [];
  let unsubscribe = null;
  let generation = 0;
  let historySequence = 0;
  let hoverX = null;
  const compared = new Set();
  document.addEventListener('imonitor:tunnels-changed', () => {
    if (!active(current) && !posting) { updatePeers(); configure(); }
  });

  function configure() {
    const udp = fields.transport.value === 'udp';
    const direct = fields.path.value === 'direct';
    const limit = fields.bandwidth_mbps;
    limit.min = udp ? '1' : '0';
    limit.max = udp ? '100' : '10000';
    fields.streams.disabled = udp;
    const peer = peers.get(fields.check_id.value);
    $('.speed-hint strong').textContent = peer
      ? join([peer.speedProtocol, direct ? peer.speedOuter : peer.speedInner])
      : t('Enable or create a tunnel before testing.', 'قبل از تست، یک تونل بسازید یا فعال کنید.');
    $('.speed-hint small').textContent = join([
      direct ? t('Start a temporary speedtest-server on the peer outer IP with --peer and the same key.', 'روی IP خارجی همتا، speedtest-server موقت را با ‎--peer و کلید یکسان اجرا کنید.') : '',
      udp ? t('UDP uses one stream at 1–100 Mbps.', 'UDP از یک جریان با سرعت ۱ تا ۱۰۰ مگابیت استفاده می‌کند.') : t('Use 0 for no bandwidth limit.', 'برای سرعت نامحدود، صفر وارد کنید.'),
      t('Closing keeps a running test active.', 'با بستن پنجره تست ادامه می‌یابد.')
    ]);
    const busy = posting || active(current);
    $('fieldset').disabled = busy || !peers.size;
    $('#tunnelDiagRun').hidden = active(current);
    $('#tunnelDiagRun').disabled = busy || !peer;
    $('#tunnelDiagRun').textContent = posting ? labels.preparing : labels.start;
    $('[data-stop]').hidden = !active(current);
    $('[data-stop]').disabled = stopping || current?.status === 'cancelling';
    $('[data-stop]').textContent = $('[data-stop]').disabled ? labels.cancelling : labels.cancel;
    for (const el of root.querySelectorAll('[data-view]')) el.disabled = busy;
  }

  fields.transport.addEventListener('change', () => {
    if (fields.transport.value === 'udp') {
      fields.streams.value = '1';
      if (fields.bandwidth_mbps.valueAsNumber <= 0 || fields.bandwidth_mbps.valueAsNumber > 100) fields.bandwidth_mbps.value = '10';
    }
    configure();
  });
  form.addEventListener('change', configure);

  function warn(message = '') {
    $('.speed-warning').textContent = message;
    $('.speed-warning').hidden = !message;
  }

  function metric(label, value) {
    const item = element('div', 'speed-metric');
    const reading = element('bdi', '', value);
    reading.dir = 'ltr';
    item.append(element('small', '', label), reading);
    return item;
  }

  function renderResult(job) {
    $('.speed-result').hidden = !job;
    if (!job) return;
    $('.speed-summary bdi').textContent = endpoint(job);
    const verified = job.path_verified ? t('Path verified', 'مسیر تأیید شد') : t('Path unverified', 'مسیر تأیید نشده');
    const summaries = root.querySelectorAll('.speed-summary small');
    summaries[0].textContent = join([verified, job.interface, job.bind_ip, job.inner_probe, job.iperf_port ? `port ${job.iperf_port}` : '']);
    summaries[1].textContent = settings(job);
    $('[data-export]').hidden = active(job);
    const stage = ['ping', ...directions].find(dir => job[dir]?.phase === 'running');
    const status = $('.speed-run span');
    status.textContent = name(job.status === 'running' && stage ? stage : job.status);
    status.dataset.state = job.status;
    const progress = $('.speed-run progress');
    progress.max = Math.max(1, job.total_seconds || 1);
    progress.value = job.status === 'completed' ? progress.max : (job.elapsed_seconds || 0);
    $('.speed-run bdi').textContent = fmt(job.elapsed_seconds, ' s') + (active(job) ? ` / ${fmt(job.total_seconds, ' s')}` : '');
    const errors = ['ping', ...directions].filter(k => job[k]?.error).map(k => join([name(k), job[k].error]));
    if (job.error) errors.unshift(job.error);
    if (job.history_error) errors.push(job.history_error);
    $('.speed-errors').hidden = !errors.length;
    $('.speed-errors').textContent = errors.join('\n');

    $('.speed-ack').hidden = job.direction === 'download';
    const ping = job.ping || {};
    $('.speed-stats').replaceChildren(
      metric(labels.latency, fmt(ping.avg_latency_ms, ' ms')),
      metric('ICMP ' + labels.jitter, fmt(ping.jitter_ms, ' ms')),
      metric('ICMP ' + labels.loss, fmt(ping.packet_loss_percent, '%')),
      metric(t('ICMP probes', 'درخواست پینگ'), fmt(ping.completed_samples))
    );
    const boxes = [];
    for (const dir of directions) {
      const entry = job[dir];
      if (!entry || entry.phase === 'skipped') continue;
      const box = element('article', dir === 'upload' ? 'speed-up' : 'speed-down');
      const row = element('div', 'speed-row');
      row.append(element('strong', '', (dir === 'upload' ? '↑ ' : '↓ ') + name(dir)), element('small', '', name(entry.phase)));
      box.append(row,
        metric(labels.average, fmt(entry.avg_mbps, ' Mbps')),
        metric(labels.peak, fmt(entry.peak_mbps, ' Mbps')),
        metric(labels.minimum, fmt(entry.min_mbps, ' Mbps')),
        metric(labels.transferred, bytes(entry.bytes)),
        metric(labels.duration, fmt(entry.seconds ?? entry.completed_seconds, ' s')),
        job.transport === 'udp'
          ? metric(labels.loss, fmt(entry.packet_loss_percent, '%'))
          : metric(t('Retransmits', 'ارسال مجدد'), fmt(entry.retransmits))
      );
      if (job.transport === 'udp') box.append(metric(labels.jitter, fmt(entry.jitter_ms, ' ms')));
      boxes.push(box);
    }
    $('.speed-transfers').replaceChildren(...boxes);
    const local = t('Local', 'محلی'), peer = t('Peer', 'همتا');
    $('.speed-resources').replaceChildren(
      metric(local + ' CPU', fmt(job.local_cpu_percent, '%')),
      metric(local + ' RAM', fmt(job.local_ram_percent, '%')),
      metric(peer + ' CPU', fmt(job.peer_cpu_percent, '%')),
      metric(peer + ' RAM', fmt(job.peer_ram_percent, '%'))
    );
    const rows = [];
    for (const [dir, samples] of series(job)) {
      for (const sample of samples) {
        const row = element('div', '');
        row.append(...[name(dir), fmt(sample.seconds, ' s'), fmt(sample.current_mbps, ' Mbps'), bytes(sample.bytes)].map(v => element('span', '', v)));
        rows.push(row);
      }
    }
    $('.speed-samples').replaceChildren(...rows);
    draw();
  }

  // Both directions share the same elapsed-time axis, starting at the first
  // measured sample. Never synthesize a zero or interpolate missing samples.
  function series(job) {
    return directions.map(dir => [dir, (job[dir]?.samples || [])
      .filter(s => valid(s.seconds) && s.seconds >= 0 && valid(s.current_mbps) && s.current_mbps >= 0)]);
  }

  const canvas = $('canvas');
  const ctx = canvas.getContext('2d');
  function draw() {
    if (!current || !visible || !canvas.clientWidth) return;
    const streams = series(current);
    const dir = directions.find(k => current[k]?.phase === 'running')
      || ['download', 'upload'].find(k => current[k]?.phase === 'completed');
    const reading = current[dir];
    const running = reading?.phase === 'running';
    const value = running ? reading.current_mbps : reading?.avg_mbps;
    const points = streams.flatMap(([, samples]) => samples);
    const high = Math.max(value || 0, ...points.map(p => p.current_mbps));
    const step = 10 ** Math.floor(Math.log10(high || 1)) / 2;
    const ceiling = Math.ceil((high || 1) / step) * step;
    const meter = $('.speed-meter');
    meter.classList.toggle('speed-up', dir === 'upload');
    meter.classList.toggle('speed-down', dir === 'download');
    meter.querySelector('path:last-child').style.strokeDashoffset = String(100 - (value || 0) / ceiling * 100);
    meter.querySelector('bdi').textContent = fmt(value);
    meter.querySelector('span:last-of-type').textContent = valid(value) ? fmt(ceiling) : missing;
    meter.querySelector('strong').textContent = dir
      ? join([name(dir), running ? t('Current', 'فعلی') : labels.average]) : t('Throughput', 'نرخ انتقال');

    const width = canvas.clientWidth, height = canvas.clientHeight;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    ctx.scale(dpr, dpr);
    ctx.direction = 'ltr';
    const css = getComputedStyle(root);
    const color = key => css.getPropertyValue(key).trim();
    const chartNote = $('.speed-graph output');
    if (!points.length) {
      chartNote.textContent = active(current)
        ? t('Waiting for throughput samples…', 'در انتظار نمونه‌های سرعت…')
        : t('No throughput samples recorded.', 'نمونه‌ای از سرعت ثبت نشده است.');
      return;
    }
    const end = Math.max(1, current.duration || 0, ...points.map(p => p.seconds));
    ctx.font = '11px system-ui, sans-serif';
    const left = Math.ceil(ctx.measureText(fmt(ceiling)).width) + 12, right = width - 10;
    const x = p => left + (right - left) * p.seconds / end;
    const y = p => height - 9 - (height - 18) * p.current_mbps / ceiling;
    for (let line = 0; line <= 4; line++) {
      const val = line * ceiling / 4;
      const at = y({current_mbps: val});
      ctx.fillStyle = color('--border');
      ctx.fillRect(left, at, right - left, 1);
      if (line % 2 === 0) {
        ctx.fillStyle = color('--text-soft');
        ctx.textAlign = 'right';
        ctx.fillText(fmt(val), left - 6, at + 4);
      }
    }
    const readings = [];
    for (const [key, samples] of streams) {
      if (!samples.length) continue;
      ctx.strokeStyle = ctx.fillStyle = color(key === 'upload' ? '--secondary' : '--primary');
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      ctx.beginPath();
      samples.forEach(p => ctx.lineTo(x(p), y(p)));
      ctx.stroke();
      const sample = hoverX == null ? samples.at(-1)
        : samples.reduce((a, b) => Math.abs(x(a) - hoverX) < Math.abs(x(b) - hoverX) ? a : b);
      ctx.beginPath();
      ctx.arc(x(sample), y(sample), 3, 0, 2 * Math.PI);
      ctx.fill();
      if (hoverX != null) readings.push(`${name(key)} ${fmt(sample.current_mbps, ' Mbps')} @ ${fmt(sample.seconds,' s')}`);
    }
    chartNote.textContent = readings.length ? join(readings) :
      `0 – ${fmt(end, ' s')} · ${t('Elapsed per direction', 'زمان سپری شده در هر جهت')}`;
  }

  new ResizeObserver(draw).observe(canvas);
  new MutationObserver(draw).observe(document.body, {attributes: true, attributeFilter: ['class']});
  canvas.addEventListener('pointermove', e => { hoverX = e.offsetX; draw(); });
  canvas.addEventListener('pointerleave', () => { hoverX = null; draw(); });

  async function request(query, body) {
    const api = '/admin/monitors/tunnel-diagnostics';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(body ? api + '/start' : api + '.json?' + new URLSearchParams(query), {
        method: body ? 'POST' : 'GET', body: body ? new URLSearchParams(body) : undefined,
        credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
        headers: {'X-Requested-With': 'fetch', 'X-iMonitor-Request': '1'},
        signal: controller.signal
      });
      if (response.redirected || response.status === 401 || response.status === 403)
        throw new Error(t('Session expired or access denied. Sign in again.', 'نشست پایان یافته یا دسترسی رد شده است. دوباره وارد شوید.'));
      const result = await response.json();
      if (!response.ok) {
        const error = new Error(result.error?.message || result.error || labels.network);
        if (response.status >= 400 && response.status < 500) error.unavailable = true;
        throw error;
      }
      return result;
    } finally {
      clearTimeout(timer);
    }
  }

  function disconnect() {
    generation++;
    unsubscribe?.();
    unsubscribe = null;
  }

  // One subscription per visible job. A delayed HTTP response cannot replace
  // a newer WebSocket frame or revive a completed or previously selected job.
  function watch() {
    disconnect();
    if (!visible || !active(current)) return;
    const jobId = current.job_id;
    const version = generation;
    let polling = false;
    const update = job => {
      if (generation !== version || job.job_id !== jobId) return;
      if (active(job) && (job.elapsed_seconds < current.elapsed_seconds ||
        (current.status === 'cancelling' && job.status === 'running'))) return;
      current = job;
      renderResult(current);
      configure();
      if (!active(job)) {
        disconnect();
        refresh();
      }
    };
    const poll = async () => {
      if (generation !== version || polling) return;
      polling = true;
      const before = current;
      try {
        const job = await request({job_id: jobId});
        if (before === current) update(job);
      } catch (err) {
        if (version !== generation || before !== current) return;
        warn(err.message || labels.network);
        if (err.unavailable) {
          disconnect();
          current = null;
          renderResult(null);
          configure();
          refresh();
        }
      } finally {
        polling = false;
      }
    };
    if (window.iMonitorLive?.subscribe) {
      unsubscribe = window.iMonitorLive.subscribe('speed:' + jobId, update, poll, 1500);
    } else {
      const timer = setInterval(poll, 1500);
      unsubscribe = () => clearInterval(timer);
    }
    poll();
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (posting || active(current) || !peers.has(fields.check_id.value)) return;
    const body = new URLSearchParams(new FormData(form));
    body.set('streams', fields.streams.value);
    posting = true;
    historySequence++;
    warn();
    current = null;
    renderResult(null);
    configure();
    try {
      current = await request(null, body);
      if (!current?.job_id) throw new Error(labels.network);
      renderResult(current);
      watch();
      if (!active(current)) refresh();
    } catch (err) {
      warn(err.message || labels.network);
      refresh();
    } finally {
      posting = false;
      configure();
    }
  });

  $('[data-stop]').addEventListener('click', async () => {
    if (!active(current) || stopping) return;
    const id = current.job_id;
    warn();
    stopping = true;
    configure();
    try {
      const result = await request(null, {action: 'cancel', job_id: id});
      if (current?.job_id !== id || !active(current)) return;
      if (result.job_id === id && result.status) current = result;
      renderResult(current);
      watch();
      if (!active(current)) refresh();
    } catch (err) {
      warn(err.message || labels.network);
    } finally {
      stopping = false;
      configure();
    }
  });

  function download(jobs) {
    if (!jobs.length) return;
    const blob = new Blob([JSON.stringify(jobs, null, 2)], {type: 'application/json'});
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'imonitor-speed-' + Date.now() + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  const selected = () => records.filter(j => compared.has(j.job_id));
  $('[data-export]').addEventListener('click', () => { if (current && !active(current)) download([current]); });
  $('[data-export-many]').addEventListener('click', () => download(selected()));

  function compare() {
    const jobs = selected();
    const container = $('.speed-comparison');
    container.replaceChildren();
    $('[data-export-many]').hidden = !jobs.length;
    for (const input of root.querySelectorAll('.speed-records input')) {
      input.disabled = !input.checked && jobs.length >= 4;
    }
    if (!jobs.length) return;
    const peak = Math.max(0, ...jobs.flatMap(j => directions.map(dir => j[dir]?.avg_mbps || 0)));
    const heading = t('Average throughput', 'میانگین سرعت');
    container.append(element('strong', '', heading + ' · Mbps'));
    if (new Set(jobs.map(j => settings(j) + j.transport)).size > 1) {
      container.append(element('small', '', t('Settings differ across these runs.', 'تنظیمات این تست‌ها متفاوت است.')));
    }
    for (const job of jobs) {
      const item = element('div', 'speed-bars');
      item.append(element('bdi', '', endpoint(job)));
      for (const dir of directions) {
        const value = job[dir]?.avg_mbps;
        if (!valid(value)) continue;
        const row = element('div', dir === 'upload' ? 'speed-up' : 'speed-down');
        const bar = element('span', '');
        bar.style.width = (peak ? value / peak * 100 : 0) + '%';
        row.append(element('small', '', name(dir)), bar, element('bdi', '', fmt(value)));
        item.append(row);
      }
      container.append(item);
    }
  }

  async function remove(job, trigger) {
    if (!window.confirm(t('Permanently delete this result?', 'این نتیجه برای همیشه حذف شود؟') + '\n' + endpoint(job))) return;
    trigger.disabled = true;
    try {
      await request(null, {action: 'delete', job_id: job.job_id});
      compared.delete(job.job_id);
      if (current?.job_id === job.job_id) {
        current = null;
        renderResult(null);
        configure();
      }
      await refresh();
      $('[data-refresh]').focus({preventScroll: true});
    } catch (err) {
      $('.speed-history-message').textContent = err.message || labels.network;
    } finally {
      trigger.disabled = false;
    }
  }

  function renderHistory() {
    const message = $('.speed-history-message');
    const fragment = document.createDocumentFragment();
    message.textContent = records.length
      ? t('Select up to four completed runs to compare.', 'تا چهار تست تکمیل‌شده را برای مقایسه انتخاب کنید.')
      : t('No previous tests. Start a test to measure a connection.', 'هنوز تستی ثبت نشده است. برای اندازه‌گیری اتصال یک تست را شروع کنید.');
    for (const job of records) {
      const row = element('div', 'speed-record');
      const info = element('div', 'speed-record-info');
      info.append(element('bdi', '', endpoint(job)), element('small', '', join([name(job.status), settings(job)])));
      row.append(info);
      for (const dir of directions) {
        const n = job[dir]?.avg_mbps;
        const value = element('bdi', dir === 'upload' ? 'speed-up' : 'speed-down',
          (dir === 'upload' ? '↑ ' : '↓ ') + fmt(n, ' Mbps'));
        value.title = name(dir);
        row.append(value);
      }
      const actions = element('div', 'speed-row');
      if (job.status === 'completed') {
        const box = element('input', '');
        box.type = 'checkbox';
        box.checked = compared.has(job.job_id);
        box.setAttribute('aria-label', join([labels.compare, endpoint(job)]));
        box.addEventListener('change', () => {
          if (box.checked) compared.add(job.job_id);
          else compared.delete(job.job_id);
          compare();
        });
        const label = element('label', '');
        label.append(box, labels.compare);
        actions.append(label);
      }
      const view = button(t('View', 'مشاهده'), () => {
        if (active(current) || posting) return;
        current = job;
        renderResult(current);
        configure();
        watch();
        $('.speed-result').scrollIntoView({block: 'nearest'});
        if (!active(current)) $('[data-export]').focus({preventScroll: true});
      });
      view.dataset.view = '';
      actions.append(view);
      if (!active(job)) {
        const del = button(t('Delete', 'حذف'), () => remove(job, del), 'ghost--danger');
        actions.append(del);
      }
      row.append(actions);
      fragment.append(row);
    }
    $('.speed-records').replaceChildren(fragment);
    compare();
    configure();
  }

  async function refresh() {
    if (!visible) return;
    const sequence = ++historySequence;
    const message = $('.speed-history-message');
    message.textContent = t('Loading results…', 'در حال دریافت نتایج…');
    try {
      const result = await request({history: 1});
      if (!visible || sequence !== historySequence) return;
      if (!Array.isArray(result.items)) throw new Error(labels.network);
      records = result.items.sort((a, b) => b.started_at_unix - a.started_at_unix);
      for (const id of compared) if (!records.some(j => j.job_id === id)) compared.delete(id);
      renderHistory();
      const running = records.find(j => active(j) && j.check_id === fields.check_id.value);
      if (!current && !posting && running) {
        current = running;
        renderResult(current);
        configure();
        watch();
      }
    } catch (err) {
      if (sequence === historySequence) message.textContent = err.message || labels.network;
    }
  }

  $('[data-refresh]').addEventListener('click', refresh);
  modal.addEventListener('speed:open', e => {
    visible = true;
    warn();
    if (!active(current) && !posting) {
      current = null;
      updatePeers();
      if (e.detail) fields.check_id.value = e.detail;
      if (e.detail && !peers.has(e.detail)) warn(t('This connection is disabled. Enable it to run a test.', 'این اتصال غیرفعال است. برای اجرای تست آن را فعال کنید.'));
    }
    configure();
    renderResult(current);
    watch();
    refresh();
    modal.querySelector('.dialog-card').scrollTop = 0;
  });

  modal.addEventListener('speed:close', () => {
    visible = false;
    disconnect();
    historySequence++;
    if (location.hash === '#speed') window.history.replaceState(null, '', location.pathname + location.search);
  });
  const openFromNav = () => {
    if (location.hash === '#speed') document.querySelector('[data-open-tunnel-diagnostics="all"]')?.click();
  };
  window.addEventListener('hashchange', openFromNav);
  openFromNav();
})();

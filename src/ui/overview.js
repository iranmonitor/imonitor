/* Network overview. The server-rendered summary stays available if the API cannot load. */
(() => {
  'use strict';
  const grid = document.querySelector('[data-workspace-section="overview"] .page-grid--admin');
  if (!grid) return;

  const fa = document.documentElement.lang === 'fa';
  const t = (en, persian) => fa ? persian : en;
  const locale = fa ? 'fa-IR' : 'en';
  const url = path => '/admin/' + path + '?lang=' + (fa ? 'fa' : 'en');
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
  const finite = Number.isFinite;
  const now = () => Math.floor(Date.now() / 1000);
  const number = (n, digits = 1) => finite(n) ? n.toLocaleString(locale, {maximumFractionDigits: digits}) : '—';
  const unit = (n, u, digits) => finite(n) ? number(n, digits) + u : '—';
  const percent = n => unit(n, '%');
  const ms = n => unit(n, ' ms');
  const bytes = (n, bits = false) => {
    if (!finite(n) || n < 0) return '—';
    const base = bits ? 1000 : 1024;
    const value = n * (bits ? 8 : 1);
    const i = Math.min(5, Math.max(0, Math.floor(Math.log(value || 1) / Math.log(base))));
    return number(value / base ** i) + ' ' +
      (bits ? ['b', 'Kb', 'Mb', 'Gb', 'Tb', 'Pb'][i] + 'ps' : ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'][i]);
  };
  const rate = n => bytes(n, true);
  const total = (a, b) => finite(a) && finite(b) ? a + b : null;
  const stamp = (n, full = true) => finite(n) && n > 0
    ? new Date(n * 1000).toLocaleString(locale, {dateStyle: full ? 'medium' : undefined, timeStyle: 'medium'}) : '—';
  const localTime = n => {
    const d = new Date(n * 1000);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  const states = {
    up: t('Online', 'آنلاین'), down: t('Offline', 'آفلاین'), degraded: t('Degraded', 'ناپایدار'),
    unverified: t('Unverified', 'تأیید نشده'), disabled: t('Disabled', 'غیرفعال'), pending: t('Pending', 'در انتظار')
  };
  const stateOf = s => Object.hasOwn(states, s) ? s : 'unverified';
  const agentLabels = {
    online: t('Online', 'آنلاین'), unverified: t('Unverified', 'تأیید نشده'),
    stale: t('Stale sample', 'داده قدیمی'), unauthorized: t('Access denied', 'دسترسی رد شد'),
    invalid_config: t('Check pairing', 'بررسی اتصال عامل'), invalid_response: t('Invalid sample', 'داده نامعتبر'),
    unavailable: t('Unavailable', 'خارج از دسترس')
  };
  const agentLabel = server => Object.hasOwn(agentLabels, server.agent_status)
    ? agentLabels[server.agent_status] : agentLabels.unverified;
  const badge = s => '<span class="ov-status ov-' + stateOf(s) + '">' + states[stateOf(s)] + '</span>';
  const icons = {
    server:'M4 4h16v6H4zM4 14h16v6H4zM7 7h2m-2 10h2',
    tunnels:'M3 7h5v10H3zM16 7h5v10h-5zM8 12h8m-5-3 3 3-3 3',
    traffic:'M3 12h4l3-8 4 16 3-8h4',
    alerts:'M5 17h14l-2-3V9a5 5 0 0 0-10 0v5ZM10 20h4',
    refresh:'M20 5v5h-5M4 19v-5h5M20 10a8 8 0 0 0-15-2M4 14a8 8 0 0 0 15 2',
    plus:'M12 5v14M5 12h14', close:'M6 6l12 12M18 6 6 18', next:'M9 6l6 6-6 6'
  };
  const icon = key => '<svg class="ov-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' + icons[key] + '"/></svg>';
  const action = (key, label, id = '', classes = '') => '<button type="button" class="ghost ' + classes +
    '" data-ov="' + key + '" data-id="' + esc(id) + '">' + label + '</button>';
  const empty = label => '<p class="ov-empty">' + label + '</p>';
  const stat = (label, value) => '<div><dt>' + label + '</dt><dd dir="auto">' + value + '</dd></div>';
  const title = (label, options = '') => '<header class="ov-row"><h3>' + label + '</h3>' + options + '</header>';
  const card = (label, body, options = '', id = '') => '<section class="card section-card ov-card"' +
    (id ? ' id="' + id + '"' : '') + '>' + title(label, options) + body + '</section>';
  const load = '<div class="ov-loading" role="status">' + t('Loading…', 'در حال بارگذاری…') + '</div>';
  const link = (path, label) => '<a class="ghost" href="' + url(path) + '">' + label + '</a>';
  const monitorLink = link('monitors', icon('plus') + t('Add monitor', 'افزودن مانیتور'));
  const tunnelLink = link('tunnels', icon('plus') + t('Create tunnel', 'ساخت تونل'));
  const timeRanges = [
    [300, t('Last 5 minutes', '۵ دقیقه اخیر')], [900, t('Last 15 minutes', '۱۵ دقیقه اخیر')],
    [3600, t('Last hour', 'ساعت اخیر')], [21600, t('Last 6 hours', '۶ ساعت اخیر')],
    [86400, t('Last 24 hours', '۲۴ ساعت اخیر')], [604800, t('Last 7 days', '۷ روز اخیر')],
    [2592000, t('Last 30 days', '۳۰ روز اخیر')], [0, t('Custom range', 'بازه دلخواه')]
  ];
  const plots = {
    traffic: [t('Traffic', 'ترافیک'), rate, [['rx_bps', t('Inbound', 'ورودی')], ['tx_bps', t('Outbound', 'خروجی')]]],
    resources: [t('Resources', 'منابع'), percent, [['cpu_percent', 'CPU'], ['ram_percent', 'RAM'], ['disk_percent', t('Disk', 'دیسک')]]],
    uptime: [t('Availability', 'دسترسی'), percent, [['availability_percent', t('Checks up', 'بررسی موفق')]]]
  };
  const root = document.createElement('div');
  root.className = 'ov';
  const $ = selector => root.querySelector(selector);
  let live, chartType = 'traffic', samples = [], selected, lastRange, page = 0, edgePage = 0;
  let liveFlight, historyFlight, inspectorVersion = 0;
  const maxSpan = 2592000;
  const pageSize = 8;
  const replace = (node, html) => {
    // Restore focus when live data reorders a clickable list.
    const active = node.contains(document.activeElement) && document.activeElement.closest('[data-ov]');
    if (node.dataset.rendered && node.innerHTML === html) return;
    node.innerHTML = html;
    node.dataset.rendered = '1';
    if (active) Array.from(node.querySelectorAll('[data-ov]'))
      .find(b => b.dataset.ov === active.dataset.ov && b.dataset.id === active.dataset.id)?.focus({preventScroll:true});
  };

  const request = async (path, method = 'GET', body, key) => {
    const headers = {Accept:'application/json', 'X-iMonitor-Request':'1'};
    if (body) headers['Content-Type'] = 'application/json';
    if (key) headers['Idempotency-Key'] = key;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    try {
      const response = await fetch('/api/v1/' + path, {
        method, headers, credentials:'same-origin', redirect:'error', cache:'no-store',
        signal:controller.signal, body:body && JSON.stringify(body)
      });
      const json = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(json.error?.message || t('Request failed', 'خطای درخواست') + ' (' + response.status + ')');
      return json.data;
    } catch (error) {
      if (error.name === 'AbortError' || error.name === 'TypeError') {
        throw new Error(t('Cannot reach the node. Check your connection and sign-in.', 'ارتباط با سرور برقرار نشد. اتصال و ورود خود را بررسی کنید.'));
      }
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  };
  const metric = (key, label, target) => '<a class="card ov-metric" href="#' + target + '"><span>' +
    icon(key) + label + '</span><strong id="ov-' + key + '">—</strong><small id="ov-' + key + '-note"></small></a>';
  const search = (id, label) => '<input type="search" id="' + id + '" aria-label="' + label + '" placeholder="' + label + '">';
  const select = (id, label, options) => '<select id="' + id + '" aria-label="' + label + '">' + options.map(([value, text]) =>
    '<option value="' + value + '">' + text + '</option>').join('') + '</select>';
  const range = select('ov-range', t('Chart time range', 'بازه نمودار'), timeRanges);
  const plotTabs = '<div class="ov-choices">' + Object.entries(plots).map(([k, [text]]) =>
    action('plot', text, k, 'ov-flat')).join('') + '</div>';
  const tools = '<div class="ov-tools">' + range + '</div>';
  const customForm = '<form id="ov-dates" class="ov-tools" hidden>' +
    '<label>' + t('From', 'از') + '<input type="datetime-local" name="start" required></label>' +
    '<label>' + t('To', 'تا') + '<input type="datetime-local" name="end" required></label>' +
    '<button type="submit">' + t('Apply', 'اعمال') + '</button></form>';
  const chart = customForm + plotTabs + '<div id="ov-chart">' + load + '</div>';
  const byStatus = [['', t('All states', 'همه وضعیت‌ها')], ...Object.entries(states)];
  const conditions = '<div class="ov-tools">' + search('ov-search', t('Find server', 'جستجوی سرور')) +
    select('ov-filter', t('Server state', 'وضعیت سرور'), byStatus) +
    select('ov-sort', t('Sort servers', 'ترتیب سرورها'), [['name', t('By name', 'نام')], ['status', t('By state', 'وضعیت')], ['latency_ms', t('By latency', 'تأخیر')]]) + '</div>';
  root.innerHTML = '<div id="ov-error" role="alert" hidden></div><div class="ov-row ov-toolbar"><span id="ov-clock"></span>' +
    '<div class="ov-tools">' + action('refresh', icon('refresh') + t('Refresh', 'به‌روز کردن')) + monitorLink + tunnelLink + '</div></div>' +
    '<div class="ov-stats">' + metric('server', t('Servers', 'سرورها'), 'servers') + metric('tunnels', t('Tunnels', 'تونل‌ها'), 'topology') +
    metric('traffic', t('Combined throughput', 'نرخ کل'), 'ov-history') + metric('alerts', t('Active alerts', 'هشدارهای فعال'), 'alerts') + '</div>' +
    '<div class="ov-grid">' +
    card(t('Performance', 'عملکرد'), chart, tools, 'ov-history') +
    card(t('Current utilization', 'مصرف فعلی'), '<div id="ov-resources">' + load + '</div>', link('server-health', t('Host details', 'جزئیات میزبان'))) + '</div>' +
    '<div class="ov-grid">' +
    card(t('Network topology', 'توپولوژی شبکه'), '<div id="ov-tree">' + load + '</div>', search('ov-edge-search', t('Find tunnel', 'جستجوی تونل')), 'topology') +
    card(t('Top tunnels', 'پرمصرف‌ترین تونل‌ها'), '<div id="ov-rank">' + load + '</div>') + '</div>' +
    card(t('Servers', 'سرورها'), conditions + '<div id="ov-servers">' + load + '</div>', action('add', icon('plus') + t('Register server', 'ثبت سرور')), 'servers') +
    '<div class="ov-grid ov-pair">' +
    card(t('Active alerts', 'هشدارهای فعال'), '<div id="ov-alert-feed" class="ov-feed">' + load + '</div>',
      link('notifications', t('Notification settings', 'تنظیم هشدارها')), 'alerts') +
    card(t('Recent incidents', 'رخدادهای اخیر'), '<div id="ov-incidents" class="ov-feed">' + load + '</div>', '<small id="ov-period"></small>') +
    '</div><dialog class="ov-dialog" aria-labelledby="ov-title"></dialog>';
  const dialog = $('.ov-dialog');
  const dates = $('#ov-dates');
  $('#ov-range').value = '3600';
  grid.prepend(root);

  function drawResources() {
    if (!live) return;
    const {system, network, checks} = live;
    $('#ov-traffic').textContent = rate(total(system?.rx_bps, system?.tx_bps));
    const traffic = $('#ov-traffic-note');
    traffic.textContent = t('Interface totals', 'مجموع رابط‌ها') + ' · ' + bytes(total(network?.rx_bytes, network?.tx_bytes));
    traffic.title = t('Includes tunnel and outer interfaces. Values reset with their interfaces.',
      'شامل رابط‌های تونل و بیرونی است. شمارنده‌ها با راه‌اندازی مجدد رابط از نو شروع می‌شوند.');
    $('#ov-clock').textContent = system ? t('Last sample', 'آخرین نمونه') + ' · ' + stamp(system.observed_at_unix, false) : t('Waiting for a host sample', 'در انتظار نمونه میزبان');
    const meter = (label, n) => '<div class="ov-meter"><span>' + label + '</span><progress max="100" value="' +
      (finite(n) ? Math.min(100, Math.max(0, n)) : 0) + '" aria-label="' + label + '"' + (finite(n) ? '' : ' hidden') + '></progress><b>' + percent(n) + '</b></div>';
    const avg = field => {
      const values = checks.filter(c => c.enabled && finite(c[field])).map(c => c[field]);
      return values.length ? values.reduce((a, b) => a + b, 0) / values.length : null;
    };
    const health = '<dl class="ov-facts">' + stat(t('Inbound', 'ورودی'), rate(system?.rx_bps)) +
      stat(t('Outbound', 'خروجی'), rate(system?.tx_bps)) + stat(t('Mean check latency', 'میانگین تأخیر'), ms(avg('latency_ms'))) +
      stat(t('Mean packet loss', 'میانگین اتلاف بسته'), percent(avg('packet_loss_percent'))) + '</dl>';
    $('#ov-resources').innerHTML = (system ? meter('CPU', system.cpu_percent) + meter('RAM', system.ram_percent) +
      meter(t('Disk', 'دیسک'), system.disk_percent) : empty(t('No host readings yet.', 'داده میزبان هنوز موجود نیست.'))) + health;
  }

  function drawLive() {
    const {servers, checks, alerts} = live;
    const set = (key, rows, parts) => {
      $('#ov-' + key).textContent = number(rows.length);
      $('#ov-' + key + '-note').innerHTML = parts.map(([s, name]) => '<span class="ov-' + s + '">' +
        number(rows.filter(row => row.status === s).length) + ' ' + name + '</span>').join(' · ');
    };
    set('server', servers, [['up',t('online','آنلاین')],['down',t('offline','آفلاین')]]);
    set('tunnels', checks.filter(c => c.kind === 'tunnel'), [['up',t('up','سالم')],['degraded',t('degraded','ناپایدار')],['down',t('failed','قطع')]]);
    set('alerts', alerts, [['down',t('offline','آفلاین')],['degraded',t('degraded','ناپایدار')]]);
    drawResources();
    drawServers();
    drawTopology();
    replace($('#ov-alert-feed'), alerts.length ? alerts.map(a => {
      const labels = (a.affected || []).map(id => checks.find(c => c.id === id)?.label || id);
      const affected = labels.length > 1 ? '<small>' + esc(labels.join(' · ')) + '</small>' : '';
      return '<div class="ov-notice">' + badge(a.status) + '<div><b>' + esc(a.label) + '</b>' +
        '<small>' + esc(a.reason) + '</small>' + affected + '</div><small>' + stamp(a.observed_at_unix) + '</small></div>';
    }).join('') : empty(t('No active alerts.', 'هشدار فعالی وجود ندارد.')));
  }


  function pager(kind, pageIndex, count) {
    if (count <= pageSize) return '';
    return '<div class="ov-pager">' +
      (pageIndex > 0 ? action(kind, t('Previous', 'قبلی'), pageIndex - 1) : '') +
      '<span>' + number(pageIndex * pageSize + 1) + '–' + number(Math.min(count, (pageIndex + 1) * pageSize)) + ' / ' + number(count) + '</span>' +
      (count > (pageIndex + 1) * pageSize ? action(kind, t('Next', 'بعدی'), pageIndex + 1) : '') + '</div>';
  }

  function drawServers() {
    if (!live) return;
    const query = $('#ov-search').value.trim().toLowerCase();
    const status = $('#ov-filter').value;
    const sort = $('#ov-sort').value;
    const rows = live.servers.filter(item =>
      (!status || item.status === status) && [item.name, item.address, item.location].join(' ').toLowerCase().includes(query));
    rows.sort((a, b) => sort === 'latency_ms' ? (a[sort] ?? Infinity) - (b[sort] ?? Infinity) : String(a[sort]).localeCompare(String(b[sort]), locale));
    page = Math.min(page, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
    const html = rows.slice(page * pageSize, (page + 1) * pageSize).map(item => {
      const node = '<span>' + icon('server') + '<span><b dir="auto">' + esc(item.name) + '</b><small>' +
        (item.id === 'local' ? t('This host', 'این میزبان') : '<bdi>' + esc(item.address || '—') + '</bdi>') + '</small></span></span>';
      const agent = item.id === 'local' ? '' : '<small>' + t('Agent', 'عامل') + ' · ' + agentLabel(item) + '</small>';
      const summary = '<span>' + esc(item.location || '—') + '</span><span>' + badge(item.status) + agent + '</span>' +
        '<span dir="ltr">' + ms(item.latency_ms) + '</span><small>' + stamp(item.observed_at_unix) + '</small>';
      return action('server', node + summary + icon('next'), item.id, 'ov-server ov-flat');
    }).join('');
    const head = [t('Name', 'نام'), t('Location', 'مکان'), t('Health', 'سلامت'), t('Latency', 'تأخیر'), t('Observed', 'آخرین بررسی')];
    const list = '<div class="ov-server ov-head">' + head.map(n => '<span>' + n + '</span>').join('') + '</div>' + html + pager('page', page, rows.length);
    replace($('#ov-servers'), rows.length ? list : empty(t('No matching servers.', 'سروری با این مشخصات پیدا نشد.')));
  }

  function drawTopology() {
    if (!live) return;
    const local = live.servers.find(s => s.id === 'local');
    const tunnels = live.checks.filter(c => c.kind === 'tunnel');
    const query = $('#ov-edge-search').value.trim().toLowerCase();
    const links = tunnels.filter(c => [c.label, c.outer_remote, c.protocol, c.interface].join(' ').toLowerCase().includes(query));
    edgePage = Math.min(edgePage, Math.max(0, Math.ceil(links.length / pageSize) - 1));
    const branch = links.slice(edgePage * pageSize, (edgePage + 1) * pageSize).map(c => {
      const peer = live.servers.find(s => s.address && s.address === c.outer_remote);
      const detail = '<span><b dir="auto">' + esc(c.label) + '</b><small>' + esc(c.protocol) + ' · ' +
        rate(total(c.rx_bps, c.tx_bps)) + '</small></span>';
      const target = '<span class="ov-endpoint">' + icon('server') + '<bdi>' +
        esc(peer?.name || c.outer_remote || t('Peer unverified', 'همتای تأیید نشده')) + '</bdi></span>';
      return '<div class="ov-edge ov-' + stateOf(c.status) + '">' + action('check', detail + badge(c.status), c.id, 'ov-path') +
        (peer ? action('server', target, peer.id, 'ov-flat') : target) + '</div>';
    }).join('');
    const start = local ? action('server', icon('server') + esc(local.name) + badge(local.status), 'local', 'ov-origin') : '';
    replace($('#ov-tree'), links.length ? start + '<div class="ov-edges">' + branch + '</div>' + pager('edge', edgePage, links.length) :
      empty(tunnels.length ? t('No matching tunnels.', 'تونلی پیدا نشد.') : t('Add a tunnel to map its endpoints.', 'برای دیدن ارتباط‌ها یک تونل بسازید.') + '<br>' + tunnelLink));

    // Rank comparable interval rates first. A separate counter view avoids treating
    // long-lived interfaces with high totals as the busiest interfaces right now.
    const ranked = (rx, tx) => tunnels.filter(c => c.enabled).map(c => ({c, value:total(c[rx], c[tx])}))
      .filter(item => finite(item.value)).sort((a, b) => b.value - a.value).slice(0, 5);
    const rates = ranked('rx_bps', 'tx_bps');
    const leaders = rates.length ? rates : ranked('rx_bytes', 'tx_bytes');
    const label = rates.length ? t('Combined rates · measured intervals', 'نرخ ترکیبی در بازه اندازه‌گیری') :
      t('Interface totals · awaiting rate samples', 'مجموع رابط‌ها · در انتظار نمونه‌های نرخ');
    const ranks = leaders.map(({c, value}) => action('check',
      '<span><b dir="auto">' + esc(c.label) + '</b><bdi>' + (rates.length ? rate(value) : bytes(value)) +
      '</bdi></span><progress max="' + (leaders[0].value || 1) + '" value="' + value + '" aria-label="' + esc(c.label) + '"></progress>',
      c.id, 'ov-flat ov-rank')).join('');
    replace($('#ov-rank'), ranks ? '<small>' + label + '</small>' + ranks :
      empty(t('No tunnel counters reported yet.', 'شمارنده‌ای برای تونل‌ها موجود نیست.')));
  }

  function drawIncidents(data) {
    $('#ov-incidents').innerHTML = data.items.length ? data.items.map(i => '<div class="ov-notice">' +
      badge(i.status) + '<b dir="auto">' + esc(i.label) + '</b><small>' + stamp(i.started_at_unix) +
      ' – ' + (i.ended_at_unix ? stamp(i.ended_at_unix) : t('Not resolved in range', 'بدون رفع در بازه')) + '</small></div>').join('') :
      empty(t('No incidents recorded in this range.', 'در این بازه رخدادی ثبت نشد.'));
  }

  function drawChart() {
    const chart = $('#ov-chart');
    const [name, format, series] = plots[chartType];
    root.querySelectorAll('[data-ov="plot"]').forEach(b => b.setAttribute('aria-pressed', String(chartType === b.dataset.id)));
    if (!lastRange) return;
    const {from, to} = lastRange;
    const values = samples.flatMap(sample => series.map(([field]) => sample[field])).filter(finite);
    if (!values.length) {
      chart.innerHTML = empty(t('No readings recorded for this range. Choose a longer interval.', 'در این بازه داده‌ای نیست. بازه طولانی‌تری انتخاب کنید.'));
      return;
    }
    const scale = chartType === 'traffic' ? Math.max(1, ...values) : 100;
    const x = s => 1000 * (s.observed_at_unix - from) / (to - from);
    const y = n => 160 * (1 - Math.min(1, Math.max(0, n / scale)));
    const gap = Math.max(1, lastRange.bucketSeconds || (to - from) / 120);
    // Missing buckets stay blank. A lone reading gets a marker rather than an invented flat line.
    const strokes = series.map(([field], index) => {
      let points = [];
      const parts = [];
      const finish = () => {
        if (points.length === 1) parts.push('<path d="M' + points[0] + 'v.1" stroke-width="5"/>');
        if (points.length > 1) parts.push('<polyline points="' + points.join(' ') + '"/>');
        points = [];
      };
      samples.forEach((s, i) => {
        if (!finite(s[field]) || (i && s.observed_at_unix - samples[i - 1].observed_at_unix > gap * 2)) finish();
        if (finite(s[field])) points.push(x(s).toFixed(2) + ',' + y(s[field]).toFixed(2));
      });
      finish();
      return '<g class="ov-line-' + index + '">' + parts.join('') + '</g>';
    }).join('');
    const axisTime = n => new Date(n * 1000).toLocaleString(locale,
      to - from < 86400 ? {hour:'2-digit',minute:'2-digit',hourCycle:'h23'} : {month:'short',day:'numeric'});
    const labels = [0, .5, 1].map(f => '<span>' + axisTime(from + (to - from) * f) + '</span>').join('');
    const legend = series.map(([key, label], i) => '<span class="ov-line-' + i + '">' + label + ' <bdi id="ov-value-' + key + '"></bdi></span>').join('');
    const ticks = [1,.5,0].map(f => '<span dir="ltr">' + format(scale * f) + '</span>').join('');
    const subtitle = chartType === 'uptime' ? t('Share of checks up per sample', 'سهم بررسی‌های موفق از هر نمونه') :
      t('Local host · interval averages', 'میزبان محلی · میانگین‌های بازه');
    const focused = chart.contains(document.activeElement);
    chart.innerHTML = '<div class="ov-legend">' + legend + '</div><div class="ov-graph" dir="ltr"><div class="ov-y">' + ticks +
      '</div><div class="ov-plot"><svg viewBox="0 0 1000 160" preserveAspectRatio="none" aria-hidden="true">' + strokes +
      '</svg><div class="ov-cross"></div><input id="ov-cursor" type="range" aria-label="' + name + '" min="0" max="' +
      (samples.length - 1) + '" step="1"></div><div class="ov-x">' + labels +
      '</div></div><div class="ov-row"><small>' + subtitle + '</small><small id="ov-at"></small></div>';
    const cursor = $('#ov-cursor');
    const show = i => {
      const s = samples[i];
      if (!s) return;
      cursor.value = i;
      $('#ov-at').textContent = stamp(s.observed_at_unix);
      $('.ov-cross').style.left = x(s) / 10 + '%';
      const names = series.map(([key, label]) => {
        const value = format(s[key]);
        $('#ov-value-' + key).textContent = value;
        return label + ' ' + value;
      });
      cursor.setAttribute('aria-valuetext', stamp(s.observed_at_unix) + ' ' + names.join(', '));
    };
    const at = event => {
      const box = cursor.getBoundingClientRect();
      const target = from + (event.clientX - box.left) / box.width * (to - from);
      let closest = 0;
      for (let i = 1; i < samples.length; i++) {
        if (Math.abs(samples[i].observed_at_unix - target) < Math.abs(samples[closest].observed_at_unix - target)) closest = i;
      }
      selected = samples[closest].observed_at_unix;
      show(closest);
    };
    cursor.addEventListener('input', () => {
      selected = samples[Number(cursor.value)]?.observed_at_unix;
      show(Number(cursor.value));
    });
    cursor.addEventListener('pointermove', at);
    cursor.addEventListener('pointerdown', e => { e.preventDefault(); cursor.focus({preventScroll:true}); at(e); });
    let index = samples.findIndex(s => s.observed_at_unix === selected);
    if (index < 0) index = samples.findLastIndex(s => series.some(([key]) => finite(s[key])));
    show(index);
    if (focused) cursor.focus({preventScroll:true});
  }

  function errorBlock(reason, retryKey) {
    return '<div class="ov-error">' + esc(reason.message) + ' ' + action(retryKey, t('Try again', 'تلاش دوباره')) + '</div>';
  }
  async function getHistory(force = false) {
    if (historyFlight && !force) return;
    const seconds = Number($('#ov-range').value);
    const to = seconds ? now() : Math.floor(new Date(dates.elements.end.value).getTime() / 1000);
    const from = seconds ? to - seconds : Math.floor(new Date(dates.elements.start.value).getTime() / 1000);
    if (!finite(from) || !finite(to) || from >= to || to > now() || to - from > maxSpan) {
      dates.elements.end.setCustomValidity(t('Choose a past range up to 30 days long.', 'بازه‌ای در گذشته با طول حداکثر ۳۰ روز انتخاب کنید.'));
      dates.reportValidity();
      return;
    }
    const job = Symbol();
    historyFlight = job;
    const query = '?from_unix=' + from + '&to_unix=' + to;
    if (force || !lastRange) {
      selected = null;
      samples = [];
      lastRange = null;
      $('#ov-chart').innerHTML = $('#ov-incidents').innerHTML = load;
    }
    $('#ov-period').textContent = seconds ? $('#ov-range').selectedOptions[0].text : stamp(from) + ' – ' + stamp(to);
    const fetchRange = async (path, target, render) => {
      try {
        const data = await request(path);
        if (historyFlight === job) render(data);
      } catch (error) {
        if (historyFlight === job) $(target).innerHTML = errorBlock(error, 'history');
      }
    };
    await Promise.all([
      fetchRange('metrics/history' + query + '&points=120', '#ov-chart', data => {
        samples = data.points.filter(s => s.observed_at_unix >= from && s.observed_at_unix <= to)
          .sort((a, b) => a.observed_at_unix - b.observed_at_unix);
        lastRange = {from, to, bucketSeconds:data.bucket_secs};
        drawChart();
      }),
      fetchRange('incidents' + query + '&limit=25', '#ov-incidents', drawIncidents)
    ]);
    if (job === historyFlight) historyFlight = null;
  }


  function inspect(label, body, controls = '') {
    inspectorVersion++;
    dialog.innerHTML = '<header class="ov-row"><h3 id="ov-title" dir="auto">' + esc(label) + '</h3>' +
      action('close', icon('close') + t('Close', 'بستن')) + '</header>' + body +
      '<p id="ov-message" role="status"></p><div class="ov-tools">' + controls + '</div>';
    if (!dialog.open) dialog.showModal();
    (dialog.querySelector('input') || dialog.querySelector('button')).focus();
  }

  function inspectCheck(c) {
    const protocol = stat(t('Protocol', 'پروتکل'), esc(c.protocol)) + stat(t('Interface', 'رابط'), esc(c.interface || '—'));
    const path = stat(t('Local address', 'آدرس محلی'), esc(c.local_outer || '—')) + stat(t('Peer address', 'آدرس همتا'), esc(c.outer_remote || '—'));
    const traffic = stat(t('Received', 'دریافت'), bytes(c.rx_bytes)) + stat(t('Sent', 'ارسال'), bytes(c.tx_bytes)) +
      stat(t('Inbound', 'ورودی'), rate(c.rx_bps)) + stat(t('Outbound', 'خروجی'), rate(c.tx_bps));
    const esp = c.esp_watchdog_status ?
      stat(t('Local XFRM', 'وضعیت محلی XFRM'), esc(c.esp_local_status || '—')) +
      stat(t('Protected peer', 'همتای محافظت شده'), esc(c.esp_peer_status || '—')) +
      stat(t('Watchdog', 'نگهبان'), esc(c.esp_watchdog_status)) +
      stat(t('Failed repairs', 'ترمیم ناموفق'), number(c.esp_failed_repairs)) +
      stat(t('Last actions', 'آخرین اقدامات'), esc(c.esp_repairs?.join(', ') || '—')) +
      stat(t('Retry after sample', 'زمان تلاش بعد از نمونه'), unit(c.esp_watchdog_retry_secs, ' s')) : '';
    inspect(c.label, '<dl class="ov-facts">' + stat(t('Health', 'سلامت'), badge(c.status)) +
      stat(t('Observed', 'آخرین بررسی'), stamp(c.observed_at_unix)) + protocol + path + traffic + esp + '</dl>' +
      '<small>' + esc(c.esp_watchdog_reason) + '</small>', link('tunnels', t('Manage tunnels', 'مدیریت تونل‌ها')));
  }

  function serverDetails(s) {
    const local = s.id === 'local';
    const freshness = stat(t('Health', 'سلامت'), badge(s.status)) + stat(t('Agent', 'عامل'), agentLabel(s)) +
      stat(t('Observed', 'زمان بررسی'), stamp(s.observed_at_unix)) + stat(t('Latency', 'تأخیر'), ms(s.latency_ms));
    const configuration = local ? '' :
      stat(t('Address', 'آدرس'), esc(s.address)) + stat(t('Location', 'مکان'), esc(s.location || '—')) +
      stat(t('Monitor', 'مانیتور'), esc(s.monitor_id || '—')) + stat(t('Port', 'پورت'), esc(s.port || '—'));
    const system = local ? live.system : s.agent_status === 'online' ? s.system : null;
    const resources = system ? stat(t('Agent sample', 'نمونه عامل'), stamp(system.observed_at_unix)) +
      stat('CPU', percent(system.cpu_percent)) + stat('RAM', percent(system.ram_percent)) +
      stat(t('Disk', 'دیسک'), percent(system.disk_percent)) + stat(t('Inbound', 'ورودی'), rate(system.rx_bps)) +
      stat(t('Outbound', 'خروجی'), rate(system.tx_bps)) +
      (local ? stat(t('Swap', 'حافظه مجازی'), percent(system.swap_percent)) : '') : '';
    const info = local || system ? '' : '<small>' + t('Health comes from the saved monitor. For remote readings, check the agent pairing, TLS certificate and token on the host.',
      'سلامت از مانیتور ذخیره‌شده است. برای آمار راه دور، اتصال عامل، گواهی TLS و توکن را روی میزبان بررسی کنید.') + '</small>';
    return '<dl class="ov-facts">' + freshness + configuration + resources + '</dl>' + info;
  }

  function inspectServer(s) {
    const local = s.id === 'local';
    const controls = local ? link('server-health', t('Host details', 'جزئیات میزبان')) :
      action('probe', t('Test connectivity', 'آزمایش اتصال'), s.id) + action('edit', t('Edit', 'ویرایش'), s.id) +
      action('remove', t('Remove', 'حذف'), s.id, 'ghost--danger');
    inspect(s.name, '<div id="ov-server-details" data-id="' + esc(s.id) + '">' + serverDetails(s) + '</div>', controls);
  }

  function editServer(server) {
    const used = new Set(live.servers.filter(s => s.id !== server?.id).map(s => s.monitor_id));
    const choices = live.checks.filter(c => c.enabled && c.address && ['icmp','tcp'].includes(c.kind) && !used.has(c.id));
    const heading = server ? t('Edit registration', 'ویرایش سرور') : t('Register server', 'ثبت سرور');
    if (!choices.length) {
      inspect(heading, empty(t('Add or enable an unused ICMP or TCP monitor targeting the peer’s IP address.',
        'یک مانیتور آزاد ICMP یا TCP با نشانی IP همتا بسازید یا فعال کنید.')), monitorLink);
      return;
    }
    // A renamed or retargeted monitor must never silently reassign a server.
    const options = choices.map(c => '<option value="' + esc(c.id) + '">' + esc(c.label) + ' · ' +
      esc(c.kind.toUpperCase()) + ' · ' + esc(c.address) + (c.port ? ' / ' + esc(c.port) : '') + '</option>').join('');
    const choose = server ? t('Keep the current binding', 'حفظ اتصال فعلی') : t('Choose an enabled monitor', 'انتخاب مانیتور فعال');
    const save = server ? t('Save changes', 'ذخیره تغییرات') : t('Register', 'ثبت');
    const current = server ? '<small>' + t('Currently bound to', 'اتصال فعلی به') + ' ' + esc(server.monitor_id) + ' · ' + esc(server.address) + '</small>' : '';
    inspect(heading, '<form id="ov-enroll"><label>' + t('Name', 'نام') + '<input name="name" value="' + esc(server?.name) +
      '" required maxlength="100" autocomplete="off"></label><label>' + t('Location (optional)', 'مکان (اختیاری)') +
      '<input name="location" maxlength="100" value="' + esc(server?.location) + '"></label>' + current +
      '<label>' + t('Health monitor', 'مانیتور سلامت') + '<select name="monitor_id"' + (server ? '' : ' required') +
      '><option value="">' + choose + '</option>' + options + '</select></label>' +
      '<small>' + t('The selected IP and port will be pinned to this registration. This does not install a remote agent.',
        'نشانی و پورت انتخابی برای این سرور ثبت می‌شود. عامل روی سرور راه دور نصب نمی‌شود.') +
      '</small><button type="submit">' + save + '</button></form>');
    const form = $('#ov-enroll');
    let key, payload;
    form.addEventListener('submit', event => {
      event.preventDefault();
      const fields = Object.fromEntries(new FormData(form));
      if (!fields.monitor_id) delete fields.monitor_id;
      if (payload !== JSON.stringify(fields)) {
        payload = JSON.stringify(fields);
        key = Array.from(crypto.getRandomValues(new Uint8Array(16)), n => n.toString(16).padStart(2, '0')).join('');
      }
      runDialogAction(event.submitter || form.querySelector('button'), async () => {
        await request(server ? 'servers/' + encodeURIComponent(server.id) : 'servers', server ? 'PATCH' : 'POST', fields, key);
        $('#ov-search').value = $('#ov-filter').value = '';
        page = 0;
        await reloadAfterWrite();
      });
    });
  }

  async function runDialogAction(button, run) {
    const version = inspectorVersion;
    if (button.disabled) return;
    const controls = [...dialog.querySelectorAll('button,input,select')];
    controls.forEach(c => { c.disabled = true; });
    $('#ov-message').textContent = t('Working…', 'در حال انجام…');
    try {
      const result = await run();
      if (version === inspectorVersion) {
        if (result) $('#ov-message').textContent = result;
        else dialog.close();
      }
    } catch (error) {
      if (version === inspectorVersion) $('#ov-message').textContent = error.message;
    } finally {
      controls.forEach(c => { c.disabled = false; });
    }
  }

  root.addEventListener('click', e => {
    const button = e.target.closest('[data-ov]');
    if (!button) return;
    const {ov, id} = button.dataset;
    if (ov === 'refresh') { refresh(); getHistory(true); }
    if (ov === 'history') getHistory(true);
    if (ov === 'plot') { chartType = id; drawChart(); }
    if (ov === 'close') dialog.close();
    if (!live) return;
    const server = live.servers.find(s => s.id === id);
    const check = live.checks.find(c => c.id === id);
    const serverPath = 'servers/' + encodeURIComponent(id);
    if (ov === 'page') { page = Number(id); drawServers(); }
    if (ov === 'edge') { edgePage = Number(id); drawTopology(); }
    if (ov === 'server' && server) inspectServer(server);
    if (ov === 'check' && check) inspectCheck(check);
    if (ov === 'add') editServer();
    if (ov === 'edit' && server) editServer(server);
    if (ov === 'remove' && server) inspect(t('Remove server?', 'سرور حذف شود؟'),
      '<p><bdi>' + esc(server.name) + '</bdi> · ' + t('Only the registration will be removed. The monitor will keep running.',
      'فقط ثبت سرور حذف می‌شود. مانیتور به کار خود ادامه می‌دهد.') + '</p>',
      action('server', t('Cancel', 'انصراف'), id) + action('confirm', t('Remove registration', 'حذف ثبت سرور'), id, 'ghost--danger'));
    if (ov === 'confirm' && server) runDialogAction(button, async () => {
      await request(serverPath, 'DELETE');
      await reloadAfterWrite();
    });
    if (ov === 'probe' && server) runDialogAction(button, async () => {
      const probe = await request(serverPath + '/connectivity', 'POST', {});
      return [probe.method.toUpperCase(), states[stateOf(probe.status)], ms(probe.latency_ms), stamp(probe.observed_at_unix)].join(' · ');
    });
  });

  for (const selector of ['#ov-search','#ov-filter','#ov-sort']) {
    $(selector).addEventListener('input', () => { page = 0; drawServers(); });
  }
  $('#ov-edge-search').addEventListener('input', () => { edgePage = 0; drawTopology(); });
  $('#ov-range').addEventListener('change', () => {
    const custom = $('#ov-range').value === '0';
    dates.hidden = !custom;
    if (custom) {
      dates.elements.start.value = localTime(lastRange?.from || now() - 3600);
      dates.elements.end.value = localTime(lastRange?.to || now());
      dates.elements.end.max = localTime(now());
      dates.elements.start.focus();
    } else getHistory(true);
  });
  dates.addEventListener('input', () => dates.elements.end.setCustomValidity(''));
  dates.addEventListener('submit', e => { e.preventDefault(); getHistory(true); });

  let lastRead = 0;
  const error = $('#ov-error');
  const refreshButton = $('[data-ov="refresh"]');
  const registerButton = $('[data-ov="add"]');
  registerButton.disabled = true;
  async function refresh() {
    if (liveFlight) return liveFlight;
    refreshButton.disabled = true;
    liveFlight = request('metrics/live').then(snapshot => {
      live = snapshot;
      lastRead = Date.now();
      drawLive();
      const details = $('#ov-server-details');
      if (dialog.open && details) {
        const inspected = live.servers.find(s => s.id === details.dataset.id);
        if (inspected) {
          $('#ov-title').textContent = inspected.name;
          details.innerHTML = serverDetails(inspected);
        } else dialog.close();
      }
      grid.querySelectorAll(':scope > .welcome-card, :scope > .workspace-summary').forEach(n => n.hidden = true);
      registerButton.disabled = false;
      error.hidden = true;
    }).catch(reason => {
      error.hidden = false;
      error.innerHTML = errorBlock(reason, 'refresh');
      if (!live) root.classList.add('ov-unavailable');
    }).finally(() => {
      refreshButton.disabled = false;
      if (live) root.classList.remove('ov-unavailable');
      liveFlight = null;
    });
    return liveFlight;
  }
  async function reloadAfterWrite() {
    if (liveFlight) await liveFlight;
    return refresh();
  }
  function onChecks(rows) {
    if (!live || !Array.isArray(rows)) return;
    // The WebSocket has no registration/configuration metadata. Refresh the join
    // only on real observation changes; coalesce overlapping notifications.
    const known = new Map(live.checks.filter(c => c.enabled).map(c => [c.id, c]));
    if (rows.some(c => !known.has(c.id) || c.observed_at_unix > known.get(c.id).observed_at_unix ||
      c.status !== known.get(c.id).status)) {
      if (Date.now() - lastRead >= 4000) refresh();
    }
  }
  refresh();
  getHistory();
  drawChart();
  const subscriptions = [];
  let agentRefresh;
  if (window.iMonitorLive) {
    subscriptions.push(window.iMonitorLive.subscribe('checks', onChecks));
    subscriptions.push(window.iMonitorLive.subscribe('agents', () => {
      clearTimeout(agentRefresh);
      agentRefresh = setTimeout(() => {
        if (!document.hidden) refresh();
      }, 500);
    }));
    subscriptions.push(window.iMonitorLive.subscribe('system', sample => {
      if (!live || !sample || sample.observed_at_unix <= (live.system?.observed_at_unix || 0)) return;
      live.system = sample;
      drawResources();
    }));
  }
  // Refresh registration metadata and cumulative counters even if no monitor
  // changes state. A fixed custom range is never moved forward automatically.
  const timer = setInterval(() => {
    if (document.hidden) return;
    if (Date.now() - lastRead >= (subscriptions.length ? 30000 : 10000)) refresh();
    if ($('#ov-range').value !== '0' && !$('#ov-chart').contains(document.activeElement)) getHistory();
  }, 30000);
  window.addEventListener('pagehide', event => {
    if (event.persisted) return;
    clearInterval(timer);
    clearTimeout(agentRefresh);
    subscriptions.forEach(unsubscribe => unsubscribe?.());
  });
})();

// Self-hosted explorer. No external scripts, browser storage or bearer prompts.
(() => {
  'use strict';
  const root = document.getElementById('api-docs');
  if (!root) return;
  const fa = document.documentElement.lang === 'fa';
  const t = (english, persian) => fa ? persian : english;
  const get = id => root.querySelector('#api-' + id);
  const el = (tag, text = '', cls = '') => {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  };
  const button = (label, action, cls = 'ghost') => {
    const node = el('button', label, cls);
    node.type = 'button';
    node.addEventListener('click', action);
    return node;
  };
  const json = data => JSON.stringify(data, null, 2);
  const media = schema => schema?.content?.['application/json'];
  const panels = Array.from(root.querySelectorAll('[data-panel]'));
  const base = '/api/v1';
  const loading = get('loading');
  const operations = [];
  let spec, active, expires, tokenGeneration = 0;
  const secure = window.isSecureContext;
  if (fa) {
    root.querySelectorAll('[data-fa]').forEach(node => { node.textContent = node.dataset.fa; });
    get('search').placeholder = 'مسیر، عملیات یا دسترسی…';
  }
  const copy = async (btn, content) => {
    if (btn.disabled) return;
    btn.disabled = true;
    const original = btn.textContent;
    try {
      await navigator.clipboard.writeText(content);
      btn.textContent = t('Copied', 'کپی شد');
    } catch {
      btn.textContent = t('Select and copy manually', 'دستی کپی کنید');
    }
    setTimeout(() => { btn.textContent = original; btn.disabled = false; }, 1700);
  };

  async function request(path, method = 'GET', body, extraHeaders = {}) {
    if (!path.startsWith('/') || path.startsWith('//')) throw Error('Invalid path');
    if (!secure && method !== 'GET') throw Error('Use HTTPS or loopback before sending a change.');
    const headers = { Accept: 'application/json', 'X-iMonitor-Request': '1', ...extraHeaders };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 35000);
    try {
      const response = await fetch(base + path, {
        method, headers, body, mode: 'same-origin', credentials: 'same-origin',
        redirect: 'error', cache: 'no-store', signal: controller.signal
      });
      const value = await response.json();
      return { status: response.status, ok: response.ok, value, retry: response.headers.get('Retry-After') };
    } catch {
      throw Error(t('No valid response. Check the connection and verify the resource before retrying.', 'پاسخ معتبر دریافت نشد. اتصال و وضعیت منبع را بررسی کنید.'));
    } finally { clearTimeout(timeout); }
  }

  function explain(result) {
    const message = result.value?.error?.message || 'Request failed';
    return result.status + ' · ' + message + (result.retry ? ' Retry in ' + result.retry + ' s.' : '') +
      (result.value?.request_id ? ' · ' + result.value.request_id : '');
  }
  function switchPanel(name) {
    panels.forEach(btn => {
      const show = btn.dataset.panel === name;
      btn.setAttribute('aria-pressed', String(show));
      get(btn.dataset.panel).hidden = !show;
    });
    if (name === 'keys' && spec) refreshTokens();
  }
  function markCurrent() {
    get('routes').querySelectorAll('button').forEach(btn => {
      if (btn.dataset.op === active?.operationId) btn.setAttribute('aria-current', 'true');
      else btn.removeAttribute('aria-current');
    });
  }
  function routes() {
    const query = get('search').value.trim().toLowerCase();
    const nav = get('routes');
    nav.replaceChildren();
    let group;
    for (const op of operations) {
      if (![op.group, op.summary, op.path, op.method, op['x-scope']].join(' ').toLowerCase().includes(query)) continue;
      if (group !== op.group) {
        group = op.group;
        nav.append(el('h3', group));
      }
      const btn = button('', () => {
        render(op);
        get('operation').focus({ preventScroll: true });
        if (root.clientWidth <= 760) get('operation').scrollIntoView({block:'start'});
      }, 'api-route');
      btn.title = op.summary;
      btn.dataset.op = op.operationId;
      btn.append(methodBadge(op), el('code', op.path));
      nav.append(btn);
    }
    if (!nav.childElementCount) nav.append(el('p', t('No matching operations.', 'عملیاتی یافت نشد.')));
    markCurrent();
  }
  const methodBadge = op => el('span', op.method, 'api-method api-' + op.method);
  function accordion(title, ...children) {
    const details = el('details');
    details.append(el('summary', title), ...children);
    return details;
  }
  function expand(schema) {
    if (!schema || typeof schema !== 'object') return schema;
    if (Array.isArray(schema)) return schema.map(expand);
    const result = {};
    if (schema.$ref) Object.assign(result, expand(spec.components.schemas[schema.$ref.split('/').pop()]));
    for (const [key,val] of Object.entries(schema)) {
      if (key === '$ref') continue;
      const item = expand(val);
      if (key === 'properties' && result.properties) Object.assign(result.properties, item);
      else result[key] = item;
    }
    return result;
  }
  // Only static examples go into copyable code. Never include form entries.
  function sample(op, lang) {
    const query = new URLSearchParams();
    for (const field of op.parameters) {
      if (field.in === 'query' && (field.required || field.name === 'limit'))
        query.set(field.name, field.schema.default ?? field.name.toUpperCase());
    }
    const path = base + op.path.replace(/\{([^}]+)\}/g, (_,id) => id.toUpperCase()) +
      (query.size ? '?' + query.toString() : '');
    if (op.path === '/events') return [
      "const url = new URL('/api/v1/events', location.origin.replace(/^http/, 'ws'));",
      'const ws = new WebSocket(url);',
      "ws.onopen = () => ws.send(JSON.stringify({ op: 'subscribe', topics: ['system'] }));",
      'ws.onmessage = ({data}) => {',
      '  const event = JSON.parse(data);',
      "  if (event.type === 'event') console.log(event.topic, event.at);",
      '};'
    ].join('\n');
    const body = media(op.requestBody)?.example;
    const auth = !!op['x-scope'];
    const sensitive = (op.path === '/auth/login' || op.path === '/tokens') && op.method === 'POST';
    if (lang === 'cURL') {
      const lines = ['curl --fail-with-body -X ' + op.method + ' "$IMONITOR_URL' + path + '"'];
      if (auth) {
        lines[0] = 'printf \'Authorization: Bearer %s\\n\' "$IMONITOR_TOKEN" |\n  ' + lines[0];
        lines.push('-H @-');
      }
      if (body) lines.push("-H 'Content-Type: application/json'", sensitive && !auth
        ? '--data-binary @login.json' : "--data-binary '" + JSON.stringify(body).replaceAll("'", "'\\''") + "'");
      if (sensitive) lines.push('--output grant.json');
      return (sensitive ? 'umask 077\n' : '') + lines.join(' \\\n  ');
    }
    if (lang === 'Python') {
      return 'import os, json, requests\n\nurl = os.environ["IMONITOR_URL"] + "' + path + '"\n' +
        'headers = ' + (auth ? '{"Authorization": "Bearer " + os.environ["IMONITOR_TOKEN"]}' : '{}') + '\n' +
        (body ? 'body = json.loads(' + JSON.stringify(JSON.stringify(body)) + ')\n' : '') +
        (op.path === '/auth/login' ? 'from getpass import getpass\nbody["password"] = getpass()\n' : '') +
        'r = requests.request("' + op.method + '", url, headers=headers' + (body ? ', json=body' : '') +
        ', timeout=35, allow_redirects=False)\nr.raise_for_status()\n' +
        (sensitive ? 'token = r.json()["data"]["access_token"]' : 'print(r.json())');
    }
    return "const url = process.env.IMONITOR_URL + '" + path + "';\n" +
      (body ? 'const body = ' + json(body) + ';\n' : '') +
      (op.path === '/auth/login' ? 'body.password = process.env.IMONITOR_PASSWORD;\n' : '') +
      "const response = await fetch(url, {\n  method: '" + op.method + "', redirect: 'error',\n  headers: {\n" +
      (auth ? "    Authorization: 'Bearer ' + process.env.IMONITOR_TOKEN,\n" : '') +
      (body ? "    'Content-Type': 'application/json',\n" : '') + '  },\n' +
      (body ? '  body: JSON.stringify(body),\n' : '') + '});\nif (!response.ok) throw Error(String(response.status));\n' +
      (sensitive ? 'const token = (await response.json()).data.access_token;' : 'console.log(await response.json());');
  }

  function examples(op) {
    const container = el('div', '', 'api-sample');
    const row = el('div', '', 'api-row');
    const tabs = el('div', '', 'api-tabs');
    const code = el('pre', '', 'api-example');
    const change = name => {
      for (const btn of tabs.children) btn.setAttribute('aria-pressed', String(btn.textContent === name));
      code.textContent = sample(op, name);
    };
    for (const name of op.path === '/events' ? ['JavaScript'] : ['cURL','Python','JavaScript']) {
      tabs.append(button(name, () => change(name), ''));
    }
    const copySample = button(t('Copy code', 'کپی کد'), () => copy(copySample, code.textContent));
    row.append(tabs, copySample);
    container.append(row, code);
    if (op.path === '/auth/login' || (op.path === '/tokens' && op.method === 'POST')) {
      container.append(el('p','Keep login.json and grant.json private. Import the token into your secret manager, then remove these files.'));
    }
    change(tabs.firstChild.textContent);
    return container;
  }

  function inputFor(p) {
    const choices = p.schema.enum || (p.schema.type === 'boolean' ? ['true','false'] : null);
    const field = el(choices ? 'select' : 'input');
    if (choices) {
      field.add(new Option('—', ''));
      choices.forEach(value => field.add(new Option(value,value)));
    } else if (p.schema.type === 'integer') {
      field.type = 'number';
      if (p.schema.minimum !== undefined) field.min = p.schema.minimum;
      if (p.schema.maximum !== undefined) field.max = p.schema.maximum;
    }
    if (p.schema.pattern) field.pattern = p.schema.pattern;
    field.placeholder = String(p.schema.default ?? p.in);
    field.required = !!p.required;
    field.autocomplete = 'off';
    return field;
  }

  function tester(op) {
    if ((op.path.startsWith('/tokens') && op.method !== 'GET')) {
      return button(t('Manage access tokens', 'مدیریت توکن‌ها'), () => switchPanel('keys'));
    }
    if (op.path.startsWith('/auth/') && op.method !== 'GET' ||
        op.path.startsWith('/users/') && op.method === 'PATCH') {
      return el('p','Use a trusted client for password changes or session management. The explorer uses your current panel session.');
    }
    const form = el('form');
    form.autocomplete = 'off';
    const inputs = [];
    const fields = el('div', '', 'api-grid');
    for (const p of op.parameters.filter(p => p.name !== 'X-iMonitor-Request')) {
      const field = inputFor(p);
      const label = el('label', p.name + (p.required ? ' *' : ''));
      label.append(field, el('small', p.description || 'Path parameter'));
      fields.append(label);
      inputs.push({p,field});
    }
    const body = media(op.requestBody)?.example;
    let editor;
    if (inputs.length) form.append(fields);
    if (body !== undefined) {
      editor = el('textarea');
      editor.value = json(body);
      editor.autocomplete = 'off';
      editor.spellcheck = false;
      const label = el('label', 'Request body · application/json');
      label.append(editor);
      form.append(label, el('p','Keep private keys and passwords out of the explorer. Use a trusted client for secret fields.'));
    }
    const row = el('div','','api-row');
    const send = el('button', t('Send request', 'ارسال درخواست'));
    send.type = 'submit';
    row.append(el('small',t('Uses this admin session on this node.', 'با نشست مدیر در همین سرور انجام می‌شود.')), send);
    const result = el('pre');
    result.hidden = true;
    result.setAttribute('role','status');
    form.append(row,result);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (send.disabled) return;
      let path = op.path;
      const query = new URLSearchParams();
      const headers = {};
      try {
        for (const {p,field} of inputs) {
          const value = field.value.trim();
          if (p.required && !value) throw Error('Provide ' + p.name + '.');
          if (!value) continue;
          if (p.in === 'path') {
            if (['.','..'].includes(value) || /[/\\\x00-\x1f]/.test(value)) throw Error('Invalid resource identifier.');
            path = path.replace('{' + p.name + '}', encodeURIComponent(value));
          } else if (p.in === 'query') query.set(p.name,value);
          else if (p.in === 'header') headers[p.name] = value;
        }
        if (query.size) path += '?' + query.toString();
        if (editor) {
          let data;
          try { data = JSON.parse(editor.value); } catch { throw Error('Provide a valid JSON object.'); }
          if (!data || Array.isArray(data) || typeof data !== 'object') throw Error('Provide a JSON object.');
          const containsSecret = value => value && typeof value === 'object' && Object.entries(value).some(([k,v]) =>
            /password|token|private_key|preshared_key|tunnel_key/i.test(k) && v || containsSecret(v));
          if (containsSecret(data)) {
            editor.value = json(body);
            throw Error('Secret fields were cleared. Use a trusted client outside the browser.');
          }
        }
        if (op.method !== 'GET' && !window.confirm('Send this live request to ' + location.host + '?\n\n' +
          op.method + ' ' + base + path + '\n' + op.summary + '\n\nThis can change your node.')) return;
        send.disabled = true;
        result.hidden = false;
        result.textContent = 'Sending…';
        const r = await request(path,op.method,editor?.value,headers);
        result.className = r.ok ? '' : 'api-error';
        result.textContent = r.ok ? 'HTTP ' + r.status + '\n' + json(r.value) : explain(r);
      } catch (error) {
        result.hidden = false;
        result.textContent = error.message;
        result.className = 'api-error';
      } finally { send.disabled = false; }
    });
    return form;
  }

  function render(op) {
    active = op;
    markCurrent();
    const view = get('operation');
    view.replaceChildren();
    const line = el('div','','api-method-line');
    line.append(methodBadge(op),el('code',base + op.path),el('span',op['x-scope'] || 'Public','api-scope'));
    view.append(line, el('h2',op.summary));
    if (op.description !== op.summary) view.append(el('p',op.description));
    view.append(examples(op));
    if (op.path === '/events') {
      view.append(button('WebSocket guide',() => switchPanel('guide')));
    } else {
      const run = accordion(t('Try it here', 'آزمایش درخواست'),tester(op));
      run.open = op.method === 'GET';
      view.append(run);
    }
    if (op.parameters.length) view.append(accordion('Parameters · ' + op.parameters.length,el('pre',json(op.parameters))));
    const input = media(op.requestBody);
    if (input) view.append(accordion('Request schema',el('pre',json(expand(input.schema)))));
    const errors = el('ul','','api-errors');
    for (const [code,response] of Object.entries(op.responses)) {
      if (Number(code) >= 400) {
        const li = el('li');
        li.append(el('code',code),el('span',response.description));
        errors.append(li);
      } else if (media(response)) {
        const parts = [];
        const content = media(response);
        if (content.example) parts.push(el('h3','Example'), el('pre',json(content.example)));
        parts.push(el('h3','Schema'),el('pre',json(expand(content.schema))));
        view.append(accordion('Response · ' + code + ' ' + response.description, ...parts));
      }
    }
    view.append(accordion('Errors and recovery',errors,el('pre',json(spec.components.schemas.Error))));
  }

  function exportCsv() {
    const rows = [['Section','Operation','Method','Path','Permission'], ...operations.map(op =>
      [op.group,op.summary,op.method,base+op.path,op['x-scope'] || 'public'])];
    const data = rows.map(row => row.map(v => '"' + v.replaceAll('"','""') + '"').join(',')).join('\r\n');
    const url = URL.createObjectURL(new Blob([data],{type:'text/csv;charset=utf-8'}));
    const a = el('a');
    a.href = url;
    a.download = 'imonitor-permissions.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  }

  async function refreshTokens() {
    const list = get('key-list');
    const generation = ++tokenGeneration;
    list.textContent = t('Refreshing…', 'در حال دریافت…');
    try {
      const r = await request('/tokens?limit=100');
      if (generation !== tokenGeneration) return;
      if (!r.ok) throw Error(explain(r));
      list.replaceChildren();
      for (const token of r.value.data.items) {
        const row = el('div','','api-key-row');
        const line = el('div','','api-row');
        const revoke = button(t('Revoke','لغو'),async () => {
          if (!confirm(t('Revoke this token immediately?','توکن همین حالا لغو شود؟') + '\n' + token.name)) return;
          revoke.disabled = true;
          try {
            const result = await request('/tokens/' + encodeURIComponent(token.id), 'DELETE');
            if (!result.ok) throw Error(explain(result));
            await refreshTokens();
          } catch (e) {
            revoke.disabled = false;
            row.append(el('p',e.message,'api-error'));
          }
        }, 'ghost api-danger');
        line.append(el('strong',token.name),revoke);
        row.append(line,el('small',t('Expires ','انقضا ') + new Date(token.expires_at_unix*1000).toLocaleString()),
          el('code',token.scopes.join(' · ')));
        list.append(row);
      }
      if (!list.childElementCount) list.append(el('p',t('No active tokens.','توکن فعالی وجود ندارد.')));
    } catch (e) { if (generation === tokenGeneration) list.textContent = e.message; }
  }

  const secret = get('secret');
  function clearSecret() {
    clearTimeout(expires);
    get('secret-value').textContent = '';
    if (secret.open) secret.close();
  }
  secret.addEventListener('close', clearSecret);
  get('secret-copy').addEventListener('click',() => copy(get('secret-copy'),get('secret-value').textContent));
  get('secret-done').addEventListener('click',clearSecret);
  window.addEventListener('pagehide', () => {
    clearSecret();
    if (active) render(active);
  });
  get('issue').addEventListener('submit',async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button[type="submit"]');
    if (submit.disabled) return;
    const scopeList = [...get('scopes').querySelectorAll(':checked')].map(item => item.value);
    const status = get('issue-status');
    const name = get('key-name').value.trim();
    status.textContent = '';
    if (!name || !scopeList.length) {
      status.textContent = t('Enter a name and choose at least one permission.','نام و حداقل یک مجوز را انتخاب کنید.');
      return;
    }
    submit.disabled = true;
    try {
      const result = await request('/tokens','POST',JSON.stringify({
        name, scopes:scopeList, expires_in:Number(get('lifetime').value)
      }));
      if (!result.ok) throw Error(explain(result));
      get('secret-value').textContent = result.value.data.access_token;
      secret.showModal();
      expires = setTimeout(clearSecret,60000);
      form.reset();
      await refreshTokens();
    } catch (e) { clearSecret(); status.textContent = e.message; }
    finally { submit.disabled = false; }
  });
  get('keys-refresh').addEventListener('click',refreshTokens);
  get('search').addEventListener('input',routes);
  get('search').addEventListener('keydown',event => {
    if (event.key === 'Enter') { event.preventDefault(); get('routes').querySelector('button')?.click(); }
  });
  get('matrix').addEventListener('click',exportCsv);
  panels.forEach(btn => btn.addEventListener('click',() => switchPanel(btn.dataset.panel)));
  root.querySelectorAll('[data-go]').forEach(btn => btn.addEventListener('click',() => switchPanel(btn.dataset.go)));
  async function load() {
    loading.textContent = t('Loading API documentation…','در حال دریافت مستندات…');
    try {
      const r = await request('/openapi.json');
      if (!r.ok) throw Error(explain(r));
      spec = r.value;
      operations.length = 0;
      for (const [path,entry] of Object.entries(spec.paths)) {
        for (const [method,op] of Object.entries(entry)) {
          operations.push({...op, method:method.toUpperCase(), path, group:op.tags[0]});
        }
      }
      operations.sort((a,b) => a.group.localeCompare(b.group) || a.path.localeCompare(b.path));
      get('scopes').replaceChildren();
      for (const scope of spec['x-delegable-scopes']) {
        const label = el('label');
        const field = el('input');
        field.type = 'checkbox';
        field.value = scope;
        label.append(field,el('code',scope));
        get('scopes').append(label);
      }
      routes();
      render(operations.find(op => op.path === '/auth/me') || operations[0]);
      get('matrix').disabled = false;
      loading.hidden = true;
      switchPanel(panels.find(btn => btn.getAttribute('aria-pressed') === 'true').dataset.panel);
    } catch (error) {
      loading.replaceChildren(el('p',error.message), button(t('Retry','تلاش دوباره'),load));
    }
  }
  load();
})();

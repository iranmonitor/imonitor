// Enhance the server-rendered lists without replacing their forms or event handlers.
(() => {
  'use strict';
  const workspace = document.querySelector('[data-workspace-section]');
  if (!workspace) return;
  const fa = document.documentElement.lang === 'fa';
  const t = (en, persian) => fa ? persian : en;
  const collator = new Intl.Collator(fa ? 'fa' : 'en', { numeric: true, sensitivity: 'base' });
  const date = new Intl.DateTimeFormat(fa ? 'fa-IR' : 'en', { dateStyle: 'short', timeStyle: 'short' });
  const states = {
    up: t('Up', 'سالم'), degraded: t('Degraded', 'اختلال'), down: t('Down', 'قطع'),
    pending: t('Pending', 'در انتظار'), disabled: t('Disabled', 'غیرفعال')
  };
  const operations = { start: t('Start', 'شروع'), stop: t('Stop', 'توقف'), restart: t('Restart', 'راه‌اندازی دوباره') };
  const text = node => node?.textContent.trim().replace(/\s+/g, ' ') || '';
  function element(tag, className = '', label = '') {
    const node = document.createElement(tag);
    node.className = className;
    node.textContent = label;
    return node;
  }
  function button(label, onClick, style = '') {
    const b = element('button', 'ghost imt-button ' + style, label);
    b.type = 'button';
    if (onClick) b.addEventListener('click', onClick);
    return b;
  }
  function checkbox(label) {
    const box = element('input', 'imt-check');
    box.type = 'checkbox';
    box.setAttribute('aria-label', label);
    return box;
  }
  function dropdown(label, options, selected) {
    const select = element('select');
    select.setAttribute('aria-label', label);
    select.add(new Option(label, ''));
    for (const [key, value] of Object.entries(options)) select.add(new Option(value, key));
    if (Object.hasOwn(options, selected)) select.value = selected;
    return select;
  }

  // Native modal, safe default focus, explicit scope and cancellation even offline.
  function confirmAction(action, explanation, labels, accept) {
    const dialog = element('dialog', 'imt-confirm');
    const title = element('h3', '', action);
    title.id = 'imt-confirm-title';
    dialog.setAttribute('aria-labelledby', title.id);
    dialog.append(title, element('p', '', explanation));
    const list = element('ul');
    for (const label of labels) list.append(element('li', '', label));
    const controls = element('div', 'imt-controls');
    const cancel = button(t('Cancel', 'انصراف'), () => dialog.close());
    cancel.autofocus = true;
    controls.append(cancel, button(action, () => dialog.close('yes'), 'ghost--danger'));
    dialog.append(list, controls);
    dialog.addEventListener('close', () => {
      dialog.remove();
      if (dialog.returnValue === 'yes') accept();
    }, { once: true });
    if (typeof dialog.showModal !== 'function') {
      if (window.confirm([action, explanation, ...labels].join('\n'))) accept();
      return;
    }
    document.body.append(dialog);
    dialog.showModal();
  }
  function protectForms(row, label) {
    for (const form of row.querySelectorAll('form[action$="/delete"], form.socket-action-form')) {
      const deleting = form.getAttribute('action').endsWith('/delete');
      if (!deleting && form.elements.namedItem('action')?.value === 'start') continue;
      let approved = false;
      // Supersede the generic inline confirm only once the enhanced handler is ready.
      form.onsubmit = event => {
        if (approved) return true;
        const submitter = event.submitter || form.querySelector('button[type="submit"]');
        const explanation = deleting
          ? t('This item will be removed. This cannot be undone.', 'این مورد حذف خواهد شد. این کار قابل بازگشت نیست.')
          : t('Active connections may be interrupted.', 'ممکن است ارتباط‌های فعال قطع شوند.');
        confirmAction(text(submitter), explanation, [label], () => {
          approved = true;
          try { form.requestSubmit(submitter); } finally { approved = false; }
        });
        return false;
      };
    }
  }

  // Render popups outside overflow containers. Native controls keep their tab order.
  let closePopup = () => {};
  function popup(trigger, children, point) {
    closePopup();
    const panel = element('div', 'imt-popup');
    panel.setAttribute('role', 'group');
    panel.setAttribute('aria-label', trigger.getAttribute('aria-label') || text(trigger));
    trigger.setAttribute('aria-expanded', 'true');
    panel.append(...children);
    document.body.append(panel);
    const rect = trigger.getBoundingClientRect();
    const x = point?.clientX ?? (fa ? rect.left : rect.right - panel.offsetWidth);
    const y = point?.clientY ?? rect.bottom;
    panel.style.left = Math.max(8, Math.min(x, innerWidth - panel.offsetWidth - 8)) + 'px';
    panel.style.top = Math.max(8, Math.min(y + 4, innerHeight - panel.offsetHeight - 8)) + 'px';
    const outside = e => {
      if (!panel.contains(e.target) && !trigger.contains(e.target)) closePopup();
    };
    const keydown = e => {
      if (e.key === 'Escape') { e.preventDefault(); closePopup(true); }
      if (!['ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      const options = [...panel.querySelectorAll('button:enabled, input:enabled')];
      const index = options.indexOf(document.activeElement);
      options[(index + (e.key === 'ArrowDown' ? 1 : -1) + options.length) % options.length]?.focus();
    };
    const moved = event => { if (!panel.contains(event.target)) closePopup(); };
    closePopup = restore => {
      closePopup = () => {};
      document.removeEventListener('pointerdown', outside, true);
      document.removeEventListener('focusin', outside);
      document.removeEventListener('scroll', moved, true);
      window.removeEventListener('resize', moved);
      panel.remove();
      trigger.setAttribute('aria-expanded', 'false');
      if (restore) trigger.focus({ preventScroll: true });
    };
    document.addEventListener('pointerdown', outside, true);
    document.addEventListener('focusin', outside);
    document.addEventListener('scroll', moved, true);
    window.addEventListener('resize', moved);
    panel.addEventListener('keydown', keydown);
    panel.querySelector('button:enabled, input:enabled')?.focus({ preventScroll: true });
  }

  function enhance(table, index) {
    const body = table.tBodies[0];
    if (!table.tHead || !body?.rows.length || body.id || body.querySelector('.empty-cell')) return;
    const headers = [...table.tHead.rows[0].cells];
    if ([...body.rows].some(row => row.cells.length !== headers.length)) return;
    const shell = table.parentElement;
    const checks = !!body.querySelector('[data-open-analytics][data-check-id]');
    const tunnels = checks && !!body.querySelector('[data-open-tunnel-diagnostics]');
    const pageSize = tunnels ? 20 : 50;
    const names = headers.map(text);
    const fixed = headers.map((_, i) => !!body.rows[0].cells[i].querySelector('form, select, button'));
    const key = ['imonitor.tables.v1', workspace.dataset.account, workspace.dataset.workspaceSection, index].join('.');
    let prefs;
    try { prefs = JSON.parse(localStorage.getItem(key)); } catch (_) {}
    const hidden = new Set(headers.map((_, i) => i).filter(i =>
      i && !fixed[i] && Array.isArray(prefs?.hidden) && prefs.hidden.includes(i)));
    let sort = Number.isInteger(prefs?.sort) && headers[prefs.sort] && !fixed[prefs.sort] ? prefs.sort : -1;
    let reverse = prefs?.reverse === true;
    let page = 0;
    let busy = false;
    let shown = [];
    const selected = () => shown.filter(item => item.box?.checked);
    const rows = [...body.rows].map((row, pos) => {
      const cells = [...row.cells];
      const item = { row, cells, pos, label: text(cells[0].querySelector('.table-primary') || cells[0]) };
      if (checks) {
        item.id = row.querySelector('[data-open-analytics]').dataset.checkId;
        item.edit = row.querySelector('[data-edit-check]');
        item.chip = cells[1].querySelector('.status-chip');
        item.time = row.querySelector('time[data-unix]');
        item.state = item.edit?.dataset.editEnabled === '0' ? 'disabled'
          : Object.keys(states).find(k => item.chip?.classList.contains(k)) || 'pending';
        if (item.state === 'disabled') setState(item, 'disabled', null);
        // Only protocol/kind enum values participate in saved filters.
        try {
          const config = JSON.parse(item.edit.dataset.editCheck);
          const kind = tunnels ? config.protocol : config.kind;
          if (typeof kind === 'string' && /^[a-z][a-z0-9_]{1,30}$/.test(kind)) item.kind = kind;
        } catch (_) {}
        if (tunnels && item.kind) {
          const subtitle = cells[0].querySelector('.table-secondary');
          if (subtitle) subtitle.textContent = subtitle.textContent.replace(/^[^·]+·/, item.kind.toUpperCase() + ' ·');
        }
        row.id = 'check-' + item.id;
        row.tabIndex = -1;
      }
      protectForms(row, item.id ? item.label + ' · ' + item.id : item.label);
      return item;
    });
    const toolbar = element('div', 'imt-toolbar imt-controls');
    const search = element('input', 'imt-search');
    search.type = 'search';
    search.placeholder = t('Filter rows…', 'جستجو در ردیف‌ها…');
    search.autocomplete = 'off';
    search.setAttribute('aria-label', search.placeholder + ' ' + names[0]);
    // Some lists are contained in a bulk assignment form.
    search.addEventListener('keydown', e => { if (e.key === 'Enter') e.preventDefault(); });
    toolbar.append(search);
    const kinds = [...new Set(rows.map(r => r.kind).filter(Boolean))].sort();
    const state = dropdown(t('All states', 'همه وضعیت‌ها'), states, prefs?.state);
    const kind = dropdown(t('All protocols', 'همه پروتکل‌ها'), Object.fromEntries(kinds.map(k => [k, k.toUpperCase()])), prefs?.kind);
    if (checks) toolbar.append(state);
    if (kinds.length > 1) toolbar.append(kind);
    else kind.value = '';
    const saveFilters = checkbox(t('Remember filters', 'ذخیره فیلترها'));
    saveFilters.checked = prefs?.remember === true;
    const count = element('span', 'imt-count');
    count.setAttribute('role', 'status');
    const columns = button(t('Columns', 'ستون‌ها'), () => {
      if (columns.getAttribute('aria-expanded') === 'true') return closePopup();
      const options = [];
      headers.forEach((_, i) => {
        if (!i || fixed[i]) return;
        const box = checkbox(names[i]);
        box.checked = !hidden.has(i);
        box.onchange = () => {
          if (box.checked) hidden.delete(i);
          else { hidden.add(i); if (sort === i) sort = -1; }
          setColumns();
          remember();
          display();
        };
        const label = element('label');
        label.append(box, names[i]);
        options.push(label);
      });
      popup(columns, options);
    });
    columns.setAttribute('aria-expanded', 'false');
    const reset = button(t('Reset', 'پاک کردن'), () => {
      search.value = state.value = kind.value = '';
      page = 0;
      sort = -1;
      reverse = false;
      hidden.clear();
      setColumns();
      remember();
      display();
      search.focus();
    });
    const rememberLabel = element('label', 'imt-remember');
    rememberLabel.append(saveFilters, t('Remember filters', 'ذخیره فیلترها'));
    rememberLabel.title = t('Save state and protocol on this device. Search text stays private.', 'وضعیت و پروتکل در این دستگاه ذخیره می‌شود. متن جستجو ذخیره نمی‌شود.');
    if (checks) toolbar.append(rememberLabel);
    toolbar.append(count, reset, columns);
    const notice = element('div', 'imt-note');
    notice.setAttribute('role', 'status');
    const bulk = element('div', 'imt-bulk imt-controls');
    bulk.hidden = true;
    const empty = element('div', 'imt-empty', t('No matches. Try another filter.', 'نتیجه‌ای یافت نشد. فیلتر را تغییر دهید.'));
    const pager = element('div', 'imt-controls imt-pager');
    const previous = button(t('Previous', 'قبلی'), () => changePage(-1));
    const next = button(t('Next', 'بعدی'), () => changePage(1));
    const current = element('span');
    pager.append(previous, current, next);
    shell.before(toolbar, bulk, notice);
    shell.after(empty, pager);
    table.classList.add('imt-table');
    table.classList.toggle('imt-resources', checks);
    table.classList.toggle('imt-tunnels', tunnels);
    headers.forEach((header, i) => {
      if (fixed[i]) return;
      const control = button(names[i], () => {
        if (sort === i && reverse) sort = -1;
        else if (sort === i) reverse = true;
        else { sort = i; reverse = false; }
        page = 0;
        remember();
        display();
      }, 'imt-sort');
      header.replaceChildren(control);
    });
    function remember() {
      // No check IDs, entered text, credentials, endpoint values or selected rows.
      const data = { hidden: [...hidden], sort, reverse, remember: saveFilters.checked };
      if (checks && data.remember) Object.assign(data, { state: state.value, kind: kind.value });
      try { localStorage.setItem(key, JSON.stringify(data)); }
      catch (_) { notice.textContent = t('Browser storage is unavailable. Preferences apply to this page only.', 'مرورگر دسترسی به حافظه را محدود کرده است. تنظیمات فقط در این صفحه اعمال می‌شود.'); }
    }
    function setColumns() {
      headers.forEach((header, i) => {
        header.hidden = hidden.has(i);
        for (const item of rows) item.cells[i].hidden = header.hidden;
      });
    }
    function changePage(by) {
      page += by;
      display();
      toolbar.scrollIntoView({ block: 'nearest' });
      search.focus({ preventScroll: true });
    }
    function display() {
      const query = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const matches = rows.filter(item => {
        if (state.value && item.state !== state.value || kind.value && item.kind !== kind.value) return false;
        if (!query.length) return true;
        const haystack = item.search ??= item.cells.map((cell, i) => {
          if (!fixed[i]) return text(cell);
          return cell.querySelector('select')?.selectedOptions[0]?.text || '';
        }).join(' ').toLowerCase();
        return query.every(word => haystack.includes(word));
      });
      if (sort !== -1) {
        for (const item of matches) {
          const cell = item.cells[sort];
          item.sortValue = cell.querySelector('time')?.dataset.unix || text(cell.querySelector('.table-primary') || cell);
        }
        matches.sort((a, b) => {
          const missing = value => !value || value === '-';
          if (missing(a.sortValue) !== missing(b.sortValue)) return missing(a.sortValue) ? 1 : -1;
          return collator.compare(a.sortValue, b.sortValue) * (reverse ? -1 : 1);
        });
      }
      headers.forEach((header, i) => {
        if (sort === i) header.setAttribute('aria-sort', reverse ? 'descending' : 'ascending');
        else header.removeAttribute('aria-sort');
      });
      const pages = Math.ceil(matches.length / pageSize);
      page = Math.max(0, Math.min(page, pages - 1));
      shown = matches.slice(page * pageSize, (page + 1) * pageSize);
      const visible = new Set(shown);
      for (const item of rows) {
        const hide = !visible.has(item);
        if (hide && item.box) item.box.checked = false;
        if (item.row.hidden !== hide) item.row.hidden = hide;
      }
      // Move only visible rows and only when order changes. Keep editors and listeners.
      shown.forEach(({ row }, i) => {
        if (body.rows[i] !== row) body.insertBefore(row, body.rows[i]);
      });
      empty.hidden = !!shown.length;
      count.textContent = matches.length + ' / ' + rows.length;
      reset.hidden = !search.value && !state.value && !kind.value && !hidden.size && sort === -1;
      pager.hidden = pages <= 1;
      previous.disabled = page <= 0;
      next.disabled = page >= pages - 1;
      current.textContent = (page + 1) + ' / ' + pages;
      selection();
    }
    for (const filter of [search, state, kind]) filter.addEventListener('input', () => {
      page = 0;
      if (filter !== search) remember();
      display();
    });
    saveFilters.onchange = remember;
    body.addEventListener('change', e => {
      if (e.target.matches('select')) {
        const item = rows.find(r => r.row === e.target.closest('tr'));
        if (item) item.search = null;
      }
    });

    const master = checkbox(t('Select this page', 'انتخاب این صفحه'));
    const summary = element('strong');
    function selection() {
      if (!tunnels) return;
      const n = selected().length;
      master.checked = n > 0 && n === shown.length;
      master.indeterminate = n > 0 && n < shown.length;
      master.disabled = busy || !shown.length;
      summary.textContent = n + t(' selected', ' انتخاب شده');
      bulk.hidden = n === 0;
      for (const b of bulk.querySelectorAll('button')) b.disabled = busy;
      for (const item of shown) {
        item.row.classList.toggle('imt-selected', item.box.checked);
        item.box.disabled = busy;
      }
    }
    if (tunnels) {
      headers[0].prepend(master);
      master.onchange = () => {
        for (const item of shown) item.box.checked = master.checked;
        selection();
      };
      bulk.append(summary);
      for (const [action, label] of Object.entries(operations)) {
        bulk.append(button(label, () => operate(action, selected())));
      }
      bulk.append(button(t('Clear selection', 'لغو انتخاب'), () => {
        for (const item of shown) item.box.checked = false;
        selection();
        master.focus();
      }));
      for (const item of rows) {
        item.box = checkbox(t('Select ', 'انتخاب ') + item.label);
        item.box.onchange = selection;
        item.cells[0].prepend(item.box);
      }
    }
    function operate(action, items) {
      if (busy || !items.length || items.length > 20) return;
      const explanation = action === 'start'
        ? t('Enable monitoring and schedule setup on managed interfaces.', 'پایش فعال می‌شود و راه‌اندازی رابط‌های مدیریت‌شده در صف قرار می‌گیرد.')
        : t('Active connections may be interrupted. External interfaces remain under their owner’s control.', 'ممکن است ارتباط‌های فعال قطع شوند. مدیریت رابط‌های خارجی به عهده مالک آن‌ها است.');
      confirmAction(operations[action], explanation, items.map(r => r.label + ' · ' + r.id), async () => {
        busy = true;
        selection();
        notice.textContent = t('Sending request…', 'در حال ارسال درخواست…');
        const abort = new AbortController();
        const timer = setTimeout(() => abort.abort(), 60000);
        try {
          const response = await fetch('/api/v1/tunnels/bulk', {
            method: 'POST', credentials: 'same-origin', redirect: 'error', signal: abort.signal,
            headers: { 'Content-Type': 'application/json', 'X-iMonitor-Request': '1' },
            body: JSON.stringify({ action, ids: items.map(item => item.id) })
          });
          const result = await response.json();
          if (!response.ok) {
            notice.textContent = result.error?.message || t('Request denied. Check your access.', 'درخواست رد شد. دسترسی خود را بررسی کنید.');
            return;
          }
          const errors = [];
          for (const item of items) {
            const outcome = result.data.items.find(entry => entry.id === item.id);
            if (outcome?.ok !== true) {
              errors.push(item.id + ' · ' + (outcome?.error || t('Check the latest status.', 'وضعیت را بررسی کنید.')));
              continue;
            }
            item.box.checked = false;
            const stop = action === 'stop';
            item.edit.dataset.editEnabled = stop ? '0' : '1';
            item.row.querySelector('[data-open-tunnel-diagnostics]').dataset.speedEnabled = String(!stop);
            setState(item, stop ? 'disabled' : 'pending', null);
            item.cells[2].querySelector('p').textContent = stop
              ? t('Monitoring stopped.', 'پایش متوقف شد.')
              : t('Waiting for the next check.', 'در انتظار بررسی بعدی.');
            item.cells[2].querySelector('[data-esp-watchdog-status]')?.remove();
            item.search = null;
          }
          notice.textContent = [t('Accepted', 'پذیرفته شد') + ' ' + (items.length - errors.length) + ' / ' + items.length, ...errors].join('\n');
          if (items.length > errors.length) document.dispatchEvent(new Event('imonitor:tunnels-changed'));
          display();
        } catch (_) {
          notice.textContent = t('Outcome unknown. Refresh before retrying.', 'نتیجه مشخص نیست. پیش از تلاش دوباره صفحه را تازه کنید.');
        } finally {
          clearTimeout(timer);
          busy = false;
          selection();
        }
      });
    }
    async function checkNow(item) {
      if (busy) return;
      busy = true;
      selection();
      notice.textContent = t('Requesting check…', 'درخواست بررسی…');
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), 15000);
      try {
        const response = await fetch('/api/v1/tunnels/' + encodeURIComponent(item.id) + '/check', {
          method: 'POST', credentials: 'same-origin', redirect: 'error', signal: abort.signal,
          headers: { 'X-iMonitor-Request': '1' }
        });
        const result = await response.json();
        notice.textContent = response.status === 202
          ? item.label + t(' · Check scheduled. Watch the last check time.', ' · بررسی در صف قرار گرفت. زمان آخرین بررسی را دنبال کنید.')
          : result.error?.message || t('Check rejected. Review tunnel status.', 'درخواست رد شد. وضعیت تونل را بررسی کنید.');
      } catch (_) {
        notice.textContent = t('Outcome unknown. Refresh before retrying.', 'نتیجه مشخص نیست. پیش از تلاش دوباره صفحه را تازه کنید.');
      } finally {
        clearTimeout(timer);
        busy = false;
        selection();
      }
    }
    function installMenu(item) {
      const more = button('•••', () => open(), 'imt-more');
      more.setAttribute('aria-expanded', 'false');
      more.setAttribute('aria-label', t('Actions for ', 'عملیات برای ') + item.label);
      const wrap = item.row.querySelector('.actions-wrap');
      wrap.append(more);
      function open(point) {
        if (more.getAttribute('aria-expanded') === 'true') return closePopup(true);
        const actions = [];
        function add(label, perform, style) {
          actions.push(button(label, () => { closePopup(true); perform(); }, style));
        }
        for (const btn of wrap.querySelectorAll('[data-edit-check], [data-duplicate-tunnel], [data-open-analytics], [data-open-tunnel-diagnostics]')) {
          if (!btn.disabled) add(text(btn) || btn.title, () => btn.click());
        }
        add(t('Copy ID', 'کپی شناسه'), async () => {
          try {
            await navigator.clipboard.writeText(item.id);
            notice.textContent = t('ID copied.', 'شناسه کپی شد.');
          } catch (_) {
            const details = item.row.querySelector('details');
            details.open = true;
            const field = details.querySelector('code:last-of-type');
            window.getSelection()?.selectAllChildren(field);
            notice.textContent = t('Clipboard unavailable. Copy the selected ID manually.', 'کلیپ‌بورد در دسترس نیست. شناسه انتخابی را کپی کنید.');
          }
        });
        if (tunnels && !busy) {
          if (item.state !== 'disabled') add(t('Check now', 'بررسی اکنون'), () => checkNow(item));
          const available = item.state === 'disabled' ? ['start'] : ['restart', 'stop'];
          for (const action of available) add(operations[action], () => operate(action, [item]));
        }
        const remove = wrap.querySelector('form[action$="/delete"] button');
        if (remove) add(text(remove), () => remove.click(), 'ghost--danger');
        popup(more, actions, point);
      }
      item.row.addEventListener('contextmenu', e => {
        if (e.target.closest('button,input,a,summary') || !window.getSelection()?.isCollapsed) return;
        e.preventDefault();
        open(e);
      });
      item.row.addEventListener('keydown', e => {
        if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
          e.preventDefault();
          open();
        }
      });
    }
    function setState(item, stateName, latency) {
      item.state = stateName;
      item.chip.className = 'status-chip ' + stateName;
      item.chip.textContent = states[stateName];
      item.cells[1].querySelector('.table-secondary').textContent = Number.isFinite(latency) ? latency + ' ms' : '—';
      item.search = null;
    }
    function updateWatchdog(item, details) {
      const existing = item.row.querySelector('[data-esp-watchdog-status]');
      if (!details?.esp_watchdog_status) return existing?.remove();
      const lines = ['ESP · ' + details.esp_watchdog_status.replaceAll('_', ' ')];
      const unverified = t('unverified', 'تأیید نشده');
      lines.push('XFRM · ' + (details.esp_local_status || unverified) + t(' / Peer · ', ' / سمت مقابل · ') + (details.esp_peer_status || unverified));
      if (details.esp_watchdog_reason) lines.push(details.esp_watchdog_reason);
      if (details.esp_failed_repairs) lines.push(t('Failed repairs · ', 'ترمیم ناموفق · ') + details.esp_failed_repairs + '/3');
      if (details.esp_watchdog_retry_secs) lines.push(t('Retry delay · ', 'زمان انتظار · ') + details.esp_watchdog_retry_secs + ' s');
      if (details.esp_repairs?.length) lines.push(details.esp_repairs.join(', '));
      const box = existing || element('div', 'table-secondary');
      box.dataset.espWatchdogStatus = '';
      box.textContent = lines.join('\n');
      if (!existing) item.cells[2].querySelector('p').after(box);
    }
    setColumns();
    display();
    if (!checks) return;
    rows.forEach(installMenu);
    const byId = new Map(rows.map(item => [item.id, item]));
    window.iMonitorLive?.subscribe('checks', samples => {
      let changed = false;
      for (const sample of samples) {
        const item = byId.get(sample.id);
        if (!item || item.state === 'disabled' || !['up', 'down', 'degraded'].includes(sample.status)) continue;
        if (!(sample.observed_at_unix > (Number(item.time.dataset.unix) || 0))) continue;
        const instant = new Date(sample.observed_at_unix * 1000);
        if (isNaN(instant.getTime())) continue;
        item.time.dataset.unix = sample.observed_at_unix;
        item.time.dateTime = instant.toISOString();
        item.time.textContent = date.format(instant);
        setState(item, sample.status, sample.latency_ms);
        item.cells[2].querySelector('p').textContent = sample.message || states[sample.status];
        if (tunnels) updateWatchdog(item, sample.details);
        changed = true;
      }
      // Do not shift rows under an operator making a multi-selection.
      if (changed && !busy && !selected().length) display();
    });
    function reveal(id) {
      const item = byId.get(id);
      if (!item) return;
      search.value = state.value = kind.value = '';
      sort = -1;
      page = Math.floor(item.pos / pageSize);
      display();
      item.row.scrollIntoView({ block: 'center' });
      item.row.focus({ preventScroll: true });
    }
    function fromHash() {
      if (!location.hash.startsWith('#check-')) return;
      try { reveal(decodeURIComponent(location.hash.slice(7))); } catch (_) {}
    }
    window.addEventListener('hashchange', fromHash);
    document.addEventListener('imonitor:show-check', e => reveal(e.detail?.id));
    fromHash();
  }
  workspace.querySelectorAll('.table-shell > table').forEach(enhance);
})();

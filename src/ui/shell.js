/* Shared login and workspace controls. No monitor labels or search queries are stored. */
(() => {
  'use strict';
  const body = document.body;
  const fa = document.documentElement.lang === 'fa';
  const say = (persian, english) => fa ? persian : english;
  const remember = (key, value) => {
    try { localStorage.setItem(key, value); } catch (_) { /* Restricted storage. */ }
  };
  for (const button of document.querySelectorAll('[data-theme-switch]')) {
    button.hidden = false;
    button.addEventListener('click', () => {
      const theme = body.classList.contains('dark') ? 'light' : 'dark';
      body.classList.remove('light', 'dark');
      body.classList.add(theme);
      remember('imonitor:admin-theme', theme);
      window.dispatchEvent(new CustomEvent('imonitor:theme', { detail: { theme } }));
    });
  }

  const shell = document.querySelector('[data-workspace-section]');
  if (!shell) return;
  const nav = document.getElementById('workspace-nav');
  const main = shell.querySelector('.admin-main');
  const mask = shell.querySelector('.nav-backdrop');
  const toggle = shell.querySelector('[data-toggle-nav]');
  const close = shell.querySelector('[data-close-nav]');
  const compact = matchMedia('(max-width: 960px)');
  const links = Array.from(nav.querySelectorAll('[data-nav]'));
  const current = shell.dataset.workspaceSection;

  // The two in-page destinations have their own highlighted navigation item.
  function markDestination() {
    const active = links.find(link => link.hash && link.hash === location.hash &&
      link.pathname === location.pathname) || links.find(link => link.dataset.nav === current);
    for (const link of links) {
      link.classList.toggle('is-active', link === active);
      if (link === active) link.setAttribute('aria-current', link.hash ? 'location' : 'page');
      else link.removeAttribute('aria-current');
    }
    if (active && !nav.inert) {
      const bounds = active.getBoundingClientRect();
      if (bounds.bottom > innerHeight || bounds.top < 0) {
        nav.scrollTop += bounds.top - innerHeight / 2;
      }
    }
  }
  function syncNav(drawerOpen = false) {
    const mobile = compact.matches;
    const show = mobile && drawerOpen;
    body.classList.toggle('nav-open', show);
    main.inert = show;
    nav.inert = mobile && !show;
    mask.hidden = !show;
    close.hidden = !mobile;
    toggle.setAttribute('aria-expanded', String(mobile ? show : !body.classList.contains('compact-nav')));
    if (show) {
      nav.setAttribute('role', 'dialog');
      nav.setAttribute('aria-modal', 'true');
      close.focus();
    } else {
      nav.removeAttribute('aria-modal');
      nav.removeAttribute('role');
    }
    markDestination();
  }
  function dismissNav() {
    if (!body.classList.contains('nav-open')) return;
    syncNav();
    toggle.focus({ preventScroll: true });
  }
  toggle.hidden = false;
  toggle.addEventListener('click', () => {
    if (compact.matches) return syncNav(true);
    remember('imonitor:compact-nav', body.classList.toggle('compact-nav') ? '1' : '0');
    syncNav();
  });
  close.addEventListener('click', dismissNav);
  mask.addEventListener('click', dismissNav);
  nav.addEventListener('click', event => {
    if (event.target.closest('a')) dismissNav();
  });
  nav.addEventListener('keydown', event => {
    if (!body.classList.contains('nav-open')) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      dismissNav();
    } else if (event.key === 'Tab') {
      const items = nav.querySelectorAll('a[href], button:not([disabled]):not([hidden])');
      const first = items[0], last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
  });
  compact.addEventListener('change', () => {
    const focused = nav.contains(document.activeElement);
    syncNav();
    if (focused && nav.inert) toggle.focus();
  });
  window.addEventListener('hashchange', markDestination);
  shell.classList.add('has-drawer');
  syncNav();

  const dialog = document.getElementById('quick-search');
  const trigger = shell.querySelector('[data-search-open]');
  if (!dialog || !dialog.showModal) return;
  const input = dialog.querySelector('input');
  const options = document.getElementById('search-results');
  const status = dialog.querySelector('[role=status]');
  const normalize = value => value.normalize('NFKC').toLowerCase().replace(/ي/g, 'ی').replace(/ك/g, 'ک');
  const pages = links.map(link => ({
    title: link.title, icon: link.querySelector('svg'), url: link.href,
    kind: say('بخش', 'Page'), search: normalize(link.title + ' ' + link.dataset.nav)
  }));
  const monitors = links.find(link => link.dataset.nav === 'monitors');
  const tunnels = links.find(link => link.dataset.nav === 'tunnels');
  let index;
  let selected = -1;
  function select(position) {
    const list = options.children;
    if (!list.length) {
      input.removeAttribute('aria-activedescendant');
      selected = -1;
      return;
    }
    if (list[selected]) list[selected].setAttribute('aria-selected', 'false');
    selected = (position + list.length) % list.length;
    const row = list[selected];
    row.setAttribute('aria-selected', 'true');
    input.setAttribute('aria-activedescendant', row.id);
    row.scrollIntoView({ block: 'nearest', behavior: 'instant' });
  }
  function renderResults() {
    const terms = normalize(input.value).trim().split(/\s+/);
    const rows = document.createDocumentFragment();
    let count = 0;
    for (const entry of index) {
      if (!terms.every(term => entry.search.includes(term))) continue;
      if (++count > 60) continue;
      const option = document.createElement('a');
      option.setAttribute('role', 'option');
      option.setAttribute('aria-selected', 'false');
      option.tabIndex = -1;
      option.href = entry.url;
      option.id = 'quick-match-' + count;
      const label = document.createElement('span');
      label.textContent = entry.title;
      label.dir = 'auto';
      const hint = document.createElement('small');
      hint.textContent = entry.kind;
      option.append(entry.icon.cloneNode(true), label, hint);
      option.addEventListener('click', () => {
        dialog.close();
        if (entry.id && entry.url === location.href) {
          document.dispatchEvent(new CustomEvent('imonitor:show-check', { detail: { id: entry.id } }));
        }
      });
      rows.append(option);
    }
    options.replaceChildren(rows);
    status.textContent = count > 60
      ? say('۶۰ نتیجه اول نمایش داده شد. جستجو را دقیق‌تر کنید.', 'Showing the first 60 matches. Refine your search for more.')
      : count ? count + say(' نتیجه', ' results')
        : say('نتیجه‌ای یافت نشد. نام یا شناسه دیگری را امتحان کنید.', 'No results. Try another name or ID.');
    select(0);
  }
  function openSearch() {
    if (dialog.open || body.matches('.tour-open, .dialog-open, .nav-open') || document.querySelector('dialog[open]')) return;
    if (!index) {
      const checks = JSON.parse(dialog.dataset.searchIndex);
      index = pages.concat(checks.map(([id, label, kind]) => {
        const target = kind.toLowerCase() === 'tunnel' ? tunnels : monitors;
        return {
          id, title: label || id, icon: target.querySelector('svg'), kind: target.title,
          url: target.href + '#check-' + encodeURIComponent(id),
          search: normalize([id, label, kind, target.title].join(' '))
        };
      }));
    }
    input.value = '';
    dialog.showModal();
    renderResults();
    input.focus();
  }
  dialog.addEventListener('submit', event => {
    if (event.submitter && event.submitter === document.activeElement) return;
    event.preventDefault();
    options.children[selected]?.click();
  });
  dialog.addEventListener('click', event => {
    if (event.target !== dialog) return;
    const bounds = dialog.getBoundingClientRect();
    if (event.clientX < bounds.left || event.clientX > bounds.right ||
        event.clientY < bounds.top || event.clientY > bounds.bottom) dialog.close();
  });
  input.addEventListener('input', renderResults);
  input.addEventListener('keydown', event => {
    if (event.isComposing) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      select(selected + (event.key === 'ArrowDown' ? 1 : -1));
    } else if (event.key === 'Enter') {
      event.preventDefault();
      options.children[selected]?.click();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      dialog.close();
    }
  });
  trigger.hidden = false;
  if (/Mac|iPhone|iPad/.test(navigator.platform)) trigger.querySelector('kbd').textContent = '⌘ K';
  trigger.addEventListener('click', openSearch);
  document.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.isComposing || event.altKey) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      openSearch();
    }
  });
})();

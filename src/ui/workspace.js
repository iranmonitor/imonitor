/* Shared first-visit tour and accessible form helpers. */
(() => {
  'use strict';
  const fa = document.documentElement.lang === 'fa';
  const say = (persian, english) => fa ? persian : english;
  const shell = document.querySelector('[data-workspace-section]');
  if (!shell) return;
  document.querySelectorAll('time[data-unix]').forEach(element => {
    const timestamp = Number(element.dataset.unix);
    if (!Number.isFinite(timestamp) || timestamp <= 0) return;
    const date = new Date(timestamp * 1000);
    element.dateTime = date.toISOString();
    element.textContent = new Intl.DateTimeFormat(fa ? 'fa-IR' : 'en', { dateStyle: 'short', timeStyle: 'short' }).format(date);
  });

  // Associate legacy labels with their actual controls, including conditional panels.
  document.querySelectorAll('label:not([for])').forEach((label, index) => {
    const field = label.parentElement.querySelector('input:not([type="hidden"]), select, textarea');
    if (!field) return;
    if (!field.id) field.id = `imonitor-field-${index}`;
    label.htmlFor = field.id;
  });
  const monitorForm = document.querySelector('#monitorBuilder:not([data-tunnel-wizard])');
  if (monitorForm) {
    monitorForm.addEventListener('submit', event => {
      const mode = document.getElementById('monitorBuilderPanels')?.dataset.mode || 'simple';
      if (mode !== 'simple') return;
      const panel = [...monitorForm.querySelectorAll('[data-simple-kinds]')].find(item => !item.hidden);
      const target = panel?.querySelector('input[type="text"], textarea');
      if (!target || target.value.trim()) return;
      event.preventDefault();
      target.setCustomValidity(say('آدرس یا تنظیمات مقصد را وارد کنید.', 'Enter the target address or connection profile.'));
      target.reportValidity();
      target.addEventListener('input', () => target.setCustomValidity(''), { once: true });
    });
  }

  const sourceMode = document.getElementById('sourceIpMode');
  if (sourceMode) {
    const form = sourceMode.closest('form');
    const sourceFamily = document.getElementById('sourceIpFamily');
    const sourceProtocol = document.getElementById('sourceIpProtocol');
    const port = form.querySelector('[name="source_ip_match_port"]');
    const destination = form.querySelector('[name="source_ip_destination_ip"]');
    const source = form.querySelector('[name="source_ip_source_ip"]');
    const translate = form.querySelector('[name="source_ip_translate_ip"]');
    const updateSourceMode = () => {
      const paired = sourceMode.value === 'paired';
      sourceFamily.querySelector('[value="ipv6"]').disabled = paired;
      if (paired) sourceFamily.value = 'ipv4';
      form.querySelector('[data-source-ip-paired]').hidden = !paired;
      translate.disabled = !paired;
      const protocol = sourceProtocol.value.trim().toLowerCase();
      const transportPort = ['all', 'any', 'tcp', 'udp', '6', '17'].includes(protocol);
      port.disabled = !transportPort;
      const portLabel = form.querySelector(`label[for="${port.id}"]`);
      if (portLabel) portLabel.textContent = paired ? say('پورت مبدأ یا مقصد', 'Source or destination port') : say('پورت مقصد', 'Destination port');
      const ipv6 = sourceFamily.value === 'ipv6';
      destination.placeholder = paired ? '198.51.100.20' : ipv6 ? '2001:db8:2::/64' : '198.51.100.0/24';
      source.placeholder = ipv6 ? '2001:db8:1::10' : '203.0.113.10';
      translate.placeholder = '198.51.100.20';
      sourceProtocol.setCustomValidity(!paired && ['ah', '51'].includes(protocol) ? say('AH آدرس‌ها را احراز می‌کند و با SNAT سازگار نیست.', 'AH authenticates addresses and cannot be used with SNAT.') : '');
      document.getElementById('sourceIpModeHelp').textContent = paired
        ? say('فقط ترافیک محلی IPv4: بسته‌های خروجی به IP مقصد از IP مبدأ انتخابی ارسال می‌شوند و بسته‌های ورودی از آن IP به IP ترجمه برگشت بازنویسی می‌شوند. هر دو سرور باید قانون معکوس داشته باشند؛ این حالت SNAT معمولی نیست. پورت مبدأ یا مقصد فقط برای TCP، UDP یا all کاربرد دارد.', 'Local-origin IPv4 traffic only: outbound packets to Destination IP use the chosen Source IP; inbound packets from that IP have their source rewritten to Return Translate IP. Both peers need inverse rules. This differs from conventional SNAT. Source or destination port matching applies only to TCP, UDP, or all.')
        : say('SNAT آدرس مبدأ بسته‌های خروجی محلی یا فوروارد شده را به مقصد IP یا CIDR انتخابی تغییر می‌دهد؛ IPv4 و IPv6 پشتیبانی می‌شوند. IP مبدأ باید روی این سرور قابل استفاده باشد و مسیر برگشت به آن برسد. AH با SNAT سازگار نیست. پورت مقصد ۰ یعنی همه؛ پورت با all شامل TCP و UDP می‌شود.', 'SNAT rewrites local or forwarded outgoing packets to the chosen destination IP or CIDR, for IPv4 or IPv6. The source address must be usable by this server and have a return route. AH cannot use SNAT. Destination port 0 means all; choosing all with a port matches TCP and UDP.');
    };
    form.addEventListener('change', updateSourceMode);
    sourceProtocol.addEventListener('input', updateSourceMode);
    updateSourceMode();
  }

  const tourKey = `imonitor-tour-v2:${shell.dataset.account || 'admin'}`;
  const storage = {
    read: () => { try { return localStorage.getItem(tourKey); } catch (_) { return null; } },
    done: () => { try { localStorage.setItem(tourKey, 'done'); } catch (_) { /* The tour still closes. */ } }
  };
  const tourSteps = [
    ['overview', say('به iMonitor خوش آمدید', 'Welcome to iMonitor'), say('این پنل به شما کمک می‌کند سلامت سرویس‌ها را بررسی کنید و بین سرورها تونل بسازید. همه امکانات رایگان است. یک دور کوتاه با هم آشنا می‌شویم.', 'Check service health and connect your servers from one place. Every feature is free. Let’s take a short look around.')],
    ['overview', say('نمای کلی، نقطه شروع شما', 'Your overview'), say('تعداد مانیتورها و تونل‌ها، مصرف CPU، حافظه و شبکه این سرور را یک‌جا ببینید. برای ساخت اولین اتصال از دکمه‌های بالای صفحه شروع کنید.', 'See your monitors, tunnels, CPU, memory, and network usage together. The buttons at the top start your first check or connection.')],
    ['monitors', say('مانیتورینگ، بررسی یک سرویس', 'Monitoring checks a service'), say('برای یک وب‌سایت HTTPS، برای یک آدرس IP پینگ و برای یک پورت TCP انتخاب کنید. آدرس را وارد کنید و ذخیره کنید؛ نتیجه و تاریخچه در همین بخش دیده می‌شود.', 'Choose HTTPS for a website, ping for an IP address, or TCP for a service port. Add its address and save. Results and history appear in Monitoring.')],
    ['tunnels', say('تونل‌ها، یک فضای جداگانه', 'Tunnels have their own space'), say('راهنمای پنج‌مرحله‌ای از انتخاب دو سرور تا بررسی و ساخت همراه شماست. تونل دو سمت دارد؛ تنظیمات سمت دوم را هم باید وارد کنید. راهنمای آن در مرحله آخر آماده می‌شود.', 'Select endpoints, choose a protocol, configure addresses and profiles, then review the settings. A tunnel has two ends, so the second server also needs configuration. You’ll receive its setup guide before saving.')],
    ['tunnels', say('مشکل اتصال را بفهمید', 'Understand a connection problem'), say('در جدول تونل‌ها، عیب‌یابی را باز کنید. پینگ نشان می‌دهد سمت مقابل پاسخ می‌دهد یا نه؛ تست داخلی سرعت ارسال و دریافت را اندازه می‌گیرد. کلید مشترک تست باید روی هر دو سمت یکسان باشد.', 'Open Diagnostics from a tunnel’s row. Ping checks whether the other end responds; the built-in test measures upload and download. Save the same test key on both ends first.')],
    ['folders', say('مانیتورها را مرتب کنید', 'Keep things organized'), say('مانیتورهای یک پروژه یا منطقه را در پوشه قرار دهید تا در پنل و صفحه وضعیت عمومی راحت‌تر پیدا شوند.', 'Put monitors for a project or location into folders so they are easy to find in the panel and on the public status page.')],
    ['notifications', say('وقتی مشکلی پیش آمد، باخبر شوید', 'Know when something needs attention'), say('ربات تلگرام و مقصد پیام را در اطلاع‌رسانی وارد کنید و ارسال آزمایشی را امتحان کنید. چند شکست متوالی می‌تواند پیش از ارسال هشدار لازم باشد.', 'Add your Telegram bot and destination in Notifications, then send a test message. You can require repeated failures before an alert is sent.')],
    ['server-health', say('سلامت سرور و مسیر شبکه', 'Your server and network path'), say('مشخصات سیستم و نتیجه بررسی دسترسی به مقصدهای مختلف را اینجا ببینید. عدم پاسخ به یک بررسی به‌تنهایی دلیل قطع کامل مسیر نیست؛ متن نتیجه را بخوانید.', 'Review system information and reachability checks here. A missing response alone doesn’t prove that an entire path is down; read the result details.')],
    ['backups', say('یک نسخه امن از تنظیمات', 'Keep a copy of your settings'), say('قبل از تغییرهای مهم یک بکاپ بگیرید و کپی آن را خارج از سرور نگه دارید. تنظیمات مقصد و زمان‌بندی نسخه‌های بعدی در بخش بکاپ است.', 'Create a backup before important changes and keep a copy outside this server. Backup destinations and schedules live in Backups.')],
    ['network-controls', say('ابزارهای شبکه، وقتی لازم دارید', 'Network tools when you need them'), say('کنترل شبکه، IP مبدأ، پورت فورواردینگ و سوکت‌ها ابزارهای تخصصی‌تر هستند. تغییر آن‌ها می‌تواند ترافیک فعال را تحت تأثیر بگذارد؛ اول راهنما را بخوانید.', 'Network controls, source IPs, port forwarding, and sockets are more advanced tools. Changes can affect active traffic, so read the guides first.')],
    ['panel-settings', say('ظاهر و دسترسی، مطابق نیاز شما', 'Make the panel yours'), say('نام کاربری، رمز عبور، پورت، رنگ‌ها و برند صفحه وضعیت عمومی را در تنظیمات تغییر دهید. دکمه صفحه وضعیت، نمایی را نشان می‌دهد که دیگران می‌بینند.', 'Change your username, password, port, colors, and public-page branding in Panel Settings. The Public Status link shows the page visitors see.')],
    ['guide', say('همیشه یک راهنما دارید', 'Help is always here'), say('بخش راهنما، مثال‌های اتصال دو سرور و مراحل پیدا کردن خطا را دارد. از دکمه راهنما می‌توانید این آموزش را دوباره ببینید. حالا آماده‌اید شروع کنید.', 'Getting Started contains connection examples and troubleshooting steps. Use Help & Tour to replay this introduction at any time. You’re ready to begin.')]
  ];
  let activeTour = null;
  function startTour() {
    if (activeTour) return;
    const returnFocus = document.activeElement;
    const frame = document.querySelector('.frame');
    const overlay = document.createElement('div');
    overlay.className = 'tour-overlay';
    const panes = ['top', 'bottom', 'left', 'right'].map(side => {
      const pane = document.createElement('div');
      pane.className = 'tour-blur-pane';
      pane.dataset.side = side;
      pane.setAttribute('aria-hidden', 'true');
      overlay.append(pane);
      return pane;
    });
    const spotlight = document.createElement('div');
    spotlight.className = 'tour-spotlight';
    spotlight.setAttribute('aria-hidden', 'true');
    overlay.append(spotlight);
    const card = document.createElement('section');
    card.className = 'tour-card';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-modal', 'true');
    card.setAttribute('aria-labelledby', 'tourTitle');
    card.setAttribute('aria-describedby', 'tourDescription');
    overlay.append(card);
    document.body.append(overlay);
    const previousInert = frame ? frame.inert : false;
    if (frame) frame.inert = true;
    document.body.classList.add('tour-open');
    let step = 0;
    let highlight = null;
    let layoutFrame = 0;
    const place = (element, x, y, width, height) => {
      Object.assign(element.style, { left: `${x}px`, top: `${y}px`, width: `${Math.max(0, width)}px`, height: `${Math.max(0, height)}px` });
    };
    const position = () => {
      layoutFrame = 0;
      const width = document.documentElement.clientWidth;
      const height = window.innerHeight;
      const margin = 16;
      const gap = 18;
      const target = highlight?.getBoundingClientRect();
      const hole = target && target.width && target.height && target.right > 0 && target.left < width && target.bottom > 0 && target.top < height ? {
        left: Math.max(0, target.left - 7), top: Math.max(0, target.top - 7),
        right: Math.min(width, target.right + 7), bottom: Math.min(height, target.bottom + 7)
      } : null;
      spotlight.hidden = !hole;
      if (hole) {
        place(spotlight, hole.left, hole.top, hole.right - hole.left, hole.bottom - hole.top);
        place(panes[0], 0, 0, width, hole.top);
        place(panes[1], 0, hole.bottom, width, height - hole.bottom);
        place(panes[2], 0, hole.top, hole.left, hole.bottom - hole.top);
        place(panes[3], hole.right, hole.top, width - hole.right, hole.bottom - hole.top);
      } else {
        place(panes[0], 0, 0, width, height);
        panes.slice(1).forEach(pane => place(pane, 0, 0, 0, 0));
      }
      card.style.maxHeight = `${height - margin * 2}px`;
      const bounds = card.getBoundingClientRect();
      const clamp = (number, min, max) => Math.min(Math.max(number, min), Math.max(min, max));
      const centerX = hole ? (hole.left + hole.right) / 2 : width / 2;
      const centerY = hole ? (hole.top + hole.bottom) / 2 : height / 2;
      let left = clamp(centerX - bounds.width / 2, margin, width - bounds.width - margin);
      let top = clamp(centerY - bounds.height / 2, margin, height - bounds.height - margin);
      let side = 'floating';
      if (hole) {
        if (width - hole.right - gap - margin >= bounds.width) { left = hole.right + gap; side = 'right'; }
        else if (hole.left - gap - margin >= bounds.width) { left = hole.left - gap - bounds.width; side = 'left'; }
        else if (height - hole.bottom - gap - margin >= bounds.height) { top = hole.bottom + gap; side = 'below'; }
        else if (hole.top - gap - margin >= bounds.height) { top = hole.top - gap - bounds.height; side = 'above'; }
        else {
          const below = height - hole.bottom - gap - margin;
          const above = hole.top - gap - margin;
          const available = Math.max(below, above);
          if (available >= 180) {
            card.style.maxHeight = `${available}px`;
            top = below >= above ? hole.bottom + gap : margin;
            side = below >= above ? 'below' : 'above';
          }
        }
      }
      Object.assign(card.style, { left: `${left}px`, top: `${top}px` });
      card.dataset.placement = side;
    };
    const schedulePosition = event => {
      if (event?.type === 'resize') highlight?.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
      if (!layoutFrame) layoutFrame = requestAnimationFrame(position);
    };
    const observer = new ResizeObserver(schedulePosition);
    observer.observe(card);
    const close = () => {
      highlight?.classList.remove('tour-target');
      if (frame) frame.inert = previousInert;
      document.body.classList.remove('tour-open');
      document.removeEventListener('keydown', keys);
      window.removeEventListener('resize', schedulePosition);
      window.removeEventListener('scroll', schedulePosition, true);
      window.visualViewport?.removeEventListener('resize', schedulePosition);
      observer.disconnect();
      cancelAnimationFrame(layoutFrame);
      overlay.remove();
      storage.done();
      activeTour = null;
      if (returnFocus instanceof HTMLElement) returnFocus.focus({ preventScroll: true });
    };
    const draw = () => {
      highlight?.classList.remove('tour-target');
      const [section, title, description] = tourSteps[step];
      highlight = document.querySelector(`[data-nav="${section}"]`);
      highlight?.classList.add('tour-target');
      highlight?.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
      card.replaceChildren();
      const eyebrow = document.createElement('p');
      eyebrow.className = 'eyebrow';
      eyebrow.textContent = `${say('راهنمای پنل', 'PANEL GUIDE')} · ${step + 1} / ${tourSteps.length}`;
      const illustration = document.createElement('div');
      illustration.className = 'tour-illustration';
      illustration.setAttribute('aria-hidden', 'true');
      illustration.innerHTML = '<svg viewBox="0 0 72 72" fill="none"><rect x="8" y="10" width="56" height="52" rx="14" stroke="currentColor" stroke-width="1.5"/><path d="M25 10v52M8 28h56M33 40h21M33 47h14" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="16" cy="19" r="2" fill="currentColor"/></svg>';
      const heading = document.createElement('h2');
      heading.id = 'tourTitle';
      heading.textContent = title;
      const paragraph = document.createElement('p');
      paragraph.id = 'tourDescription';
      paragraph.textContent = description;
      const progress = document.createElement('div');
      progress.className = 'tour-progress';
      progress.setAttribute('aria-hidden', 'true');
      tourSteps.forEach((_, index) => {
        const dot = document.createElement('i');
        if (index === step) dot.className = 'is-active';
        progress.append(dot);
      });
      const actions = document.createElement('div');
      actions.className = 'tour-actions';
      const skip = document.createElement('button');
      skip.type = 'button';
      skip.className = 'ghost ghost--subtle';
      skip.textContent = say('رد کردن آموزش', 'Skip tour');
      skip.onclick = close;
      const back = document.createElement('button');
      back.type = 'button';
      back.className = 'ghost';
      back.textContent = say('قبلی', 'Back');
      back.disabled = step === 0;
      back.onclick = () => { step--; draw(); };
      const next = document.createElement('button');
      next.type = 'button';
      next.textContent = step === tourSteps.length - 1 ? say('شروع کنیم', 'Get started') : say('ادامه', 'Continue');
      next.onclick = () => { if (++step === tourSteps.length) close(); else draw(); };
      actions.append(skip, back, next);
      card.append(eyebrow, illustration, heading, paragraph, progress, actions);
      position();
      next.focus({ preventScroll: true });
    };
    const keys = event => {
      if (event.key === 'Escape') { event.preventDefault(); close(); }
      if (event.key !== 'Tab') return;
      const buttons = [...card.querySelectorAll('button:not(:disabled)')];
      if (event.shiftKey && document.activeElement === buttons[0]) {
        event.preventDefault(); buttons.at(-1).focus();
      } else if (!event.shiftKey && document.activeElement === buttons.at(-1)) {
        event.preventDefault(); buttons[0].focus();
      }
    };
    activeTour = overlay;
    document.addEventListener('keydown', keys);
    window.addEventListener('resize', schedulePosition);
    window.addEventListener('scroll', schedulePosition, true);
    window.visualViewport?.addEventListener('resize', schedulePosition);
    draw();
  }
  document.querySelectorAll('[data-start-tour]').forEach(button => button.addEventListener('click', startTour));
  // Runs once for each local browser/account; skipping marks the tour complete too.
  if (storage.read() !== 'done') window.setTimeout(startTour, 450);

})();

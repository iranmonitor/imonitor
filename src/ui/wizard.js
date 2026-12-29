/* The setup form also works as a conventional POST without JavaScript. */
(() => {
  'use strict';
  const fa = document.documentElement.lang === 'fa';
  const say = (persian, english) => fa ? persian : english;
  const wizard = document.querySelector('[data-tunnel-wizard]');
  if (!wizard) return;
  const field = name => wizard.querySelector(`[name="${name}"]`);
  const value = name => field(name)?.value.trim() || '';
  const steps = [...wizard.querySelectorAll('[data-wizard-step]')];
  const markers = [...wizard.querySelectorAll('[data-wizard-marker]')];
  const next = wizard.querySelector('[data-wizard-next]');
  const back = wizard.querySelector('[data-wizard-back]');
  const save = wizard.querySelector('[data-wizard-save]');
  const error = document.getElementById('tunnelWizardError');
  const protocolHelp = document.getElementById('tunnelProtocolHelp');
  const presetHelp = document.getElementById('tunnelPresetHelp');
  const secureChoice = document.getElementById('tunnelSecureProtocol');
  let step = 0;
  const explanations = {
    gre: say('GRE: سریع و سبک، بدون رمزگذاری. فایروال و ارائه‌دهنده باید پروتکل IP شماره 47 را در هر دو سمت اجازه دهند.', 'GRE: lightweight and fast, without encryption. Both host and provider firewalls must allow IP protocol 47.'),
    ipv4_ip_in_ip: say('IPv4 IP-in-IP: بسته IPv4 در بسته IPv4 قرار می‌گیرد. پروتکل IP شماره 4 باید در هر دو سمت باز باشد.', 'IPv4 IP-in-IP wraps IPv4 packets in IPv4. Allow IP protocol 4 on both ends.'),
    ipip: say('IPIP در لینوکس از پروتکل IP شماره 4 استفاده می‌کند. دو سمت باید همین حالت را انتخاب کنند.', 'Linux IPIP uses IP protocol 4. Choose the same mode on both ends.'),
    ipv6_encapsulation: say('IPv6 Encapsulation: IPv6 را روی مسیر IPv4 با پروتکل 41 حمل می‌کند. برای آدرس‌های داخل تونل از IPv6 استفاده کنید.', 'IPv6 encapsulation carries IPv6 over an IPv4 path using protocol 41. Use IPv6 tunnel addresses.'),
    etherip: say('EtherIP: اتصال لایه Ethernet با پروتکل 97. پشتیبانی اینترفیس و ماژول کرنل را در هر دو سرور بررسی کنید.', 'EtherIP carries Ethernet using protocol 97. Check kernel and interface support on both servers.'),
    encap: say('IP-in-IP روی GUE/UDP: به قابلیت GUE و تنظیم پورت یکسان در سمت مقابل نیاز دارد. اجازه UDP پورت انتخابی را بررسی کنید.', 'IP-in-IP over GUE/UDP requires GUE support and matching peer ports. Allow the selected UDP port.'),
    gretap: say('GRETAP: تونل Ethernet کرنل با پروتکل GRE شماره ۴۷. مسیر IPv4 یا IPv6 و پشتیبانی ماژول کرنل در هر دو سمت لازم است.', 'GRETAP is a kernel Ethernet tunnel using GRE, IP protocol 47. Both ends need matching IPv4 or IPv6 outer addresses and kernel support.'),
    vxlan: say('VXLAN: تونل Ethernet کرنل روی UDP، پورت پیش‌فرض ۴۷۸۹. VNI و پورت باید در هر دو سمت یکسان باشند.', 'VXLAN carries Ethernet through kernel UDP, default port 4789. Use the same VNI and port on both ends.'),
    geneve: say('GENEVE: تونل Ethernet کرنل روی UDP، پورت پیش‌فرض ۶۰۸۱. VNI و پورت یکسان لازم است. این راه‌اندازی قابل‌حمل از IP مبدأ مسیر سیستم استفاده می‌کند؛ IP محلی و اینترفیس انتخابی باید با آن مسیر یکسان باشند.', 'GENEVE carries Ethernet through kernel UDP, default port 6081. Use matching VNI and port. This portable setup uses the host route’s source IP; configured Local Outer and source interface must match that route.'),
    l2tp: say('L2TPv3: شناسه‌های تونل و نشست در دو سمت باید جفت شوند. UDP برای بیشتر تنظیمات مناسب است؛ این فرم سرور PPP/L2TP VPN ایجاد نمی‌کند.', 'L2TPv3 needs paired tunnel and session IDs. UDP is appropriate for most setups. This does not create a PPP/L2TP VPN server.'),
    esp: say('ESP / XFRM: راه‌اندازی دستی دو سرور با AES-CBC و HMAC-SHA256 و کلیدهای جداگانه HKDF. رمزگذاری، روش کلید و کلید مشترک باید در دو سمت یکسان باشند. پروتکل IP شماره ۵۰ باید باز باشد. برای شروع ساده‌تر، WireGuard پیشنهاد می‌شود.', 'ESP / XFRM sets up manual peers with AES-CBC, HMAC-SHA256, and separate HKDF keys. Both ends need matching cipher, derivation, and shared secret. Allow IP protocol 50. WireGuard is the simpler secure starting point.'),
    tun: say('TUN: حامل TCP، UDP یا ICMP را در دو سمت یکسان انتخاب کنید. TCP و UDP از IP محلی تنظیم‌شده استفاده می‌کنند؛ اینترفیس مبدأ انتخابی باید با مسیر سیستم به سمت مقابل یکسان باشد. در ICMP، IP محلی و اینترفیس مبدأ باید با مسیر سیستم یا قوانین IP مبدأ هماهنگ باشند؛ برنامه مغایرت را گزارش می‌دهد. BIP قدیمی فقط حالت سازگاری UDP است.', 'TUN: choose the same TCP, UDP, or ICMP transport on both ends. TCP and UDP bind the configured local address; a selected source interface must match the host route to the peer. ICMP uses the host route: Local Outer and source interface must match that route or source-IP rules, and mismatches are reported. Legacy BIP uses UDP compatibility.'),
    ssh: say('SSH TUN: به دسترسی SSH و PermitTunnel yes در sshd سمت مقابل نیاز دارد. کلید یا رمز معتبر وارد کنید. اتصال از IP محلی تنظیم‌شده استفاده می‌کند و اینترفیس مبدأ انتخابی باید با مسیر سیستم به سمت مقابل یکسان باشد. حامل TCP ممکن است در مسیرهای پرتأخیر سرعت کمتری داشته باشد.', 'SSH TUN needs SSH access and PermitTunnel yes on the remote sshd. Enter a valid key or password. SSH binds the configured local address; a selected source interface must match the host route to the peer. TCP transport can be slower on high-latency paths.'),
    reverse_ssh: say('Reverse SSH TUN منتظر اتصال آغازشده از سمت مقابل است؛ در سرور مقابل SSH TUN را انتخاب کنید. سرویس SSH این سرور و PermitTunnel yes باید جداگانه فعال شوند. اینترفیس مبدأ انتخابی باید با مسیر برگشت سیستم به سمت مقابل یکسان باشد. آدرس‌ها و اینترفیس‌های TUN دو سمت را بررسی کنید.', 'Reverse SSH TUN receives a connection initiated by the peer; choose SSH TUN on that peer. Configure this server’s SSH service and PermitTunnel yes separately. A selected source interface must match the host return route to the peer. Check the tunnel addresses and interfaces at both ends.'),
    wireguard: say('WireGuard: تونل رمزگذاری‌شده روی UDP. کلید عمومی سمت مقابل لازم است؛ کلید خصوصی هر سرور باید فقط روی همان سرور بماند.', 'WireGuard encrypts traffic over UDP. You need the peer’s public key. Keep each private key only on its own server.')
  };
  function updateProtocol() {
    const protocol = value('tunnel_protocol');
    const creating = value('auto_create_interface') !== '0';
    ['outer_remote', 'inner_local_cidr', 'inner_probe'].forEach(name => {
      const input = field(name);
      if (input) input.required = creating || (name === 'inner_local_cidr' && !!value('speedtest_token'));
    });
    const info = capabilities.get(protocol);
    protocolHelp.textContent = explanations[protocol] || info?.description || '';
    wizard.querySelectorAll('[data-tunnel-protocols]').forEach(container => {
      const show = container.dataset.tunnelProtocols.split(',').includes(protocol);
      container.hidden = !show;
      container.querySelectorAll('input, select, textarea').forEach(control => control.disabled = !show);
    });
    const lanes = wizard.querySelector('[data-tun-lanes]');
    if (lanes) {
      lanes.hidden = protocol !== 'tun' || !['tcp', 'icmp'].includes(value('tun_transport'));
      field('tun_lanes').disabled = lanes.hidden;
    }
    field('mtu').min = value('inner_local_cidr').includes(':') ? '1280' : '576';
    const peerKey = field('wireguard_peer_public_key');
    if (peerKey) peerKey.required = creating && protocol === 'wireguard';
    const username = field('ssh_username');
    if (username) username.required = creating && (protocol === 'ssh' || protocol === 'reverse_ssh');
    const espCipher = field('esp_cipher');
    const espDerivation = field('esp_key_derivation');
    const managedEsp = protocol === 'esp' && creating;
    const observingEsp = protocol === 'esp' && (!creating || value('esp_watchdog') === '0');
    wizard.querySelector('[data-esp-watchdog]').hidden = !managedEsp;
    field('esp_watchdog').disabled = !managedEsp;
    wizard.querySelector('[data-esp-external]').hidden = protocol !== 'esp' || creating;
    wizard.querySelector('[data-setup-hint]').hidden = observingEsp;
    wizard.querySelector('[data-observe-hint]').hidden = !observingEsp;
    save.textContent = observingEsp ? save.dataset.saveObserve : save.dataset.saveDefault;
    const savedLegacyEsp = !!value('original_check_id') && wizard.dataset.savedEspCipher === 'legacy_aes_gcm';
    espCipher?.setCustomValidity(creating && protocol === 'esp' && value('esp_cipher') !== 'aes_cbc_hmac_sha256' && !savedLegacyEsp
      ? say('AES-GCM با کلید ثابت خودکار ساخته نمی‌شود. هر دو سمت را به AES-CBC/HMAC و HKDF مهاجرت دهید یا حالت بررسی اینترفیس با مدیریت IKE بیرونی را انتخاب کنید.', 'Static-key AES-GCM cannot be created automatically. Migrate both peers to AES-CBC/HMAC with HKDF, or check an externally IKE-managed interface.') : '');
    espDerivation?.setCustomValidity(managedEsp && value('esp_cipher') === 'aes_cbc_hmac_sha256' && value('esp_key_derivation') !== 'hkdf_sha256'
      ? say('ESP خودکار به HKDF-SHA256 و کلید مشترک امن در هر دو سمت نیاز دارد.', 'Automatic ESP requires HKDF-SHA256 and a secure shared secret on both ends.') : '');
    const key = field('tunnel_key');
    if (key) {
      const secure = creating && protocol === 'esp' && value('esp_key_derivation') === 'hkdf_sha256';
      key.required = secure && !stored.has('tunnel_key');
      key.minLength = secure ? 32 : 0;
      key.maxLength = secure ? 128 : 256;
      key.pattern = secure ? '[!-~]{32,128}' : '.*';
      key.placeholder = secure ? say('کلید مشترک امن حداقل ۳۲ نویسه', 'Shared secret with at least 32 characters') : '100 or 0x100';
    }
    const advanced = wizard.querySelector('.tunnel-advanced-panel');
    if (advanced) advanced.hidden = ![...advanced.querySelectorAll('[data-tunnel-protocols]')].some(container => !container.hidden);
    showRequirements(protocol, info, creating, observingEsp);
  }
  function updatePeerGuide(config) {
    const protocol = config.protocol;
    const value = key => String(config[key] ?? '');
    const local = value('inner_local_cidr');
    const [localIp, prefix] = local.split('/');
    const peer = value('inner_probe');
    const missing = say('[راهنما: IP عمومی این سرور را وارد کنید]', '[Enter this server’s public IP]');
    const lines = [
      say('روی سرور B در بخش تونل‌ها وارد کنید:', 'On server B, open Tunnels and enter:'),
      `${say('پروتکل', 'Protocol')}: ${protocol === 'ssh' ? 'reverse_ssh' : protocol === 'reverse_ssh' ? 'ssh' : protocol}`,
      `${say('IP عمومی مقابل', 'Peer public IP')}: ${value('local_outer') || missing}`,
      `${say('IP عمومی محلی', 'Local public IP')}: ${value('outer_remote') || '—'}`,
      `${say('آدرس محلی داخل تونل', 'Local tunnel IP / CIDR')}: ${peer || '—'}${prefix ? '/' + prefix : ''}`,
      `${say('IP مقابل داخل تونل', 'Peer tunnel IP')}: ${localIp || '—'}`
    ];
    const paired = [['tun_transport','TUN transport'], ['transport_port','Transport port'], ['mtu','MTU'], ['ttl','TTL / Hop limit'], ['traffic_class','Traffic class'], ['vni','VNI'], ['tun_lanes','Parallel TUN streams']];
    paired.forEach(([name, label]) => { if (value(name)) lines.push(`${label}: ${value(name)}`); });
    if (value('listen_port')) lines.push(`Peer port: ${value('listen_port')}`);
    if (nodeDaemons.has(protocol)) lines.push(`Bundle: scripts/provision-${protocol}.sh → /etc/imonitor/peers/${protocol}/${value('interface')}`);
    if (protocol === 'l2tp') {
      lines.push(`Tunnel ID: ${value('l2tp_peer_tunnel_id') || say('خودکار', 'automatic')}`,
        `Peer tunnel ID: ${value('l2tp_tunnel_id') || say('خودکار', 'automatic')}`,
        `Session ID: ${value('l2tp_peer_session_id') || say('خودکار', 'automatic')}`,
        `Peer session ID: ${value('l2tp_session_id') || say('خودکار', 'automatic')}`,
        `Encapsulation: ${value('l2tp_encapsulation') || 'udp'}`);
    }
    if (protocol === 'wireguard') {
      lines.push(say('کلید عمومی سرور A را در Peer Public Key سرور B وارد کنید. کلید خصوصی A را کپی نکنید.', 'Put server A’s public key into Peer Public Key on B. Do not copy A’s private key.'),
        say('کلیدهای هر دو سرور را از راهنمای WireGuard در بخش آموزش بسازید.', 'Generate both servers’ key pairs using the WireGuard guide in Getting Started.'),
        `Allowed IPs: ${localIp ? localIp + (localIp.includes(':') ? '/128' : '/32') : '—'}`);
      if (config.wireguard_public_key) lines.push(`Peer public key: ${config.wireguard_public_key}`);
    }
    if (protocol === 'ssh' || protocol === 'reverse_ssh') lines.push(say('SSH TUN در سمت آغازکننده و Reverse SSH TUN در سمت دریافت‌کننده انتخاب شود. سرویس SSH و PermitTunnel yes را در سمت دریافت‌کننده فعال کنید.', 'Choose SSH TUN on the initiating server and Reverse SSH TUN on the receiving server. Enable the receiving server’s SSH service and PermitTunnel yes.'));
    if (protocol === 'esp') lines.push(`ESP cipher: ${value('esp_cipher') || 'aes_cbc_hmac_sha256'}`, `ESP key derivation: ${value('esp_key_derivation') || 'hkdf_sha256'}`);
    if (['vxlan', 'geneve'].includes(protocol)) {
      if (!value('vni')) lines.push('VNI: 42');
      if (!value('transport_port')) lines.push(`Transport port: ${protocol === 'vxlan' ? '4789' : '6081'}`);
    }
    if (config.configured_secrets?.includes('speedtest_token')) lines.push(`Speed-test port: ${value('speedtest_port') || '5201'}`);
    lines.push('', say('پروتکل یا پورت انتخابی را در فایروال هر دو سرور اجازه دهید؛ سپس هر دو سمت را ذخیره کنید.', 'Allow the chosen protocol or port in both firewalls, then save both ends.'));
    document.getElementById('tunnelPeerGuide').textContent = lines.join('\n');
  }
  function setPreset(name, apply = false) {
    wizard.querySelectorAll('[data-tunnel-preset]').forEach(button => {
      button.classList.toggle('is-selected', button.dataset.tunnelPreset === name);
      button.setAttribute('aria-pressed', String(button.dataset.tunnelPreset === name));
    });
    wizard.querySelector('[data-secure-preset]').hidden = name !== 'secure';
    const messages = {
      gaming: say('حامل UDP/GUE در کرنل، MTU ۱۴۰۰ و TTL ۶۴. مسیر بیرونی و داخل تونل IPv4 است. رمزگذاری ندارد؛ باز بودن پورت و MTU مناسب مسیر را بررسی کنید. تأخیر واقعی به مسیر شما بستگی دارد.', 'Kernel UDP/GUE with MTU 1400 and TTL 64. Outer and tunnel addresses must be IPv4. This is unencrypted; check firewall ports and path MTU. Actual latency depends on your route.'),
      secure: say('شروع پیشنهادی WireGuard روی UDP است. گزینه ESP شماره ۵۰ از AES-CBC/HMAC و کلیدهای HKDF استفاده می‌کند. کلیدهای سمت مقابل و تنظیمات فایروال قبل از اتصال لازم‌اند.', 'Start with WireGuard over UDP. The ESP protocol 50 alternative uses AES-CBC/HMAC with HKDF keys. Exchange peer keys and check both firewalls before connecting.'),
      custom: say('پروتکل و تنظیمات را خودتان انتخاب کنید. تغییر این گزینه به‌تنهایی تنظیمات فعلی را پاک نمی‌کند.', 'Choose the protocol and settings yourself. Selecting Custom keeps your current values.')
    };
    presetHelp.textContent = messages[name];
    if (apply && name === 'gaming') {
      selectProfile('performance', 'custom');
      field('tunnel_protocol').value = 'encap';
      field('mtu').value = '1400'; field('ttl').value = '64'; field('traffic_class').value = '0';
    } else if (apply && name === 'secure') {
      field('tunnel_protocol').value = secureChoice.value;
      if (secureChoice.value === 'esp') {
        field('esp_key_derivation').value = 'hkdf_sha256';
        field('esp_cipher').value = 'aes_cbc_hmac_sha256';
      }
    }
    if (apply) {
      field('tunnel_protocol').dispatchEvent(new Event('change', { bubbles: true }));
      updateProtocol();
    }
  }
  wizard.querySelectorAll('[data-tunnel-preset]').forEach(button => button.addEventListener('click', () => setPreset(button.dataset.tunnelPreset, true)));
  secureChoice.addEventListener('change', () => setPreset('secure', true));
  field('tunnel_protocol').addEventListener('change', event => { if (event.isTrusted) setPreset('custom'); });

  const $ = selector => wizard.querySelector(selector);
  const all = selector => [...wizard.querySelectorAll(selector)];
  const capabilities = new Map(), servers = new Map();
  const stored = new Set();
  const nodeDaemons = new Set(['openvpn', 'fastd', 'nebula', 'tinc', 'yggdrasil']);
  const endpoint = $('#tunnelDestination');
  const feedback = $('[data-validation]');
  const profiles = { performance: [], security: [] };
  const secrets = ['tunnel_key','speedtest_token','wireguard_private_key','wireguard_preshared_key','ssh_password','ssh_private_key'];
  let running = false, committed = null, generation = 0, validated = false, retryKey = '';
  let quick = true, lastProtocol = '', suggested = false, savedProtocol = '';
  const tr = (key, fallback) => !fa ? fallback : ({
    low_latency:'تأخیر کم', high_throughput:'گذر‌دهی بالا', low_resource:'مصرف پایین',
    balanced:'متوازن', high_stability:'پایداری بالا', custom:'سفارشی', standard:'معمولی',
    enhanced:'تقویت‌شده', strict:'سخت‌گیرانه', up:'در دسترس', down:'قطع', unverified:'تأیید نشده',
    online:'آنلاین', pending:'در انتظار', disabled:'غیرفعال', degraded:'ناپایدار'
  }[key] || fallback);
  function status(target, message, tone = '') {
    target.textContent = message;
    target.dataset.tone = tone;
  }
  function warn(message) {
    error.hidden = !message;
    error.textContent = message || '';
  }
  function nonce() {
    return [...crypto.getRandomValues(new Uint8Array(24))].map(n => n.toString(16).padStart(2,'0')).join('');
  }
  async function api(path, payload, method = 'POST', key) {
    const headers = { Accept:'application/json', 'X-iMonitor-Request':'1' };
    if (payload) headers['Content-Type'] = 'application/json';
    if (key) headers['Idempotency-Key'] = key;
    const result = await fetch('/api/v1' + path, {
      method: payload ? method : 'GET', body: payload && JSON.stringify(payload), headers,
      cache:'no-store', credentials:'same-origin', redirect:'error', signal:AbortSignal.timeout(30000)
    });
    const response = await result.json();
    if (!result.ok) throw Error(response.error?.message || ('HTTP ' + result.status));
    return response.data;
  }
  async function inventory(path) {
    let output = [];
    for (let offset = 0; offset < 2000; offset += 100) {
      const page = await api(path + '?limit=100&offset=' + offset);
      output.push(...page.items);
      if (output.length >= page.total || page.items.length < 100) break;
    }
    return output;
  }
  const stateText = node => [node.name, node.location, tr(node.status, node.status),
    node.latency_ms != null ? node.latency_ms + ' ms' : '',
    node.agent_status ? say('عامل','Agent') + ' ' + tr(node.agent_status, node.agent_status) : ''].filter(Boolean).join(' · ');
  function selectEndpoint() {
    const node = servers.get(endpoint.value);
    $('[data-test-server]').hidden = !node || node.status === 'disabled';
    field('outer_remote').readOnly = !!node;
    status($('[data-peer-state]'), node ? stateText(node) : '', node?.status === 'down' ? 'warn' : '');
    if (!node) return;
    field('outer_remote').value = node.address;
    if (quick && !value('label')) {
      field('label').value = node.name;
      field('label').dispatchEvent(new Event('input', {bubbles:true}));
    }
  }
  async function refreshPeers(preferred) {
    try {
      const items = await inventory('/servers');
      servers.clear();
      const selected = preferred || endpoint.value;
      endpoint.length = 1;
      for (const node of items) {
        if (node.id === 'local') status($('[data-local-state]'), stateText(node));
        else if (node.address) {
          servers.set(node.id, node);
          endpoint.add(new Option([node.name,node.location,tr(node.status,node.status)].filter(Boolean).join(' · '),node.id));
        }
      }
      if (servers.has(selected)) { endpoint.value = selected; selectEndpoint(); }
    } catch (e) {
      status($('[data-local-state]'), say('فهرست سرورها بارگیری نشد. IP را وارد کنید.', 'Server inventory unavailable. Enter a peer address.') + ' ' + e.message,'warn');
    }
  }
  endpoint.addEventListener('change', selectEndpoint);
  $('[data-test-server]').onclick = async function () {
    const node = servers.get(endpoint.value);
    if (!node) return;
    this.disabled = true;
    status($('[data-peer-state]'),say('بررسی…','Testing registered endpoint…'));
    try {
      const result = await api('/servers/' + encodeURIComponent(node.id) + '/connectivity', {});
      if (node.id === endpoint.value)
        status($('[data-peer-state]'),result.method.toUpperCase() + ' · ' + stateText(result), result.status === 'up' ? 'ok' : 'warn');
    } catch(e) { if (node.id === endpoint.value) status($('[data-peer-state]'), e.message, 'error'); }
    finally { this.disabled = false; }
  };
  const monitor = $('#tunnelMonitor'), register = $('[data-register-server]'), registered = $('[data-register-result]');
  $('[data-register]').ontoggle = async function () {
    if (!this.open) return;
    register.disabled = true;
    status(registered, say('در حال بارگذاری…', 'Loading monitors…'));
    try {
      const items = await inventory('/monitors');
      monitor.length = 0;
      for (const item of items) {
        if (!item.enabled || !item.address || !['icmp','tcp'].includes(item.kind) || [...servers.values()].some(n=>n.monitor_id===item.id)) continue;
        const entry = new Option(item.label + ' · ' + item.address,item.id);
        entry.dataset.label = item.label;
        monitor.add(entry);
      }
      register.disabled = !monitor.length;
      status(registered, monitor.length ? '' : say('ابتدا یک مانیتور پینگ یا TCP با IP اضافه کنید.', 'Add an enabled ping or TCP monitor with a literal IP first.'));
    } catch(e) { status(registered, e.message, 'error'); }
  };
  register.onclick = async () => {
    if (!monitor.value) return;
    register.disabled = true;
    const epoch = generation;
    try {
      const node = await api('/servers', {monitor_id:monitor.value, name:monitor.selectedOptions[0].dataset.label, location:$('#tunnelLocation').value},'POST',nonce());
      if (epoch !== generation) return;
      await refreshPeers(node.id);
      $('[data-register]').open = false;
    } catch(e) { status(registered, e.message, 'error'); register.disabled = false; }
  };
  function selectProfile(type, id) {
    const select = field(type + '_profile');
    if ([...select.options].some(option => option.value === id && !option.disabled)) select.value = id;
  }
  function explainProfiles(info, observing, changedProtocol) {
    const security = field('security_profile'), performance = field('performance_profile');
    for (const choice of security.options) choice.disabled = choice.value !== 'custom' &&
      (observing || !info?.security_profiles.includes(choice.value));
    for (const choice of performance.options) choice.disabled = observing && choice.value !== 'custom';
    if (observing) {
      selectProfile('performance','custom'); selectProfile('security','custom');
    } else if (changedProtocol || security.selectedOptions[0]?.disabled) {
      selectProfile('security','custom');
      if (!savedProtocol && quick) selectProfile('security','standard');
    }
    const plan = profiles.performance.find(p => p.id === performance.value);
    const protection = profiles.security.find(p => p.id === security.value);
    let perf = plan?.description || '';
    if (plan?.mtu) {
      const overlay = nodeDaemons.has(info?.id) || ['esp','ssh','reverse_ssh','tun'].includes(info?.id);
      perf += ' MTU ' + (overlay ? plan.overlay_mtu : plan.mtu) + ' · ' + plan.interval_secs + ' s · ' + plan.timeout_ms + ' ms';
      if (info?.id === 'tun' && !field('tun_lanes').disabled) perf += ' · ' + plan.tun_lanes + ' lanes';
    }
    status($('[data-performance-hint]'),perf);
    status($('[data-security-hint]'), protection?.description || '');
    const warning = $('[data-security-warning]');
    warning.hidden = !info?.warning;
    status(warning, info?.warning || '', 'warn');
  }
  function showRequirements(protocol, info, creating, observingEsp) {
    const isDaemon = nodeDaemons.has(protocol);
    const readOnly = !creating || observingEsp;
    const readiness = $('[data-protocol-ready]');
    const recommended = capabilities.get('wireguard')?.local_ready;
    const tools = info?.missing_tools?.length ? say('ابزارهای غایب','Missing tools') + ' · ' + info.missing_tools.join(', ')
        : info?.local_ready ? say('ابزارهای پایه نصب‌اند','Base tools found') : say('آمادگی تأیید نشد','Readiness unverified');
    status(readiness,[info?.requirements, info?.authentication, info?.warning, tools,
      protocol === 'ssh' && say('کلید میزبان را جداگانه تأیید و در known_hosts ثبت کنید.', 'Verify the host key independently and install it in the service account’s known_hosts or /etc/ssh/ssh_known_hosts.'),
      recommended && protocol === 'wireguard' && say('گزینه پیشنهادی رمزنگاری‌شده','Recommended encrypted option for this host.'),
      say('سازگاری سمت مقابل و کرنل را جداگانه تأیید کنید.', 'Check kernel support and peer compatibility separately.')
    ].filter(Boolean).join(' · '), info?.warning || !info?.local_ready ? 'warn' : '');
    const daemon = $('[data-daemon-info]');
    daemon.hidden = !isDaemon || readOnly;
    if (isDaemon) {
      const folder = '/etc/imonitor/peers/' + protocol + '/' + (value('interface') || 'INTERFACE');
      status(daemon, [
        say('دو IP بیرونی IPv4 لازم است. بسته‌های کلید را به عنوان root روی دو سرور نصب کنید.', 'Use two IPv4 outer addresses. Provision the matching peer bundles as root.'),
        'scripts/provision-' + protocol + '.sh · ' + folder,
        say('سمت A آدرس بیرونی کوچک‌تر است.', 'Bundle a belongs to the lower outer IPv4 address.'),
        protocol === 'yggdrasil' ? say('آدرس‌های IPv6 را از خروجی ابزار بخوانید.', 'Use the IPv6 addresses derived during provisioning.') : say('دو آدرس خصوصی در یک شبکه /30 وارد کنید.', 'Use the two host addresses of one private /30.')
      ].join('\n'));
    }
    const available = ['wireguard','openvpn','fastd','nebula','yggdrasil'].includes(protocol) ||
      (protocol === 'tun' && ['tcp','udp'].includes(value('tun_transport'))) ||
      (protocol === 'l2tp' && value('l2tp_encapsulation') === 'udp');
    $('[data-port-find]').hidden = !available || readOnly;
    $('[data-pair]').hidden = protocol === 'yggdrasil' || !creating;
    if (lastProtocol !== protocol) {
      // A key must never move between ESP, GRE and a TUN carrier.
      if (lastProtocol && !savedProtocol) field('tunnel_key').value = '';
      if (suggested) { field('inner_local_cidr').value = ''; field('inner_probe').value = ''; suggested = false; }
      status($('[data-pair-info]'),''); status($('[data-port-result]'),'');
    }
    field('mtu').max = isDaemon ? 1500 : 9000;
    if (isDaemon) field('mtu').min = 1280;
    for (const k of ['listen_port','transport_port']) field(k).placeholder = info?.default_port || say('خودکار','Automatic');
    field('interface').required = readOnly || isDaemon;
    if (!readOnly && value('enabled') === '0') save.textContent = say('ذخیره غیرفعال','Save disabled');
    else if (savedProtocol) save.textContent = say('ذخیره تغییرات','Save changes');
    else if (readOnly) save.textContent = save.dataset.saveObserve;
    for (const name of stored) if (secrets.includes(name)) field(name).placeholder = say('ذخیره شده','Stored · leave blank to keep');
    explainProfiles(info,readOnly,lastProtocol !== protocol);
    lastProtocol = protocol;
  }
  async function loadProfiles() {
    try {
      const [catalog, protocols] = await Promise.all([api('/profiles'),api('/protocols')]);
      for (const item of protocols) capabilities.set(item.id,item);
      for (const name of ['performance','security']) {
        profiles[name] = catalog[name];
        const select = field(name + '_profile');
        select.replaceChildren(...profiles[name].map(p=>new Option(tr(p.id,p.title), p.id)));
        select.value = 'custom';
      }
      if (quick && !savedProtocol && step < 3) selectProfile('performance','balanced');
      lastProtocol = '';
      updateProtocol();
    } catch(e) { status($('[data-protocol-ready]'), e.message, 'warn'); }
  }
  $('[data-available-port]').onclick = async function () {
    this.disabled = true;
    const protocol = value('tunnel_protocol');
    const transport = protocol === 'yggdrasil' || protocol === 'tun' && value('tun_transport') === 'tcp' ? 'tcp' : 'udp';
    const wildcard = value('outer_remote').includes(':') ? '::' : '0.0.0.0';
    const address = protocol === 'wireguard' ? wildcard : value('local_outer') || wildcard;
    const message = $('[data-port-result]');
    status(message, say('در حال بررسی…','Checking port availability…'));
    const epoch = generation;
    try {
      const {port} = await api('/tunnels/available-port', {transport,address});
      if (epoch !== generation || value('tunnel_protocol') !== protocol || step !== 2) return;
      field('listen_port').value = port;
      status(message, transport.toUpperCase() + ' ' + port + ' · ' + say('پورت رزرو نشده است. در سمت مقابل تنظیم کنید.', 'Available now. Set the matching peer port. This port is not reserved.'));
    } catch(e) { status(message, e.message,'error'); }
    finally { this.disabled = false; }
  };
  function suggestPair() {
    const protocol = value('tunnel_protocol');
    if (protocol === 'yggdrasil') return;
    const bytes = crypto.getRandomValues(new Uint8Array(4));
    const v6 = protocol === 'ipv6_encapsulation';
    const subnet = v6 ? 'fd' + bytes[0].toString(16).padStart(2,'0') + ':' + ((bytes[1]<<8)+bytes[2]).toString(16) + '::'
      : '10.' + (200 + bytes[1] % 50) + '.' + bytes[2] + '.';
    field('inner_local_cidr').value = subnet + (v6 ? '1/126' : '1/30');
    field('inner_probe').value = subnet + '2';
    suggested = true;
    status($('[data-pair-info]'),say('این پیشنهاد را در هر دو سرور بررسی کنید.', 'Suggested pair. Confirm this subnet is unused on both servers.'));
    updateProtocol();
  }
  $('[data-pair]').onclick = suggestPair;
  function generateSecret(name) {
    const key = field(name);
    if ((key.value || stored.has(name)) && !confirm(say('کلید را عوض می‌کنید؟','Rotate this key? The peer needs the new key too.'))) return;
    key.value = [...crypto.getRandomValues(new Uint8Array(32))].map(n=>n.toString(16).padStart(2,'0')).join('');
    key.dispatchEvent(new Event('input',{bubbles:true}));
    key.focus();
    status($('[data-draft-notice]'),'');
  }
  $('[data-generate-speedtest-token]').onclick = () => generateSecret('speedtest_token');
  $('[data-generate-esp-key]').onclick = () => generateSecret('tunnel_key');
  for (const name of ['speedtest_token','tunnel_key']) {
    const key = field(name), toggle = document.createElement('button');
    toggle.type = 'button'; toggle.className = 'ghost'; toggle.dataset.revealKey = name;
    toggle.textContent = wizard.dataset.reveal;
    key.after(toggle);
    toggle.onclick = () => {
      if (key.type === 'password' && !key.value) return key.focus();
      key.type = key.type === 'password' ? 'text' : 'password';
      toggle.textContent = key.type === 'password' ? wizard.dataset.reveal : wizard.dataset.conceal;
    };
  }
  function conceal() {
    for (const button of all('[data-reveal-key]')) {
      field(button.dataset.revealKey).type = 'password';
      button.textContent = wizard.dataset.reveal;
    }
  }
  field('clear_speedtest_token').onchange = () => {
    if (field('clear_speedtest_token').checked) field('speedtest_token').value = '';
  };
  $('[data-copy-peer-guide]').onclick = async () => {
    const text = $('#tunnelPeerGuide').textContent;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      status($('#tunnelPeerCopyStatus'),say('راهنما کپی شد.', 'Guide copied without credentials.'),'ok');
    } catch (_) {
      const range = document.createRange();
      range.selectNodeContents($('#tunnelPeerGuide'));
      window.getSelection()?.removeAllRanges(); window.getSelection()?.addRange(range);
      status($('#tunnelPeerCopyStatus'),say('متن انتخاب شد. از گزینه کپی مرورگر استفاده کنید.', 'Guide selected. Use your browser’s Copy command.'));
    }
  };

  // Only these settings can cross the template boundary in either direction.
  // Keep secrets, internal IDs and the public visibility flag out of exports.
  const portable = ('label tunnel_protocol outer_remote local_outer inner_probe inner_local_cidr source_interface ' +
    'auto_create_interface esp_watchdog esp_cipher esp_key_derivation mtu ttl traffic_class vni tun_lanes tun_transport ' +
    'transport_port listen_port l2tp_encapsulation wireguard_allowed_ips expected_operstate interval_secs ' +
    'require_bidirectional_traffic speedtest_port performance_profile security_profile').split(' ');
  function template() {
    const output = { format:'imonitor-tunnel-1' };
    for (const name of portable) if (!field(name).disabled && value(name)) output[name] = value(name);
    return output;
  }
  for (const button of all('[data-export-template]')) button.onclick = () => {
    const link = document.createElement('a');
    const url = URL.createObjectURL(new Blob([JSON.stringify(template(),null,2)], {type:'application/json'}));
    link.href = url; link.download = 'imonitor-tunnel.json'; link.click();
    setTimeout(() => URL.revokeObjectURL(url),1000);
  };
  function importDraft(data, copy = false) {
    if (running) return;
    const choice = data?.tunnel_protocol || data?.protocol;
    if (!data || typeof choice !== 'string' || ![...field('tunnel_protocol').options].some(o=>o.value===choice))
      throw Error(say('پروتکل الگو معتبر نیست.', 'Choose a valid iMonitor tunnel template.'));
    if (value('label') && !confirm(say('پیش‌نویس فعلی جایگزین شود؟','Replace the current draft?'))) return;
    $('#monitorFormReset').click();
    resetDraft(false);
    setMode(false);
    field('tunnel_protocol').value = choice;
    for (const name of portable) {
      const item = data[name];
      if (!['string','number','boolean'].includes(typeof item)) continue;
      const input = field(name);
      const entry = typeof item === 'boolean' ? String(+item) : String(item);
      if (input.tagName !== 'SELECT' || [...input.options].some(o=>o.value===entry)) input.value = entry;
    }
    field('enabled').value = '0';
    field('public_visible').value = '0';
    if (copy) {
      field('label').value = (data.label || choice).slice(0,145) + say(' کپی',' copy');
      field('inner_local_cidr').value = field('inner_probe').value = field('listen_port').value = '';
    }
    field('label').dispatchEvent(new Event('input',{bubbles:true}));
    updateProtocol();
    selectProfile('security', data.security_profile || 'custom');
    updateProtocol();
    status($('[data-draft-notice]'),say('پیش‌نویس خصوصی و غیرفعال است. IPها و کلیدها را بررسی کنید.', 'Private draft. Review addresses, add fresh credentials and enable it under Profiles when ready.'));
    showStep(0);
  }
  $('#tunnelImportFile').onchange = async function () {
    const file = this.files[0]; this.value = '';
    if (!file) return;
    try {
      if (file.size > 32768) throw Error('Maximum template size · 32 KiB');
      const data = JSON.parse(await file.text());
      importDraft(data.data || data);
    } catch(e) { warn(e instanceof SyntaxError ? say('JSON معتبر نیست.', 'Invalid JSON file.') : e.message); }
  };
  for (const edit of document.querySelectorAll('[data-edit-check]')) {
    const copy = document.createElement('button');
    copy.type = 'button'; copy.className = 'ghost'; copy.dataset.duplicateTunnel = '1';
    copy.textContent = say('تکثیر','Duplicate');
    edit.after(copy);
    copy.onclick = () => {
      try { importDraft({...JSON.parse(edit.dataset.editCheck),label:edit.dataset.editLabel}, true); }
      catch (_) { warn(say('امکان تکثیر نیست.', 'Unable to duplicate this configuration.')); }
    };
  }

  function renderReview(config, route) {
    const summary = $('[data-review]');
    summary.replaceChildren();
    const rows = [
      [say('نام','Connection'),config.label], ['ID',config.id], [say('پروتکل','Protocol'),config.protocol],
      [say('وضعیت','Activation'), config.enabled ? say('فعال','Enabled') : say('غیرفعال','Disabled')],
      [say('رابط','Interface'),config.interface], [say('رابط مبدأ','Parent'),config.source_interface],
      [say('مسیر بیرونی','Outer route'),route], [say('آدرس‌ها','Endpoints'),[config.local_outer || say('خودکار','Automatic'),config.outer_remote].filter(Boolean).join(' → ')],
      [say('شبکه داخل تونل','Tunnel addresses'),[config.inner_local_cidr,config.inner_probe].filter(Boolean).join(' → ')],
      [say('پورت محلی','Local port'),config.listen_port],[say('پورت مقصد','Peer port'),config.transport_port],
      ['MTU',config.mtu],['VNI',config.vni],['TTL',config.ttl],[say('جریان','Lanes'),config.tun_lanes],
      [say('فاصله بررسی','Interval'),config.interval_secs && config.interval_secs + ' s'],
      [say('پروفایل','Profiles'),[field('performance_profile'),field('security_profile')].map(f=>f.selectedOptions[0]?.textContent).join(' · ')],
      [say('مدیریت','Management'), !config.auto_create_interface || (config.protocol === 'esp' && !config.esp_watchdog)
        ? say('فقط بررسی','Observe only') : say('خودکار','Managed')],
      [say('دسترسی','Visibility'),config.public_visible ? say('عمومی','Public') : say('خصوصی','Private')],
      [say('کلید عمومی','WireGuard public key'),config.wireguard_public_key]
    ];
    for (const [label,text] of rows) {
      if (text === undefined || text === null || text === '') continue;
      const group = document.createElement('div'), term = document.createElement('dt'), entry = document.createElement('dd');
      term.textContent = label; entry.textContent = text;
      group.append(term,entry); summary.append(group);
    }
    updatePeerGuide(config);
    $('[data-copy-peer-guide]').disabled = false;
  }
  function payload() {
    const form = Object.fromEntries(new FormData(wizard));
    form.tunnel_protocol = value('tunnel_protocol');
    return {form};
  }
  async function preflight() {
    if (running || committed) return;
    const epoch = ++generation;
    validated = false; save.disabled = true;
    $('[data-recheck]').disabled = true;
    $('[data-copy-peer-guide]').disabled = true;
    $('#tunnelPeerGuide').textContent = '';
    $('#tunnelPeerCopyStatus').textContent = '';
    $('[data-review]').replaceChildren();
    status(feedback, say('بررسی تنظیمات و مسیر…','Checking configuration, conflicts and outer route…'));
    warn('');
    try {
      const result = await api('/tunnels/validate',payload());
      if (epoch !== generation || step !== 4) return;
      renderReview(result.configuration,result.outer_route);
      const ready = result.outer_route === 'available';
      const enabled = result.configuration.enabled;
      validated = !!result.valid && (!enabled || result.outer_route !== 'unavailable' || !result.configuration.auto_create_interface);
      save.disabled = !validated;
      status(feedback, !validated ? say('مسیر بیرونی در دسترس نیست. مبدأ و مسیر را بررسی کنید.', 'Outer route unavailable. Check the source address and parent link or save disabled.') :
        ready ? say('تنظیمات و مسیر تأیید شد. ارتباط پس از ذخیره بررسی می‌شود.', 'Configuration and local route checked. Peer connectivity will be tested after saving.') :
        say('تنظیمات معتبر است. مسیر بیرونی تأیید نشده است.', 'Configuration accepted. Outer route unverified.'), ready ? 'ok' : 'warn');
    } catch(e) { if (epoch === generation) status(feedback,e.message,'error'); }
    finally { if (epoch === generation) $('[data-recheck]').disabled = false; }
  }
  async function testPath(epoch) {
    const saved = committed;
    if (!saved?.enabled || !saved.inner_probe || epoch !== generation) return;
    const test = $('[data-test-path]');
    test.hidden = false; test.disabled = true;
    status(feedback,say('ذخیره شد. آزمایش از طریق رابط…','Saved. Probing the peer through the tunnel interface…'));
    try {
      const probe = await api('/tunnels/' + encodeURIComponent(saved.id) + '/test',{});
      if (epoch !== generation) return;
      const outcome = probe.reachable === true ? say('پاسخ سمت مقابل دریافت شد.','Tunnel peer responded.')
        : probe.reachable === false ? say('پاسخی نرسید. سمت مقابل و فایروال را بررسی کنید.', 'No reply. Check peer setup, route and firewall.')
        : say('وضعیت سمت مقابل تأیید نشده است.', 'Peer unverified. Check the interface and ping permissions.');
      status(feedback,[say('ذخیره شد.','Saved.'),outcome,probe.interface,
        probe.avg_latency_ms != null && probe.avg_latency_ms + ' ms',
        probe.packet_loss_percent != null && probe.packet_loss_percent + '% loss'].filter(Boolean).join(' · '), probe.reachable ? 'ok' : 'warn');
    } catch(e) { if (epoch === generation) status(feedback,say('ذخیره شد. آزمایش ناموفق بود.','Saved. Verification failed.') + ' ' + e.message,'warn'); }
    finally { test.disabled = false; }
  }
  $('[data-test-path]').onclick = () => testPath(generation);
  $('[data-recheck]').onclick = preflight;
  async function deploy() {
    if (!validated || running || committed) return;
    if (savedProtocol && !confirm(say('تغییرات اعمال شود؟ تغییر مسیر می‌تواند ارتباط را قطع کند.', 'Apply these changes? Forwarding changes can interrupt this tunnel.'))) return;
    const epoch = ++generation, original = value('original_check_id');
    running = true; wizard.inert = true;
    save.disabled = true;
    status(feedback,say('ذخیره تنظیمات…','Saving validated configuration…'));
    try {
      retryKey ||= nonce();
      const saved = await api(original ? '/tunnels/' + encodeURIComponent(original) : '/tunnels',payload(),original ? 'PATCH':'POST',retryKey);
      if (epoch !== generation) return;
      committed = saved;
      for (const name of secrets) field(name).value = '';
      renderReview(saved);
      save.hidden = back.hidden = $('[data-recheck]').hidden = true;
      $('[data-view-tunnels]').hidden = false;
      status(feedback,saved.enabled ? say('ذخیره شد. در انتظار بررسی عامل…','Saved. Waiting for a fresh agent check…') : say('تنظیمات به صورت غیرفعال ذخیره شد.', 'Configuration saved disabled.'),'ok');
    } catch(e) {
      if (epoch === generation) { status(feedback,e.message + ' · ' + say('قبل از تلاش دوباره وضعیت تونل را بررسی کنید.', 'Check the tunnel list before retrying.'),'error'); save.disabled = false; }
      return;
    } finally { running = false; wizard.inert = false; }
    if (!committed.enabled) return;
    const path = '/tunnels/' + encodeURIComponent(committed.id) + '/health';
    for (const ms of [900,1500,2500,4000]) {
      await new Promise(resolve=>setTimeout(resolve,ms));
      if (epoch !== generation) return;
      try {
        const report = await api(path);
        if (epoch !== generation) return;
        if (report.status !== 'pending') {
          status(feedback,say('ذخیره شد. وضعیت عامل','Saved. Agent status') + ' · ' + tr(report.status,report.status),report.status === 'up' ? 'ok':'warn');
          break;
        }
      } catch (_) { break; }
    }
    if (epoch !== generation) return;
    if (committed.inner_probe) await testPath(epoch);
    else status(feedback,say('ذخیره شد. برای بررسی اتصال، IP داخلی سمت مقابل لازم است.', 'Saved. Set an inner peer address to verify the path.'),'warn');
  }

  function setMode(fast) {
    quick = fast;
    for (const button of all('[data-mode-select]')) button.setAttribute('aria-pressed',String((button.dataset.modeSelect === 'quick') === fast));
    for (const detail of all('.wizard-settings details:not(.speedtest-settings)')) detail.open = !fast;
    if (savedProtocol || committed) return;
    selectProfile('performance', fast ? 'balanced' : 'custom');
    selectProfile('security', fast ? 'standard' : 'custom');
    updateProtocol();
    if (step === 4) preflight();
  }
  for (const button of all('[data-mode-select]')) button.onclick = () => setMode(button.dataset.modeSelect === 'quick');
  function showStep(index, focus = true) {
    if (running || committed) return;
    step = Math.min(Math.max(index,0),steps.length-1);
    conceal();
    steps.forEach((panel,i) => panel.hidden = i !== step);
    markers.forEach((marker,i) => {
      marker.classList.toggle('is-complete', i < step);
      if (i === step) marker.setAttribute('aria-current','step');
      else marker.removeAttribute('aria-current');
    });
    warn('');
    back.disabled = step === 0;
    next.hidden = step === 4;
    save.hidden = step !== 4;
    if (step === 2 && quick && !savedProtocol && value('auto_create_interface') === '1' &&
      !value('inner_local_cidr') && !value('inner_probe')) suggestPair();
    if (step === 4) preflight();
    else { validated = false; ++generation; }
    if (focus) {
      const panel = steps[step];
      panel.tabIndex = -1;
      panel.setAttribute('aria-label',markers[step].textContent);
      panel.focus({preventScroll:true});
      panel.scrollIntoView({block:'nearest'});
    }
  }
  function validate(index) {
    updateProtocol();
    if (!index && !value('check_id') && value('label')) {
      field('check_id').value = 'tunnel-' + nonce().slice(0,10);
      field('check_id').dispatchEvent(new Event('input',{bubbles:true}));
    }
    const invalid = [...steps[index].querySelectorAll('input,select,textarea')].find(el=>!el.disabled && !el.checkValidity());
    if (invalid) {
      showStep(index);
      const details = invalid.closest('details');
      if (details) details.open = true;
      invalid.reportValidity(); return false;
    }
    if (index === 0 && value('outer_remote') && value('outer_remote') === value('local_outer')) {
      showStep(index); warn(say('آدرس بیرونی دو سمت باید متفاوت باشد.', 'Choose two different outer addresses.')); return false;
    }
    if (index === 1 && value('auto_create_interface') === '1') {
      if (value('tunnel_protocol') === 'etherip') {
        showStep(index); warn(say('EtherIP تنها برای رابط موجود است.', 'Choose an existing interface in Endpoints for EtherIP.')); return false;
      }
      if (nodeDaemons.has(value('tunnel_protocol')) && (!value('local_outer') || [value('local_outer'),value('outer_remote')].some(ip=>ip.includes(':')))) {
        showStep(0); warn(say('دو آدرس IPv4 بیرونی را انتخاب کنید.', 'Choose explicit IPv4 addresses for both endpoints.')); return false;
      }
    }
    if (index === 2 && value('inner_probe') && value('inner_local_cidr').split('/')[0] === value('inner_probe')) {
      showStep(index); warn(say('دو IP داخل تونل متفاوت باشند.', 'The two ends need different tunnel IP addresses.')); return false;
    }
    return true;
  }
  next.onclick = () => { if (validate(step)) showStep(step+1); };
  back.onclick = () => showStep(step-1);
  wizard.noValidate = true;
  wizard.addEventListener('submit',event => {
    event.preventDefault();
    if (step !== 4) return next.click();
    if (running || committed || !validated) return;
    for (let i=0;i<steps.length;i++) if (!validate(i)) return;
    deploy();
  });
  wizard.addEventListener('input', event => {
    retryKey = '';
    if (['inner_probe','inner_local_cidr'].includes(event.target.name)) suggested = false;
    if (event.target.name === 'speedtest_token') field('clear_speedtest_token').checked = false;
    if (['mtu','tun_lanes','interval_secs'].includes(event.target.name)) selectProfile('performance','custom');
    if (event.target.name === 'label' || event.target.name === 'check_id') updateProtocol();
  });
  wizard.addEventListener('change', () => { retryKey=''; updateProtocol(); });
  function resetDraft(defaults) {
    ++generation;
    delete wizard.dataset.savedEspCipher;
    stored.clear(); savedProtocol = lastProtocol = retryKey = '';
    suggested = validated = false; committed = null;
    for (const name of secrets) {
      field(name).value = ''; field(name).placeholder = field(name).dataset.initialHint || '';
    }
    for (const name of ['original_check_id','ip_version','timeout_ms','min_rx_packets_delta','min_tx_packets_delta']) {
      field(name).value = ({ip_version:'any',timeout_ms:'3000',min_rx_packets_delta:'1',min_tx_packets_delta:'1'})[name] || '';
    }
    field('check_id').readOnly = field('outer_remote').readOnly = false;
    field('tunnel_protocol').disabled = false;
    for (const button of all('[data-tunnel-preset]')) button.disabled = false;
    $('[data-stored-keys]').hidden = $('[data-clear-speed]').hidden = $('[data-view-tunnels]').hidden = $('[data-test-path]').hidden = true;
    $('[data-recheck]').hidden = back.hidden = false;
    $('[data-draft-notice]').textContent = '';
    endpoint.value = '';
    selectEndpoint();
    if (defaults) {
      field('tunnel_protocol').value = 'wireguard';
      field('tunnel_protocol').dispatchEvent(new Event('change',{bubbles:true}));
      setPreset('secure');
    } else setPreset('custom');
    setMode(defaults);
    showStep(0,false);
  }
  wizard.addEventListener('reset', () => {
    // A reset can be the synchronous first half of "edit another row".
    // The editor must be able to populate the new protocol before it locks again.
    field('tunnel_protocol').disabled = false;
    savedProtocol = '';
    const epoch = ++generation;
    queueMicrotask(() => { if (epoch === generation) resetDraft(true); });
  });
  wizard.addEventListener('imonitor:edit', event => {
    ++generation;
    committed = null; validated = suggested = false; retryKey = '';
    savedProtocol = value('tunnel_protocol');
    stored.clear();
    for (const name of event.detail?.stored || []) if (secrets.includes(name)) stored.add(name);
    for (const name of secrets) { field(name).value=''; field(name).placeholder=field(name).dataset.initialHint || ''; }
    field('check_id').readOnly = field('tunnel_protocol').disabled = true;
    for (const button of all('[data-tunnel-preset]')) button.disabled = true;
    $('[data-stored-keys]').hidden = !stored.size;
    $('[data-clear-speed]').hidden = !stored.has('speedtest_token');
    $('[data-view-tunnels]').hidden = $('[data-test-path]').hidden = true;
    $('[data-recheck]').hidden = back.hidden = false;
    $('[data-draft-notice]').textContent = say('برای تغییر پروتکل از تکثیر استفاده کنید.', 'Duplicate this tunnel to change its protocol or identifier.');
    field('outer_remote').readOnly = false;
    endpoint.value = [...servers.values()].find(server => server.address === value('outer_remote'))?.id || '';
    selectEndpoint();
    setMode(false);
    setPreset('custom');
    selectProfile('performance','custom'); selectProfile('security','custom');
    updateProtocol(); showStep(0);
  });
  for (const name of secrets) field(name).dataset.initialHint = field(name).placeholder;
  resetDraft(true);
  loadProfiles();
  refreshPeers();
})();

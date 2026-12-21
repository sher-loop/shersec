/* SherSec web panel. Served by the phone; talks only to its own /api. No inline scripts, and nothing is parsed as HTML:
   device names, banners and evidence come from the network and are always inserted as text. */
'use strict';
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const SEV_VAR = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' };
  const SEV_NAME = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Info' };
  const NAV = [
    ['dashboard', 'Dashboard', 'dashboard'],
    ['devices', 'Devices', 'devices'],
    ['vulns', 'Vulnerabilities', 'shield'],
    ['scans', 'Scan log', 'clock'],
    ['map', 'Network map', 'map'],
    ['settings', 'Settings', 'gear'],
  ];
  const VIEWS = NAV.map(n => n[0]);
  let ICONS = { menu: 'M4 6.5h16 M4 12h16 M4 17.5h16', close: 'M6 6l12 12 M18 6L6 18' };
  let TYPES = {};

  const store = {
    get(k) { try { return localStorage.getItem('shersec.' + k); } catch (_) { return null; } },
    set(k, v) { try { localStorage.setItem('shersec.' + k, v); } catch (_) { /* private mode */ } },
  };

  const S = {
    authed: false, online: true, starting: false,
    meta: null, state: null, stateAt: 0, scans: [], detail: null, detailText: '', detailAt: 0,
    current: 'live', view: 'dashboard', drawer: null, factsOpen: false, policy: '', range: '', rangeInfo: null,
    dev: { q: '', type: 'ALL', sort: store.get('sort') || 'ip' },
    vul: { q: '', sev: new Set(SEVS), kev: false, hidden: false, open: new Set() },
    map: { type: 'ALL' },
    log: { q: '', net: '', type: '' },
  };
  const $ = id => document.getElementById(id);
  const root = document.documentElement;

  // ---------- DOM helpers ----------
  function el(tag, props, ...kids) {
    const svg = tag.startsWith('svg:');
    const n = svg ? document.createElementNS(NS, tag.slice(4)) : document.createElement(tag);
    if (props) {
      for (const k of Object.keys(props)) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') n.setAttribute('class', v);
        else if (k === 'style' && typeof v === 'object') { for (const s of Object.keys(v)) n.style.setProperty(s, v[s]); }
        else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2), v);
        else n.setAttribute(k, v === true ? '' : String(v));
      }
    }
    add(n, kids);
    return n;
  }
  function add(n, kids) {
    for (const k of kids) {
      if (k == null || k === false || k === '') continue;
      if (Array.isArray(k)) add(n, k);
      else n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
  }
  function icon(name, cls) {
    const d = ICONS[name] || (TYPES[name] && TYPES[name].icon) || (/[\d\s]/.test(name || '') ? name : '');
    const s = document.createElementNS(NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor'); s.setAttribute('stroke-width', '1.8');
    s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round'); s.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS(NS, 'path');
    p.setAttribute('d', d);
    s.append(p);
    return s;
  }

  // ---------- formatting ----------
  const DTF = new Intl.DateTimeFormat(undefined, { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const TF = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
  const DF = new Intl.DateTimeFormat(undefined, { weekday: 'short', day: '2-digit', month: 'short', year: 'numeric' });
  const SDF = new Intl.DateTimeFormat(undefined, { weekday: 'short', day: 'numeric', month: 'short' });
  const fmtDT = ms => (ms ? DTF.format(new Date(ms)) : '—');
  const fmtT = ms => (ms ? TF.format(new Date(ms)) : '—');
  const fmtN = n => (typeof n === 'number' ? n.toLocaleString() : String(n ?? '—'));
  const p1 = x => (x == null ? '—' : Number(x).toFixed(1));
  const plural = (n, w, ws) => `${n} ${n === 1 ? w : (ws || w + 's')}`;
  const pad2 = n => String(n).padStart(2, '0');
  function fmtDur(ms) {
    if (!(ms > 0)) return '—';
    const s = Math.round(ms / 1000);
    if (s < 60) return s + 's';
    const m = Math.floor(s / 60);
    if (m < 60) return `${m}m ${pad2(s % 60)}s`;
    return `${Math.floor(m / 60)}h ${pad2(m % 60)}m`;
  }
  function dayKey(d) { return d.getFullYear() * 10000 + d.getMonth() * 100 + d.getDate(); }
  function dayLabel(ms) {
    const d = new Date(ms), t = new Date(), y = new Date();
    y.setDate(t.getDate() - 1);
    if (dayKey(d) === dayKey(t)) return 'Today';
    if (dayKey(d) === dayKey(y)) return 'Yesterday';
    return DF.format(d);
  }
  /** Today / Yesterday / "Wed 16 Dec" for tight lists. */
  function shortDay(ms) {
    const l = dayLabel(ms);
    return l === 'Today' || l === 'Yesterday' ? l : SDF.format(new Date(ms));
  }
  const serverNow = () => (S.state ? S.state.time + (Date.now() - S.stateAt) : Date.now());
  function ago(ms) {
    const s = Math.max(0, Math.round((serverNow() - ms) / 1000));
    if (s < 60) return 'just now';
    const m = Math.round(s / 60);
    if (m < 60) return m + ' min ago';
    const h = Math.round(m / 60);
    if (h < 48) return h + ' h ago';
    return Math.round(h / 24) + ' days ago';
  }
  function ipKey(ip) {
    const p = String(ip).split('.').map(Number);
    return p.length === 4 && p.every(x => x >= 0 && x <= 255) ? ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3] : Number.MAX_SAFE_INTEGER;
  }
  function safeUrl(u) {
    try {
      const x = new URL(u, location.href);
      return x.protocol === 'http:' || x.protocol === 'https:' ? x.href : null;
    } catch (_) { return null; }
  }
  const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

  // ---------- theme ----------
  const HEX = /^#[0-9a-f]{6}$/i;
  function lum(hex) {
    const n = parseInt(hex.slice(1), 16);
    const ch = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * ch((n >> 16) & 255) + 0.7152 * ch((n >> 8) & 255) + 0.0722 * ch(n & 255);
  }
  const textOn = hex => (lum(hex) > 0.42 ? '#111111' : '#FFFFFF');
  function applyPalette(p) {
    if (!p) return;
    const vars = {
      bg: 'bg', panel: 'panel', line: 'line', line2: 'line2', dim: 'dim', mid: 'mid', fg: 'fg', strong: 'strong',
      accent: 'accent', onAccent: 'on-accent', crit: 'crit', high: 'high', med: 'med', low: 'low', info: 'info', ok: 'ok',
    };
    for (const k of Object.keys(vars)) if (HEX.test(p[k] || '')) root.style.setProperty('--' + vars[k], p[k]);
    for (const k of ['crit', 'high', 'med', 'low', 'info', 'ok']) if (HEX.test(p[k] || '')) root.style.setProperty('--on-' + k, textOn(p[k]));
    root.dataset.cyber = p.cyber ? '1' : '0';
    root.dataset.dark = p.dark === false ? '0' : '1';
    const tc = document.querySelector('meta[name="theme-color"]');
    if (tc && HEX.test(p.bg || '')) tc.setAttribute('content', p.bg);
    store.set('palette', JSON.stringify(p));
  }
  function pickPalette() {
    const pals = (S.meta && S.meta.palettes) || [];
    const choice = store.get('theme') || 'phone';
    const id = choice === 'phone' ? ((S.state && S.state.theme) || (S.meta && S.meta.theme)) : choice;
    return pals.find(p => p.id === id) || pals[0];
  }

  // ---------- API ----------
  class AuthError extends Error {}
  async function api(path, opts = {}) {
    const init = { method: opts.method || 'GET', credentials: 'same-origin', cache: 'no-store', headers: {} };
    if (init.method !== 'GET') init.headers['X-SherSec'] = '1';
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    let res;
    try { res = await fetch(path, init); } catch (e) { setOnline(false); throw e; }
    setOnline(true);
    if (res.status === 401 && !opts.login) {
      if (S.authed) showLogin('Your session ended. Log in again.');
      throw new AuthError('auth');
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
    return { ok: res.ok, status: res.status, data, text };
  }
  function setOnline(v) {
    if (S.online === v) return;
    S.online = v;
    $('offline').hidden = v;
    if (S.authed) render();
  }

  async function refreshState() {
    const r = await api('/api/state');
    if (r.ok && r.data) { S.state = r.data; S.stateAt = Date.now(); }
  }
  async function loadScans() {
    const r = await api('/api/scans');
    if (r.ok && Array.isArray(r.data)) S.scans = r.data;
  }
  async function loadDetail() {
    const r = await api('/api/scans/' + encodeURIComponent(S.current));
    S.detailAt = Date.now();
    if (r.ok && r.data) {
      if (r.text !== S.detailText) { S.detailText = r.text; S.detail = r.data; }
    } else if (r.status === 404) {
      S.detail = null; S.detailText = '';
      if (S.current !== 'live') { S.current = 'live'; await loadDetail(); }
    }
  }

  // ---------- polling ----------
  let pollT = 0, lastSig = '';
  function stopPolling() { clearTimeout(pollT); pollT = 0; }
  function kick(ms = 300) { if (S.authed) { stopPolling(); pollT = setTimeout(tick, ms); } }
  async function tick() {
    pollT = 0;
    if (!S.authed) return;
    const prev = S.state;
    try {
      await refreshState();
      const cur = S.state, ps = prev && prev.scan, cs = cur.scan;
      const finished = ps && ps.running && !cs.running;
      if (!prev || prev.latestId !== cur.latestId || prev.scanCount !== cur.scanCount || finished) await loadScans();
      const following = S.current === 'live' || (cs.running && String(S.current) === String(cs.id));
      if (following) {
        const changed = !ps || ps.id !== cs.id || ps.running !== cs.running || ps.hosts !== cs.hosts || ps.phase !== cs.phase || ps.saved !== cs.saved;
        const stale = cs.running && Date.now() - S.detailAt > 6000;
        if (changed || stale) await loadDetail();
      }
      if ((store.get('theme') || 'phone') === 'phone' && prev && prev.theme !== cur.theme) applyPalette(pickPalette());
      renderIfChanged();
    } catch (e) {
      if (e instanceof AuthError) return;
    }
    if (!S.authed) return;
    const running = S.state && S.state.scan && S.state.scan.running;
    pollT = setTimeout(tick, document.hidden ? 15000 : running ? 2000 : S.online ? 8000 : 4000);
  }
  function signature() {
    const st = S.state ? Object.assign({}, S.state, { time: 0 }) : null;
    return JSON.stringify([S.view, st, S.scans.length, S.scans[0] && S.scans[0].id, S.detailText.length, S.detail && S.detail.id, S.online]);
  }
  // A redraw closes an open drop-down list, so live updates wait until a choice is made (10 s at most).
  let choosing = 0;
  function renderIfChanged() {
    if (Date.now() - choosing < 10000) return;
    const sig = signature();
    if (sig !== lastSig) render();
    else renderNav();
  }

  // ---------- login ----------
  let lockTimer = 0;
  function showLogin(msg) {
    S.authed = false;
    stopPolling();
    $('app').hidden = true;
    $('login').hidden = false;
    $('login-err').textContent = msg || '';
    showPassword(false);
    setTimeout(() => $('pw').focus(), 30);
  }
  function lockCountdown(seconds) {
    const btn = $('login-btn');
    clearInterval(lockTimer);
    let left = seconds;
    btn.disabled = true;
    const show = () => { $('login-err').textContent = `Too many wrong passwords. Try again in ${left}s.`; };
    show();
    lockTimer = setInterval(() => {
      left -= 1;
      if (left <= 0) { clearInterval(lockTimer); btn.disabled = false; $('login-err').textContent = ''; return; }
      show();
    }, 1000);
  }
  function showPassword(on) {
    $('pw').type = on ? 'text' : 'password';
    $('pw-eye').textContent = on ? 'Hide' : 'Show';
    $('pw-eye').setAttribute('aria-pressed', on ? 'true' : 'false');
  }
  async function doLogin(ev) {
    ev.preventDefault();
    const password = $('pw').value;
    const err = $('login-err');
    if (!password) { err.textContent = 'Enter the password.'; return; }
    const btn = $('login-btn');
    btn.disabled = true;
    let locked = false;
    try {
      const r = await api('/api/login', { method: 'POST', body: { password }, login: true });
      if (r.ok) { err.textContent = ''; showPassword(false); await enter(); $('pw').value = ''; return; }
      const d = r.data || {};
      if (r.status === 401) {
        const left = d.attemptsLeft;
        err.textContent = left > 0 ? `Wrong password. ${plural(left, 'try', 'tries')} left before a short lock.` : 'Wrong password.';
      } else if (r.status === 429 && d.retryIn) {
        locked = true;
        lockCountdown(d.retryIn);
      } else {
        err.textContent = d.error || `Login failed (${r.status}).`;
      }
      $('pw').select();
    } catch (_) {
      err.textContent = "Can't reach the phone.";
    } finally {
      if (!locked) btn.disabled = false;
    }
  }
  async function logout() {
    try { await api('/api/logout', { method: 'POST' }); } catch (_) { /* offline */ }
    S.detail = null; S.detailText = ''; S.scans = []; S.state = null; S.drawer = null;
    showLogin('Logged out.');
  }

  function pickPolicy() {
    const t = (S.meta && S.meta.templates) || [];
    const saved = store.get('policy');
    if (t.some(x => x.id === saved)) return saved;
    return ((t.find(x => x.id === 'basic') || t[0]) || {}).id || '';
  }

  async function enter() {
    const r = await api('/api/meta');
    if (!r.ok || !r.data) { showLogin('Could not load the panel. Try again.'); return; }
    S.meta = r.data;
    ICONS = Object.assign({}, ICONS, r.data.icons || {});
    TYPES = r.data.types || {};
    S.policy = pickPolicy();
    S.range = store.get('range') || '';
    if (S.range.trim()) checkRange();
    await refreshState();
    applyPalette(pickPalette());
    S.authed = true;
    $('login').hidden = true;
    $('app').hidden = false;
    $('menu').replaceChildren(icon('menu'));
    $('logout').replaceChildren(icon('logout'), 'Log out');
    await Promise.all([loadScans(), loadDetail()]);
    route();
    kick(1500);
  }

  // ---------- navigation ----------
  function route() {
    const h = location.hash.replace(/^#\/?/, '').split(/[?/]/)[0];
    S.view = VIEWS.includes(h) ? h : 'dashboard';
    closeSide();
    render();
    window.scrollTo(0, 0);
  }
  function go(view) {
    if (location.hash !== '#/' + view) location.hash = '#/' + view;
    else render();
  }
  function openSide() { $('side').classList.add('open'); $('scrim').classList.add('on'); }
  function closeSide() { $('side').classList.remove('open'); $('scrim').classList.remove('on'); }
  async function openScan(id) {
    S.current = id;
    S.drawer = null;
    S.detailText = '';
    await loadDetail();
    go('dashboard');
  }
  function openHost(ip) { S.drawer = ip; S.factsOpen = false; renderDrawer(); }
  function closeDrawer() { S.drawer = null; renderDrawer(); }
  function openIssue(key) {
    const i = issues().find(x => x.key === key);
    if (!i) return;
    S.vul.open.add(key);
    S.vul.sev.add(i.severity);
    if (i.suppressed) S.vul.hidden = true;
    if (S.vul.kev && !i.kev) S.vul.kev = false;
    S.vul.q = '';
    go('vulns');
    requestAnimationFrame(() => { const n = document.getElementById('issue-' + key); if (n) n.scrollIntoView({ block: 'start', behavior: 'smooth' }); });
  }

  // ---------- data accessors ----------
  const hosts = () => (S.detail && S.detail.hostList) || [];
  const issues = () => (S.detail && S.detail.issues) || [];
  const exportId = () => (S.detail ? (S.detail.live ? 'live' : S.detail.id) : null);
  const exportUrl = (id, f, inline) => `/api/scans/${encodeURIComponent(id)}/export?format=${f}${inline ? '&inline=1' : ''}`;
  const devicesUrl = (id, f) => `/api/scans/${encodeURIComponent(id)}/devices?format=${f}`;
  const typeOf = t => TYPES[t] || { label: t, plural: t, group: t, icon: ICONS.devices };
  // What the device is called, or what it looks like ("Samsung phone") when it has no name.
  const nameOf = h => h.name || h.title || h.ip;
  function groupCounts(list) {
    const m = new Map();
    list.forEach(h => m.set(h.group, (m.get(h.group) || 0) + 1));
    return [...m].sort((a, b) => b[1] - a[1]);
  }
  function sortHosts(list, by) {
    const a = list.slice();
    const ipc = (x, y) => ipKey(x.ip) - ipKey(y.ip);
    if (by === 'name') a.sort((x, y) => (x.title ? 0 : 1) - (y.title ? 0 : 1) || nameOf(x).localeCompare(nameOf(y)) || ipc(x, y));
    else if (by === 'risk') a.sort((x, y) => (y.score || 0) - (x.score || 0) || ipc(x, y));
    else if (by === 'type') a.sort((x, y) => String(x.typeLabel).localeCompare(String(y.typeLabel)) || ipc(x, y));
    else a.sort(ipc);
    return a;
  }
  const hostText = h => [h.ip, h.name, h.hostname, h.mac, h.vendor, h.os, h.typeLabel,
    ...h.openPorts.map(p => `${p.port} ${p.service} ${p.product || ''}`)].join(' ').toLowerCase();
  const issueText = i => [i.title, i.key, i.familyLabel, ...(i.cves || []), ...i.items.map(x => `${x.ip} ${x.name}`)].join(' ').toLowerCase();
  function issueKeyFor(f, h) {
    const port = f.port == null ? null : f.port;
    const i = issues().find(x => x.items.some(it => it.ip === h.ip && it.title === f.title && (it.port == null ? null : it.port) === port));
    return i ? i.key : null;
  }

  // ---------- shared pieces ----------
  function pageHead(title, sub, actions) {
    return el('div', { class: 'page-head' },
      el('div', { class: 'grow' }, el('h1', null, title), sub && el('div', { class: 'sub' }, sub)),
      actions && el('div', { class: 'actions' }, actions));
  }
  function card(title, ic, body, opts = {}) {
    return el('section', { class: 'card' + (opts.flush ? ' flush' : '') + (opts.cls ? ' ' + opts.cls : '') },
      title && el('div', { class: 'card-head' }, el('h2', { class: 'sec-title' }, ic && icon(ic), title), opts.right && el('div', { class: 'spacer' }), opts.right),
      body);
  }
  function empty(ic, title, sub) {
    return el('div', { class: 'empty' }, icon(ic), el('b', null, title), sub && el('span', null, sub));
  }
  const sevBadge = s => el('span', { class: 'sev-b sev-' + (s || 'NONE') }, s ? SEV_NAME[s] : 'Clean');
  const tag = (t, cls) => el('span', { class: 'tag' + (cls ? ' ' + cls : '') }, t);
  const w = (l, v) => el('div', { class: 'w' }, el('div', { class: 'l' }, l), el('div', { class: 'v ellipsis' }, v));
  const kv = (k, v, cls) => (v == null || v === '' ? null : [el('dt', null, k), el('dd', { class: cls || null }, v)]);
  const block = (t, body) => el('div', null, el('div', { class: 'block-t' }, t), body);
  function chip(label, ic, n, on, onclick) {
    return el('button', { class: 'chip' + (on ? ' on' : ''), type: 'button', 'aria-pressed': on ? 'true' : 'false', onclick },
      ic && icon(ic), label, n != null && el('span', { class: 'n' }, String(n)));
  }
  function searchBox(id, ph, v, on) {
    return el('label', { class: 'input grow', style: { 'max-width': '480px' } }, icon('lens'),
      el('input', { id, type: 'search', placeholder: ph, value: v, autocomplete: 'off', spellcheck: 'false', 'aria-label': ph, oninput: e => on(e.target.value) }));
  }
  function toggle(label, checked, on) {
    return el('label', { class: 'toggle' }, el('input', { type: 'checkbox', checked, onchange: e => on(e.target.checked) }), label);
  }
  function stat(label, v, onclick, sevVar) {
    return el('div', {
      class: 'stat' + (onclick ? ' click' : '') + (sevVar ? ' sev' : ''), style: sevVar ? { '--c': `var(--${sevVar})` } : null,
      onclick, role: onclick ? 'button' : null, tabindex: onclick ? '0' : null,
    }, el('div', { class: 'v' }, fmtN(v)), el('div', { class: 'l' }, label));
  }
  function sevStat(k, n) {
    return el('div', {
      class: 'stat sev click' + (n ? '' : ' zero'), style: { '--c': `var(--${SEV_VAR[k]})` }, role: 'button', tabindex: '0',
      onclick: () => { S.vul.sev = new Set([k]); S.vul.kev = false; go('vulns'); },
    }, el('div', { class: 'v' }, fmtN(n)), el('div', { class: 'l' }, SEV_NAME[k]));
  }
  function countsMini(c) {
    return el('div', { class: 'counts' }, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(k => {
      const n = (c && c[k]) || 0;
      return el('span', { class: 'cnt' + (n ? ' has' : ''), style: { '--c': `var(--${SEV_VAR[k]})` }, title: SEV_NAME[k] }, el('i'), String(n));
    }));
  }
  function devIcon(h) {
    return el('div', { class: 'dev-ic' + (h.self || h.gateway ? ' me' : '') }, icon(typeOf(h.type).icon));
  }
  function nameBlock(h) {
    const added = new Set((S.detail && S.detail.diff && S.detail.diff.added) || []);
    return el('div', { class: 'grow' },
      el('div', { class: 'row-flex' },
        el('span', { class: 'name ellipsis' + (h.title ? '' : ' unknown') }, nameOf(h)),
        h.gateway && tag('Gateway', 'acc'), h.self && tag('This phone', 'acc'), added.has(h.ip) && tag('New', 'ok')),
      el('div', { class: 'ip' }, h.ip, h.latencyMs != null && el('span', { class: 'dim' }, `  ·  ${h.latencyMs} ms`)));
  }
  function evidence(t) {
    return el('div', { class: 'evidence' }, el('div', { class: 'eh' }, icon('lens'), 'EVIDENCE'), t);
  }
  // A "click to open in the browser" link for a web service, or null if the port is not a web port.
  const WEB_PORTS = new Set([80, 81, 443, 591, 2080, 2443, 4343, 4433, 4444, 7443, 8000, 8008, 8043, 8080, 8081, 8088, 8181, 8443, 8843, 8880, 8888, 9000, 9080, 9090, 9443, 10000, 10443]);
  const TLS_PORTS = new Set([443, 4343, 4433, 4444, 7443, 8043, 8443, 8843, 9443, 10443]);
  function openLinkFor(ip, port, service, banner, facts) {
    if (port == null) return null;
    const isWeb = WEB_PORTS.has(port) || (service && service.includes('http')) || (banner && banner.startsWith('TLS:'));
    if (!isWeb) return null;
    const https = TLS_PORTS.has(port) || (service && service.includes('https')) || (banner && banner.startsWith('TLS:'));
    const path = (facts && (facts['gear.' + port + '.path'] || facts['http.' + port + '.landing'])) || '/';
    const url = (https ? 'https' : 'http') + '://' + ip + ':' + port + path;
    return el('a', { class: 'btn sm', href: url, target: '_blank', rel: 'noopener' }, icon('globe'), 'Open');
  }
  // Two groups: the full report, and the device list (IP, hostname, MAC, vendor, OS, ports...).
  function exportButtons(id) {
    if (id == null) return null;
    const dl = (href, label, primary, ic) => el('a', { class: 'btn sm' + (primary ? ' primary' : ''), href, download: '' }, ic && icon(ic), label);
    return el('div', { class: 'exports' },
      el('span', { class: 'xl' }, 'Report'),
      el('div', { class: 'xb' },
        el('a', { class: 'btn sm', href: exportUrl(id, 'html', true), target: '_blank', rel: 'noopener noreferrer' }, icon('doc'), 'View'),
        dl(exportUrl(id, 'pdf'), 'PDF', true, 'download'), dl(exportUrl(id, 'html'), 'HTML'), dl(exportUrl(id, 'csv'), 'CSV'), dl(exportUrl(id, 'json'), 'JSON'),
        el('button', { class: 'btn sm', type: 'button', onclick: copySummary }, icon('copy'), 'Copy summary')),
      el('span', { class: 'xl' }, 'Devices'),
      el('div', { class: 'xb' },
        dl(devicesUrl(id, 'csv'), 'CSV', true, 'download'), dl(devicesUrl(id, 'txt'), 'TXT'), dl(devicesUrl(id, 'json'), 'JSON'),
        el('button', { class: 'btn sm', type: 'button', onclick: copyDevices }, icon('copy'), 'Copy list')));
  }

  // ---------- dashboard ----------
  function viewDashboard() {
    const d = S.detail, st = S.state;
    const sub = d ? `${d.network}${scopeOf(d) ? ' · ' + scopeOf(d) : ''}` : (st && st.network ? st.network.label : 'No network');
    const out = [pageHead('Dashboard', sub, d && exportButtons(exportId()))];
    if (S.current !== 'live' && d) out.push(viewingBanner(d));
    out.push(liveCard());
    if (!d) {
      out.push(card(null, null, empty('scan', 'NO SCANS YET', 'Start a scan to see devices here.')));
      return out;
    }
    out.push(statsRow(d));
    out.push(el('div', { class: 'cols' },
      el('div', { class: 'span-7' }, topRisks()),
      el('div', { class: 'span-5' }, typeBreakdown()),
      el('div', { class: 'span-7' }, exposed()),
      el('div', { class: 'span-5' }, recentScans())));
    out.push(wifiCard(d));
    out.push(diffCard(d));
    return out;
  }
  function viewingBanner(d) {
    return el('section', { class: 'card row-flex wrap', style: { 'border-color': 'var(--accent)' } },
      icon('clock'),
      el('div', { class: 'grow' }, el('b', { class: 'strong' }, 'Viewing a saved scan'),
        el('div', { class: 'dim small' }, `Started ${fmtDT(d.startedAt)} · completed ${fmtDT(d.finishedAt)}`)),
      el('button', { class: 'btn sm', type: 'button', onclick: () => openScan('live') }, 'Back to latest'));
  }
  // A select that filters a list; options are [value, label, count], and '' stands for all.
  function filterSelect(id, name, all, options, value, on) {
    return el('select', { class: 'select', id, 'aria-label': name, onchange: e => { on(e.target.value); render(); } },
      el('option', { value: '', selected: !value }, all),
      options.map(([v, label, n]) => el('option', { value: v, selected: v === value }, `${label} (${n})`)));
  }
  // What a scan covered: the range typed in, else the subnet.
  const scopeOf = d => d.range || d.cidr;
  // Scan range: empty means the network the phone is on. The phone checks what is typed, with the same rules as a scan.
  let rangeTimer = 0;
  function rangeInput(net) {
    return el('label', { class: 'input range' + (rangeRefused() ? ' bad' : '') }, icon('subnet'),
      el('input', {
        id: 'range', type: 'text', value: S.range, autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Scan range',
        placeholder: net && net.scanned ? `This network · ${net.scanned}` : 'This network',
        oninput: e => { S.range = e.target.value; store.set('range', S.range); clearTimeout(rangeTimer); rangeTimer = setTimeout(checkRange, 300); },
      }));
  }
  const rangeRefused = () => !!(S.range.trim() && S.rangeInfo && S.rangeInfo.ok === false);
  function rangeNote(net) {
    const i = S.rangeInfo, n = x => Number(x).toLocaleString('en-US');
    if (!S.range.trim()) return net && net.scannedCount ? el('div', { class: 'dim small' }, `${n(net.scannedCount)} addresses`) : null;
    if (!i) return null;
    return i.ok ? el('div', { class: 'dim small' }, `${n(i.count)} addresses${i.plain ? '' : ' · ' + i.span}`)
      : el('div', { class: 'small range-err' }, i.error);
  }
  async function checkRange() {
    const q = S.range.trim();
    if (!q) { S.rangeInfo = null; render(); return; }
    try {
      const r = await api('/api/range?q=' + encodeURIComponent(q));
      if (S.range.trim() === q) { S.rangeInfo = r.ok ? r.data : null; render(); }
    } catch (_) { /* checked again when the scan starts */ }
  }
  function policySelect() {
    const tpls = (S.meta && S.meta.templates) || [];
    const groups = [['scan', 'Scans'], ['exposure', 'Exposure checks']];
    return el('select', {
      class: 'select', id: 'policy', 'aria-label': 'Scan policy',
      onchange: e => { S.policy = e.target.value; store.set('policy', S.policy); render(); },
    }, groups.map(([g, label]) => {
      const list = tpls.filter(t => t.group === g);
      return list.length > 0 && el('optgroup', { label }, list.map(t => el('option', { value: t.id, selected: t.id === S.policy }, t.name)));
    }));
  }
  function liveCard() {
    const st = S.state, l = st && st.scan, d = S.detail;
    if (l && l.running) {
      const pct = Math.round((l.progress || 0) * 100);
      return card('Scan in progress', 'scan', el('div', { class: 'live' },
        el('div', { class: 'stack-sm' },
          el('div', { class: 'row-flex' }, el('span', { class: 'dot run' }), el('b', { class: 'strong' }, pct + '%'),
            el('span', { class: 'phase ellipsis' }, l.phase || 'Scanning')),
          el('div', { class: 'progress', role: 'progressbar', 'aria-valuenow': pct, 'aria-valuemin': 0, 'aria-valuemax': 100 }, el('i', { style: { width: pct + '%' } }))),
        el('div', { class: 'scan-ctl' }, el('button', { class: 'btn danger', type: 'button', onclick: stopScan }, icon('stop'), 'Stop scan')),
        el('div', { class: 'when' },
          w('Started', fmtDT(l.startedAt)),
          w('Elapsed', el('span', { 'data-since': l.startedAt }, fmtDur(serverNow() - l.startedAt))),
          w('Policy', l.templateName || '—'),
          l.range && w('Range', l.range),
          w('Devices found', String(l.hosts)))),
      { right: tag(l.source === 'web' ? 'Started from web' : 'Started on phone', 'acc') });
    }
    const tpls = (S.meta && S.meta.templates) || [];
    const tpl = tpls.find(t => t.id === S.policy);
    const last = d && !d.live ? d : null;
    const net = st && st.network;
    return card(last ? 'Scanner' : 'Start a scan', 'scan', el('div', { class: 'live' },
      el('div', { class: 'stack-sm' },
        el('div', { class: 'row-flex' }, el('span', { class: 'dot' + (S.online && net ? '' : ' off') }),
          el('b', { class: 'strong ellipsis' }, !S.online ? 'Phone unreachable' : net ? net.label : 'Phone is not on a network'),
          net && net.cidr && net.cidr !== net.label && el('span', { class: 'dim small nowrap' }, net.cidr)),
        tpl && el('div', { class: 'dim small' }, tpl.description)),
      el('div', { class: 'scan-ctl' }, rangeInput(net), policySelect(),
        el('button', { class: 'btn primary', type: 'button', onclick: startScan, disabled: S.starting || !S.online || !net || rangeRefused() }, icon('play'), S.starting ? 'Starting…' : 'Start scan'),
        el('div', { class: 'range-note' }, rangeNote(net))),
      last && el('div', { class: 'when' },
        w(S.current === 'live' ? 'Last scan started' : 'Started', fmtDT(last.startedAt)),
        w('Completed', fmtDT(last.finishedAt)),
        w('Duration', fmtDur(last.durationMs)),
        w('Policy', last.policyName),
        last.range && w('Range', last.range))));
  }
  function statsRow(d) {
    const c = d.counts || {};
    return el('div', { class: 'stats' },
      stat('Devices', d.hosts, () => go('devices')),
      stat('Open ports', d.ports, () => go('devices')),
      ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(k => sevStat(k, c[k] || 0)),
      stat('Known exploited', d.kev, () => { S.vul.kev = true; S.vul.sev = new Set(SEVS); go('vulns'); }, d.kev ? 'crit' : null));
  }
  function topRisks() {
    const list = issues().filter(i => !i.suppressed && i.severity !== 'INFO')
      .sort((a, b) => b.priority - a.priority || RANK[b.severity] - RANK[a.severity]).slice(0, 6);
    return card('Top risks', 'warn', list.length > 0
      ? el('div', { class: 'list' }, list.map(i => el('div', { class: 'item click', role: 'button', tabindex: '0', onclick: () => openIssue(i.key) },
        sevBadge(i.severity),
        el('div', { class: 'grow' }, el('div', { class: 'strong ellipsis' }, i.title),
          el('div', { class: 'dim small ellipsis' }, `${i.familyLabel} · ${plural(i.hostCount, 'device')}${i.cvss != null ? ' · CVSS ' + p1(i.cvss) : ''}`)),
        i.kev && tag('KEV', 'kev'),
        el('span', { class: 'mono small mid nowrap', title: 'Priority' }, 'P ' + p1(i.priority)))))
      : empty('check', 'NO RISKS FOUND', 'Nothing above info level in this scan.'),
    { flush: true, right: el('a', { href: '#/vulns', class: 'small' }, 'All issues') });
  }
  function typeBreakdown() {
    const groups = groupCounts(hosts());
    const max = Math.max(1, ...groups.map(g => g[1]));
    return card('Device types', 'devices', groups.length > 0
      ? el('div', { class: 'bars' }, groups.map(([g, n]) => el('div', {
        class: 'bar', role: 'button', tabindex: '0', title: `Show ${typeOf(g).plural.toLowerCase()}`,
        onclick: () => { S.dev.type = g; go('devices'); },
      }, icon(typeOf(g).icon), el('span', { class: 'ellipsis' }, typeOf(g).plural),
      el('div', { class: 'track' }, el('i', { style: { width: (n / max) * 100 + '%' } })), el('span', { class: 'n' }, String(n)))))
      : empty('devices', 'NO DEVICES', 'Devices appear here once found.'));
  }
  function exposed() {
    const list = hosts().filter(h => (h.score || 0) > 0).sort((a, b) => b.score - a.score).slice(0, 6);
    return card('Most exposed devices', 'target', list.length > 0
      ? el('div', { class: 'list' }, list.map(h => el('div', { class: 'item click', role: 'button', tabindex: '0', onclick: () => openHost(h.ip) },
        devIcon(h), nameBlock(h),
        el('span', { class: 'mono small dim nowrap' }, plural(h.openPorts.length, 'port')), sevBadge(h.worst))))
      : empty('check', 'NO EXPOSED DEVICES', 'No device has a finding above info level.'),
    { flush: true, right: el('a', { href: '#/devices', class: 'small' }, 'All devices') });
  }
  function recentScans() {
    const list = S.scans.slice(0, 5);
    return card('Recent scans', 'clock', list.length > 0
      ? el('div', { class: 'list' }, list.map(r => el('div', { class: 'item click', role: 'button', tabindex: '0', onclick: () => openScan(r.id) },
        el('div', { class: 'grow' },
          el('div', { class: 'strong ellipsis' }, `${shortDay(r.startedAt)}, ${fmtT(r.startedAt)} → ${r.finishedAt ? fmtT(r.finishedAt) : '—'}`),
          el('div', { class: 'dim small ellipsis' }, `${r.policyName} · ${plural(r.hosts, 'device')} · ${fmtDur(r.durationMs)}`)),
        countsMini(r.counts))))
      : empty('clock', 'NO SAVED SCANS', 'Finished scans are saved on the phone.'),
    { flush: true, right: el('a', { href: '#/scans', class: 'small' }, 'Scan log') });
  }
  function wifiCard(d) {
    const w = d.wifi;
    if (!w) return null;
    const nets = w.networks || [];
    const cur = nets.find(n => n.connected);
    const own = nets.filter(n => (w.ssid ? n.ssid === w.ssid : n.connected));
    const fs = (w.findings || []).filter(f => !f.suppressed);
    const head = el('div', { class: 'item' },
      el('span', { class: 'strong ellipsis' }, [w.ssid || 'Wi-Fi', cur && cur.security].filter(Boolean).join(' · ')),
      el('span', { class: 'dim small grow' }, nets.length
        ? `${plural(own.length, 'access point')} · ${plural(nets.length, 'network')} heard`
        : 'No Wi-Fi scan list from Android'));
    const rows = fs.map(f => el('div', { class: 'item' }, sevBadge(f.severity),
      el('div', { class: 'grow' },
        el('div', { class: 'strong' }, f.title),
        f.evidence && el('div', { class: 'dim small mono ellipsis' }, f.evidence),
        f.solution && el('div', { class: 'mid small' }, 'Fix: ' + f.solution))));
    return card('Wi-Fi', 'wifi', el('div', { class: 'list' }, head,
      rows.length ? rows : (nets.length ? el('div', { class: 'item dim small' }, 'No Wi-Fi issues found.') : null)), { flush: true });
  }
  function diffCard(d) {
    const df = d.diff;
    if (!df || (!df.added.length && !df.removed.length && !df.portChanges.length)) return null;
    const rows = [
      ...df.added.map(ip => [tag('New', 'ok'), ip, 'joined the network']),
      ...df.removed.map(ip => [tag('Gone'), ip, 'no longer answers']),
      ...df.portChanges.map(p => [tag('Ports', 'acc'), p.ip, p.change]),
    ];
    return card('Changes since the previous scan', 'compare', el('div', { class: 'list' }, rows.map(([t, ip, what]) => {
      const h = hosts().find(x => x.ip === ip);
      return el('div', { class: 'item' + (h ? ' click' : ''), onclick: h ? () => openHost(ip) : null },
        t, el('span', { class: 'mono strong nowrap' }, ip), h && el('span', { class: 'mid ellipsis' }, nameOf(h)), el('span', { class: 'dim small grow' }, what));
    })), { flush: true });
  }

  // ---------- devices ----------
  function viewDevices() {
    const d = S.detail, all = hosts(), groups = groupCounts(all);
    if (S.dev.type !== 'ALL' && !groups.some(g => g[0] === S.dev.type)) S.dev.type = 'ALL';
    const q = S.dev.q.trim().toLowerCase();
    const list = sortHosts(all.filter(h => (S.dev.type === 'ALL' || h.group === S.dev.type) && (!q || hostText(h).includes(q))), S.dev.sort);
    return [
      pageHead('Devices', d ? `${plural(all.length, 'device')} on ${d.network}${d.live ? ' · scan running' : ''}` : 'No scan loaded', d && [
        el('button', { class: 'btn sm', type: 'button', onclick: copyDevices }, icon('copy'), 'Copy list'),
        el('a', { class: 'btn sm primary', href: devicesUrl(exportId(), 'csv'), download: '' }, icon('download'), 'CSV'),
        el('a', { class: 'btn sm', href: devicesUrl(exportId(), 'txt'), download: '' }, 'TXT'),
        el('a', { class: 'btn sm', href: devicesUrl(exportId(), 'json'), download: '' }, 'JSON')]),
      el('div', { class: 'row-flex wrap' },
        searchBox('dev-q', 'Search name, IP, MAC, vendor, OS or port', S.dev.q, v => { S.dev.q = v; render(); }),
        el('select', {
          class: 'select', 'aria-label': 'Sort devices',
          onchange: e => { S.dev.sort = e.target.value; store.set('sort', e.target.value); render(); },
        }, [['ip', 'Sort by IP address'], ['name', 'Sort by name'], ['risk', 'Sort by risk'], ['type', 'Sort by type']]
          .map(([v, l]) => el('option', { value: v, selected: S.dev.sort === v }, l)))),
      el('div', { class: 'chips' },
        chip('All devices', 'filter', all.length, S.dev.type === 'ALL', () => { S.dev.type = 'ALL'; render(); }),
        groups.map(([g, n]) => chip(typeOf(g).plural, typeOf(g).icon, n, S.dev.type === g, () => { S.dev.type = S.dev.type === g ? 'ALL' : g; render(); }))),
      el('section', { class: 'card flush' }, list.length > 0
        ? [el('div', { class: 'dev-head' }, el('span'), el('span', null, 'Device'), el('span', { class: 'c-meta' }, 'Vendor · OS'),
          el('span', { class: 'c-ports' }, 'Open ports'), el('span', null, 'Risk')), list.map(devRow)]
        : empty('devices', all.length ? 'NO MATCHES' : 'NO DEVICES', all.length ? 'Nothing matches the search or filter.' : 'Run a scan to discover devices.')),
    ];
  }
  function devRow(h) {
    const ports = h.openPorts.map(p => p.port);
    return el('div', { class: 'dev', role: 'button', tabindex: '0', onclick: () => openHost(h.ip) },
      devIcon(h), nameBlock(h),
      el('div', { class: 'meta c-meta' }, el('div', { class: 'ellipsis' }, h.vendor || '—'),
        el('div', { class: 's ellipsis' }, [h.os, h.typeLabel].filter(Boolean).join(' · '))),
      el('div', { class: 'ports c-ports ellipsis', title: ports.join(', ') },
        ports.length ? ports.slice(0, 4).join(' ') + (ports.length > 4 ? ` +${ports.length - 4}` : '') : '—'),
      el('div', null, sevBadge(h.worst)));
  }

  // ---------- vulnerabilities ----------
  function viewVulns() {
    const d = S.detail, all = issues(), v = S.vul;
    const counts = {};
    all.forEach(i => { if (!i.suppressed) counts[i.severity] = (counts[i.severity] || 0) + 1; });
    const q = v.q.trim().toLowerCase();
    const list = all.filter(i => v.sev.has(i.severity) && (!v.kev || i.kev) && (v.hidden || !i.suppressed) && (!q || issueText(i).includes(q)));
    const active = all.filter(i => !i.suppressed);
    const kev = active.filter(i => i.kev).length;
    return [
      pageHead('Vulnerabilities', d ? `${plural(active.length, 'issue')} · ${kev} known-exploited · ${d.policyName}` : 'No scan loaded', d && [
        el('a', { class: 'btn sm', href: exportUrl(exportId(), 'html', true), target: '_blank', rel: 'noopener noreferrer' }, icon('doc'), 'View report'),
        el('a', { class: 'btn sm primary', href: exportUrl(exportId(), 'pdf'), download: '' }, icon('download'), 'PDF')]),
      el('div', { class: 'chips' }, SEVS.map(s => el('button', {
        class: 'chip' + (v.sev.has(s) ? ' on' : ''), type: 'button', 'aria-pressed': v.sev.has(s) ? 'true' : 'false',
        onclick: () => { if (v.sev.has(s)) v.sev.delete(s); else v.sev.add(s); render(); },
      }, el('i', { class: 'swatch', style: { background: `var(--${SEV_VAR[s]})` } }), SEV_NAME[s], el('span', { class: 'n' }, String(counts[s] || 0))))),
      el('div', { class: 'row-flex wrap' },
        searchBox('vul-q', 'Search title, CVE, device or plugin', v.q, x => { v.q = x; render(); }),
        toggle('Known exploited only', v.kev, x => { v.kev = x; render(); }),
        toggle('Show hidden', v.hidden, x => { v.hidden = x; render(); })),
      el('section', { class: 'card flush' }, list.length > 0 ? list.map(issueRow)
        : empty('shield', all.length ? 'NOTHING MATCHES' : 'NO FINDINGS', all.length ? 'No issue matches these filters.' : d ? 'This scan found no vulnerabilities.' : 'Run a scan first.')),
    ];
  }
  function issueRow(i) {
    const open = S.vul.open.has(i.key);
    const meta = [i.familyLabel, plural(i.hostCount, 'device'), i.cvss != null ? 'CVSS ' + p1(i.cvss) : null,
      i.cves && i.cves.length ? plural(i.cves.length, 'CVE') : null].filter(Boolean).join(' · ');
    const flip = () => { if (open) S.vul.open.delete(i.key); else S.vul.open.add(i.key); render(); };
    return el('div', { class: 'issue' + (open ? ' open' : '') + (i.suppressed ? ' sup' : ''), id: 'issue-' + i.key },
      el('div', { class: 'issue-h', role: 'button', tabindex: '0', 'aria-expanded': open ? 'true' : 'false', onclick: flip },
        sevBadge(i.severity),
        el('div', { class: 'grow' }, el('div', { class: 't' }, i.title), el('div', { class: 's' }, meta)),
        el('div', { class: 'r' }, i.kev && tag('KEV', 'kev'), !i.confirmed && tag('Ver-only'), i.suppressed && tag('Hidden'),
          el('span', { class: 'mono small mid nowrap' }, 'P ' + p1(i.priority)), icon('right', 'chev'))),
      open && issueBody(i));
  }
  function issueBody(i) {
    return el('div', { class: 'issue-b' },
      block('Description', el('p', { class: 'wrap-any' }, i.detail)),
      i.solution && block('Solution', el('p', { class: 'strong wrap-any' }, i.solution)),
      block(`Affected devices and evidence · ${i.items.length}`, el('div', { class: 'affected' }, i.items.map(it => el('div', { class: 'aff' },
        el('div', { class: 'aff-h', role: 'button', tabindex: '0', onclick: () => openHost(it.ip) },
          icon(typeOf(it.type).icon),
          el('div', { class: 'grow' }, el('div', { class: 'name ellipsis' }, it.name), el('div', { class: 'ip' }, it.ip + (it.port != null ? ':' + it.port : ''))),
          icon('right')),
        it.title !== i.title && el('div', { class: 'mid small' }, it.title),
        it.evidence && evidence(it.evidence),
        openLinkFor(it.ip, it.port),
        it.suppressed && el('div', { class: 'dim small' }, it.suppressed))))),
      i.cveDetails && i.cveDetails.length > 0 && block(`CVEs · ${i.cveDetails.length}`, cveTable(i.cveDetails)),
      i.seeAlso && i.seeAlso.length > 0 && block('See also', el('div', { class: 'stack-sm' }, i.seeAlso.map(u => {
        const s = safeUrl(u);
        return s ? el('a', { href: s, target: '_blank', rel: 'noopener noreferrer', class: 'small wrap-any' }, u) : el('span', { class: 'small dim wrap-any' }, u);
      }))),
      el('div', { class: 'dim tiny mono' }, `Plugin ${i.key} · ${i.family}`));
  }
  function cveTable(list) {
    const shown = list.slice(0, 40);
    return el('div', null,
      el('table', { class: 'tbl' },
        el('colgroup', null, el('col', { style: { width: '140px' } }), el('col', { style: { width: '64px' } }), el('col', { style: { width: '70px' } }), el('col')),
        el('thead', null, el('tr', null, el('th', null, 'CVE'), el('th', { class: 'num' }, 'CVSS'), el('th', { class: 'num' }, 'EPSS'), el('th', null, 'Summary'))),
        el('tbody', null, shown.map(c => el('tr', null,
          el('td', { class: 'mono' }, el('a', { href: 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c.id), target: '_blank', rel: 'noopener noreferrer' }, c.id),
            c.kev && el('div', null, tag('KEV', 'kev'))),
          el('td', { class: 'num mono' }, c.cvss != null ? p1(c.cvss) : '—'),
          el('td', { class: 'num mono' }, c.epss != null ? (c.epss * 100).toFixed(1) + '%' : '—'),
          el('td', { class: 'small' }, c.summary || '', c.fix && el('div', { class: 'dim tiny' }, 'Fixed in ' + c.fix)))))),
      list.length > shown.length && el('p', { class: 'dim small', style: { 'margin-top': '6px' } }, `${list.length - shown.length} more in the full report.`));
  }

  // ---------- scan log ----------
  function viewScans() {
    const f = S.log, q = f.q.trim().toLowerCase();
    const text = r => [r.network, r.cidr, r.range, r.policyName, fmtDT(r.startedAt), dayLabel(r.startedAt)].join(' ').toLowerCase();
    const count = (list, key, label) => {
      const m = new Map();
      list.forEach(r => { const o = m.get(r[key]) || [r[key], r[label], 0]; o[2]++; m.set(r[key], o); });
      return [...m.values()].sort((a, b) => b[2] - a[2] || String(a[1]).localeCompare(String(b[1])));
    };
    const onNet = r => !f.net || r.network === f.net, ofType = r => !f.type || r.policy === f.type;
    // A network or scan type that has no scans left in the log no longer filters anything.
    if (!S.scans.some(onNet)) f.net = '';
    if (!S.scans.some(r => onNet(r) && ofType(r))) f.type = '';
    // Each filter offers what the other one leaves.
    const networks = count(S.scans.filter(ofType), 'network', 'network'), types = count(S.scans.filter(onNet), 'policy', 'policyName');
    const list = S.scans.filter(r => onNet(r) && ofType(r) && (!q || text(r).includes(q)));
    const l = S.state && S.state.scan;
    const totalMs = S.scans.reduce((a, r) => a + (r.durationMs || 0), 0);
    const days = new Map();
    list.forEach(r => { const k = dayLabel(r.startedAt); if (!days.has(k)) days.set(k, []); days.get(k).push(r); });
    return [
      pageHead('Scan log', 'Every saved scan with the time it started and completed'),
      el('div', { class: 'stats' },
        stat('Scans', S.scans.length), stat('Networks', new Set(S.scans.map(r => r.network)).size),
        stat('Last scan', S.scans[0] ? ago(S.scans[0].finishedAt || S.scans[0].startedAt) : '—'),
        stat('Total scan time', fmtDur(totalMs))),
      l && l.running && runningCard(l),
      S.scans.length > 0 && el('div', { class: 'row-flex wrap' },
        searchBox('scan-q', 'Search network, scan type or date', f.q, v => { f.q = v; render(); }),
        filterSelect('scan-net', 'Network', 'All networks', networks, f.net, v => { f.net = v; }),
        filterSelect('scan-type', 'Scan type', 'All scan types', types, f.type, v => { f.type = v; })),
      list.length > 0
        ? [...days].map(([day, rs]) => [el('div', { class: 'day' }, day), rs.map(scanCard)])
        : card(null, null, empty('clock', S.scans.length ? 'NO MATCHES' : 'NO SAVED SCANS', S.scans.length ? 'No saved scan matches the filters.' : 'Finished scans appear here.')),
    ];
  }
  function runningCard(l) {
    const pct = Math.round((l.progress || 0) * 100);
    return el('section', { class: 'card scan cur' },
      el('div', { class: 'grow' }, el('div', { class: 'row-flex' }, el('span', { class: 'dot run' }), el('h3', null, 'Scan in progress'), tag(pct + '%', 'acc')),
        el('div', { class: 'dim small' }, [l.templateName, l.range, plural(l.hosts, 'device') + ' so far', l.phase].filter(Boolean).join(' · '))),
      el('div'),
      el('div', { class: 'when times' }, w('Started', fmtDT(l.startedAt)), w('Completed', 'Running…'),
        w('Elapsed', el('span', { 'data-since': l.startedAt }, fmtDur(serverNow() - l.startedAt)))),
      el('div', { class: 'acts' }, el('button', { class: 'btn sm primary', type: 'button', onclick: () => openScan('live') }, icon('right'), 'Watch live'),
        el('button', { class: 'btn sm danger', type: 'button', onclick: stopScan }, icon('stop'), 'Stop')));
  }
  function scanCard(r) {
    const cur = S.detail && !S.detail.live && S.detail.id === r.id;
    return el('section', { class: 'card scan' + (cur ? ' cur' : '') },
      el('div', { class: 'grow' },
        el('div', { class: 'row-flex wrap' }, el('div', { class: 'row-flex' }, icon('wifi'), el('h3', { class: 'ellipsis' }, r.network)),
          tag(r.policyName, 'acc'), cur && tag('Viewing', 'ok'),
          r.stale && el('span', { class: 'tag', title: 'Rated with older vulnerability rules; it is re-rated when opened' }, 'Older rules')),
        el('div', { class: 'dim small' }, [r.range || (r.cidr !== r.network && r.cidr), plural(r.hosts, 'device'), plural(r.ports, 'open port'), r.kev ? `${r.kev} known-exploited` : null].filter(Boolean).join(' · '))),
      countsMini(r.counts),
      el('div', { class: 'when times' }, w('Started', fmtDT(r.startedAt)), w('Completed', fmtDT(r.finishedAt)), w('Duration', fmtDur(r.durationMs))),
      el('div', { class: 'acts' },
        el('button', { class: 'btn sm' + (cur ? '' : ' primary'), type: 'button', onclick: () => openScan(r.id) }, icon('right'), cur ? 'Show on dashboard' : 'Open'),
        el('a', { class: 'btn sm', href: exportUrl(r.id, 'pdf'), download: '' }, icon('download'), 'Report PDF'),
        el('a', { class: 'btn sm', href: devicesUrl(r.id, 'csv'), download: '' }, icon('download'), 'Devices CSV')));
  }

  // ---------- map ----------
  function viewMap() {
    const all = hosts(), groups = groupCounts(all);
    if (S.map.type !== 'ALL' && !groups.some(g => g[0] === S.map.type)) S.map.type = 'ALL';
    const shown = all.filter(h => S.map.type === 'ALL' || h.group === S.map.type || h.gateway);
    const d = S.detail;
    return [
      pageHead('Network map', d ? `${d.network}${scopeOf(d) ? ' · ' + scopeOf(d) : ''} · ${plural(shown.length, 'device')} shown` : 'No scan loaded'),
      el('div', { class: 'chips' },
        chip('All', 'filter', all.length, S.map.type === 'ALL', () => { S.map.type = 'ALL'; render(); }),
        groups.map(([g, n]) => chip(typeOf(g).plural, typeOf(g).icon, n, S.map.type === g, () => { S.map.type = S.map.type === g ? 'ALL' : g; render(); }))),
      el('section', { class: 'card map-wrap' }, all.length > 0 ? mapSvg(shown) : empty('map', 'NOTHING TO MAP', 'Run a scan to draw the network.')),
      el('div', { class: 'legend' },
        SEVS.slice(0, 4).map(s => el('span', null, el('i', { style: { '--c': `var(--${SEV_VAR[s]})` } }), SEV_NAME[s])),
        el('span', null, el('i', { style: { '--c': 'var(--line2)' } }), 'No findings')),
    ];
  }
  function mapSvg(list) {
    const W = 1100, H = 720, cx = W / 2, cy = H / 2;
    const gw = list.find(h => h.gateway);
    const others = list.filter(h => h !== gw).sort((a, b) => ipKey(a.ip) - ipKey(b.ip));
    const n = others.length;
    const R = n <= 20 ? 24 : n <= 48 ? 19 : 15;
    const labels = n <= 72;
    const caps = [];
    let total = 0;
    for (let k = 0; total < n; k++) { const c = Math.floor((10 + 8 * k) * (24 / R)); caps.push(c); total += c; }
    const counts = caps.map(c => Math.floor((n * c) / Math.max(1, total)));
    let rest = n - counts.reduce((a, b) => a + b, 0);
    for (let i = 0; rest > 0; i = (i + 1) % counts.length) { if (counts[i] < caps[i]) { counts[i]++; rest--; } }
    const svg = el('svg:svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Network map' });
    const rings = counts.length, minRX = 220, maxRX = W / 2 - 95, minRY = 150, maxRY = H / 2 - 62;
    const pos = [];
    let idx = 0;
    counts.forEach((count, ri) => {
      const t = rings === 1 ? 0.55 : ri / (rings - 1);
      const rx = minRX + (maxRX - minRX) * t, ry = minRY + (maxRY - minRY) * t;
      svg.append(el('svg:ellipse', { class: 'orbit', cx, cy, rx: rx.toFixed(1), ry: ry.toFixed(1) }));
      for (let j = 0; j < count; j++) {
        const a = -Math.PI / 2 + (2 * Math.PI * j) / count + (ri % 2 ? Math.PI / count : 0);
        pos.push([others[idx++], cx + rx * Math.cos(a), cy + ry * Math.sin(a)]);
      }
    });
    const links = el('svg:g');
    pos.forEach(([h, x, y]) => links.append(el('svg:line', {
      class: 'link' + (RANK[h.worst] >= 3 ? ' hot' : ''), x1: cx, y1: cy, x2: x.toFixed(1), y2: y.toFixed(1),
    })));
    svg.append(links);
    if (gw) svg.append(mapNode(gw, cx, cy, R + 10, true));
    else svg.append(el('svg:g', null, el('svg:circle', { class: 'hub', cx, cy, r: 30 }), el('svg:text', { class: 'lbl', x: cx, y: cy + 5, 'text-anchor': 'middle' }, 'LAN')));
    pos.forEach(([h, x, y]) => svg.append(mapNode(h, x, y, R, labels, n > 14)));
    return svg;
  }
  function mapNode(h, x, y, r, labels, short) {
    const sev = h.worst && h.worst !== 'INFO' ? h.worst : null;
    const g = el('svg:g', {
      class: 'node', transform: `translate(${x.toFixed(1)},${y.toFixed(1)})`, role: 'button', tabindex: '0',
      'aria-label': `${nameOf(h)}, ${h.ip}`, onclick: () => openHost(h.ip),
    });
    g.append(el('svg:title', null, `${nameOf(h)}\n${h.ip}\n${h.typeLabel}${sev ? '\n' + SEV_NAME[sev] + ' risk' : ''}`));
    if (sev && RANK[sev] >= 3) g.append(el('svg:circle', { class: 'halo s-' + sev, r: r + 9 }));
    g.append(el('svg:circle', { class: 'ring' + (sev ? ' s-' + sev : '') + (h.self ? ' me' : ''), r }));
    const s = r * 1.15;
    g.append(el('svg:g', { transform: `translate(${(-s / 2).toFixed(2)},${(-s / 2).toFixed(2)}) scale(${(s / 24).toFixed(4)})` },
      el('svg:path', { class: 'glyph', d: typeOf(h.type).icon })));
    if (labels) {
      g.append(el('svg:text', { class: 'lbl', y: r + 17, 'text-anchor': 'middle' }, trunc(nameOf(h), short ? 14 : 22)));
      g.append(el('svg:text', { class: 'lbl2', y: r + 31, 'text-anchor': 'middle' }, h.ip));
    }
    return g;
  }

  // ---------- settings ----------
  function viewSettings() {
    const pals = (S.meta && S.meta.palettes) || [];
    const choice = store.get('theme') || 'phone';
    const phone = pals.find(p => p.id === ((S.state && S.state.theme) || (S.meta && S.meta.theme)));
    const app = (S.meta && S.meta.app) || {};
    return [
      pageHead('Settings', 'These apply to this browser only'),
      card('Theme', 'palette', el('div', { class: 'themes' },
        phone && themeCard(Object.assign({}, phone, { name: 'Follow the phone', note: `Now: ${phone.name}` }), 'phone', choice === 'phone'),
        pals.map(p => themeCard(p, p.id, choice === p.id)))),
      card('Session', 'lock', el('div', { class: 'stack' },
        el('dl', { class: 'kv' }, kv('Panel address', location.host, 'mono'), kv('App', `${app.name || 'SherSec'} ${app.version || ''}`)),
        el('div', { class: 'row-flex wrap' },
          el('button', { class: 'btn', type: 'button', onclick: copyLink }, icon('copy'), 'Copy panel link'),
          el('button', { class: 'btn danger', type: 'button', onclick: logout }, icon('logout'), 'Log out')))),
    ];
  }
  function themeCard(p, id, on) {
    return el('button', {
      class: 'theme' + (on ? ' on' : ''), type: 'button', 'aria-pressed': on ? 'true' : 'false',
      style: { '--tb': HEX.test(p.bg || '') ? p.bg : '#000', '--tf': HEX.test(p.fg || '') ? p.fg : '#fff' },
      onclick: () => { store.set('theme', id); applyPalette(pickPalette()); render(); },
    }, el('div', { class: 'sw' }, [p.bg, p.panel, p.accent, p.crit, p.high, p.ok].filter(c => HEX.test(c || '')).map(c => el('i', { style: { background: c } }))),
    el('div', { class: 'tn' }, p.name), el('div', { class: 'tt' }, p.note));
  }

  // ---------- device drawer ----------
  function renderDrawer() {
    const dr = $('drawer');
    const h = S.drawer && hosts().find(x => x.ip === S.drawer);
    $('dscrim').hidden = !h;
    if (!h) { dr.hidden = true; dr.replaceChildren(); return; }
    const keepScroll = !dr.hidden && dr.dataset.ip === h.ip ? dr.scrollTop : 0;
    dr.hidden = false;
    dr.dataset.ip = h.ip;
    const t = typeOf(h.type);
    const factKeys = Object.keys(h.facts || {}).sort();
    const activeN = h.findings.filter(f => f.active).length;
    dr.replaceChildren(
      el('div', { class: 'drawer-h' },
        el('div', { class: 'big-ic' }, icon(t.icon)),
        el('div', { class: 'grow' },
          el('h2', { class: 'ellipsis' }, nameOf(h)),
          el('div', { class: 'ip' }, h.ip),
          el('div', { class: 'dim small ellipsis' }, [h.typeLabel, h.title ? h.vendor : null].filter(Boolean).join(' · '))),
        el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: closeDrawer }, icon('close'))),
      el('div', { class: 'drawer-b' },
        el('div', { class: 'row-flex wrap' }, sevBadge(h.worst), h.gateway && tag('Gateway', 'acc'), h.self && tag('This phone', 'acc'),
          tag(h.known ? 'Known device' : 'Unverified', h.known ? 'ok' : ''),
          SEVS.slice(0, 4).filter(s => (h.counts[s] || 0) > 0).map(s => el('span', { class: 'cnt has', style: { '--c': `var(--${SEV_VAR[s]})` } }, el('i'), `${h.counts[s]} ${SEV_NAME[s].toLowerCase()}`))),
        card('Identity', 'devices', el('dl', { class: 'kv' },
          kv('IP address', h.ip, 'mono'), kv('MAC', h.mac || 'Hidden by Android', 'mono'), kv('Vendor', h.vendor),
          kv('Hostname', h.hostname ? h.hostname + (h.nameSource ? ` (${h.nameSource})` : '') : null),
          kv('OS', h.os ? h.os + (h.osSource ? ` (from ${h.osSource})` : '') : null),
          kv('Type', h.typeLabel), kv('Latency', h.latencyMs != null ? h.latencyMs + ' ms' : null),
          Object.keys(h.extra || {}).map(k => kv(k, h.extra[k])))),
        card(`Open ports · ${h.openPorts.length}`, 'target', el('div', { class: 'stack-sm' },
          h.openPorts.length > 0 ? portsTable(h) : el('p', { class: 'dim small' }, 'No open TCP ports found.'),
          h.portStats && el('p', { class: 'dim small' }, `Last port scan (${h.portStats.label}): ${h.portStats.open} open · ${h.portStats.closed} closed · ${h.portStats.filtered} filtered of ${h.portStats.scanned} probed.`))),
        el('div', { class: 'stack-sm' },
          el('h2', { class: 'sec-title' }, icon('shield'), `Findings · ${activeN}`),
          h.findings.length > 0 ? h.findings.map(f => findingCard(f, h)) : el('p', { class: 'dim small' }, 'No findings for this device.')),
        factKeys.length > 0 && card(`Collected evidence · ${factKeys.length}`, 'lens',
          S.factsOpen
            ? el('div', { class: 'facts' }, factKeys.map(k => el('div', null, el('span', null, k), el('span', null, trunc(String(h.facts[k]), 400)))))
            : null,
          { right: el('button', { class: 'btn sm', type: 'button', onclick: () => { S.factsOpen = !S.factsOpen; renderDrawer(); } }, S.factsOpen ? 'Hide' : 'Show') })));
    dr.scrollTop = keepScroll;
  }
  function portsTable(h) {
    return el('table', { class: 'tbl' },
      el('colgroup', null, el('col', { style: { width: '70px' } }), el('col', { style: { width: '32%' } }), el('col')),
      el('thead', null, el('tr', null, el('th', null, 'Port'), el('th', null, 'Service'), el('th', null, 'Product / banner'))),
      el('tbody', null, h.openPorts.map(p => el('tr', null,
        el('td', { class: 'mono strong' }, String(p.port)),
        el('td', null, p.service, openLinkFor(h.ip, p.port, p.service, p.banner, h.facts)),
        el('td', { class: 'small' }, p.product || '', p.banner && el('div', { class: 'mono tiny dim pre wrap-any' }, p.banner.replace(/ \| /g, '\n')))))));
  }
  function findingCard(f, h) {
    const meta = [f.port != null ? 'port ' + f.port : null, f.priority != null ? 'Priority ' + p1(f.priority) : null,
      f.cvss != null ? 'CVSS ' + p1(f.cvss) : null, f.suppressed || null].filter(Boolean).join(' · ');
    const key = issueKeyFor(f, h);
    const op = (h.openPorts || []).find(p => p.port === f.port) || {};
    return el('div', { class: 'aff' + (f.active ? '' : ' inactive') },
      el('div', { class: 'row-flex' }, sevBadge(f.severity), el('div', { class: 'grow strong' }, f.title), f.kev && tag('KEV', 'kev'), f.confirmed === false && tag('Ver-only')),
      meta && el('div', { class: 'dim small' }, meta),
      el('div', { class: 'small wrap-any' }, f.detail),
      f.evidence && evidence(f.evidence),
      f.solution && el('div', { class: 'small wrap-any' }, el('b', { class: 'strong' }, 'Fix: '), f.solution),
      el('div', { class: 'row-flex' },
        openLinkFor(h.ip, f.port, op.service, op.banner, h.facts),
        key && el('button', { class: 'btn sm', type: 'button', onclick: () => { closeDrawer(); openIssue(key); } }, 'Open issue', icon('right'))));
  }

  // ---------- chrome ----------
  function renderNav() {
    const d = S.detail, st = S.state, l = st && st.scan;
    const hot = d ? ((d.counts && d.counts.CRITICAL) || 0) + ((d.counts && d.counts.HIGH) || 0) : 0;
    const counts = { devices: d ? String(d.hosts) : '', vulns: hot ? String(hot) : '', scans: S.scans.length ? String(S.scans.length) : '' };
    $('nav').replaceChildren(...NAV.map(([id, label, ic]) => el('a', { href: '#/' + id, class: S.view === id ? 'on' : null, 'aria-current': S.view === id ? 'page' : null },
      icon(ic), label, counts[id] && el('span', { class: 'count' + (id === 'vulns' && hot ? ' hot' : '') }, counts[id]))));
    const n = st && st.network;
    $('side-net').replaceChildren(...(n
      ? [el('div', { class: 'row-flex' }, icon('wifi'), el('span', { class: 't ellipsis' }, n.label)),
        el('div', { class: 'dim mono' }, n.cidr || ''), el('div', { class: 'dim' }, 'Phone ', el('span', { class: 'mono' }, n.ip || '—'))]
      : [el('div', { class: 'dim' }, 'The phone is not on a network')]));
    const pct = l ? Math.round((l.progress || 0) * 100) : 0;
    $('side-status').replaceChildren(el('span', { class: 'dot' + (!S.online ? ' off' : l && l.running ? ' run' : '') }),
      !S.online ? 'Phone unreachable' : l && l.running ? `Scanning · ${pct}%` : `Connected · SherSec ${(S.meta && S.meta.app && S.meta.app.version) || ''}`);
    $('top-live').textContent = l && l.running ? `LIVE ${pct}%` : '';
    document.title = l && l.running ? `(${pct}%) SherSec` : 'SherSec · web panel';
  }
  function render() {
    if (!S.authed) return;
    const ae = document.activeElement;
    const fid = ae && ae.id && (ae.tagName === 'INPUT' || ae.tagName === 'SELECT') ? ae.id : null;
    let ss = null, se = null;
    if (fid) { try { ss = ae.selectionStart; se = ae.selectionEnd; } catch (_) { /* not a text input */ } }
    const views = { dashboard: viewDashboard, devices: viewDevices, vulns: viewVulns, scans: viewScans, map: viewMap, settings: viewSettings };
    const main = $('main');
    const frag = document.createDocumentFragment();
    add(frag, [(views[S.view] || viewDashboard)()]);
    main.replaceChildren(frag);
    if (fid) {
      const nx = document.getElementById(fid);
      if (nx) { nx.focus(); try { if (ss != null) nx.setSelectionRange(ss, se); } catch (_) { /* ignore */ } }
    }
    renderNav();
    renderDrawer();
    lastSig = signature();
  }

  // ---------- actions ----------
  async function startScan() {
    if (S.starting) return;
    S.starting = true;
    render();
    try {
      const body = { template: S.policy };
      if (S.range.trim()) body.range = S.range.trim();
      const r = await api('/api/scan', { method: 'POST', body });
      if (r.ok) {
        toast('Scan started');
        S.current = 'live';
        await refreshState();
        await loadDetail();
      } else toast((r.data && r.data.error) || `Could not start the scan (${r.status})`);
    } catch (e) {
      if (!(e instanceof AuthError)) toast('Cannot reach the phone');
    }
    S.starting = false;
    render();
    kick(1000);
  }
  async function stopScan() {
    try { await api('/api/scan/stop', { method: 'POST' }); toast('Stopping the scan…'); } catch (_) { /* offline */ }
    kick(500);
  }
  async function copyText(t) {
    try {
      if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(t); return true; }
    } catch (_) { /* fall back */ }
    const ta = $('clip');
    ta.value = t;
    ta.focus();
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.value = '';
    return ok;
  }
  async function copySummary() {
    const d = S.detail;
    if (!d) return;
    const c = d.counts || {};
    const L = [
      'SherSec scan summary',
      `Network:   ${d.network}${d.cidr ? ' (' + d.cidr + ')' : ''}`,
      ...(d.range ? [`Range:     ${d.range}`] : []),
      `Started:   ${fmtDT(d.startedAt)}`,
      `Completed: ${d.live ? 'in progress' : fmtDT(d.finishedAt)}`,
      `Duration:  ${fmtDur(d.durationMs)}`,
      `Policy:    ${d.policyName}`,
      `Devices:   ${d.hosts} · open ports: ${d.ports}`,
      `Findings:  ${c.CRITICAL || 0} critical, ${c.HIGH || 0} high, ${c.MEDIUM || 0} medium, ${c.LOW || 0} low, ${c.INFO || 0} info · ${d.kev} known-exploited`,
    ];
    const top = issues().filter(i => !i.suppressed && i.severity !== 'INFO').sort((a, b) => b.priority - a.priority).slice(0, 10);
    if (top.length) { L.push('', 'Top risks:'); top.forEach(i => L.push(`- [${SEV_NAME[i.severity]}] ${i.title} (${plural(i.hostCount, 'device')})`)); }
    L.push('', 'Devices:');
    sortHosts(hosts(), 'ip').forEach(h => L.push(`- ${h.ip.padEnd(15)}  ${nameOf(h)}  [${h.typeLabel}]${h.worst ? '  ' + SEV_NAME[h.worst] : ''}`));
    toast((await copyText(L.join('\n'))) ? 'Summary copied' : 'Copy failed');
  }
  // Tab-separated, so it pastes into a spreadsheet as columns and still reads as a list.
  async function copyDevices() {
    const cell = v => String(v == null ? '' : v).replace(/[\t\r\n]+/g, ' ');
    const rows = [['IP', 'Hostname', 'Name', 'MAC', 'Vendor', 'Type', 'OS', 'Open ports', 'Risk'].join('\t')];
    sortHosts(hosts(), S.dev.sort).forEach(h => rows.push([h.ip, h.hostname, h.label, h.mac, h.vendor, h.typeLabel, h.os,
      h.openPorts.map(p => p.port).join(' '), h.worst ? SEV_NAME[h.worst] : ''].map(cell).join('\t')));
    toast((await copyText(rows.join('\n'))) ? `${plural(hosts().length, 'device')} copied` : 'Copy failed');
  }
  async function copyLink() {
    toast((await copyText(location.origin + '/')) ? 'Link copied' : 'Copy failed');
  }
  let toastT = 0;
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.add('on');
    clearTimeout(toastT);
    toastT = setTimeout(() => t.classList.remove('on'), 2600);
  }

  // ---------- wiring ----------
  function bind() {
    $('login-form').addEventListener('submit', doLogin);
    $('pw-eye').addEventListener('click', () => { showPassword($('pw').type === 'password'); $('pw').focus(); });
    $('logout').addEventListener('click', logout);
    $('menu').addEventListener('click', () => ($('side').classList.contains('open') ? closeSide() : openSide()));
    $('scrim').addEventListener('click', closeSide);
    $('dscrim').addEventListener('click', closeDrawer);
    window.addEventListener('hashchange', route);
    document.addEventListener('keydown', e => {
      const typing = e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'SELECT' || e.target.tagName === 'TEXTAREA');
      if (e.key === 'Escape') {
        if (S.drawer) closeDrawer(); else closeSide();
      } else if (e.key === '/' && !typing && S.authed) {
        const s = $('main').querySelector('input[type="search"]');
        if (s) { e.preventDefault(); s.focus(); }
      } else if ((e.key === 'Enter' || e.key === ' ') && !typing && e.target && e.target.getAttribute && e.target.getAttribute('role') === 'button') {
        e.preventDefault();
        e.target.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
    });
    const isList = e => e.target && e.target.tagName === 'SELECT';
    ['pointerdown', 'keydown'].forEach(t => document.addEventListener(t, e => { if (isList(e)) choosing = e.key === 'Escape' || e.key === 'Tab' ? 0 : Date.now(); }));
    ['change', 'focusout'].forEach(t => document.addEventListener(t, e => { if (isList(e)) choosing = 0; }, true));
    document.addEventListener('visibilitychange', () => { if (!document.hidden) kick(200); });
    setInterval(() => {
      document.querySelectorAll('[data-since]').forEach(n => { n.textContent = fmtDur(serverNow() - Number(n.getAttribute('data-since'))); });
    }, 1000);
  }

  async function boot() {
    try {
      const cached = JSON.parse(store.get('palette') || 'null');
      if (cached && typeof cached === 'object') applyPalette(cached);
    } catch (_) { /* ignore */ }
    bind();
    let ping = null;
    try { ping = (await api('/api/ping')).data; } catch (_) { ping = null; }
    if (ping && ping.authed) {
      try { await enter(); } catch (_) { showLogin(); }
    } else {
      showLogin(ping ? '' : 'Cannot reach the phone. Check that the web panel is on.');
    }
  }
  boot();
})();

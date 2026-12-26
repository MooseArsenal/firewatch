/* FireWatch web UI.
 *
 * Everything on screen is built with DOM nodes and textContent; nothing from
 * the server (rule titles, event fields, usernames) is ever parsed as HTML.
 * The page runs under a CSP with no inline script or style.
 */
'use strict';

const TOKEN_KEY = 'firewatch.token';
const state = {
  token: sessionStorage.getItem(TOKEN_KEY),
  user: null,
  boot: null,
  view: 'coverage',
  techniques: {},
};

// ── DOM helpers ──────────────────────────────────────────────────

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}
const $app = () => document.getElementById('app');
const clear = (el) => { el.replaceChildren(); return el; };
// Replace an element's children, skipping the null/false left by conditionals.
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat().filter((k) => k !== null && k !== undefined && k !== false));
  return el;
}
const canEdit = () => state.user && (state.user.role === 'admin' || state.user.role === 'engineer');
const isAdmin = () => state.user && state.user.role === 'admin';

function notice(kind, text) { return h('div', { class: `notice ${kind}`, role: kind === 'error' ? 'alert' : 'status', text }); }
function when(iso) {
  if (!iso) return 'never';
  const d = new Date(iso);
  return isNaN(d) ? '' : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

const HEALTH_TEXT = {
  verified: 'Verified', noisy: 'Noisy', failing: 'Failing', unproven: 'Unproven',
  untested: 'Not tested', none: 'No rule',
};
const HEALTH_MEANING = {
  verified: 'Fires on a real sample of its technique, and on no false positive.',
  noisy: 'Fires on at least one false-positive sample. Tune it.',
  failing: 'A pinned expectation is not met.',
  unproven: 'Does not fire on any sample of its technique, so nothing shows it works.',
  untested: 'Changed since the last test run.',
};
const OUTCOME_TEXT = {
  hit: 'Hit', benign: 'Benign hit', other: 'Other attack', noise: 'Noise', miss: 'Miss', quiet: 'Quiet',
};
const OUTCOME_MEANING = {
  hit: 'Fired on a true positive for this rule\u2019s technique.',
  benign: 'Fired on real but authorised behaviour. Expected; the analyst closes it from context.',
  other: 'Fired on a true positive for a different technique.',
  noise: 'Fired on a false positive.',
  miss: 'Stayed quiet on a true positive for this rule\u2019s technique.',
};
const VERDICT_TEXT = {
  true_positive: 'True positive', false_positive: 'False positive', benign_true_positive: 'Benign true positive',
};
const healthChip = (s) => h('span', { class: `health ${s || 'untested'}`, text: HEALTH_TEXT[s || 'untested'] });
const tid = (t) => h('span', { class: 'tid', title: (state.techniques[t] || {}).name || '', text: t });

// ── API ──────────────────────────────────────────────────────────

class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function api(method, path, body) {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (_) {
    throw new ApiError(0, 'Could not reach the server.');
  }
  if (res.status === 204) return null;
  let data = null;
  try { data = await res.json(); } catch (_) { /* not JSON */ }
  if (res.ok) return data;
  let msg = `Request failed (${res.status}).`;
  const d = data && data.detail;
  if (typeof d === 'string') msg = d;
  else if (Array.isArray(d) && d.length) {
    msg = d.map((e) => `${(e.loc || []).filter((p) => p !== 'body').join('.') || 'input'}: ${e.msg}`).join('; ');
  }
  if (res.status === 401 && state.token && path !== '/api/auth/login') {
    signOutLocal();
    renderLogin('Your session has ended. Sign in again.');
  }
  throw new ApiError(res.status, msg);
}

function signOutLocal() {
  state.token = null; state.user = null;
  sessionStorage.removeItem(TOKEN_KEY);
}

// ── Sign-in ──────────────────────────────────────────────────────

function brand() {
  return h('div', { class: 'brand' }, h('img', { src: 'favicon.svg', alt: '' }), 'FireWatch');
}

function renderLogin(message) {
  const err = h('div');
  if (message) err.append(notice('warn', message));
  const user = h('input', { id: 'u', autocomplete: 'username', required: true });
  const pass = h('input', { id: 'p', type: 'password', autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Sign in' });
  const form = h('form', { class: 'panel login stack', onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true; clear(err);
    try {
      const r = await api('POST', '/api/auth/login', { username: user.value, password: pass.value });
      state.token = r.token; state.user = r.user;
      sessionStorage.setItem(TOKEN_KEY, r.token);
      await start();
    } catch (ex) {
      err.append(notice('error', ex.message)); btn.disabled = false; pass.value = ''; pass.focus();
    }
  } },
    brand(),
    h('p', { class: 'muted', text: 'Write detections, test them against real samples, see what you cover.' }),
    err,
    h('div', null, h('label', { for: 'u', text: 'Username' }), user),
    h('div', null, h('label', { for: 'p', text: 'Password' }), pass),
    btn);
  fill($app(), h('div', { class: 'login-wrap' }, form));
  user.focus();
}

function renderChangePassword(forced) {
  const err = h('div');
  const cur = h('input', { id: 'c', type: 'password', autocomplete: 'current-password', required: true });
  const nw = h('input', { id: 'n', type: 'password', autocomplete: 'new-password', required: true, minlength: 12 });
  const again = h('input', { id: 'a', type: 'password', autocomplete: 'new-password', required: true, minlength: 12 });
  const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Change password' });
  const form = h('form', { class: 'panel login stack', onsubmit: async (e) => {
    e.preventDefault(); clear(err);
    if (nw.value !== again.value) { err.append(notice('error', 'The two new passwords do not match.')); return; }
    btn.disabled = true;
    try {
      await api('POST', '/api/auth/change-password', { current_password: cur.value, new_password: nw.value });
      state.user.must_change_password = false;
      await start();
    } catch (ex) { err.append(notice('error', ex.message)); btn.disabled = false; }
  } },
    brand(),
    h('p', { class: 'muted', text: forced
      ? 'Your password was set by someone else. Choose your own before continuing.'
      : 'Changing your password signs you out everywhere else.' }),
    err,
    h('div', null, h('label', { for: 'c', text: 'Current password' }), cur),
    h('div', null, h('label', { for: 'n', text: 'New password (12 characters or more)' }), nw),
    h('div', null, h('label', { for: 'a', text: 'New password again' }), again),
    btn,
    forced ? null : h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: () => renderShell() }));
  fill($app(), h('div', { class: 'login-wrap' }, form));
  cur.focus();
}

// ── Shell ────────────────────────────────────────────────────────

const VIEWS = [
  ['coverage', 'Coverage'], ['rules', 'Rules'], ['samples', 'Sample events'], ['exercises', 'Exercises'], ['admin', 'Admin'],
];
let $main = null;

function renderShell() {
  const nav = h('nav', { class: 'nav', 'aria-label': 'Sections' },
    VIEWS.filter(([id]) => id !== 'admin' || isAdmin()).map(([id, label]) =>
      h('button', { type: 'button', 'aria-current': state.view === id ? 'page' : null, text: label,
        onclick: () => go(id) })));
  $main = h('main');
  fill($app(), 
    h('header', { class: 'topbar' }, brand(), nav, h('div', { class: 'spacer' }),
      h('span', { class: 'who', text: `${state.user.username} \u00b7 ${state.user.role}` }),
      themeButton(),
      h('button', { class: 'btn sm', type: 'button', text: 'Change password', onclick: () => renderChangePassword(false) }),
      h('button', { class: 'btn sm', type: 'button', text: 'Sign out', onclick: async () => {
        try { await api('POST', '/api/auth/logout'); } catch (_) { /* signing out anyway */ }
        signOutLocal(); renderLogin();
      } })),
    $main);
  renderView();
}

function themeButton() {
  const label = () => (window.fwTheme && window.fwTheme.current() === 'dark' ? 'Light mode' : 'Dark mode');
  const btn = h('button', { class: 'btn sm theme-toggle', type: 'button', text: label(),
    onclick: () => { if (window.fwTheme) { window.fwTheme.toggle(); btn.textContent = label(); } } });
  return btn;
}

function go(view, arg) { state.view = view; state.arg = arg || null; renderShell(); }

function renderView() {
  const fn = { coverage: viewCoverage, rules: viewRules, samples: viewSamples, exercises: viewExercises, admin: viewAdmin }[state.view];
  fn($main).catch((ex) => { if (ex.status !== 401) fill($main, notice('error', ex.message)); });
}

function pageHead(title, blurb, ...actions) {
  return h('div', { class: 'page-head' },
    h('div', null, h('h1', { text: title }), h('p', { text: blurb })),
    h('div', { class: 'spacer' }), ...actions);
}

function drawer(title, build) {
  const close = () => { scrim.remove(); document.removeEventListener('keydown', onKey); if (prev) prev.focus(); };
  const prev = document.activeElement;
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const body = h('div', { class: 'stack' });
  const closeBtn = h('button', { class: 'btn sm', type: 'button', text: 'Close', onclick: close });
  const scrim = h('div', { class: 'scrim', onclick: (e) => { if (e.target === scrim) close(); } },
    h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'row' }, h('h2', { text: title }), h('div', { class: 'spacer' }), closeBtn), body));
  document.body.append(scrim);
  document.addEventListener('keydown', onKey);
  closeBtn.focus();
  build(body, close);
  return close;
}

// ── First-run cue ────────────────────────────────────────────────
// A short "start here" panel on the Coverage page. It is only a pointer to
// three real places in the product; dismissing it is remembered in this
// browser and nothing is sent to the server.
const START_KEY = 'firewatch-start-hidden';
function startHidden() { try { return localStorage.getItem(START_KEY) === '1'; } catch (_) { return false; } }
function startHere(cov) {
  if (startHidden()) return null;
  const withRule = cov.tactics.flatMap((t) => t.techniques).find((c) => c.state === 'verified' && c.rules.length);
  const gap = cov.gaps[0];
  const step = (label, text, onclick) => h('li', null,
    h('button', { class: 'btn link', type: 'button', text: label, onclick }), h('span', { class: 'small muted', text }));
  const panel = h('section', { class: 'panel start-here', 'aria-label': 'Start here' },
    h('div', { class: 'row' }, h('h2', { text: 'New to FireWatch? Start here' }), h('div', { class: 'spacer' }),
      h('button', { class: 'btn sm', type: 'button', text: 'Hide this', onclick: () => {
        try { localStorage.setItem(START_KEY, '1'); } catch (_) { /* hidden for this page view only */ }
        panel.remove();
      } })),
    h('p', { class: 'small muted', text: 'FireWatch tests each detection rule against recorded events and only counts a technique as covered when a rule really fires on it.' }),
    h('ol', null,
      step(withRule ? `Open a proven rule (${withRule.id})` : 'Open the rules',
        'See the rule, the events it matched and the ones it correctly ignored.',
        () => go('rules', withRule ? { open: withRule.rules[0].id } : null)),
      step('Look at the sample events', 'These are the recorded attacks and normal activity every rule is tested against.',
        () => go('samples')),
      gap && canEdit()
        ? step(`Close a gap (${gap.id})`, `A sample of ${gap.name} exists and no verified rule catches it. Write one and test it.`,
          () => go('rules', { newFor: gap.id }))
        : step('Read the map below', 'Green is proven by a test. Select any technique to see its rules and samples.',
          () => { const m = document.querySelector('.cov-grid'); if (m) m.scrollIntoView({ behavior: 'smooth' }); })));
  return panel;
}

// ── Coverage ─────────────────────────────────────────────────────

async function viewCoverage(root) {
  fill(root, h('p', { class: 'muted', text: 'Loading coverage\u2026' }));
  const cov = await api('GET', '/api/coverage');
  const t = cov.totals;
  const total = cov.technique_count;

  const exportBtn = h('button', { class: 'btn', type: 'button', text: 'Export Navigator layer', onclick: async () => {
    const layer = await api('GET', '/api/coverage/navigator');
    const url = URL.createObjectURL(new Blob([JSON.stringify(layer, null, 2)], { type: 'application/json' }));
    const a = h('a', { href: url, download: 'firewatch-coverage-layer.json' });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } });

  const stats = h('div', { class: 'stats' },
    [['verified', 'verified by a test'], ['noisy', 'covered, but noisy'], ['failing', 'with a failing rule'],
      ['unproven', 'with an unproven rule'], ['none', 'with no rule']].map(([k, label]) =>
      h('div', { class: `stat ${k}` }, h('b', { text: t[k] }), h('span', { text: `techniques ${label}` }))));
  const meter = h('div', { class: 'meter', role: 'img',
    'aria-label': `${t.verified} of ${total} techniques verified` });
  for (const k of ['verified', 'noisy', 'failing', 'unproven']) {
    if (!t[k]) continue;
    const seg = h('i', { class: k });
    seg.style.setProperty('flex', `${t[k]} 0 0`);
    meter.append(seg);
  }
  const rest = total - t.verified - t.noisy - t.failing - t.unproven;
  const pad = h('i'); pad.style.setProperty('flex', `${rest} 0 0`); meter.append(pad);

  const detail = h('div', { class: 'panel' }, h('h2', { text: 'Technique' }),
    h('p', { class: 'muted', text: 'Select a technique on the map to see its rules and samples.' }));
  let pressed = null;
  const showCell = (c, btn) => {
    if (pressed) pressed.setAttribute('aria-pressed', 'false');
    pressed = btn; btn.setAttribute('aria-pressed', 'true');
    fill(detail, 
      h('h2', { text: c.id }), h('p', { text: c.name || 'Not in the bundled technique list.' }),
      h('p', null, healthChip(c.state)),
      h('p', { class: 'small muted', text: c.samples
        ? `${c.samples} true-positive sample${c.samples === 1 ? '' : 's'} to test against.`
        : 'No true-positive sample for this technique, so a rule cannot be proven here. Add one under Sample events.' }),
      c.rules.length ? h('div', null, c.rules.map((r) => h('div', { class: 'gap' },
        h('button', { class: 'btn link name', type: 'button', text: r.title, onclick: () => go('rules', { open: r.id }) }),
        healthChip(r.health)))) : null,
      canEdit() ? h('button', { class: 'btn sm', type: 'button', text: 'Write a rule for this',
        onclick: () => go('rules', { newFor: c.id }) }) : null);
  };

  const map = h('div', { class: 'panel' },
    h('div', { class: 'legend' },
      ['verified', 'noisy', 'failing', 'unproven'].map((k) => h('span', { class: `cell ${k}`, text: HEALTH_TEXT[k] })),
      h('span', { class: 'cell', text: 'No rule' }),
      h('span', { text: '\u2022 = a true-positive sample exists' })),
    cov.tactics.map((tac) => {
      const done = tac.techniques.filter((c) => c.state === 'verified').length;
      return h('div', { class: 'tactic' },
        h('div', { class: 'tactic-name' }, tac.name, h('small', { text: `${done} of ${tac.techniques.length} verified` })),
        h('div', { class: 'cells' }, tac.techniques.map((c) => {
          const b = h('button', { type: 'button',
            class: `cell ${c.state === 'none' ? '' : c.state}${c.samples ? ' has-sample' : ''}`,
            'aria-pressed': 'false', text: c.id,
            title: `${c.name} \u2014 ${HEALTH_TEXT[c.state]}`,
            'aria-label': `${c.id} ${c.name}: ${HEALTH_TEXT[c.state]}` });
          b.addEventListener('click', () => showCell(c, b));
          return b;
        })));
    }));

  const gaps = h('div', { class: 'panel' }, h('h2', { text: 'Gaps to work first' }),
    h('p', { class: 'small muted', text: 'A sample of the attack exists and no verified rule catches it.' }),
    cov.gaps.length ? cov.gaps.slice(0, 14).map((g) => h('div', { class: 'gap' },
      tid(g.id), h('span', { class: 'name', text: g.name }), healthChip(g.state))) : notice('ok', 'No gaps against the current samples.'),
    cov.gaps.length > 14 ? h('p', { class: 'small muted', text: `and ${cov.gaps.length - 14} more.` }) : null);

  fill(root, 
    pageHead('Coverage',
      `ATT&CK v${cov.attack_version}, ${total} techniques. A technique counts as covered only when a rule fires on a real sample of it.`,
      exportBtn),
    startHere(cov),
    cov.rules.untested ? notice('warn', `${cov.rules.untested} rule${cov.rules.untested === 1 ? ' has' : 's have'} changed inputs since the last test. Re-test all from the Rules page.`) : null,
    stats, meter,
    h('div', { class: 'cov-grid' }, map, h('div', { class: 'side' }, detail, gaps)));
}

// ── Rules ────────────────────────────────────────────────────────

function ruleTemplate(technique) {
  const id = (crypto.randomUUID && crypto.randomUUID()) || '';
  const tag = technique ? `attack.${technique.toLowerCase()}` : 'attack.t0000';
  return [
    'title: ', `id: ${id}`, 'status: experimental', 'description: ',
    `author: ${state.user.username}`, 'tags:', `  - ${tag}`,
    'logsource:', '  category: process_creation', '  product: windows',
    'detection:', '  selection:', "    Image|endswith: '\\example.exe'", '  condition: selection',
    'falsepositives:', '  - ', 'level: medium', '',
  ].join('\n');
}

async function viewRules(root) {
  const arg = state.arg || {}; state.arg = null;
  let rules = await api('GET', '/api/rules');
  let current = null;     // {id?, version?, enabled?}
  let filter = '';
  let healthFilter = '';

  const listEl = h('div', { class: 'list-items' });
  const pane = h('div', { class: 'stack' });
  const search = h('input', { type: 'search', placeholder: 'Filter rules', 'aria-label': 'Filter rules',
    oninput: () => { filter = search.value.toLowerCase(); drawList(); } });
  const healthSel = h('select', { 'aria-label': 'Filter by health',
    onchange: () => { healthFilter = healthSel.value; drawList(); } },
    h('option', { value: '', text: 'All' }),
    ['verified', 'noisy', 'failing', 'unproven', 'untested'].map((k) => h('option', { value: k, text: HEALTH_TEXT[k] })));

  function drawList() {
    const shown = rules.filter((r) =>
      (!filter || r.title.toLowerCase().includes(filter) || r.techniques.join(' ').toLowerCase().includes(filter)) &&
      (!healthFilter || (r.health || 'untested') === healthFilter));
    fill(listEl, shown.length ? shown.map((r) =>
      h('button', { type: 'button', class: `item${r.enabled ? '' : ' off'}`,
        'aria-current': current && current.id === r.id ? 'true' : null, onclick: () => openRule(r.id) },
        h('div', { class: 't', text: r.title }),
        h('div', { class: 'm' }, healthChip(r.health), h('span', { class: `sev ${r.level}`, text: r.level }),
          r.techniques.map(tid), r.enabled ? null : h('span', { class: 'small muted', text: 'disabled' }))))
      : h('p', { class: 'muted', text: 'No rules match.' }));
  }

  async function refreshList() { rules = await api('GET', '/api/rules'); drawList(); }

  function resultsBlock(run, ruleId, onPinned) {
    const c = run.counts;
    const rows = run.results;
    return h('div', { class: 'panel stack' },
      h('div', { class: 'row' }, h('h2', { text: 'Test result' }), healthChip(run.health),
        h('span', { class: 'small muted', text: HEALTH_MEANING[run.health] })),
      run.has_technique ? null : notice('warn', 'This rule has no ATT&CK technique tag (for example attack.t1059.001), so it cannot count toward coverage.'),
      h('div', { class: 'counts' },
        [['hit', 'hits'], ['miss', 'misses'], ['noise', 'noise'], ['benign', 'benign hits'], ['other', 'other attacks']]
          .map(([k, label]) => h('span', { title: OUTCOME_MEANING[k] }, h('b', { text: c[k] }), label)),
        h('span', { class: 'muted', text: `against ${run.tested} sample events` })),
      run.stale_pins.length ? notice('warn', `${run.stale_pins.length} pinned sample(s) no longer exist.`) : null,
      rows.length ? h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Outcome', 'Sample event', 'Verdict', 'Technique', 'Matched', 'Expectation'].map((x) => h('th', { text: x })))),
        h('tbody', null, rows.map((r) => {
          const out = r.outcome || 'quiet';
          const pin = ruleId && canEdit()
            ? h('select', { 'aria-label': `Expectation for ${r.title}`, onchange: async (e) => {
              e.target.disabled = true;
              try { onPinned(await api('PUT', `/api/rules/${ruleId}/pins`, { fixture_id: r.fixture_id, expect: e.target.value || null })); }
              catch (ex) { alertInto(pane, ex.message); e.target.disabled = false; }
            } },
              h('option', { value: '', text: 'None' }),
              h('option', { value: 'fire', text: 'Must fire', selected: r.pin === 'fire' }),
              h('option', { value: 'quiet', text: 'Must stay quiet', selected: r.pin === 'quiet' }))
            : h('span', { text: r.pin ? (r.pin === 'fire' ? 'Must fire' : 'Must stay quiet') : '' });
          return h('tr', null,
            h('td', null, h('span', { class: `outcome ${out}`, title: OUTCOME_MEANING[out] || '', text: OUTCOME_TEXT[out] }),
              r.pin_ok === false ? h('div', { class: 'small', text: 'Expectation not met' }) : null),
            h('td', null, h('button', { class: 'btn link', type: 'button', text: r.title,
              onclick: () => openSample(r.fixture_id, r.matched) })),
            h('td', null, h('span', { class: `verdict ${r.verdict}`, text: VERDICT_TEXT[r.verdict] })),
            h('td', null, tid(r.technique)),
            h('td', { class: 'mono', text: r.matched.join(', ') }),
            h('td', null, pin));
        })))) : h('p', { class: 'muted', text: 'The rule fired on nothing, and no sample of its technique exists to miss.' }));
  }

  function alertInto(el, msg) {
    el.querySelectorAll('.notice.error.flash').forEach((n) => n.remove());
    const n = notice('error', msg); n.classList.add('flash'); el.prepend(n);
    n.scrollIntoView({ block: 'nearest' });
  }

  function editor(rule, pins, initialRun) {
    current = rule ? { id: rule.id } : { id: null };
    drawList();
    const isNew = !rule;
    const ro = !canEdit();
    const ta = h('textarea', { spellcheck: 'false', 'aria-label': 'Sigma rule (YAML)', readonly: ro,
      value: rule ? rule.body : ruleTemplate(arg.newFor) });
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Tab' && !e.shiftKey && !e.ctrlKey && !e.altKey && !ro) {
        e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end');
      }
    });
    const note = h('input', { placeholder: 'What changed and why (kept in history)', maxlength: 300, 'aria-label': 'Change note' });
    const out = h('div');
    let version = rule ? rule.version : null;
    let enabled = rule ? rule.enabled : true;

    const showRun = (run) => fill(out, resultsBlock(run, current.id, (r) => { showRun(r.run); refreshList(); }));
    const busy = async (btn, fn) => {
      btn.disabled = true; pane.querySelectorAll('.notice.flash').forEach((n) => n.remove());
      try { await fn(); } catch (ex) { if (ex.status !== 401) alertInto(pane, ex.message); } finally { btn.disabled = false; }
    };

    const testBtn = h('button', { class: 'btn', type: 'button', text: ro ? 'Run test' : 'Test without saving' });
    testBtn.addEventListener('click', () => busy(testBtn, async () => {
      if (ro) { showRun((await api('POST', `/api/rules/${rule.id}/run`)).run); return; }
      const r = await api('POST', '/api/rules/validate', { body: ta.value });
      // An unsaved draft has no pins to edit.
      fill(out, resultsBlock(r.run, null, () => {}));
    }));
    const saveBtn = h('button', { class: 'btn primary', type: 'button', text: isNew ? 'Save rule' : 'Save new version' });
    saveBtn.addEventListener('click', () => busy(saveBtn, async () => {
      const r = current.id
        ? await api('PUT', `/api/rules/${current.id}`, { body: ta.value, note: note.value, version })
        : await api('POST', '/api/rules', { body: ta.value, note: note.value });
      await refreshList();
      editor(r.rule, {}, r.run);
      const ok = notice('ok', `Saved as version ${r.rule.version}.`); ok.classList.add('flash'); pane.prepend(ok);
    }));
    const toggleBtn = h('button', { class: 'btn', type: 'button', text: enabled ? 'Disable' : 'Enable' });
    toggleBtn.addEventListener('click', () => busy(toggleBtn, async () => {
      const r = await api('PATCH', `/api/rules/${current.id}`, { enabled: !enabled });
      enabled = r.enabled; toggleBtn.textContent = enabled ? 'Disable' : 'Enable'; await refreshList();
    }));
    const histBtn = h('button', { class: 'btn', type: 'button', text: 'History', onclick: () => openHistory(current.id, ta) });
    const delBtn = h('button', { class: 'btn danger', type: 'button', text: 'Delete' });
    delBtn.addEventListener('click', () => {
      if (!window.confirm(`Delete "${rule.title}" and its history? This cannot be undone.`)) return;
      busy(delBtn, async () => {
        await api('DELETE', `/api/rules/${current.id}`);
        current = null; await refreshList(); placeholder();
      });
    });

    fill(pane, 
      h('div', { class: 'panel stack editor' },
        h('div', { class: 'row' },
          h('h2', { text: isNew ? 'New rule' : rule.title }),
          rule ? h('span', { class: 'small muted', text: `version ${rule.version} \u00b7 last tested ${when(rule.last_tested_at)}` }) : null),
        ta,
        ro ? null : note,
        h('div', { class: 'row' }, testBtn, ro ? null : saveBtn, h('div', { class: 'spacer' }),
          rule ? histBtn : null, rule && !ro ? toggleBtn : null, rule && !ro ? delBtn : null),
        h('p', { class: 'small muted', text: 'Sigma YAML. Supported: contains, startswith, endswith, all, re, cased, exists, cidr; and / or / not, 1 of, all of. Aggregations and correlations are not run here.' })),
      out,
      aiPanel(ta, () => current && current.id, resultsBlock));
    if (initialRun) showRun(initialRun);
    else if (rule) {
      api('POST', `/api/rules/${rule.id}/run`).then((r) => { if (current && current.id === rule.id) showRun(r.run); })
        .catch((ex) => { if (ex.status !== 401) alertInto(pane, ex.message); });
    }
  }

  async function openRule(id) {
    try { const r = await api('GET', `/api/rules/${id}`); editor(r.rule, r.pins); }
    catch (ex) { if (ex.status !== 401) alertInto(pane, ex.message); }
  }

  function placeholder() {
    fill(pane, h('div', { class: 'panel' }, h('h2', { text: 'Pick a rule' }),
      h('p', { class: 'muted', text: 'Choose a rule on the left to see how it does against the sample events, or start a new one.' })));
  }

  const newBtn = canEdit() ? h('button', { class: 'btn primary', type: 'button', text: 'New rule', onclick: () => { arg.newFor = null; editor(null); } }) : null;
  const retest = canEdit() ? h('button', { class: 'btn', type: 'button', text: 'Re-test all' }) : null;
  if (retest) retest.addEventListener('click', async () => {
    retest.disabled = true; retest.textContent = 'Testing\u2026';
    try {
      const r = await api('POST', '/api/rules/run-all');
      await refreshList();
      const bits = [`${r.tested} tested`];
      if (r.errors.length) bits.push(`${r.errors.length} could not run`);
      if (r.skipped) bits.push(`${r.skipped} skipped (time limit), run again`);
      const n = notice(r.errors.length || r.skipped ? 'warn' : 'ok', bits.join(', ') + '.'); n.classList.add('flash');
      pane.prepend(n);
    } catch (ex) { if (ex.status !== 401) alertInto(pane, ex.message); }
    retest.disabled = false; retest.textContent = 'Re-test all';
  });

  fill(root, 
    pageHead('Rules', 'Each rule is tested against every sample event. Health is the worst thing true of it.', retest, newBtn),
    h('div', { class: 'split' },
      h('div', { class: 'list' }, h('div', { class: 'list-tools' }, search, healthSel), listEl),
      pane));
  drawList();
  if (arg.open) await openRule(arg.open);
  else if (arg.newFor && canEdit()) editor(null);
  else placeholder();
}

// ── AI assist (optional; drafts only, nothing is saved) ─────────

const aiOn = () => canEdit() && state.ai && state.ai.configured && state.ai.org_enabled;

function aiPanel(textarea, getRuleId, resultsBlock) {
  if (!aiOn()) return null;
  const out = h('div', { class: 'stack' });
  const firstTag = () => {
    const m = /attack\.(t\d{4}(?:\.\d{3})?)/i.exec(textarea.value);
    return m && m[1].toLowerCase() !== 't0000' ? m[1].toUpperCase() : '';
  };
  const tech = h('input', { id: 'ai-tech', maxlength: 9, placeholder: 'T1059.001', value: firstTag() });
  const hint = h('input', { id: 'ai-hint', maxlength: 500, placeholder: 'Optional: what to focus on' });
  const draftBtn = h('button', { class: 'btn', type: 'button', text: 'Draft a rule' });
  const tuneBtn = h('button', { class: 'btn', type: 'button', text: 'Suggest tuning' });
  const desc = h('textarea', { id: 'ai-desc', maxlength: 1500, rows: 3,
    placeholder: 'For example: alert when a Word or Excel process starts PowerShell with an encoded command' });
  const alertBox = h('textarea', { id: 'ai-alert', maxlength: 16000, rows: 5, spellcheck: 'false',
    placeholder: 'Optional: paste one alert or log event, as JSON or as "Field: value" lines' });
  const alertIs = h('select', { id: 'ai-alert-is' },
    h('option', { value: 'attack', text: 'an attack the rule should catch' }),
    h('option', { value: 'benign', text: 'not an attack; the rule should stay quiet' }));
  const describeBtn = h('button', { class: 'btn primary', type: 'button', text: 'Draft and test' });
  const buttons = [draftBtn, tuneBtn, describeBtn];

  const list = (title, items) => (items && items.length
    ? h('div', null, h('h3', { text: title }), h('ul', null, items.map((i) => h('li', { text: i })))) : null);

  function show(r, kind) {
    if (r.called === false) { fill(out, notice('ok', r.message)); return; }
    const load = h('button', { class: 'btn primary', type: 'button', text: 'Load into editor', onclick: () => {
      textarea.value = r.yaml; textarea.focus();
      fill(out, notice('ok', 'Loaded into the editor. Nothing is saved until you save it.'));
    } });
    fill(out,
      r.valid ? null : notice('error', `The draft is not a rule FireWatch can run: ${r.error}`),
      r.understood ? h('p', null, h('strong', { text: 'Understood as: ' }), r.understood) : null,
      kind === 'describe' ? pastedResult(r) : null,
      (r.warnings || []).map((w) => notice('warn', w)),
      r.summary ? h('p', { text: r.summary }) : null,
      list('Changes', r.changes), list('Check before you rely on it', r.assumptions),
      list('Likely false positives', r.false_positives),
      kind === 'tune' && r.valid ? h('p', { class: 'small muted',
        text: `Before: ${r.before.counts.hit} hits, ${r.before.counts.miss} misses, ${r.before.counts.noise} noise. `
          + `After: ${r.run.counts.hit} hits, ${r.run.counts.miss} misses, ${r.run.counts.noise} noise.` }) : null,
      h('pre', { text: r.yaml }),
      h('div', { class: 'row' }, r.valid ? load : null,
        kind === 'describe' && r.valid && r.pasted.parsed ? keepButton(r) : null,
        h('span', { class: 'small muted', text: (kind === 'describe'
          ? (r.sent.alert_fields ? `${r.sent.alert_fields} alert field${r.sent.alert_fields === 1 ? '' : 's'} sent`
            : r.sent.alert_lines ? `${r.sent.alert_lines} alert line${r.sent.alert_lines === 1 ? '' : 's'} sent` : 'No alert sent')
          : `${r.sent.samples} sample event${r.sent.samples === 1 ? '' : 's'} sent`)
          + (r.sent.redactions ? `, ${r.sent.redactions} value${r.sent.redactions === 1 ? '' : 's'} redacted` : '') + '.' })),
      r.valid ? resultsBlock(r.run, null, () => {}) : null);
  }

  // How the draft did on the alert that was pasted, stated before anything else.
  function pastedResult(r) {
    const p = r.pasted;
    if (!r.valid || !p.parsed || p.ok === null) return null;
    const did = p.fired ? 'fires on' : 'stays quiet on';
    return notice(p.ok ? 'ok' : 'error', `Tested against the alert you pasted: the draft ${did} it`
      + (p.ok ? ', as you asked.' : `, but you asked for it to ${p.expect === 'fire' ? 'fire' : 'stay quiet'}.`)
      + (p.events > 1 ? ` Only the first of the ${p.events} events you pasted was used.` : ''));
  }

  // Keeping the alert as a sample event is what makes the test last: from then
  // on every run of every rule includes it. It is the engineer's choice.
  function keepButton(r) {
    const btn = h('button', { class: 'btn', type: 'button', text: 'Keep the alert as a sample event' });
    btn.addEventListener('click', async () => {
      const title = window.prompt('A name for this sample event:', 'Pasted alert');
      if (!title || !title.trim()) return;
      btn.disabled = true;
      try {
        await api('POST', '/api/fixtures', { title: title.trim().slice(0, 200), source: 'Pasted alert',
          verdict: r.pasted.expect === 'fire' ? 'true_positive' : 'false_positive',
          technique: (r.techniques && r.techniques[0]) || '', fields: r.pasted.fields });
        btn.replaceWith(h('span', { class: 'small', text: 'Kept as a sample event. Every rule is now tested against it.' }));
      } catch (ex) { btn.disabled = false; if (ex.status !== 401) fail(ex); }
    });
    return btn;
  }

  async function run(btn, kind, path, body) {
    const label = btn.textContent;
    buttons.forEach((b) => { b.disabled = true; }); btn.textContent = 'Working\u2026';
    fill(out, h('p', { class: 'muted', text: 'Asking the assistant. This can take a minute.' }));
    try { show(await api('POST', path, body), kind); }
    catch (ex) { if (ex.status !== 401) fill(out, notice('error', ex.message)); }
    buttons.forEach((b) => { b.disabled = false; }); btn.textContent = label;
  }
  describeBtn.addEventListener('click', () => {
    if (!desc.value.trim() && !alertBox.value.trim()) {
      fill(out, notice('error', 'Describe what to detect, or paste an alert, or both.')); return;
    }
    run(describeBtn, 'describe', '/api/ai/describe-rule',
      { description: desc.value, alert: alertBox.value, alert_is: alertIs.value });
  });
  draftBtn.addEventListener('click', () => {
    if (!/^[Tt]\d{4}(\.\d{3})?$/.test(tech.value.trim())) {
      fill(out, notice('error', 'Enter an ATT&CK technique such as T1059 or T1059.001.')); return;
    }
    if (textarea.value.trim() && !window.confirm('A draft does not change the editor until you load it. Ask for a draft?')) return;
    run(draftBtn, 'draft', '/api/ai/draft-rule', { technique: tech.value.trim(), hint: hint.value });
  });
  tuneBtn.addEventListener('click', () =>
    run(tuneBtn, 'tune', '/api/ai/tune-rule', { body: textarea.value, rule_id: getRuleId() || null }));

  return h('div', { class: 'panel stack ai' },
    h('div', { class: 'row' }, h('h2', { text: 'Assistant' }),
      h('span', { class: 'small muted', text: 'Optional. Drafts are tested before you see them and are never saved for you.' })),
    h('h3', { text: 'Describe it, or paste an alert' }),
    h('div', { class: 'stack describe' },
      h('div', null, h('label', { for: 'ai-desc', text: 'What do you want to detect?' }), desc),
      h('div', null, h('label', { for: 'ai-alert', text: 'An alert to build from' }), alertBox),
      h('div', { class: 'row' }, h('label', { for: 'ai-alert-is', text: 'The pasted alert is' }), alertIs),
      h('div', { class: 'row' }, describeBtn,
        h('span', { class: 'small muted', text: 'The draft is run against your sample events, and against the alert you pasted.' }))),
    h('h3', { text: 'Or start from a technique, or tune the rule in the editor' }),
    h('div', { class: 'form-grid' },
      h('div', null, h('label', { for: 'ai-tech', text: 'Technique' }), tech),
      h('div', null, h('label', { for: 'ai-hint', text: 'Hint' }), hint)),
    h('div', { class: 'row' }, draftBtn, tuneBtn),
    h('details', null, h('summary', { text: 'What is sent' }),
      h('p', { class: 'small muted', text: `Describe: ${state.ai.notices.describe_rule}` }),
      h('p', { class: 'small muted', text: `Draft: ${state.ai.notices.draft_rule}` }),
      h('p', { class: 'small muted', text: `Tune: ${state.ai.notices.tune_rule}` })),
    out);
}

function openHistory(ruleId, textarea) {
  drawer('Rule history', async (body) => {
    body.append(h('p', { class: 'muted', text: 'Loading\u2026' }));
    try {
      const versions = await api('GET', `/api/rules/${ruleId}/versions`);
      fill(body, versions.map((v) => h('div', { class: 'version' },
        h('div', { class: 'row' }, h('strong', { text: `Version ${v.version}` }),
          h('span', { class: 'small muted', text: `${v.author_name || 'unknown'} \u00b7 ${when(v.created_at)}` }),
          h('div', { class: 'spacer' }),
          canEdit() ? h('button', { class: 'btn sm', type: 'button', text: 'Load into editor',
            onclick: () => { textarea.value = v.body; textarea.focus(); } }) : null),
        v.note ? h('p', { class: 'small', text: v.note }) : null,
        h('pre', { text: v.body }))));
    } catch (ex) { fill(body, notice('error', ex.message)); }
  });
}

// ── Sample events ────────────────────────────────────────────────

function openSample(id, matchedSelections) {
  drawer('Sample event', async (body, close) => {
    body.append(h('p', { class: 'muted', text: 'Loading\u2026' }));
    try {
      const f = await api('GET', `/api/fixtures/${id}`);
      const kv = (fields) => {
        const dl = h('dl', { class: 'kv' });
        for (const [k, v] of Object.entries(fields)) dl.append(h('dt', { text: k }), h('dd', { text: v }));
        return dl;
      };
      const events = f.events || null;
      const fieldsBlock = events
        ? h('div', { class: 'stack' },
          h('h3', { text: `${events.length} events over ${span(events[events.length - 1].t)}` }),
          events.map((e, i) => h('details', { open: i === 0 ? '' : null },
            h('summary', { text: `+${span(e.t)}  ${eventLabel(e.fields)}` }), kv(e.fields))))
        : h('div', null, h('h3', { text: 'Fields' }), kv(f.fields));
      fill(body, 
        h('h3', { text: f.title }),
        h('div', { class: 'row' }, h('span', { class: `verdict ${f.verdict}`, text: VERDICT_TEXT[f.verdict] }),
          f.technique ? tid(f.technique) : null, (f.also_techniques || []).map(tid),
          h('span', { class: 'small muted', text: `${f.category} \u00b7 ${f.builtin ? 'built in (Garrison drill)' : 'added by your team'}` })),
        f.source ? h('p', { class: 'small muted', text: f.source }) : null,
        matchedSelections && matchedSelections.length
          ? h('p', { class: 'small', text: `Matched: ${matchedSelections.join(', ')}` }) : null,
        fieldsBlock,
        f.context && f.context.length ? h('div', null, h('h3', { text: 'Context the analyst had' }),
          h('ul', null, f.context.map((c) => h('li', { text: c })))) : null,
        f.summary ? h('div', null, h('h3', { text: 'Why this verdict' }), h('p', { text: f.summary })) : null,
        !f.builtin && canEdit() ? h('button', { class: 'btn danger', type: 'button', text: 'Delete sample event',
          onclick: async () => {
            if (!window.confirm('Delete this sample event? Rules will need re-testing.')) return;
            try { await api('DELETE', `/api/fixtures/${id}`); close(); if (state.view === 'samples') renderView(); }
            catch (ex) { body.prepend(notice('error', ex.message)); }
          } }) : null);
    } catch (ex) { fill(body, notice('error', ex.message)); }
  });
}

function span(seconds) {
  const s = Math.round(seconds);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function eventLabel(fields) {
  const pick = ['EventID', 'event_id', 'eventName', 'TargetUserName', 'user', 'User', 'IpAddress', 'src_ip'];
  const parts = pick.filter((k) => fields[k] !== undefined && fields[k] !== '').slice(0, 3).map((k) => `${k}=${fields[k]}`);
  return parts.join('  ') || Object.keys(fields).slice(0, 2).join(', ');
}

function addSampleForm(onDone) {
  drawer('Add a sample event', (body, close) => {
    const err = h('div');
    const f = {
      title: h('input', { id: 's-title', required: true, maxlength: 200 }),
      source: h('input', { id: 's-source', maxlength: 200, placeholder: 'Sysmon \u00b7 Event ID 1' }),
      category: h('select', { id: 's-cat' }, ['endpoint', 'network', 'identity', 'email', 'cloud', 'other'].map((c) => h('option', { value: c, text: c }))),
      verdict: h('select', { id: 's-verdict' }, Object.entries(VERDICT_TEXT).map(([k, v]) => h('option', { value: k, text: v }))),
      technique: h('input', { id: 's-tech', maxlength: 12, placeholder: 'T1059.001' }),
      fields: h('textarea', { id: 's-fields', rows: 10, spellcheck: 'false', class: 'mono', required: true,
        placeholder: '{\n  "Image": "C:\\\\Windows\\\\System32\\\\certutil.exe",\n  "CommandLine": "certutil -urlcache -f http://..."\n}' }),
      summary: h('textarea', { id: 's-sum', rows: 3, maxlength: 2000 }),
    };
    const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Add sample event' });
    body.append(
      notice('warn', 'Remove real usernames, hostnames and secrets before pasting a production event.'),
      err,
      h('form', { class: 'form-grid', onsubmit: async (e) => {
        e.preventDefault(); clear(err);
        let fields;
        try { fields = JSON.parse(f.fields.value); } catch (_) {
          err.append(notice('error', 'Fields must be valid JSON: one object of name/value pairs, or a list of them.')); return;
        }
        const many = Array.isArray(fields);
        btn.disabled = true;
        try {
          await api('POST', '/api/fixtures', { title: f.title.value, source: f.source.value, category: f.category.value,
            verdict: f.verdict.value, technique: f.technique.value, summary: f.summary.value,
            ...(many ? { events: fields } : { fields }) });
          close(); onDone();
        } catch (ex) { err.append(notice('error', ex.message)); btn.disabled = false; }
      } },
        h('div', { class: 'full' }, h('label', { for: 's-title', text: 'Title' }), f.title),
        h('div', null, h('label', { for: 's-verdict', text: 'Verdict' }), f.verdict),
        h('div', null, h('label', { for: 's-tech', text: 'ATT&CK technique' }), f.technique),
        h('div', null, h('label', { for: 's-cat', text: 'Category' }), f.category),
        h('div', null, h('label', { for: 's-source', text: 'Log source' }), f.source),
        h('div', { class: 'full' }, h('label', { for: 's-fields', text: 'Fields (JSON object, flat)' }), f.fields,
          h('p', { class: 'small muted', text: 'For a pattern across several events (a password spray, a burst of failures), paste a JSON list of events instead. Each needs a time: a timestamp field such as "@timestamp", or "_offset" in seconds.' })),
        h('div', { class: 'full' }, h('label', { for: 's-sum', text: 'Why this verdict (optional)' }), f.summary),
        h('div', { class: 'full' }, btn)));
    f.title.focus();
  });
}

async function viewSamples(root) {
  const all = await api('GET', '/api/fixtures');
  let q = ''; let verdict = ''; let cat = '';
  const tbody = h('tbody');
  const count = h('span', { class: 'small muted' });
  const draw = () => {
    const shown = all.filter((f) => (!verdict || f.verdict === verdict) && (!cat || f.category === cat) &&
      (!q || `${f.title} ${f.technique} ${f.source}`.toLowerCase().includes(q)));
    count.textContent = `${shown.length} of ${all.length}`;
    fill(tbody, shown.map((f) => h('tr', null,
      h('td', null, h('button', { class: 'btn link', type: 'button', text: f.title, onclick: () => openSample(f.id) }),
        f.events > 1 ? h('span', { class: 'small muted', text: `  ${f.events} events` }) : null),
      h('td', null, h('span', { class: `verdict ${f.verdict}`, text: VERDICT_TEXT[f.verdict] })),
      h('td', null, f.technique ? tid(f.technique) : ''),
      h('td', { text: f.category }),
      h('td', { class: 'muted', text: f.source }),
      h('td', { class: 'muted', text: f.builtin ? 'Built in' : 'Your team' }))));
  };
  const search = h('input', { type: 'search', placeholder: 'Filter by title, technique or source', 'aria-label': 'Filter sample events',
    oninput: () => { q = search.value.toLowerCase(); draw(); } });
  const vSel = h('select', { 'aria-label': 'Verdict', onchange: () => { verdict = vSel.value; draw(); } },
    h('option', { value: '', text: 'Any verdict' }), Object.entries(VERDICT_TEXT).map(([k, v]) => h('option', { value: k, text: v })));
  const cSel = h('select', { 'aria-label': 'Category', onchange: () => { cat = cSel.value; draw(); } },
    h('option', { value: '', text: 'Any category' }), [...new Set(all.map((f) => f.category))].sort().map((c) => h('option', { value: c, text: c })));
  fill(root, 
    pageHead('Sample events',
      'What rules are tested against. The verdict is what makes a sample a test: a rule should catch true positives and stay quiet on false positives.',
      canEdit() ? h('button', { class: 'btn primary', type: 'button', text: 'Add sample event', onclick: () => addSampleForm(renderView) }) : null),
    h('div', { class: 'panel stack' },
      h('div', { class: 'row' }, search, vSel, cSel, count),
      h('div', { class: 'table-wrap' }, h('table', null,
        h('thead', null, h('tr', null, ['Sample event', 'Verdict', 'Technique', 'Category', 'Log source', 'Origin'].map((x) => h('th', { text: x })))),
        tbody))));
  search.classList.add('spacer');
  draw();
}

// ── Exercises (imported from Siege Tower, Gauntlet or any Navigator layer) ──

const SOURCE_TEXT = { siegetower: 'Siege Tower engagement', gauntlet: 'Gauntlet session', navigator: 'ATT&CK Navigator layer' };
const STATUS_TEXT = {
  succeeded: 'Attack succeeded', attempted: 'Attempted', stopped: 'Failed or blocked', planned: 'Planned, not run',
  finding: 'Named in a finding', missed: 'Not detected', partial: 'Detected some of the time', detected: 'Detected',
  listed: 'Listed',
};
const PRIORITY_TEXT = { gap: 'Fix first', related: 'Check related rule', open: 'No verified rule', covered: 'Covered' };

function importExerciseForm(onDone) {
  drawer('Import an exercise', (body, close) => {
    const err = h('div');
    const name = h('input', { id: 'x-name', maxlength: 200, placeholder: 'Leave empty to use the name in the file' });
    const file = h('input', { id: 'x-file', type: 'file', accept: '.json,application/json', required: true });
    const btn = h('button', { class: 'btn primary', type: 'submit', text: 'Import' });
    body.append(
      h('p', { text: 'Choose an ATT&CK Navigator layer (a .json file). In Siege Tower, open the engagement and use "ATT&CK layer". In Gauntlet, download the session\u2019s ATT&CK layer.' }),
      h('p', { class: 'small muted', text: 'Only technique IDs, each technique\u2019s result and its comment are kept. The file is read in your browser and sent to this FireWatch server only.' }),
      err,
      h('form', { class: 'stack', onsubmit: async (e) => {
        e.preventDefault(); clear(err);
        const f = file.files[0];
        if (!f) return;
        if (f.size > 200000) { err.append(notice('error', 'That file is too large to be a Navigator layer (200 kB at most).')); return; }
        let layer;
        try { layer = JSON.parse(await f.text()); } catch (_) {
          err.append(notice('error', 'That file is not valid JSON.')); return;
        }
        btn.disabled = true;
        try {
          const made = await api('POST', '/api/exercises', { name: name.value, layer });
          close(); onDone(made.id);
        } catch (ex) { err.append(notice('error', ex.message)); btn.disabled = false; }
      } },
        h('div', null, h('label', { for: 'x-file', text: 'Layer file' }), file),
        h('div', null, h('label', { for: 'x-name', text: 'Name (optional)' }), name),
        h('div', null, btn)));
    file.focus();
  });
}

async function viewExercises(root) {
  const arg = state.arg || {}; state.arg = null;
  const list = await api('GET', '/api/exercises');
  const detail = h('div', { class: 'stack' });
  const side = h('div', { class: 'panel stack' });
  let current = arg.open || (list[0] && list[0].id) || null;

  async function show(id) {
    current = id; drawSide();
    fill(detail, h('p', { class: 'muted', text: 'Loading\u2026' }));
    try {
      const x = await api('GET', `/api/exercises/${id}`);
      const stat = (n, label, cls) => h('div', { class: `stat ${cls}` }, h('b', { text: String(n) }), h('span', { text: label }));
      fill(detail,
        h('div', { class: 'panel stack' },
          h('div', { class: 'row' }, h('h2', { text: x.name }), h('div', { class: 'spacer' }),
            canEdit() ? h('button', { class: 'btn sm danger', type: 'button', text: 'Delete', onclick: async () => {
              if (!window.confirm('Delete this imported exercise? Rules and samples are not affected.')) return;
              try { await api('DELETE', `/api/exercises/${id}`); renderView(); } catch (ex) { detail.prepend(notice('error', ex.message)); }
            } }) : null),
          h('p', { class: 'small muted', text: `${SOURCE_TEXT[x.source]} \u00b7 imported ${when(x.created_at)} \u00b7 ${x.technique_count} techniques` }),
          h('div', { class: 'stats' },
            stat(x.counts.gap, 'to fix first: got through or went unseen, and no verified rule', 'failing'),
            stat(x.counts.related, 'with a verified rule for a related technique only', 'noisy'),
            stat(x.counts.open, 'others with no verified rule', 'unproven'),
            stat(x.counts.covered, 'covered by a verified rule', 'verified'))),
        h('div', { class: 'panel stack' },
          h('div', { class: 'table-wrap' }, h('table', null,
            h('thead', null, h('tr', null, ['Priority', 'Technique', 'In the exercise', 'FireWatch coverage', ''].map((t) => h('th', { text: t })))),
            h('tbody', null, x.rows.map((r) => h('tr', null,
              h('td', null, h('span', { class: `prio ${r.priority}`, text: PRIORITY_TEXT[r.priority] })),
              h('td', null, tid(r.technique), h('span', { class: 'small', text: ` ${r.name}` }),
                r.was ? h('div', { class: 'small muted', text: `${r.was} in the file; ATT&CK now calls it ${r.technique}` }) : null),
              h('td', null, h('span', { text: STATUS_TEXT[r.status] }),
                r.note ? h('div', { class: 'small muted', text: r.note }) : null),
              h('td', null, r.state === 'none' ? h('span', { class: 'muted', text: 'No rule' }) : healthChip(r.state),
                h('div', { class: 'small muted', text: r.samples ? `${r.samples} attack sample${r.samples === 1 ? '' : 's'}` : 'No attack sample to test against' })),
              h('td', null,
                r.rules.map((rule) => h('div', null, h('button', { class: 'btn link', type: 'button', text: rule.title,
                  onclick: () => go('rules', { open: rule.id }) }))),
                r.related ? h('div', { class: 'small' }, h('span', { class: 'muted', text: `Verified for ${r.related.technique}: ` }),
                  r.related.rules.filter((rule) => rule.health === 'verified').map((rule) => h('button', { class: 'btn link', type: 'button', text: rule.title,
                    onclick: () => go('rules', { open: rule.id }) }))) : null,
                !r.rules.length && canEdit() ? h('button', { class: 'btn sm', type: 'button', text: 'Write a rule',
                  onclick: () => go('rules', { newFor: r.technique }) }) : null))))))));
    } catch (ex) { fill(detail, notice('error', ex.message)); }
  }

  function drawSide() {
    fill(side,
      list.length ? list.map((e) => h('button', { class: 'item', type: 'button', 'aria-current': e.id === current ? 'true' : null,
        onclick: () => show(e.id) },
        h('div', { class: 't', text: e.name }),
        h('div', { class: 'm' }, h('span', { class: 'small muted', text: `${SOURCE_TEXT[e.source]} \u00b7 ${e.technique_count} techniques` }))))
        : h('p', { class: 'muted', text: 'Nothing imported yet.' }));
  }

  fill(root,
    pageHead('Exercises',
      'What a red team or a tabletop actually did, set against your coverage. Import the ATT&CK layer from a Siege Tower engagement or a Gauntlet session.',
      canEdit() ? h('button', { class: 'btn primary', type: 'button', text: 'Import an exercise',
        onclick: () => importExerciseForm((id) => go('exercises', { open: id })) }) : null),
    h('div', { class: 'split' }, side, detail));
  drawSide();
  if (current) await show(current);
  else fill(detail, h('div', { class: 'panel' }, h('p', { class: 'muted',
    text: 'After a red-team engagement or an exercise, import its ATT&CK layer here to see which of the techniques used you can already detect, and which to write rules for first.' })));
}

// ── Admin ────────────────────────────────────────────────────────

async function viewAdmin(root) {
  const [users, audit, ai] = await Promise.all([
    api('GET', '/api/users'), api('GET', '/api/audit'), api('GET', '/api/ai/status')]);
  state.ai = ai;
  const err = h('div');
  const fail = (ex) => { if (ex.status !== 401) fill(err, notice('error', ex.message)); };

  const uname = h('input', { id: 'nu', required: true, maxlength: 150, autocomplete: 'off' });
  const upass = h('input', { id: 'np', type: 'password', required: true, minlength: 12, autocomplete: 'new-password' });
  const urole = h('select', { id: 'nr' }, ['engineer', 'viewer', 'admin'].map((r) => h('option', { value: r, text: r })));
  const addForm = h('form', { class: 'row', onsubmit: async (e) => {
    e.preventDefault(); clear(err);
    try { await api('POST', '/api/users', { username: uname.value, password: upass.value, role: urole.value }); renderView(); }
    catch (ex) { fail(ex); }
  } },
    h('div', null, h('label', { for: 'nu', text: 'Username' }), uname),
    h('div', null, h('label', { for: 'np', text: 'Temporary password (12+)' }), upass),
    h('div', null, h('label', { for: 'nr', text: 'Role' }), urole),
    h('button', { class: 'btn primary', type: 'submit', text: 'Add user' }));

  const userRows = users.map((u) => {
    const self = u.id === state.user.id;
    const role = h('select', { 'aria-label': `Role for ${u.username}`, disabled: self, onchange: async () => {
      try { await api('PATCH', `/api/users/${u.id}`, { role: role.value }); renderView(); } catch (ex) { fail(ex); role.value = u.role; }
    } }, ['admin', 'engineer', 'viewer'].map((r) => h('option', { value: r, text: r, selected: r === u.role })));
    return h('tr', null,
      h('td', { text: u.username + (self ? ' (you)' : '') }),
      h('td', null, role),
      h('td', { text: u.is_active ? (u.must_change_password ? 'Must change password' : 'Active') : 'Disabled' }),
      h('td', { class: 'muted', text: when(u.last_login_at) }),
      h('td', null, self ? null : h('button', { class: `btn sm${u.is_active ? ' danger' : ''}`, type: 'button',
        text: u.is_active ? 'Disable' : 'Enable', onclick: async () => {
          try { await api('PATCH', `/api/users/${u.id}`, { is_active: !u.is_active }); renderView(); } catch (ex) { fail(ex); }
        } })));
  });

  fill(root, 
    pageHead('Admin', 'People who can use this FireWatch, and a record of what was done.'),
    err,
    h('div', { class: 'stack' },
      h('div', { class: 'panel stack' }, h('h2', { text: 'Users' }),
        h('p', { class: 'small muted', text: 'Engineers write and test rules. Viewers read. A new user must replace the temporary password at first sign-in.' }),
        h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['User', 'Role', 'Status', 'Last sign-in', ''].map((x) => h('th', { text: x })))),
          h('tbody', null, userRows))),
        addForm),
      h('div', { class: 'panel stack' }, h('h2', { text: 'AI assist' }),
        !ai.configured
          ? h('p', { class: 'muted', text: 'Not configured on this server. To make it available, the server operator sets FIREWATCH_AI_ENABLED=1 and ANTHROPIC_API_KEY, and installs the ai extra. Nothing is sent anywhere while it is off.' })
          : h('div', { class: 'stack' },
            h('p', null, ai.org_enabled ? notice('warn', 'On. Engineers can ask for rule drafts and tuning suggestions.')
              : notice('ok', 'Off. Nothing is sent to the AI service.')),
            h('p', { class: 'small', text: `When on, an engineer's request sends sample events to Anthropic (model ${ai.model}). Describe: ${ai.notices.describe_rule} Draft: ${ai.notices.draft_rule} Tune: ${ai.notices.tune_rule}` }),
            h('p', { class: 'small muted', text: `Each user may make ${ai.quota.limit} requests a day. Drafts are parsed and tested like any rule and are never saved automatically. Calls are recorded in the audit log without their content.` }),
            h('div', null, h('button', { class: `btn${ai.org_enabled ? '' : ' primary'}`, type: 'button',
              text: ai.org_enabled ? 'Switch off' : 'Switch on for this organization', onclick: async () => {
                if (!ai.org_enabled && !window.confirm('Sample events may contain real log data. Allow engineers to send them to the AI service?')) return;
                try { await api('PUT', '/api/ai/org', { enabled: !ai.org_enabled }); renderView(); } catch (ex) { fail(ex); }
              } })))),
      h('div', { class: 'panel stack' }, h('h2', { text: 'Audit log' }),
        h('p', { class: 'small muted', text: 'The most recent 200 actions. Rule and event contents are not recorded here.' }),
        h('div', { class: 'table-wrap' }, h('table', null,
          h('thead', null, h('tr', null, ['When', 'Who', 'Action', 'Detail', 'From'].map((x) => h('th', { text: x })))),
          h('tbody', null, audit.map((a) => h('tr', null,
            h('td', { class: 'muted', text: when(a.ts) }), h('td', { text: a.actor || '' }),
            h('td', { class: 'mono', text: a.action }), h('td', { text: a.detail || '' }),
            h('td', { class: 'mono muted', text: a.ip || '' })))))))));
}

// ── Start ────────────────────────────────────────────────────────

async function start() {
  if (!state.token) { renderLogin(); return; }
  try {
    if (!state.user) state.user = await api('GET', '/api/auth/me');
  } catch (ex) { if (ex.status !== 401) renderLogin(ex.message); return; }
  if (state.user.must_change_password) { renderChangePassword(true); return; }
  try {
    state.boot = await api('GET', '/api/bootstrap');
    state.ai = await api('GET', '/api/ai/status').catch(() => null);
    state.techniques = Object.fromEntries(state.boot.techniques.map((t) => [t.id, t]));
  } catch (ex) { if (ex.status !== 401) renderLogin(ex.message); return; }
  renderShell();
}

start();

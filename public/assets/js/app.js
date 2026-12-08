// ctf-vault SPA: state, hash routing, views.

import { api } from './api.js';
import {
  h, mount, toast, toastError, copyText, copyButton, formModal, confirmDialog, isModalOpen,
  badge, emptyState, fmtDate, debounce, secretField, externalLink, isHttpUrl,
} from './ui.js';
import { createDropzone } from './upload.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const PLATFORMS = ['HTB', 'THM', 'CTFtime', 'Custom'];
const CATEGORIES = ['Boot2Root', 'Web', 'Pwn', 'Rev', 'Crypto', 'AD', 'Forensics', 'OSINT', 'Misc'];
const STATUSES = { in_progress: 'В процесі', pwned: 'Pwned', archived: 'Архів' };
const STAGES = {
  recon: 'Recon',
  initial_access: 'Initial Access',
  privesc: 'Privilege Escalation',
  lateral_movement: 'Lateral Movement',
  post_exploit: 'Post Exploitation',
};
const SECRET_TYPES = ['password', 'hash', 'key', 'token'];
const LINK_TYPES = ['writeup', 'exploit', 'cve', 'docs', 'tool', 'cheatsheet'];
const FLAG_TYPES = ['user', 'root', 'web', 'custom'];
const TABS = [
  ['overview', 'Огляд'],
  ['services', 'Порти'],
  ['attacks', 'Атаки'],
  ['creds', 'Credentials'],
  ['web', 'Web-шляхи'],
  ['links', 'Посилання'],
];
const opts = (list) => list.map((v) => [v, v]);

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
const state = {
  targets: [],
  filters: { status: '', platform: '', category: '' },
  current: null,      // full target object
  tab: 'overview',
  notesDirty: false,
  services: { openOnly: true, text: '', sort: { key: 'port', dir: 1 } },
  web: { code: 'all', tool: 'all', text: '' },
  linkTag: null,
  kb: { tag: null, type: '', text: '', includeTargets: false },
  dropzone: null,     // { targetId, element, report } — kept across re-renders
};

const $ = (sel) => document.querySelector(sel);
const main = () => $('#main');

// ---------------------------------------------------------------------------
// Routing: #/  ·  #/kb  ·  #/t/{id}/{tab}
// ---------------------------------------------------------------------------
function parseRoute() {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  if (parts[0] === 't' && /^\d+$/.test(parts[1] ?? '')) {
    const tab = TABS.some(([k]) => k === parts[2]) ? parts[2] : 'overview';
    return { view: 'target', id: Number(parts[1]), tab };
  }
  if (parts[0] === 'kb') return { view: 'kb' };
  return { view: 'home' };
}

export function navigate(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

let lastHash = location.hash;
async function route() {
  if (state.notesDirty && !window.confirm('Нотатки не збережено. Залишити сторінку?')) {
    history.replaceState(null, '', lastHash || '#/');
    return;
  }
  state.notesDirty = false;
  lastHash = location.hash;
  document.body.classList.remove('sidebar-open');

  const r = parseRoute();
  highlightNav(r);
  try {
    if (r.view === 'target') {
      if (state.current?.id !== r.id) {
        mount(main(), h('div', { class: 'loading' }, 'Завантаження…'));
        state.current = await api.getTarget(r.id);
        state.linkTag = null;
      }
      state.tab = r.tab;
      renderTarget();
    } else if (r.view === 'kb') {
      state.current = null;
      await renderKb();
    } else {
      state.current = null;
      renderHome();
    }
  } catch (err) {
    if (err.status === 404) {
      mount(main(), emptyState('Ціль не знайдено.', h('a', { href: '#/', class: 'btn' }, 'На головну')));
    } else {
      mount(main(), emptyState('Помилка: ' + err.message));
    }
    state.current = null;
  }
  renderTargetList();
}

function highlightNav(r) {
  $('#nav-kb').classList.toggle('active', r.view === 'kb');
}

// ---------------------------------------------------------------------------
// Data reload helpers
// ---------------------------------------------------------------------------
async function loadTargets() {
  const filters = Object.fromEntries(Object.entries(state.filters).filter(([, v]) => v));
  state.targets = await api.listTargets(filters);
  renderTargetList();
}

async function reloadCurrent({ keepScroll = true } = {}) {
  if (!state.current) return;
  const y = window.scrollY;
  state.current = await api.getTarget(state.current.id);
  renderTarget();
  if (keepScroll) window.scrollTo(0, y);
  loadTargets().catch(toastError);
}

/** Run an async mutation, toast errors, then reload the current target. */
async function mutate(fn, okMessage) {
  try {
    await fn();
    if (okMessage) toast(okMessage, 'success', 1800);
    await reloadCurrent();
  } catch (err) {
    toastError(err);
  }
}

// ---------------------------------------------------------------------------
// Sidebar
// ---------------------------------------------------------------------------
function renderTargetList() {
  const list = $('#target-list');
  if (!state.targets.length) {
    mount(list, h('li', { class: 'muted small pad' }, 'Цілей немає'));
    return;
  }
  const currentId = state.current?.id;
  mount(list, state.targets.map((t) =>
    h('li', {},
      h('a', {
        href: `#/t/${t.id}`,
        class: ['target-item', t.id === currentId && 'active', `status-${t.status}`],
        title: t.ip_or_url ?? '',
      },
      h('span', { class: 'ti-row' },
        h('span', { class: 'status-dot', title: STATUSES[t.status] }),
        h('span', { class: 'ti-name' }, t.name),
        h('span', { class: ['badge', 'badge-platform', `p-${t.platform}`] }, t.platform)),
      h('span', { class: 'ti-meta' },
        t.category ? h('span', {}, t.category) : null,
        h('span', { title: 'Відкриті порти' }, `⇄ ${t.ports_count}`),
        h('span', { title: 'Атаки' }, `⚔ ${t.attacks_count}`),
        h('span', { title: 'Прапори' }, `⚑ ${t.flags_count}`))))));
}

function initSidebar() {
  const mkSelect = (id, label, values) => {
    const sel = $(id);
    mount(sel, h('option', { value: '' }, label), values.map(([v, l]) => h('option', { value: v }, l)));
    sel.addEventListener('change', () => {
      state.filters[sel.name] = sel.value;
      loadTargets().catch(toastError);
    });
  };
  mkSelect('#filter-status', 'Усі статуси', Object.entries(STATUSES));
  mkSelect('#filter-platform', 'Усі платформи', opts(PLATFORMS));
  mkSelect('#filter-category', 'Усі категорії', opts(CATEGORIES));

  $('#new-target').addEventListener('click', () => openTargetForm());
  $('#nav-kb').addEventListener('click', () => navigate('#/kb'));
  $('#nav-home').addEventListener('click', () => navigate('#/'));
  $('#sidebar-toggle').addEventListener('click', () => document.body.classList.toggle('sidebar-open'));
  initSearch();
}

// ---------------------------------------------------------------------------
// Global search
// ---------------------------------------------------------------------------
const SEARCH_GROUPS = {
  targets: 'Цілі',
  services: 'Сервіси',
  attacks: 'Атаки',
  links: 'Посилання',
  creds: 'Credentials',
};

function initSearch() {
  const input = $('#search');
  const scope = $('#search-scope');
  const box = $('#search-results');
  let active = -1;
  let seq = 0;

  mount(scope, h('option', { value: 'all' }, 'Усе'),
    Object.entries(SEARCH_GROUPS).map(([k, l]) => h('option', { value: k }, l)));

  const close = () => { box.hidden = true; active = -1; };
  // The sidebar scrolls (overflow: auto), which would clip a wide dropdown; on desktop the
  // dropdown is therefore positioned against the viewport. Mobile keeps the CSS layout.
  const place = () => {
    if (window.matchMedia('(max-width: 860px)').matches) {
      box.removeAttribute('style');
      return;
    }
    const r = input.closest('.search').getBoundingClientRect();
    Object.assign(box.style, { position: 'fixed', top: `${r.bottom + 4}px`, left: `${r.left}px` });
  };
  const show = () => { place(); box.hidden = false; };
  window.addEventListener('resize', () => { if (!box.hidden) place(); });
  const items = () => [...box.querySelectorAll('.sr-item')];
  const setActive = (i) => {
    const list = items();
    if (!list.length) return;
    active = (i + list.length) % list.length;
    list.forEach((el, idx) => el.classList.toggle('active', idx === active));
    list[active].scrollIntoView({ block: 'nearest' });
  };

  const run = debounce(async () => {
    const q = input.value.trim();
    if (q.length < 1) { close(); return; }
    const my = ++seq;
    try {
      const res = await api.search(q, scope.value);
      if (my !== seq) return; // a newer query is in flight
      renderSearchResults(box, res, close);
      show();
      active = -1;
    } catch (err) {
      if (my !== seq) return;
      mount(box, h('div', { class: 'sr-empty' }, err.message));
      show();
    }
  }, 220);

  input.addEventListener('input', run);
  scope.addEventListener('change', run);
  input.addEventListener('focus', () => { if (box.childNodes.length && input.value.trim()) show(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setActive(active + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(active - 1); }
    else if (e.key === 'Enter') {
      const list = items();
      const el = list[active >= 0 ? active : 0];
      if (el) { e.preventDefault(); el.click(); }
    } else if (e.key === 'Escape') { close(); input.blur(); }
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.search')) close();
  });

  // "/" focuses search from anywhere except text fields
  document.addEventListener('keydown', (e) => {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey || isModalOpen()) return;
    const t = e.target;
    if (t instanceof HTMLElement && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))) return;
    e.preventDefault();
    document.body.classList.add('sidebar-open');
    input.focus();
    input.select();
  });
}

function renderSearchResults(box, res, close) {
  const groups = [];
  for (const [key, label] of Object.entries(SEARCH_GROUPS)) {
    const rows = res.results[key];
    if (!rows?.length) continue;
    groups.push(h('div', { class: 'sr-group' },
      h('div', { class: 'sr-group-title' }, label, h('span', { class: 'muted' }, ` ${rows.length}`),
        res.mode?.[key] === 'like' ? h('span', { class: 'sr-mode', title: 'LIKE fallback' }, 'like') : null),
      rows.map((r) => searchItem(key, r, close))));
  }
  if (!groups.length) groups.push(h('div', { class: 'sr-empty' }, `Нічого не знайдено за «${res.query}»`));
  mount(box, groups);
}

function searchItem(kind, r, close) {
  let href = r.target_id ? `#/t/${r.target_id}` : '#/kb';
  let title;
  let sub = r.snippet;
  switch (kind) {
    case 'targets':
      title = [r.name ?? r.title, ' ', badge(STATUSES[r.status] ?? r.status, r.status)];
      sub = [r.ip_or_url, r.os, r.category].filter(Boolean).join(' · ') + (r.snippet ? ` — ${r.snippet}` : '');
      break;
    case 'services':
      href += '/services';
      title = `${r.port}/${r.protocol} ${r.service_name ?? ''} ${r.product ?? ''} ${r.version ?? ''}`;
      sub = `${r.target_name} · ${r.ip} · ${r.state}`;
      break;
    case 'attacks':
      href += '/attacks';
      title = [r.attack_type, r.cve ? [' ', badge(r.cve, 'cve')] : null];
      sub = `${r.target_name} · ${STAGES[r.stage] ?? r.stage} — ${r.snippet}`;
      break;
    case 'links':
      if (r.target_id) href += '/links';
      title = r.title || r.url;
      sub = `${r.target_name ?? 'глобальне'} · ${r.link_type} · ${r.url}`;
      break;
    case 'creds':
      href += '/creds';
      title = `${r.username ?? '(без імені)'} @ ${r.service ?? '?'}`;
      sub = `${r.target_name} · ${r.secret_type}${r.source ? ' · ' + r.source : ''}`;
      break;
  }
  return h('a', {
    class: 'sr-item',
    href,
    onClick: () => {
      close();
      if (kind === 'links' && !r.target_id) state.kb.text = r.title ?? '';
    },
  }, h('div', { class: 'sr-title' }, title), sub ? h('div', { class: 'sr-sub' }, sub) : null);
}

// ---------------------------------------------------------------------------
// Home
// ---------------------------------------------------------------------------
function renderHome() {
  const counts = { in_progress: 0, pwned: 0, archived: 0 };
  let flags = 0;
  for (const t of state.targets) {
    counts[t.status]++;
    flags += Number(t.flags_count);
  }
  const recent = [...state.targets].sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at))).slice(0, 8);

  mount(main(),
    h('section', { class: 'home' },
      h('h1', {}, 'CTF Vault'),
      h('p', { class: 'muted' }, 'Локальна база знань для CTF: цілі, сервіси, вектори атак, credentials, прапори та write-up-и.'),
      h('div', { class: 'stats' },
        stat('В процесі', counts.in_progress, 'in_progress'),
        stat('Pwned', counts.pwned, 'pwned'),
        stat('Архів', counts.archived, 'archived'),
        stat('Прапорів', flags, 'flags')),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', {}, 'Нещодавні цілі'),
          h('button', { class: 'btn primary', onClick: () => openTargetForm() }, '+ Нова ціль')),
        recent.length
          ? h('ul', { class: 'recent' }, recent.map((t) => h('li', {},
            h('a', { href: `#/t/${t.id}` }, t.name), ' ',
            badge(STATUSES[t.status], t.status), ' ',
            h('span', { class: 'muted small' }, fmtDate(t.updated_at)))))
          : emptyState('Ще немає жодної цілі. Створіть першу!')),
      h('div', { class: 'card' },
        h('h2', {}, 'Підказки'),
        h('ul', { class: 'tips' },
          h('li', {}, h('kbd', {}, '/'), ' — глобальний пошук (сервіси, CVE, атаки, нотатки, посилання).'),
          h('li', {}, 'Перетягніть звіт сканера в зону імпорту на сторінці цілі. Повторний імпорт оновлює дані, а не дублює.'),
          h('li', {}, 'Підтримувані формати:'),
          h('li', {}, h('pre', {}, h('code', {}, [
            'nmap -p- --min-rate 5000 -oX quick.xml 10.10.11.42',
            'nmap -sC -sV -p22,80 -oX detail.xml 10.10.11.42',
            'naabu -host 10.10.11.42 -json -o naabu.jsonl',
            'ffuf -u http://10.10.11.42/FUZZ -w words.txt -of json -o ffuf.json',
            'nuclei -u http://10.10.11.42 -jsonl -o nuclei.jsonl',
          ].join('\n'))))))));
}

function stat(label, value, variant) {
  return h('div', { class: ['stat', `stat-${variant}`] }, h('div', { class: 'stat-value' }, String(value)), h('div', { class: 'stat-label' }, label));
}

// ---------------------------------------------------------------------------
// Target forms
// ---------------------------------------------------------------------------
function openTargetForm(target = null) {
  formModal({
    title: target ? `Редагувати: ${target.name}` : 'Нова ціль',
    submitLabel: target ? 'Зберегти' : 'Створити',
    fields: [
      { name: 'name', label: 'Назва', required: true, value: target?.name, placeholder: 'Vault' },
      { name: 'platform', label: 'Платформа', type: 'select', options: opts(PLATFORMS), value: target?.platform ?? 'HTB' },
      { name: 'ip_or_url', label: 'IP / URL', value: target?.ip_or_url, placeholder: '10.10.11.42', mono: true },
      { name: 'os', label: 'ОС', value: target?.os, placeholder: 'Linux' },
      { name: 'difficulty', label: 'Складність', value: target?.difficulty, placeholder: 'Easy / Medium / Hard / Insane' },
      { name: 'category', label: 'Категорія', type: 'select', options: [['', '—'], ...opts(CATEGORIES)], value: target?.category ?? '' },
      { name: 'status', label: 'Статус', type: 'select', options: Object.entries(STATUSES), value: target?.status ?? 'in_progress' },
    ],
    onSubmit: async (data) => {
      if (target) {
        await api.updateTarget(target.id, data);
        toast('Ціль оновлено', 'success');
        await reloadCurrent();
      } else {
        const created = await api.createTarget(data);
        toast('Ціль створено', 'success');
        await loadTargets();
        navigate(`#/t/${created.id}`);
      }
    },
  });
}

async function deleteTarget(t) {
  if (!(await confirmDialog(`Видалити ціль «${t.name}» разом з усіма портами, атаками, прапорами та credentials?`))) return;
  try {
    await api.deleteTarget(t.id);
    toast('Ціль видалено', 'success');
    state.current = null;
    state.dropzone = null;
    await loadTargets();
    navigate('#/');
  } catch (err) {
    toastError(err);
  }
}

// ---------------------------------------------------------------------------
// Target view
// ---------------------------------------------------------------------------
function renderTarget() {
  const t = state.current;
  document.title = `${t.name} · CTF Vault`;

  if (state.dropzone?.targetId !== t.id) {
    const dz = createDropzone(t.id, { onComplete: () => reloadCurrent().catch(toastError) });
    state.dropzone = { targetId: t.id, ...dz };
  }

  const statusSelect = h('select', {
    class: ['status-select', `status-${t.status}`],
    title: 'Статус',
    onChange: (e) => mutate(() => api.updateTarget(t.id, { status: e.target.value }), 'Статус оновлено'),
  }, Object.entries(STATUSES).map(([v, l]) => h('option', { value: v }, l)));
  statusSelect.value = t.status;

  const redact = h('input', { type: 'checkbox', id: 'redact' });
  redact.checked = true;
  const exportBtn = h('button', {
    class: 'btn',
    onClick: () => {
      const a = h('a', { href: api.exportUrl(t.id, redact.checked), download: '' });
      document.body.append(a);
      a.click();
      a.remove();
    },
  }, '⇩ Експорт у Markdown');

  const counts = {
    overview: t.flags.length || null,
    services: t.services.filter((s) => s.state === 'open' && s.protocol !== 'host').length,
    attacks: t.attacks.length,
    creds: t.credentials.length,
    web: t.web_paths.length,
    links: t.links.length,
  };

  const panel = h('section', { class: 'tab-panel', id: 'tab-panel', role: 'tabpanel' });

  mount(main(),
    h('section', { class: 'target-header' },
      h('div', { class: 'th-top' },
        h('div', { class: 'th-title' },
          h('h1', {}, t.name),
          h('div', { class: 'th-badges' },
            h('span', { class: ['badge', 'badge-platform', `p-${t.platform}`] }, t.platform),
            t.category ? badge(t.category, 'category') : null,
            t.difficulty ? badge(t.difficulty, 'difficulty') : null)),
        h('div', { class: 'th-actions' },
          statusSelect,
          h('button', { class: 'btn', onClick: () => openTargetForm(t) }, '✎ Редагувати'),
          h('span', { class: 'export-group' },
            h('label', { class: 'small', for: 'redact', title: 'Замінити паролі, хеші та прапори на ********' }, redact, ' Замаскувати паролі та прапори'),
            exportBtn),
          h('button', { class: 'btn danger', onClick: () => deleteTarget(t) }, '🗑'))),
      h('div', { class: 'th-meta' },
        t.ip_or_url
          ? h('span', { class: 'ip-chip' }, h('code', {}, t.ip_or_url), copyButton(t.ip_or_url, 'Копіювати IP'))
          : h('span', { class: 'muted' }, 'IP не вказано'),
        t.os ? h('span', { class: 'muted' }, '🖥 ', t.os) : null,
        h('span', { class: 'muted small' }, 'оновлено ', fmtDate(t.updated_at))),
      state.dropzone.element,
      state.dropzone.report),
    h('nav', { class: 'tabs', role: 'tablist' },
      TABS.map(([key, label]) => h('a', {
        href: `#/t/${t.id}/${key}`,
        role: 'tab',
        class: ['tab', state.tab === key && 'active'],
        'aria-selected': String(state.tab === key),
      }, label, counts[key] ? h('span', { class: 'tab-count' }, String(counts[key])) : null))),
    panel);

  renderTab(panel);
}

function renderTab(panel) {
  const t = state.current;
  const views = {
    overview: viewOverview,
    services: viewServices,
    attacks: viewAttacks,
    creds: viewCreds,
    web: viewWeb,
    links: viewLinks,
  };
  mount(panel, views[state.tab](t));
}

// --- Overview --------------------------------------------------------------
function viewOverview(t) {
  // Metadata
  const meta = h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, 'Метадані'),
      h('button', { class: 'btn small', onClick: () => openTargetForm(t) }, '✎')),
    h('dl', { class: 'meta-grid' },
      metaRow('IP / URL', t.ip_or_url ? h('span', { class: 'ip-chip' }, h('code', {}, t.ip_or_url), copyButton(t.ip_or_url)) : '—'),
      metaRow('ОС', t.os || '—'),
      metaRow('Платформа', t.platform),
      metaRow('Категорія', t.category || '—'),
      metaRow('Складність', t.difficulty || '—'),
      metaRow('Статус', badge(STATUSES[t.status], t.status)),
      metaRow('Створено', fmtDate(t.created_at)),
      metaRow('Відкритих портів', String(t.services.filter((s) => s.state === 'open' && s.protocol !== 'host').length)),
      metaRow('Атак (успішних)', `${t.attacks.length} (${t.attacks.filter((a) => Number(a.success)).length})`)));

  // Flags
  const flagType = h('select', {}, FLAG_TYPES.map((v) => h('option', { value: v }, v)));
  flagType.value = t.flags.some((f) => f.flag_type === 'user') ? 'root' : 'user';
  const flagValue = h('input', { type: 'text', placeholder: 'HTB{...} або хеш', class: 'mono', autocomplete: 'off' });
  const addFlag = async (e) => {
    e.preventDefault();
    if (!flagValue.value.trim()) return;
    await mutate(() => api.createItem('flags', t.id, { flag_type: flagType.value, value: flagValue.value.trim() }), 'Прапор додано 🚩');
  };
  const flags = h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('h2', {}, '🚩 Прапори')),
    t.flags.length
      ? h('ul', { class: 'flag-list' }, t.flags.map((f) => h('li', { class: 'flag' },
        badge(f.flag_type, `flag-${f.flag_type}`),
        secretField(f.value),
        h('span', { class: 'muted small' }, fmtDate(f.captured_at)),
        deleteButton(() => mutate(() => api.deleteItem('flags', f.id), 'Прапор видалено'), 'прапор'))))
      : h('p', { class: 'muted' }, 'Прапорів ще немає.'),
    h('form', { class: 'inline-form', onSubmit: addFlag }, flagType, flagValue, h('button', { class: 'btn primary', type: 'submit' }, 'Додати')));

  // Notes
  const notes = h('textarea', { class: 'notes-editor mono', rows: 18, placeholder: 'Markdown-нотатки: хід думок, корисні команди, висновки…' });
  notes.value = t.notes ?? '';
  const saveState = h('span', { class: 'muted small' }, '');
  const save = async () => {
    try {
      await api.updateTarget(t.id, { notes: notes.value });
      state.current.notes = notes.value;
      state.notesDirty = false;
      saveState.textContent = 'Збережено ' + new Date().toLocaleTimeString();
      saveBtn.disabled = true;
    } catch (err) {
      toastError(err);
    }
  };
  const saveBtn = h('button', { class: 'btn primary', disabled: true, onClick: save }, 'Зберегти нотатки');
  notes.addEventListener('input', () => {
    state.notesDirty = notes.value !== (state.current.notes ?? '');
    saveBtn.disabled = !state.notesDirty;
    saveState.textContent = state.notesDirty ? 'Є незбережені зміни' : '';
  });
  notes.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      save();
    }
    if (e.key === 'Tab' && !e.shiftKey) { // insert two spaces instead of leaving the editor
      e.preventDefault();
      notes.setRangeText('  ', notes.selectionStart, notes.selectionEnd, 'end');
      notes.dispatchEvent(new Event('input'));
    }
  });
  const notesCard = h('div', { class: 'card notes-card' },
    h('div', { class: 'card-head' }, h('h2', {}, '📝 Нотатки'), h('span', { class: 'row gap' }, saveState, saveBtn)),
    notes,
    h('div', { class: 'hint' }, 'Ctrl+S — зберегти. Нотатки потрапляють у пошук і Markdown-експорт.'));

  // Import history
  const imports = h('div', { class: 'card' },
    h('h2', {}, '📥 Історія імпорту'),
    t.imports.length
      ? h('table', { class: 'table compact' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Файл'), h('th', {}, 'Парсер'), h('th', {}, 'Записів'), h('th', {}, 'Коли'))),
        h('tbody', {}, t.imports.map((i) => h('tr', {},
          h('td', {}, h('code', {}, i.filename)), h('td', {}, i.parser_type), h('td', {}, String(i.items_imported)), h('td', {}, fmtDate(i.imported_at))))))
      : h('p', { class: 'muted' }, 'Сканів ще не імпортовано.'));

  return h('div', { class: 'overview-grid' }, h('div', { class: 'col' }, meta, flags, imports), h('div', { class: 'col' }, notesCard));
}

function metaRow(label, value) {
  return [h('dt', {}, label), h('dd', {}, value)];
}

function deleteButton(onConfirm, what = 'запис') {
  return h('button', {
    class: 'btn icon danger-ghost',
    title: 'Видалити',
    'aria-label': 'Видалити',
    onClick: async (e) => {
      e.stopPropagation();
      if (await confirmDialog(`Видалити ${what}?`)) onConfirm();
    },
  }, '✕');
}

// --- Services --------------------------------------------------------------
function ipKey(ip) {
  const parts = String(ip).split('.');
  return parts.length === 4 && parts.every((p) => /^\d+$/.test(p))
    ? parts.map((p) => p.padStart(3, '0')).join('.')
    : String(ip);
}

function viewServices(t) {
  const cfg = state.services;
  const wrap = h('div', {});
  const tableHost = h('div', { class: 'table-wrap' });

  const openOnly = h('input', { type: 'checkbox', id: 'svc-open' });
  openOnly.checked = cfg.openOnly;
  openOnly.addEventListener('change', () => { cfg.openOnly = openOnly.checked; draw(); });
  const filter = h('input', { type: 'search', placeholder: 'Фільтр: порт, сервіс, версія…', value: cfg.text });
  filter.addEventListener('input', () => { cfg.text = filter.value; draw(); });

  const columns = [
    ['ip', 'IP'], ['port', 'Порт'], ['protocol', 'Прот.'], ['state', 'Стан'],
    ['service_name', 'Сервіс'], ['product', 'Продукт'], ['version', 'Версія'], ['extra_info', 'Додатково'],
  ];

  function draw() {
    const q = cfg.text.trim().toLowerCase();
    let rows = t.services.filter((s) => !cfg.openOnly || s.state === 'open' || s.protocol === 'host');
    if (q) {
      rows = rows.filter((s) => [s.ip, s.port, s.protocol, s.state, s.service_name, s.product, s.version, s.extra_info]
        .some((v) => String(v ?? '').toLowerCase().includes(q)));
    }
    const { key, dir } = cfg.sort;
    rows.sort((a, b) => {
      let x = a[key];
      let y = b[key];
      if (key === 'ip') { x = ipKey(x); y = ipKey(y); }
      if (key === 'port') return (Number(x) - Number(y)) * dir;
      return String(x ?? '').localeCompare(String(y ?? ''), undefined, { numeric: true }) * dir || (a.port - b.port);
    });

    if (!t.services.length) {
      mount(tableHost, emptyState('Портів ще немає. Імпортуйте nmap / naabu / masscan звіт через зону вище.'));
      return;
    }

    const tbody = h('tbody', {});
    for (const s of rows) {
      const scripts = Array.isArray(s.nse_scripts) ? s.nse_scripts : [];
      const detailRow = h('tr', { class: 'nse-row', hidden: true },
        h('td', { colspan: String(columns.length + 2) },
          scripts.map((sc) => h('details', { class: 'nse', open: true },
            h('summary', {}, h('code', {}, sc.id), copyButton(sc.output, 'Копіювати вивід')),
            h('pre', {}, h('code', {}, sc.output))))));
      const toggle = scripts.length
        ? h('button', {
          class: 'btn small',
          title: 'Показати вивід NSE-скриптів',
          onClick: () => {
            detailRow.hidden = !detailRow.hidden;
            toggle.classList.toggle('active', !detailRow.hidden);
          },
        }, `NSE ${scripts.length}`)
        : null;
      const isHost = s.protocol === 'host';
      tbody.append(
        h('tr', { class: [`row-${s.state}`, isHost && 'host-row'] },
          h('td', { class: 'mono' }, s.ip),
          h('td', { class: 'mono strong' }, isHost ? '—' : String(s.port)),
          h('td', {}, s.protocol),
          h('td', {}, h('span', { class: ['state', `state-${s.state}`] }, s.state)),
          h('td', {}, s.service_name ?? ''),
          h('td', {}, s.product ?? ''),
          h('td', { class: 'mono' }, s.version ?? ''),
          h('td', { class: 'small muted wrap' }, s.extra_info ?? ''),
          h('td', { class: 'nowrap' }, toggle),
          h('td', { class: 'nowrap' }, isHost ? null : copyButton(`${s.ip}:${s.port}`, 'Копіювати ip:port'),
            deleteButton(() => mutate(() => api.deleteItem('services', s.id), 'Порт видалено'), `порт ${s.port}/${s.protocol}`))),
        detailRow);
    }

    mount(tableHost, h('table', { class: 'table sortable' },
      h('thead', {}, h('tr', {},
        columns.map(([k, label]) => h('th', {
          class: ['sort', cfg.sort.key === k && (cfg.sort.dir > 0 ? 'asc' : 'desc')],
          tabindex: '0',
          onClick: () => sortBy(k),
          onKeydown: (e) => { if (e.key === 'Enter') sortBy(k); },
        }, label)),
        h('th', {}, 'NSE'), h('th', {}, ''))),
      tbody),
    rows.length ? null : h('p', { class: 'muted pad' }, 'Немає рядків за фільтром.'));
  }

  function sortBy(k) {
    cfg.sort = cfg.sort.key === k ? { key: k, dir: -cfg.sort.dir } : { key: k, dir: 1 };
    draw();
  }

  draw();
  mount(wrap,
    h('div', { class: 'toolbar' },
      h('label', { for: 'svc-open', class: 'checkbox' }, openOnly, ' Лише open'),
      filter,
      h('span', { class: 'muted small' }, `усього записів: ${t.services.length}`)),
    tableHost);
  return wrap;
}

// --- Attacks ---------------------------------------------------------------
function attackFields(a = {}) {
  return [
    { name: 'stage', label: 'Етап', type: 'select', options: Object.entries(STAGES), value: a.stage ?? 'initial_access' },
    { name: 'attack_type', label: 'Тип атаки', required: true, value: a.attack_type, placeholder: 'SQLi, LFI, RCE, Kerberoasting, SUID…' },
    { name: 'cve', label: 'CVE', value: a.cve, placeholder: 'CVE-2021-41773', mono: true },
    { name: 'description', label: 'Опис', type: 'textarea', rows: 4, value: a.description },
    { name: 'payload_or_cmd', label: 'Payload / команда', type: 'textarea', rows: 5, value: a.payload_or_cmd, mono: true },
    { name: 'success', label: 'Успішний вектор', type: 'checkbox', value: a.success ?? 0 },
  ];
}

function viewAttacks(t) {
  const add = h('button', {
    class: 'btn primary',
    onClick: () => formModal({
      title: 'Нова атака',
      wide: true,
      fields: attackFields(),
      onSubmit: async (data) => { await api.createItem('attacks', t.id, data); toast('Атаку додано', 'success'); await reloadCurrent(); },
    }),
  }, '+ Атака');

  if (!t.attacks.length) {
    return h('div', {}, h('div', { class: 'toolbar' }, add), emptyState('Атак ще немає. Додайте вектор або імпортуйте nuclei-звіт.'));
  }

  const sections = Object.entries(STAGES).map(([stage, label]) => {
    const items = t.attacks.filter((a) => a.stage === stage);
    if (!items.length) return null;
    return h('section', { class: 'stage' },
      h('h3', { class: ['stage-title', `stage-${stage}`] }, label, h('span', { class: 'muted' }, ` · ${items.length}`)),
      h('div', { class: 'attack-grid' }, items.map((a) => attackCard(a, t))));
  });
  return h('div', {}, h('div', { class: 'toolbar' }, add,
    h('span', { class: 'muted small' }, `успішних: ${t.attacks.filter((a) => Number(a.success)).length} з ${t.attacks.length}`)), sections);
}

function attackCard(a, t) {
  const ok = Number(a.success) === 1;
  return h('article', { class: ['attack-card', ok && 'success'] },
    h('header', {},
      h('div', { class: 'ac-title' },
        h('strong', {}, a.attack_type),
        a.cve ? h('a', {
          class: 'badge badge-cve',
          href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(a.cve)}`,
          target: '_blank',
          rel: 'noopener noreferrer',
          title: 'Відкрити в NVD',
        }, a.cve) : null),
      h('div', { class: 'ac-actions' },
        h('button', {
          class: ['btn', 'small', ok ? 'success' : ''],
          title: 'Позначити успішним / неуспішним',
          onClick: () => mutate(() => api.updateItem('attacks', a.id, { success: !ok })),
        }, ok ? '✔ успіх' : '○ не спрацювало'),
        h('button', {
          class: 'btn icon',
          title: 'Редагувати',
          onClick: () => formModal({
            title: 'Редагувати атаку',
            wide: true,
            fields: attackFields(a),
            onSubmit: async (data) => { await api.updateItem('attacks', a.id, data); await reloadCurrent(); },
          }),
        }, '✎'),
        deleteButton(() => mutate(() => api.deleteItem('attacks', a.id), 'Атаку видалено'), 'атаку'))),
    a.description ? h('p', { class: 'ac-desc' }, a.description) : null,
    a.payload_or_cmd
      ? h('div', { class: 'code-block' },
        h('pre', {}, h('code', {}, a.payload_or_cmd)),
        h('button', { class: 'btn small copy-cmd', onClick: () => copyText(a.payload_or_cmd, 'Команду скопійовано') }, '⧉ Копіювати'))
      : null,
    h('footer', { class: 'muted small' }, fmtDate(a.created_at)));
}

// --- Credentials -----------------------------------------------------------
function viewCreds(t) {
  const credFields = (c = {}) => [
    { name: 'username', label: 'Користувач', value: c.username, mono: true },
    { name: 'secret', label: 'Секрет', type: 'textarea', rows: 2, required: true, value: c.secret, mono: true },
    { name: 'secret_type', label: 'Тип', type: 'select', options: opts(SECRET_TYPES), value: c.secret_type ?? 'password' },
    { name: 'service', label: 'Сервіс', value: c.service, placeholder: 'ssh, smb, mysql, web…' },
    { name: 'source', label: 'Джерело', value: c.source, placeholder: 'config.php, hashcat, secretsdump…' },
    { name: 'valid', label: 'Валідні', type: 'checkbox', value: c.valid ?? 1 },
  ];
  const add = h('button', {
    class: 'btn primary',
    onClick: () => formModal({
      title: 'Нові облікові дані',
      fields: credFields(),
      onSubmit: async (data) => { await api.createItem('credentials', t.id, data); toast('Додано', 'success'); await reloadCurrent(); },
    }),
  }, '+ Credential');

  if (!t.credentials.length) return h('div', {}, h('div', { class: 'toolbar' }, add), emptyState('Облікових даних ще немає.'));

  return h('div', {},
    h('div', { class: 'toolbar' }, add),
    h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
      h('thead', {}, h('tr', {}, ['Користувач', 'Секрет', 'Тип', 'Сервіс', 'Джерело', 'Валідні', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, t.credentials.map((c) => h('tr', { class: Number(c.valid) ? '' : 'invalid' },
        h('td', { class: 'mono' }, c.username ?? '', c.username ? copyButton(c.username) : null),
        h('td', {}, secretField(c.secret ?? '')),
        h('td', {}, badge(c.secret_type, c.secret_type)),
        h('td', {}, c.service ?? ''),
        h('td', { class: 'small' }, c.source ?? ''),
        h('td', {}, h('button', {
          class: ['btn', 'small', Number(c.valid) ? 'success' : ''],
          onClick: () => mutate(() => api.updateItem('credentials', c.id, { valid: !Number(c.valid) })),
        }, Number(c.valid) ? '✔' : '✗')),
        h('td', { class: 'nowrap' },
          h('button', {
            class: 'btn icon',
            title: 'Редагувати',
            onClick: () => formModal({
              title: 'Редагувати credential',
              fields: credFields(c),
              onSubmit: async (data) => { await api.updateItem('credentials', c.id, data); await reloadCurrent(); },
            }),
          }, '✎'),
          deleteButton(() => mutate(() => api.deleteItem('credentials', c.id), 'Видалено'), 'облікові дані'))))))));
}

// --- Web paths -------------------------------------------------------------
function codeClass(code) {
  if (!code) return 'code-none';
  return `code-${String(code)[0]}xx`;
}

function viewWeb(t) {
  const cfg = state.web;
  const host = h('div', {});
  const filter = h('input', { type: 'search', placeholder: 'Фільтр URL / інфо…', value: cfg.text });
  filter.addEventListener('input', () => { cfg.text = filter.value; draw(); });

  if (!t.web_paths.length) return emptyState('Web-шляхів ще немає. Імпортуйте ffuf (-of json) або nuclei (-jsonl).');

  const codes = new Map();
  for (const w of t.web_paths) {
    const k = w.status_code ?? 'none';
    codes.set(k, (codes.get(k) ?? 0) + 1);
  }
  const tools = [...new Set(t.web_paths.map((w) => w.tool))];
  const codeButtons = h('div', { class: 'chip-row' });
  const toolSelect = h('select', {}, h('option', { value: 'all' }, 'Усі інструменти'), tools.map((x) => h('option', { value: x }, x)));
  toolSelect.value = tools.includes(cfg.tool) ? cfg.tool : 'all';
  toolSelect.addEventListener('change', () => { cfg.tool = toolSelect.value; draw(); });

  function draw() {
    const sortedCodes = [...codes.keys()].sort((a, b) => (a === 'none') - (b === 'none') || Number(a) - Number(b));
    mount(codeButtons,
      h('button', { class: ['chip', cfg.code === 'all' && 'active'], onClick: () => { cfg.code = 'all'; draw(); } }, `Усі ${t.web_paths.length}`),
      sortedCodes.map((c) => h('button', {
        class: ['chip', codeClass(c === 'none' ? null : c), String(cfg.code) === String(c) && 'active'],
        onClick: () => { cfg.code = String(c); draw(); },
      }, c === 'none' ? 'без коду' : String(c), h('span', { class: 'muted' }, ` ${codes.get(c)}`))));

    const q = cfg.text.trim().toLowerCase();
    const rows = t.web_paths.filter((w) =>
      (cfg.code === 'all' || String(w.status_code ?? 'none') === cfg.code)
      && (cfg.tool === 'all' || w.tool === cfg.tool)
      && (!q || `${w.url} ${w.template_or_info ?? ''}`.toLowerCase().includes(q)));

    mount(host, h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
      h('thead', {}, h('tr', {}, ['Код', 'Розмір', 'URL', 'Інфо', 'Інструмент', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map((w) => h('tr', {},
        h('td', {}, h('span', { class: ['code', codeClass(w.status_code)] }, w.status_code ?? '—')),
        h('td', { class: 'mono small' }, w.content_length ?? ''),
        h('td', { class: 'mono url' }, externalLink(w.url), copyButton(w.url)),
        h('td', { class: 'small pre-line' }, w.template_or_info ?? ''),
        h('td', {}, badge(w.tool, 'tool')),
        h('td', {}, deleteButton(() => mutate(() => api.deleteItem('web_paths', w.id)), 'шлях')))))),
    rows.length ? null : h('p', { class: 'muted pad' }, 'Немає рядків за фільтром.')));
  }

  draw();
  return h('div', {}, h('div', { class: 'toolbar' }, codeButtons, toolSelect, filter), host);
}

// --- Links -----------------------------------------------------------------
function linkFields(l = {}) {
  return [
    { name: 'url', label: 'URL', required: true, value: l.url, placeholder: 'https://…', type: 'url', mono: true },
    { name: 'title', label: 'Назва', value: l.title },
    { name: 'link_type', label: 'Тип', type: 'select', options: opts(LINK_TYPES), value: l.link_type ?? 'writeup' },
    { name: 'tags', label: 'Теги', value: l.tags, placeholder: 'через кому: lfi, apache, rce', hint: 'Теги нормалізуються в нижній регістр' },
    { name: 'notes', label: 'Нотатки', type: 'textarea', rows: 3, value: l.notes },
  ];
}

function linkCard(l, { onTag, activeTag, onChange, showTarget = false }) {
  const tags = String(l.tags ?? '').split(',').filter(Boolean);
  return h('li', { class: 'link-card' },
    h('div', { class: 'lc-head' },
      badge(l.link_type, `lt-${l.link_type}`),
      externalLink(l.url, l.title || l.url),
      showTarget && l.target_name ? h('a', { class: 'muted small', href: `#/t/${l.target_id}/links` }, `· ${l.target_name}`) : null,
      h('span', { class: 'lc-actions' },
        copyButton(l.url, 'Копіювати URL'),
        h('button', {
          class: 'btn icon',
          title: 'Редагувати',
          onClick: () => formModal({
            title: 'Редагувати посилання',
            fields: linkFields(l),
            onSubmit: async (data) => { await api.updateItem('links', l.id, data); await onChange(); },
          }),
        }, '✎'),
        deleteButton(async () => {
          try { await api.deleteItem('links', l.id); toast('Видалено', 'success'); await onChange(); } catch (e) { toastError(e); }
        }, 'посилання'))),
    l.title && isHttpUrl(l.url) ? h('div', { class: 'mono small muted url' }, l.url) : null,
    l.notes ? h('p', { class: 'small pre-line' }, l.notes) : null,
    tags.length ? h('div', { class: 'chip-row' }, tags.map((tag) => h('button', {
      class: ['chip', 'tag', activeTag === tag && 'active'],
      onClick: () => onTag(tag),
    }, '#' + tag))) : null);
}

function viewLinks(t) {
  const add = h('button', {
    class: 'btn primary',
    onClick: () => formModal({
      title: 'Нове посилання',
      fields: linkFields(),
      onSubmit: async (data) => { await api.createItem('links', t.id, data); toast('Додано', 'success'); await reloadCurrent(); },
    }),
  }, '+ Посилання');

  const rerender = () => renderTab($('#tab-panel'));
  const list = state.linkTag ? t.links.filter((l) => String(l.tags ?? '').split(',').includes(state.linkTag)) : t.links;

  return h('div', {},
    h('div', { class: 'toolbar' }, add,
      state.linkTag ? h('button', { class: 'chip tag active', onClick: () => { state.linkTag = null; rerender(); } }, `#${state.linkTag} ✕`) : null,
      h('a', { href: '#/kb', class: 'small' }, '→ глобальна база знань')),
    list.length
      ? h('ul', { class: 'link-list' }, list.map((l) => linkCard(l, {
        activeTag: state.linkTag,
        onTag: (tag) => { state.linkTag = state.linkTag === tag ? null : tag; rerender(); },
        onChange: reloadCurrent,
      })))
      : emptyState('Посилань ще немає: write-up-и, експлойти, документація…'));
}

// ---------------------------------------------------------------------------
// Knowledge base (global links)
// ---------------------------------------------------------------------------
async function renderKb() {
  document.title = 'База знань · CTF Vault';
  const kb = state.kb;
  const params = kb.includeTargets ? {} : { global: 1 };
  if (kb.type) params.type = kb.type;
  const all = await api.listLinks(params);
  const tagged = kb.tag ? await api.listLinks({ ...params, tag: kb.tag }) : all;

  const q = kb.text.trim().toLowerCase();
  const links = tagged.data.filter((l) => !q || `${l.title ?? ''} ${l.url} ${l.tags ?? ''} ${l.notes ?? ''}`.toLowerCase().includes(q));

  const refresh = () => renderKb().catch(toastError);

  const typeSelect = h('select', { onChange: (e) => { kb.type = e.target.value; refresh(); } },
    h('option', { value: '' }, 'Усі типи'), LINK_TYPES.map((v) => h('option', { value: v }, v)));
  typeSelect.value = kb.type;
  const text = h('input', { type: 'search', placeholder: 'Фільтр…', value: kb.text });
  text.addEventListener('input', debounce(() => { kb.text = text.value; refresh(); }, 200));
  const inclTargets = h('input', { type: 'checkbox', id: 'kb-incl' });
  inclTargets.checked = kb.includeTargets;
  inclTargets.addEventListener('change', () => { kb.includeTargets = inclTargets.checked; refresh(); });

  const add = h('button', {
    class: 'btn primary',
    onClick: () => formModal({
      title: 'Нове глобальне посилання',
      fields: linkFields({ link_type: 'cheatsheet' }),
      onSubmit: async (data) => { await api.createLink(data); toast('Додано', 'success'); await refresh(); },
    }),
  }, '+ Посилання');

  const hadFocus = document.activeElement?.type === 'search';
  mount(main(),
    h('section', { class: 'kb' },
      h('div', { class: 'card-head' }, h('h1', {}, '📚 Глобальні посилання / База знань'), add),
      h('div', { class: 'toolbar' }, typeSelect, text,
        h('label', { for: 'kb-incl', class: 'checkbox small' }, inclTargets, ' включно з посиланнями цілей')),
      Object.keys(all.tags).length
        ? h('div', { class: 'chip-row tag-cloud' }, Object.entries(all.tags).map(([tag, n]) => h('button', {
          class: ['chip', 'tag', kb.tag === tag && 'active'],
          onClick: () => { kb.tag = kb.tag === tag ? null : tag; refresh(); },
        }, `#${tag}`, h('span', { class: 'muted' }, ` ${n}`))))
        : null,
      links.length
        ? h('ul', { class: 'link-list' }, links.map((l) => linkCard(l, {
          activeTag: kb.tag,
          showTarget: true,
          onTag: (tag) => { kb.tag = kb.tag === tag ? null : tag; refresh(); },
          onChange: refresh,
        })))
        : emptyState('Посилань не знайдено.')));
  if (hadFocus) {
    const el = main().querySelector('input[type=search]');
    el.focus();
    el.setSelectionRange(el.value.length, el.value.length);
  }
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
async function boot() {
  initSidebar();
  window.addEventListener('hashchange', route);
  window.addEventListener('beforeunload', (e) => {
    if (state.notesDirty) e.preventDefault();
  });
  try {
    await loadTargets();
  } catch (err) {
    toastError(err);
  }
  await route();
}

boot();

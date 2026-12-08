// Safe DOM helpers: every piece of user/scan data goes through textContent,
// never innerHTML, so imported scan output cannot inject markup.

/**
 * Create an element.
 *   h('a', { class: 'x', href: url, onClick: fn, dataset: { id: 1 } }, 'text', childNode, [more])
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = Array.isArray(value) ? value.filter(Boolean).join(' ') : value;
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key === 'style' && typeof value === 'object') Object.assign(el.style, value);
    else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2).toLowerCase(), value);
    else if (key === 'href' || key === 'src') el.setAttribute(key, safeUrl(value));
    else if (key in el && typeof value !== 'string') el[key] = value; // checked, value, disabled, hidden ...
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function mount(el, ...children) {
  clear(el);
  append(el, children);
  return el;
}

/** Only http(s), mailto, relative and fragment URLs are allowed into href/src. */
export function safeUrl(url) {
  const s = String(url ?? '').trim();
  if (s.startsWith('#') || s.startsWith('/')) return s;
  try {
    const u = new URL(s, window.location.origin);
    if (['http:', 'https:', 'mailto:'].includes(u.protocol)) return u.href;
  } catch { /* fallthrough */ }
  return '#';
}

export function isHttpUrl(url) {
  try {
    return ['http:', 'https:'].includes(new URL(String(url)).protocol);
  } catch {
    return false;
  }
}

export function externalLink(url, text) {
  return isHttpUrl(url)
    ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text ?? url)
    : h('span', {}, text ?? url);
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------
export function toast(message, type = 'info', timeout = 3500) {
  const root = document.getElementById('toasts');
  const el = h('div', { class: ['toast', `toast-${type}`], role: 'status' }, message);
  root.append(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 300);
  }, timeout);
}

export function toastError(err) {
  toast(err?.message || String(err), 'error', 6000);
}

// ---------------------------------------------------------------------------
// Clipboard
// ---------------------------------------------------------------------------
export async function copyText(text, label = 'Скопійовано') {
  const value = String(text ?? '');
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
    } else {
      // Fallback for plain-http LAN access, where the async Clipboard API is unavailable.
      const ta = h('textarea', { style: { position: 'fixed', top: '-1000px', opacity: '0' } });
      ta.value = value;
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(label, 'success', 1500);
  } catch (e) {
    toast('Не вдалося скопіювати: ' + e.message, 'error');
  }
}

export function copyButton(getText, title = 'Копіювати') {
  return h('button', {
    class: 'btn icon',
    type: 'button',
    title,
    'aria-label': title,
    onClick: (e) => {
      e.stopPropagation();
      copyText(typeof getText === 'function' ? getText() : getText);
    },
  }, '⧉');
}

// ---------------------------------------------------------------------------
// Modals
// ---------------------------------------------------------------------------
let openModalCount = 0;

export function modal({ title, body, actions = [], wide = false, onClose }) {
  const root = document.getElementById('modal-root');
  const previouslyFocused = document.activeElement;

  const close = () => {
    overlay.remove();
    document.removeEventListener('keydown', onKey, true);
    openModalCount--;
    if (previouslyFocused instanceof HTMLElement) previouslyFocused.focus();
    onClose?.();
  };
  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      close();
    }
  };

  const dialog = h('div', { class: ['modal', wide && 'wide'], role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('header', { class: 'modal-header' },
      h('h2', {}, title),
      h('button', { class: 'btn icon', type: 'button', 'aria-label': 'Закрити', onClick: close }, '✕'),
    ),
    h('div', { class: 'modal-body' }, body),
    actions.length ? h('footer', { class: 'modal-footer' }, actions) : null,
  );
  const overlay = h('div', { class: 'modal-overlay', onMousedown: (e) => { if (e.target === overlay) close(); } }, dialog);
  root.append(overlay);
  openModalCount++;
  document.addEventListener('keydown', onKey, true);

  const firstInput = dialog.querySelector('input, textarea, select, button.primary');
  (firstInput ?? dialog).focus?.();
  return { close, dialog };
}

export function isModalOpen() {
  return openModalCount > 0;
}

export function confirmDialog(message, { okLabel = 'Видалити', danger = true } = {}) {
  return new Promise((resolve) => {
    let result = false;
    const ok = h('button', { class: ['btn', danger ? 'danger' : 'primary'], type: 'button', onClick: () => { result = true; m.close(); } }, okLabel);
    const cancel = h('button', { class: 'btn', type: 'button', onClick: () => m.close() }, 'Скасувати');
    const m = modal({ title: 'Підтвердження', body: h('p', {}, message), actions: [cancel, ok], onClose: () => resolve(result) });
    ok.focus();
  });
}

/**
 * Generic form in a modal.
 * fields: [{ name, label, type: text|textarea|select|checkbox|url|datetime-local, options: [[value,label]],
 *            value, required, placeholder, hint, rows, mono }]
 * onSubmit(data) may throw ApiError; field errors are shown inline.
 */
export function formModal({ title, fields, submitLabel = 'Зберегти', onSubmit, wide = false }) {
  const inputs = {};
  const errors = {};
  const generalError = h('div', { class: 'form-error', hidden: true });

  const rows = fields.map((f) => {
    let input;
    const id = `f-${f.name}-${Math.random().toString(36).slice(2, 7)}`;
    if (f.type === 'textarea') {
      input = h('textarea', { id, name: f.name, rows: f.rows ?? 4, placeholder: f.placeholder ?? '', class: f.mono ? 'mono' : '' });
      input.value = f.value ?? '';
    } else if (f.type === 'select') {
      input = h('select', { id, name: f.name },
        (f.options ?? []).map(([v, l]) => h('option', { value: v }, l ?? v)));
      input.value = f.value ?? (f.options?.[0]?.[0] ?? '');
    } else if (f.type === 'checkbox') {
      input = h('input', { id, name: f.name, type: 'checkbox' });
      input.checked = Boolean(Number(f.value ?? 0));
    } else {
      input = h('input', { id, name: f.name, type: f.type ?? 'text', placeholder: f.placeholder ?? '', autocomplete: 'off', class: f.mono ? 'mono' : '' });
      input.value = f.value ?? '';
    }
    if (f.required) input.required = true;
    inputs[f.name] = input;
    errors[f.name] = h('div', { class: 'field-error', hidden: true });

    if (f.type === 'checkbox') {
      return h('div', { class: 'form-row checkbox' }, h('label', { for: id }, input, ' ', f.label), errors[f.name]);
    }
    return h('div', { class: 'form-row' },
      h('label', { for: id }, f.label, f.required ? h('span', { class: 'req' }, ' *') : null),
      input,
      f.hint ? h('div', { class: 'hint' }, f.hint) : null,
      errors[f.name]);
  });

  const submitBtn = h('button', { class: 'btn primary', type: 'button' }, submitLabel);
  // Off-screen submit button so Enter in a text input submits the form (implicit submission).
  const implicitSubmit = h('button', { type: 'submit', tabindex: '-1', 'aria-hidden': 'true', class: 'sr-only' }, submitLabel);
  const form = h('form', { class: 'form', novalidate: true }, rows, generalError, implicitSubmit);

  const collect = () => {
    const data = {};
    for (const f of fields) {
      const el = inputs[f.name];
      if (f.type === 'checkbox') data[f.name] = el.checked;
      else if (f.type === 'datetime-local') data[f.name] = el.value ? new Date(el.value).toISOString() : null;
      else data[f.name] = el.value.trim() === '' ? null : (f.type === 'textarea' ? el.value : el.value.trim());
    }
    return data;
  };

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    Object.values(errors).forEach((el) => { el.hidden = true; });
    generalError.hidden = true;
    for (const f of fields) {
      if (f.required && !inputs[f.name].value.trim()) {
        errors[f.name].textContent = 'Обов\'язкове поле';
        errors[f.name].hidden = false;
        inputs[f.name].focus();
        return;
      }
    }
    submitBtn.disabled = true;
    try {
      await onSubmit(collect());
      m.close();
    } catch (err) {
      const fieldErrors = err?.fields ?? {};
      let shown = false;
      for (const [name, msg] of Object.entries(fieldErrors)) {
        if (errors[name]) {
          errors[name].textContent = msg;
          errors[name].hidden = false;
          shown = true;
        }
      }
      if (!shown || !Object.keys(fieldErrors).length) {
        generalError.textContent = err?.message || String(err);
        generalError.hidden = false;
      }
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Ctrl/Cmd+Enter submits from textareas
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      form.requestSubmit();
    }
  });

  const cancel = h('button', { class: 'btn', type: 'button', onClick: () => m.close() }, 'Скасувати');
  const m = modal({ title, body: form, actions: [cancel, submitBtn], wide });
  submitBtn.addEventListener('click', () => form.requestSubmit());
  return m;
}

// ---------------------------------------------------------------------------
// Small presentational helpers
// ---------------------------------------------------------------------------
export function badge(text, variant = '') {
  return h('span', { class: ['badge', variant && `badge-${variant}`] }, text);
}

export function emptyState(text, action = null) {
  return h('div', { class: 'empty' }, h('p', {}, text), action);
}

export function fmtDate(value) {
  if (!value) return '';
  // API returns UTC "YYYY-MM-DD HH:MM:SS"
  const d = new Date(String(value).replace(' ', 'T') + 'Z');
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString();
}

export function debounce(fn, ms) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

/** A secret shown as dots until clicked; includes copy button. */
export function secretField(value, { mono = true } = {}) {
  let revealed = false;
  const text = h('code', { class: ['secret', mono && 'mono'], title: 'Клікніть, щоб показати' }, '••••••••');
  const toggle = () => {
    revealed = !revealed;
    text.textContent = revealed ? value : '••••••••';
    text.classList.toggle('revealed', revealed);
    eye.textContent = revealed ? '🙈' : '👁';
  };
  text.addEventListener('click', toggle);
  const eye = h('button', { class: 'btn icon', type: 'button', title: 'Показати / сховати', onClick: toggle }, '👁');
  return h('span', { class: 'secret-field' }, text, eye, copyButton(() => value));
}

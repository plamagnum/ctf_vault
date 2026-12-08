// Drag & Drop import of scanner reports with per-file upload progress.

import { api, CSRF_HEADER } from './api.js';
import { h, mount, toast } from './ui.js';

const ACCEPT = '.xml,.json,.jsonl,.ndjson,.txt';
const MAX_BYTES = 50 * 1024 * 1024;
const PARSERS = [
  ['auto', 'Автовизначення'],
  ['nmap_xml', 'Nmap XML (-oX)'],
  ['nmap_json', 'Nmap JSON / naabu / masscan / rustscan'],
  ['ffuf', 'ffuf JSON (-of json)'],
  ['nuclei', 'nuclei JSONL (-jsonl)'],
];

// Prevent the browser from navigating to a file dropped outside the zone.
let globalGuardInstalled = false;
function installGlobalGuard() {
  if (globalGuardInstalled) return;
  globalGuardInstalled = true;
  for (const ev of ['dragover', 'drop']) {
    window.addEventListener(ev, (e) => {
      if (e.dataTransfer?.types?.includes('Files')) e.preventDefault();
    });
  }
}

/** Upload one file with XMLHttpRequest (fetch has no upload progress events). */
export function uploadScan(targetId, file, parser, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', api.importUrl(targetId));
    for (const [k, v] of Object.entries(CSRF_HEADER)) xhr.setRequestHeader(k, v);
    xhr.setRequestHeader('Accept', 'application/json');
    xhr.responseType = 'text';

    xhr.upload.addEventListener('progress', (e) => {
      if (e.lengthComputable) onProgress?.(e.loaded / e.total);
    });
    xhr.addEventListener('load', () => {
      let data = null;
      try {
        data = JSON.parse(xhr.responseText || 'null');
      } catch { /* nginx 413 returns HTML */ }
      if (xhr.status >= 200 && xhr.status < 300) resolve(data.data);
      else if (xhr.status === 413) reject(new Error('Файл завеликий (максимум 50 МБ)'));
      else reject(new Error(data?.error || `HTTP ${xhr.status}`));
    });
    xhr.addEventListener('error', () => reject(new Error('Мережева помилка під час завантаження')));
    xhr.addEventListener('abort', () => reject(new Error('Завантаження скасовано')));

    const form = new FormData();
    form.append('file', file, file.name);
    form.append('parser', parser);
    xhr.send(form);
  });
}

function summarize(stats) {
  const parts = [];
  const s = stats.services;
  if (s.inserted + s.updated + s.unchanged > 0) {
    parts.push(`порти: +${s.inserted} нових, ${s.updated} оновлено, ${s.unchanged} без змін`);
  }
  const w = stats.web_paths;
  if (w.inserted + w.updated + w.unchanged > 0) {
    parts.push(`web: +${w.inserted} нових, ${w.updated} оновлено, ${w.unchanged} без змін`);
  }
  const a = stats.attacks;
  if (a.inserted + a.skipped > 0) parts.push(`атаки: +${a.inserted}${a.skipped ? `, ${a.skipped} вже існували` : ''}`);
  if (stats.target_updated && Object.keys(stats.target_updated).length) {
    parts.push('ціль: ' + Object.entries(stats.target_updated).map(([k, v]) => `${k}=${v}`).join(', '));
  }
  return parts.length ? parts.join(' · ') : 'нових даних не знайдено';
}

/**
 * Builds the drop zone.
 * onComplete() is called once after a batch in which at least one file was imported.
 */
export function createDropzone(targetId, { onComplete } = {}) {
  installGlobalGuard();

  const fileInput = h('input', { type: 'file', accept: ACCEPT, multiple: true, hidden: true });
  const parserSelect = h('select', { class: 'parser-select', title: 'Парсер', onClick: (e) => e.stopPropagation() },
    PARSERS.map(([v, l]) => h('option', { value: v }, l)));
  const report = h('ul', { class: 'import-report' });
  let busy = false;

  const zone = h('div', {
    class: 'dropzone',
    tabindex: '0',
    role: 'button',
    'aria-label': 'Імпорт сканів: перетягніть файли або натисніть',
    onClick: () => !busy && fileInput.click(),
    onKeydown: (e) => {
      if ((e.key === 'Enter' || e.key === ' ') && !busy) {
        e.preventDefault();
        fileInput.click();
      }
    },
  },
  h('div', { class: 'dz-label' },
    h('strong', {}, '⇪ Імпорт сканів'),
    h('span', { class: 'muted' }, ' — перетягніть .xml / .json / .jsonl або натисніть')),
  parserSelect);

  let depth = 0;
  zone.addEventListener('dragenter', (e) => { e.preventDefault(); depth++; zone.classList.add('over'); });
  zone.addEventListener('dragover', (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
  zone.addEventListener('dragleave', () => { depth = Math.max(0, depth - 1); if (!depth) zone.classList.remove('over'); });
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    depth = 0;
    zone.classList.remove('over');
    handleFiles([...(e.dataTransfer?.files ?? [])]);
  });
  fileInput.addEventListener('change', () => {
    handleFiles([...fileInput.files]);
    fileInput.value = '';
  });

  async function handleFiles(files) {
    if (!files.length || busy) return;
    busy = true;
    zone.classList.add('busy');
    mount(report);
    let imported = 0;

    for (const file of files) {
      const bar = h('div', { class: 'progress-bar' });
      const status = h('span', { class: 'muted' }, 'завантаження…');
      const item = h('li', { class: 'import-item' },
        h('div', { class: 'import-item-head' }, h('code', {}, file.name), status),
        h('div', { class: 'progress' }, bar));
      report.append(item);

      if (file.size > MAX_BYTES) {
        item.classList.add('error');
        status.textContent = 'файл більший за 50 МБ';
        continue;
      }
      try {
        const stats = await uploadScan(targetId, file, parserSelect.value, (p) => {
          bar.style.width = `${Math.round(p * 100)}%`;
          if (p >= 1) status.textContent = 'обробка…';
        });
        bar.style.width = '100%';
        item.classList.add('ok');
        status.textContent = `✓ ${stats.parser}`;
        item.append(h('div', { class: 'import-summary' }, summarize(stats)));
        for (const w of stats.warnings ?? []) item.append(h('div', { class: 'import-warning' }, '⚠ ' + w));
        imported++;
      } catch (err) {
        item.classList.add('error');
        status.textContent = '✗ помилка';
        item.append(h('div', { class: 'import-warning' }, err.message));
      }
    }

    busy = false;
    zone.classList.remove('busy');
    if (imported) {
      toast(`Імпортовано файлів: ${imported}/${files.length}`, 'success');
      onComplete?.();
    }
  }

  return { element: h('div', { class: 'dropzone-wrap' }, zone, fileInput), report };
}


const invoke = (window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke)
  || (async () => { throw new Error('Tauri runtime unavailable in this view'); });
const DEMO = new URLSearchParams(location.search).has('demo');
let currentId = null;
let current = null;
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtDate = ms => {
  if (!ms) return 'DATE UNRELIABLE';
  const d = new Date(ms);
  return isNaN(d) ? 'DATE UNRELIABLE' : d.toISOString().slice(0, 10);
};

/* Entry 0001 — the journal's front page. Text is the canon's own
   (OG field journal, Entry 0001), not sample data. */
const ENTRY_0001 = {
  head: 'ENTRY 0001 · DATE UNRELIABLE',
  title: 'WHERE THE FUCK\nCOULD THIS CITY BE?',
  body: 'The notebook remembers without reporting me. Fast enough for a bad phone. Useful without a signal. Notes can travel by deliberate routes instead of becoming somebody else’s behavioural exhaust.'
};

function renderParagraphs(md) {
  return String(md || '').split(/\n\s*\n/).map(p => p.trim()).filter(Boolean)
    .map(p => '<p>' + esc(p).replace(/\n/g, '<br>') + '</p>').join('');
}
function showTab(name) {
  document.querySelectorAll('[data-tab]').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('[data-panel]').forEach(p => { p.hidden = p.dataset.panel !== name; });
}
document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => showTab(b.dataset.tab));

function renderFrontPage() {
  currentId = null; current = null;
  $('entry-head').textContent = ENTRY_0001.head;
  $('entry-title').innerHTML = esc(ENTRY_0001.title).replace(/\n/g, '<br>');
  $('entry-body').innerHTML = renderParagraphs(ENTRY_0001.body);
  $('editor').classList.add('hidden');
  $('title').value = ''; $('body').value = '';
  $('dl-note').textContent = 'ENTRY 0001 — FRONT PAGE';
  $('dl-status').textContent = 'CANON · NO VAULT NOTE OPEN';
  $('dl-version').textContent = '—';
  $('dl-atts').textContent = '0';
  $('dl-airgap').disabled = true;
  $('dl-attlist').innerHTML = '';
  $('src-list').innerHTML =
    '<li><span>RECORD</span><b>ENTRY 0001 — the journal’s front page</b></li>' +
    '<li><span>SOURCE</span><b>OG field journal, Cute City Municipal Window</b></li>' +
    '<li><span>CANON</span><b>design-canon/og-notebook-canon-2026-11-24.jpg · sha256 10191d47…</b></li>';
  document.querySelectorAll('.note-item').forEach(d => d.classList.remove('open'));
  showTab('entry');
}

function renderNote(n) {
  current = n; currentId = n.id;
  const short = String(n.id).slice(0, 8).toUpperCase();
  $('entry-head').textContent = 'ENTRY ' + short + ' · ' + fmtDate(n.created_ms);
  $('entry-title').textContent = n.title || '(UNTITLED)';
  $('entry-body').innerHTML = renderParagraphs(n.body_md);
  $('title').value = n.title; $('body').value = n.body_md;
  $('dl-note').textContent = short + ' — ' + (n.title || '(UNTITLED)');
  $('dl-status').textContent = 'IN VAULT · UPDATED ' + fmtDate(n.updated_ms);
  $('dl-version').textContent = 'v' + n.version;
  $('dl-atts').textContent = String((n.attachments || []).length);
  $('dl-airgap').disabled = false;
  $('dl-attlist').innerHTML = (n.attachments || []).map(a =>
    '<li><span>' + esc(a.mime || 'FILE') + '</span><b>' + esc(a.name) + ' · ' + esc(a.size) + ' B</b></li>').join('');
  const rows = [
    ['ID', n.id], ['CREATED', fmtDate(n.created_ms)], ['UPDATED', fmtDate(n.updated_ms)],
    ['VERSION', 'v' + n.version], ['TAGS', (n.tags || []).join(', ') || '—'],
    ['LINKS', (n.links || []).join(', ') || '—'], ['BACKLINKS', (n.backlinks || []).join(', ') || '—']
  ];
  $('src-list').innerHTML = rows.map(r => '<li><span>' + esc(r[0]) + '</span><b>' + esc(r[1]) + '</b></li>').join('');
  document.querySelectorAll('.note-item').forEach(d => d.classList.toggle('open', d.dataset.id === n.id));
  showTab('entry');
}

$('write-toggle').onclick = () => $('editor').classList.toggle('hidden');
$('relock').onclick = () => { $('app').classList.add('hidden'); $('lock').classList.remove('hidden'); };

$('unlock').onclick = async () => {
  let salt = $('salt').value.trim();
  if (!salt) {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    salt = [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
    $('salt').value = salt;
  }
  try {
    const dev = await invoke('unlock', { dbPath: $('dbpath').value, passphrase: $('pass').value, saltHex: salt });
    $('lock').classList.add('hidden'); $('app').classList.remove('hidden');
    $('status').textContent = 'DEVICE ' + dev;
    refresh();
  } catch (e) { $('lockerr').textContent = e; }
};
async function refresh() {
  const notes = await invoke('list_notes');
  const box = $('notes'); box.innerHTML = '';
  for (const n of notes) {
    const d = document.createElement('div');
    d.className = 'note-item'; d.textContent = n.title || '(untitled)';
    d.dataset.id = n.id;
    d.onclick = () => openNote(n.id);
    box.appendChild(d);
  }
  if (currentId) document.querySelectorAll('.note-item').forEach(d => d.classList.toggle('open', d.dataset.id === currentId));
}
async function openNote(id) {
  const n = await invoke('get_note', { id });
  renderNote(n);
}
$('new').onclick = async () => {
  const n = await invoke('create_note', { title: 'Untitled', bodyMd: '', tags: [] });
  await refresh(); renderNote(n);
  $('editor').classList.remove('hidden');
};
$('save').onclick = async () => {
  if (!currentId) return;
  await invoke('update_note', { id: currentId, title: $('title').value, bodyMd: $('body').value, tags: [] });
  $('status').textContent = 'SAVED';
  await refresh();
  renderNote(await invoke('get_note', { id: currentId }));
};
$('del').onclick = async () => {
  if (!currentId) return;
  await invoke('delete_note', { id: currentId });
  renderFrontPage(); refresh();
};
let qt;
$('q').oninput = () => {
  clearTimeout(qt);
  qt = setTimeout(async () => {
    const q = $('q').value.trim();
    if (!q) return refresh();
    const hits = await invoke('search', { query: q });
    const box = $('notes'); box.innerHTML = '';
    for (const h of hits) {
      const d = document.createElement('div');
      d.className = 'note-item'; d.textContent = h.title + '  (' + h.score + ')';
      d.dataset.id = h.id;
      d.onclick = () => openNote(h.id);
      box.appendChild(d);
    }
  }, 250);
};
async function exportAirgap() {
  const frames = await invoke('export_airgap', { sinceMs: 0 });
  await navigator.clipboard.writeText(frames.join('\n'));
  $('status').textContent = frames.length + ' FRAMES COPIED — SCAN/DISPLAY AS QR';
}
$('airgap').onclick = exportAirgap;
$('dl-airgap').onclick = exportAirgap;
$('sync').onclick = () => { $('status').textContent = 'MESH SYNC: USE CLI OR PAIR VIA DISCOVERY (SEE README)'; };

if (DEMO) {
  /* Design-review mode (?demo): opens the journal at its front page
     (Entry 0001, canon text) without a vault. No data is fabricated —
     the index lists only the front entry. */
  $('lock').classList.add('hidden'); $('app').classList.remove('hidden');
  const d = document.createElement('div');
  d.className = 'note-item open'; d.textContent = 'WHERE THE FUCK COULD THIS CITY BE?';
  d.onclick = () => renderFrontPage();
  $('notes').appendChild(d);
  renderFrontPage();
  $('status').textContent = 'FRONT PAGE · NO VAULT OPEN';
}

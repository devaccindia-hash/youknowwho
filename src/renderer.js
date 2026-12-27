'use strict';

/* ---------- tiny helpers ---------- */
const $ = (id) => document.getElementById(id);
const on = (el, evt, fn) => el.addEventListener(evt, fn);

let toastTimer = null;
function toast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

function cleanErr(err) {
  // Electron prefixes IPC rejections with internal plumbing text; surface only the real message.
  return String(err.message || err).replace(/^.*Error:\s*/, '');
}

const STRENGTH_COLORS = ['#f87171', '#fb923c', '#fbbf24', '#a3e635', '#34d399'];
const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

async function renderStrength(password, fillEl, labelEl, userInputs = []) {
  if (!password) {
    fillEl.style.width = '0%';
    labelEl.textContent = '';
    return;
  }
  const result = await window.nova.strength.check(password, userInputs);
  const pct = ((result.score + 1) / 5) * 100;
  fillEl.style.width = pct + '%';
  fillEl.style.background = STRENGTH_COLORS[result.score];
  labelEl.textContent = STRENGTH_LABELS[result.score];
  labelEl.style.color = STRENGTH_COLORS[result.score];
}

/* ---------- SHA-1 + HIBP breach check (k-anonymity, password never leaves device) ---------- */
async function sha1Hex(text) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

async function checkBreach(password) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!res.ok) throw new Error('Breach lookup failed (' + res.status + ')');
  const text = await res.text();
  for (const line of text.split('\n')) {
    const [lineSuffix, count] = line.trim().split(':');
    if (lineSuffix === suffix) return parseInt(count, 10);
  }
  return 0;
}

/* ---------- screen switching ---------- */
function showAuthScreen() {
  $('appScreen').classList.add('hidden');
  $('authScreen').classList.remove('hidden');
}
function showAppScreen() {
  $('authScreen').classList.add('hidden');
  $('appScreen').classList.remove('hidden');
}

/* ---------- app state ---------- */
let entries = [];
let selectedId = null;
let genUseContext = null; // 'entryForm' when generator was opened from the entry modal

const TYPE_META = {
  login: {
    icon: '🔑',
    label: 'Login',
    titleLabel: 'Title',
    titlePlaceholder: 'e.g. GitHub',
    usernameLabel: 'Username / Email',
    passwordLabel: 'Password',
    urlLabel: 'Website URL',
    showBreachCheck: true,
  },
  website: {
    icon: '🌐',
    label: 'Website',
    titleLabel: 'Website name',
    titlePlaceholder: 'e.g. My Bank',
    usernameLabel: 'Username / Email (optional)',
    passwordLabel: 'Password (optional)',
    urlLabel: 'Website URL',
    showBreachCheck: true,
  },
  wifi: {
    icon: '📶',
    label: 'WiFi',
    titleLabel: 'Network name (SSID)',
    titlePlaceholder: 'e.g. Home WiFi',
    usernameLabel: 'Security type (optional)',
    passwordLabel: 'WiFi password',
    urlLabel: 'Router admin URL (optional)',
    showBreachCheck: false,
  },
  api: {
    icon: '🔌',
    label: 'API Key',
    titleLabel: 'Service name',
    titlePlaceholder: 'e.g. Stripe, OpenAI',
    usernameLabel: 'Key label / environment',
    passwordLabel: 'API Key',
    urlLabel: 'API endpoint / docs URL',
    showBreachCheck: false,
  },
  license: {
    icon: '🎫',
    label: 'License Key',
    titleLabel: 'Software / product name',
    titlePlaceholder: 'e.g. Windows 11 Pro',
    usernameLabel: 'Licensed to (optional)',
    passwordLabel: 'License / activation key',
    urlLabel: 'Vendor / purchase URL',
    showBreachCheck: false,
  },
  note: {
    icon: '📝',
    label: 'Secure Note',
    titleLabel: 'Note title',
    titlePlaceholder: 'e.g. My password pattern',
    notesLabel: 'Content',
    notesOnly: true,
    showBreachCheck: false,
  },
};

/* ================= AUTH ================= */

async function initAuth() {
  const exists = await window.nova.vault.exists();
  $('recoveryForm').classList.add('hidden');
  if (exists) {
    $('unlockForm').classList.remove('hidden');
    $('createForm').classList.add('hidden');
  } else {
    $('createForm').classList.remove('hidden');
    $('unlockForm').classList.add('hidden');
  }
  showAuthScreen();
}

/** Shows the one-time recovery key modal; resolves once the user confirms they saved it. */
function showRecoveryKeyModal(recoveryCode) {
  return new Promise((resolve) => {
    $('recoveryKeyDisplay').textContent = recoveryCode;
    $('recoveryKeyConfirmCheck').checked = false;
    $('recoveryKeyContinueBtn').disabled = true;
    $('recoveryKeyModal').classList.remove('hidden');

    const checkEl = $('recoveryKeyConfirmCheck');
    const continueBtn = $('recoveryKeyContinueBtn');
    const onCheck = () => { continueBtn.disabled = !checkEl.checked; };
    const onContinue = () => {
      checkEl.removeEventListener('change', onCheck);
      continueBtn.removeEventListener('click', onContinue);
      $('recoveryKeyModal').classList.add('hidden');
      resolve();
    };
    checkEl.addEventListener('change', onCheck);
    continueBtn.addEventListener('click', onContinue);
  });
}

on($('copyRecoveryKeyBtn'), 'click', async () => {
  await window.nova.clipboard.copy($('recoveryKeyDisplay').textContent);
  toast('Recovery key copied');
});

on($('unlockForm'), 'submit', async (e) => {
  e.preventDefault();
  const pw = $('unlockPassword').value;
  $('unlockError').textContent = '';
  try {
    const result = await window.nova.vault.unlock(pw);
    $('unlockPassword').value = '';
    if (result.migrated) {
      await showRecoveryKeyModal(result.recoveryCode);
    }
    await enterApp();
  } catch (err) {
    $('unlockError').textContent = cleanErr(err);
  }
});

on($('showRecoveryBtn'), 'click', () => {
  $('unlockForm').classList.add('hidden');
  $('recoveryForm').classList.remove('hidden');
  $('recoveryError').textContent = '';
  $('recoveryCodeInput').value = '';
});
on($('backToPasswordBtn'), 'click', () => {
  $('recoveryForm').classList.add('hidden');
  $('unlockForm').classList.remove('hidden');
});

on($('recoveryForm'), 'submit', async (e) => {
  e.preventDefault();
  const code = $('recoveryCodeInput').value.trim();
  $('recoveryError').textContent = '';
  try {
    await window.nova.vault.unlockWithRecovery(code);
    $('recoveryCodeInput').value = '';
    await promptResetPasswordAfterRecovery();
    await enterApp();
  } catch (err) {
    $('recoveryError').textContent = cleanErr(err);
  }
});

/** Forces a new master password before letting the user into the app. */
function promptResetPasswordAfterRecovery() {
  return new Promise((resolve) => {
    $('resetNewPw').value = '';
    $('resetConfirmPw').value = '';
    $('resetPwError').textContent = '';
    $('resetPasswordModal').classList.remove('hidden');

    const onInput = () => renderStrength($('resetNewPw').value, $('resetStrengthFill'), $('resetStrengthLabel'));
    $('resetNewPw').addEventListener('input', onInput);

    const onSubmit = async () => {
      const pw = $('resetNewPw').value;
      const confirm = $('resetConfirmPw').value;
      const errEl = $('resetPwError');
      if (pw.length < 8) { errEl.textContent = 'New master password must be at least 8 characters.'; return; }
      if (pw !== confirm) { errEl.textContent = 'Passwords do not match.'; return; }
      try {
        await window.nova.vault.setMasterPasswordAfterRecovery(pw);
        $('resetNewPw').removeEventListener('input', onInput);
        $('resetPwSubmitBtn').removeEventListener('click', onSubmit);
        $('resetPasswordModal').classList.add('hidden');
        resolve();
      } catch (err) {
        errEl.textContent = cleanErr(err);
      }
    };
    $('resetPwSubmitBtn').addEventListener('click', onSubmit);
  });
}

on($('createPassword'), 'input', () => {
  renderStrength($('createPassword').value, $('createStrengthFill'), $('createStrengthLabel'));
});

on($('createForm'), 'submit', async (e) => {
  e.preventDefault();
  const pw = $('createPassword').value;
  const confirm = $('createPasswordConfirm').value;
  const errEl = $('createError');
  errEl.textContent = '';
  if (pw !== confirm) {
    errEl.textContent = 'Passwords do not match.';
    return;
  }
  if (pw.length < 8) {
    errEl.textContent = 'Master password must be at least 8 characters.';
    return;
  }
  try {
    const result = await window.nova.vault.create(pw);
    $('createPassword').value = '';
    $('createPasswordConfirm').value = '';
    await showRecoveryKeyModal(result.recoveryCode);
    await enterApp();
  } catch (err) {
    errEl.textContent = cleanErr(err);
  }
});

window.nova.vault.onLocked(() => {
  entries = [];
  selectedId = null;
  showAuthScreen();
  initAuth();
  toast('Vault locked');
});

/* ================= APP ================= */

let vaultSettings = null; // cloud/local voice provider + ElevenLabs credentials, cached after unlock

async function enterApp() {
  showAppScreen();
  await refreshEntries();
  const settings = await window.nova.settings.get();
  $('settingAutoLock').value = settings.autoLockMinutes;
  $('settingClipboard').value = settings.clipboardClearSeconds;
  vaultSettings = await window.nova.vaultSettings.get();
  greetUser(settings.voiceGreeting, settings.voiceName);
}

/* ---------- time-based greeting (text + spoken, female voice) ---------- */

function getGreeting() {
  const hour = new Date().getHours();
  if (hour < 5) return { text: 'Good night', icon: '🌌' };
  if (hour < 12) return { text: 'Good morning', icon: '☀️' };
  if (hour < 17) return { text: 'Good afternoon', icon: '🌤️' };
  if (hour < 21) return { text: 'Good evening', icon: '🌇' };
  return { text: 'Good night', icon: '🌙' };
}

function greetUser(voiceEnabled, voiceName) {
  const { text, icon } = getGreeting();
  $('greetingIcon').textContent = icon;
  $('greetingText').textContent = `${text}, YouKnowWho. Your vault is unlocked.`;
  $('greetingBar').classList.remove('hidden');
  if (voiceEnabled) speak(`${text}, YouKnowWho. Your vault is unlocked.`, voiceName);
}

// Covers classic SAPI voices (Zira, Hazel, Susan) and modern Windows 11
// "Natural" neural voices (Aria, Jenny, Ava, Emma, Michelle, Sonia, Libby, Maisie, Olivia).
const FEMALE_VOICE_HINTS =
  /zira|hazel|susan|linda|eva|aria|jenny|samantha|victoria|karen|moira|tessa|ava|emma|michelle|sonia|libby|maisie|olivia|natasha|female/i;

function getVoicesAsync() {
  return new Promise((resolve) => {
    const existing = speechSynthesis.getVoices();
    if (existing.length) return resolve(existing);
    const onVoices = () => {
      speechSynthesis.removeEventListener('voiceschanged', onVoices);
      resolve(speechSynthesis.getVoices());
    };
    speechSynthesis.addEventListener('voiceschanged', onVoices);
    // Fallback in case the event never fires on this platform.
    setTimeout(() => resolve(speechSynthesis.getVoices()), 800);
  });
}

async function getFemaleVoices() {
  const voices = await getVoicesAsync();
  const female = voices.filter((v) => FEMALE_VOICE_HINTS.test(v.name));
  return female.length ? female : voices; // fall back to all voices if none matched
}

async function pickVoice(preferredName) {
  const female = await getFemaleVoices();
  return female.find((v) => v.name === preferredName) || female[0] || null;
}

function speakLocal(text, voiceName) {
  if (!('speechSynthesis' in window)) return;
  pickVoice(voiceName).then((voice) => {
    const utterance = new SpeechSynthesisUtterance(text);
    if (voice) utterance.voice = voice;
    utterance.pitch = 1.05;
    utterance.rate = 0.95;
    utterance.volume = 1.0;
    speechSynthesis.cancel(); // avoid overlapping if a previous greeting is still queued
    speechSynthesis.speak(utterance);
  });
}

let cloudAudio = null;

async function speakCloud(text, apiKey, voiceId) {
  const res = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${voiceId}`, {
    method: 'POST',
    headers: {
      'xi-api-key': apiKey,
      'Content-Type': 'application/json',
      Accept: 'audio/mpeg',
    },
    body: JSON.stringify({
      text,
      model_id: 'eleven_turbo_v2_5',
      voice_settings: { stability: 0.5, similarity_boost: 0.75 },
    }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => '');
    throw new Error(`ElevenLabs request failed (${res.status}): ${detail.slice(0, 200)}`);
  }
  const blob = await res.blob();
  if (cloudAudio) cloudAudio.pause();
  cloudAudio = new Audio(URL.createObjectURL(blob));
  await cloudAudio.play();
}

/** Speaks via the configured provider; silently falls back to the local voice on cloud failure. */
async function speak(text, voiceName) {
  const useCloud = vaultSettings?.voiceProvider === 'elevenlabs' && vaultSettings.elevenLabsApiKey;
  if (!useCloud) {
    speakLocal(text, voiceName);
    return;
  }
  try {
    await speakCloud(text, vaultSettings.elevenLabsApiKey, vaultSettings.elevenLabsVoiceId);
  } catch (err) {
    toast('Cloud voice failed, using local voice instead');
    speakLocal(text, voiceName);
  }
}

async function populateVoiceOptions(selectedName) {
  const select = $('settingVoiceName');
  const female = await getFemaleVoices();
  select.innerHTML = '';
  for (const v of female) {
    const opt = document.createElement('option');
    opt.value = v.name;
    opt.textContent = `${v.name} (${v.lang})`;
    select.appendChild(opt);
  }
  if (selectedName && female.some((v) => v.name === selectedName)) {
    select.value = selectedName;
  }
}

async function refreshEntries() {
  entries = await window.nova.entries.list();
  renderEntryList();
}

/** Full-width dashboard row: total + per-type counts, styled as big-number stat cards. */
function renderTypeStats() {
  const container = $('statsBar');
  container.innerHTML = '';
  const currentType = $('typeFilterSelect').value;

  const counts = {};
  for (const e of entries) counts[e.type] = (counts[e.type] || 0) + 1;

  const cards = [
    { type: 'all', icon: '📋', label: 'Total', count: entries.length },
    ...Object.entries(TYPE_META).map(([type, meta]) => ({
      type,
      icon: meta.icon,
      label: meta.label,
      count: counts[type] || 0,
    })),
  ];

  for (const card of cards) {
    const el = document.createElement('button');
    el.type = 'button';
    el.className = 'stat-card' + (currentType === card.type ? ' active' : '');
    el.innerHTML = `
      <div class="stat-number">${card.count}</div>
      <div class="stat-label">${card.icon} ${card.label}</div>
    `;
    on(el, 'click', () => {
      $('typeFilterSelect').value = card.type;
      renderEntryList();
    });
    container.appendChild(el);
  }
}

function renderEntryList() {
  renderTypeStats();
  const list = $('entryList');
  list.innerHTML = '';
  const q = $('searchInput').value.trim().toLowerCase();
  const type = $('typeFilterSelect').value;
  const filtered = entries.filter((e) => {
    const matchesType = type === 'all' || e.type === type;
    const matchesQuery = !q || e.title.toLowerCase().includes(q) || (e.username || '').toLowerCase().includes(q);
    return matchesType && matchesQuery;
  });

  const noEntriesAtAll = entries.length === 0;
  $('emptyState').classList.toggle('hidden', !noEntriesAtAll);
  $('noMatchesState').classList.toggle('hidden', noEntriesAtAll || filtered.length > 0);

  filtered.forEach((entry, i) => {
    const li = document.createElement('li');
    li.className = 'entry-item' + (entry.id === selectedId ? ' active' : '');
    li.dataset.type = entry.type;
    li.style.animationDelay = Math.min(i * 30, 300) + 'ms';
    const meta = TYPE_META[entry.type] || TYPE_META.login;
    li.innerHTML = `<div class="entry-text"><div class="title"></div><div class="sub"></div></div>`;
    li.querySelector('.title').textContent = `${meta.icon} ${entry.title}`;
    li.querySelector('.sub').textContent = entry.username || entry.url || '';
    on(li, 'click', () => selectEntry(entry.id));
    list.appendChild(li);
  });
}

on($('searchInput'), 'input', () => renderEntryList());
on($('typeFilterSelect'), 'change', () => renderEntryList());

async function selectEntry(id) {
  selectedId = id;
  renderEntryList();
  const entry = await window.nova.entries.get(id);
  renderDetail(entry);
}

function renderDetail(entry) {
  const meta = TYPE_META[entry.type] || TYPE_META.login;
  const isNotesOnly = !!meta.notesOnly;
  const secretLabel = isNotesOnly ? meta.notesLabel || 'Content' : meta.passwordLabel;
  const pane = $('detailPane');
  pane.innerHTML = '';
  const card = document.createElement('div');
  card.className = 'detail-card' + (isNotesOnly ? ' note-card' : '');

  const urlHtml = entry.url
    ? `<a href="${escapeAttr(entry.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(entry.url)}</a>`
    : '<span class="val" style="color:var(--text-dim)">—</span>';

  card.innerHTML = `
    <div class="detail-header">
      <div>
        <h2></h2>
        <div class="detail-meta">
          <span>🕐 Added ${escapeHtml(formatDate(entry.createdAt))}</span>
          ${entry.updatedAt && entry.updatedAt !== entry.createdAt ? `<span>· Updated ${escapeHtml(formatDate(entry.updatedAt))}</span>` : ''}
        </div>
      </div>
      <div class="detail-actions">
        <button class="btn ghost small" id="closeDetailBtn" title="Close">✕</button>
        <button class="btn ghost small" id="editBtn">✏ Edit</button>
        <button class="btn danger small" id="deleteBtn">🗑 Delete</button>
      </div>
    </div>
    ${isNotesOnly ? '' : `
    <div class="detail-row">
      <label>${escapeHtml(meta.usernameLabel)}</label>
      <div class="detail-value"><span class="val" id="valUsername"></span>
        <button class="icon-btn" id="copyUserBtn" title="Copy">📋</button>
      </div>
    </div>`}
    <div class="detail-row">
      <label>${escapeHtml(secretLabel)}</label>
      <div class="detail-value${isNotesOnly ? ' detail-value-block' : ''}">
        <span class="val" id="valPassword">${isNotesOnly ? '•••• click Show to view ••••' : '••••••••••••'}</span>
        <button class="icon-btn" id="revealBtn" title="Show">👁</button>
        <button class="icon-btn" id="copyPwBtn" title="Copy">📋</button>
      </div>
    </div>
    ${isNotesOnly ? '' : `
    <div class="detail-row">
      <label>${escapeHtml(meta.urlLabel)}</label>
      <div class="detail-value">${urlHtml}</div>
    </div>
    <div class="detail-row">
      <label>Notes</label>
      <div class="detail-value"><span class="val" id="valNotes" style="white-space:pre-wrap; text-overflow:clip;"></span></div>
    </div>`}
    ${meta.showBreachCheck ? '<button class="btn ghost small" id="detailBreachBtn">🛡 Check for known breaches</button><p class="hint" id="detailBreachResult"></p>' : ''}
  `;
  card.querySelector('h2').textContent = `${meta.icon} ${entry.title}`;
  if (!isNotesOnly) card.querySelector('#valUsername').textContent = entry.username || '—';
  pane.appendChild(card);

  const copyUserBtn = card.querySelector('#copyUserBtn');
  if (copyUserBtn) {
    on(copyUserBtn, 'click', async () => {
      if (!entry.username) return;
      const r = await window.nova.clipboard.copy(entry.username);
      toast(`Username copied${r.clearAfterSeconds ? ` — clears in ${r.clearAfterSeconds}s` : ''}`);
    });
  }

  let revealed = false;
  on(card.querySelector('#revealBtn'), 'click', async () => {
    const valEl = card.querySelector('#valPassword');
    if (!revealed) {
      const secret = await window.nova.entries.getSecret(entry.id);
      if (isNotesOnly) {
        valEl.textContent = secret.notes || '(empty)';
      } else {
        valEl.textContent = secret.password || '(empty)';
        card.querySelector('#valNotes').textContent = secret.notes || '—';
      }
      revealed = true;
    } else {
      valEl.textContent = isNotesOnly ? '•••• click Show to view ••••' : '••••••••••••';
      if (!isNotesOnly) card.querySelector('#valNotes').textContent = '(hidden — click Show to view notes)';
      revealed = false;
    }
  });
  if (!isNotesOnly) card.querySelector('#valNotes').textContent = '(hidden — click Show to view notes)';

  on(card.querySelector('#copyPwBtn'), 'click', async () => {
    const secret = await window.nova.entries.getSecret(entry.id);
    const value = isNotesOnly ? secret.notes : secret.password;
    if (!value) return;
    const r = await window.nova.clipboard.copy(value);
    toast(`${isNotesOnly ? 'Content' : 'Password'} copied${r.clearAfterSeconds ? ` — clears in ${r.clearAfterSeconds}s` : ''}`);
  });

  const detailBreachBtn = card.querySelector('#detailBreachBtn');
  if (detailBreachBtn) {
    on(detailBreachBtn, 'click', async () => {
      const resultEl = card.querySelector('#detailBreachResult');
      resultEl.textContent = 'Checking…';
      try {
        const secret = await window.nova.entries.getSecret(entry.id);
        const count = await checkBreach(secret.password);
        if (count > 0) {
          resultEl.innerHTML = `<span style="color:var(--danger)">⚠ Found in ${count.toLocaleString()} known breaches. Consider changing it.</span>`;
        } else {
          resultEl.innerHTML = `<span style="color:var(--success)">✓ Not found in known breaches.</span>`;
        }
      } catch (err) {
        resultEl.textContent = 'Could not check (are you offline?): ' + err.message;
      }
    });
  }

  on(card.querySelector('#closeDetailBtn'), 'click', () => showDetailPlaceholder());
  on(card.querySelector('#editBtn'), 'click', () => openEntryModal(entry));
  on(card.querySelector('#deleteBtn'), 'click', () => deleteEntry(entry.id));
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function escapeAttr(s) {
  return escapeHtml(s);
}

function showDetailPlaceholder() {
  selectedId = null;
  $('detailPane').innerHTML = '<div class="placeholder" id="detailPlaceholder"><p>Select an entry to view details, or add a new one.</p></div>';
  renderEntryList();
}

async function deleteEntry(id) {
  if (!confirm('Delete this entry? This cannot be undone.')) return;
  await window.nova.entries.delete(id);
  showDetailPlaceholder();
  await refreshEntries();
  toast('Entry deleted');
}

function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/* ---------- entry add/edit modal ---------- */

function applyEntryTypeLabels() {
  const meta = TYPE_META[$('entryType').value] || TYPE_META.login;
  $('entryTitleLabel').textContent = meta.titleLabel;
  $('entryTitle').placeholder = meta.titlePlaceholder;

  const isNotesOnly = !!meta.notesOnly;
  $('entryUsernameGroup').classList.toggle('hidden', isNotesOnly);
  $('entryPasswordGroup').classList.toggle('hidden', isNotesOnly);
  $('entryUrlGroup').classList.toggle('hidden', isNotesOnly);
  if (!isNotesOnly) {
    $('entryUsernameLabel').textContent = meta.usernameLabel;
    $('entryPasswordLabel').textContent = meta.passwordLabel;
    $('entryUrlLabel').textContent = meta.urlLabel;
    $('entryBreachBtn').classList.toggle('hidden', !meta.showBreachCheck);
    $('entryBreachResult').classList.toggle('hidden', !meta.showBreachCheck);
  }

  $('entryNotesLabel').textContent = meta.notesLabel || 'Notes';
  $('entryNotes').rows = isNotesOnly ? 10 : 3;
  $('entryNotes').placeholder = isNotesOnly ? 'e.g. Base pattern: {Word}{Year}!{2-digit} — swap Word per site…' : '';
}

function openEntryModal(entry = null) {
  $('entryModalTitle').textContent = entry ? 'Edit Entry' : 'Add Entry';
  $('entryId').value = entry ? entry.id : '';
  $('entryType').value = entry ? entry.type || 'login' : 'login';
  $('entryTitle').value = entry ? entry.title : '';
  $('entryUsername').value = entry ? entry.username : '';
  $('entryPassword').value = entry ? entry.password : '';
  $('entryPassword').type = 'password';
  $('entryUrl').value = entry ? entry.url : '';
  $('entryNotes').value = entry ? entry.notes : '';
  $('entryBreachResult').textContent = '';
  applyEntryTypeLabels();
  renderStrength($('entryPassword').value, $('entryStrengthFill'), $('entryStrengthLabel'));
  $('entryModal').classList.remove('hidden');
  $('entryTitle').focus();
}

function closeEntryModal() {
  $('entryModal').classList.add('hidden');
  $('entryForm').reset();
}

on($('addEntryBtn'), 'click', () => openEntryModal());
on($('entryCancelBtn'), 'click', closeEntryModal);
on($('entryType'), 'change', applyEntryTypeLabels);

on($('entryTogglePw'), 'click', () => {
  const input = $('entryPassword');
  input.type = input.type === 'password' ? 'text' : 'password';
});

on($('entryPassword'), 'input', () => {
  renderStrength($('entryPassword').value, $('entryStrengthFill'), $('entryStrengthLabel'), [
    $('entryTitle').value,
    $('entryUsername').value,
  ]);
});

on($('entryGenPw'), 'click', () => openGeneratorModal('entryForm'));

on($('entryBreachBtn'), 'click', async () => {
  const pw = $('entryPassword').value;
  const resultEl = $('entryBreachResult');
  if (!pw) { resultEl.textContent = 'Enter a password first.'; return; }
  resultEl.textContent = 'Checking…';
  try {
    const count = await checkBreach(pw);
    if (count > 0) {
      resultEl.innerHTML = `<span style="color:var(--danger)">⚠ Found in ${count.toLocaleString()} known breaches. Consider changing it.</span>`;
    } else {
      resultEl.innerHTML = `<span style="color:var(--success)">✓ Not found in known breaches.</span>`;
    }
  } catch (err) {
    resultEl.textContent = 'Could not check (are you offline?): ' + err.message;
  }
});

on($('entryForm'), 'submit', async (e) => {
  e.preventDefault();
  const id = $('entryId').value;
  const payload = {
    type: $('entryType').value,
    title: $('entryTitle').value.trim(),
    username: $('entryUsername').value.trim(),
    password: $('entryPassword').value,
    url: $('entryUrl').value.trim(),
    notes: $('entryNotes').value,
  };
  if (!payload.title) return;

  if (id) {
    await window.nova.entries.update(id, payload);
    toast('Entry updated');
  } else {
    await window.nova.entries.add(payload);
    toast('Entry added');
  }
  closeEntryModal();
  await refreshEntries();
  if (id) selectEntry(id);
});

/* ---------- password generator modal ---------- */

async function regenerate() {
  const options = {
    length: parseInt($('genLength').value, 10),
    upper: $('genUpper').checked,
    lower: $('genLower').checked,
    digits: $('genDigits').checked,
    symbols: $('genSymbols').checked,
    excludeAmbiguous: $('genExcludeAmbiguous').checked,
  };
  try {
    const pw = await window.nova.generator.generate(options);
    $('genOutput').textContent = pw;
    renderStrength(pw, $('genStrengthFill'), $('genStrengthLabel'));
  } catch (err) {
    $('genOutput').textContent = '(select at least one character set)';
  }
}

function openGeneratorModal(context = null) {
  genUseContext = context;
  $('genUseBtn').classList.toggle('hidden', !context);
  $('generatorModal').classList.remove('hidden');
  regenerate();
}
function closeGeneratorModal() {
  $('generatorModal').classList.add('hidden');
  genUseContext = null;
}

on($('generatorBtn'), 'click', () => openGeneratorModal(null));
on($('genCloseBtn'), 'click', closeGeneratorModal);
on($('genRefreshBtn'), 'click', regenerate);
on($('genLength'), 'input', () => {
  $('genLengthVal').textContent = $('genLength').value;
  regenerate();
});
[$('genUpper'), $('genLower'), $('genDigits'), $('genSymbols'), $('genExcludeAmbiguous')].forEach((cb) =>
  on(cb, 'change', regenerate)
);
on($('genCopyBtn'), 'click', async () => {
  const pw = $('genOutput').textContent;
  const r = await window.nova.clipboard.copy(pw);
  toast(`Copied${r.clearAfterSeconds ? ` — clears in ${r.clearAfterSeconds}s` : ''}`);
});
on($('genUseBtn'), 'click', () => {
  if (genUseContext === 'entryForm') {
    $('entryPassword').value = $('genOutput').textContent;
    $('entryPassword').dispatchEvent(new Event('input'));
  }
  closeGeneratorModal();
});

/* ---------- settings modal ---------- */

function updateVoiceProviderFields() {
  const isCloud = $('settingVoiceProvider').value === 'elevenlabs';
  $('localVoiceFields').classList.toggle('hidden', isCloud);
  $('cloudVoiceFields').classList.toggle('hidden', !isCloud);
}

on($('settingsBtn'), 'click', async () => {
  const settings = await window.nova.settings.get();
  $('settingAutoLock').value = settings.autoLockMinutes;
  $('settingClipboard').value = settings.clipboardClearSeconds;
  $('settingVoiceGreeting').checked = settings.voiceGreeting;
  await populateVoiceOptions(settings.voiceName);

  vaultSettings = await window.nova.vaultSettings.get();
  $('settingVoiceProvider').value = vaultSettings.voiceProvider;
  $('settingElevenLabsKey').value = vaultSettings.elevenLabsApiKey || '';
  $('settingElevenLabsVoiceId').value = vaultSettings.elevenLabsVoiceId || '';
  $('cloudVoiceStatus').textContent = '';
  updateVoiceProviderFields();

  $('changeCurrentPw').value = '';
  $('changeNewPw').value = '';
  $('changePwError').textContent = '';
  $('changePwSuccess').classList.add('hidden');
  $('settingsModal').classList.remove('hidden');
});
on($('settingsCloseBtn'), 'click', () => $('settingsModal').classList.add('hidden'));

on($('settingAutoLock'), 'change', () => {
  window.nova.settings.set({ autoLockMinutes: parseInt($('settingAutoLock').value, 10) || 0 });
});
on($('settingClipboard'), 'change', () => {
  window.nova.settings.set({ clipboardClearSeconds: parseInt($('settingClipboard').value, 10) || 0 });
});
on($('settingVoiceGreeting'), 'change', () => {
  window.nova.settings.set({ voiceGreeting: $('settingVoiceGreeting').checked });
});
on($('settingVoiceName'), 'change', () => {
  window.nova.settings.set({ voiceName: $('settingVoiceName').value });
});
on($('testVoiceBtn'), 'click', () => {
  const { text } = getGreeting();
  speakLocal(`${text}, YouKnowWho. This is how I sound.`, $('settingVoiceName').value);
});

on($('settingVoiceProvider'), 'change', async () => {
  updateVoiceProviderFields();
  vaultSettings = await window.nova.vaultSettings.set({ voiceProvider: $('settingVoiceProvider').value });
});
on($('settingElevenLabsKey'), 'change', async () => {
  vaultSettings = await window.nova.vaultSettings.set({ elevenLabsApiKey: $('settingElevenLabsKey').value.trim() });
});
on($('settingElevenLabsVoiceId'), 'change', async () => {
  vaultSettings = await window.nova.vaultSettings.set({ elevenLabsVoiceId: $('settingElevenLabsVoiceId').value.trim() });
});
on($('toggleElevenLabsKey'), 'click', () => {
  const input = $('settingElevenLabsKey');
  input.type = input.type === 'password' ? 'text' : 'password';
});
on($('testCloudVoiceBtn'), 'click', async () => {
  const statusEl = $('cloudVoiceStatus');
  const apiKey = $('settingElevenLabsKey').value.trim();
  const voiceId = $('settingElevenLabsVoiceId').value.trim();
  if (!apiKey || !voiceId) {
    statusEl.textContent = 'Enter both an API key and a voice ID first.';
    return;
  }
  statusEl.textContent = 'Contacting ElevenLabs…';
  const { text } = getGreeting();
  try {
    await speakCloud(`${text}, YouKnowWho. This is how I sound.`, apiKey, voiceId);
    statusEl.textContent = '';
  } catch (err) {
    statusEl.textContent = cleanErr(err);
  }
});

on($('changePwBtn'), 'click', async () => {
  const errEl = $('changePwError');
  const okEl = $('changePwSuccess');
  errEl.textContent = '';
  okEl.classList.add('hidden');
  const currentPassword = $('changeCurrentPw').value;
  const newPassword = $('changeNewPw').value;
  if (!currentPassword || !newPassword) {
    errEl.textContent = 'Fill in both fields.';
    return;
  }
  if (newPassword.length < 8) {
    errEl.textContent = 'New password must be at least 8 characters.';
    return;
  }
  try {
    await window.nova.vault.changeMasterPassword(currentPassword, newPassword);
    okEl.classList.remove('hidden');
    $('changeCurrentPw').value = '';
    $('changeNewPw').value = '';
  } catch (err) {
    errEl.textContent = cleanErr(err);
  }
});

on($('regenerateRecoveryBtn'), 'click', async () => {
  if (!confirm('This invalidates your current recovery key immediately. Continue?')) return;
  const result = await window.nova.vault.regenerateRecoveryCode();
  $('settingsModal').classList.add('hidden');
  await showRecoveryKeyModal(result.recoveryCode);
  $('settingsModal').classList.remove('hidden');
});

/* ---------- lock button ---------- */
on($('lockBtn'), 'click', () => window.nova.vault.lock());

/* ---------- close modals on overlay click ---------- */
document.querySelectorAll('.modal-overlay:not(.no-backdrop-close)').forEach((overlay) => {
  on(overlay, 'click', (e) => {
    if (e.target === overlay) overlay.classList.add('hidden');
  });
});

/* ---------- background matrix rain effect ---------- */
function initMatrixRain() {
  const canvas = $('matrixRain');
  if (!canvas || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const ctx = canvas.getContext('2d');
  const glyphs = 'アイウエオカキクケコサシスセソタチツテト0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const fontSize = 16;
  let drops = [];

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    const columns = Math.floor(canvas.width / fontSize);
    drops = new Array(columns).fill(0).map(() => Math.random() * -80);
  }
  resize();
  window.addEventListener('resize', resize);

  function draw() {
    ctx.fillStyle = 'rgba(0, 0, 0, 0.06)';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = 'rgba(34, 255, 140, 0.4)';
    ctx.font = fontSize + 'px monospace';
    for (let i = 0; i < drops.length; i++) {
      const glyph = glyphs[Math.floor(Math.random() * glyphs.length)];
      ctx.fillText(glyph, i * fontSize, drops[i] * fontSize);
      if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    }
    requestAnimationFrame(draw);
  }
  requestAnimationFrame(draw);
}

/* ---------- boot ---------- */
initMatrixRain();
initAuth();

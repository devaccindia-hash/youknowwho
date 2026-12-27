'use strict';

const { app, BrowserWindow, ipcMain, clipboard, powerMonitor, Menu } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const zxcvbn = require('zxcvbn');
const vaultCrypto = require('./crypto');

app.setName('YouKnowWho');

const USER_DATA = app.getPath('userData');
const VAULT_PATH = path.join(USER_DATA, 'vault.novavault');
const SETTINGS_PATH = path.join(USER_DATA, 'settings.json');

// The app has been renamed before (NovaVault -> King Aegon -> YouKnowWho);
// migrate any existing vault/settings from an old userData folder so renaming
// the app again doesn't orphan real data.
const PREVIOUS_APP_NAMES = ['King Aegon', 'novavault'];

function migrateFromPreviousAppName() {
  if (fs.existsSync(VAULT_PATH)) return; // already have a vault; nothing to migrate

  // Multiple stale folders can exist at once (one per past rename), and not
  // all of them hold real data - e.g. a throwaway vault created while testing
  // under an old name. Picking the most recently modified vault file, rather
  // than the first name in the list, avoids silently reviving a stale/empty
  // vault over the real one.
  let best = null;
  for (const name of PREVIOUS_APP_NAMES) {
    const oldUserData = path.join(app.getPath('appData'), name);
    const oldVaultPath = path.join(oldUserData, 'vault.novavault');
    if (!fs.existsSync(oldVaultPath)) continue;
    const mtimeMs = fs.statSync(oldVaultPath).mtimeMs;
    if (!best || mtimeMs > best.mtimeMs) {
      best = { vaultPath: oldVaultPath, settingsPath: path.join(oldUserData, 'settings.json'), mtimeMs };
    }
  }
  if (!best) return;

  fs.mkdirSync(USER_DATA, { recursive: true });
  fs.copyFileSync(best.vaultPath, VAULT_PATH);
  if (!fs.existsSync(SETTINGS_PATH) && fs.existsSync(best.settingsPath)) {
    fs.copyFileSync(best.settingsPath, SETTINGS_PATH);
  }
}
migrateFromPreviousAppName();

const DEFAULT_SETTINGS = {
  autoLockMinutes: 5,
  clipboardClearSeconds: 20,
  voiceGreeting: true,
  voiceName: null, // remembers the user's chosen female voice, picked in Settings
};

const DEFAULT_VAULT_SETTINGS = {
  voiceProvider: 'local', // 'local' (Windows SAPI/OneCore) or 'elevenlabs' (cloud)
  elevenLabsApiKey: '',
  elevenLabsVoiceId: '21m00Tcm4TlvDq8ikWAM', // ElevenLabs' premade "Rachel" voice
};

/** In-memory session state. Nothing here ever touches disk unencrypted. */
const session = {
  unlocked: false,
  dek: null, // raw Data Encryption Key (Buffer), unwrapped via password or recovery key
  vaultEnvelope: null, // the on-disk envelope: {version, passwordWrapped, recoveryWrapped, iv, authTag, ciphertext}
  entries: null, // decrypted array, only while unlocked
  vaultSettings: null, // decrypted, sits alongside entries inside the same encrypted vault
};

let mainWindow = null;
let idleCheckTimer = null;
let clipboardClearTimer = null;

function loadSettings() {
  try {
    const raw = fs.readFileSync(SETTINGS_PATH, 'utf8');
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

function saveSettings(settings) {
  fs.writeFileSync(SETTINGS_PATH, JSON.stringify(settings, null, 2), 'utf8');
}

function vaultExists() {
  return fs.existsSync(VAULT_PATH);
}

function readVaultFile() {
  const raw = fs.readFileSync(VAULT_PATH, 'utf8');
  return JSON.parse(raw);
}

function writeVaultFile(envelope) {
  // Write to a temp file then rename, so a crash mid-write can't corrupt the vault.
  const tmpPath = VAULT_PATH + '.tmp';
  fs.writeFileSync(tmpPath, JSON.stringify(envelope), 'utf8');
  fs.renameSync(tmpPath, VAULT_PATH);
}

function persistVault() {
  const newEnvelope = vaultCrypto.reEncryptWithDek(session.dek, session.vaultEnvelope, {
    entries: session.entries,
    settings: session.vaultSettings,
  });
  session.vaultEnvelope = newEnvelope;
  writeVaultFile(newEnvelope);
}

function clearSession() {
  session.unlocked = false;
  if (session.dek) session.dek.fill(0);
  session.dek = null;
  session.entries = null;
  session.vaultSettings = null;
}

function lockVault(reason = 'manual') {
  if (!session.unlocked) return;
  clearSession();
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('vault:locked', { reason });
  }
}

function startIdleWatcher() {
  if (idleCheckTimer) clearInterval(idleCheckTimer);
  idleCheckTimer = setInterval(() => {
    if (!session.unlocked) return;
    const settings = loadSettings();
    if (settings.autoLockMinutes <= 0) return;
    const idleSeconds = powerMonitor.getSystemIdleTime();
    if (idleSeconds >= settings.autoLockMinutes * 60) {
      lockVault('idle');
    }
  }, 10_000);
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 860,
    minHeight: 560,
    backgroundColor: '#0b0d17',
    title: 'YouKnowWho',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  Menu.setApplicationMenu(null);
  mainWindow.loadFile(path.join(__dirname, 'src', 'index.html'));

  mainWindow.on('blur', () => {
    // Lock immediately when the window loses focus for an extended period is handled
    // by the idle watcher; on close we always wipe secrets from memory.
  });
}

app.whenReady().then(() => {
  createWindow();
  startIdleWatcher();

  powerMonitor.on('suspend', () => lockVault('suspend'));
  powerMonitor.on('lock-screen', () => lockVault('lock-screen'));

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  clearSession();
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => {
  clearSession();
});

// ---------- IPC: vault lifecycle ----------

ipcMain.handle('vault:exists', () => vaultExists());

function applyUnlockedSession(envelope, dek, data) {
  session.vaultEnvelope = envelope;
  session.dek = dek;
  session.entries = data.entries;
  session.vaultSettings = { ...DEFAULT_VAULT_SETTINGS, ...(data.settings || {}) };
  session.unlocked = true;
}

ipcMain.handle('vault:create', (_evt, masterPassword) => {
  if (vaultExists()) throw new Error('A vault already exists.');
  if (!masterPassword || masterPassword.length < 8) {
    throw new Error('Master password must be at least 8 characters.');
  }
  const { envelope, recoveryCode, dek } = vaultCrypto.createVaultWithRecovery(masterPassword, {
    entries: [],
    settings: DEFAULT_VAULT_SETTINGS,
  });
  writeVaultFile(envelope);
  applyUnlockedSession(envelope, dek, { entries: [], settings: DEFAULT_VAULT_SETTINGS });
  return { ok: true, recoveryCode };
});

ipcMain.handle('vault:unlock', (_evt, masterPassword) => {
  const envelope = readVaultFile();

  if (envelope.version !== 2) {
    // Legacy (v1) vault: decrypt with the old single-key scheme, then
    // transparently upgrade it to the recovery-key-capable v2 format.
    const data = vaultCrypto.unlockVault(masterPassword, envelope); // throws on wrong password
    const upgraded = vaultCrypto.createVaultWithRecovery(masterPassword, data);
    writeVaultFile(upgraded.envelope);
    applyUnlockedSession(upgraded.envelope, upgraded.dek, data);
    return { ok: true, migrated: true, recoveryCode: upgraded.recoveryCode };
  }

  const { dek, data } = vaultCrypto.unlockVaultWithDek(masterPassword, envelope); // throws on wrong password
  applyUnlockedSession(envelope, dek, data);
  return { ok: true, migrated: false };
});

ipcMain.handle('vault:unlockWithRecovery', (_evt, recoveryCode) => {
  const envelope = readVaultFile();
  if (envelope.version !== 2) {
    throw new Error('This vault has no recovery key yet — unlock it with your master password once first.');
  }
  const { dek, data } = vaultCrypto.unlockVaultWithDek(recoveryCode, envelope, { viaRecovery: true }); // throws on wrong code
  applyUnlockedSession(envelope, dek, data);
  return { ok: true };
});

ipcMain.handle('vault:lock', () => {
  lockVault('manual');
  return { ok: true };
});

ipcMain.handle('vault:isUnlocked', () => session.unlocked);

ipcMain.handle('vault:changeMasterPassword', (_evt, { currentPassword, newPassword }) => {
  requireUnlocked();
  try {
    const unwrapped = vaultCrypto.unwrapKey(currentPassword, session.vaultEnvelope.passwordWrapped);
    if (!unwrapped.equals(session.dek)) throw new Error();
  } catch {
    throw new Error('Current master password is incorrect.');
  }
  if (!newPassword || newPassword.length < 8) {
    throw new Error('New master password must be at least 8 characters.');
  }
  const freshEnvelope = vaultCrypto.rewrapPassword(session.vaultEnvelope, newPassword, session.dek);
  writeVaultFile(freshEnvelope);
  session.vaultEnvelope = freshEnvelope;
  return { ok: true };
});

// Used right after a recovery-key unlock, where the old password is (by
// definition) unknown — being unlocked at all is proof enough of authorization.
ipcMain.handle('vault:setMasterPasswordAfterRecovery', (_evt, newPassword) => {
  requireUnlocked();
  if (!newPassword || newPassword.length < 8) {
    throw new Error('New master password must be at least 8 characters.');
  }
  const freshEnvelope = vaultCrypto.rewrapPassword(session.vaultEnvelope, newPassword, session.dek);
  writeVaultFile(freshEnvelope);
  session.vaultEnvelope = freshEnvelope;
  return { ok: true };
});

ipcMain.handle('vault:regenerateRecoveryCode', () => {
  requireUnlocked();
  const { envelope, recoveryCode } = vaultCrypto.rewrapRecovery(session.vaultEnvelope, session.dek);
  writeVaultFile(envelope);
  session.vaultEnvelope = envelope;
  return { ok: true, recoveryCode };
});

function requireUnlocked() {
  if (!session.unlocked) throw new Error('Vault is locked.');
}

// ---------- IPC: entries ----------
// Passwords are only sent to the renderer on explicit reveal/copy requests;
// the list view only ever receives metadata.

const ENTRY_TYPES = ['login', 'api', 'license', 'website', 'wifi', 'note'];

function entryMetadata(e) {
  const { id, title, username, url, type, updatedAt } = e;
  return { id, title, username, url, type: type || 'login', updatedAt };
}

function normalizeType(type) {
  return ENTRY_TYPES.includes(type) ? type : 'login';
}

ipcMain.handle('entries:list', () => {
  requireUnlocked();
  return session.entries
    .map(entryMetadata)
    .sort((a, b) => a.title.localeCompare(b.title));
});

ipcMain.handle('entries:getSecret', (_evt, id) => {
  requireUnlocked();
  const entry = session.entries.find((e) => e.id === id);
  if (!entry) throw new Error('Entry not found.');
  return { password: entry.password, notes: entry.notes || '' };
});

ipcMain.handle('entries:get', (_evt, id) => {
  requireUnlocked();
  const entry = session.entries.find((e) => e.id === id);
  if (!entry) throw new Error('Entry not found.');
  return entry;
});

ipcMain.handle('entries:add', (_evt, entry) => {
  requireUnlocked();
  const now = new Date().toISOString();
  const newEntry = {
    id: crypto.randomUUID(),
    type: normalizeType(entry.type),
    title: String(entry.title || '').slice(0, 200),
    username: String(entry.username || '').slice(0, 200),
    password: String(entry.password || ''),
    url: String(entry.url || '').slice(0, 500),
    notes: String(entry.notes || '').slice(0, 5000),
    createdAt: now,
    updatedAt: now,
  };
  session.entries.push(newEntry);
  persistVault();
  return entryMetadata(newEntry);
});

ipcMain.handle('entries:update', (_evt, id, patch) => {
  requireUnlocked();
  const entry = session.entries.find((e) => e.id === id);
  if (!entry) throw new Error('Entry not found.');
  if (patch.type !== undefined) entry.type = normalizeType(patch.type);
  if (patch.title !== undefined) entry.title = String(patch.title).slice(0, 200);
  if (patch.username !== undefined) entry.username = String(patch.username).slice(0, 200);
  if (patch.password !== undefined) entry.password = String(patch.password);
  if (patch.url !== undefined) entry.url = String(patch.url).slice(0, 500);
  if (patch.notes !== undefined) entry.notes = String(patch.notes).slice(0, 5000);
  entry.updatedAt = new Date().toISOString();
  persistVault();
  return entryMetadata(entry);
});

ipcMain.handle('entries:delete', (_evt, id) => {
  requireUnlocked();
  session.entries = session.entries.filter((e) => e.id !== id);
  persistVault();
  return { ok: true };
});

// ---------- IPC: vault-scoped settings (encrypted alongside entries) ----------
// Holds secrets like the ElevenLabs API key, so they get the same AES-256-GCM
// protection as passwords rather than sitting in plaintext settings.json.

ipcMain.handle('vaultSettings:get', () => {
  requireUnlocked();
  return session.vaultSettings;
});

ipcMain.handle('vaultSettings:set', (_evt, patch) => {
  requireUnlocked();
  session.vaultSettings = { ...session.vaultSettings, ...patch };
  persistVault();
  return session.vaultSettings;
});

// ---------- IPC: clipboard with auto-clear ----------

ipcMain.handle('clipboard:copy', (_evt, text) => {
  const settings = loadSettings();
  clipboard.writeText(text);
  if (clipboardClearTimer) clearTimeout(clipboardClearTimer);
  const seconds = settings.clipboardClearSeconds;
  if (seconds > 0) {
    clipboardClearTimer = setTimeout(() => {
      if (clipboard.readText() === text) {
        clipboard.writeText('');
      }
    }, seconds * 1000);
  }
  return { ok: true, clearAfterSeconds: seconds };
});

// ---------- IPC: settings ----------

ipcMain.handle('settings:get', () => loadSettings());

ipcMain.handle('settings:set', (_evt, patch) => {
  const settings = { ...loadSettings(), ...patch };
  saveSettings(settings);
  return settings;
});

// ---------- IPC: password generator ----------

ipcMain.handle('generator:generate', (_evt, options) => vaultCrypto.generatePassword(options));

// ---------- IPC: password strength (zxcvbn) ----------

ipcMain.handle('strength:check', (_evt, password, userInputs = []) => {
  if (!password) return { score: 0, feedback: { warning: '', suggestions: [] }, crackTimeDisplay: '' };
  const result = zxcvbn(password, Array.isArray(userInputs) ? userInputs : []);
  return {
    score: result.score, // 0-4
    feedback: result.feedback,
    crackTimeDisplay: result.crack_times_display.offline_slow_hashing_1e4_per_second,
  };
});

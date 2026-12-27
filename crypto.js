'use strict';

const crypto = require('crypto');

// OWASP Password Storage Cheat Sheet (2026 revision) fallback recommendation
// when Argon2id is unavailable: scrypt with N >= 2^17, r = 8, p = 1.
// We use Node's built-in scrypt (no native/compiled dependency) so the app
// never needs a C++ build toolchain to install.
const SCRYPT_N = 2 ** 17;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LENGTH = 32; // 256-bit key for AES-256-GCM
const SALT_LENGTH = 16;
const IV_LENGTH = 12; // recommended IV size for GCM
const SCRYPT_MAXMEM = 256 * 1024 * 1024; // must exceed default 32MB for N=2^17

function deriveKey(masterPassword, salt, params) {
  const { N, r, p } = params;
  return crypto.scryptSync(masterPassword, salt, KEY_LENGTH, {
    N,
    r,
    p,
    maxmem: SCRYPT_MAXMEM,
  });
}

/**
 * Creates a brand-new encrypted vault blob from a plaintext JS object.
 */
function createVault(masterPassword, dataObject) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const params = { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P };
  const key = deriveKey(masterPassword, salt, params);

  const { iv, authTag, ciphertext } = encrypt(key, dataObject);

  return {
    version: 1,
    kdf: 'scrypt',
    kdfParams: params,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * Re-encrypts data into an existing vault envelope (same salt/KDF params,
 * fresh IV every time — required for AES-GCM to stay secure).
 */
function reEncryptVault(masterPassword, vaultEnvelope, dataObject) {
  const salt = Buffer.from(vaultEnvelope.salt, 'base64');
  const key = deriveKey(masterPassword, salt, vaultEnvelope.kdfParams);
  const { iv, authTag, ciphertext } = encrypt(key, dataObject);

  return {
    ...vaultEnvelope,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/**
 * Attempts to unlock (decrypt) a vault envelope with the given master
 * password. Throws if the password is wrong or the file was tampered with
 * (GCM auth tag verification fails).
 */
function unlockVault(masterPassword, vaultEnvelope) {
  const salt = Buffer.from(vaultEnvelope.salt, 'base64');
  const key = deriveKey(masterPassword, salt, vaultEnvelope.kdfParams);
  return decrypt(key, vaultEnvelope);
}

function encrypt(key, dataObject) {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(dataObject), 'utf8');
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  plaintext.fill(0); // best-effort scrub of plaintext buffer
  return { iv, authTag, ciphertext };
}

function decrypt(key, vaultEnvelope) {
  const iv = Buffer.from(vaultEnvelope.iv, 'base64');
  const authTag = Buffer.from(vaultEnvelope.authTag, 'base64');
  const ciphertext = Buffer.from(vaultEnvelope.ciphertext, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);

  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new Error('Incorrect master password or corrupted vault.');
  }

  const json = plaintext.toString('utf8');
  plaintext.fill(0);
  return JSON.parse(json);
}

// Crockford base32 alphabet (excludes I, L, O, U to avoid ambiguity when
// hand-copying a recovery key).
const RECOVERY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * A random, human-copyable recovery key: 25 chars (~125 bits of entropy),
 * grouped for readability, e.g. "7F3K9-QX2M8-D4RTN-..."
 */
function generateRecoveryCode() {
  const groups = [];
  for (let g = 0; g < 5; g++) {
    let group = '';
    for (let i = 0; i < 5; i++) {
      group += RECOVERY_ALPHABET[crypto.randomInt(0, RECOVERY_ALPHABET.length)];
    }
    groups.push(group);
  }
  return groups.join('-');
}

/** Encrypts a raw key (the DEK) under a KEK derived from `secret` via scrypt. */
function wrapKey(secret, rawKey) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const kdfParams = { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P };
  const kek = deriveKey(secret, salt, kdfParams);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
  const ciphertext = Buffer.concat([cipher.update(rawKey), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    salt: salt.toString('base64'),
    kdfParams,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/** Reverses wrapKey; throws if `secret` is wrong or the blob was tampered with. */
function unwrapKey(secret, wrapped) {
  const salt = Buffer.from(wrapped.salt, 'base64');
  const kek = deriveKey(secret, salt, wrapped.kdfParams);
  const iv = Buffer.from(wrapped.iv, 'base64');
  const authTag = Buffer.from(wrapped.authTag, 'base64');
  const ciphertext = Buffer.from(wrapped.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
  decipher.setAuthTag(authTag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Incorrect password or recovery key.');
  }
}

/**
 * Creates a v2 vault: a random Data Encryption Key (DEK) encrypts the data,
 * and the DEK itself is wrapped twice — once under the master password, once
 * under a freshly generated recovery key — so either one independently
 * unlocks the vault. The recovery key is never stored; it's returned once
 * for the caller to show the user.
 */
function createVaultWithRecovery(masterPassword, dataObject) {
  const dek = crypto.randomBytes(KEY_LENGTH);
  const recoveryCode = generateRecoveryCode();
  const passwordWrapped = wrapKey(masterPassword, dek);
  const recoveryWrapped = wrapKey(recoveryCode, dek);
  const { iv, authTag, ciphertext } = encrypt(dek, dataObject);

  const envelope = {
    version: 2,
    passwordWrapped,
    recoveryWrapped,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
  return { envelope, recoveryCode, dek };
}

/** Unlocks a v2 vault with either the master password or the recovery key. */
function unlockVaultWithDek(secret, envelope, { viaRecovery = false } = {}) {
  const wrapped = viaRecovery ? envelope.recoveryWrapped : envelope.passwordWrapped;
  const dek = unwrapKey(secret, wrapped);
  const data = decrypt(dek, envelope);
  return { dek, data };
}

/** Re-encrypts data under the already-unwrapped DEK; wrapped keys are untouched. */
function reEncryptWithDek(dek, envelope, dataObject) {
  const { iv, authTag, ciphertext } = encrypt(dek, dataObject);
  return {
    ...envelope,
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/** Rewraps the DEK under a new master password (recovery key stays valid). */
function rewrapPassword(envelope, newPassword, dek) {
  return { ...envelope, passwordWrapped: wrapKey(newPassword, dek) };
}

/** Rotates the recovery key: old one becomes invalid, a new one is returned. */
function rewrapRecovery(envelope, dek) {
  const recoveryCode = generateRecoveryCode();
  return { envelope: { ...envelope, recoveryWrapped: wrapKey(recoveryCode, dek) }, recoveryCode };
}

/**
 * Cryptographically secure password generator using rejection sampling
 * (avoids modulo bias) via crypto.randomInt.
 */
function generatePassword({
  length = 20,
  upper = true,
  lower = true,
  digits = true,
  symbols = true,
  excludeAmbiguous = true,
} = {}) {
  const AMBIGUOUS = /[Il1O0]/;
  let charset = '';
  if (upper) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (lower) charset += 'abcdefghijklmnopqrstuvwxyz';
  if (digits) charset += '0123456789';
  if (symbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

  if (excludeAmbiguous) {
    charset = charset
      .split('')
      .filter((c) => !AMBIGUOUS.test(c))
      .join('');
  }

  if (!charset.length) {
    throw new Error('At least one character set must be enabled.');
  }

  const requiredSets = [
    upper ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : null,
    lower ? 'abcdefghijkmnopqrstuvwxyz' : null,
    digits ? '23456789' : null,
    symbols ? '!@#$%^&*()_+-=[]{}|;:,.<>?' : null,
  ].filter(Boolean);

  const chars = [];
  // Guarantee at least one char from each enabled set for predictable strength.
  for (const set of requiredSets) {
    chars.push(set[crypto.randomInt(0, set.length)]);
  }
  while (chars.length < length) {
    chars.push(charset[crypto.randomInt(0, charset.length)]);
  }

  // Fisher-Yates shuffle using a CSPRNG so the guaranteed chars aren't
  // always in the first few positions.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.slice(0, length).join('');
}

module.exports = {
  // legacy v1 (single password-derived key) — kept only to decrypt/migrate old vaults
  createVault,
  reEncryptVault,
  unlockVault,
  // v2 (DEK wrapped by password + recovery key)
  createVaultWithRecovery,
  unlockVaultWithDek,
  reEncryptWithDek,
  rewrapPassword,
  rewrapRecovery,
  unwrapKey,
  generateRecoveryCode,
  generatePassword,
};

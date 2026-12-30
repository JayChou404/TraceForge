import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ErrorCodes, TraceForgeError } from '@traceforge/core';

const ALGO = 'aes-256-gcm';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;

export function resolveOrCreateMasterKey(options: {
  masterKey?: string;
  vaultDir: string;
}): Buffer {
  const envKey = options.masterKey ?? process.env.TRACEFORGE_MASTER_KEY;
  if (envKey && envKey.trim().length > 0) {
    const trimmed = envKey.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    return crypto.scryptSync(trimmed, 'traceforge-vault-v1', 32);
  }

  fs.mkdirSync(options.vaultDir, { recursive: true, mode: 0o700 });
  const keyFile = path.join(options.vaultDir, 'master.key');
  if (fs.existsSync(keyFile)) {
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }

  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex') + '\n', { mode: 0o600 });
  try {
    fs.chmodSync(keyFile, 0o600);
  } catch {
    // Ignore on filesystems without POSIX permissions
  }
  return generated;
}

export function encryptAes256Gcm(plaintext: string, key: Buffer): string {
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGO, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64')}:${tag.toString('base64')}:${ciphertext.toString('base64')}`;
}

export function decryptAes256Gcm(encoded: string, key: Buffer): string {
  const parts = encoded.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new TraceForgeError({
      code: ErrorCodes.INTERNAL_ERROR,
      message: 'Malformed encrypted vault payload',
      recoverable: false,
    });
  }
  const iv = Buffer.from(parts[1]!, 'base64');
  const tag = Buffer.from(parts[2]!, 'base64');
  const ciphertext = Buffer.from(parts[3]!, 'base64');

  try {
    const decipher = crypto.createDecipheriv(ALGO, key, iv, { authTagLength: AUTH_TAG_LENGTH });
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  } catch (err) {
    throw new TraceForgeError({
      code: ErrorCodes.INTERNAL_ERROR,
      message: 'Failed to decrypt vault payload (wrong TRACEFORGE_MASTER_KEY or tampered data)',
      recoverable: true,
      recoveryHints: [
        'Verify TRACEFORGE_MASTER_KEY matches the key used to encrypt the vault.',
        'If running locally, check .traceforge/vault/master.key.',
      ],
      cause: err,
    });
  }
}

/**
 * Checks whether any known vault secret appears verbatim inside a stringified
 * payload destined for an LLM or audit log.
 */
export function detectSecretLeaks(serialized: string, knownSecrets: string[]): string[] {
  const leaked: string[] = [];
  for (const secret of knownSecrets) {
    if (secret.length >= 8 && serialized.includes(secret)) {
      leaked.push(secret);
    }
  }
  return leaked;
}

export function scrubKnownSecrets(serialized: string, knownSecrets: string[]): string {
  let out = serialized;
  for (const secret of knownSecrets) {
    if (secret.length >= 8 && out.includes(secret)) {
      out = out.split(secret).join('[REDACTED_VAULT_SECRET]');
    }
  }
  return out;
}

/**
 * Unit tests for encryption utilities.
 */

import { describe, it, expect } from 'vitest';
import { encrypt, decrypt, isEncrypted, type EncryptedData } from './crypto.js';

describe('encrypt/decrypt round-trip', () => {
  it('encrypts and decrypts a simple string', () => {
    const plaintext = 'hello world';
    const encrypted = encrypt(plaintext);
    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe(plaintext);
  });

  it('encrypts and decrypts JSON data', () => {
    const data = JSON.stringify({ token: 'abc123', expiry: 1705850000 });
    const encrypted = encrypt(data);
    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe(data);
  });

  it('encrypts and decrypts empty string', () => {
    const encrypted = encrypt('');
    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe('');
  });

  it('encrypts and decrypts unicode content', () => {
    const text = 'Hello 🌍 — "quotes" & <tags>';
    const encrypted = encrypt(text);
    const decrypted = decrypt(encrypted);
    expect(decrypted).toBe(text);
  });

  it('produces different ciphertext for same plaintext (unique IV)', () => {
    const plaintext = 'same input';
    const encrypted1 = encrypt(plaintext);
    const encrypted2 = encrypt(plaintext);
    // IVs should differ, so ciphertext differs
    expect(encrypted1.iv).not.toBe(encrypted2.iv);
    expect(encrypted1.content).not.toBe(encrypted2.content);
  });
});

describe('isEncrypted', () => {
  it('returns true for encrypted data structure', () => {
    const encrypted = encrypt('test');
    expect(isEncrypted(encrypted)).toBe(true);
  });

  it('returns false for plain objects', () => {
    expect(isEncrypted({})).toBe(false);
    expect(isEncrypted({ content: 'abc' })).toBe(false);
    expect(isEncrypted({ iv: 'abc' })).toBe(false);
    expect(isEncrypted(null)).toBe(false);
    expect(isEncrypted(undefined)).toBe(false);
    expect(isEncrypted('string')).toBe(false);
  });

  it('returns true for object with all required fields', () => {
    expect(isEncrypted({ content: 'x', iv: 'y', tag: 'z', version: 1 })).toBe(true);
  });
});

describe('decrypt error handling', () => {
  it('throws on tampered ciphertext', () => {
    const encrypted = encrypt('secret');
    const tampered: EncryptedData = {
      ...encrypted,
      content: encrypted.content.slice(0, -2) + 'xx',
    };
    expect(() => decrypt(tampered)).toThrow();
  });

  it('throws on tampered auth tag', () => {
    const encrypted = encrypt('secret');
    const tampered: EncryptedData = {
      ...encrypted,
      tag: 'a'.repeat(encrypted.tag.length),
    };
    expect(() => decrypt(tampered)).toThrow();
  });
});

describe('storage key versions', () => {
  it('encrypts with the stored key as version 2', () => {
    expect(encrypt('x').version).toBe(2);
  });

  it('still decrypts a legacy version 1 file (machine-derived key) for migration', async () => {
    const crypto = await import('crypto');
    const os = await import('os');
    const key = crypto.scryptSync(`${os.hostname()}:${os.userInfo().username}`, 'teams-mcp-credential-salt-v1', 32);
    const iv = crypto.randomBytes(16);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const content = cipher.update('legacy secret', 'utf8', 'hex') + cipher.final('hex');
    const legacy: EncryptedData = { iv: iv.toString('hex'), content, tag: cipher.getAuthTag().toString('hex'), version: 1 };

    expect(decrypt(legacy)).toBe('legacy secret');
    // A version 2 file is not readable with the legacy key
    expect(() => decrypt({ ...legacy, version: 2 })).toThrow();
  });

  it('rejects an unknown version', () => {
    expect(() => decrypt({ ...encrypt('x'), version: 3 })).toThrow('Unsupported encryption version');
  });
});

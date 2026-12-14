/**
 * Random storage key for credentials at rest, kept in the OS credential store:
 * macOS Keychain, libsecret (secret-tool) on Linux, DPAPI on Windows.
 *
 * Ported from the msoutlook-mcp fork. There is no plain-file fallback: without
 * a credential store, set MSTEAMS_ENCRYPTION_KEY (32 random bytes, Base64).
 */

import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const SERVICE = 'msteams-mcp-server';
const ACCOUNT = 'storage-key-v2';
let cachedKey: Buffer | undefined;

function decodeKey(value: string): Buffer {
  const encoded = value.trim();
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32 || key.toString('base64') !== encoded) {
    throw new Error('The configured credential storage key must contain 32 random bytes encoded as Base64.');
  }
  return key;
}

function run(command: string, args: string[], input?: string): string {
  return execFileSync(command, args, {
    input, encoding: 'utf8', timeout: 10_000, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'],
  }).trim();
}

function nativeKey(configDir: string, create: boolean): Buffer {
  if (process.platform === 'win32') {
    const file = join(configDir, 'storage-key.dpapi');
    const protect = !existsSync(file);
    if (protect && !create) throw new Error('The credential storage key is missing.');
    const operation = protect ? 'Protect' : 'Unprotect';
    const input = protect ? randomBytes(32).toString('base64') : readFileSync(file, 'utf8');
    const script = `Add-Type -AssemblyName System.Security; $data = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()); [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::${operation}($data, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser))`;
    const output = run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], input);
    if (protect) {
      writeFileSync(file, output, { mode: 0o600 });
      return decodeKey(input);
    }
    return decodeKey(output);
  }

  const read = () => process.platform === 'darwin'
    ? run('security', ['find-generic-password', '-s', SERVICE, '-a', ACCOUNT, '-w'])
    : run('secret-tool', ['lookup', 'service', SERVICE, 'account', ACCOUNT]);
  let existing: string | undefined;
  try {
    existing = read();
  } catch (error) {
    const failure = error as { status?: number; stderr?: Buffer | string };
    const missing = process.platform === 'darwin' ? failure.status === 44
      : failure.status === 1 && !failure.stderr?.toString().trim();
    if (!create || !missing) throw error;
  }
  if (existing !== undefined) return decodeKey(existing);
  const key = randomBytes(32);
  const encoded = key.toString('base64');
  if (process.platform === 'darwin') {
    // Interactive input keeps the key out of process arguments.
    run('security', ['-i'], `add-generic-password -U -s "${SERVICE}" -a "${ACCOUNT}" -w "${encoded}"\n`);
  } else {
    run('secret-tool', ['store', '--label=Teams MCP credential storage', 'service', SERVICE, 'account', ACCOUNT], encoded);
  }
  if (!decodeKey(read()).equals(key)) throw new Error('The credential storage key could not be verified.');
  return key;
}

/**
 * Returns the 32-byte storage key.
 *
 * @param configDir - Config directory (holds the DPAPI-protected key on Windows)
 * @param create - Create the key if none exists yet (only when writing)
 * @throws Error if the OS credential store is unavailable and no env key is set
 */
export function getStorageKey(configDir: string, create = false): Buffer {
  if (cachedKey) return cachedKey;
  const configured = process.env.MSTEAMS_ENCRYPTION_KEY;
  if (configured) return cachedKey = decodeKey(configured);
  try {
    return cachedKey = nativeKey(configDir, create);
  } catch {
    throw new Error('Secure credential storage is unavailable. Unlock the OS credential store, install secret-tool on Linux, or set MSTEAMS_ENCRYPTION_KEY (32 random bytes, Base64) through a secret manager.');
  }
}

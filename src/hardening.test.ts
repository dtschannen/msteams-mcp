/**
 * Unit tests for the fork hardening: tool allowlist, download folder, audit log.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { z } from 'zod';
import {
  TOOL_CATEGORIES,
  CATEGORIES,
  categoryOf,
  enabledCategories,
  resolveDownloadPath,
  auditWrite,
  autoReloginEnabled,
} from './hardening.js';

let tmp: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'msteams-hardening-')));
  // Never write to the real config dir or ~/Downloads from tests
  process.env.MSTEAMS_AUDIT_LOG = path.join(tmp, 'audit.log');
  process.env.MSTEAMS_DOWNLOAD_DIR = path.join(tmp, 'downloads');
  delete process.env.MSTEAMS_TOOLS;
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
  delete process.env.MSTEAMS_AUDIT_LOG;
  delete process.env.MSTEAMS_DOWNLOAD_DIR;
  delete process.env.MSTEAMS_TOOLS;
});

/** Loads the real registry with the given MSTEAMS_TOOLS value. */
async function loadRegistry(setting?: string) {
  if (setting === undefined) delete process.env.MSTEAMS_TOOLS;
  else process.env.MSTEAMS_TOOLS = setting;
  vi.resetModules();
  return import('./tools/registry.js');
}

describe('tool allowlist', () => {
  it('parses MSTEAMS_TOOLS', () => {
    expect([...enabledCategories(undefined)]).toEqual(['read', 'drafts']);
    expect([...enabledCategories('  ')]).toEqual(['read', 'drafts']);
    expect([...enabledCategories('read, Send,bogus')]).toEqual(['read', 'send']);
    expect([...enabledCategories('all')]).toEqual([...CATEGORIES]);
  });

  it('treats an unknown tool as admin', () => {
    expect(categoryOf('teams_some_new_upstream_tool')).toBe('admin');
  });

  it('gives every existing tool exactly one category', async () => {
    const { getToolDefinitions } = await loadRegistry('all');
    const names = getToolDefinitions().map(t => t.name);
    expect(names.length).toBeGreaterThan(50);
    expect(names.filter(n => !(n in TOOL_CATEGORIES))).toEqual([]);
    // No stale entries for tools that no longer exist
    expect(Object.keys(TOOL_CATEGORIES).filter(n => !names.includes(n))).toEqual([]);
  });

  it('registers only read and draft tools by default', async () => {
    const { getToolDefinitions, hasTool, invokeTool } = await loadRegistry();
    const names = getToolDefinitions().map(t => t.name);
    expect(names).toContain('teams_search');
    expect(names.filter(n => !['read', 'drafts'].includes(TOOL_CATEGORIES[n]))).toEqual([]);

    for (const blocked of ['teams_send_message', 'teams_forward_message', 'teams_delete_message', 'teams_mark_read', 'teams_add_member', 'teams_cancel_meeting', 'teams_respond_to_meeting', 'teams_send_file']) {
      expect(hasTool(blocked)).toBe(false);
    }
    const result = await invokeTool('teams_send_message', { content: 'hi' }, {} as never);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.message).toContain('Unknown tool');
  });

  it('registers an extra category only when it is listed', async () => {
    const { hasTool } = await loadRegistry('read,send');
    expect(hasTool('teams_send_message')).toBe(true);
    expect(hasTool('teams_delete_message')).toBe(false);
  });
});

describe('resolveDownloadPath', () => {
  it('resolves names and subfolders inside the download folder', () => {
    const root = path.join(tmp, 'downloads');
    expect(resolveDownloadPath('a.txt')).toBe(path.join(root, 'a.txt'));
    expect(resolveDownloadPath('sub/b.txt')).toBe(path.join(root, 'sub', 'b.txt'));
    expect(resolveDownloadPath(path.join(root, 'c.txt'))).toBe(path.join(root, 'c.txt'));
    expect(fs.existsSync(path.join(root, 'sub'))).toBe(true);
  });

  it('refuses paths outside the folder', () => {
    expect(() => resolveDownloadPath('../escape.txt')).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath('sub/../../escape.txt')).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath(path.join(tmp, 'elsewhere.txt'))).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath(path.join(tmp, 'downloads-evil', 'x.txt'))).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath('.')).toThrow(/only be written inside/);
  });

  it('refuses symlinks that escape the folder', () => {
    const root = path.join(tmp, 'downloads');
    const outside = path.join(tmp, 'outside');
    fs.mkdirSync(root);
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'target.txt'), 'x');
    fs.symlinkSync(outside, path.join(root, 'linkdir'));
    fs.symlinkSync(path.join(outside, 'target.txt'), path.join(root, 'linkfile'));
    fs.symlinkSync(path.join(outside, 'not-there.txt'), path.join(root, 'dangling'));

    expect(() => resolveDownloadPath('linkdir/new.txt')).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath('linkfile')).toThrow(/only be written inside/);
    expect(() => resolveDownloadPath('dangling')).toThrow(/broken symlink/);
    expect(fs.existsSync(path.join(outside, 'new.txt'))).toBe(false);
  });
});

describe('audit log', () => {
  const logFile = () => path.join(tmp, 'audit.log');
  const lines = () => fs.readFileSync(logFile(), 'utf8').trim().split('\n').map(l => JSON.parse(l));

  it('appends one JSON line with ids and subject, never the body', () => {
    auditWrite('teams_send_message', { conversationId: '19:abc', subject: 'Hello', content: 'SECRET BODY', token: 'eyJtoken' });
    auditWrite('teams_create_meeting', { subject: 'Sync', attendees: [{ email: 'a@example.com' }], body: 'SECRET BODY' });

    const raw = fs.readFileSync(logFile(), 'utf8');
    expect(raw).not.toContain('SECRET BODY');
    expect(raw).not.toContain('eyJtoken');
    const [first, second] = lines();
    expect(first).toMatchObject({ tool: 'teams_send_message', conversationId: '19:abc', subject: 'Hello' });
    expect(new Date(first.time).getTime()).not.toBeNaN();
    expect(second).toMatchObject({ tool: 'teams_create_meeting', attendees: [{ email: 'a@example.com' }] });
  });

  it.skipIf(process.platform === 'win32')('keeps the file at mode 0600', () => {
    fs.writeFileSync(logFile(), '', { mode: 0o644 });
    auditWrite('teams_mark_read', { conversationId: 'c', messageId: 'm' });
    expect(fs.statSync(logFile()).mode & 0o777).toBe(0o600);
  });

  it('writes nothing when MSTEAMS_AUDIT_LOG=off', () => {
    process.env.MSTEAMS_AUDIT_LOG = 'off';
    auditWrite('teams_send_message', { conversationId: 'c' });
    expect(fs.existsSync(logFile())).toBe(false);
  });

  it('logs write tools through the registry, but not read tools', async () => {
    // Stub handlers: the real ones would read the session and call Microsoft
    const handler = vi.fn().mockResolvedValue({ success: true, data: {} });
    const stub = (name: string) => ({ definition: { name }, schema: z.object({ conversationId: z.string(), markRead: z.boolean().optional() }), handler });
    vi.doMock('./tools/message-tools.js', () => ({ messageTools: [stub('teams_get_favorites'), stub('teams_add_favorite')] }));
    vi.doMock('./tools/search-tools.js', () => ({ searchTools: [stub('teams_get_thread')] }));

    try {
      let { invokeTool } = await loadRegistry('all');
      await invokeTool('teams_get_favorites', { conversationId: 'c1' }, {} as never);
      expect(fs.existsSync(logFile())).toBe(false);

      await invokeTool('teams_add_favorite', { conversationId: 'c2' }, {} as never);
      await invokeTool('teams_get_thread', { conversationId: 'c3', markRead: true }, {} as never);
      expect(lines()).toEqual([
        expect.objectContaining({ tool: 'teams_add_favorite', conversationId: 'c2' }),
        expect.objectContaining({ tool: 'teams_get_thread', conversationId: 'c3', markRead: true }),
      ]);

      // Without `organize`, markRead is switched off before the handler runs and nothing is logged
      ({ invokeTool } = await loadRegistry('read'));
      await invokeTool('teams_get_thread', { conversationId: 'c4', markRead: true }, {} as never);
      expect(handler).toHaveBeenLastCalledWith({ conversationId: 'c4', markRead: false }, expect.anything());
      expect(lines()).toHaveLength(2);
    } finally {
      vi.doUnmock('./tools/message-tools.js');
      vi.doUnmock('./tools/search-tools.js');
    }
  });
});

describe('autoReloginEnabled', () => {
  afterEach(() => { delete process.env.MSTEAMS_AUTO_RELOGIN; });

  it('is off unless MSTEAMS_AUTO_RELOGIN=true', () => {
    expect(autoReloginEnabled()).toBe(false);
    process.env.MSTEAMS_AUTO_RELOGIN = '1';
    expect(autoReloginEnabled()).toBe(false);
    process.env.MSTEAMS_AUTO_RELOGIN = ' TRUE ';
    expect(autoReloginEnabled()).toBe(true);
  });
});

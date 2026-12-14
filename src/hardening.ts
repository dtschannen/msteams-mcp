/**
 * Fork hardening: tool allowlist, download folder confinement, write audit log.
 *
 * Kept in one file so upstream merges stay easy. See "Fork changes" in README.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CONFIG_DIR } from './auth/session-store.js';

// ─────────────────────────────────────────────────────────────────────────────
// Tool allowlist (MSTEAMS_TOOLS)
// ─────────────────────────────────────────────────────────────────────────────

export const CATEGORIES = ['read', 'drafts', 'organize', 'send', 'delete', 'calendar-write', 'admin'] as const;
export type ToolCategory = typeof CATEGORIES[number];

/** Categories enabled when MSTEAMS_TOOLS is unset. Teams has no draft tools; `drafts` is accepted for parity with the Outlook fork. */
const DEFAULT_CATEGORIES = 'read,drafts';

/** Every tool belongs to exactly one category. A tool missing here counts as `admin`. */
export const TOOL_CATEGORIES: Record<string, ToolCategory> = {
  // read: nothing changes in Microsoft 365
  teams_login: 'read',
  teams_status: 'read',
  teams_search: 'read',
  teams_search_email: 'read',
  teams_get_thread: 'read',
  teams_find_channel: 'read',
  teams_get_me: 'read',
  teams_search_people: 'read',
  teams_get_frequent_contacts: 'read',
  teams_get_presence: 'read',
  teams_get_favorites: 'read',
  teams_get_chat: 'read',
  teams_get_unread: 'read',
  teams_get_activity: 'read',
  teams_search_emoji: 'read',
  teams_get_saved_messages: 'read',
  teams_get_followed_threads: 'read',
  teams_get_message: 'read',
  teams_list_chats: 'read',
  teams_list_teams: 'read',
  teams_get_chat_members: 'read',
  teams_get_tags: 'read',
  teams_get_meetings: 'read',
  teams_get_meeting: 'read',
  teams_get_schedule: 'read',
  teams_find_meeting_times: 'read',
  teams_get_transcript: 'read',
  teams_get_recording: 'read',
  teams_get_shared_files: 'read',
  teams_list_files: 'read',
  teams_download_file: 'read',
  teams_download_shared_file: 'read',
  teams_list_task_lists: 'read',
  teams_list_tasks: 'read',

  // organize: changes only the user's own view or own items
  teams_add_favorite: 'organize',
  teams_remove_favorite: 'organize',
  teams_save_message: 'organize',
  teams_unsave_message: 'organize',
  teams_mark_read: 'organize',
  teams_mark_unread: 'organize',
  teams_mute_chat: 'organize',
  teams_unmute_chat: 'organize',
  teams_create_task: 'organize',
  teams_complete_task: 'organize',

  // send: content leaves the machine or becomes visible to other people
  teams_send_message: 'send',
  teams_forward_message: 'send',
  teams_edit_message: 'send',
  teams_add_reaction: 'send',
  teams_remove_reaction: 'send',
  teams_pin_message: 'send',
  teams_unpin_message: 'send',
  teams_upload_file: 'send',
  teams_send_file: 'send',
  teams_send_files: 'send',

  // delete
  teams_delete_message: 'delete',
  teams_delete_channel: 'delete',

  // calendar-write
  teams_create_meeting: 'calendar-write',
  teams_update_meeting: 'calendar-write',
  teams_cancel_meeting: 'calendar-write',
  teams_respond_to_meeting: 'calendar-write',

  // admin: membership and structure
  teams_create_group_chat: 'admin',
  teams_add_member: 'admin',
  teams_remove_member: 'admin',
  teams_leave_chat: 'admin',
  teams_rename_chat: 'admin',
  teams_create_channel: 'admin',
};

/** Category of a tool; unknown tools are `admin` so new upstream tools stay off by default. */
export function categoryOf(toolName: string): ToolCategory {
  return TOOL_CATEGORIES[toolName] ?? 'admin';
}

/** Parses MSTEAMS_TOOLS (comma list of categories, or `all`). Unknown words are ignored. */
export function enabledCategories(setting = process.env.MSTEAMS_TOOLS): Set<ToolCategory> {
  const words = (setting?.trim() || DEFAULT_CATEGORIES).toLowerCase().split(',').map(w => w.trim());
  if (words.includes('all')) return new Set(CATEGORIES);
  return new Set(CATEGORIES.filter(c => words.includes(c)));
}

export function isToolEnabled(toolName: string): boolean {
  return enabledCategories().has(categoryOf(toolName));
}

// ─────────────────────────────────────────────────────────────────────────────
// Download folder (MSTEAMS_DOWNLOAD_DIR)
// ─────────────────────────────────────────────────────────────────────────────

export function getDownloadDir(): string {
  return path.resolve(process.env.MSTEAMS_DOWNLOAD_DIR?.trim() || path.join(os.homedir(), 'Downloads', 'msteams-mcp'));
}

/**
 * Resolves a requested output path inside the download folder.
 * Relative paths are taken relative to the folder.
 *
 * @throws Error if the path ends up outside the folder (`..`, absolute path elsewhere, symlink)
 */
export function resolveDownloadPath(outputPath: string): string {
  const dir = getDownloadDir();
  fs.mkdirSync(dir, { recursive: true });
  const root = fs.realpathSync(dir);
  const target = path.resolve(root, outputPath);

  // Resolve symlinks on the part of the path that already exists. lstat (not exists)
  // so a dangling symlink is found and realpath rejects it.
  let existing = target;
  while (!fs.lstatSync(existing, { throwIfNoEntry: false })) existing = path.dirname(existing);
  let real: string;
  try {
    real = path.join(fs.realpathSync(existing), path.relative(existing, target));
  } catch {
    throw new Error(`Refusing to write through a broken symlink: ${outputPath}`);
  }

  const rel = path.relative(root, real);
  if (rel === '' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`Downloads may only be written inside ${root} (set MSTEAMS_DOWNLOAD_DIR to change the folder). Refused: ${outputPath}`);
  }

  fs.mkdirSync(path.dirname(real), { recursive: true });
  return real;
}

// ─────────────────────────────────────────────────────────────────────────────
// Write audit log (MSTEAMS_AUDIT_LOG)
// ─────────────────────────────────────────────────────────────────────────────

/** Only these argument fields are logged: ids, recipients, subjects, file paths. Never message bodies. */
const AUDIT_FIELDS = [
  'conversationId', 'replyToMessageId', 'messageId', 'rootMessageId',
  'sourceConversationId', 'targetConversationId',
  'userId', 'userIds', 'role', 'teamId', 'channelId', 'displayName', 'membershipType',
  'eventId', 'subject', 'attendees', 'startTime', 'endTime', 'response',
  'topic', 'emoji', 'listId', 'taskId', 'title', 'completed',
  'localPath', 'localPaths', 'folder', 'markRead',
];

/** Path of the audit log, or null when disabled with MSTEAMS_AUDIT_LOG=off. */
export function getAuditLogPath(): string | null {
  const setting = process.env.MSTEAMS_AUDIT_LOG?.trim();
  if (setting?.toLowerCase() === 'off') return null;
  return setting ? path.resolve(setting) : path.join(CONFIG_DIR, 'audit.log');
}

/**
 * Appends one JSON line for a write tool call. Called before the tool runs,
 * and throws if the line cannot be written, so no write goes unlogged.
 */
export function auditWrite(tool: string, args: unknown): void {
  const file = getAuditLogPath();
  if (!file) return;

  const input = (args ?? {}) as Record<string, unknown>;
  const entry: Record<string, unknown> = { time: new Date().toISOString(), tool };
  for (const field of AUDIT_FIELDS) {
    if (input[field] !== undefined) entry[field] = input[field];
  }

  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.appendFileSync(file, JSON.stringify(entry) + '\n', { mode: 0o600 });
  fs.chmodSync(file, 0o600); // mode above only applies when the file is created
}

// ─────────────────────────────────────────────────────────────────────────────
// Automatic browser re-login (MSTEAMS_AUTO_RELOGIN)
// ─────────────────────────────────────────────────────────────────────────────

/** Whether the server may start a headless browser against Microsoft by itself when tokens cannot be refreshed over HTTP. */
export function autoReloginEnabled(): boolean {
  return process.env.MSTEAMS_AUTO_RELOGIN?.trim().toLowerCase() === 'true';
}

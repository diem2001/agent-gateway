import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { atomicWriteFileSync, errnoCode } from "./persistence.js";
import { loadIsolationConfig } from "./sandbox.js";

/**
 * The ownership-loss record (MVP-8166, decisions D5 and D6).
 *
 * When the gateway loses its list of conversation owners (`sessions.json` unreadable, invalid JSON, unexpected
 * content, or missing while conversation folders exist), the folders present at that moment can no longer be proven
 * to belong to anyone. A record of them is written to `<SESSION_PERSIST_PATH>.ownership/` before the bad registry is
 * set aside and before any registry save, so a later save of a fresh registry can never hide the loss. The record
 * lives outside `sessions.json` and does not depend on a `.corrupt-*` copy (there is none for a missing file).
 *
 * The directory holds write-once files: `loss-<lossId>.json` written by the gateway, `confirm-<id>.json` written by the
 * operator tool (`gateway-admin.ts`). Paths are read without following links; a file that cannot be read or validated
 * makes the whole state unreadable, and the orphan sweep then removes nothing.
 */

/** The shape of a conversation folder name (`sandboxDirId`): 12 random bytes in hex. */
const DIR_ID = /^[0-9a-f]{24}$/;
const RECORD_ID = /^[0-9A-Za-z-]{1,64}$/;

export const LOSS_REASONS = ["read_error", "invalid_json", "unexpected_content", "missing_file", "preexisting_set_aside"] as const;
export type LossReason = (typeof LOSS_REASONS)[number];

export interface LossRecord {
  lossId: string;
  reason: LossReason;
  detectedAt: number;
  /** Folder names (24-hex) present when the loss was detected. */
  folders: string[];
}

export interface ConfirmRecord {
  /** Folder names the operator confirmed as ownerless. */
  folders: string[];
  /** The losses this confirmation answers: a confirmation never carries over to a later loss. */
  losses: string[];
  confirmedAt: number;
}

export type OwnershipState =
  | { ok: true; exists: boolean; losses: LossRecord[]; confirms: ConfirmRecord[] }
  | { ok: false; code: string };

export type FolderListing = { ok: true; folders: string[] } | { ok: false; code: string };

/** The record directory next to the registry. */
export function ownershipDirFor(registry: string): string {
  return `${path.resolve(registry)}.ownership`;
}

function lstatOrError(p: string): fs.Stats | string {
  try {
    return fs.lstatSync(p);
  } catch (e) {
    return errnoCode(e) ?? "EIO";
  }
}

/** A real directory (never a link) owned by the gateway user and not group or world writable. */
export function trustedDirectory(stat: fs.Stats | null | string): stat is fs.Stats {
  if (!stat || typeof stat === "string" || !stat.isDirectory()) return false;
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  return (uid === undefined || stat.uid === uid) && (stat.mode & 0o022) === 0;
}

/**
 * The conversation folder names below `<sandboxRoot>/sessions`, read without following links. The root must be the
 * validated, trusted storage root (a real, private, gateway-owned directory whose real path is itself) and `sessions`
 * a trusted directory on the same device. An absent `sessions` (or an absent root) means no folders; a relinked,
 * non-directory, foreign or unlistable one is a listing failure, never "no folders".
 */
export function listConversationFolders(root?: string): FolderListing {
  let sandboxRoot: string;
  try {
    sandboxRoot = root ?? loadIsolationConfig().sandboxRoot;
  } catch {
    return { ok: false, code: "root_invalid" };
  }
  const rootStat = lstatOrError(sandboxRoot);
  if (rootStat === "ENOENT") return { ok: true, folders: [] };
  if (!trustedDirectory(rootStat)) return { ok: false, code: typeof rootStat === "string" ? rootStat : "root_invalid" };
  try {
    if (fs.realpathSync(sandboxRoot) !== path.resolve(sandboxRoot)) return { ok: false, code: "root_invalid" };
  } catch (e) {
    return { ok: false, code: errnoCode(e) ?? "root_invalid" };
  }
  const sessionsDir = path.join(sandboxRoot, "sessions");
  const sessionsStat = lstatOrError(sessionsDir);
  if (sessionsStat === "ENOENT") return { ok: true, folders: [] };
  if (!trustedDirectory(sessionsStat) || sessionsStat.dev !== rootStat.dev) {
    return { ok: false, code: typeof sessionsStat === "string" ? sessionsStat : "sessions_invalid" };
  }
  try {
    return { ok: true, folders: fs.readdirSync(sessionsDir).filter((name) => DIR_ID.test(name)).sort() };
  } catch (e) {
    return { ok: false, code: errnoCode(e) ?? "EIO" };
  }
}

/* ------------------------------------------------------------------ */
/*  Reading                                                             */
/* ------------------------------------------------------------------ */

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isFolderList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === "string" && DIR_ID.test(v)) && new Set(value).size === value.length;
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const own = Object.keys(value).sort();
  const expected = [...keys].sort();
  return own.length === expected.length && own.every((k, i) => k === expected[i]);
}

export function isLossRecord(value: unknown, lossId: string): value is LossRecord {
  return (
    isObject(value) &&
    hasExactKeys(value, ["lossId", "reason", "detectedAt", "folders"]) &&
    value.lossId === lossId &&
    typeof value.reason === "string" &&
    (LOSS_REASONS as readonly string[]).includes(value.reason) &&
    typeof value.detectedAt === "number" &&
    Number.isFinite(value.detectedAt) &&
    isFolderList(value.folders)
  );
}

export function isConfirmRecord(value: unknown): value is ConfirmRecord {
  return (
    isObject(value) &&
    hasExactKeys(value, ["folders", "losses", "confirmedAt"]) &&
    isFolderList(value.folders) &&
    value.folders.length > 0 &&
    Array.isArray(value.losses) &&
    value.losses.length > 0 &&
    value.losses.every((id) => typeof id === "string" && RECORD_ID.test(id)) &&
    typeof value.confirmedAt === "number" &&
    Number.isFinite(value.confirmedAt)
  );
}

/** Reads a regular file owned by the gateway user without following a link. */
function readFileNoFollow(file: string): string {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    if (!stat.isFile() || (uid !== undefined && stat.uid !== uid)) throw Object.assign(new Error("untrusted record"), { code: "EUNTRUSTED" });
    return fs.readFileSync(fd, "utf8");
  } finally {
    fs.closeSync(fd);
  }
}

const LOSS_FILE = /^loss-([0-9A-Za-z-]{1,64})\.json$/;
const CONFIRM_FILE = /^confirm-([0-9A-Za-z-]{1,64})\.json$/;

/**
 * Every loss and confirmation record of the registry. An absent directory is an empty state (`exists: false`); a
 * directory that is not trusted, cannot be listed, or holds a record file that cannot be read or validated is
 * `ok: false` (the sweep then removes nothing). A temp file a killed write left behind is not a record.
 */
export function readOwnershipState(registry: string): OwnershipState {
  const dir = ownershipDirFor(registry);
  const stat = lstatOrError(dir);
  if (stat === "ENOENT") return { ok: true, exists: false, losses: [], confirms: [] };
  if (!trustedDirectory(stat)) return { ok: false, code: "record_unreadable" };
  let names: string[];
  try {
    names = fs.readdirSync(dir).sort();
  } catch {
    return { ok: false, code: "record_unreadable" };
  }
  const losses: LossRecord[] = [];
  const confirms: ConfirmRecord[] = [];
  for (const name of names) {
    if (name.includes(".tmp-")) continue;
    const loss = LOSS_FILE.exec(name);
    const confirm = CONFIRM_FILE.exec(name);
    if (!loss && !confirm) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileNoFollow(path.join(dir, name)));
    } catch {
      return { ok: false, code: "record_unreadable" };
    }
    if (loss) {
      if (!isLossRecord(parsed, loss[1])) return { ok: false, code: "record_unreadable" };
      losses.push(parsed);
    } else {
      if (!isConfirmRecord(parsed)) return { ok: false, code: "record_unreadable" };
      confirms.push(parsed);
    }
  }
  losses.sort((a, b) => a.detectedAt - b.detectedAt || a.lossId.localeCompare(b.lossId));
  return { ok: true, exists: true, losses, confirms };
}

/* ------------------------------------------------------------------ */
/*  Writing                                                             */
/* ------------------------------------------------------------------ */

const DIR_FSYNC_UNSUPPORTED = new Set(["EISDIR", "EINVAL", "EPERM"]);

function fsyncDir(dir: string): void {
  try {
    const fd = fs.openSync(dir, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) {
    if (!DIR_FSYNC_UNSUPPORTED.has(errnoCode(e) ?? "")) throw e;
  }
}

/** Creates the record directory (0700, parent fsynced) when absent; throws unless it is a trusted directory. */
export function ensureOwnershipDir(registry: string): string {
  const dir = ownershipDirFor(registry);
  if (lstatOrError(dir) === "ENOENT") {
    fs.mkdirSync(dir, { mode: 0o700 });
    fsyncDir(path.dirname(dir));
  }
  if (!trustedDirectory(lstatOrError(dir))) throw Object.assign(new Error("untrusted record directory"), { code: "EUNTRUSTED" });
  return dir;
}

function recordId(now: number): string {
  return `${new Date(now).toISOString().replace(/[-:.]/g, "")}-${randomBytes(6).toString("hex")}`;
}

/** Test seam (no effect by default): replaces the atomic write of a record file, to inject a storage fault. */
export const ownershipSeams: { write?: (file: string, content: string) => void } = {};

/**
 * Writes one write-once record file atomically (temp file, fsync, rename, directory fsync) under a new random name.
 * Throws on any failure; nothing is half-written.
 */
function writeRecord(registry: string, prefix: "loss" | "confirm", id: string, record: unknown): void {
  const dir = ensureOwnershipDir(registry);
  (ownershipSeams.write ?? atomicWriteFileSync)(path.join(dir, `${prefix}-${id}.json`), `${JSON.stringify(record, null, 2)}\n`);
}

export function writeLossRecord(registry: string, reason: LossReason, detectedAt: number, folders: string[]): LossRecord {
  const record: LossRecord = { lossId: recordId(detectedAt), reason, detectedAt, folders: [...folders].sort() };
  writeRecord(registry, "loss", record.lossId, record);
  return record;
}

export function writeConfirmRecord(registry: string, folders: string[], losses: string[], confirmedAt: number): ConfirmRecord {
  const record: ConfirmRecord = { folders: [...folders].sort(), losses: [...losses].sort(), confirmedAt };
  writeRecord(registry, "confirm", recordId(confirmedAt), record);
  return record;
}

/** True when a `.corrupt-*` copy of the registry exists: a loss under the code before MVP-8166. */
export function hasPreservedCopy(registry: string): boolean {
  const resolved = path.resolve(registry);
  const prefix = `${path.basename(resolved)}.corrupt-`;
  try {
    return fs.readdirSync(path.dirname(resolved)).some((name) => name.startsWith(prefix));
  } catch {
    return false;
  }
}

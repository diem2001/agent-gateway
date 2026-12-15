import fs from "node:fs";
import path from "node:path";
import { atomicWriteFileSync, errnoCode } from "./persistence.js";
import { mountBelow, removeEntryWithSystemTools, type ErasureResult } from "./session-erasure.js";

/**
 * The old shared store (MVP-8166, decisions D1, D3 and D4): the transcripts, task notes and plan notes that the
 * runtime wrote below the gateway's workspace before the conversation isolation update (MVP-7678). No run after that
 * update reads or writes them. The operator removes them in one authorized step (`gateway-admin legacy-store cleanup
 * --confirm`), verified by a listing before and after; only a verified complete cleanup, recorded durably in
 * `<SESSION_PERSIST_PATH>.legacy-store.json`, lets a DELETE of an old chat answer 200.
 *
 * The three locations, all below `WORKSPACE_ROOT`:
 * - transcripts: `projects/-home-node` (fixed name: the old runtime ran with cwd `/home/node`); only regular `*.jsonl`
 *   files and UUID-named session folders are artifacts, any other entry is `unexpected_entry` and is never removed;
 * - todos: `todos`, every entry;
 * - plans: `plans`, every entry.
 * Nothing else is touched (other `projects/*`, `memory`, `skills`, the state files, credentials, the sandbox root).
 * Output carries counts and codes only, never file names or content.
 */

export const ARTIFACT_TYPES = ["transcripts", "todos", "plans"] as const;
export type ArtifactType = (typeof ARTIFACT_TYPES)[number];

export const TRANSCRIPTS_DIR = path.join("projects", "-home-node");

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function locationOf(workspaceRoot: string, type: ArtifactType): string {
  const relative = type === "transcripts" ? TRANSCRIPTS_DIR : type;
  return path.join(path.resolve(workspaceRoot), relative);
}

export interface TypeListing {
  type: ArtifactType;
  location: string;
  /** Artifacts found (absent location: 0). */
  artifacts: string[];
  /** Entries of the transcripts location that are neither `*.jsonl` files nor UUID folders. */
  unexpected: number;
  /** A location that could not be listed or is not a trusted directory: its code. */
  error?: string;
}

/** Test seams (no effect by default): the listing of one location and the removal of one artifact. */
export const legacyStoreSeams: {
  list?: (location: string, type: ArtifactType) => string[];
  remove?: (entry: string, type: ArtifactType) => Promise<ErasureResult>;
} = {};

function lstatOrError(p: string): fs.Stats | string {
  try {
    return fs.lstatSync(p);
  } catch (e) {
    return errnoCode(e) ?? "EIO";
  }
}

function ownedPrivate(stat: fs.Stats): boolean {
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  return (uid === undefined || stat.uid === uid) && (stat.mode & 0o022) === 0;
}

/**
 * The location and its parents up to the workspace root must be real directories (no link anywhere in the path),
 * owned by the gateway user and not group or world writable. Returns null when trusted, else a code. An absent
 * location is handled by the caller.
 */
function untrustedLocation(workspaceRoot: string, location: string, stat: fs.Stats): string | null {
  if (stat.isSymbolicLink() || !stat.isDirectory()) return "unexpected_type";
  try {
    if (fs.realpathSync(location) !== location) return "untrusted_location";
  } catch (e) {
    return errnoCode(e) ?? "untrusted_location";
  }
  const root = path.resolve(workspaceRoot);
  for (let dir = location; ; dir = path.dirname(dir)) {
    const s = lstatOrError(dir);
    if (typeof s === "string" || !s.isDirectory() || !ownedPrivate(s)) return "untrusted_location";
    if (dir === root || dir === path.dirname(dir)) break;
  }
  return null;
}

/** Lists one location without following links and without reading any file. */
export function listLocation(workspaceRoot: string, type: ArtifactType): TypeListing {
  const location = locationOf(workspaceRoot, type);
  const listing: TypeListing = { type, location, artifacts: [], unexpected: 0 };
  const stat = lstatOrError(location);
  if (stat === "ENOENT") return listing;
  if (typeof stat === "string") return { ...listing, error: stat };
  const untrusted = untrustedLocation(workspaceRoot, location, stat);
  if (untrusted) return { ...listing, error: untrusted };
  let names: string[];
  try {
    names = (legacyStoreSeams.list ?? ((dir: string) => fs.readdirSync(dir)))(location, type).sort();
  } catch (e) {
    return { ...listing, error: errnoCode(e) ?? "EIO" };
  }
  for (const name of names) {
    const entry = path.join(location, name);
    if (type !== "transcripts") {
      listing.artifacts.push(entry);
      continue;
    }
    const s = lstatOrError(entry);
    const isTranscript = typeof s !== "string" && s.isFile() && name.endsWith(".jsonl");
    const isSessionFolder = typeof s !== "string" && s.isDirectory() && UUID.test(name);
    if (isTranscript || isSessionFolder) listing.artifacts.push(entry);
    else listing.unexpected++;
  }
  return listing;
}

export function listLegacyStore(workspaceRoot: string): TypeListing[] {
  return ARTIFACT_TYPES.map((type) => listLocation(workspaceRoot, type));
}

/** Removes one artifact: a real entry owned by the gateway user on the location's device, never across a mount. */
async function removeArtifact(entry: string, type: ArtifactType, locationDev: number): Promise<ErasureResult> {
  if (legacyStoreSeams.remove) return legacyStoreSeams.remove(entry, type);
  const stat = lstatOrError(entry);
  if (stat === "ENOENT") return { ok: true };
  if (typeof stat === "string") return { ok: false, code: "rm_failed" };
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (stat.isSymbolicLink() || (uid !== undefined && stat.uid !== uid)) return { ok: false, code: "unexpected_type" };
  if (stat.dev !== locationDev || (stat.isDirectory() && mountBelow(entry))) return { ok: false, code: "mount_boundary" };
  return removeEntryWithSystemTools(entry);
}

/* ------------------------------------------------------------------ */
/*  The durable cleanup state (D4)                                       */
/* ------------------------------------------------------------------ */

export type CleanupState = "complete" | "incomplete" | "absent" | "unreadable";

export function stateFileFor(registry: string): string {
  return `${path.resolve(registry)}.legacy-store.json`;
}

/** Test seam (no effect by default): replaces the atomic write of the state file. */
export const legacyStateSeams: { write?: (file: string, content: string) => void } = {};

/**
 * The recorded cleanup state, read without following a link: a regular file owned by the gateway user holding exactly
 * `{state, verifiedAt}`. Absent, unreadable or invalid is never `complete`.
 */
export function readCleanupState(registry: string): CleanupState {
  let raw: string;
  try {
    const fd = fs.openSync(stateFileFor(registry), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      const stat = fs.fstatSync(fd);
      const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
      if (!stat.isFile() || (uid !== undefined && stat.uid !== uid)) return "unreadable";
      raw = fs.readFileSync(fd, "utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) {
    return errnoCode(e) === "ENOENT" ? "absent" : "unreadable";
  }
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return "unreadable";
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) return "unreadable";
  const record = data as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (keys.length !== 2 || keys[0] !== "state" || keys[1] !== "verifiedAt") return "unreadable";
  if (typeof record.verifiedAt !== "number" || !Number.isFinite(record.verifiedAt)) return "unreadable";
  if (record.state !== "complete" && record.state !== "incomplete") return "unreadable";
  return record.state;
}

function writeCleanupState(registry: string, state: "complete" | "incomplete"): string | null {
  try {
    (legacyStateSeams.write ?? atomicWriteFileSync)(stateFileFor(registry), `${JSON.stringify({ state, verifiedAt: Date.now() })}\n`);
    return null;
  } catch (e) {
    return errnoCode(e) ?? "EIO";
  }
}

/* ------------------------------------------------------------------ */
/*  The cleanup                                                         */
/* ------------------------------------------------------------------ */

export interface CleanupFailure {
  type: ArtifactType | "state";
  code: string;
}

export interface CleanupResult {
  before: TypeListing[];
  after: TypeListing[];
  result: "complete" | "incomplete";
  failures: CleanupFailure[];
}

/**
 * Removes every artifact of the three locations and verifies with a second listing. Complete only when the second
 * listing shows no artifact and no unexpected entry in any location, every location could be listed, and the
 * `complete` state is on disk. Otherwise `incomplete`, with one failure per type (the first code), and the state file
 * says `incomplete` (when it can be written).
 */
export async function cleanupLegacyStore(workspaceRoot: string, registry: string): Promise<CleanupResult> {
  const before = listLegacyStore(workspaceRoot);
  const failureByType = new Map<ArtifactType | "state", string>();
  const fail = (type: ArtifactType | "state", code: string): void => {
    if (!failureByType.has(type)) failureByType.set(type, code);
  };

  for (const listing of before) {
    if (listing.error) {
      fail(listing.type, listing.error);
      continue;
    }
    if (listing.artifacts.length === 0) continue;
    const dev = (fs.lstatSync(listing.location) as fs.Stats).dev;
    for (const entry of listing.artifacts) {
      let outcome: ErasureResult;
      try {
        outcome = await removeArtifact(entry, listing.type, dev);
      } catch {
        outcome = { ok: false, code: "rm_failed" };
      }
      if (!outcome.ok) fail(listing.type, outcome.code);
    }
  }

  const after = listLegacyStore(workspaceRoot);
  for (const listing of after) {
    if (listing.error) fail(listing.type, listing.error);
    else if (listing.unexpected > 0) fail(listing.type, "unexpected_entry");
    else if (listing.artifacts.length > 0) fail(listing.type, "remaining");
  }

  const result = failureByType.size === 0 ? "complete" : "incomplete";
  if (writeCleanupState(registry, result) !== null) fail("state", "state_unsaved");
  const failures = [...failureByType].map(([type, code]) => ({ type, code }));
  return { before, after, result: failures.length === 0 ? "complete" : "incomplete", failures };
}

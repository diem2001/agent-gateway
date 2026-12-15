import { randomBytes, randomUUID } from "node:crypto";
import { log, logAlways } from "./logging.js";
import {
  type LossReason,
  type LossRecord,
  ensureOwnershipDir,
  hasPreservedCopy,
  listConversationFolders,
  readOwnershipState,
  writeLossRecord,
} from "./ownership-loss.js";
import { createPersistentStore, type LoadResult } from "./persistence.js";

/* ------------------------------------------------------------------ */
/*  Types                                                               */
/* ------------------------------------------------------------------ */

/**
 * The caller of a request: the API-key label and the `user_id` of the request (null when it had none). The label
 * decides which conversations the caller can reach (DEC-ISO-007, MVP-8044); the `user_id` is recorded on a new
 * conversation as informational metadata and never read for an admission decision.
 */
export interface SessionOwner {
  label: string;
  userId: string | null;
}

export interface Session {
  sessionId: string;
  sdkSessionId?: string;  // Set after first successful SDK response
  systemPrompt: string;
  model: string;
  lastUsed: number;
  /**
   * Who created the conversation (MVP-7678): the API-key label it belongs to and the creator's `user_id`
   * (informational only, may be absent in a stored file). Any writer of the label can continue it. Entries from
   * before the isolation update have no owner and are refused on resume.
   */
  owner?: SessionOwner;
  /** Random name of the conversation's sandbox home below the storage root. Entries without one are legacy. */
  sandboxDirId?: string;
  /**
   * Set (MVP-7402) when the conversation was deleted or expired but its folder is not confirmed gone yet: the entry
   * is then a tombstone that keeps the folder reference, blocks every query and is erased by the gateway itself.
   */
  erasePendingSince?: number;
  /**
   * The session cost the runtime last reported, with the SDK session it belongs to. A resumed runtime restores its cost
   * state from the conversation, so its `total_cost_usd` is the running total of the whole SDK session, not one turn.
   */
  sdkCost?: { sdkSessionId: string; totalUsd: number };
}

/** What stays of an erased conversation: when it happened, nothing else (no folder name, no content). */
export interface ErasedMarker {
  erasedAt: number;
}

/** The shape of a `sandboxDirId`: 12 random bytes in hex. */
export const SANDBOX_DIR_ID = /^[0-9a-f]{24}$/;

export interface SessionSettings {
  sessionIdleTimeoutMs: number;
}

interface PersistedData {
  /** Ownerless legacy entries (from before the isolation update), keyed by the raw client id. */
  sessions: Record<string, Session>;
  /**
   * Conversations per API-key label (MVP-7679): `sessionsByLabel[<label>][<client id>]`. A separate additive map, so
   * a client id can never collide with a legacy raw id, and one label's ids are invisible to another.
   */
  sessionsByLabel?: Record<string, Record<string, Session>>;
  /** Erased conversations per label and client id (MVP-7402): answers the owning label's late DELETE with 200. */
  erasedByLabel?: Record<string, Record<string, ErasedMarker>>;
  /**
   * Erased legacy entries by raw client id (MVP-8166): written when a DELETE removed a legacy entry after the old
   * shared store was verifiably cleaned up; answers a repeated DELETE with 200 for every label.
   */
  erasedLegacy?: Record<string, ErasedMarker>;
  /** Written by versions before MVP-7402 R1 only: ignored at load (the idle timeout comes from the environment) and never written. */
  settings?: unknown;
}

/* ------------------------------------------------------------------ */
/*  State                                                               */
/* ------------------------------------------------------------------ */

/** Ownerless legacy entries by raw client id: refused for every caller, listed and deletable as before. */
const sessions = new Map<string, Session>();
/** Conversations per API-key label. Every entry has an owner and a sandbox home. */
const sessionsByLabel = new Map<string, Map<string, Session>>();
/** Erased markers per label (MVP-7402). Maps, never plain objects: a client id is caller-controlled (`__proto__`). */
const erasedByLabel = new Map<string, Map<string, ErasedMarker>>();
/** Erased legacy entries (MVP-8166). A Map: the raw client id is caller-controlled. */
const erasedLegacy = new Map<string, ErasedMarker>();

/** A conversation id for a log line: bounded to 128 characters and JSON-escaped, so it can never forge a line (MVP-7402). */
export function logId(id: string): string {
  return JSON.stringify(id.slice(0, 128));
}

function labelMap(label: string, create: boolean): Map<string, Session> | undefined {
  let map = sessionsByLabel.get(label);
  if (!map && create) {
    map = new Map();
    sessionsByLabel.set(label, map);
  }
  return map;
}

function markerMap(label: string, create: boolean): Map<string, ErasedMarker> | undefined {
  let map = erasedByLabel.get(label);
  if (!map && create) {
    map = new Map();
    erasedByLabel.set(label, map);
  }
  return map;
}

function labelEntry(label: string, clientId: string): Session | undefined {
  return sessionsByLabel.get(label)?.get(clientId);
}

function allSessions(): Session[] {
  return [...sessions.values(), ...[...sessionsByLabel.values()].flatMap((map) => [...map.values()])];
}

/** An entry that is not an erasure-pending tombstone. */
const live = (session: Session): boolean => session.erasePendingSince === undefined;

/** An invalid `SESSION_IDLE_TIMEOUT_MS`: startup stops with one fixed line, like the other configuration keys. */
export class IdleTimeoutConfigError extends Error {
  readonly key = "SESSION_IDLE_TIMEOUT_MS";

  constructor() {
    super("invalid value for SESSION_IDLE_TIMEOUT_MS");
  }

  get logLine(): string {
    return `FATAL config key=${this.key} reason=must be a whole number of milliseconds (0 = disabled)`;
  }
}

/** The idle timeout: unset or empty = 0 (disabled); anything but a whole number of milliseconds is an error (MVP-7402). */
export function loadIdleTimeoutMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.SESSION_IDLE_TIMEOUT_MS;
  if (raw === undefined || raw.trim() === "") return 0;
  if (!/^[0-9]+$/.test(raw.trim())) throw new IdleTimeoutConfigError();
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value)) throw new IdleTimeoutConfigError();
  return value;
}

/**
 * Read once, at start, from the environment only: no route, persisted value or seam changes it afterwards. An invalid
 * value leaves 0 here and is raised by `checkIdleTimeoutConfig`, which the server calls in its configuration block.
 */
let sessionIdleTimeoutMs = 0;
let idleTimeoutConfigError: IdleTimeoutConfigError | undefined;
try {
  sessionIdleTimeoutMs = loadIdleTimeoutMs();
} catch (e) {
  if (!(e instanceof IdleTimeoutConfigError)) throw e;
  idleTimeoutConfigError = e;
}

/** Throws the error of an invalid `SESSION_IDLE_TIMEOUT_MS`; otherwise logs and returns the effective value. */
export function checkIdleTimeoutConfig(): number {
  if (idleTimeoutConfigError) throw idleTimeoutConfigError;
  logAlways("sessions", `sessions.idle_timeout ms=${sessionIdleTimeoutMs}`);
  return sessionIdleTimeoutMs;
}

const PERSIST_PATH =
  process.env.SESSION_PERSIST_PATH || "./data/sessions.json";

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Every session must be an object with a numeric `lastUsed`, whatever the idle
 * timeout, because the expiry check and GET /v1/sessions read it. A missing
 * `sessions` or `settings` key and a non-numeric timeout load as before.
 */
export function isPersistedData(data: unknown): boolean {
  if (!isObject(data)) return false;
  const sessionsOk =
    data.sessions === undefined ||
    data.sessions === null ||
    (isObject(data.sessions) &&
      Object.values(data.sessions).every((session) => isObject(session) && typeof session.lastUsed === "number" && hasValidIsolationFields(session)));
  if (!sessionsOk) return false;
  if (!hasValidMarkers(data.erasedByLabel)) return false;
  if (!hasValidLegacyMarkers(data.erasedLegacy)) return false;
  const byLabel = data.sessionsByLabel;
  if (byLabel === undefined || byLabel === null) return true;
  if (!isObject(byLabel)) return false;
  // Every per-label entry must be a complete conversation of that label.
  return Object.entries(byLabel).every(
    ([label, map]) =>
      isObject(map) &&
      Object.values(map).every(
        (session) =>
          isObject(session) &&
          typeof session.lastUsed === "number" &&
          hasValidIsolationFields(session) &&
          isObject(session.owner) &&
          session.owner.label === label &&
          typeof session.sandboxDirId === "string",
      ),
  );
}

/** `erasedLegacy` (MVP-8166): absent, or client ids whose marker holds a finite `erasedAt` and nothing else. */
function hasValidLegacyMarkers(markers: unknown): boolean {
  if (markers === undefined || markers === null) return true;
  if (!isObject(markers)) return false;
  return Object.values(markers).every((marker) => isObject(marker) && Object.keys(marker).length === 1 && typeof marker.erasedAt === "number" && Number.isFinite(marker.erasedAt));
}

/** `erasedByLabel`: absent, or labels (non-empty names) of client ids whose marker holds a finite `erasedAt` and nothing else. */
function hasValidMarkers(markers: unknown): boolean {
  if (markers === undefined || markers === null) return true;
  if (!isObject(markers)) return false;
  return Object.entries(markers).every(
    ([label, map]) =>
      label.length > 0 &&
      isObject(map) &&
      Object.values(map).every((marker) => isObject(marker) && Object.keys(marker).length === 1 && typeof marker.erasedAt === "number" && Number.isFinite(marker.erasedAt)),
  );
}

/**
 * The fields added by the isolation update are optional (older files load), but a present one must be
 * usable: an owner with a label and, when it carries one, a string or null creator user id (the key may be absent:
 * the label decides, MVP-8044), a directory id of the expected shape.
 * An entry that fails this sets the whole file aside like any other unexpected content (MVP-7616).
 */
function hasValidIsolationFields(session: Record<string, unknown>): boolean {
  if (session.owner !== undefined) {
    const owner = session.owner;
    if (!isObject(owner) || typeof owner.label !== "string" || owner.label.length === 0) return false;
    if (owner.userId !== undefined && owner.userId !== null && typeof owner.userId !== "string") return false;
  }
  if (session.sandboxDirId !== undefined && !(typeof session.sandboxDirId === "string" && SANDBOX_DIR_ID.test(session.sandboxDirId))) return false;
  // A tombstone belongs to a conversation with an owner and a folder; a legacy entry never has one (MVP-7402).
  if (session.erasePendingSince !== undefined) {
    if (typeof session.erasePendingSince !== "number" || !Number.isFinite(session.erasePendingSince)) return false;
    if (session.owner === undefined || session.sandboxDirId === undefined) return false;
  }
  return true;
}

const store = createPersistentStore({
  area: "sessions",
  file: PERSIST_PATH,
  snapshot: (): PersistedData => ({
    sessions: Object.fromEntries(sessions),
    sessionsByLabel: Object.fromEntries([...sessionsByLabel].map(([label, map]) => [label, Object.fromEntries(map)])),
    // Additive: absent until the first erasure, so a file that never saw one is written back unchanged.
    ...(erasedByLabel.size > 0 ? { erasedByLabel: Object.fromEntries([...erasedByLabel].map(([label, map]) => [label, Object.fromEntries(map)])) } : {}),
    // Additive (MVP-8166): absent until the first legacy erasure.
    ...(erasedLegacy.size > 0 ? { erasedLegacy: Object.fromEntries(erasedLegacy) } : {}),
  }),
  isValid: isPersistedData,
});

/* ------------------------------------------------------------------ */
/*  Persistence                                                         */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/*  Ownership loss (MVP-8166, decisions D5 and D6)                      */
/* ------------------------------------------------------------------ */

interface PendingLoss {
  reason: LossReason;
  detectedAt: number;
  /** The folders captured at detection; null when the listing itself failed (listed again at the next retry). */
  folders: string[] | null;
  /** The load result, so the bad file is set aside only after the record is on disk. */
  result: LoadResult;
}

/** A detected loss whose record is not on disk yet. While it exists every sessions save is held. */
let pendingLoss: PendingLoss | null = null;

/** The reason of a loss whose record could not be written yet, or null. The orphan sweep removes nothing while set. */
export function pendingOwnershipLoss(): LossReason | null {
  return pendingLoss?.reason ?? null;
}

/**
 * Writes the record of the pending loss with the reason and folders captured at detection; on success the bad file is
 * set aside (D6 order: record, then set-aside, then save). False while it still cannot be written.
 */
function recordPendingLoss(): boolean {
  const loss = pendingLoss;
  if (!loss) return true;
  if (loss.folders === null) {
    const listing = listConversationFolders();
    if (!listing.ok) return false;
    // A loss under the old code covers only what the loaded registry does not reference.
    const referenced = loss.reason === "preexisting_set_aside" ? referencedFolders() : new Set<string>();
    loss.folders = listing.folders.filter((id) => !referenced.has(id));
  }
  let record: LossRecord;
  try {
    record = writeLossRecord(PERSIST_PATH, loss.reason, loss.detectedAt, loss.folders);
  } catch {
    return false;
  }
  pendingLoss = null;
  logAlways("sessions", `sessions.ownership_loss recorded reason=${record.reason} folders=${record.folders.length} loss=${record.lossId}`);
  store.setAsideNow(loss.result);
  return true;
}

/**
 * Retries the record of a pending loss outside a save (the orphan sweep calls this on every sweep). When it succeeds
 * the hold ends and the registry is saved at once. True when no loss is pending afterwards.
 */
export function retryOwnershipLoss(): boolean {
  if (!pendingLoss) return true;
  if (!recordPendingLoss()) return false;
  store.setSaveHold(null);
  store.flush();
  return true;
}

/**
 * The registry gave no usable data (or none at all while folders exist): record the folders present now, then set
 * the bad file aside and save at once. If the listing or the write fails, the bad file stays in place (or stays
 * missing), every save is held and retried, and every later startup detects the same loss again.
 */
function handleLostRegistry(result: LoadResult): void {
  const listing = listConversationFolders();
  // A fresh install: no registry and no folders.
  if (result.outcome === "missing_file" && listing.ok && listing.folders.length === 0) return;
  const reason = result.outcome as LossReason;
  pendingLoss = { reason, detectedAt: Date.now(), folders: listing.ok ? listing.folders : null, result };
  if (listing.ok && recordPendingLoss()) {
    store.flush();
    return;
  }
  store.setSaveHold({ retry: recordPendingLoss });
  const count = listing.ok ? String(listing.folders.length) : "unknown";
  const code = listing.ok ? "record_write_failed" : listing.code;
  logAlways("sessions", `sessions.ownership_loss unrecorded reason=${reason} folders=${count} code=${code} saves=held`);
}

/**
 * First activation (D6): no record directory yet, but a `.corrupt-*` copy shows the registry was lost under the
 * code before MVP-8166. Every folder the loaded registry does not reference is recorded as `preexisting_set_aside`.
 * The directory is created either way, so this runs once.
 */
function handleFirstActivation(): void {
  const state = readOwnershipState(PERSIST_PATH);
  if (!state.ok || state.exists || !hasPreservedCopy(PERSIST_PATH)) return;
  const listing = listConversationFolders();
  const referenced = referencedFolders();
  const unreferenced = listing.ok ? listing.folders.filter((id) => !referenced.has(id)) : null;
  if (unreferenced !== null && unreferenced.length === 0) {
    try {
      ensureOwnershipDir(PERSIST_PATH);
    } catch {
      // Tried again at the next start.
    }
    return;
  }
  pendingLoss = { reason: "preexisting_set_aside", detectedAt: Date.now(), folders: unreferenced, result: { data: undefined, outcome: "ok" } };
  if (unreferenced !== null && recordPendingLoss()) return;
  store.setSaveHold({ retry: recordPendingLoss });
  logAlways("sessions", `sessions.ownership_loss unrecorded reason=preexisting_set_aside folders=${unreferenced?.length ?? "unknown"} code=${listing.ok ? "record_write_failed" : listing.code} saves=held`);
}

/**
 * The folder names a registry file references (for the read-only operator tool, which never loads the registry into
 * this module). The data must have passed `isPersistedData`.
 */
export function folderIdsOfRegistry(data: unknown): Set<string> {
  const parsed = data as PersistedData;
  const entries = [...Object.values(parsed.sessions ?? {}), ...Object.values(parsed.sessionsByLabel ?? {}).flatMap((map) => Object.values(map))];
  return new Set(entries.flatMap((entry) => (typeof entry.sandboxDirId === "string" ? [entry.sandboxDirId] : [])));
}

/** Every folder name an entry references (live entries and tombstones, any label, legacy included). */
export function referencedFolders(): Set<string> {
  return new Set(allSessions().flatMap((entry) => (entry.sandboxDirId ? [entry.sandboxDirId] : [])));
}

/** The registry file (`SESSION_PERSIST_PATH`); the ownership records live next to it. */
export function sessionsRegistryPath(): string {
  return PERSIST_PATH;
}

let registryLoaded = false;

/** True once `loadSessions` ran in this process: the orphan sweep never decides on maps that were never loaded. */
export function sessionsRegistryLoaded(): boolean {
  return registryLoaded;
}

export function loadSessions(): void {
  registryLoaded = true;
  pendingLoss = null;
  store.setSaveHold(null);
  const result = store.loadWithOutcome();
  if (result.outcome !== "ok") {
    handleLostRegistry(result);
    return;
  }
  restoreSessions(result.data as PersistedData);
  handleFirstActivation();
}

function restoreSessions(data: PersistedData): void {
  const now = Date.now();

  // A timeout saved by an earlier version is ignored: only the environment sets it. The next save drops the key.
  if (isObject(data.settings) && Object.hasOwn(data.settings, "sessionIdleTimeoutMs")) {
    log("sessions", "sessions.settings.ignored key=sessionIdleTimeoutMs");
  }

  const expired = (session: Session): boolean => sessionIdleTimeoutMs > 0 && now - session.lastUsed >= sessionIdleTimeoutMs;
  // An expired conversation with a folder is not dropped (MVP-7402): it becomes a tombstone that the startup sweep
  // erases. An expired legacy entry is dropped as before; no file is touched.
  const restoreOwned = (label: string, id: string, session: Session): void => {
    if (live(session) && expired(session)) {
      session.erasePendingSince = now;
      tombstonesUnsaved = true;
    }
    labelMap(label, true)!.set(id, session);
  };

  // Restore sessions. An entry with an owner and a home (written by the isolation update)
  // moves into its label's map; an ownerless one stays a legacy entry under its raw id.
  for (const [id, session] of Object.entries(data.sessions || {})) {
    if (session.owner && session.sandboxDirId) restoreOwned(session.owner.label, id, session);
    else if (!expired(session)) sessions.set(id, session);
  }
  // Per-label entries win over a moved entry of the same label and id.
  for (const [label, map] of Object.entries(data.sessionsByLabel || {})) {
    for (const [id, session] of Object.entries(map)) restoreOwned(label, id, session);
  }
  // Markers of conversations that are gone; a restored entry of the same id means the id is in use again.
  for (const [label, map] of Object.entries(data.erasedByLabel || {})) {
    for (const [id, marker] of Object.entries(map)) {
      if (labelEntry(label, id)) continue;
      markerMap(label, true)!.set(id, { erasedAt: marker.erasedAt });
    }
  }
  // Legacy markers (MVP-8166); an id in use again by any label or as a legacy entry is not an erased one.
  for (const [id, marker] of Object.entries(data.erasedLegacy || {})) {
    if (sessions.has(id) || [...sessionsByLabel.values()].some((map) => map.has(id))) continue;
    erasedLegacy.set(id, { erasedAt: marker.erasedAt });
  }

  log("sessions", `Restored ${getSessionCount()} session(s) from disk`);
}

/** Debounced atomic save (src/persistence.ts). */
export function persistSessions(): void {
  store.schedule();
}

/** Save sessions now; false when the save failed or is suppressed. */
export function flushSessions(): boolean {
  return store.flush();
}

/* ------------------------------------------------------------------ */
/*  Session lookup / creation                                           */
/* ------------------------------------------------------------------ */

export interface GetSessionResult {
  sessionId: string;
  isNew: boolean;
  /** The conversation's sandbox home name; absent for a request without a session and for a legacy entry. */
  sandboxDirId?: string;
}

export type Admission = { kind: "new" } | { kind: "resume"; sandboxDirId: string } | { kind: "refused"; reason: "legacy" | "erasing" };

let legacyRefusals = 0;

/**
 * Decides, without changing anything, whether `caller` may use the conversation `clientId`: conversations are
 * keyed by (API-key label, client id), so another label's conversation is not visible and the caller gets a new
 * one; within the label any `user_id`, null or present, resumes (the app decides who may write, DEC-ISO-007); an
 * entry from before the isolation update (no recorded owner or home, raw id) is refused for everyone, because the
 * gateway has no record of who it belongs to. Must run before `getSession`, which updates the entry.
 */
export function admitSession(clientId: string, caller: SessionOwner): Admission {
  const own = labelEntry(caller.label, clientId);
  if (own) {
    if (!own.owner || !own.sandboxDirId) return { kind: "refused", reason: "legacy" };
    // A deleted or expired conversation whose folder is not confirmed gone: nothing may resume or extend it (MVP-7402).
    if (!live(own)) return { kind: "refused", reason: "erasing" };
    return { kind: "resume", sandboxDirId: own.sandboxDirId };
  }
  // Another label's conversation with the same id is invisible here: this caller gets a new conversation of its
  // own. Only an ownerless legacy entry under the raw id is visible (and refused: nobody knows its owner).
  if (sessions.has(clientId)) {
    legacyRefusals++;
    // Counts only: no conversation id, no caller.
    log("audit", `sessions.legacy.refused total=${legacyRefusals}`);
    return { kind: "refused", reason: "legacy" };
  }
  return { kind: "new" };
}

export function getSession(
  sessionId: string,
  systemPrompt: string,
  model: string,
  useSession = true,
  caller?: SessionOwner,
): GetSessionResult {
  if (!useSession) {
    return { sessionId: randomUUID(), isNew: true };
  }

  const existing = caller ? labelEntry(caller.label, sessionId) : sessions.get(sessionId);

  if (existing) {
    existing.lastUsed = Date.now();
    existing.systemPrompt = systemPrompt;
    existing.model = model;
    if (existing.sdkSessionId) {
      persistSessions();
      // SDK has acknowledged this session — safe to resume
      return { sessionId: existing.sdkSessionId, isNew: false, sandboxDirId: existing.sandboxDirId };
    }
    // Session exists but SDK never confirmed it (e.g. first query failed) — start
    // fresh under a NEW SDK session ID: the runtime would append to the failed
    // attempt's transcript if the old ID were reused.
    existing.sessionId = randomUUID();
    persistSessions();
    log("sessions", `Session ${logId(sessionId)} has no confirmed SDK session — starting new query`);
    return { sessionId: existing.sessionId, isNew: true, sandboxDirId: existing.sandboxDirId };
  }

  // Create new session: it records its owner and a random sandbox home name, below its label.
  const claudeSessionId = randomUUID();
  const sandboxDirId = randomBytes(12).toString("hex");
  const entry: Session = {
    sessionId: claudeSessionId,
    systemPrompt,
    model,
    lastUsed: Date.now(),
    ...(caller ? { owner: { label: caller.label, userId: caller.userId }, sandboxDirId } : {}),
  };
  if (caller) {
    labelMap(caller.label, true)!.set(sessionId, entry);
    // The id is in use again: a later DELETE concerns this new conversation, not the erased one.
    markerMap(caller.label, false)?.delete(sessionId);
  } else sessions.set(sessionId, entry);
  erasedLegacy.delete(sessionId);
  persistSessions();

  log("sessions", `Created session ${logId(sessionId)}`);
  return { sessionId: claudeSessionId, isNew: true, sandboxDirId: caller ? sandboxDirId : undefined };
}

/* ------------------------------------------------------------------ */
/*  CRUD                                                                */
/* ------------------------------------------------------------------ */

/**
 * A caller sees its own label's conversations and the ownerless legacy entries (as before the update), by raw id.
 * Another label's conversation is not listed.
 */
export function listSessions(callerLabel?: string): Array<{
  id: string;
  model: string;
  lastUsed: number;
}> {
  const result: Array<{ id: string; model: string; lastUsed: number }> = [];
  const seen = new Set<string>();
  const add = (id: string, session: Session): void => {
    if (seen.has(id)) return;
    seen.add(id);
    result.push({ id, model: session.model, lastUsed: session.lastUsed });
  };
  if (callerLabel === undefined) {
    for (const map of sessionsByLabel.values()) for (const [id, session] of map) if (live(session)) add(id, session);
  } else {
    for (const [id, session] of sessionsByLabel.get(callerLabel) ?? []) if (live(session)) add(id, session);
  }
  for (const [id, session] of sessions) add(id, session);
  return result;
}

export function updateSessionSdkId(clientId: string, sdkSessionId: string, label?: string): void {
  const existing = label !== undefined ? labelEntry(label, clientId) : sessions.get(clientId);
  if (existing && existing.sdkSessionId !== sdkSessionId) {
    existing.sdkSessionId = sdkSessionId;
    persistSessions();
    log("sessions", `Updated SDK sessionId for ${logId(clientId)}: ${sdkSessionId}`);
  }
}

/**
 * The cost of one turn from the session total the runtime reported (`total_cost_usd`). The runtime restores its cost
 * state on resume, so a resumed turn reports the running total of the SDK session; the turn cost is the difference to
 * the total stored for the same SDK session. The full value counts when there is no stored total, the SDK session
 * changed, or the total went down (the runtime started over). Stores the reported total as the new baseline.
 */
export function recordSessionCost(clientId: string, sdkSessionId: string | undefined, reportedTotalUsd: number, label?: string): number {
  const reported = Number.isFinite(reportedTotalUsd) && reportedTotalUsd > 0 ? reportedTotalUsd : 0;
  const existing = label !== undefined ? labelEntry(label, clientId) : sessions.get(clientId);
  if (!existing || !sdkSessionId) return reported;
  const previous = existing.sdkCost?.sdkSessionId === sdkSessionId ? existing.sdkCost.totalUsd : undefined;
  const turnCost = previous !== undefined && reported >= previous ? reported - previous : reported;
  if (previous !== reported) {
    existing.sdkCost = { sdkSessionId, totalUsd: reported };
    persistSessions();
  }
  return turnCost;
}

/** Conversations that can be used or listed: tombstones (erasure pending) are not counted. */
export function getSessionCount(): number {
  return allSessions().filter(live).length;
}

/* ------------------------------------------------------------------ */
/*  Erasure state (MVP-7402; the erase path is session-erasure.ts)      */
/* ------------------------------------------------------------------ */

/** The caller's own conversation of that id, if any: its folder name and whether it is already a tombstone. */
export function ownedConversation(label: string, clientId: string): { sandboxDirId: string; pending: boolean } | undefined {
  const entry = labelEntry(label, clientId);
  if (!entry?.sandboxDirId) return undefined;
  return { sandboxDirId: entry.sandboxDirId, pending: !live(entry) };
}

/** True when the label has an erased marker for that id. */
export function hasErasedMarker(label: string, clientId: string): boolean {
  return markerMap(label, false)?.has(clientId) ?? false;
}

/** True when an ownerless legacy entry (from before the isolation update) exists under that raw id. */
export function hasLegacyEntry(clientId: string): boolean {
  return sessions.has(clientId);
}

/** True when a legacy entry of that raw id was erased after the verified cleanup of the old store (MVP-8166). */
export function hasLegacyMarker(clientId: string): boolean {
  return erasedLegacy.has(clientId);
}

/**
 * Removes a legacy entry and records its marker in one step (MVP-8166). Only called once the old shared store is
 * verifiably gone: the entry has no folder, so nothing else is removed. Saved like every other change.
 */
export function eraseLegacyEntry(clientId: string): boolean {
  if (!sessions.has(clientId)) return false;
  sessions.delete(clientId);
  erasedLegacy.set(clientId, { erasedAt: Date.now() });
  persistSessions();
  return true;
}

/**
 * True while a tombstone exists in memory that no successful save has covered yet. Set wherever a tombstone is set
 * (a delete, idle expiry, load-time expiry); cleared only by the result of the synchronous `store.flush()` of
 * `saveTombstones`. The erase path removes nothing while it is set (MVP-7402): the tombstone is on disk before any
 * removal starts, so a hard kill during the removal is finished by the startup sweep. The sweep's re-save and this
 * guard are the same flag, so they cannot drift apart.
 */
let tombstonesUnsaved = false;

export function tombstonesAreUnsaved(): boolean {
  return tombstonesUnsaved;
}

/** True when saves of the sessions area are suppressed for this process (unreadable file that could not be moved aside). */
export function sessionSavesSuppressed(): boolean {
  return store.isSuppressed();
}

/** Saves now; the flag follows the result of this one synchronous flush. */
export function saveTombstones(): boolean {
  const saved = flushSessions();
  tombstonesUnsaved = !saved;
  return saved;
}

/**
 * Marks the caller's conversation erasure-pending (idempotent), in memory. The erase path saves it before it starts
 * any removal (`tombstonesAreUnsaved` / `saveTombstones`), so a tombstone is on disk before the first byte is removed.
 * False when there is no such conversation.
 */
export function markErasePending(label: string, clientId: string): boolean {
  const entry = labelEntry(label, clientId);
  if (!entry?.sandboxDirId) return false;
  if (live(entry)) {
    entry.erasePendingSince = Date.now();
    tombstonesUnsaved = true;
  }
  return true;
}

/** Saves now, because a caller was told "pending" (a no-op once the tombstone is on disk). */
export function persistTombstonesNow(): void {
  if (tombstonesUnsaved) saveTombstones();
}

/** True when any other entry (of any label, legacy included) references the same folder name. */
export function folderSharedWithOther(label: string, clientId: string, sandboxDirId: string): boolean {
  const self = labelEntry(label, clientId);
  return allSessions().some((entry) => entry !== self && entry.sandboxDirId === sandboxDirId);
}

/**
 * The folder is gone: in one step the entry is removed and the label's marker written, then saved like every other
 * change (debounced, flushed at shutdown). The erasure itself does not depend on the save: a restart that finds the
 * entry still on disk as a tombstone finds its folder absent and completes it. Nothing happens when the entry is gone
 * or no longer names that folder.
 */
export function completeErasure(label: string, clientId: string, sandboxDirId: string): boolean {
  const map = labelMap(label, false);
  const entry = map?.get(clientId);
  if (!map || !entry || entry.sandboxDirId !== sandboxDirId) return false;
  map.delete(clientId);
  markerMap(label, true)!.set(clientId, { erasedAt: Date.now() });
  persistSessions();
  return true;
}

/** Every tombstone, for the sweep. */
export function pendingConversations(): Array<{ label: string; clientId: string; sandboxDirId: string }> {
  const out: Array<{ label: string; clientId: string; sandboxDirId: string }> = [];
  for (const [label, map] of sessionsByLabel) {
    for (const [clientId, entry] of map) if (!live(entry) && entry.sandboxDirId) out.push({ label, clientId, sandboxDirId: entry.sandboxDirId });
  }
  return out;
}

/** The tombstone that names that folder, for the release of its conversation lock. */
export function pendingConversationForDir(sandboxDirId: string): { label: string; clientId: string } | undefined {
  return pendingConversations().find((p) => p.sandboxDirId === sandboxDirId);
}

/** The number of tombstones: the aggregate `erasurePending` of /health (no ids, no labels). */
export function erasurePendingCount(): number {
  return allSessions().filter((entry) => !live(entry)).length;
}

/**
 * Idle expiry: an idle conversation with a folder becomes a tombstone (the caller erases it); an idle legacy entry is
 * dropped without any file being touched, as before. Returns how many entries each rule took.
 */
export function expireIdleSessions(now: number = Date.now()): { marked: number; dropped: number } {
  if (sessionIdleTimeoutMs <= 0) return { marked: 0, dropped: 0 };
  let marked = 0;
  let dropped = 0;
  for (const [id, session] of sessions) {
    if (now - session.lastUsed > sessionIdleTimeoutMs) {
      sessions.delete(id);
      dropped++;
    }
  }
  for (const map of sessionsByLabel.values()) {
    for (const session of map.values()) {
      if (live(session) && now - session.lastUsed > sessionIdleTimeoutMs) {
        session.erasePendingSince = now;
        marked++;
      }
    }
  }
  if (marked + dropped > 0) {
    log("sessions", `Expired ${marked + dropped} idle session(s). Active: ${getSessionCount()}`);
    // The new tombstones are saved by the erase path before it removes anything.
    if (marked > 0) tombstonesUnsaved = true;
    persistSessions();
  }
  return { marked, dropped };
}

/* ------------------------------------------------------------------ */
/*  Settings                                                            */
/* ------------------------------------------------------------------ */

export function getSettings(): SessionSettings {
  return { sessionIdleTimeoutMs };
}

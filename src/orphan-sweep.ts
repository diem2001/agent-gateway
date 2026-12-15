import { log, logAlways } from "./logging.js";
import { type LossRecord, type OwnershipState, listConversationFolders, readOwnershipState } from "./ownership-loss.js";
import { loadIsolationConfig, tryLockConversation } from "./sandbox.js";
import { eraseConversationDir, type ErasureResult } from "./session-erasure.js";
import {
  pendingOwnershipLoss,
  referencedFolders,
  retryOwnershipLoss,
  sessionsRegistryLoaded,
  sessionsRegistryPath,
} from "./sessions.js";

/**
 * The orphan sweep (MVP-8166, decision D7): removes conversation folders (`<AGENT_SANDBOX_ROOT>/sessions/<24-hex>`)
 * that no entry references and that no unconfirmed ownership loss protects.
 *
 * It removes nothing at all while a loss is pending an unwritten record, while the record directory or one of its
 * files cannot be listed, read or validated, or while `sessions` cannot be listed. Otherwise, per folder:
 * - referenced by any entry (live, tombstone, any label) → untouched (an erasure-pending folder is MVP-7402's);
 * - listed in a loss record without a confirmation naming that loss for that folder → untouched and reported with
 *   the reason of its earliest unconfirmed loss; a folder listed in several losses needs a confirmation of each;
 * - otherwise removed through `eraseConversationDir` under the conversation lock, with the reference re-checked under
 *   the lock (a held lock is skipped until the next sweep).
 * Log lines carry ids, reason codes and counts only.
 */

export type GlobalStop = "record_unwritten" | "record_unreadable" | "sessions_unlistable";

export interface OrphanSweepResult {
  stop?: GlobalStop;
  /** The reason of the pending loss for `record_unwritten`. */
  original?: string;
  removed: string[];
  failed: Array<{ dirId: string; code: string }>;
  referenced: number;
  busy: number;
  /** Protected folder ids per reason code. */
  protectedByReason: Map<string, string[]>;
}

/** Test seam (no effect by default): a replacement for the removal of one folder. */
export const orphanSweepSeams: { remove?: (root: string, dirId: string) => Promise<ErasureResult> } = {};

/**
 * The reason a folder is protected, or null when every loss that lists it is confirmed for it (D5). The reason is
 * that of the earliest unconfirmed loss (losses are sorted by detection time).
 */
export function protectionReason(dirId: string, state: Extract<OwnershipState, { ok: true }>): string | null {
  const listing = state.losses.filter((loss) => loss.folders.includes(dirId));
  const unconfirmed = listing.find(
    (loss: LossRecord) => !state.confirms.some((c) => c.folders.includes(dirId) && c.losses.includes(loss.lossId)),
  );
  return unconfirmed ? unconfirmed.reason : null;
}

let lastUnverifiable = "";

function report(result: OrphanSweepResult, startup: boolean): void {
  const unverifiable: string[] = [];
  if (result.stop) {
    unverifiable.push(`sessions.orphan_sweep ownership_unverifiable reason=${result.stop}${result.original ? ` original=${result.original}` : ""} removed=0`);
  } else {
    for (const [reason, folders] of [...result.protectedByReason].sort(([a], [b]) => a.localeCompare(b))) {
      unverifiable.push(`sessions.orphan_sweep ownership_unverifiable reason=${reason} folders=${folders.length}`);
    }
  }
  const signature = unverifiable.join("\n");
  const loud = startup || signature !== lastUnverifiable;
  lastUnverifiable = signature;
  for (const line of unverifiable) (loud ? logAlways : log)("sessions", line);
  if (result.stop) return;
  const protectedCount = [...result.protectedByReason.values()].reduce((n, ids) => n + ids.length, 0);
  log(
    "sessions",
    `sessions.orphan_sweep removed=${result.removed.length} protected=${protectedCount} referenced=${result.referenced} busy=${result.busy} failed=${result.failed.length}`,
  );
}

function stopped(stop: GlobalStop, original?: string): OrphanSweepResult {
  return { stop, original, removed: [], failed: [], referenced: 0, busy: 0, protectedByReason: new Map() };
}

/** Decides and removes; does not log. */
export async function sweepOrphans(): Promise<OrphanSweepResult> {
  // A loss waiting for its record: retry the write first (D6); still pending means nothing may be removed.
  retryOwnershipLoss();
  const pending = pendingOwnershipLoss();
  if (pending) return stopped("record_unwritten", pending);
  const state = readOwnershipState(sessionsRegistryPath());
  if (!state.ok) return stopped("record_unreadable");
  let root: string;
  try {
    root = loadIsolationConfig().sandboxRoot;
  } catch {
    return stopped("sessions_unlistable");
  }
  const listing = listConversationFolders(root);
  if (!listing.ok) return stopped("sessions_unlistable");

  const result: OrphanSweepResult = { removed: [], failed: [], referenced: 0, busy: 0, protectedByReason: new Map() };
  for (const dirId of listing.folders) {
    if (referencedFolders().has(dirId)) {
      result.referenced++;
      continue;
    }
    const reason = protectionReason(dirId, state);
    if (reason) {
      result.protectedByReason.set(reason, [...(result.protectedByReason.get(reason) ?? []), dirId]);
      continue;
    }
    const lock = tryLockConversation(dirId, "eraser");
    if (!lock) {
      result.busy++;
      continue;
    }
    let outcome: ErasureResult;
    try {
      // A conversation may have claimed the folder since the listing.
      if (referencedFolders().has(dirId)) {
        result.referenced++;
        continue;
      }
      outcome = await (orphanSweepSeams.remove ?? eraseConversationDir)(root, dirId);
    } catch {
      outcome = { ok: false, code: "root_invalid" };
    } finally {
      lock.release();
    }
    if (outcome.ok) result.removed.push(dirId);
    else result.failed.push({ dirId, code: outcome.code });
  }
  return result;
}

/**
 * One orphan sweep with its fixed lines. The `ownership_unverifiable` lines print at every log level on the startup
 * sweep and whenever they change, at the normal level otherwise. Never runs before the registry was loaded.
 */
export async function runOrphanSweep(options: { startup?: boolean } = {}): Promise<OrphanSweepResult | undefined> {
  if (!sessionsRegistryLoaded()) return undefined;
  const result = await sweepOrphans();
  for (const dirId of result.removed) logAlways("sessions", `sessions.orphan_sweep.removed dir=${dirId}`);
  for (const { dirId, code } of result.failed) log("sessions", `sessions.orphan_sweep.failed dir=${dirId} code=${code}`);
  report(result, options.startup ?? false);
  return result;
}

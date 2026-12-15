import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  type OwnershipState,
  hasPreservedCopy,
  listConversationFolders,
  readOwnershipState,
  writeConfirmRecord,
} from "./ownership-loss.js";
import { ARTIFACT_TYPES, type TypeListing, cleanupLegacyStore, listLegacyStore, locationOf, readCleanupState } from "./legacy-store.js";
import { errnoCode } from "./persistence.js";
import { protectionReason } from "./orphan-sweep.js";
import { folderIdsOfRegistry, isPersistedData } from "./sessions.js";

/**
 * The operator tool (MVP-8166, decision D2): `node dist/gateway-admin.js <area> <command> …`, run inside the gateway
 * container as the gateway user (`docker compose exec agent-gateway node dist/gateway-admin.js …`).
 *
 * Every command first checks its target (exit 2, `admin.refused reason=<code>`): `SESSION_PERSIST_PATH` must be set,
 * its directory must be the resolved `WORKSPACE_ROOT`, and the registry must be a trusted regular file or absent. On
 * a host shell without the gateway's environment the tool therefore refuses instead of acting on the operator's home.
 *
 * Read-only rule: the tool never loads the registry through `loadSessions`, `PersistentStore.load` or `flush` (those
 * remove temp files and set files aside); it reads the registry with its own no-follow parse and the shared validator.
 * Output lines carry ids, counts and codes only, never file names or content.
 */

export type Out = (line: string) => void;

const DIR_ID = /^[0-9a-f]{24}$/;

/* ------------------------------------------------------------------ */
/*  Target guard                                                        */
/* ------------------------------------------------------------------ */

export interface AdminTarget {
  registry: string;
  workspaceRoot: string;
}

export type TargetResult = { ok: true; target: AdminTarget } | { ok: false; reason: string };

export function resolveTarget(env: NodeJS.ProcessEnv = process.env): TargetResult {
  const raw = env.SESSION_PERSIST_PATH;
  if (!raw || raw.includes("\0")) return { ok: false, reason: "persist_path_unset" };
  const registry = path.resolve(raw);
  const home = env.HOME || os.homedir();
  const workspaceRoot = path.resolve(env.WORKSPACE_ROOT || path.join(home, ".claude"));
  if (path.dirname(registry) !== workspaceRoot) return { ok: false, reason: "persist_path_outside_workspace" };
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(registry);
  } catch (e) {
    if (errnoCode(e) === "ENOENT") return { ok: true, target: { registry, workspaceRoot } };
    return { ok: false, reason: "registry_untrusted" };
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
  if (!stat.isFile() || (uid !== undefined && stat.uid !== uid)) return { ok: false, reason: "registry_untrusted" };
  return { ok: true, target: { registry, workspaceRoot } };
}

/* ------------------------------------------------------------------ */
/*  Read-only registry view                                             */
/* ------------------------------------------------------------------ */

export type RegistryView =
  | { outcome: "ok"; referenced: Set<string> }
  | { outcome: "missing_file" | "read_error" | "invalid_json" | "unexpected_content"; referenced: Set<string> };

/** Parses the registry without following a link and without changing anything on disk. */
export function readRegistry(registry: string): RegistryView {
  let raw: string;
  try {
    const fd = fs.openSync(registry, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    try {
      raw = fs.readFileSync(fd, "utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) {
    return { outcome: errnoCode(e) === "ENOENT" ? "missing_file" : "read_error", referenced: new Set() };
  }
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return { outcome: "invalid_json", referenced: new Set() };
  }
  if (!isPersistedData(data)) return { outcome: "unexpected_content", referenced: new Set() };
  return { outcome: "ok", referenced: folderIdsOfRegistry(data) };
}

/* ------------------------------------------------------------------ */
/*  Ownership view (shared by status and confirm)                       */
/* ------------------------------------------------------------------ */

type OwnershipView =
  | { ok: false; reason: "record_unreadable" | "sessions_unlistable" }
  | { ok: false; reason: "record_unwritten"; original: string }
  | { ok: true; state: Extract<OwnershipState, { ok: true }>; referenced: Set<string>; folders: string[] };

/**
 * What the gateway's sweep would see, re-checked from disk. A registry that is unusable (or missing while folders
 * exist) is still in that state only while the gateway could not write its loss record: it writes the record, sets the
 * file aside and saves at once. Likewise a `.corrupt-*` copy without a record directory is a first-activation loss
 * the gateway has not recorded yet. Both are `record_unwritten`, so the tool cannot disagree with the gateway.
 */
function ownershipView(registry: string): OwnershipView {
  const state = readOwnershipState(registry);
  if (!state.ok) return { ok: false, reason: "record_unreadable" };
  const listing = listConversationFolders();
  if (!listing.ok) return { ok: false, reason: "sessions_unlistable" };
  const view = readRegistry(registry);
  if (view.outcome !== "ok" && !(view.outcome === "missing_file" && listing.folders.length === 0)) {
    return { ok: false, reason: "record_unwritten", original: view.outcome };
  }
  if (view.outcome === "ok" && !state.exists && hasPreservedCopy(registry)) {
    return { ok: false, reason: "record_unwritten", original: "preexisting_set_aside" };
  }
  return { ok: true, state, referenced: view.referenced, folders: listing.folders };
}

/** The unconfirmed losses (ids, detection order) that list the folder. */
function unconfirmedLosses(dirId: string, state: Extract<OwnershipState, { ok: true }>): string[] {
  return state.losses
    .filter((loss) => loss.folders.includes(dirId))
    .filter((loss) => !state.confirms.some((c) => c.folders.includes(dirId) && c.losses.includes(loss.lossId)))
    .map((loss) => loss.lossId);
}

function globalLine(prefix: string, view: Extract<OwnershipView, { ok: false }>): string {
  return `${prefix} reason=${view.reason}${view.reason === "record_unwritten" ? ` original=${view.original}` : ""}`;
}

/* ------------------------------------------------------------------ */
/*  ownership status / confirm-ownerless                                */
/* ------------------------------------------------------------------ */

function ownershipStatus(target: AdminTarget, out: Out): number {
  const view = ownershipView(target.registry);
  if (!view.ok) {
    out(globalLine("ownership.global state=ownership_unverifiable", view));
    return 3;
  }
  const lines: string[] = [];
  for (const dirId of view.folders) {
    if (view.referenced.has(dirId)) continue;
    const reason = protectionReason(dirId, view.state);
    if (!reason) continue;
    lines.push(`ownership_unverifiable dir=${dirId} reason=${reason} loss=${unconfirmedLosses(dirId, view.state)[0]}`);
  }
  out(`ownership.global state=${lines.length === 0 ? "ok" : "ownership_unverifiable"}`);
  for (const line of lines) out(line);
  return lines.length === 0 ? 0 : 3;
}

function shownId(arg: string): string {
  return DIR_ID.test(arg) ? arg : JSON.stringify(arg.slice(0, 64));
}

function confirmOwnerless(target: AdminTarget, args: string[], out: Out): number {
  const confirm = args.includes("--confirm");
  const ids = args.filter((a) => a !== "--confirm");
  if (ids.length === 0 || ids.some((a) => a.startsWith("--"))) {
    out("admin.usage ownership confirm-ownerless [--confirm] <dirId>...");
    return 2;
  }
  const view = ownershipView(target.registry);
  if (!view.ok) {
    out(globalLine("ownership.confirm.refused", view));
    return 3;
  }
  const refusals: string[] = [];
  const accepted: Array<{ dirId: string; losses: string[] }> = [];
  for (const arg of [...new Set(ids)]) {
    if (!DIR_ID.test(arg)) refusals.push(`ownership.confirm.refused dir=${shownId(arg)} reason=invalid_id`);
    else if (view.referenced.has(arg)) refusals.push(`ownership.confirm.refused dir=${arg} reason=referenced`);
    else {
      const losses = unconfirmedLosses(arg, view.state);
      if (losses.length === 0) refusals.push(`ownership.confirm.refused dir=${arg} reason=not_protected`);
      else accepted.push({ dirId: arg, losses });
    }
  }
  // All or nothing: one refused id records nothing.
  if (refusals.length > 0) {
    for (const line of refusals) out(line);
    return 3;
  }
  if (!confirm) {
    for (const { dirId, losses } of accepted) out(`ownership.confirm.preview dir=${dirId} loss=${losses.join(",")}`);
    return 0;
  }
  const allLosses = [...new Set(accepted.flatMap((a) => a.losses))];
  try {
    writeConfirmRecord(target.registry, accepted.map((a) => a.dirId), allLosses, Date.now());
  } catch (e) {
    out(`ownership.confirm.refused reason=record_unwritable code=${errnoCode(e) ?? "EIO"}`);
    return 3;
  }
  for (const { dirId, losses } of accepted) {
    out(`ownership.confirm.recorded dir=${dirId} loss=${losses.join(",")} removal=next_sweep irreversible=true`);
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/*  Entry                                                               */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/*  legacy-store cleanup / status (MVP-8166 D1-D4)                      */
/* ------------------------------------------------------------------ */

function listLines(phase: "before" | "after" | "current", listings: TypeListing[], out: Out): void {
  for (const l of listings) {
    if (l.error) out(`legacy_store.list phase=${phase} type=${l.type} error=${l.error}`);
    else out(`legacy_store.list phase=${phase} type=${l.type} count=${l.artifacts.length}${l.unexpected > 0 ? ` unexpected=${l.unexpected}` : ""}`);
  }
}

async function legacyCleanup(target: AdminTarget, args: string[], out: Out): Promise<number> {
  if (args.some((a) => a !== "--confirm")) {
    out("admin.usage legacy-store cleanup [--confirm]");
    return 2;
  }
  for (const type of ARTIFACT_TYPES) out(`legacy_store.location type=${type} path=${locationOf(target.workspaceRoot, type)}`);
  if (!args.includes("--confirm")) {
    // Dry run: list only, change nothing.
    listLines("before", listLegacyStore(target.workspaceRoot), out);
    return 0;
  }
  const result = await cleanupLegacyStore(target.workspaceRoot, target.registry);
  listLines("before", result.before, out);
  listLines("after", result.after, out);
  if (result.result === "complete") {
    out("legacy_store.cleanup result=complete");
    return 0;
  }
  for (const f of result.failures) out(`legacy_store.cleanup result=incomplete type=${f.type} code=${f.code}`);
  return 3;
}

function legacyStatus(target: AdminTarget, out: Out): number {
  out(`legacy_store.state state=${readCleanupState(target.registry)}`);
  listLines("current", listLegacyStore(target.workspaceRoot), out);
  return 0;
}

export const USAGE = [
  "admin.usage ownership status",
  "admin.usage ownership confirm-ownerless [--confirm] <dirId>...",
  "admin.usage legacy-store cleanup [--confirm]",
  "admin.usage legacy-store status",
];

/** Runs one command; returns the exit code. */
export async function main(argv: string[], out: Out = (line) => console.log(line)): Promise<number> {
  const [area, command, ...rest] = argv;
  const known =
    (area === "ownership" && (command === "status" || command === "confirm-ownerless")) ||
    (area === "legacy-store" && (command === "cleanup" || command === "status"));
  if (!known) return usage(out);
  const target = resolveTarget(process.env);
  if (!target.ok) {
    out(`admin.refused reason=${target.reason}`);
    return 2;
  }
  if (area === "legacy-store") {
    if (command === "status") return rest.length === 0 ? legacyStatus(target.target, out) : usage(out);
    return legacyCleanup(target.target, rest, out);
  }
  if (command === "status") return rest.length === 0 ? ownershipStatus(target.target, out) : usage(out);
  return confirmOwnerless(target.target, rest, out);
}

function usage(out: Out): number {
  for (const line of USAGE) out(line);
  return 2;
}

function isEntryPoint(): boolean {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    () => {
      console.log("admin.failed reason=internal_error");
      process.exit(3);
    },
  );
}

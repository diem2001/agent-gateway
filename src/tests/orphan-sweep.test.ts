/**
 * The orphan sweep and the per-folder ownership reconciliation (MVP-8166 Gate B, decisions D2, D5 and D7): a sweep
 * removes conversation folders that no entry references and that no unconfirmed ownership loss protects; an
 * unreadable or unwritten loss record stops every removal; the operator lists the protected folders and confirms
 * specific ones as ownerless with `gateway-admin.ts`.
 * Fixtures live under `/tmp/mvp8166-*` only and are removed by literal absolute path prefix.
 */
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type SessionsModule = typeof import("../sessions.js");
type ErasureModule = typeof import("../session-erasure.js");

const roots: string[] = [];
const started: ErasureModule[] = [];
let tmp: string;
let root: string;
let workspace: string;
let registry: string;
let logs: string[];
let errors: string[];

const A = { label: "reqlift", userId: "user-1" };
const B = { label: "diemai", userId: null };

beforeEach(() => {
  tmp = fs.mkdtempSync("/tmp/mvp8166-");
  fs.chmodSync(tmp, 0o700);
  roots.push(tmp);
  root = path.join(tmp, "store");
  fs.mkdirSync(path.join(root, "sessions"), { recursive: true, mode: 0o700 });
  fs.chmodSync(root, 0o700);
  fs.chmodSync(path.join(root, "sessions"), 0o700);
  workspace = path.join(tmp, "home", ".claude");
  fs.mkdirSync(workspace, { recursive: true, mode: 0o700 });
  registry = path.join(workspace, "sessions.json");
  process.env.AGENT_SANDBOX_ROOT = root;
  process.env.WORKSPACE_ROOT = workspace;
  process.env.SESSION_PERSIST_PATH = registry;
  process.env.TOOLS_PERSIST_PATH = path.join(workspace, "tools.json");
  process.env.MCP_SERVERS_PERSIST_PATH = path.join(workspace, "mcp-servers.json");
  logs = [];
  errors = [];
  vi.spyOn(console, "log").mockImplementation((...args) => {
    logs.push(args.map(String).join(" "));
  });
  vi.spyOn(console, "error").mockImplementation((...args) => {
    errors.push(args.map(String).join(" "));
  });
  vi.resetModules();
});

afterEach(() => {
  for (const m of started.splice(0)) m.stopErasureSweeper();
  vi.restoreAllMocks();
  for (const key of ["AGENT_SANDBOX_ROOT", "WORKSPACE_ROOT", "SESSION_PERSIST_PATH", "TOOLS_PERSIST_PATH", "MCP_SERVERS_PERSIST_PATH"]) delete process.env[key];
  for (const dir of roots.splice(0)) {
    if (!dir.startsWith("/tmp/mvp8166-")) continue;
    try {
      execFileSync("/usr/bin/chmod", ["-R", "u+rwx", "--", dir], { stdio: "ignore" });
    } catch {
      // Nothing to repair.
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/** A fresh process: modules re-imported, the registry loaded. */
async function start(): Promise<{ sessions: SessionsModule; erasure: ErasureModule }> {
  vi.resetModules();
  const sessions = await import("../sessions.js");
  const erasure = await import("../session-erasure.js");
  started.push(erasure);
  sessions.loadSessions();
  return { sessions, erasure };
}

function folder(dirId: string): string {
  return path.join(root, "sessions", dirId);
}

function makeFolder(dirId: string = randomBytes(12).toString("hex")): string {
  const dir = path.join(folder(dirId), "home", ".claude", "projects", "-work");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "t.jsonl"), `{"type":"user","n":"${dirId}"}\n`);
  fs.mkdirSync(path.join(folder(dirId), "work"), { recursive: true });
  fs.writeFileSync(path.join(folder(dirId), "work", "note.txt"), "work area file\n");
  return dirId;
}

function sha(file: string): string {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

/** Every path below `dir` with its type and the SHA-256 of regular files; links are not followed. */
function snapshot(dir: string): string[] {
  const out: string[] = [];
  const walk = (p: string): void => {
    const st = fs.lstatSync(p);
    const rel = path.relative(dir, p) || ".";
    if (st.isSymbolicLink()) out.push(`${rel} -> ${fs.readlinkSync(p)}`);
    else if (st.isDirectory()) {
      out.push(`${rel}/ ${(st.mode & 0o777).toString(8)}`);
      for (const name of fs.readdirSync(p).sort()) walk(path.join(p, name));
    } else out.push(`${rel} ${(st.mode & 0o777).toString(8)} ${sha(p)}`);
  };
  walk(dir);
  return out;
}

/** A conversation of `caller` whose folder exists, saved to the registry. */
function conversation(sessions: SessionsModule, caller: { label: string; userId: string | null }, id: string): string {
  const created = sessions.getSession(id, "sys", "model", true, caller);
  sessions.updateSessionSdkId(id, `sdk-${randomBytes(4).toString("hex")}`, caller.label);
  makeFolder(created.sandboxDirId!);
  expect(sessions.flushSessions()).toBe(true);
  return created.sandboxDirId!;
}

describe("the startup sweep removes folders that no entry references", () => {
  it("a folder with no entry is removed; folders of live entries of two labels are unchanged", async () => {
    fs.writeFileSync(registry, JSON.stringify({ sessions: {}, sessionsByLabel: {} }));
    const first = await start();
    const ownA = conversation(first.sessions, A, "a-1");
    const ownB = conversation(first.sessions, B, "b-1");
    const orphan = makeFolder();
    const beforeA = snapshot(folder(ownA));
    const beforeB = snapshot(folder(ownB));

    const second = await start();
    await second.erasure.startErasureSweeper({ retryMs: 600_000 });

    expect(fs.existsSync(folder(orphan))).toBe(false);
    expect(snapshot(folder(ownA))).toEqual(beforeA);
    expect(snapshot(folder(ownB))).toEqual(beforeB);
  });
});

/* ------------------------------------------------------------------ */
/*  Helpers for the decision rows                                       */
/* ------------------------------------------------------------------ */

async function sweep(startup = true) {
  const m = await import("../orphan-sweep.js");
  return (await m.runOrphanSweep({ startup }))!;
}

async function admin(...argv: string[]): Promise<{ code: number; lines: string[] }> {
  const m = await import("../gateway-admin.js");
  const lines: string[] = [];
  const code = await m.main(argv, (line) => lines.push(line));
  return { code, lines };
}

interface LossFile {
  lossId: string;
  reason: string;
  folders: string[];
}

function lossRecords(): LossFile[] {
  const dir = `${registry}.ownership`;
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((n) => /^loss-.*\.json$/.test(n))
    .map((n) => JSON.parse(fs.readFileSync(path.join(dir, n), "utf8")) as LossFile);
}

const allLines = (): string[] => [...logs, ...errors];
const unverifiableLines = (): string[] => allLines().filter((l) => l.includes("sessions.orphan_sweep ownership_unverifiable"));

type Problem = "read_error" | "invalid_json" | "unexpected_content" | "missing_file";
const PROBLEMS: Array<[string, Problem]> = [
  ["could not be read", "read_error"],
  ["contained invalid JSON", "invalid_json"],
  ["had unexpected content", "unexpected_content"],
  ["were missing (no registry file)", "missing_file"],
];

function breakRegistry(problem: Problem): void {
  if (problem === "read_error") {
    fs.writeFileSync(registry, JSON.stringify({ sessions: {}, sessionsByLabel: {} }));
    fs.chmodSync(registry, 0o000);
  } else if (problem === "invalid_json") fs.writeFileSync(registry, "{ not json");
  else if (problem === "unexpected_content") fs.writeFileSync(registry, JSON.stringify({ sessions: { x: { lastUsed: "yesterday" } } }));
}

function emptyRegistry(): void {
  fs.writeFileSync(registry, JSON.stringify({ sessions: {}, sessionsByLabel: {} }));
}

/* ------------------------------------------------------------------ */
/*  Outline: the sweep removes only folders without any entry           */
/* ------------------------------------------------------------------ */

describe("The orphan sweep removes only folders without any entry (no ownership loss recorded)", () => {
  it("a conversation folder with no entry: removed, with one removed line and the summary line", async () => {
    emptyRegistry();
    await start();
    const orphan = makeFolder();
    const result = await sweep();
    expect(result.removed).toEqual([orphan]);
    expect(fs.existsSync(folder(orphan))).toBe(false);
    expect(errors).toContain(`[sessions] sessions.orphan_sweep.removed dir=${orphan}`);
    expect(logs).toContain("[sessions] sessions.orphan_sweep removed=1 protected=0 referenced=0 busy=0 failed=0");
    expect(unverifiableLines()).toEqual([]);
  });

  it("a conversation folder referenced by a live entry of any label: unchanged", async () => {
    emptyRegistry();
    const { sessions } = await start();
    const ownA = conversation(sessions, A, "same-id");
    const ownB = conversation(sessions, B, "same-id");
    const before = [snapshot(folder(ownA)), snapshot(folder(ownB))];
    const result = await sweep();
    expect(result.removed).toEqual([]);
    expect(result.referenced).toBe(2);
    expect([snapshot(folder(ownA)), snapshot(folder(ownB))]).toEqual(before);
  });

  it("a conversation folder of an erasure-pending entry: left to MVP-7402's retry, unchanged by the sweep", async () => {
    emptyRegistry();
    const { sessions } = await start();
    const dirId = conversation(sessions, A, "pending-1");
    expect(sessions.markErasePending(A.label, "pending-1")).toBe(true);
    expect(sessions.saveTombstones()).toBe(true);
    const before = snapshot(folder(dirId));
    const result = await sweep();
    expect(result.referenced).toBe(1);
    expect(snapshot(folder(dirId))).toEqual(before);
    expect(sessions.erasurePendingCount()).toBe(1);
  });

  it("a conversation folder whose run is in progress (lock held): unchanged and counted busy; removed once released", async () => {
    emptyRegistry();
    await start();
    const sandbox = await import("../sandbox.js");
    const orphan = makeFolder();
    const lock = sandbox.tryLockConversation(orphan)!;
    const before = snapshot(folder(orphan));
    const held = await sweep();
    expect(held.busy).toBe(1);
    expect(snapshot(folder(orphan))).toEqual(before);
    lock.release();
    expect((await sweep(false)).removed).toEqual([orphan]);
  });

  it("a conversation folder holding a link to a file outside it: removed, the link target unchanged", async () => {
    emptyRegistry();
    await start();
    const orphan = makeFolder();
    const target = path.join(tmp, "outside.txt");
    fs.writeFileSync(target, "host file\n");
    fs.chmodSync(target, 0o640);
    fs.symlinkSync(target, path.join(folder(orphan), "work", "to-outside"));
    const before = snapshot(target);
    expect((await sweep()).removed).toEqual([orphan]);
    expect(fs.existsSync(folder(orphan))).toBe(false);
    expect(snapshot(target)).toEqual(before);
  });

  it("names that are not 24-hex below sessions are never touched", async () => {
    emptyRegistry();
    await start();
    fs.mkdirSync(path.join(root, "sessions", "not-a-conversation"));
    fs.mkdirSync(path.join(root, "sessions", "ABCDEF0123456789ABCDEF01"));
    expect((await sweep()).removed).toEqual([]);
    expect(fs.readdirSync(path.join(root, "sessions")).sort()).toEqual(["ABCDEF0123456789ABCDEF01", "not-a-conversation"]);
  });

  it("before the registry was loaded in this process the sweep does nothing", async () => {
    vi.resetModules();
    const m = await import("../orphan-sweep.js");
    const orphan = makeFolder();
    expect(await m.runOrphanSweep({ startup: true })).toBeUndefined();
    expect(fs.existsSync(folder(orphan))).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/*  Outline: nothing is removed when ownership cannot be verified       */
/* ------------------------------------------------------------------ */

describe("The orphan sweep removes nothing when ownership cannot be verified", () => {
  it.each(PROBLEMS)("the ownership records %s at startup: every folder and its contents unchanged, ownership_unverifiable reason=%s", async (_problem, reason) => {
    const folders = [makeFolder(), makeFolder()];
    const before = folders.map((id) => snapshot(folder(id)));
    breakRegistry(reason);
    const { erasure } = await start();
    await erasure.startErasureSweeper({ retryMs: 600_000 });
    expect(folders.map((id) => snapshot(folder(id)))).toEqual(before);
    // Printed at every log level on the startup sweep.
    expect(errors).toContain(`[sessions] sessions.orphan_sweep ownership_unverifiable reason=${reason} folders=2`);
    const status = await admin("ownership", "status");
    expect(status.code).toBe(3);
    expect(status.lines[0]).toBe("ownership.global state=ownership_unverifiable");
    expect(status.lines.slice(1)).toEqual([...folders].sort().map((id) => expect.stringMatching(new RegExp(`^ownership_unverifiable dir=${id} reason=${reason} loss=\\S+$`))));
  });

  it.each(PROBLEMS)("protected after a later save replaces the lost records (%s): restart, sweep, older folders unchanged with reason %s, the new conversation's folder unchanged", async (_problem, reason) => {
    const older = [makeFolder(), makeFolder()];
    const before = older.map((id) => snapshot(folder(id)));
    breakRegistry(reason);
    const first = await start();
    const created = conversation(first.sessions, A, "after-loss");
    const createdBefore = snapshot(folder(created));

    const second = await start();
    await second.erasure.startErasureSweeper({ retryMs: 600_000 });
    expect(older.map((id) => snapshot(folder(id)))).toEqual(before);
    expect(snapshot(folder(created))).toEqual(createdBefore);
    expect(errors).toContain(`[sessions] sessions.orphan_sweep ownership_unverifiable reason=${reason} folders=2`);
  });

  it("protected when the record of folders to protect could not be written at first: storage recovers, a save, a restart", async () => {
    const older = [makeFolder(), makeFolder()];
    const before = older.map((id) => snapshot(folder(id)));
    fs.chmodSync(workspace, 0o500);
    const first = await start();
    const stop = await sweep();
    expect(stop.stop).toBe("record_unwritten");
    expect(errors).toContain("[sessions] sessions.orphan_sweep ownership_unverifiable reason=record_unwritten original=missing_file removed=0");
    expect(older.map((id) => snapshot(folder(id)))).toEqual(before);

    fs.chmodSync(workspace, 0o700);
    first.sessions.getSession("after-loss", "sys", "model", true, A);
    expect(first.sessions.flushSessions()).toBe(true);
    const created = makeFolder(first.sessions.ownedConversation(A.label, "after-loss")!.sandboxDirId);
    const createdBefore = snapshot(folder(created));

    const second = await start();
    errors.length = 0;
    await second.erasure.startErasureSweeper({ retryMs: 600_000 });
    expect(older.map((id) => snapshot(folder(id)))).toEqual(before);
    expect(snapshot(folder(created))).toEqual(createdBefore);
    expect(errors).toContain("[sessions] sessions.orphan_sweep ownership_unverifiable reason=missing_file folders=2");
  });
});

/* ------------------------------------------------------------------ */
/*  Reconciliation                                                      */
/* ------------------------------------------------------------------ */

describe("Per-folder reconciliation", () => {
  it("confirming only A of a loss: A removed, B unchanged and still reported with the original reason, C (unlisted orphan) removed", async () => {
    const a = makeFolder();
    const b = makeFolder();
    await start();
    expect(lossRecords()).toHaveLength(1);
    const lossId = lossRecords()[0].lossId;
    const c = makeFolder();
    const bBefore = snapshot(folder(b));

    const preview = await admin("ownership", "confirm-ownerless", a);
    expect(preview).toEqual({ code: 0, lines: [`ownership.confirm.preview dir=${a} loss=${lossId}`] });
    expect(fs.readdirSync(`${registry}.ownership`).filter((n) => n.startsWith("confirm-"))).toEqual([]);
    const recorded = await admin("ownership", "confirm-ownerless", "--confirm", a);
    expect(recorded).toEqual({ code: 0, lines: [`ownership.confirm.recorded dir=${a} loss=${lossId} removal=next_sweep irreversible=true`] });

    errors.length = 0;
    const result = await sweep(false);
    expect(result.removed.sort()).toEqual([a, c].sort());
    expect(fs.existsSync(folder(a))).toBe(false);
    expect(fs.existsSync(folder(c))).toBe(false);
    expect(snapshot(folder(b))).toEqual(bBefore);
    // The line changed (2 → 1 protected folders), so it prints at every level.
    expect(errors).toContain("[sessions] sessions.orphan_sweep ownership_unverifiable reason=missing_file folders=1");
    const status = await admin("ownership", "status");
    expect(status).toEqual({ code: 3, lines: ["ownership.global state=ownership_unverifiable", `ownership_unverifiable dir=${b} reason=missing_file loss=${lossId}`] });
  });

  it("nothing is removed when the record of protected folders cannot be read: A (confirmed), B and an unlisted orphan unchanged", async () => {
    const a = makeFolder();
    const b = makeFolder();
    await start();
    expect((await admin("ownership", "confirm-ownerless", "--confirm", a)).code).toBe(0);
    const d = makeFolder();
    fs.writeFileSync(path.join(`${registry}.ownership`, "loss-broken.json"), "{ not a record");
    const before = [a, b, d].map((id) => snapshot(folder(id)));
    const result = await sweep();
    expect(result.stop).toBe("record_unreadable");
    expect([a, b, d].map((id) => snapshot(folder(id)))).toEqual(before);
    expect(errors).toContain("[sessions] sessions.orphan_sweep ownership_unverifiable reason=record_unreadable removed=0");
    expect(await admin("ownership", "status")).toEqual({ code: 3, lines: ["ownership.global state=ownership_unverifiable reason=record_unreadable"] });
    expect((await admin("ownership", "confirm-ownerless", b)).lines).toEqual(["ownership.confirm.refused reason=record_unreadable"]);
  });

  it("a confirmation never carries over: a second loss listing the same folder keeps it protected until that loss is confirmed too", async () => {
    const a = makeFolder();
    await start();
    expect((await admin("ownership", "confirm-ownerless", "--confirm", a)).code).toBe(0);
    // Before the next sweep the registry is lost again (missing while folders exist).
    fs.rmSync(registry);
    await start();
    const losses = lossRecords();
    expect(losses).toHaveLength(2);
    const second = losses.find((l) => !fs.readdirSync(`${registry}.ownership`).some((n) => n.startsWith("confirm-") && fs.readFileSync(path.join(`${registry}.ownership`, n), "utf8").includes(l.lossId)))!;
    const aBefore = snapshot(folder(a));
    const result = await sweep();
    expect(result.removed).toEqual([]);
    expect(snapshot(folder(a))).toEqual(aBefore);
    expect((await admin("ownership", "status")).lines).toEqual(["ownership.global state=ownership_unverifiable", `ownership_unverifiable dir=${a} reason=missing_file loss=${second.lossId}`]);
    expect((await admin("ownership", "confirm-ownerless", "--confirm", a)).lines).toEqual([`ownership.confirm.recorded dir=${a} loss=${second.lossId} removal=next_sweep irreversible=true`]);
    expect((await sweep(false)).removed).toEqual([a]);
  });
});

/* ------------------------------------------------------------------ */
/*  The operator tool                                                   */
/* ------------------------------------------------------------------ */

describe("gateway-admin ownership: refusals, exit codes and the read-only rule", () => {
  it("a pending loss on disk (an invalid registry with no record): status shows record_unwritten, confirm refuses, nothing on disk changes", async () => {
    const a = makeFolder();
    fs.writeFileSync(registry, "{ not json");
    fs.writeFileSync(`${registry}.tmp-1-abc`, "a killed save");
    const status = await admin("ownership", "status");
    expect(status).toEqual({ code: 3, lines: ["ownership.global state=ownership_unverifiable reason=record_unwritten original=invalid_json"] });
    expect(await admin("ownership", "confirm-ownerless", "--confirm", a)).toEqual({ code: 3, lines: ["ownership.confirm.refused reason=record_unwritten original=invalid_json"] });
    // Read-only: the bad file and the temp leftover stay, nothing is set aside, no record directory appears.
    expect(fs.readFileSync(registry, "utf8")).toBe("{ not json");
    expect(fs.readdirSync(workspace).sort()).toEqual(["sessions.json", "sessions.json.tmp-1-abc"]);
  });

  it("a missing registry while folders exist, never started: record_unwritten original=missing_file", async () => {
    makeFolder();
    expect(await admin("ownership", "status")).toEqual({ code: 3, lines: ["ownership.global state=ownership_unverifiable reason=record_unwritten original=missing_file"] });
  });

  it("a .corrupt-* copy without a record directory: record_unwritten original=preexisting_set_aside", async () => {
    makeFolder();
    emptyRegistry();
    fs.writeFileSync(`${registry}.corrupt-20261001T000000Z`, "old");
    expect((await admin("ownership", "status")).lines).toEqual(["ownership.global state=ownership_unverifiable reason=record_unwritten original=preexisting_set_aside"]);
  });

  it("nothing protected: status ok, exit 0", async () => {
    emptyRegistry();
    makeFolder();
    expect(await admin("ownership", "status")).toEqual({ code: 0, lines: ["ownership.global state=ok"] });
  });

  it("confirm refusals: invalid id, not protected, referenced; one refusal records nothing", async () => {
    const protectedDir = makeFolder();
    await start();
    const { sessions } = await start();
    const owned = conversation(sessions, A, "live-1");
    const unlisted = makeFolder();
    const result = await admin("ownership", "confirm-ownerless", "--confirm", protectedDir, "../etc", unlisted, owned);
    expect(result).toEqual({
      code: 3,
      lines: [
        'ownership.confirm.refused dir="../etc" reason=invalid_id',
        `ownership.confirm.refused dir=${unlisted} reason=not_protected`,
        `ownership.confirm.refused dir=${owned} reason=referenced`,
      ],
    });
    expect(fs.readdirSync(`${registry}.ownership`).filter((n) => n.startsWith("confirm-"))).toEqual([]);
  });

  it("usage errors exit 2", async () => {
    expect((await admin("ownership", "confirm-ownerless")).code).toBe(2);
    expect((await admin("ownership", "confirm-ownerless", "--force", "x")).lines).toEqual(["admin.usage ownership confirm-ownerless [--confirm] <dirId>..."]);
    expect((await admin("nothing")).code).toBe(2);
  });

  it.each([
    ["SESSION_PERSIST_PATH unset", () => delete process.env.SESSION_PERSIST_PATH, "persist_path_unset"],
    ["a registry outside the workspace root", () => (process.env.SESSION_PERSIST_PATH = path.join(tmp, "sessions.json")), "persist_path_outside_workspace"],
    ["no WORKSPACE_ROOT and a HOME without the gateway's registry", () => delete process.env.WORKSPACE_ROOT, "persist_path_outside_workspace"],
    [
      "a registry that is a link",
      () => {
        const target = path.join(tmp, "elsewhere.json");
        fs.writeFileSync(target, "{}");
        fs.symlinkSync(target, registry);
      },
      "registry_untrusted",
    ],
  ])("the target guard refuses with exit 2 (%s), before reading anything else", async (_name, arrange, reason) => {
    const a = makeFolder();
    arrange();
    expect(await admin("ownership", "status")).toEqual({ code: 2, lines: [`admin.refused reason=${reason}`] });
    expect(await admin("ownership", "confirm-ownerless", "--confirm", a)).toEqual({ code: 2, lines: [`admin.refused reason=${reason}`] });
    expect(fs.existsSync(`${registry}.ownership`)).toBe(false);
  });
});

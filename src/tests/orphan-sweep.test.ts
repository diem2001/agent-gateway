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

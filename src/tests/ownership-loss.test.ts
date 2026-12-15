/**
 * Ownership-loss record and save hold (MVP-8166 Gate A, decisions D5 and D6): when the gateway loses its list of
 * conversation owners (unreadable, invalid JSON, unexpected content, or missing while conversation folders exist), it
 * durably records which folders existed at that moment, before the bad registry is set aside and before any registry
 * save. If that record cannot be written, registry saves are held and the write is retried, so a fresh registry can
 * never hide the loss.
 * Fixtures live under `/tmp/mvp8166-*` only and are removed by literal absolute path prefix.
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type SessionsModule = typeof import("../sessions.js");

const roots: string[] = [];
let tmp: string;
let root: string;
let dataDir: string;
let registry: string;
let logs: string[];
let errors: string[];

const A = { label: "reqlift", userId: "user-1" };

beforeEach(() => {
  tmp = fs.mkdtempSync("/tmp/mvp8166-");
  fs.chmodSync(tmp, 0o700);
  roots.push(tmp);
  root = path.join(tmp, "store");
  fs.mkdirSync(path.join(root, "sessions"), { recursive: true, mode: 0o700 });
  fs.chmodSync(root, 0o700);
  fs.chmodSync(path.join(root, "sessions"), 0o700);
  dataDir = path.join(tmp, "data");
  fs.mkdirSync(dataDir, { mode: 0o700 });
  registry = path.join(dataDir, "sessions.json");
  process.env.AGENT_SANDBOX_ROOT = root;
  process.env.SESSION_PERSIST_PATH = registry;
  process.env.TOOLS_PERSIST_PATH = path.join(dataDir, "tools.json");
  process.env.MCP_SERVERS_PERSIST_PATH = path.join(dataDir, "mcp-servers.json");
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
  vi.restoreAllMocks();
  for (const key of ["AGENT_SANDBOX_ROOT", "SESSION_PERSIST_PATH", "TOOLS_PERSIST_PATH", "MCP_SERVERS_PERSIST_PATH"]) delete process.env[key];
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

/** A fresh module instance, as after a restart, with the registry loaded. */
async function start(): Promise<SessionsModule> {
  vi.resetModules();
  const sessions = await import("../sessions.js");
  sessions.loadSessions();
  return sessions;
}

function newDirId(): string {
  return randomBytes(12).toString("hex");
}

/** A populated conversation folder below the fixture sandbox root. */
function makeFolder(dirId: string = newDirId()): string {
  const dir = path.join(root, "sessions", dirId, "home", ".claude", "projects", "-work");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "t.jsonl"), `{"type":"user","n":"${dirId}"}\n`);
  return dirId;
}

interface LossFile {
  lossId: string;
  reason: string;
  detectedAt: number;
  folders: string[];
}

/** Every loss record on disk, read straight from the files the gateway wrote. */
function lossRecords(): LossFile[] {
  const dir = `${registry}.ownership`;
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((n) => /^loss-.*\.json$/.test(n))
    .sort()
    .map((n) => JSON.parse(fs.readFileSync(path.join(dir, n), "utf8")) as LossFile);
}

function corruptCopies(): string[] {
  return fs.readdirSync(dataDir).filter((n) => n.startsWith("sessions.json.corrupt-"));
}

/** A valid registry naming one owned conversation of label A with that folder. */
function validRegistry(dirId: string): string {
  return JSON.stringify({
    sessions: {},
    sessionsByLabel: { reqlift: { "conv-1": { sessionId: "s", systemPrompt: "p", model: "m", lastUsed: Date.now(), owner: A, sandboxDirId: dirId } } },
  });
}

type Problem = "read_error" | "invalid_json" | "unexpected_content" | "missing_file";

function breakRegistry(problem: Problem): void {
  switch (problem) {
    case "read_error":
      fs.writeFileSync(registry, validRegistry(newDirId()));
      fs.chmodSync(registry, 0o000);
      return;
    case "invalid_json":
      fs.writeFileSync(registry, "{ not json");
      return;
    case "unexpected_content":
      fs.writeFileSync(registry, JSON.stringify({ sessions: { x: { lastUsed: "yesterday" } } }));
      return;
    case "missing_file":
      return;
  }
}

describe("a lost registry is recorded durably and survives a later save and a restart", () => {
  for (const problem of ["read_error", "invalid_json", "unexpected_content", "missing_file"] as const) {
    it(`${problem}: the loss record names the reason and the folders present at the loss, after a normal save and a restart`, async () => {
      const older = [makeFolder(), makeFolder()].sort();
      breakRegistry(problem);

      const first = await start();
      const created = first.getSession("new-conv", "sys", "model", true, A);
      expect(first.flushSessions()).toBe(true);

      await start();
      const records = lossRecords();
      expect(records).toHaveLength(1);
      expect(records[0].reason).toBe(problem);
      expect([...records[0].folders].sort()).toEqual(older);
      expect(records[0].folders).not.toContain(created.sandboxDirId);
      // The registry written after the loss names the new conversation only.
      const saved = JSON.parse(fs.readFileSync(registry, "utf8")) as { sessionsByLabel: Record<string, Record<string, unknown>> };
      expect(Object.keys(saved.sessionsByLabel.reqlift)).toEqual(["new-conv"]);
      if (problem === "missing_file") expect(corruptCopies()).toEqual([]);
      else expect(corruptCopies()).toHaveLength(1);
      // Folders and contents are untouched by the load.
      for (const dirId of older) expect(fs.existsSync(path.join(root, "sessions", dirId, "home", ".claude", "projects", "-work", "t.jsonl"))).toBe(true);
    });
  }

  it("a failed first write of the record: storage recovers, a save is attempted, restart: the record carries missing_file and the original folders", async () => {
    const older = [makeFolder(), makeFolder()].sort();
    // The storage next to the registry cannot be written at startup.
    fs.chmodSync(dataDir, 0o500);

    const first = await start();
    expect(lossRecords()).toEqual([]);
    // Storage recovers; a folder created later is not part of the loss.
    fs.chmodSync(dataDir, 0o700);
    const later = makeFolder();
    first.getSession("new-conv", "sys", "model", true, A);
    expect(first.flushSessions()).toBe(true);

    await start();
    const records = lossRecords();
    expect(records).toHaveLength(1);
    expect(records[0].reason).toBe("missing_file");
    expect([...records[0].folders].sort()).toEqual(older);
    expect(records[0].folders).not.toContain(later);
  });
});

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

describe("when nothing is lost, nothing is recorded", () => {
  it("a fresh install (no registry, no folders) records nothing and saves normally", async () => {
    const first = await start();
    first.getSession("c1", "sys", "model", true, A);
    expect(first.flushSessions()).toBe(true);
    await start();
    expect(lossRecords()).toEqual([]);
    expect(fs.existsSync(`${registry}.ownership`)).toBe(false);
  });

  it("an absent sessions directory below a trusted root counts as no folders", async () => {
    fs.rmdirSync(path.join(root, "sessions"));
    const first = await start();
    expect(first.flushSessions()).toBe(true);
    expect(lossRecords()).toEqual([]);
  });

  it("a readable registry with folders but no .corrupt-* copy records nothing (no first-activation evidence)", async () => {
    const owned = makeFolder();
    makeFolder();
    fs.writeFileSync(registry, validRegistry(owned));
    await start();
    expect(lossRecords()).toEqual([]);
  });
});

describe("first activation after a loss under the old code", () => {
  it("a .corrupt-* sibling: one preexisting_set_aside record covers exactly the folders the registry does not reference", async () => {
    const owned = makeFolder();
    const orphans = [makeFolder(), makeFolder()].sort();
    fs.writeFileSync(registry, validRegistry(owned));
    fs.writeFileSync(`${registry}.corrupt-20261001T000000Z`, "{ old broken file");
    await start();
    const records = lossRecords();
    expect(records).toHaveLength(1);
    expect(records[0].reason).toBe("preexisting_set_aside");
    expect(records[0].folders).toEqual(orphans);
    // It runs once: a second start adds nothing.
    makeFolder();
    await start();
    expect(lossRecords()).toHaveLength(1);
  });

  it("a .corrupt-* sibling but every folder referenced: the directory is created, no record is written", async () => {
    const owned = makeFolder();
    fs.writeFileSync(registry, validRegistry(owned));
    fs.writeFileSync(`${registry}.corrupt-20261001T000000Z`, "{ old broken file");
    await start();
    expect(fs.statSync(`${registry}.ownership`).isDirectory()).toBe(true);
    expect(lossRecords()).toEqual([]);
  });
});

describe("the record files", () => {
  it("live in a private directory next to the registry, with the shape {lossId, reason, detectedAt, folders}; parent and directory are fsynced", async () => {
    const older = makeFolder();
    const opened: Array<[string, unknown]> = [];
    const realOpen = fs.openSync;
    vi.spyOn(fs, "openSync").mockImplementation(((p: fs.PathLike, flags?: fs.OpenMode, mode?: fs.Mode) => {
      opened.push([String(p), flags]);
      return realOpen(p, flags as fs.OpenMode, mode);
    }) as typeof fs.openSync);
    await start();
    const dir = `${registry}.ownership`;
    expect(fs.lstatSync(dir).mode & 0o777).toBe(0o700);
    expect(opened).toContainEqual([dataDir, "r"]);
    expect(opened).toContainEqual([dir, "r"]);
    const names = fs.readdirSync(dir);
    expect(names).toHaveLength(1);
    const record = lossRecords()[0];
    expect(Object.keys(record).sort()).toEqual(["detectedAt", "folders", "lossId", "reason"]);
    expect(names[0]).toBe(`loss-${record.lossId}.json`);
    expect(record.folders).toEqual([older]);
  });

  it("readOwnershipState: a record that is invalid, a link or not a regular file makes the whole state unreadable; a temp leftover is ignored", async () => {
    const { readOwnershipState, writeLossRecord } = await import("../ownership-loss.js");
    expect(readOwnershipState(registry)).toEqual({ ok: true, exists: false, losses: [], confirms: [] });
    const rec = writeLossRecord(registry, "missing_file", 1, [newDirId()]);
    const dir = `${registry}.ownership`;
    fs.writeFileSync(path.join(dir, `loss-${rec.lossId}.json.tmp-1-abc`), "partial");
    const ok = readOwnershipState(registry);
    expect(ok.ok && ok.losses.map((l) => l.lossId)).toEqual([rec.lossId]);

    fs.writeFileSync(path.join(dir, "loss-bad.json"), JSON.stringify({ lossId: "bad", reason: "nope", detectedAt: 1, folders: [] }));
    expect(readOwnershipState(registry)).toEqual({ ok: false, code: "record_unreadable" });
    fs.rmSync(path.join(dir, "loss-bad.json"));

    const target = path.join(tmp, "elsewhere.json");
    fs.writeFileSync(target, JSON.stringify({ lossId: "lnk", reason: "missing_file", detectedAt: 1, folders: [] }));
    fs.symlinkSync(target, path.join(dir, "loss-lnk.json"));
    expect(readOwnershipState(registry)).toEqual({ ok: false, code: "record_unreadable" });
    fs.rmSync(path.join(dir, "loss-lnk.json"));

    fs.chmodSync(dir, 0o777);
    expect(readOwnershipState(registry)).toEqual({ ok: false, code: "record_unreadable" });
  });
});

describe("the save hold while the record cannot be written", () => {
  it("invalid_json and a failing record write: the bad file stays in place, saves are held, /health shows ownership-loss-unrecorded, not a suppression", async () => {
    makeFolder();
    fs.writeFileSync(registry, "{ not json");
    vi.resetModules();
    const loss = await import("../ownership-loss.js");
    loss.ownershipSeams.write = () => {
      throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
    };
    const sessions = await import("../sessions.js");
    const persistence = await import("../persistence.js");
    sessions.loadSessions();

    expect(fs.readFileSync(registry, "utf8")).toBe("{ not json");
    expect(corruptCopies()).toEqual([]);
    sessions.getSession("c1", "sys", "model", true, A);
    expect(sessions.flushSessions()).toBe(false);
    expect(fs.readFileSync(registry, "utf8")).toBe("{ not json");
    expect(sessions.sessionSavesSuppressed()).toBe(false);
    expect(sessions.pendingOwnershipLoss()).toBe("invalid_json");
    expect(persistence.persistenceReport()).toEqual({
      persistence: "degraded",
      persistenceIssues: [{ area: "sessions", problem: "ownership-loss-unrecorded", file: registry }],
    });
    const unrecorded = errors.filter((l) => l.includes("sessions.ownership_loss unrecorded"));
    expect(unrecorded).toEqual(["[sessions] sessions.ownership_loss unrecorded reason=invalid_json folders=1 code=record_write_failed saves=held"]);

    // Storage recovers: the next save writes the record first, then sets the file aside, then saves.
    delete loss.ownershipSeams.write;
    expect(sessions.flushSessions()).toBe(true);
    expect(sessions.pendingOwnershipLoss()).toBeNull();
    expect(lossRecords().map((r) => r.reason)).toEqual(["invalid_json"]);
    expect(corruptCopies()).toHaveLength(1);
    expect(persistence.persistenceReport().persistenceIssues.map((i) => i.problem)).toEqual(["corrupt-preserved"]);
  });

  it("a restart while the record still cannot be written detects the same loss again", async () => {
    makeFolder();
    fs.writeFileSync(registry, "[]");
    fs.chmodSync(dataDir, 0o500);
    const first = await start();
    expect(first.pendingOwnershipLoss()).toBe("unexpected_content");
    const again = await start();
    expect(again.pendingOwnershipLoss()).toBe("unexpected_content");
    fs.chmodSync(dataDir, 0o700);
    expect(again.retryOwnershipLoss()).toBe(true);
    expect(lossRecords().map((r) => r.reason)).toEqual(["unexpected_content"]);
    expect(JSON.parse(fs.readFileSync(registry, "utf8"))).toEqual({ sessions: {}, sessionsByLabel: {} });
  });

  for (const kind of ["link", "file"] as const) {
    it(`a ${kind === "link" ? "relinked" : "non-directory"} sessions directory is a listing failure that holds saves, never "no folders"`, async () => {
      const sessionsDir = path.join(root, "sessions");
      fs.rmdirSync(sessionsDir);
      if (kind === "link") {
        const elsewhere = path.join(tmp, "elsewhere");
        fs.mkdirSync(elsewhere, { mode: 0o700 });
        fs.symlinkSync(elsewhere, sessionsDir);
      } else fs.writeFileSync(sessionsDir, "not a directory");
      const sessions = await start();
      expect(sessions.pendingOwnershipLoss()).toBe("missing_file");
      expect(sessions.flushSessions()).toBe(false);
      expect(fs.existsSync(registry)).toBe(false);
      expect(lossRecords()).toEqual([]);
      expect(errors.some((l) => /sessions\.ownership_loss unrecorded reason=missing_file folders=unknown code=sessions_invalid saves=held/.test(l))).toBe(true);
    });
  }

  it("MVP-7402 regression: while saves are held a DELETE answers 503 tombstone_unsaved and removes nothing", async () => {
    makeFolder();
    fs.chmodSync(dataDir, 0o500);
    const sessions = await start();
    const erasure = await import("../session-erasure.js");
    const remove = vi.fn(async () => ({ ok: true as const }));
    erasure.erasureSeams.remove = remove;
    const created = sessions.getSession("c1", "sys", "model", true, A);
    sessions.updateSessionSdkId("c1", "sdk-1", A.label);
    const dir = makeFolder(created.sandboxDirId!);
    // Storage is writable again for the registry, but the record directory is still refused by the seam.
    const loss = await import("../ownership-loss.js");
    loss.ownershipSeams.write = () => {
      throw Object.assign(new Error("EIO"), { code: "EIO" });
    };
    fs.chmodSync(dataDir, 0o700);

    expect(await erasure.deleteConversation("c1", A.label)).toBe("pending");
    expect(remove).not.toHaveBeenCalled();
    expect(fs.existsSync(path.join(root, "sessions", dir))).toBe(true);
    expect(errors.some((l) => l.includes("code=tombstone_unsaved"))).toBe(true);
    expect(sessions.sessionSavesSuppressed()).toBe(false);
    delete loss.ownershipSeams.write;
  });
});

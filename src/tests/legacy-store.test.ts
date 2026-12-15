/**
 * The old shared store cleanup (MVP-8166 Gate C, decisions D1 to D4): the operator removes the transcripts, todos and
 * plans the runtime wrote before the isolation update in one authorized step that lists before and after; an
 * incomplete run is reported per artifact type with a code; only a verified complete cleanup, recorded durably, lets
 * a DELETE of an old chat answer 200. Everything else in the workspace stays byte-identical.
 * Fixtures live under `/tmp/mvp8166-*` only and are removed by literal absolute path prefix.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const roots: string[] = [];
let tmp: string;
let workspace: string;
let registry: string;
let sandboxRoot: string;

const UUID_1 = "0b1c2d3e-4f50-4617-8899-aabbccddeeff";
const LEGACY = { sessionId: "gw", sdkSessionId: "sdk-old", systemPrompt: "", model: "m", lastUsed: Date.now() };
const OWNED_DIR = "0123456789abcdef01234567";

function write(file: string, content: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, content);
}

/** The canaries: everything the cleanup must leave byte-identical. */
const CANARIES = [
  "tools.json",
  "mcp-servers.json",
  ".credentials.json",
  "sessions.json",
  "projects/-app/memory/m.md",
  "projects/-work/t.jsonl",
  "projects/repo-clone/.git/config",
  "memory/MEMORY.md",
  "skills/s/SKILL.md",
];

beforeEach(() => {
  tmp = fs.mkdtempSync("/tmp/mvp8166-");
  fs.chmodSync(tmp, 0o700);
  roots.push(tmp);
  workspace = path.join(tmp, "home", ".claude");
  fs.mkdirSync(workspace, { recursive: true, mode: 0o700 });
  fs.chmodSync(path.join(tmp, "home"), 0o700);
  registry = path.join(workspace, "sessions.json");
  sandboxRoot = path.join(tmp, "store");
  fs.mkdirSync(path.join(sandboxRoot, "sessions", OWNED_DIR), { recursive: true, mode: 0o700 });
  fs.chmodSync(sandboxRoot, 0o700);
  fs.chmodSync(path.join(sandboxRoot, "sessions"), 0o700);
  write(path.join(sandboxRoot, "sessions", OWNED_DIR, "work", "note.txt"), "post-isolation conversation\n");

  // The old shared store: transcripts (a *.jsonl, an older agent-*.jsonl, a UUID session folder), todos and plans.
  write(path.join(workspace, "projects", "-home-node", "11111111-2222-4333-8444-555555555555.jsonl"), "legacy transcript\n");
  write(path.join(workspace, "projects", "-home-node", "agent-1.jsonl"), "legacy agent transcript\n");
  write(path.join(workspace, "projects", "-home-node", UUID_1, "tool-results", "r.txt"), "tool result\n");
  write(path.join(workspace, "todos", `${UUID_1}-agent-${UUID_1}.json`), "[]\n");
  write(path.join(workspace, "todos", "other.json"), "[]\n");
  write(path.join(workspace, "plans", "p.md"), "# plan\n");

  for (const canary of CANARIES.filter((c) => c !== "sessions.json")) write(path.join(workspace, canary), `canary ${canary}\n`);
  fs.writeFileSync(
    registry,
    JSON.stringify({
      sessions: { P: LEGACY },
      sessionsByLabel: { reqlift: { C: { ...LEGACY, owner: { label: "reqlift", userId: null }, sandboxDirId: OWNED_DIR } } },
    }),
  );

  process.env.WORKSPACE_ROOT = workspace;
  process.env.SESSION_PERSIST_PATH = registry;
  process.env.AGENT_SANDBOX_ROOT = sandboxRoot;
  process.env.TOOLS_PERSIST_PATH = path.join(workspace, "tools.json");
  process.env.MCP_SERVERS_PERSIST_PATH = path.join(workspace, "mcp-servers.json");
  vi.spyOn(console, "log").mockImplementation(() => undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  vi.resetModules();
});

afterEach(() => {
  vi.restoreAllMocks();
  for (const key of ["WORKSPACE_ROOT", "SESSION_PERSIST_PATH", "AGENT_SANDBOX_ROOT", "TOOLS_PERSIST_PATH", "MCP_SERVERS_PERSIST_PATH"]) delete process.env[key];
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

function sha(file: string): string {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function canaryHashes(): Record<string, string> {
  const out = Object.fromEntries(CANARIES.map((c) => [c, sha(path.join(workspace, c))]));
  out["sandbox:note"] = sha(path.join(sandboxRoot, "sessions", OWNED_DIR, "work", "note.txt"));
  return out;
}

async function admin(...argv: string[]): Promise<{ code: number; lines: string[] }> {
  const m = await import("../gateway-admin.js");
  const lines: string[] = [];
  const code = await m.main(argv, (line) => lines.push(line));
  return { code, lines };
}

/** The gateway's DELETE decision for the legacy id P, in a process that loaded the registry. */
async function deleteLegacy(): Promise<string> {
  const sessions = await import("../sessions.js");
  if (!sessions.sessionsRegistryLoaded()) sessions.loadSessions();
  const erasure = await import("../session-erasure.js");
  return erasure.deleteConversation("P", "reqlift");
}

const LOCATION_LINES = (): string[] => [
  `legacy_store.location type=transcripts path=${path.join(workspace, "projects", "-home-node")}`,
  `legacy_store.location type=todos path=${path.join(workspace, "todos")}`,
  `legacy_store.location type=plans path=${path.join(workspace, "plans")}`,
];
const BEFORE_FULL = ["legacy_store.list phase=before type=transcripts count=3", "legacy_store.list phase=before type=todos count=2", "legacy_store.list phase=before type=plans count=1"];
const AFTER_EMPTY = ["legacy_store.list phase=after type=transcripts count=0", "legacy_store.list phase=after type=todos count=0", "legacy_store.list phase=after type=plans count=0"];
const stateFile = (): string => `${registry}.legacy-store.json`;

describe("The old shared store is removed after the isolation update is live (Observable Outcome, unit level)", () => {
  it("the dry run lists counts only, exit 0, and changes nothing", async () => {
    const before = canaryHashes();
    const result = await admin("legacy-store", "cleanup");
    expect(result).toEqual({ code: 0, lines: [...LOCATION_LINES(), ...BEFORE_FULL] });
    expect(fs.readdirSync(path.join(workspace, "projects", "-home-node"))).toHaveLength(3);
    expect(fs.existsSync(stateFile())).toBe(false);
    expect(canaryHashes()).toEqual(before);
  });

  it("--confirm: complete, the after-listing shows no transcripts, todos or plans; tools, entries, credentials, clones, -app and the sandbox are unchanged; DELETE then answers 200", async () => {
    const before = canaryHashes();
    const result = await admin("legacy-store", "cleanup", "--confirm");
    expect(result).toEqual({ code: 0, lines: [...LOCATION_LINES(), ...BEFORE_FULL, ...AFTER_EMPTY, "legacy_store.cleanup result=complete"] });
    expect(fs.readdirSync(path.join(workspace, "projects", "-home-node"))).toEqual([]);
    expect(fs.readdirSync(path.join(workspace, "todos"))).toEqual([]);
    expect(fs.readdirSync(path.join(workspace, "plans"))).toEqual([]);
    expect(canaryHashes()).toEqual(before);
    expect(Object.keys(JSON.parse(fs.readFileSync(stateFile(), "utf8"))).sort()).toEqual(["state", "verifiedAt"]);
    expect(await admin("legacy-store", "status")).toEqual({
      code: 0,
      lines: ["legacy_store.state state=complete", "legacy_store.list phase=current type=transcripts count=0", "legacy_store.list phase=current type=todos count=0", "legacy_store.list phase=current type=plans count=0"],
    });
    expect(await deleteLegacy()).toBe("deleted");
  });

  it("absent locations count as zero artifacts (plans never existed on code1)", async () => {
    fs.rmSync(path.join(workspace, "plans"), { recursive: true });
    const result = await admin("legacy-store", "cleanup", "--confirm");
    expect(result.code).toBe(0);
    expect(result.lines).toContain("legacy_store.list phase=before type=plans count=0");
    expect(result.lines.at(-1)).toBe("legacy_store.cleanup result=complete");
  });

  it("status before any cleanup: state absent, current counts", async () => {
    expect(await admin("legacy-store", "status")).toEqual({
      code: 0,
      lines: ["legacy_store.state state=absent", "legacy_store.list phase=current type=transcripts count=3", "legacy_store.list phase=current type=todos count=2", "legacy_store.list phase=current type=plans count=1"],
    });
  });
});

describe("An incomplete cleanup is visible and keeps old chats reported as not erased", () => {
  it.each([
    [
      "one transcript cannot be removed",
      async () => {
        const m = await import("../legacy-store.js");
        m.legacyStoreSeams.remove = async (entry) => {
          if (entry.endsWith("agent-1.jsonl")) return { ok: false, code: "rm_failed" };
          fs.rmSync(entry, { recursive: true, force: true });
          return { ok: true };
        };
      },
      ["legacy_store.cleanup result=incomplete type=transcripts code=rm_failed"],
    ],
    [
      "one todos entry remains after the step",
      async () => {
        const m = await import("../legacy-store.js");
        m.legacyStoreSeams.remove = async (entry, type) => {
          if (type !== "todos" || !entry.endsWith("other.json")) fs.rmSync(entry, { recursive: true, force: true });
          return { ok: true };
        };
      },
      ["legacy_store.cleanup result=incomplete type=todos code=remaining"],
    ],
    [
      "the plans location cannot be listed",
      async () => {
        fs.chmodSync(path.join(workspace, "plans"), 0o000);
      },
      ["legacy_store.cleanup result=incomplete type=plans code=EACCES"],
    ],
    [
      "an unexpected entry in the transcripts folder",
      async () => {
        write(path.join(workspace, "projects", "-home-node", "README.txt"), "not a transcript\n");
      },
      ["legacy_store.cleanup result=incomplete type=transcripts code=unexpected_entry"],
    ],
    [
      "the plans location is a link",
      async () => {
        fs.rmSync(path.join(workspace, "plans"), { recursive: true });
        fs.mkdirSync(path.join(tmp, "elsewhere"), { mode: 0o700 });
        write(path.join(tmp, "elsewhere", "keep.md"), "outside\n");
        fs.symlinkSync(path.join(tmp, "elsewhere"), path.join(workspace, "plans"));
      },
      ["legacy_store.cleanup result=incomplete type=plans code=unexpected_type"],
    ],
    [
      "the state file cannot be written",
      async () => {
        const m = await import("../legacy-store.js");
        m.legacyStateSeams.write = () => {
          throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
        };
      },
      ["legacy_store.cleanup result=incomplete type=state code=state_unsaved"],
    ],
  ])("%s: incomplete with the type and code, exit 3; the legacy entry is kept and DELETE answers 409", async (_name, arrange, expected) => {
    const before = canaryHashes();
    await arrange();
    const result = await admin("legacy-store", "cleanup", "--confirm");
    expect(result.code).toBe(3);
    expect(result.lines.filter((l) => l.startsWith("legacy_store.cleanup "))).toEqual(expected);
    expect(await deleteLegacy()).toBe("legacy");
    const sessions = await import("../sessions.js");
    expect(sessions.hasLegacyEntry("P")).toBe(true);
    expect(canaryHashes()).toEqual(before);
  });

  it("the unexpected entry and a link target outside are never removed", async () => {
    write(path.join(workspace, "projects", "-home-node", "README.txt"), "not a transcript\n");
    fs.symlinkSync(path.join(workspace, "tools.json"), path.join(workspace, "projects", "-home-node", "link.jsonl"));
    const before = sha(path.join(workspace, "tools.json"));
    const result = await admin("legacy-store", "cleanup", "--confirm");
    expect(result.lines).toContain("legacy_store.list phase=before type=transcripts count=3 unexpected=2");
    expect(fs.readdirSync(path.join(workspace, "projects", "-home-node")).sort()).toEqual(["README.txt", "link.jsonl"]);
    expect(sha(path.join(workspace, "tools.json"))).toBe(before);
  });
});

describe("A retry after an incomplete cleanup confirms erasure only once everything is gone", () => {
  it("plans not listable → incomplete (409); fixed → complete (200)", async () => {
    fs.chmodSync(path.join(workspace, "plans"), 0o000);
    expect((await admin("legacy-store", "cleanup", "--confirm")).code).toBe(3);
    expect(JSON.parse(fs.readFileSync(stateFile(), "utf8")).state).toBe("incomplete");
    expect(await deleteLegacy()).toBe("legacy");

    fs.chmodSync(path.join(workspace, "plans"), 0o700);
    const retry = await admin("legacy-store", "cleanup", "--confirm");
    expect(retry.code).toBe(0);
    expect(retry.lines.at(-1)).toBe("legacy_store.cleanup result=complete");
    expect(await deleteLegacy()).toBe("deleted");
  });
});

describe("The target guard", () => {
  it("a shell without the gateway's environment is refused with exit 2 and nothing is listed or removed", async () => {
    delete process.env.SESSION_PERSIST_PATH;
    expect(await admin("legacy-store", "cleanup", "--confirm")).toEqual({ code: 2, lines: ["admin.refused reason=persist_path_unset"] });
    process.env.SESSION_PERSIST_PATH = registry;
    delete process.env.WORKSPACE_ROOT;
    process.env.HOME = path.join(tmp, "operator-home");
    try {
      expect(await admin("legacy-store", "cleanup", "--confirm")).toEqual({ code: 2, lines: ["admin.refused reason=persist_path_outside_workspace"] });
    } finally {
      process.env.HOME = HOME_BEFORE;
    }
    expect(fs.readdirSync(path.join(workspace, "projects", "-home-node"))).toHaveLength(3);
    expect(fs.existsSync(stateFile())).toBe(false);
  });

  it("usage errors exit 2", async () => {
    expect((await admin("legacy-store", "cleanup", "--force")).code).toBe(2);
    expect((await admin("legacy-store", "status", "x")).code).toBe(2);
  });
});

const HOME_BEFORE = process.env.HOME;

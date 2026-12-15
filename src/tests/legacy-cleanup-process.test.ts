/**
 * Outcome Probe of MVP-8166: a spawned gateway and the real operator tool (`node dist/gateway-admin.js`) on an
 * isolated fixture home, laid out like the container (`SESSION_PERSIST_PATH` directly in `WORKSPACE_ROOT`).
 *
 * Part 1, the old shared store: a DELETE of an old chat answers 409 until the operator's cleanup is verified complete.
 * An incomplete cleanup (the plans location replaced by a link) exits 3 and changes nothing about that answer; after
 * the fix the cleanup completes (exit 0, every count 0 after), and the DELETE answers 200, again on a repeat and after a
 * restart. An expired old chat answers 404, another label never reaches a labelled conversation, and everything
 * outside the three old-store locations keeps its bytes.
 *
 * Part 2, the orphan sweep: a lost registry never costs a folder. With the registry missing and folders present the
 * gateway records the loss, the folders stay byte for byte, through the immediate save and a restart, and the tool
 * reports them as `missing_file`; after the operator confirms one folder only that one is removed by the next sweep.
 *
 * No run is started and no model is contacted. Every value is synthetic.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { REPO_ROOT, spawnGateway, type Cleanup, type SpawnedGateway } from "./helpers/git-process-gateway.js";

vi.setConfig({ testTimeout: 240_000, hookTimeout: 60_000 });

const KEY_ALPHA = "SYNTH-ALPHA-API-KEY-8166";
const KEY_BETA = "SYNTH-BETA-API-KEY-8166";
const ADMIN = path.join(REPO_ROOT, "dist", "gateway-admin.js");
const DIR_C = "c1c1c1c1c1c1c1c1c1c1c1c1";
const DIR_O1 = "01010101010101010101a0a0";
const DIR_O2 = "02020202020202020202b0b0";
const UUID_T = "4f0e2a5c-1b7d-4c3e-9a8f-2d6b5e7c9a10";

const cleanups: Cleanup[] = [];
const scratch: string[] = [];
afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
  for (const dir of scratch.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function until(what: string, condition: () => boolean, timeoutMs = 30_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (condition()) return;
    await sleep(100);
  }
  throw new Error(`timed out waiting for: ${what}`);
}

function del(g: SpawnedGateway, key: string, id: string): Promise<{ status: number; json: unknown }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port: g.port, method: "DELETE", path: `/v1/sessions/${encodeURIComponent(id)}`, agent: false, headers: { Authorization: `Bearer ${key}` } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          let json: unknown = null;
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            // Not JSON.
          }
          resolve({ status: res.statusCode ?? 0, json });
        });
      },
    );
    req.on("error", reject);
    req.end();
  });
}

/** Every path below `dir` with mode and the SHA-256 of regular files (links are listed, not followed). */
function snapshot(dir: string): string[] {
  const out: string[] = [];
  const walk = (p: string): void => {
    const st = fs.lstatSync(p);
    const rel = path.relative(dir, p) || ".";
    if (st.isSymbolicLink()) out.push(`${rel} -> ${fs.readlinkSync(p)}`);
    else if (st.isDirectory()) {
      out.push(`${rel}/ ${(st.mode & 0o777).toString(8)}`);
      for (const name of fs.readdirSync(p).sort()) walk(path.join(p, name));
    } else out.push(`${rel} ${(st.mode & 0o777).toString(8)} ${createHash("sha256").update(fs.readFileSync(p)).digest("hex")}`);
  };
  walk(dir);
  return out;
}

const gone = (p: string): boolean => {
  try {
    fs.lstatSync(p);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ENOENT";
  }
};

const registryOf = (dirs: SpawnedGateway["dirs"]): string => path.join(dirs.workspace, "sessions.json");
const sessionsDir = (dirs: SpawnedGateway["dirs"]): string => path.join(dirs.home, ".agent-sandbox", "sessions");

/** The container layout: the registry directly in the workspace, so the operator tool accepts the target. */
const gatewayEnv = (dirs: SpawnedGateway["dirs"] | null, extra: Record<string, string> = {}): Record<string, string> => ({
  API_KEYS: `alpha:${KEY_ALPHA},beta:${KEY_BETA}`,
  DISABLE_TELEMETRY: "1",
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
  SESSION_ERASURE_RETRY_MS: "500",
  ...(dirs ? { SESSION_PERSIST_PATH: registryOf(dirs) } : {}),
  ...extra,
});

/**
 * The registry path lies inside the fixture, which exists only once spawnGateway made the directories: the seed fills
 * it in (spawnGateway builds the child environment from `options.env` after the seed ran).
 */
async function startGateway(seed: (dirs: SpawnedGateway["dirs"]) => void, extra: Record<string, string> = {}): Promise<SpawnedGateway> {
  const env = gatewayEnv(null, extra);
  const g = await spawnGateway(cleanups, {
    rootPrefix: "mvp8166-gw-",
    env,
    seed: (dirs) => {
      env.SESSION_PERSIST_PATH = registryOf(dirs);
      seed(dirs);
    },
  });
  return g;
}

async function restart(old: SpawnedGateway, extra: Record<string, string> = {}): Promise<SpawnedGateway> {
  old.child.kill("SIGTERM");
  await new Promise<void>((resolve) => (old.child.exitCode !== null ? resolve() : old.child.once("exit", () => resolve())));
  return spawnGateway(cleanups, { reuse: old, env: gatewayEnv(old.dirs, extra) });
}

/** The real operator tool with the fixture environment only (nothing of the test process's environment). */
function admin(dirs: SpawnedGateway["dirs"], args: string[]): Promise<{ code: number | null; lines: string[] }> {
  const env = { PATH: "/usr/bin:/bin", HOME: dirs.home, WORKSPACE_ROOT: dirs.workspace, SESSION_PERSIST_PATH: registryOf(dirs) };
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [ADMIN, ...args], { env, cwd: dirs.cwd, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (d: Buffer) => (output += d.toString("utf8")));
    child.stderr.on("data", (d: Buffer) => (output += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, lines: output.split("\n").filter((l) => l.length > 0) }));
  });
}

/**
 * The container's modes (umask 022): the cleanup refuses a location or parent that is group or world writable
 * (`untrusted_location`), and this host's umask may be 002.
 */
function containerModes(dirs: SpawnedGateway["dirs"]): void {
  for (const rel of ["", "projects", path.join("projects", "-home-node"), "todos", "plans"]) {
    const p = path.join(dirs.workspace, rel);
    if (fs.existsSync(p) && !fs.lstatSync(p).isSymbolicLink()) fs.chmodSync(p, 0o755);
  }
}

function privateDir(p: string): void {
  fs.mkdirSync(p, { recursive: true, mode: 0o700 });
  fs.chmodSync(p, 0o700);
}

function handFolder(dirs: SpawnedGateway["dirs"], dirId: string, marker: string): void {
  const dir = path.join(sessionsDir(dirs), dirId);
  fs.mkdirSync(path.join(dir, "home", ".claude", "projects", "-work"), { recursive: true });
  fs.mkdirSync(path.join(dir, "work"), { recursive: true });
  fs.writeFileSync(path.join(dir, "home", ".claude", "projects", "-work", "t.jsonl"), `${marker} transcript\n`);
  fs.writeFileSync(path.join(dir, "work", "note.txt"), `${marker} work file\n`);
}

const ownedEntry = (label: string, dirId: string): Record<string, unknown> => ({
  sessionId: "gw-session",
  sdkSessionId: "sdk-session",
  systemPrompt: "",
  model: "m",
  lastUsed: Date.now(),
  owner: { label, userId: null },
  sandboxDirId: dirId,
});

const legacyEntry = (lastUsed: number): Record<string, unknown> => ({ sessionId: "gw-legacy", sdkSessionId: "sdk-legacy", systemPrompt: "", model: "m", lastUsed });

/* ------------------------------------------------------------------ */
/*  Part 1: the old shared store                                        */
/* ------------------------------------------------------------------ */

describe("MVP-8166 Outcome Probe part 1: an old chat is deletable once the old shared store is verifiably gone", () => {
  it("409 until the cleanup is complete (incomplete run: exit 3, still 409), then 200, again, and after a restart; expired 404; other label 404; canaries unchanged", async () => {
    let outside = "";
    const g = await startGateway((dirs) => {
      // The old store, as the runtime left it before MVP-7678.
      const transcripts = path.join(dirs.workspace, "projects", "-home-node");
      fs.mkdirSync(path.join(transcripts, UUID_T), { recursive: true });
      fs.writeFileSync(path.join(transcripts, `${UUID_T}.jsonl`), "SYNTH-LEGACY-TRANSCRIPT-8166\n");
      fs.writeFileSync(path.join(transcripts, UUID_T, "tool-result.txt"), "SYNTH-LEGACY-TOOL-8166\n");
      fs.mkdirSync(path.join(dirs.workspace, "todos"));
      fs.writeFileSync(path.join(dirs.workspace, "todos", `${UUID_T}.json`), "[]\n");
      fs.mkdirSync(path.join(dirs.workspace, "plans"));
      fs.writeFileSync(path.join(dirs.workspace, "plans", "plan.md"), "SYNTH-LEGACY-PLAN-8166\n");
      // Canaries: other workspace content, and a directory outside the workspace the link will point to.
      fs.mkdirSync(path.join(dirs.workspace, "projects", "-other"), { recursive: true });
      fs.writeFileSync(path.join(dirs.workspace, "projects", "-other", "keep.jsonl"), "SYNTH-CANARY-PROJECT\n");
      fs.mkdirSync(path.join(dirs.workspace, "memory"));
      fs.writeFileSync(path.join(dirs.workspace, "memory", "keep.md"), "SYNTH-CANARY-MEMORY\n");
      outside = path.join(dirs.home, "outside-plans");
      fs.mkdirSync(outside);
      fs.writeFileSync(path.join(outside, "keep.md"), "SYNTH-CANARY-OUTSIDE\n");
      // The registry: alpha's live conversation C with its folder, the old chat P and the long expired old chat Q.
      privateDir(path.join(dirs.home, ".agent-sandbox"));
      privateDir(sessionsDir(dirs));
      handFolder(dirs, DIR_C, "SYNTH-CONTENT-C");
      fs.writeFileSync(
        registryOf(dirs),
        JSON.stringify({ sessions: { P: legacyEntry(Date.now()), Q: legacyEntry(1) }, sessionsByLabel: { alpha: { C: ownedEntry("alpha", DIR_C) } } }),
      );
      containerModes(dirs);
    }, { SESSION_IDLE_TIMEOUT_MS: "3600000" });
    const { dirs } = g;
    const canaries = (): string[][] => [
      snapshot(path.join(dirs.workspace, "projects", "-other")),
      snapshot(path.join(dirs.workspace, "memory")),
      snapshot(outside),
      snapshot(path.join(sessionsDir(dirs), DIR_C)),
    ];
    const before = canaries();

    // Before any cleanup: the old chat is refused for every label, the expired one is gone (404).
    expect(await del(g, KEY_ALPHA, "P")).toEqual({ status: 409, json: { error: "legacy_not_erased" } });
    expect(await del(g, KEY_BETA, "P")).toEqual({ status: 409, json: { error: "legacy_not_erased" } });
    expect(await del(g, KEY_ALPHA, "Q")).toEqual({ status: 404, json: { error: "Session not found" } });

    // The dry run lists and changes nothing.
    const dry = await admin(dirs, ["legacy-store", "cleanup"]);
    expect(dry.code).toBe(0);
    expect(dry.lines.filter((l) => l.startsWith("legacy_store.list"))).toEqual([
      "legacy_store.list phase=before type=transcripts count=2",
      "legacy_store.list phase=before type=todos count=1",
      "legacy_store.list phase=before type=plans count=1",
    ]);
    expect(gone(path.join(dirs.workspace, "plans", "plan.md"))).toBe(false);

    // An incomplete cleanup: the plans location is a link. Exit 3, the link target untouched, the DELETE still 409.
    fs.rmSync(path.join(dirs.workspace, "plans"), { recursive: true });
    fs.symlinkSync(outside, path.join(dirs.workspace, "plans"));
    const incomplete = await admin(dirs, ["legacy-store", "cleanup", "--confirm"]);
    expect(incomplete.code).toBe(3);
    expect(incomplete.lines).toContain("legacy_store.cleanup result=incomplete type=plans code=unexpected_type");
    expect(incomplete.lines).toContain("legacy_store.list phase=after type=transcripts count=0");
    expect(incomplete.lines.join("\n")).not.toMatch(/SYNTH-|plan\.md|keep\.md|\.jsonl/);
    expect((await admin(dirs, ["legacy-store", "status"])).lines[0]).toBe("legacy_store.state state=incomplete");
    expect(await del(g, KEY_ALPHA, "P")).toEqual({ status: 409, json: { error: "legacy_not_erased" } });
    expect(canaries()).toEqual(before);

    // The operator fixes the location and runs again: complete, every count 0 after.
    fs.unlinkSync(path.join(dirs.workspace, "plans"));
    fs.mkdirSync(path.join(dirs.workspace, "plans"));
    fs.writeFileSync(path.join(dirs.workspace, "plans", "plan.md"), "SYNTH-LEGACY-PLAN-8166\n");
    containerModes(dirs);
    const complete = await admin(dirs, ["legacy-store", "cleanup", "--confirm"]);
    expect(complete.code).toBe(0);
    expect(complete.lines.filter((l) => l.startsWith("legacy_store.list phase=after"))).toEqual([
      "legacy_store.list phase=after type=transcripts count=0",
      "legacy_store.list phase=after type=todos count=0",
      "legacy_store.list phase=after type=plans count=0",
    ]);
    expect(complete.lines).toContain("legacy_store.cleanup result=complete");
    expect((await admin(dirs, ["legacy-store", "status"])).lines[0]).toBe("legacy_store.state state=complete");

    // Now the old chat is erased: 200, 200 again for the other label, and the entry is gone from the registry.
    expect(await del(g, KEY_ALPHA, "P")).toEqual({ status: 200, json: { deleted: true } });
    expect(await del(g, KEY_BETA, "P")).toEqual({ status: 200, json: { deleted: true } });
    await until("the registry no longer lists P", () => {
      const saved = JSON.parse(fs.readFileSync(registryOf(dirs), "utf8")) as { sessions?: Record<string, unknown>; erasedLegacy?: Record<string, unknown> };
      return saved.sessions?.P === undefined && saved.erasedLegacy?.P !== undefined;
    });
    expect(g.output()).toMatch(/sessions\.erasure\.legacy_done id="P"/);
    // The expired old chat stays 404; another label never reaches alpha's conversation, and its folder stays.
    expect(await del(g, KEY_ALPHA, "Q")).toEqual({ status: 404, json: { error: "Session not found" } });
    expect(await del(g, KEY_BETA, "C")).toEqual({ status: 404, json: { error: "Session not found" } });

    // After a restart the answer is still 200.
    const again = await restart(g, { SESSION_IDLE_TIMEOUT_MS: "3600000" });
    expect(await del(again, KEY_ALPHA, "P")).toEqual({ status: 200, json: { deleted: true } });
    expect(await del(again, KEY_BETA, "C")).toEqual({ status: 404, json: { error: "Session not found" } });
    // Let the sweeps run a few times: alpha's referenced folder is never an orphan.
    await sleep(2_000);
    expect(canaries()).toEqual(before);
    expect(again.output()).not.toMatch(/sessions\.orphan_sweep\.removed/);
  });
});

/* ------------------------------------------------------------------ */
/*  Part 2: the orphan sweep                                            */
/* ------------------------------------------------------------------ */

describe("MVP-8166 Outcome Probe part 2: a lost registry never costs a folder; only a confirmed folder is removed", () => {
  it("missing registry with folders: recorded, folders byte-identical through the save and a restart, status reason=missing_file; a confirmed folder is removed at the next sweep, the other stays", async () => {
    const g = await startGateway((dirs) => {
      privateDir(path.join(dirs.home, ".agent-sandbox"));
      privateDir(sessionsDir(dirs));
      handFolder(dirs, DIR_O1, "SYNTH-CONTENT-O1");
      handFolder(dirs, DIR_O2, "SYNTH-CONTENT-O2");
      // No sessions.json: the registry is missing while folders exist.
    });
    const { dirs } = g;
    const o1 = path.join(sessionsDir(dirs), DIR_O1);
    const o2 = path.join(sessionsDir(dirs), DIR_O2);
    const before1 = snapshot(o1);
    const before2 = snapshot(o2);

    await until("the loss record line", () => /sessions\.ownership_loss recorded reason=missing_file folders=2 loss=/.test(g.output()));
    // The immediate save wrote an (empty) registry; the sweeps ran and removed nothing.
    await until("the saved registry", () => fs.existsSync(registryOf(dirs)));
    await until("a sweep summary", () => /sessions\.orphan_sweep /.test(g.output()));
    await sleep(1_500);
    expect([snapshot(o1), snapshot(o2)]).toEqual([before1, before2]);

    const status = await admin(dirs, ["ownership", "status"]);
    expect(status.code).toBe(3);
    expect(status.lines[0]).toBe("ownership.global state=ownership_unverifiable");
    expect(status.lines.slice(1).map((l) => l.replace(/ loss=\S+$/, ""))).toEqual([
      `ownership_unverifiable dir=${DIR_O1} reason=missing_file`,
      `ownership_unverifiable dir=${DIR_O2} reason=missing_file`,
    ]);

    // A normal restart on the saved (empty) registry: the folders are still protected.
    const again = await restart(g);
    await sleep(2_000);
    expect([snapshot(o1), snapshot(o2)]).toEqual([before1, before2]);
    expect(again.output()).not.toMatch(/sessions\.orphan_sweep\.removed/);

    // The operator confirms O1 (preview first): only O1 goes at the next sweep.
    const preview = await admin(dirs, ["ownership", "confirm-ownerless", DIR_O1]);
    expect(preview.code).toBe(0);
    expect(preview.lines).toEqual([expect.stringMatching(new RegExp(`^ownership\\.confirm\\.preview dir=${DIR_O1} loss=\\S+$`))]);
    expect(snapshot(o1)).toEqual(before1);
    const confirmed = await admin(dirs, ["ownership", "confirm-ownerless", "--confirm", DIR_O1]);
    expect(confirmed.code).toBe(0);
    expect(confirmed.lines).toEqual([expect.stringMatching(new RegExp(`^ownership\\.confirm\\.recorded dir=${DIR_O1} loss=\\S+ removal=next_sweep irreversible=true$`))]);

    await until("O1 removed by the sweep", () => gone(o1));
    expect(again.output()).toContain(`sessions.orphan_sweep.removed dir=${DIR_O1}`);
    expect(snapshot(o2)).toEqual(before2);
    const after = await admin(dirs, ["ownership", "status"]);
    expect(after.lines.slice(1).map((l) => l.replace(/ loss=\S+$/, ""))).toEqual([`ownership_unverifiable dir=${DIR_O2} reason=missing_file`]);
  });
});

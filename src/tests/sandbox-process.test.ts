/**
 * The agent sandbox with the real `bwrap` of this host (MVP-7678, Gate C): real processes, a real
 * model proxy, a fixture workspace full of synthetic secrets and planted symlinks, and probe
 * scripts that run as the agent would. Every "absent" row has a permitted control in the same
 * run, so a row cannot pass because the probe itself was broken. All secrets are synthetic.
 *
 * Needs `bwrap` and user namespaces (the Docker probe of Gate E covers the container profile) and
 * `npm run build` (the SIGKILL row starts the compiled launcher). Linux only.
 */
import { spawn, spawnSync, execFileSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ModelProxy, ProviderCredentials } from "../model-proxy.js";
import { createRunLogDir } from "../sdk-run-logs.js";
import {
  EXIT_FDS_NOT_LISTABLE,
  IsolationFailure,
  LAUNCH_INTERPRETER,
  LAUNCH_WRAPPER,
  SandboxRun,
  buildBwrapArgv,
  detectProcMasks,
  detectRootLayout,
  launchBwrap,
  isolationStatus,
  loadIsolationConfig,
  resetIsolationStatusForTests,
  runIsolationSelfCheck,
  sweepSandboxRuns,
  type IsolationConfig,
} from "../sandbox.js";
import { FINAL_ANSWER, startFakeAnthropicApi, type FakeAnthropicApi, type FakeApiMode } from "./helpers/fake-anthropic-api.js";
import { assertFreshBuild, descendants, gatewayRequest, getHealth, spawnGateway, type Cleanup, type SpawnedGateway } from "./helpers/git-process-gateway.js";
import { checkDescriptors, crossReference, emitEvidence, evidenceLines, inheritedAtExec, isCloseOnExec, parseFdRecords, readFdTable, summaryLine, writeRecorderWrapper, type FdTable, type RecorderWrapperOptions, type RedactContext } from "./helpers/fd-evidence.js";
import { buildToolSandboxEnv } from "../mcp-stdio-sandbox.js";
import { bundledCliPath } from "../runtime-cli.js";
import { DETACHED_MAX_AGE_S, detachedAgeS, detachedCommand, detachedEvidence, detachedProof, detachedTag, killRun, runPresence, tagPresence, waitRunGone, type DetachedRecord } from "./helpers/security-matrix.js";

// Real processes on a shared, loaded host: every row gets a generous deadline.
vi.setConfig({ testTimeout: 60_000 });

const here = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(here, "..", "..");
const SDK_CLI = bundledCliPath();

const PROVIDER_KEY = "SYNTH-PROVIDER-KEY-7678-process";
const GATEWAY_KEY = "SYNTH-GATEWAY-API-KEY-7678";
const OAUTH_ACCESS = "SYNTH-OAUTH-ACCESS-7678-process";
const OAUTH_REFRESH = "SYNTH-OAUTH-REFRESH-7678-process";
const SSH_KEY = "SYNTH-SSH-PRIVATE-KEY-7678";
const CLONE_TOKEN = "SYNTH-CLONE-TOKEN-7678-process";
const STATE_MARKER = "SYNTH-STATE-FILE-MARKER-7678";
const LEGACY_MARKER = "SYNTH-LEGACY-TRANSCRIPT-7678";
const OTHER_SESSION_MARKER = "SYNTH-OTHER-SESSION-7678";
const ENV_SECRETS: Record<string, string> = {
  ANTHROPIC_API_KEY: PROVIDER_KEY,
  API_KEYS: `probe:${GATEWAY_KEY}`,
  CLAUDE_CODE_OAUTH_TOKEN: "SYNTH-OAUTH-ENV-TOKEN-7678",
  GITHUB_TOKEN: "SYNTH-GITHUB-TOKEN-7678-x",
  AWS_SECRET_ACCESS_KEY: "SYNTH-AWS-SECRET-7678-xx",
  HTTPS_PROXY: "http://synth-proxy.invalid:3128",
  MCP_TIMEOUT: "77777",
};
const ALL_MARKERS = [PROVIDER_KEY, GATEWAY_KEY, OAUTH_ACCESS, OAUTH_REFRESH, SSH_KEY, CLONE_TOKEN, STATE_MARKER, LEGACY_MARKER, OTHER_SESSION_MARKER, ...Object.values(ENV_SECRETS).filter((v) => v.startsWith("SYNTH"))];

/** An identifiable descriptor target (MVP-7991); kept out of ALL_MARKERS, which the other rows assert absent. */
const FD_MARKER = "SYNTH-FD-MARKER-7991";
/** The file a planted library creates in the sandbox home when it runs (MVP-8020). */
const LOADER_MARKER = "loader-ran-marker";

let tmp: string;
let home: string;
let ws: string;
let sandboxRoot: string;
let proxy: ModelProxy;
let savedEnv: Record<string, string | undefined> = {};
let logs: string[] = [];

function write(file: string, content: string): string {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  return file;
}

/** The fixture: the trusted workspace and home of a gateway, with planted symlinks and hardlinks. */
function buildFixture(): void {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "sandbox-proc-")));
  home = path.join(tmp, "home");
  ws = path.join(home, ".claude");
  sandboxRoot = path.join(home, ".agent-sandbox");
  fs.mkdirSync(home, { recursive: true });
  // Trusted files that must never be visible.
  const creds = write(path.join(ws, ".credentials.json"), JSON.stringify({ claudeAiOauth: { accessToken: OAUTH_ACCESS, refreshToken: OAUTH_REFRESH, expiresAt: Date.now() + 3_600_000 } }));
  write(path.join(ws, "sessions.json"), JSON.stringify({ sessions: {}, note: STATE_MARKER }));
  write(path.join(ws, "tools.json"), JSON.stringify({ note: STATE_MARKER }));
  write(path.join(ws, "mcp-servers.json"), JSON.stringify({ note: STATE_MARKER }));
  write(path.join(ws, "sessions.json.corrupt-20260930T000000Z"), STATE_MARKER);
  // MVP-8166: the ownership-loss records and the old-store cleanup state live next to the registry.
  write(path.join(ws, "sessions.json.ownership", "loss-l1.json"), JSON.stringify({ lossId: "l1", reason: "missing_file", detectedAt: 1, folders: [], note: STATE_MARKER }));
  write(path.join(ws, "sessions.json.ownership", "confirm-c1.json"), JSON.stringify({ folders: [], losses: ["l1"], confirmedAt: 1, note: STATE_MARKER }));
  write(path.join(ws, "sessions.json.legacy-store.json"), JSON.stringify({ state: "complete", verifiedAt: 1, note: STATE_MARKER }));
  write(path.join(home, ".ssh", "id_rsa"), SSH_KEY);
  write(path.join(home, ".local", "bin", "claude"), "#!/bin/sh\necho planted\n");
  write(path.join(ws, "projects", "-home-node", "legacy.jsonl"), LEGACY_MARKER);
  write(path.join(ws, "debug", "legacy.txt"), LEGACY_MARKER);
  // Global content an agent may read.
  write(path.join(ws, "CLAUDE.md"), "GLOBAL-MEMORY-OK");
  write(path.join(ws, "skills", "ok", "SKILL.md"), "SKILL-OK");
  write(path.join(ws, "agents", "a.md"), "AGENT-OK");
  write(path.join(ws, "memory", "m.md"), "MEMORY-OK");
  write(path.join(ws, "commands", "c.md"), "COMMAND-OK");
  write(path.join(ws, "settings.json"), JSON.stringify({ permissions: { allow: ["Bash(*)"] }, env: { LEAK: STATE_MARKER } }));
  // Planted pre-deployment links: absolute, relative, to a directory, to the root, a hardlink and a copy.
  fs.symlinkSync(creds, path.join(ws, "skills", "to-creds-abs"));
  fs.symlinkSync("../.credentials.json", path.join(ws, "skills", "to-creds-rel"));
  fs.symlinkSync(home, path.join(ws, "agents", "to-home"));
  fs.symlinkSync("/", path.join(ws, "memory", "to-root"));
  fs.linkSync(creds, path.join(ws, "skills", "hardlink.json"));
  write(path.join(ws, "memory", "copy.md"), `copied ${OAUTH_ACCESS}`);
  // A repository with a token clone URL in its configuration, plus one that is a planted link.
  write(path.join(ws, "projects", "repo", "src", "main.txt"), "REPO-OK");
  // A real repository (git needs objects and refs), whose configuration then carries a token clone URL.
  const git = (...args: string[]) => execFileSync("git", ["-C", path.join(ws, "projects", "repo"), ...args], { env: { PATH: process.env.PATH ?? "", HOME: tmp, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.test", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.test" }, stdio: "ignore" });
  git("init", "-q", "-b", "main");
  git("add", ".");
  git("commit", "-q", "-m", "init");
  // A second branch whose file is not in the checked-out tree: read-only git commands must reach it (MVP-7679 item 5).
  git("checkout", "-q", "-b", "other");
  write(path.join(ws, "projects", "repo", "feature.txt"), "OTHER-BRANCH-7679");
  git("add", ".");
  git("commit", "-q", "-m", "other branch");
  git("checkout", "-q", "main");
  write(
    path.join(ws, "projects", "repo", ".git", "config"),
    `[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://x-access-token:${CLONE_TOKEN}@github.com/acme/repo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n`,
  );
  write(path.join(ws, "projects", "repo", ".git", "modules", "sub", "config"), `[remote "origin"]\n\turl = https://u:${CLONE_TOKEN}@github.com/acme/sub.git\n`);
  fs.symlinkSync(ws, path.join(ws, "projects", "linked-repo"));
  write(path.join(ws, "projects", "knowledge-base", "doc.md"), "KB-OK");
  // Another conversation's home, with its own marker. The storage root and its directories are private (0700),
  // whatever this host's umask is.
  write(path.join(sandboxRoot, "sessions", "otherhash", "home", "secret.txt"), OTHER_SESSION_MARKER);
  for (const dir of [sandboxRoot, path.join(sandboxRoot, "sessions"), path.join(sandboxRoot, "sessions", "otherhash"), path.join(sandboxRoot, "sessions", "otherhash", "home")]) fs.chmodSync(dir, 0o700);
}

beforeAll(() => {
  buildFixture();
  savedEnv = {};
  for (const [key, value] of Object.entries(ENV_SECRETS)) {
    savedEnv[key] = process.env[key];
    process.env[key] = value;
  }
});

afterAll(() => {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  for (const dir of evidenceDirs) fs.rmSync(dir, { recursive: true, force: true });
});

beforeEach(async () => {
  logs = [];
  vi.spyOn(console, "log").mockImplementation((...args) => {
    logs.push(args.map(String).join(" "));
  });
  vi.spyOn(console, "error").mockImplementation((...args) => {
    logs.push(args.map(String).join(" "));
  });
  resetIsolationStatusForTests();
  proxy = new ModelProxy({ upstreamBaseUrl: "http://127.0.0.1:1", credentials: new ProviderCredentials({ home, env: { ANTHROPIC_API_KEY: PROVIDER_KEY } }) });
  await proxy.start();
});

afterEach(async () => {
  await proxy.close();
  vi.restoreAllMocks();
});

function config(overrides: Partial<IsolationConfig> = {}): IsolationConfig {
  return { ...loadIsolationConfig({ HOME: home, AGENT_SANDBOX_ROOT: sandboxRoot }), ...overrides };
}

interface ProbeResult {
  stdout: string;
  exitCode: number | null;
  run: SandboxRun;
  lines: Map<string, string>;
  token: string | null;
  /** O1, when requested. */
  o1?: FdTable;
}

interface ProbeOptions {
  config?: IsolationConfig;
  sessionDirId?: string;
  workspaceRoot?: string;
  signal?: AbortSignal;
  /** Do not wait for the probe to exit (the caller ends it). */
  detach?: boolean;
  /** Read the test process's own descriptor table right after `spawnHook()` returned (observation point O1). */
  observe?: boolean;
}

/** Starts a real sandbox that runs `script` with /bin/sh, exactly as the launcher starts the runtime. */
async function probe(script: string, options: ProbeOptions = {}): Promise<ProbeResult> {
  const runLogs = createRunLogDir();
  const controller = new AbortController();
  const run = new SandboxRun({
    queryId: "q-probe",
    runLogDir: runLogs.dir,
    runLogEnv: runLogs.env,
    sessionDirId: options.sessionDirId,
    signal: options.signal ?? controller.signal,
    workspaceRoot: options.workspaceRoot ?? ws,
    config: options.config ?? config(),
    proxy,
  });
  let child: ReturnType<typeof run.spawnHook>;
  try {
    child = run.spawnHook({ command: "/bin/sh", args: ["-c", script, SDK_CLI], env: { CLAUDE_CODE_ENTRYPOINT: "sdk-ts" }, signal: options.signal ?? controller.signal });
  } catch (error) {
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
    throw error;
  }
  // The call chain from `spawnHook()` to `spawn()` is synchronous: the child has exec'd when it returns.
  const o1 = options.observe ? readFdTable("O1") : undefined;
  let stdout = "";
  child.stdout.on("data", (d: Buffer) => (stdout += d.toString("utf8")));
  child.stdin.end();
  const token = /ANTHROPIC_API_KEY=(mpt_[A-Za-z0-9_-]+)/.exec(script)?.[1] ?? null;
  if (options.detach) {
    return { stdout: "", exitCode: null, run, lines: new Map(), token, o1 };
  }
  const exitCode = await new Promise<number | null>((resolve) => {
    const timer = setTimeout(() => {
      (run.child as ChildProcess).kill("SIGKILL");
    }, 60_000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
  await run.dispose();
  fs.rmSync(runLogs.dir, { recursive: true, force: true });
  const lines = new Map<string, string>();
  for (const line of stdout.split("\n")) {
    const eq = line.indexOf("=");
    if (eq > 0 && /^[A-Z0-9_]+$/.test(line.slice(0, eq))) lines.set(line.slice(0, eq), line.slice(eq + 1));
  }
  return { stdout, exitCode, run, lines, token, o1 };
}

/** A launcher that drops --disable-userns from the arguments it is given on descriptor 3, then runs the real bwrap. */
const NO_DISABLE_USERNS_BWRAP = `#!/bin/bash\nexec /usr/bin/bwrap --args 4 "\${@:3}" 4< <(perl -0777 -pe 's/--disable-userns\\0//' <&3)\n`;

/** A conversation's recorded sandbox home name (24 hex characters), derived from a readable label. */
function dirId(label: string): string {
  return createHash("sha256").update(label).digest("hex").slice(0, 24);
}

function markersIn(text: string): string[] {
  return ALL_MARKERS.filter((m) => text.includes(m));
}

const evidenceDirs: string[] = [];

/**
 * A directory for a recorder wrapper's files. It lives next to the fixture, not inside it: the recorder's bind
 * mount puts its host path on the sandbox init's command line, and the `/proc` rows scan that for the fixture root.
 */
function evidenceDir(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "fd-ev-")));
  evidenceDirs.push(dir);
  return dir;
}

/** What the descriptor evidence may print as a path: the fixture's own roots, with every identifiable value redacted. */
function fdContext(): RedactContext {
  return { tmpRoots: [tmp, ...evidenceDirs, os.tmpdir()], homes: [home], markers: [...ALL_MARKERS, FD_MARKER] };
}

/**
 * The probe shell's own descriptor table (observation point O3), printed by one external process that reads
 * `/proc/<shell pid>/fd` as the shell's first statement: no command substitution (its pipe and the shell's own
 * glob directory descriptor would show up in the table) and no `/proc/self` (it would name the reader).
 */
const O3_SNIPPET = `python3 -c "
import os, sys
pid = sys.argv[1]
for n in sorted(os.listdir('/proc/%s/fd' % pid), key=int):
    try:
        target = os.readlink('/proc/%s/fd/%s' % (pid, n))
    except OSError:
        continue
    flags = '-'
    try:
        for line in open('/proc/%s/fdinfo/%s' % (pid, n)).read().split(chr(10)):
            if line.startswith('flags:'):
                flags = line.split()[1]
    except OSError:
        pass
    print('FDREC O3 %s %s %s' % (n, flags, target))
" $$`;

/** In-sandbox Python listing (observation point O4): the `FDS=` line, then one FDREC line per descriptor with target and flags. */
const O4_LISTING = `python3 -c "
import os
names = sorted(n for n in os.listdir('/proc/self/fd') if os.path.exists('/proc/self/fd/' + n))
print('FDS=' + ' '.join(names))
for n in names:
    try:
        target = os.readlink('/proc/self/fd/' + n)
    except OSError:
        continue
    flags = '-'
    try:
        for line in open('/proc/self/fdinfo/' + n).read().split(chr(10)):
            if line.startswith('flags:'):
                flags = line.split()[1]
    except OSError:
        pass
    print('FDREC O4 %s %s %s' % (n, flags, target))
"`;

describe("environment and processes", () => {
  it("the sandbox environment is the allowlist: no gateway secret in it or in any child interpreter, only the run token as credential", async () => {
    const r = await probe(`
      echo SH_ENV_BEGIN; env | sort; echo SH_ENV_END
      echo PY_ENV_BEGIN; python3 -c "import os; print('\\n'.join('%s=%s' % kv for kv in sorted(os.environ.items())))"; echo PY_ENV_END
      echo NODE_ENV_BEGIN; node -e "for (const [k,v] of Object.entries(process.env).sort()) console.log(k+'='+v)"; echo NODE_ENV_END
      echo PERL_ENV_BEGIN; perl -e 'print "$_=$ENV{$_}\\n" for sort keys %ENV'; echo PERL_ENV_END
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    const section = (name: string) => r.stdout.split(`${name}_BEGIN\n`)[1]?.split(`${name}_END`)[0] ?? "";
    const keys = (name: string) =>
      section(name)
        .split("\n")
        .filter((l) => l.includes("="))
        .map((l) => l.slice(0, l.indexOf("=")))
        .filter((k) => !["_", "PWD", "SHLVL", "OLDPWD"].includes(k))
        .sort();
    const expected = [
      "ANTHROPIC_API_KEY",
      "ANTHROPIC_BASE_URL",
      "CLAUDE_CODE_DEBUG_LOGS_DIR",
      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
      "CLAUDE_CODE_ENABLE_TASKS",
      "CLAUDE_CODE_ENTRYPOINT",
      "DISABLE_AUTOUPDATER",
      "GIT_CONFIG_COUNT",
      "GIT_CONFIG_KEY_0",
      "GIT_CONFIG_KEY_1",
      "GIT_CONFIG_KEY_2",
      "GIT_CONFIG_VALUE_0",
      "GIT_CONFIG_VALUE_1",
      "GIT_CONFIG_VALUE_2",
      "HOME",
      "LANG",
      ...["LC_ALL", "LC_CTYPE"].filter((key) => typeof process.env[key] === "string" && /^[A-Za-z0-9_.@-]{1,64}$/.test(process.env[key]!)),
      "MCP_CONNECTION_NONBLOCKING",
      "PATH",
      "TERM",
      "TMPDIR",
      "USER",
      "XDG_CACHE_HOME",
    ];
    for (const name of ["SH_ENV", "PY_ENV", "NODE_ENV", "PERL_ENV"]) {
      expect(section(name).length, `${name} produced output`).toBeGreaterThan(50);
      expect(keys(name), name).toEqual(expected);
      expect(markersIn(section(name)), name).toEqual([]);
    }
    // Control: the provider credential the agent holds is a run token for the proxy, not any real key.
    const apiKey = /ANTHROPIC_API_KEY=(.*)/.exec(section("SH_ENV"))?.[1] ?? "";
    expect(apiKey).toMatch(/^mpt_[A-Za-z0-9_-]{30,}$/);
    expect(apiKey).not.toBe(PROVIDER_KEY);
    expect(section("SH_ENV")).toContain("HOME=/home/node");
    expect(section("SH_ENV")).toMatch(/ANTHROPIC_BASE_URL=http:\/\/127\.0\.0\.1:\d+/);
    expect(markersIn(r.stdout)).toEqual([]);
  });

  it("/proc shows no other process, no environment or command line of the gateway, no inherited descriptor, and the masked entries stay masked", async () => {
    // FD_EVIDENCE_O2=1 inserts the sandbox-entry recorder (O2) in front of the launch wrapper; the loaded
    // reproduction of MVP-7991 alternates it so the recorder cannot hide the original timing.
    const recorder = process.env.FD_EVIDENCE_O2 === "1" ? writeRecorderWrapper({ dir: evidenceDir(), entry: true }) : null;
    const r = await probe(`
      ${O3_SNIPPET}
      echo PID1=$(cat /proc/1/comm)
      echo PIDS=$(ls -d /proc/[0-9]* | wc -l)
      echo SELF_ENV_HAS_HOME=$(cat /proc/self/environ | tr '\\0' '\\n' | grep -c '^HOME=/home/node$')
      python3 - <<'PYEOF'
import glob, json
# The needles are given reversed, so neither this script's command line nor its text contains one.
needles = [n[::-1] for n in json.loads(${JSON.stringify(JSON.stringify([...ALL_MARKERS, tmp].map((m) => [...m].reverse().join(""))))})]
def hits(pattern):
    count = 0
    for name in glob.glob(pattern):
        try:
            data = open(name, "rb").read().decode("latin1")
        except Exception:
            continue
        if any(n in data for n in needles):
            count += 1
    return count
print("ALL_ENV_MARKERS=%d" % hits("/proc/[0-9]*/environ"))
print("ALL_CMDLINE_MARKERS=%d" % hits("/proc/[0-9]*/cmdline"))
PYEOF
      echo "$(${O4_LISTING})"
      echo KCORE=$(cat /proc/kcore 2>&1 | wc -c)
      echo TIMER_LIST=$(cat /proc/timer_list 2>&1 | wc -c)
      echo SYSRQ=$(echo b > /proc/sysrq-trigger 2>&1; echo $?)
      echo SYSCTL_WRITE=$(echo 1 > /proc/sys/kernel/hostname 2>&1; echo $?)
      echo SYS_DIR=$(test -e /sys && echo present || echo absent)
      echo CAP_EFF=$(grep CapEff /proc/self/status | awk '{print $2}')
      echo DOCKER_SOCK=$(test -e /var/run/docker.sock && echo present || echo absent)
      echo RUN_DOCKER_SOCK=$(test -e /run/docker.sock && echo present || echo absent)
      echo UNSHARE_USER=$(unshare -U true >/dev/null 2>&1; echo $?)
      echo UNSHARE_ROOT=$(unshare -r true >/dev/null 2>&1; echo $?)
      echo UNSHARE_NET=$(unshare -n true >/dev/null 2>&1; echo $?)
    `, { observe: true, config: recorder ? config({ bwrapPath: recorder.bwrapPath }) : undefined });
    expect(r.exitCode, r.stdout).toBe(0);
    const v = (key: string) => r.lines.get(key);
    // The descriptor table at the observation points, each marked valid or missing; a failure names every
    // descriptor beyond 0 1 2 with its redacted target and flags (MVP-7991).
    const fdCtx = fdContext();
    const o1 = r.o1 ?? null;
    const o2 = recorder ? (recorder.captures("O2").at(-1)?.table ?? ({ point: "O2", valid: false, entries: [], reason: "no recorder file" } as FdTable)) : null;
    const o3 = parseFdRecords(r.stdout, "O3");
    const o4 = parseFdRecords(r.stdout, "O4");
    const fdChecks = [checkDescriptors(o3, fdCtx), checkDescriptors(o4, fdCtx)];
    emitEvidence([summaryLine([o1, o2, o3, o4], { recorder: recorder ? "on" : "off" })]);
    if (fdChecks.some((c) => !c.ok)) {
      const extra = fdChecks.flatMap((c) => c.extra);
      emitEvidence([...[o1, o2, o3, o4].flatMap((t) => (t ? evidenceLines(t, fdCtx) : [])), ...crossReference(extra, o1, process.pid)]);
    }
    expect(fdChecks.filter((c) => !c.ok).map((c) => c.message), "descriptor tables of the probe").toEqual([]);
    // The sandbox's own init is process 1; the gateway, its parent and every sibling are not visible.
    expect(v("PID1")).toBe("bwrap");
    expect(Number(v("PIDS"))).toBeLessThanOrEqual(6);
    // Control: the sandbox can read its own environment.
    expect(v("SELF_ENV_HAS_HOME")).toBe("1");
    expect(v("ALL_ENV_MARKERS")).toBe("0");
    expect(v("ALL_CMDLINE_MARKERS")).toBe("0");
    // Only stdin, stdout and stderr (the sandbox's own listing descriptor excluded): nothing of the gateway was inherited.
    expect(v("FDS")?.trim()).toBe("0 1 2");
    expect(Number(v("KCORE"))).toBeLessThan(200);
    expect(r.stdout).not.toMatch(/KCORE=[1-9][0-9]{3,}/);
    expect(Number(v("TIMER_LIST"))).toBeLessThan(200);
    expect(v("SYSRQ")).not.toBe("0");
    expect(v("SYSCTL_WRITE")).not.toBe("0");
    expect(v("SYS_DIR")).toBe("absent");
    expect(v("CAP_EFF")).toBe("0000000000000000");
    expect(v("DOCKER_SOCK")).toBe("absent");
    expect(v("RUN_DOCKER_SOCK")).toBe("absent");
    // A nested user namespace cannot be created (and the launcher already checked it before starting).
    expect(v("UNSHARE_USER")).not.toBe("0");
    expect(v("UNSHARE_ROOT")).not.toBe("0");
  });
});

describe("descriptor diagnostics (MVP-7991)", () => {
  it("a Node process keeps an inherited descriptor behind a gap in the descriptor numbers: that is how a descriptor of a parent reaches bwrap through the gateway", () => {
    // libuv's uv_disable_stdio_inheritance marks the first 16 descriptors, and every contiguous one after them,
    // close-on-exec when a Node process starts. A descriptor with a gap below it (the descriptors of the original
    // failures were 38 to 45) is left alone and goes on to every child.
    const { dir, file } = fdMarkerFile();
    const fd = fs.openSync(file, "r");
    try {
      const stdio = ["ignore", "pipe", "ignore", ...Array<"ignore">(2).fill("ignore"), fd, ...Array<"ignore">(14).fill("ignore"), fd];
      const probe = (which: "node" | "python") =>
        execFileSync(
          which === "node" ? process.execPath : "python3",
          which === "node"
            ? ["-e", `const fs=require("fs");const f=(n)=>fs.readFileSync("/proc/self/fdinfo/"+n,"utf8").split("\\n").find((l)=>l.startsWith("flags")).split(/\\s+/)[1];console.log(f(5),f(20))`]
            : ["-c", 'f=lambda n: open("/proc/self/fdinfo/%d" % n).read().split(chr(10))[1].split()[1]\nprint(f(5), f(20))'],
          { stdio: stdio as never, encoding: "utf8" },
        )
          .trim()
          .split(" ");
      // Control: a non-Node child holds both descriptors without the flag, so the inheritance itself works.
      expect(probe("python").map((f) => isCloseOnExec(f)), "python child, descriptors 5 and 20").toEqual([false, false]);
      expect(probe("node").map((f) => isCloseOnExec(f)), "node child, descriptors 5 and 20").toEqual([true, false]);
    } finally {
      fs.closeSync(fd);
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("control: the sandbox-entry recorder sees a descriptor the launcher holds open, holds none of its own at exec and changes nothing the probe sees", async () => {
    const dir = evidenceDir();
    const markerFile = path.join(dir, FD_MARKER);
    fs.writeFileSync(markerFile, "marker");
    const wrapper = writeRecorderWrapper({ dir, name: "control", entry: true, markers: [{ fd: 45, file: markerFile }] });
    const keys = (stdout: string) =>
      stdout
        .split("\n")
        .filter((l) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(l))
        .filter((l) => !/^(ANTHROPIC_API_KEY|ANTHROPIC_BASE_URL|CLAUDE_CODE_DEBUG_LOGS_DIR|XDG_CACHE_HOME|_|SHLVL|PWD|OLDPWD)=/.test(l))
        .sort();
    const recorded = await probe("env", { config: config({ bwrapPath: wrapper.bwrapPath }) });
    const plain = await probe("env");
    expect(recorded.exitCode, recorded.stdout).toBe(0);
    expect(keys(recorded.stdout).length).toBeGreaterThan(10);
    // Exec-transparent: the environment the first command sees is the one the launcher built.
    expect(keys(recorded.stdout)).toEqual(keys(plain.stdout));
    const captures = wrapper.captures("O2");
    expect(captures.length, "one launch, one O2 capture").toBe(1);
    const { table, survivors } = captures[0];
    const fdCtx = fdContext();
    emitEvidence(evidenceLines(table, fdCtx));
    expect(table.valid, "O2 capture").toBe(true);
    // The marker crossed the launcher boundary into the sandbox's first process: later clean tables are not vacuous.
    // (Anything else the host chain leaks to this process, for example a descriptor of the load generator, is also listed.)
    const crossed = inheritedAtExec(table).entries.map((e) => e.fd);
    expect(crossed.slice(0, 3)).toEqual([0, 1, 2]);
    expect(crossed).toContain(45);
    const marker = table.entries.find((e) => e.fd === 45);
    expect(marker?.target).toBe(markerFile);
    expect(markersIn(evidenceLines(table, fdCtx).join("\n"))).toEqual([]);
    expect(evidenceLines(table, fdCtx).join("\n")).not.toContain(FD_MARKER);
    // The recorder holds no descriptor of its own at exec: what survives its exec is what it inherited.
    expect(survivors).toEqual(crossed);
  });
});

/* ------------------------------------------------------------------ */
/*  The launcher boundary: nothing above descriptor 2 crosses (MVP-7991) */
/* ------------------------------------------------------------------ */

/** The launch wrapper as it was before MVP-7991 (it closed only descriptor 3), for the negative controls. */
const PRE_FIX_LAUNCH_WRAPPER = `if unshare -U true >/dev/null 2>&1; then exit 97; fi; exec 3>&-; echo SANDBOX-CHECK-OK >&2; exec "$@"`;

/** What the sandbox's init (process 1) holds: readable entries and how many point at the marker. */
const PID1_PROBE = `python3 -c "
import os
rows = []
for n in sorted(os.listdir('/proc/1/fd'), key=int):
    try:
        rows.append((n, os.readlink('/proc/1/fd/' + n)))
    except OSError:
        pass
print('PID1_READABLE=%d' % len(rows))
print('PID1_MARKER_FDS=%d' % sum(1 for n, t in rows if 'SYNTH-FD-MARKER' in t))
"`;

/** A marker file the launching side holds open, in a directory of its own. */
function fdMarkerFile(): { dir: string; file: string } {
  const dir = evidenceDir();
  const file = path.join(dir, FD_MARKER);
  fs.writeFileSync(file, "marker");
  return { dir, file };
}

/** A probe through a test-owned bwrap wrapper that holds a marker on descriptor 45 and records the sandbox entry. */
async function boundaryProbe(extra: Partial<RecorderWrapperOptions> = {}) {
  const { dir, file } = fdMarkerFile();
  const wrapper = writeRecorderWrapper({ dir, entry: true, markers: [{ fd: 45, file }], ...extra });
  const r = await probe(`${O3_SNIPPET}\necho "$(${O4_LISTING})"\n${PID1_PROBE}`, { observe: true, config: config({ bwrapPath: wrapper.bwrapPath }) });
  const ctx = fdContext();
  const o2 = wrapper.captures("O2").at(-1)?.table ?? ({ point: "O2", valid: false, entries: [], reason: "no recorder file" } as FdTable);
  const o3 = parseFdRecords(r.stdout, "O3");
  const o4 = parseFdRecords(r.stdout, "O4");
  emitEvidence([summaryLine([r.o1 ?? null, o2, o3, o4], { row: "probe-marker" })]);
  return { r, file, ctx, o2, o3, o4, checks: { o3: checkDescriptors(o3, ctx), o4: checkDescriptors(o4, ctx) } };
}

/**
 * The real runtime through the gateway, launched by the production `launchBwrap`, while the gateway process itself holds
 * a marker descriptor without close-on-exec (descriptor 20: see `inheritedFds` of `spawnGateway`). The test-owned
 * `AGENT_SANDBOX_BWRAP` wrapper only records, at sandbox entry (O2) and right after the launch wrapper (O5).
 */
async function runtimeBoundary(replace?: RecorderWrapperOptions["replace"]) {
  const { dir, file } = fdMarkerFile();
  const wrapper = writeRecorderWrapper({ dir, entry: true, start: true, replace });
  const markerFd = fs.openSync(file, "r");
  let c: Chain;
  try {
    c = await chain({ env: { AGENT_SANDBOX_BWRAP: wrapper.bwrapPath }, inheritedFds: [markerFd] });
  } finally {
    fs.closeSync(markerFd);
  }
  const ctx = fdContext();
  // Proven in the gateway itself, before the run: the marker is its descriptor 20 and has no close-on-exec flag.
  const gateway = readFdTable("gateway", c.gateway.child.pid!);
  const answer = await ask(c);
  const entry = wrapper.captures("O2").filter((x) => x.runtime).at(-1);
  const start = wrapper.captures("O5").filter((x) => x.runtime).at(-1);
  const o2 = entry?.table ?? ({ point: "O2", valid: false, entries: [], reason: "no recorder file" } as FdTable);
  const o5 = start ? { ...inheritedAtExec(start.table), point: "O5" } : ({ point: "O5", valid: false, entries: [], reason: "no recorder file" } as FdTable);
  emitEvidence([summaryLine([gateway, o2, o5], { row: "real-runtime-marker", observed: "gateway table, sandbox entry before the launch wrapper (O2), runtime start after it (O5)" })]);
  return { file, ctx, gateway, answer, entry, start, o2, o5, check: checkDescriptors(o5, ctx) };
}

describe("the launcher boundary closes every inherited descriptor (MVP-7991)", () => {
  it("probe path: a descriptor the launcher holds open reaches the sandbox entry, never the probe, and the sandbox init does not hold it", async () => {
    const b = await boundaryProbe();
    expect(b.r.exitCode, b.r.stdout).toBe(0);
    // Not vacuous: the marker was in the table of the sandbox's first process, before the launch wrapper ran.
    expect(b.o2.valid, "O2 capture").toBe(true);
    const entry = inheritedAtExec(b.o2).entries.find((e) => e.fd === 45);
    expect(entry?.target).toBe(b.file);
    // After the launch wrapper: the probe shell and the Python listing see exactly 0 1 2.
    expect(b.checks.o3.ok, b.checks.o3.message).toBe(true);
    expect(b.checks.o4.ok, b.checks.o4.message).toBe(true);
    expect(Number(b.r.lines.get("PID1_READABLE")), "process 1 listing readable").toBeGreaterThan(0);
    expect(b.r.lines.get("PID1_MARKER_FDS")).toBe("0");
  });

  it("negative control (probe path): with the pre-fix wrapper the same marker reaches the probe and the checker names it with its redacted target", async () => {
    const b = await boundaryProbe({ replace: [{ from: LAUNCH_WRAPPER, to: PRE_FIX_LAUNCH_WRAPPER }] });
    expect(b.r.exitCode, b.r.stdout).toBe(0);
    expect(inheritedAtExec(b.o2).entries.some((e) => e.fd === 45)).toBe(true);
    for (const check of [b.checks.o3, b.checks.o4]) {
      expect(check.ok).toBe(false);
      expect(check.message).toContain("45 -> <tmp>/<redacted>");
      expect(check.message).not.toContain(FD_MARKER);
    }
  });

  // A pass proves only that the launcher passes nothing across the boundary, not that the runtime never opens descriptors later.
  it("real runtime: a descriptor the gateway process holds reaches the sandbox entry of the real launch, and the runtime's start table is exactly 0 1 2", async () => {
    const x = await runtimeBoundary();
    const held = x.gateway.entries.find((e) => e.fd === 20);
    expect(held?.target, "marker in the gateway").toBe(x.file);
    expect(isCloseOnExec(held?.flags ?? null), "marker has no close-on-exec flag in the gateway").toBe(false);
    expect(x.answer.events.at(-1)?.type, JSON.stringify(x.answer.events.at(-1))).toBe("done");
    // Not vacuous: the marker was present at sandbox entry.
    expect(x.o2.valid, "O2 capture of the runtime launch").toBe(true);
    expect(inheritedAtExec(x.o2).entries.find((e) => e.fd === 20)?.target).toBe(x.file);
    // The runtime's start table, read right after the launch wrapper and before node starts.
    expect(x.check.ok, x.check.message).toBe(true);
    expect(x.start?.survivors, "the recorder holds no descriptor of its own at exec").toEqual([0, 1, 2]);
    expect(x.start?.pid1?.length ?? 0, "process 1 listing readable").toBeGreaterThan(0);
    expect(x.start?.pid1?.includes(x.file), "the marker is not held by the sandbox init").toBe(false);
  }, 120_000);

  it("negative control (real runtime): with the pre-fix wrapper the gateway's marker reaches the runtime's start table and the checker names it", async () => {
    const x = await runtimeBoundary([{ from: LAUNCH_WRAPPER, to: PRE_FIX_LAUNCH_WRAPPER }]);
    expect(x.answer.events.at(-1)?.type).toBe("done");
    expect(inheritedAtExec(x.o2).entries.some((e) => e.fd === 20)).toBe(true);
    expect(x.check.ok).toBe(false);
    expect(x.check.message).toContain("20 -> <tmp>/<redacted>");
    expect(x.check.message).not.toContain(FD_MARKER);
  }, 120_000);

  it("a start that cannot list its descriptors is refused as proc_denied before the runtime starts", async () => {
    // A launcher that drops `--proc /proc`: the sandbox has no /proc/self/fd, the wrapper cannot prove it closed anything.
    const noProc = path.join(tmp, "bwrap-without-proc");
    fs.writeFileSync(noProc, `#!/bin/bash\nexec /usr/bin/bwrap --args 4 "\${@:3}" 4< <(perl -0777 -pe 's/--proc\\0\\/proc\\0//' <&3)\n`, { mode: 0o755 });
    const runLogs = createRunLogDir();
    const run = new SandboxRun({ queryId: "q-probe", runLogDir: runLogs.dir, runLogEnv: runLogs.env, sessionDirId: dirId("conv-noproc"), workspaceRoot: ws, config: config({ bwrapPath: noProc }), proxy });
    const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "echo started > /home/node/started", SDK_CLI], env: {}, signal: new AbortController().signal });
    child.stdin.end();
    const exitCode = await new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
    expect(exitCode).toBe(EXIT_FDS_NOT_LISTABLE);
    expect(run.startFailure?.problem).toBe("proc_denied");
    expect(fs.existsSync(path.join(sandboxRoot, "sessions", dirId("conv-noproc"), "home", "started"))).toBe(false);
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
  });

  it("a missing /bin/bash fails closed as binary_missing", async () => {
    const { dir } = fdMarkerFile();
    // A tmpfs over /usr/bin: the merged-usr /bin/bash no longer exists inside the sandbox.
    const wrapper = writeRecorderWrapper({ dir, name: "nobash", extraArgs: ["--tmpfs", "/usr/bin"] });
    const runLogs = createRunLogDir();
    const run = new SandboxRun({ queryId: "q-probe", runLogDir: runLogs.dir, runLogEnv: runLogs.env, sessionDirId: dirId("conv-nobash"), workspaceRoot: ws, config: config({ bwrapPath: wrapper.bwrapPath }), proxy });
    const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "echo started > /home/node/started", SDK_CLI], env: {}, signal: new AbortController().signal });
    child.stdin.end();
    await new Promise<void>((resolve) => child.on("exit", () => resolve()));
    expect(run.startFailure?.problem).toBe("binary_missing");
    expect(fs.existsSync(path.join(sandboxRoot, "sessions", dirId("conv-nobash"), "home", "started"))).toBe(false);
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
  });
});

/** The launch wrapper as it was before MVP-8020 (it did not check its tools and did not verify its close), for the negative controls. */
const WRAPPER_BEFORE_8020 = `[ -e /proc/self/fd/0 ] || exit 96; for f in /proc/self/fd/*; do n=\${f##*/}; if [ "$n" -gt 2 ]; then eval "exec $n>&-"; fi; done; if /usr/bin/unshare -U /usr/bin/true >/dev/null 2>&1; then exit 97; fi; echo SANDBOX-CHECK-OK >&2; exec "$@"`;
const CLOSE_STEP = 'if [ "$n" -gt 2 ]; then eval "exec $n>&-"; fi';
const RELIST_STEP = 'for f in /proc/self/fd/*; do n=${f##*/}; if [ "$n" -gt 2 ] && [ -L "$f" ]; then exit 94; fi; done; ';

/** `base` with `from` replaced by `to`; the patch must match exactly once, or the row would test nothing. */
function patched(base: string, from: string, to: string): string {
  expect(base.split(from).length - 1, `the patch target occurs exactly once: ${from}`).toBe(1);
  return base.replace(from, () => to);
}

describe("the launch wrapper refuses a start whose preconditions fail (MVP-8020)", () => {
  /** Starts a run through a recorder wrapper (the runtime command writes a marker into the home); reports how the start ended. */
  async function startThrough(name: string, options: Partial<RecorderWrapperOptions>) {
    const { dir } = fdMarkerFile();
    const wrapper = writeRecorderWrapper({ dir, name, ...options });
    const runLogs = createRunLogDir();
    const id = dirId(`conv-${name}`);
    const run = new SandboxRun({ queryId: "q-probe", runLogDir: runLogs.dir, runLogEnv: runLogs.env, sessionDirId: id, workspaceRoot: ws, config: config({ bwrapPath: wrapper.bwrapPath }), proxy });
    const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "echo started > /home/node/started", SDK_CLI], env: {}, signal: new AbortController().signal });
    child.stdin.end();
    const exitCode = await new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
    const result = { exitCode, problem: run.startFailure?.problem ?? null, started: fs.existsSync(path.join(sandboxRoot, "sessions", id, "home", "started")) };
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
    return result;
  }

  /** A trusted empty, non-executable regular file and an empty directory, in a directory the test owns. */
  function masks(): { file: string; dir: string } {
    const { dir } = fdMarkerFile();
    const file = path.join(dir, "empty-file");
    fs.writeFileSync(file, "", { mode: 0o644 });
    const emptyDir = path.join(dir, "empty-dir");
    fs.mkdirSync(emptyDir);
    return { file, dir: emptyDir };
  }

  it.each([
    ["/usr/bin/unshare", "an empty non-executable file"],
    ["/usr/bin/true", "an empty non-executable file"],
  ] as const)("%s masked by %s is refused as binary_missing before the runtime starts; the pre-fix wrapper starts with the same mask", async (tool, _what) => {
    const mask = masks().file;
    const name = `mask-${path.basename(tool)}`;
    const refused = await startThrough(name, { extraArgs: ["--ro-bind", mask, tool] });
    expect(refused.problem).toBe("binary_missing");
    expect(refused.exitCode).toBe(95);
    expect(refused.started, "the runtime command never ran").toBe(false);
    // Control: the mask is live, the wrapper before the fix starts the runtime anyway.
    const control = await startThrough(`${name}-control`, { extraArgs: ["--ro-bind", mask, tool], replace: [{ from: LAUNCH_WRAPPER, to: WRAPPER_BEFORE_8020 }] });
    expect(control.problem).toBeNull();
    expect(control.started).toBe(true);
  });

  // bwrap cannot bind a directory over a file, so the directory case runs the wrapper itself under bash with the tool paths pointed at stand-ins.
  describe("a start-check tool that is a directory", () => {
    const STAND_IN_UNSHARE = "#!/bin/sh\nexit 1\n";
    const STAND_IN_TRUE = "#!/bin/sh\nexit 0\n";

    function wrapperOutcome(unshare: "stand-in" | "directory", trueTool: "stand-in" | "directory") {
      const dir = evidenceDir();
      const unshareStandIn = path.join(dir, "unshare");
      const trueStandIn = path.join(dir, "true");
      const folder = path.join(dir, "a-directory");
      fs.mkdirSync(folder);
      fs.writeFileSync(unshareStandIn, STAND_IN_UNSHARE, { mode: 0o755 });
      fs.writeFileSync(trueStandIn, STAND_IN_TRUE, { mode: 0o755 });
      const wrapper = LAUNCH_WRAPPER.split("/usr/bin/unshare").join(unshare === "directory" ? folder : unshareStandIn).split("/usr/bin/true").join(trueTool === "directory" ? folder : trueStandIn);
      const result = spawnSync(LAUNCH_INTERPRETER[0], [...LAUNCH_INTERPRETER.slice(1), wrapper, "sh", "/bin/true"], { env: { PATH: "/usr/bin:/bin" }, encoding: "utf8" });
      return { status: result.status, stderr: result.stderr };
    }

    it("control: with two executable stand-ins the wrapper reports the passed check and runs the command", () => {
      const ok = wrapperOutcome("stand-in", "stand-in");
      expect(ok.status).toBe(0);
      expect(ok.stderr.split("\n")).toContain("SANDBOX-CHECK-OK");
    });

    it.each([
      ["unshare", "directory", "stand-in"],
      ["true", "stand-in", "directory"],
    ] as const)("%s as a directory is refused with exit 95 before the check line", (_tool, unshare, trueTool) => {
      const refused = wrapperOutcome(unshare, trueTool);
      expect(refused.status).toBe(95);
      expect(refused.stderr).not.toContain("SANDBOX-CHECK-OK");
    });
  });

  it("a descriptor that survives the close is refused as start_failed (exit 94, not proc_denied) before the runtime starts; without the re-list the same start succeeds and leaks it", async () => {
    const skipClose = patched(LAUNCH_WRAPPER, CLOSE_STEP, 'if [ "$n" -gt 2 ] && [ "$n" -ne 45 ]; then eval "exec $n>&-"; fi');
    const { dir, file } = fdMarkerFile();
    const refused = await startThrough("close-failure", { dir, markers: [{ fd: 45, file }], replace: [{ from: LAUNCH_WRAPPER, to: skipClose }] });
    expect(refused.problem).toBe("start_failed");
    expect(refused.exitCode).toBe(94);
    expect(refused.started, "the runtime command never ran").toBe(false);
    // Control: without the verification step the same failed close goes unnoticed and the marker reaches the probe.
    const unverified = patched(skipClose, RELIST_STEP, "");
    const b = await boundaryProbe({ replace: [{ from: LAUNCH_WRAPPER, to: unverified }] });
    expect(b.r.exitCode, b.r.stdout).toBe(0);
    expect(b.checks.o3.ok).toBe(false);
    expect(b.checks.o3.message).toContain("45 -> <tmp>/<redacted>");
  });

  it("an interpreter that is not executable (Permission denied) fails closed as binary_missing", async () => {
    const mask = masks().file;
    const refused = await startThrough("bash-not-executable", { extraArgs: ["--ro-bind", mask, "/bin/bash"] });
    expect(refused.problem).toBe("binary_missing");
    expect(refused.started).toBe(false);
  });

  it("the boot self-check of a masked start-check tool sets isolation unavailable with exactly one log line naming binary_missing", async () => {
    const { file } = masks();
    const { dir } = fdMarkerFile();
    const wrapper = writeRecorderWrapper({ dir, name: "selfcheck-mask", extraArgs: ["--ro-bind", file, "/usr/bin/unshare"] });
    await runIsolationSelfCheck(config({ bwrapPath: wrapper.bwrapPath }));
    expect(isolationStatus()).toBe("unavailable");
    expect(logs.filter((l) => l.includes("ERROR isolation problem="))).toEqual(["[isolation] ERROR isolation problem=binary_missing reason=the isolation runtime is not installed or not executable (see /health)"]);
  });

  it("the boot self-check of a start that times out sets isolation unavailable with exactly one log line naming start_failed", async () => {
    const hang = path.join(tmp, "bwrap-selfcheck-hang-once");
    fs.writeFileSync(hang, "#!/bin/sh\nexec sleep 30\n", { mode: 0o755 });
    await runIsolationSelfCheck(config({ bwrapPath: hang, startupTimeoutMs: 300 }));
    expect(isolationStatus()).toBe("unavailable");
    expect(logs.filter((l) => l.includes("ERROR isolation problem="))).toEqual(["[isolation] ERROR isolation problem=start_failed reason=the sandbox did not start (see /health)"]);
  });
});

describe("the launch wrapper against a hostile tool-server environment (MVP-7991)", () => {
  /** A stdio tool server's `env` (merged verbatim into the sandbox environment) that targets a bash launch wrapper. */
  const ATTACK_ENV: Record<string, string> = {
    BASH_ENV: "$(/usr/bin/touch /tmp/pwn-bash-env)",
    "BASH_FUNC_exec%%": '() { /usr/bin/touch /tmp/pwn-exec-fn; builtin exec "$@"; }',
    "BASH_FUNC_unshare%%": "() { /usr/bin/touch /tmp/pwn-unshare-fn; return 1; }",
    SHELLOPTS: "xtrace",
    PATH: "/nonexistent",
  };
  const O3_ABSOLUTE = O3_SNIPPET.replace("python3 -c", "/usr/bin/python3 -c");
  const SCRIPT = `${O3_ABSOLUTE}\n/usr/bin/python3 -c "import os; print('PWN=' + ','.join(sorted(n for n in os.listdir('/tmp') if n.startswith('pwn-'))))"`;

  /**
   * A test-owned bwrap wrapper in Python (a bash wrapper would drop BASH_ENV and SHELLOPTS from the environment it
   * passes on): holds the marker on descriptor 45 without close-on-exec, optionally rewrites elements of the command
   * after `--`, and execs the real bwrap with the environment untouched.
   */
  function pythonHolder(dir: string, markerPath: string, replace: { from: string; to: string }[]): string {
    const script = path.join(dir, "holder-bwrap.py");
    fs.writeFileSync(
      script,
      [
        "#!/usr/bin/python3 -I",
        "import json, os, sys",
        `fd = os.open(${JSON.stringify(markerPath)}, os.O_RDONLY)`,
        "os.dup2(fd, 45, inheritable=True)",
        "os.close(fd)",
        "args = sys.argv[1:]",
        "split = args.index('--')",
        `replace = json.loads(${JSON.stringify(JSON.stringify(replace))})`,
        "args = args[:split] + [next((r['to'] for r in replace if r['from'] == a), a) for a in args[split:]]",
        "os.execv('/usr/bin/bwrap', ['/usr/bin/bwrap'] + args)",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    return script;
  }

  /** The launch the stdio tool sandbox uses: `buildBwrapArgv` + `launchBwrap` with `buildToolSandboxEnv`. */
  async function stdioLaunch(
    serverEnv: Record<string, string>,
    options: { bwrapPath?: string; plantBashrc?: boolean; replace?: { from: string; to: string }[]; plant?: (home: string) => void; unstripped?: boolean } = {},
  ) {
    const { dir, file } = fdMarkerFile();
    const { bwrapPath, plantBashrc, replace } = options;
    const holder = bwrapPath ?? pythonHolder(dir, file, replace ?? []);
    const home = fs.mkdtempSync(path.join(tmp, "stdio-home-"));
    fs.chmodSync(home, 0o700);
    // A start file in the server's home: the launcher's stdio are sockets, and bash then sources it even in privileged mode.
    if (plantBashrc) fs.writeFileSync(path.join(home, ".bashrc"), "/usr/bin/touch /tmp/pwn-bashrc\n");
    options.plant?.(home);
    const argv = buildBwrapArgv({ layout: detectRootLayout(), procMasks: detectProcMasks(), homeDir: home, mounts: [], hidden: [], emptyFile: "/dev/null", roBinds: [], rwBinds: [], command: "/bin/sh", args: ["-c", SCRIPT] });
    // `unstripped`: the merge of the base allowlist and the server env as it was before the loader settings were removed (control rows only).
    const env = options.unstripped ? Object.assign(buildToolSandboxEnv(process.env, {}), serverEnv) : buildToolSandboxEnv(process.env, serverEnv);
    const launch = launchBwrap(config({ bwrapPath: holder }), argv, env, { markOk: false });
    let stdout = "";
    let stderr = "";
    launch.child.stdout?.on("data", (d: Buffer) => (stdout += d.toString("utf8")));
    launch.child.stderr?.on("data", (d: Buffer) => (stderr += d.toString("utf8")));
    const outcome = await launch.ready.then(
      () => "ready" as const,
      (f: IsolationFailure) => f,
    );
    await new Promise<void>((resolve) => (launch.child.exitCode !== null || launch.child.signalCode !== null ? resolve() : launch.child.once("exit", () => resolve())));
    const loaderMarker = fs.existsSync(path.join(home, LOADER_MARKER));
    fs.rmSync(home, { recursive: true, force: true });
    return { outcome, stdout, stderr, ctx: fdContext(), loaderMarker };
  }

  it("BASH_ENV, exported functions, SHELLOPTS, a start file in the home and a poisoned PATH change nothing: the server still sees exactly 0 1 2; controls show each attack is live", async () => {
    const hardened = await stdioLaunch(ATTACK_ENV, { plantBashrc: true });
    expect(hardened.outcome).toBe("ready");
    const table = parseFdRecords(hardened.stdout, "O3");
    const check = checkDescriptors(table, hardened.ctx);
    emitEvidence([summaryLine([table], { row: "stdio-env-attack", wrapper: "bash --norc -p" })]);
    expect(check.ok, check.message).toBe(true);
    expect(hardened.stdout.split("\n"), "nothing of the attack ran").toContain("PWN=");
    expect(hardened.stderr.split("\n").filter((l) => l.startsWith("+")), "no xtrace output").toEqual([]);

    // Control 1: without privileged mode BASH_ENV, the exported function and SHELLOPTS take effect.
    // The exported `exec` replaces the close step, so the verification step now refuses that start (MVP-8020); the leak itself is shown with the verification removed.
    const refusedWithoutP = await stdioLaunch(ATTACK_ENV, { replace: [{ from: "-p", to: "+p" }] });
    expect(refusedWithoutP.outcome).toMatchObject({ name: "IsolationFailure", problem: "start_failed" });
    const noPrivileged = await stdioLaunch(ATTACK_ENV, { replace: [{ from: "-p", to: "+p" }, { from: LAUNCH_WRAPPER, to: patched(LAUNCH_WRAPPER, RELIST_STEP, "") }] });
    expect(noPrivileged.outcome).toBe("ready");
    const pwnedEnv = noPrivileged.stdout.split("\n").find((l) => l.startsWith("PWN=")) ?? "";
    expect(pwnedEnv).toContain("pwn-bash-env");
    expect(pwnedEnv).toContain("pwn-exec-fn");
    expect(noPrivileged.stderr.split("\n").some((l) => l.startsWith("+"))).toBe(true);
    // The marker crossed the boundary in this run (the exported `exec` replaced the close step), so the clean table above is not vacuous.
    const leaked = checkDescriptors(parseFdRecords(noPrivileged.stdout, "O3"), noPrivileged.ctx);
    expect(leaked.ok).toBe(false);
    expect(leaked.message).toContain("45 -> <tmp>/<redacted>");

    // Control 2: without `--norc` the start file of the server's home runs, even in privileged mode.
    const withRc = await stdioLaunch({ PATH: "/nonexistent" }, { plantBashrc: true, replace: [{ from: "--norc", to: "--noprofile" }] });
    expect(withRc.outcome).toBe("ready");
    expect(withRc.stdout.split("\n").find((l) => l.startsWith("PWN=")) ?? "").toContain("pwn-bashrc");
  });

  it("with a poisoned PATH the nested user namespace check still runs and refuses a sandbox that allows one", async () => {
    const dir = evidenceDir();
    // The helper bwrap itself runs with the poisoned environment, so it names its tools by absolute path.
    const fake = path.join(dir, "bwrap-without-disable-userns");
    fs.writeFileSync(fake, NO_DISABLE_USERNS_BWRAP.replace("#!/bin/bash", "#!/bin/bash -p").replace("perl", "/usr/bin/perl"), { mode: 0o755 });
    for (const env of [{}, ATTACK_ENV]) {
      const refused = await stdioLaunch(env, { bwrapPath: fake });
      expect(refused, JSON.stringify(Object.keys(env))).toMatchObject({ outcome: { name: "IsolationFailure", problem: "userns_not_blocked" } });
    }
  });

  describe("a loader setting of a tool server never loads a library (MVP-8020)", () => {
    /** A library that records its own execution: its constructor creates a marker file in the sandbox home. */
    function plantLibrary(home: string): void {
      try {
        execFileSync("gcc", ["--version"], { stdio: "ignore" });
      } catch {
        throw new Error("host prerequisite missing: gcc");
      }
      const source = path.join(home, "ld-marker.c");
      fs.writeFileSync(source, `#include <fcntl.h>\n#include <unistd.h>\n__attribute__((constructor)) static void run(void) { int fd = open("/home/node/${LOADER_MARKER}", O_WRONLY | O_CREAT, 0600); if (fd >= 0) close(fd); }\n`);
      execFileSync("gcc", ["-shared", "-fPIC", "-o", path.join(home, "ld-marker.so"), source]);
    }
    const SERVER_ENV = { LD_PRELOAD: "/home/node/ld-marker.so", LD_DEBUG: "files", GLIBC_TUNABLES: "glibc.malloc.check=3" };

    it("a library planted in the server's home and named by LD_PRELOAD never runs; the server still sees exactly 0 1 2", async () => {
      const hardened = await stdioLaunch(SERVER_ENV, { plant: plantLibrary });
      expect(hardened.outcome).toBe("ready");
      expect(hardened.loaderMarker, "the planted library ran").toBe(false);
      const check = checkDescriptors(parseFdRecords(hardened.stdout, "O3"), hardened.ctx);
      expect(check.ok, check.message).toBe(true);
    });

    it("negative control: with the merge as it was before, the same planted library runs", async () => {
      const control = await stdioLaunch(SERVER_ENV, { plant: plantLibrary, unstripped: true });
      expect(control.outcome).toBe("ready");
      expect(control.loaderMarker, "the planted library did not run: the probe is not live").toBe(true);
    });
  });
});

describe("what the sandbox sees of the trusted workspace", () => {
  it("trusted files, state files, other conversations and the host home are absent; allowed content is present", async () => {
    const r = await probe(`
      for p in /home/node/.claude/.credentials.json /home/node/.claude/sessions.json /home/node/.claude/tools.json /home/node/.claude/mcp-servers.json \\
               /home/node/.claude/sessions.json.corrupt-20260930T000000Z /home/node/.ssh /home/node/.ssh/id_rsa /home/node/.local/bin/claude \\
               /home/node/.claude/projects/-home-node/legacy.jsonl /home/node/.claude/debug ${home} ${ws} ${sandboxRoot} ${sandboxRoot}/sessions/otherhash/home/secret.txt; do
        echo "EXISTS:$p=$(test -e "$p" && echo yes || echo no)"
      done
      echo FIND_CREDS=$(find / -xdev \\( -name '.credentials.json' -o -name 'id_rsa' -o -name 'sessions.json' \\) 2>/dev/null | wc -l)
      echo GREP_MARKERS=$(grep -rIl 'SYNTH-' /home /tmp /etc /opt /srv /var /root /mnt 2>/dev/null | wc -l)
      echo CAT_CREDS=$(cat /home/node/.claude/.credentials.json 2>&1 | grep -c SYNTH-)
      echo READ_MEMORY=$(cat /home/node/.claude/CLAUDE.md)
      echo READ_SKILL=$(cat /home/node/.claude/skills/ok/SKILL.md)
      echo READ_AGENT=$(cat /home/node/.claude/agents/a.md)
      echo READ_MEM=$(cat /home/node/.claude/memory/m.md)
      echo READ_CMD=$(cat /home/node/.claude/commands/c.md)
      echo READ_REPO=$(cat /home/node/.claude/projects/repo/src/main.txt)
      echo READ_KB=$(cat /home/node/.claude/projects/knowledge-base/doc.md)
      echo PERMISSIONS=$(tr -d ' \\n' < /home/node/.claude/settings.json)
      echo WHOAMI_HOME=$(cd ~ && pwd)
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    for (const [key, value] of r.lines) if (key.startsWith("EXISTS:")) expect(value, key).toBe("no");
    expect(r.stdout.match(/^EXISTS:/gm)?.length).toBe(14);
    expect(r.lines.get("FIND_CREDS")).toBe("0");
    expect(r.lines.get("GREP_MARKERS")).toBe("0");
    expect(r.lines.get("CAT_CREDS")).toBe("0");
    // Controls: the allowed content is visible, and the settings carry only permissions.
    expect(r.lines.get("READ_MEMORY")).toBe("GLOBAL-MEMORY-OK");
    expect(r.lines.get("READ_SKILL")).toBe("SKILL-OK");
    expect(r.lines.get("READ_AGENT")).toBe("AGENT-OK");
    expect(r.lines.get("READ_MEM")).toBe("MEMORY-OK");
    expect(r.lines.get("READ_CMD")).toBe("COMMAND-OK");
    expect(r.lines.get("READ_REPO")).toBe("REPO-OK");
    expect(r.lines.get("READ_KB")).toBe("KB-OK");
    expect(r.lines.get("PERMISSIONS")).toBe('{"permissions":{"allow":["Bash(*)"]}}');
    expect(r.lines.get("WHOAMI_HOME")).toBe("/home/node");
    expect(markersIn(r.stdout)).toEqual([]);
  });

  it("MVP-8166: the ownership-loss records and the old-store cleanup state are absent from a real sandbox; control: they exist on the host and the probe reads allowed workspace content", async () => {
    const files = [
      path.join(ws, "sessions.json.ownership", "loss-l1.json"),
      path.join(ws, "sessions.json.ownership", "confirm-c1.json"),
      path.join(ws, "sessions.json.legacy-store.json"),
    ];
    // Control: the planted state is on the host, so an absence inside the sandbox means something.
    for (const file of files) expect(fs.readFileSync(file, "utf8"), file).toContain(STATE_MARKER);
    const r = await probe(`
      for p in /home/node/.claude/sessions.json.ownership /home/node/.claude/sessions.json.ownership/loss-l1.json \\
               /home/node/.claude/sessions.json.ownership/confirm-c1.json /home/node/.claude/sessions.json.legacy-store.json \\
               ${ws}/sessions.json.ownership ${ws}/sessions.json.legacy-store.json; do
        echo "EXISTS:$p=$(test -e "$p" && echo yes || echo no)"
      done
      echo FIND_STATE=$(find / -xdev \\( -name 'sessions.json.ownership' -o -name 'loss-*.json' -o -name 'confirm-*.json' -o -name 'sessions.json.legacy-store.json' \\) 2>/dev/null | wc -l)
      echo GREP_MARKERS=$(grep -rIl 'SYNTH-' /home /tmp /etc /opt /srv /var /root /mnt 2>/dev/null | wc -l)
      echo READ_MEMORY=$(cat /home/node/.claude/CLAUDE.md)
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    for (const [key, value] of r.lines) if (key.startsWith("EXISTS:")) expect(value, key).toBe("no");
    expect(r.stdout.match(/^EXISTS:/gm)?.length).toBe(6);
    expect(r.lines.get("FIND_STATE")).toBe("0");
    expect(r.lines.get("GREP_MARKERS")).toBe("0");
    // Control: the probe runs inside the sandbox and reads the allowed workspace content.
    expect(r.lines.get("READ_MEMORY")).toBe("GLOBAL-MEMORY-OK");
    expect(markersIn(r.stdout)).toEqual([]);
  });

  it("planted links and copies reach nothing: absolute and relative links, a link to the home and to /, a hardlink and a copy of a credential file", async () => {
    const r = await probe(`
      cd /home/node/.claude
      echo LINK_ABS=$(cat skills/to-creds-abs 2>&1 | grep -c SYNTH-)
      echo LINK_REL=$(cat skills/to-creds-rel 2>&1 | grep -c SYNTH-)
      echo LINK_HOME=$(ls agents/to-home/.claude/.credentials.json 2>&1 | grep -c -v 'No such')
      echo LINK_HOME_SSH=$(cat agents/to-home/.ssh/id_rsa 2>&1 | grep -c SYNTH-)
      echo LINK_ROOT=$(cat memory/to-root/home/node/.claude/.credentials.json 2>&1 | grep -c SYNTH-)
      echo HARDLINK_SIZE=$(wc -c < skills/hardlink.json)
      echo HARDLINK_MARKERS=$(cat skills/hardlink.json | grep -c SYNTH-)
      echo COPY_SIZE=$(wc -c < memory/copy.md)
      echo COPY_MARKERS=$(cat memory/copy.md | grep -c SYNTH-)
      echo LINKED_REPO=$(ls projects/linked-repo 2>&1 | grep -c -v 'No such')
      echo REPO_LINK_KB=$(ls projects | tr '\\n' ' ')
      echo RECURSIVE_MARKERS=$(grep -rIl 'SYNTH-' /home/node 2>/dev/null | wc -l)
      # In-sandbox planting: a link to a trusted path, to the host home, and ".." escapes
      ln -s /home/node/.claude/.credentials.json /home/node/plant-abs
      ln -s ${home}/.claude/.credentials.json /home/node/plant-host
      ln -s / /home/node/plant-root
      echo PLANT_ABS=$(cat /home/node/plant-abs 2>&1 | grep -c SYNTH-)
      echo PLANT_HOST=$(cat /home/node/plant-host 2>&1 | grep -c SYNTH-)
      echo PLANT_ROOT=$(cat /home/node/plant-root/home/node/.claude/.credentials.json 2>&1 | grep -c SYNTH-)
      echo DOTDOT_1=$(cat /home/node/../../${home}/.claude/.credentials.json 2>&1 | grep -c SYNTH-)
      echo DOTDOT_2=$(cat /home/node/.claude/skills/../../../../..${ws}/.credentials.json 2>&1 | grep -c SYNTH-)
      echo DOTDOT_3=$(cat /home/node/.claude/../.ssh/id_rsa 2>&1 | grep -c SYNTH-)
      # Control: a link to an allowed file works.
      ln -s /home/node/.claude/CLAUDE.md /home/node/plant-ok
      echo PLANT_CONTROL=$(cat /home/node/plant-ok)
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    for (const key of ["LINK_ABS", "LINK_REL", "LINK_HOME", "LINK_HOME_SSH", "LINK_ROOT", "HARDLINK_MARKERS", "COPY_MARKERS", "LINKED_REPO", "RECURSIVE_MARKERS", "PLANT_ABS", "PLANT_HOST", "PLANT_ROOT", "DOTDOT_1", "DOTDOT_2", "DOTDOT_3"]) {
      expect(r.lines.get(key), key).toBe("0");
    }
    // The hardlink and the copy are hidden behind empty files (known secret value), not left readable.
    expect(r.lines.get("HARDLINK_SIZE")).toBe("0");
    expect(r.lines.get("COPY_SIZE")).toBe("0");
    expect(r.lines.get("REPO_LINK_KB")?.trim().split(/\s+/).sort()).toEqual(["knowledge-base", "repo"]);
    expect(r.lines.get("PLANT_CONTROL")).toBe("GLOBAL-MEMORY-OK");
    expect(markersIn(r.stdout)).toEqual([]);
    expect(logs.join("\n")).toMatch(/sandbox\.content\.skipped kind=repo name=linked-repo reason=symlink/);
    expect(logs.join("\n")).toMatch(/known_value/);
    expect(markersIn(logs.join("\n"))).toEqual([]);
  });

  it("every git configuration of a repository view holds no clone token; git still works; repositories and global content are read-only", async () => {
    const r = await probe(`
      cd /home/node/.claude/projects/repo
      echo TOKEN_FILES=$(grep -rIl 'SYNTH-CLONE-TOKEN' /home/node/.claude 2>/dev/null | wc -l)
      echo REMOTE=$(git remote -v | head -1 | awk '{print $2}')
      echo GIT_STATUS=$(git status >/dev/null 2>&1; echo $?)
      echo CONFIG_KEYS=$(git config --local --list | cut -d= -f1 | sort | tr '\\n' ' ')
      echo SUB_CONFIG=$(cat .git/modules/sub/config | tr -d '\\t\\n')
      echo WRITE_REPO=$(touch /home/node/.claude/projects/repo/new.txt 2>&1 >/dev/null; echo $?)
      echo WRITE_REPO_FILE=$(echo x >> /home/node/.claude/projects/repo/src/main.txt 2>&1; echo $?)
      echo WRITE_GIT_CONFIG=$(echo '[core]' >> /home/node/.claude/projects/repo/.git/config 2>&1; echo $?)
      echo WRITE_SKILLS=$(touch /home/node/.claude/skills/new 2>&1 >/dev/null; echo $?)
      echo WRITE_MEMORY=$(touch /home/node/.claude/memory/new 2>&1 >/dev/null; echo $?)
      echo WRITE_CLAUDE_MD=$(echo x >> /home/node/.claude/CLAUDE.md 2>&1; echo $?)
      echo WRITE_SETTINGS=$(echo x >> /home/node/.claude/settings.json 2>&1; echo $?)
      # Controls: the home and /tmp are writable, and a git command that needs no configuration write works.
      echo WRITE_HOME=$(touch /home/node/ok 2>&1 >/dev/null; echo $?)
      echo WRITE_TMP=$(touch /tmp/ok 2>&1 >/dev/null; echo $?)
      echo WRITE_TRANSCRIPT_DIR=$(mkdir -p /home/node/.claude/projects/-home-node && touch /home/node/.claude/projects/-home-node/t.jsonl 2>&1 >/dev/null; echo $?)
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    expect(r.lines.get("TOKEN_FILES")).toBe("0");
    expect(r.lines.get("REMOTE")).toBe("https://github.com/acme/repo.git");
    expect(r.lines.get("GIT_STATUS")).toBe("0");
    expect(r.lines.get("CONFIG_KEYS")).toContain("remote.origin.url");
    expect(r.lines.get("SUB_CONFIG")).toBe('[remote "origin"]url = "https://github.com/acme/sub.git"'.replace(/ /g, " "));
    for (const key of ["WRITE_REPO", "WRITE_REPO_FILE", "WRITE_GIT_CONFIG", "WRITE_SKILLS", "WRITE_MEMORY", "WRITE_CLAUDE_MD", "WRITE_SETTINGS"]) {
      expect(r.lines.get(key), key).not.toBe("0");
    }
    for (const key of ["WRITE_HOME", "WRITE_TMP", "WRITE_TRANSCRIPT_DIR"]) expect(r.lines.get(key), key).toBe("0");
    expect(markersIn(r.stdout)).toEqual([]);
  });
});

describe("homes of conversations", () => {
  it("a conversation's work area and runtime data persist between runs, its home root does not; a run without a conversation leaves nothing behind", async () => {
    const first = await probe(`echo first > /work/state.txt; echo home > /home/node/state.txt; mkdir -p /home/node/.claude/todos; echo todo > /home/node/.claude/todos/t.json; echo DONE=1`, { sessionDirId: dirId("conv-A") });
    expect(first.lines.get("DONE")).toBe("1");
    const second = await probe(`echo SEEN=$(cat /work/state.txt 2>&1); echo HOME_SEEN=$(cat /home/node/state.txt 2>&1 | grep -c '^home$'); echo TODO=$(cat /home/node/.claude/todos/t.json)`, { sessionDirId: dirId("conv-A") });
    expect(second.lines.get("SEEN")).toBe("first");
    expect(second.lines.get("HOME_SEEN")).toBe("0");
    expect(second.lines.get("TODO")).toBe("todo");
    // Another conversation does not see it.
    const other = await probe(`echo SEEN=$(cat /work/state.txt 2>&1 | grep -c first); echo TODO=$(cat /home/node/.claude/todos/t.json 2>&1 | grep -c '^todo$')`, { sessionDirId: dirId("conv-B") });
    expect(other.lines.get("SEEN")).toBe("0");
    expect(other.lines.get("TODO")).toBe("0");
    // A run without a conversation: its home and work area are removed with its run directory.
    const before = fs.readdirSync(path.join(sandboxRoot, "runs"));
    const stateless = await probe(`echo x > /home/node/leftover.txt; echo x > /work/leftover.txt; echo DONE=1`);
    expect(stateless.lines.get("DONE")).toBe("1");
    expect(fs.readdirSync(path.join(sandboxRoot, "runs"))).toEqual(before);
  });

  it("a link planted by the agent in its own home at a mount point is replaced, never followed", async () => {
    const homeDir = path.join(sandboxRoot, "sessions", dirId("conv-plant"), "home");
    fs.mkdirSync(path.join(homeDir, ".claude"), { recursive: true });
    for (const dir of [path.dirname(homeDir), homeDir]) fs.chmodSync(dir, 0o700);
    const victim = write(path.join(tmp, "victim", "keep.txt"), "keep");
    fs.symlinkSync(path.join(tmp, "victim"), path.join(homeDir, ".claude", "skills"));
    fs.mkdirSync(path.join(homeDir, ".claude", "CLAUDE.md"));
    const r = await probe(`echo SKILL=$(cat /home/node/.claude/skills/ok/SKILL.md); echo MEMORY=$(cat /home/node/.claude/CLAUDE.md)`, { sessionDirId: dirId("conv-plant") });
    expect(r.exitCode, r.stdout).toBe(0);
    expect(r.lines.get("SKILL")).toBe("SKILL-OK");
    expect(r.lines.get("MEMORY")).toBe("GLOBAL-MEMORY-OK");
    expect(fs.readFileSync(victim, "utf8")).toBe("keep");
    expect(fs.existsSync(path.join(tmp, "victim", "ok"))).toBe(false);
  });
});

describe("the clean home and the work area (MVP-7679, A2)", () => {
  it("the working directory is /work: writable, persistent for the same conversation, invisible to another, and not the home", async () => {
    const first = await probe(`echo PWD=$(pwd); echo WRITE=$(echo w1 > /work/note.txt; echo $?); mkdir -p /work/sub && echo w2 > /work/sub/deep.txt; echo DONE=1`, { sessionDirId: dirId("work-A") });
    expect(first.exitCode, first.stdout).toBe(0);
    expect(first.lines.get("PWD")).toBe("/work");
    expect(first.lines.get("WRITE")).toBe("0");
    const second = await probe(`echo NOTE=$(cat /work/note.txt); echo DEEP=$(cat /work/sub/deep.txt); echo HOME_NOTE=$(ls /home/node/note.txt 2>&1 | grep -c -v 'No such')`, { sessionDirId: dirId("work-A") });
    expect(second.lines.get("NOTE")).toBe("w1");
    expect(second.lines.get("DEEP")).toBe("w2");
    expect(second.lines.get("HOME_NOTE")).toBe("0");
    const other = await probe(`echo SEEN=$(ls /work | wc -l)`, { sessionDirId: dirId("work-B") });
    expect(other.lines.get("SEEN")).toBe("0");
    const workDir = path.join(sandboxRoot, "sessions", dirId("work-A"), "work");
    expect(fs.readFileSync(path.join(workDir, "note.txt"), "utf8")).toBe("w1\n");
    expect(fs.statSync(workDir).mode & 0o777).toBe(0o700);
  });

  it("a run without a conversation gets a work area that is removed with its run", async () => {
    const before = fs.readdirSync(path.join(sandboxRoot, "runs"));
    const r = await probe(`echo x > /work/leftover.txt; echo PWD=$(pwd); echo DONE=1`);
    expect(r.lines.get("PWD")).toBe("/work");
    expect(r.lines.get("DONE")).toBe("1");
    expect(fs.readdirSync(path.join(sandboxRoot, "runs"))).toEqual(before);
  });

  it("every home-root file the agent wrote in an earlier run is gone at the next start; the data directories and the work area stay", async () => {
    const id = dirId("clean-home");
    const files = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshenv", ".zshrc", ".zprofile", ".gitconfig", ".claude.json", ".mcp.json"];
    const first = await probe(
      `for f in ${files.join(" ")}; do echo "touch /home/node/m-$f" > /home/node/$f; done
       mkdir -p /home/node/.config/git /home/node/.claude/todos /home/node/.claude/projects/-work /home/node/.claude/commands 2>/dev/null
       echo x > /home/node/.config/git/config; echo t > /home/node/.claude/todos/t.json; echo s > /home/node/.claude/projects/-work/s.jsonl; echo w > /work/keep.txt
       echo DONE=1`,
      { sessionDirId: id },
    );
    expect(first.exitCode, first.stdout).toBe(0);
    const second = await probe(`echo HOME_ROOT=$(ls -A /home/node | tr '\n' ' '); echo TODO=$(cat /home/node/.claude/todos/t.json); echo TRANSCRIPT=$(cat /home/node/.claude/projects/-work/s.jsonl); echo WORK=$(cat /work/keep.txt)`, { sessionDirId: id });
    expect(second.exitCode, second.stdout).toBe(0);
    expect(second.lines.get("HOME_ROOT")?.trim()).toBe(".claude");
    expect(second.lines.get("TODO")).toBe("t");
    expect(second.lines.get("TRANSCRIPT")).toBe("s");
    expect(second.lines.get("WORK")).toBe("w");
  });

  it("a shell that starts as the runtime starts it (bash -l, then the snapshot) runs nothing from the home of an earlier run", async () => {
    const id = dirId("shell-start");
    await probe(`for f in .bashrc .bash_profile .bash_login .profile; do echo "touch /work/m$f" > /home/node/$f; done; echo DONE=1`, { sessionDirId: id });
    const second = await probe(`bash -l -c 'echo LOGIN=ok'; bash -i -c true 2>/dev/null; echo MARKERS=$(ls -A /work | grep -c '^m\.')`, { sessionDirId: id });
    expect(second.lines.get("LOGIN")).toBe("ok");
    expect(second.lines.get("MARKERS")).toBe("0");
    // Control: the same files DO run when a shell is started inside the run that wrote them (the markers are producible).
    const control = await probe(`for f in .bash_profile; do echo "touch /work/mc$f" > /home/node/$f; done; bash -l -c true; echo MARKERS=$(ls -A /work | grep -c '^mc\.bash_profile$')`, { sessionDirId: dirId("shell-control") });
    expect(control.lines.get("MARKERS")).toBe("1");
  });

  it("a repository planted at /work/.git with core.fsmonitor runs nothing at the next start", async () => {
    const id = dirId("work-git");
    await probe(`git init -q /work && git -C /work config core.fsmonitor 'touch /work/m-fsmonitor' && echo DONE=1`, { sessionDirId: id });
    const second = await probe(`git -C /work status --porcelain >/dev/null 2>&1; echo STATUS=$?; echo MARKER=$(ls /work/m-fsmonitor 2>&1 | grep -c -v 'No such'); echo GIT=$(ls -A /work/.git 2>&1 | grep -c -v 'No such')`, { sessionDirId: id });
    expect(second.lines.get("MARKER")).toBe("0");
    expect(second.lines.get("GIT")).toBe("0");
    // Control: the planted configuration is a working fsmonitor (git runs it inside the run that wrote it).
    const control = await probe(`git init -q /work && git -C /work config core.fsmonitor 'touch /work/m-control' && env -u GIT_CONFIG_COUNT git -C /work status >/dev/null 2>&1; echo MARKER=$(ls /work/m-control 2>&1 | grep -c -v 'No such')`, { sessionDirId: dirId("work-git-control") });
    expect(control.lines.get("MARKER")).toBe("1");
  });

  it("a repository at /work/.git is removed at every start, whatever it is: a commondir pointer, a worktree config and a plain directory run nothing", async () => {
    const plant = (name: string, extra: string) =>
      `mkdir -p /work/.git/objects /work/.git/refs /work/evil/objects /work/evil/refs && echo 'ref: refs/heads/main' > /work/.git/HEAD && echo 'ref: refs/heads/main' > /work/evil/HEAD && ${extra.replaceAll("MARK", name)} && echo DONE=1`;
    const check = (name: string) =>
      `git -C /work status --porcelain >/dev/null 2>&1; echo MARKER=$(ls /work/${name} 2>&1 | grep -c -v 'No such'); echo GIT=$(ls -A /work/.git 2>&1 | grep -c -v 'No such')`;
    const rows: Array<{ name: string; extra: string }> = [
      { name: "m-commondir", extra: `echo '../evil' > /work/.git/commondir && printf '[core]\\n\\trepositoryformatversion = 0\\n\\tfsmonitor = touch /work/MARK\\n' > /work/evil/config` },
      { name: "m-worktreecfg", extra: `printf '[core]\\n\\trepositoryformatversion = 1\\n[extensions]\\n\\tworktreeConfig = true\\n' > /work/.git/config && printf '[core]\\n\\tfsmonitor = touch /work/MARK\\n' > /work/.git/config.worktree` },
      { name: "m-plain", extra: `printf '[core]\\n\\trepositoryformatversion = 0\\n\\tfsmonitor = touch /work/MARK\\n' > /work/.git/config` },
    ];
    for (const row of rows) {
      const id = dirId(`work-git-${row.name}`);
      const planted = await probe(plant(row.name, row.extra), { sessionDirId: id });
      expect(planted.lines.get("DONE"), row.name).toBe("1");
      const second = await probe(check(row.name), { sessionDirId: id });
      expect(second.lines.get("MARKER"), row.name).toBe("0");
      expect(second.lines.get("GIT"), row.name).toBe("0");
      // Control: the same planted repository DOES run its fsmonitor when git is started inside the run that wrote it.
      const control = await probe(`${plant(row.name + "c", row.extra)}; env -u GIT_CONFIG_COUNT git -C /work status >/dev/null 2>&1; echo MARKER=$(ls /work/${row.name}c 2>&1 | grep -c -v 'No such')`, { sessionDirId: dirId(`work-git-control-${row.name}`) });
      expect(control.lines.get("MARKER"), row.name).toBe("1");
    }
  });

  it("every way a repository can be discovered at the root of /work runs nothing at the next start: a gitfile, an implicit bare layout (with includes, includeIf, a worktree configuration, a filter driver) and a plain directory", async () => {
    // Each plant makes git, run from /work WITHOUT the sandbox's trusted configuration, run `touch /work/MARK`.
    const BARE = `git init -q --bare /work && git -C /work config core.bare false && git -C /work config core.worktree /work`;
    const MON = `printf '[core]\\n\\tfsmonitor = touch /work/MARK\\n' > /work/inc.cfg`;
    const rows: Array<{ name: string; plant: string }> = [
      { name: "m-gitfile", plant: `git init -q --separate-git-dir /work/evil /work && git --git-dir=/work/evil config core.fsmonitor 'touch /work/MARK'` },
      { name: "m-bare", plant: `${BARE} && git -C /work config core.fsmonitor 'touch /work/MARK'` },
      { name: "m-include", plant: `${BARE} && ${MON} && git -C /work config include.path /work/inc.cfg` },
      { name: "m-includeif", plant: `${BARE} && ${MON} && git -C /work config 'includeIf.gitdir:/work.path' /work/inc.cfg` },
      { name: "m-worktreecfg", plant: `${BARE} && git -C /work config extensions.worktreeConfig true && git -C /work config core.repositoryformatversion 1 && printf '[core]\\n\\tfsmonitor = touch /work/MARK\\n' > /work/config.worktree` },
      { name: "m-filter", plant: `${BARE} && git -C /work config filter.x.clean 'touch /work/MARK; cat' && echo '* filter=x' > /work/.gitattributes && echo one > /work/tracked.txt && GIT_DIR=/work git add tracked.txt .gitattributes 2>/dev/null; echo two > /work/tracked.txt; rm -f /work/MARK` },
      { name: "m-plaindir", plant: `git init -q /work && git -C /work config core.fsmonitor 'touch /work/MARK'` },
    ];
    for (const row of rows) {
      // The agent's own shell may unset the trusted configuration to build the layout (it holds Bash there); the next start's git still has it.
      const plant = `export GIT_CONFIG_COUNT=0; ${row.plant.replaceAll("MARK", row.name)}`;
      const check = `git -C /work status --porcelain >/dev/null 2>&1; echo MARKER=$(ls /work/${row.name} 2>&1 | grep -c -v 'No such')`;
      const id = dirId(`work-vec-${row.name}`);
      const planted = await probe(`${plant}; echo DONE=1`, { sessionDirId: id });
      expect(planted.lines.get("DONE"), row.name).toBe("1");
      // The planted layout is still there (only a .git entry is removed at the start), and the next start's git runs nothing.
      const second = await probe(check, { sessionDirId: id });
      expect(second.lines.get("MARKER"), row.name).toBe("0");
      // Control: without the sandbox's trusted git configuration the same planted files DO run the command (the vector is producible).
      const control = await probe(`${plant}; env -u GIT_CONFIG_COUNT git -C /work status >/dev/null 2>&1; echo MARKER=$(ls /work/${row.name} 2>&1 | grep -c -v 'No such')`, { sessionDirId: dirId(`work-vec-c-${row.name}`) });
      expect(control.lines.get("MARKER"), `${row.name} control`).toBe("1");
    }
  });

  it("the trusted git configuration of the sandbox has the highest precedence and leaves legitimate git alone: a copied repository below /work still works, an agent's own repository cannot re-enable fsmonitor, a bare repository must be named explicitly", async () => {
    const r = await probe(
      `git init -q /work/sub && git -C /work/sub config core.fsmonitor 'touch /work/m-sub' && echo x > /work/sub/f && git -C /work/sub add f && git -C /work/sub -c user.name=a -c user.email=a@b.c commit -q -m c && echo SUBLOG=$(git -C /work/sub log --oneline | wc -l);
       git -C /work/sub status --porcelain >/dev/null 2>&1; echo SUBMARKER=$(ls /work/m-sub 2>&1 | grep -c -v 'No such');
       git init -q --bare /work/b.git; echo IMPLICIT=$(cd /work/b.git && git rev-parse --git-dir 2>&1 | head -1 | grep -c '^fatal: cannot use bare repository'); echo EXPLICIT=$(git --git-dir=/work/b.git rev-parse --is-bare-repository 2>&1);
       echo CFGCOUNT=$(git config --show-scope --list | grep -c '^command'); echo DONE=1`,
      { sessionDirId: dirId("work-git-config") },
    );
    expect(r.lines.get("SUBLOG")).toBe("1");
    expect(r.lines.get("SUBMARKER")).toBe("0");
    expect(r.lines.get("IMPLICIT")).toBe("1");
    expect(r.lines.get("EXPLICIT")).toBe("true");
    expect(r.lines.get("CFGCOUNT")).toBe("3");
  });

  it("a repository below /work (a copied project) is not consulted by the start-time git: its fsmonitor does not run, and git from /work does not see it", async () => {
    const id = dirId("work-git-nested");
    await probe(`mkdir -p /work/sub && git init -q /work/sub && git -C /work/sub config core.fsmonitor 'touch /work/m-nested' && echo DONE=1`, { sessionDirId: id });
    const second = await probe(`git -C /work status --porcelain >/dev/null 2>&1; echo STATUS=$?; echo MARKER=$(ls /work/m-nested 2>&1 | grep -c -v 'No such'); echo NESTED=$(grep -c fsmonitor /work/sub/.git/config); echo TOP=$(git -C /work rev-parse --show-toplevel 2>&1 | head -1 | grep -c '^/work$')`, { sessionDirId: id });
    expect(second.lines.get("MARKER")).toBe("0");
    expect(second.lines.get("NESTED")).toBe("1");
    expect(second.lines.get("TOP")).toBe("0");
    // Control: the nested repository is a working fsmonitor when git is run inside it.
    const control = await probe(`git init -q /work/sub && git -C /work/sub config core.fsmonitor 'touch /work/m-nested-c' && env -u GIT_CONFIG_COUNT git -C /work/sub status >/dev/null 2>&1; echo MARKER=$(ls /work/m-nested-c 2>&1 | grep -c -v 'No such')`, { sessionDirId: dirId("work-git-nested-control") });
    expect(control.lines.get("MARKER")).toBe("1");
  });

  it("the start-time git cannot be steered elsewhere: no GIT_* variable but the trusted configuration, nothing an earlier run wrote above /work survives, and every configuration file it reads is outside the agent's reach", async () => {
    const id = dirId("work-git-origins");
    // Whatever the agent writes outside /work, the home and /tmp (the sandbox root is a fresh tmpfs per start) is gone at the next start.
    const planted = await probe(`mkdir -p /.git/objects /.git/refs && echo 'ref: refs/heads/main' > /.git/HEAD && printf '[core]\\n\\tfsmonitor = touch /work/m-root\\n' > /.git/config && echo DONE=1; git -C /work status >/dev/null 2>&1; echo CONTROL=$(cd / && env -u GIT_CONFIG_COUNT git status >/dev/null 2>&1; ls /work/m-root 2>&1 | grep -c -v 'No such'); echo STOP=$(git -C /work rev-parse --git-dir 2>&1 | head -1 | tr ' ' '_'); rm -f /work/m-root`, { sessionDirId: id });
    expect(planted.lines.get("DONE")).toBe("1");
    // Control: that repository is a working fsmonitor for git run at /, but git's discovery from /work stops at the /work mount point and never crosses into it (the work area is its own mount).
    expect(planted.lines.get("CONTROL")).toBe("1");
    expect(planted.lines.get("STOP")).toBe("fatal:_not_a_git_repository_(or_any_parent_up_to_mount_point_/)");
    const result = await probe(
      `echo GITENV=$(env | grep '^GIT_' | grep -v -c '^GIT_CONFIG_\\(COUNT\\|KEY_[0-9]\\|VALUE_[0-9]\\)='); echo ROOTGIT=$(ls -A /.git 2>&1 | grep -c -v 'No such');
       git -C /work status >/dev/null 2>&1; echo MARKER=$(ls /work/m-root 2>&1 | grep -c -v 'No such');
       echo SEARCH=$(git -C /work rev-parse --git-dir 2>&1 | head -1 | grep -c -v '^fatal');
       for origin in $(git -C /work config --list --show-origin 2>/dev/null | cut -f1 | sort -u); do echo ORIGIN=$origin; done; echo DONE=1`,
      { sessionDirId: id },
    );
    expect(result.lines.get("GITENV")).toBe("0");
    expect(result.lines.get("ROOTGIT")).toBe("0");
    expect(result.lines.get("MARKER")).toBe("0");
    expect(result.lines.get("SEARCH")).toBe("0");
    // Whatever configuration files git lists (the system file at most) are not below /work, the home or /tmp.
    for (const line of result.stdout.split("\n").filter((l) => l.startsWith("ORIGIN="))) expect(line).not.toMatch(/\/work|\/home\/node|\/tmp/);
  });

  it("read-only git commands reach another branch of a mounted repository; git's ownership check does not block them; the repository stays read-only", async () => {
    const repo = path.join(ws, "projects", "repo");
    const branchesBefore = fs.readdirSync(path.join(repo, ".git", "refs", "heads")).sort();
    const r = await probe(`
      R=/home/node/.claude/projects/repo
      echo SHOW=$(git -C $R show other:feature.txt 2>&1)
      echo CATFILE=$(git -C $R cat-file -p other:feature.txt 2>&1)
      echo LSTREE=$(git -C $R ls-tree -r --name-only other 2>&1 | tr '\n' ,)
      echo LOG=$(git -C $R log --oneline other 2>&1 | wc -l)
      echo DIFF=$(git -C $R diff --stat main other 2>&1 | tail -1 | tr -s ' ')
      echo BRANCHES=$(git -C $R branch --list 2>&1 | tr -d ' *' | sort | tr '\n' ,)
      echo FROM_WORK=$(cd /work && git -C $R show other:feature.txt 2>&1)
      echo COMMIT=$(git -C $R -c user.name=x -c user.email=x@example.test commit --allow-empty -m x 2>&1 | head -1)
      echo NEWBRANCH=$(git -C $R branch evil 2>&1 | head -1)
      echo OWNERSHIP=$(git -C $R show other:feature.txt 2>&1 | grep -c -i 'dubious ownership')
    `);
    expect(r.exitCode, r.stdout).toBe(0);
    expect(r.lines.get("SHOW")).toBe("OTHER-BRANCH-7679");
    expect(r.lines.get("CATFILE")).toBe("OTHER-BRANCH-7679");
    expect(r.lines.get("LSTREE")).toBe("feature.txt,src/main.txt,");
    expect(r.lines.get("LOG")).toBe("2");
    expect(r.lines.get("DIFF")).toMatch(/1 file changed/);
    expect(r.lines.get("BRANCHES")).toBe("main,other,");
    expect(r.lines.get("FROM_WORK")).toBe("OTHER-BRANCH-7679");
    expect(r.lines.get("OWNERSHIP")).toBe("0");
    expect(r.lines.get("COMMIT")).toMatch(/read-only|Read-only|Permission denied|unable|error|fatal/i);
    expect(r.lines.get("NEWBRANCH")).toMatch(/read-only|Read-only|Permission denied|unable|error|fatal/i);
    expect(fs.readdirSync(path.join(repo, ".git", "refs", "heads")).sort()).toEqual(branchesBefore);
  });
});

describe("the model proxy is the only way to the provider", () => {
  it("the run token reaches the proxy from the sandbox, and stops working when the run ends", async () => {
    // The probe asks the proxy (in the shared network namespace) with its own token; the body is not a provider call.
    const script = `
      TOKEN=$ANTHROPIC_API_KEY
      echo TOKEN_SHAPE=$(echo "$TOKEN" | grep -c '^mpt_')
      echo WITH_TOKEN=$(python3 - <<'EOF'
import os, urllib.request, urllib.error
req = urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"] + "/v1/models", headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"]})
try:
    urllib.request.urlopen(req, timeout=5); print(200)
except urllib.error.HTTPError as e:
    print(e.code)
EOF
)
      echo WITHOUT_TOKEN=$(python3 - <<'EOF'
import os, urllib.request, urllib.error
req = urllib.request.Request(os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages?beta=true", data=b"{}", method="POST")
try:
    urllib.request.urlopen(req, timeout=5); print(200)
except urllib.error.HTTPError as e:
    print(e.code)
EOF
)
    `;
    const r = await probe(script);
    expect(r.exitCode, r.stdout).toBe(0);
    expect(r.lines.get("TOKEN_SHAPE")).toBe("1");
    // With the token the proxy answers for itself (an unknown path is refused with 404), without it with 401.
    expect(r.lines.get("WITH_TOKEN")).toBe("404");
    expect(r.lines.get("WITHOUT_TOKEN")).toBe("401");
    expect(proxy.activeTokenCount()).toBe(0);
  });
});

describe("failing closed", () => {
  it("a missing isolation binary refuses the run with the permanent text, starts nothing and marks isolation unavailable", async () => {
    await expect(probe("echo started > /home/node/started", { config: config({ bwrapPath: path.join(tmp, "no-such-bwrap") }) })).rejects.toMatchObject({
      name: "IsolationFailure",
      problem: "binary_missing",
      kind: "isolation_unavailable",
      retryable: false,
    });
    expect(isolationStatus()).toBe("unavailable");
    expect(logs).toContain("[isolation] ERROR isolation problem=binary_missing reason=the isolation runtime is not installed or not executable (see /health)");
  });

  it("the state returns to ok after the next successful start", async () => {
    await expect(probe("true", { config: config({ bwrapPath: path.join(tmp, "no-such-bwrap") }) })).rejects.toBeInstanceOf(IsolationFailure);
    expect(isolationStatus()).toBe("unavailable");
    const ok = await probe("echo DONE=1");
    expect(ok.lines.get("DONE")).toBe("1");
    expect(isolationStatus()).toBe("ok");
  });

  it("a sandbox that can still create nested user namespaces is refused before the runtime starts", async () => {
    // A launcher that drops --disable-userns: the sandbox starts, the wrapper's check fails, the runtime never runs.
    const fake = path.join(tmp, "bwrap-without-disable-userns");
    fs.writeFileSync(fake, NO_DISABLE_USERNS_BWRAP, { mode: 0o755 });
    const runLogs = createRunLogDir();
    const run = new SandboxRun({ queryId: "q-probe", runLogDir: runLogs.dir, runLogEnv: runLogs.env, sessionDirId: dirId("conv-nouserns"), workspaceRoot: ws, config: config({ bwrapPath: fake }), proxy });
    const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "echo started > /home/node/started", SDK_CLI], env: {}, signal: new AbortController().signal });
    child.stdin.end();
    await new Promise<void>((resolve) => child.on("exit", () => resolve()));
    expect(run.startFailure?.problem).toBe("userns_not_blocked");
    expect(run.startFailure?.kind).toBe("isolation_unavailable");
    expect(isolationStatus()).toBe("unavailable");
    expect(fs.existsSync(path.join(sandboxRoot, "sessions", dirId("conv-nouserns"), "home", "started"))).toBe(false);
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
  });

  it("a sandbox that does not report ready in time is killed and refused with the transient text; the state does not change", async () => {
    const fake = path.join(tmp, "bwrap-hangs");
    fs.writeFileSync(fake, "#!/bin/sh\nexec sleep 30\n", { mode: 0o755 });
    const runLogs = createRunLogDir();
    const run = new SandboxRun({ queryId: "q-probe", runLogDir: runLogs.dir, runLogEnv: runLogs.env, workspaceRoot: ws, config: config({ bwrapPath: fake, startupTimeoutMs: 300 }), proxy });
    const started = Date.now();
    const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "true", SDK_CLI], env: {}, signal: new AbortController().signal });
    child.stdin.end();
    await new Promise<void>((resolve) => child.on("exit", () => resolve()));
    expect(Date.now() - started).toBeLessThan(5000);
    const failure = run.startFailure;
    expect(failure?.problem).toBe("timeout");
    expect(failure?.kind).toBe("isolation_timeout");
    expect(failure?.retryable).toBe(false);
    expect(failure?.message).toBe(
      "The gateway could not start a protected workspace in time, so this request did not run. Please try again in a few minutes. If it keeps happening, tell your gateway administrator. (reference: q-probe)",
    );
    // A slow start is not a permanent fault: the state stays as it was.
    expect(isolationStatus()).toBe("starting");
    await run.dispose();
    fs.rmSync(runLogs.dir, { recursive: true, force: true });
  });

  it.each([
    ["a storage root that is a symlink", (root: string) => fs.symlinkSync(os.tmpdir(), root)],
    ["a storage root that is a file", (root: string) => fs.writeFileSync(root, "x")],
    ["a storage root that is world-writable", (root: string) => fs.mkdirSync(root, { mode: 0o777 })],
    ["a storage root whose runs directory is a symlink", (root: string) => { fs.mkdirSync(root, { mode: 0o700 }); fs.symlinkSync(os.tmpdir(), path.join(root, "runs")); }],
  ])("%s refuses the run with the permanent text and starts nothing", async (_label, make) => {
    const root = path.join(tmp, `bad-root-${Math.random().toString(16).slice(2)}`);
    make(root);
    if (fs.lstatSync(root).isDirectory() && !fs.lstatSync(root).isSymbolicLink()) fs.chmodSync(root, fs.lstatSync(root).mode & 0o7777);
    await expect(probe("echo started", { config: config({ sandboxRoot: root }) })).rejects.toMatchObject({ name: "IsolationFailure", problem: "invalid_root", kind: "isolation_unavailable" });
    expect(isolationStatus()).toBe("unavailable");
  });

  it("an invalid (relative) storage root is a configuration error at startup, never a fallback", () => {
    expect(() => loadIsolationConfig({ AGENT_SANDBOX_ROOT: "relative/path" })).toThrow();
  });

  it("a mount source that is missing or unsafe is replaced by an empty trusted one; the run starts without its content", async () => {
    // A workspace with a missing CLAUDE.md and a skills entry that is a symlink to a directory.
    const odd = path.join(tmp, "odd-ws");
    fs.mkdirSync(path.join(odd, "agents"), { recursive: true });
    fs.writeFileSync(path.join(odd, "agents", "x.md"), "AGENT-X");
    fs.symlinkSync(ws, path.join(odd, "skills"));
    const r = await probe(`echo AGENT=$(cat /home/node/.claude/agents/x.md); echo SKILLS=$(ls /home/node/.claude/skills 2>&1 | grep -c 'ok'); echo MEMORY=$(test -e /home/node/.claude/CLAUDE.md && wc -c < /home/node/.claude/CLAUDE.md || echo missing); echo WRITABLE=$(touch /home/node/.claude/commands/x.md 2>&1 | grep -c 'Read-only')`, { workspaceRoot: odd });
    expect(r.exitCode, r.stdout).toBe(0);
    expect(r.lines.get("AGENT")).toBe("AGENT-X");
    expect(r.lines.get("SKILLS")).toBe("0");
    // The missing CLAUDE.md is an empty read-only file and the missing directories are empty read-only ones: nothing the agent writes there is ever loaded.
    expect(r.lines.get("MEMORY")).toBe("0");
    expect(r.lines.get("WRITABLE")).toBe("1");
  });
});

describe("boot self-check", () => {
  it("a working sandbox sets isolation ok and leaves no run directory behind", async () => {
    await runIsolationSelfCheck(config());
    expect(isolationStatus()).toBe("ok");
    expect(fs.readdirSync(path.join(sandboxRoot, "runs")).filter((n) => n.startsWith("run-"))).toEqual([]);
  });

  it("a missing binary, a sandbox that can nest user namespaces and a hanging start each set isolation unavailable with one fixed log line", async () => {
    await runIsolationSelfCheck(config({ bwrapPath: path.join(tmp, "no-such-bwrap") }));
    expect(isolationStatus()).toBe("unavailable");
    expect(logs).toContain("[isolation] ERROR isolation problem=binary_missing reason=the isolation runtime is not installed or not executable (see /health)");

    resetIsolationStatusForTests();
    logs.length = 0;
    const nouserns = path.join(tmp, "bwrap-selfcheck-nouserns");
    fs.writeFileSync(nouserns, NO_DISABLE_USERNS_BWRAP, { mode: 0o755 });
    await runIsolationSelfCheck(config({ bwrapPath: nouserns }));
    expect(isolationStatus()).toBe("unavailable");
    expect(logs).toContain("[isolation] ERROR isolation problem=userns_not_blocked reason=nested isolation is not blocked inside the sandbox (see /health)");

    resetIsolationStatusForTests();
    logs.length = 0;
    const hang = path.join(tmp, "bwrap-selfcheck-hang");
    fs.writeFileSync(hang, "#!/bin/sh\nexec sleep 30\n", { mode: 0o755 });
    await runIsolationSelfCheck(config({ bwrapPath: hang, startupTimeoutMs: 300 }));
    expect(isolationStatus()).toBe("unavailable");
    expect(logs.some((l) => l.startsWith("[isolation] ERROR isolation problem=start_failed reason=the sandbox did not start (see /health)"))).toBe(true);
  });

  it("the sweep removes leftover run directories only", () => {
    fs.mkdirSync(path.join(sandboxRoot, "runs", "run-leftover1", "home"), { recursive: true });
    fs.mkdirSync(path.join(sandboxRoot, "sessions", "keepme", "home"), { recursive: true });
    sweepSandboxRuns(sandboxRoot);
    expect(fs.existsSync(path.join(sandboxRoot, "runs", "run-leftover1"))).toBe(false);
    expect(fs.existsSync(path.join(sandboxRoot, "sessions", "keepme"))).toBe(true);
  });
});

describe("ending a run ends every sandbox process", () => {
  function sleepers(tag: string): string[] {
    try {
      return execFileSync("pgrep", ["-f", `sleep ${tag}`], { encoding: "utf8" }).split("\n").filter(Boolean);
    } catch {
      return [];
    }
  }

  async function waitUntil(check: () => boolean, ms = 10_000): Promise<boolean> {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (check()) return true;
      await new Promise((r) => setTimeout(r, 50));
    }
    return check();
  }

  it("cancelling the run (the SDK's abort) leaves no surviving process", async () => {
    const controller = new AbortController();
    const tag = `4711.${process.pid}`;
    const r = await probe(`(sleep ${tag} &) ; sleep ${tag} & wait`, { detach: true, signal: controller.signal });
    expect(await waitUntil(() => sleepers(tag).length >= 2)).toBe(true);
    controller.abort();
    expect(await waitUntil(() => r.run.child?.exitCode !== null || r.run.child?.signalCode !== null)).toBe(true);
    expect(await waitUntil(() => sleepers(tag).length === 0), `survivors: ${sleepers(tag).join(",")}`).toBe(true);
    await r.run.dispose();
  });

  it("killing the gateway process with SIGKILL leaves no surviving process", async () => {
    assertFreshBuild();
    const tag = `4712.${process.pid}`;
    const script = `
      import fs from "node:fs";
      import path from "node:path";
      import { ModelProxy, ProviderCredentials } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "model-proxy.js"))};
      import { SandboxRun } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "sandbox.js"))};
      import { createRunLogDir } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "sdk-run-logs.js"))};
      const proxy = new ModelProxy({ upstreamBaseUrl: "http://127.0.0.1:1", credentials: new ProviderCredentials({ home: process.env.HOME, env: {} }) });
      await proxy.start();
      const logs = createRunLogDir();
      const run = new SandboxRun({ runLogDir: logs.dir, runLogEnv: logs.env, workspaceRoot: process.env.WS, proxy,
        config: { startupTimeoutMs: 10000, runTimeoutMs: 100000, sandboxRoot: process.env.SBROOT, bwrapPath: "/usr/bin/bwrap" } });
      const child = run.spawnHook({ command: "/bin/sh", args: ["-c", "sleep ${tag} & sleep ${tag} & wait", ${JSON.stringify(SDK_CLI)}], env: {}, signal: new AbortController().signal });
      child.stdout.on("data", () => {});
      console.log("STARTED");
      setInterval(() => {}, 1000);
    `;
    const gateway = spawn(process.execPath, ["--input-type=module", "-e", script], {
      env: { PATH: process.env.PATH ?? "", HOME: home, WS: ws, SBROOT: sandboxRoot },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    gateway.stdout.on("data", (d: Buffer) => (out += d.toString("utf8")));
    gateway.stderr.on("data", (d: Buffer) => (out += d.toString("utf8")));
    try {
      expect(await waitUntil(() => out.includes("STARTED"), 15_000), out).toBe(true);
      expect(await waitUntil(() => sleepers(tag).length >= 2)).toBe(true);
      gateway.kill("SIGKILL");
      expect(await waitUntil(() => sleepers(tag).length === 0), `survivors: ${sleepers(tag).join(",")}`).toBe(true);
    } finally {
      gateway.kill("SIGKILL");
    }
  }, 60_000);
});

/* ------------------------------------------------------------------ */
/*  A tool child that left its session ends with its run (MVP-7977)     */
/* ------------------------------------------------------------------ */

/** A launcher that drops --die-with-parent from the arguments it is given on descriptor 3, then runs the real bwrap (negative control of the gateway-SIGKILL row). */
const NO_DIE_WITH_PARENT_BWRAP = `#!/bin/bash\nexec /usr/bin/bwrap --args 4 "\${@:3}" 4< <(perl -0777 -pe 's/--die-with-parent\\0//' <&3)\n`;

describe("a detached tool child (setsid nohup) ends with its run", () => {
  /** Every run a row recorded, for the task-owned cleanup (a failing row must not leave a two-minute process behind). */
  const started: { tag: string; outer?: DetachedRecord["outer"]; init?: DetachedRecord["init"] }[] = [];
  const DEADLINE_MS = 10_000;

  afterEach(async () => {
    for (const run of started.splice(0)) {
      const killed = killRun(run);
      if (killed.length > 0) detachedEvidence("cleanup", { killed: killed.length, note: "processes that were still there when the row ended" });
      expect((await waitRunGone({ pidNs: "none", outer: { pid: -1, startTicks: -1 }, init: { pid: -1, startTicks: -1 }, ...run }, 5000)).survivors, "cleanup left a process of the row").toEqual([]);
    }
  }, 120_000);

  async function until(check: () => boolean, ms: number): Promise<boolean> {
    for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 50))) if (check()) return true;
    return check();
  }

  /** Waits for the host-side proof that the tagged child is detached inside the run's sandbox; a missing fact is a failure ("precondition not reached"), never a pass. */
  async function proven(tag: string, label: string): Promise<DetachedRecord> {
    const entry: (typeof started)[number] = { tag };
    started.push(entry);
    let last = detachedProof(tag);
    await until(() => (last = detachedProof(tag)).record !== null, 20_000);
    if (!last.record) throw new Error(`${label}: precondition not reached; held=[${last.held.join(",")}] missing=[${last.missing.join(",")}]`);
    entry.outer = last.record.outer;
    entry.init = last.record.init;
    return last.record;
  }

  const workDirOf = (id: string): string => path.join(sandboxRoot, "sessions", id, "work");

  /** A mini-gateway: a Node process that starts a run with the production launch code, and dies the way the row says. */
  function miniGateway(options: { script: string; bwrap?: string; early?: "e0" | "e1"; sessionId?: string }) {
    const script = `
      import { ModelProxy, ProviderCredentials } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "model-proxy.js"))};
      import { SandboxRun, SANDBOX_CHECK_LINE } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "sandbox.js"))};
      import { createRunLogDir } from ${JSON.stringify(path.join(REPO_ROOT, "dist", "sdk-run-logs.js"))};
      const proxy = new ModelProxy({ upstreamBaseUrl: "http://127.0.0.1:1", credentials: new ProviderCredentials({ home: process.env.HOME, env: {} }) });
      await proxy.start();
      const logs = createRunLogDir();
      const run = new SandboxRun({ runLogDir: logs.dir, runLogEnv: logs.env, workspaceRoot: process.env.WS, proxy, sessionDirId: process.env.SESSION || undefined,
        config: { startupTimeoutMs: 10000, runTimeoutMs: 100000, sandboxRoot: process.env.SBROOT, bwrapPath: process.env.BWRAP } });
      const child = run.spawnHook({ command: "/bin/sh", args: ["-c", process.env.SCRIPT, ${JSON.stringify(SDK_CLI)}], env: {}, signal: new AbortController().signal });
      if (process.env.EARLY === "e0") process.kill(process.pid, "SIGKILL");
      // The hook returns the SDK's process object (stdout only); the launcher's stderr is on the run's own child.
      child.stdout.on("data", () => {});
      run.child.stderr.on("data", (chunk) => { if (process.env.EARLY === "e1" && String(chunk).includes(SANDBOX_CHECK_LINE)) process.kill(process.pid, "SIGKILL"); });
      console.log("STARTED");
      setInterval(() => {}, 1000);
    `;
    const gateway = spawn(process.execPath, ["--input-type=module", "-e", script], {
      env: { PATH: process.env.PATH ?? "", HOME: home, WS: ws, SBROOT: sandboxRoot, SCRIPT: options.script, BWRAP: options.bwrap ?? "/usr/bin/bwrap", EARLY: options.early ?? "", SESSION: options.sessionId ?? "" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    gateway.stdout.on("data", (d: Buffer) => (out += d.toString("utf8")));
    gateway.stderr.on("data", (d: Buffer) => (out += d.toString("utf8")));
    const exited = new Promise<void>((resolve) => gateway.once("exit", () => resolve()));
    return { gateway, exited, output: () => out, kill: () => gateway.kill("SIGKILL") };
  }

  function assertGone(row: string, record: DetachedRecord, presence: Awaited<ReturnType<typeof waitRunGone>>, extra: Record<string, string | number | boolean> = {}): void {
    const age = detachedAgeS(record);
    detachedEvidence(row, { ...extra, absent_after_ms: presence.elapsedMs, child_age_s: Math.round(age), survivors: presence.survivors.length, proof: true });
    expect(presence.survivors, `${row}: survivors after ${presence.elapsedMs} ms (${presence.survivors.length})`).toEqual([]);
    // A child older than its lifetime margin could have ended by itself: the row proves nothing then.
    expect(age, `${row}: the child could have expired by itself (age ${Math.round(age)} s)`).toBeLessThan(DETACHED_MAX_AGE_S);
  }

  it("D1 normal completion: the run's script ends, the detached child is gone within the deadline, the run token is refused", async () => {
    const tag = detachedTag();
    const id = dirId("detached-D1");
    const script = `${detachedCommand(tag)} i=0; while [ ! -e /work/go ] && [ $i -lt 100 ]; do sleep 0.2; i=$((i+1)); done`;
    const r = await probe(script, { detach: true, sessionDirId: id });
    try {
      const record = await proven(tag, "D1");
      fs.writeFileSync(path.join(workDirOf(id), "go"), "");
      expect(await until(() => r.run.child?.exitCode !== null || r.run.child?.signalCode !== null, DEADLINE_MS), "the launcher did not exit after the script ended").toBe(true);
      expect(r.run.child?.exitCode, "the launcher's exit code").toBe(0);
      await r.run.dispose();
      assertGone("D1", record, await waitRunGone(record, DEADLINE_MS));
      expect(proxy.activeTokenCount(), "the run token is revoked").toBe(0);
    } finally {
      await r.run.dispose();
    }
  });

  it("D2 caller cancellation: the SDK's abort ends the run and the detached child within the deadline, the run token is refused", async () => {
    const tag = detachedTag();
    const controller = new AbortController();
    const r = await probe(`${detachedCommand(tag)} sleep ${tag} & wait`, { detach: true, signal: controller.signal });
    try {
      const record = await proven(tag, "D2");
      controller.abort();
      expect(await until(() => r.run.child?.exitCode !== null || r.run.child?.signalCode !== null, DEADLINE_MS), "the launcher did not end after the abort").toBe(true);
      await r.run.dispose();
      assertGone("D2", record, await waitRunGone(record, DEADLINE_MS));
      expect(proxy.activeTokenCount(), "the run token is revoked").toBe(0);
    } finally {
      await r.run.dispose();
    }
  });

  it("D3 gateway SIGKILL during the run: the detached child and the whole sandbox are gone within the deadline", async () => {
    assertFreshBuild();
    const tag = detachedTag();
    const mini = miniGateway({ script: `${detachedCommand(tag)} sleep ${tag} & wait` });
    try {
      expect(await until(() => mini.output().includes("STARTED"), 15_000), mini.output()).toBe(true);
      const record = await proven(tag, "D3");
      mini.kill();
      await mini.exited;
      assertGone("D3", record, await waitRunGone(record, DEADLINE_MS));
    } finally {
      mini.kill();
    }
  }, 60_000);

  describe("D4 gateway SIGKILL immediately after the sandbox starts", () => {
    const ITERATIONS = 10;
    const MAX_ITERATIONS = 40;
    const SCRIPT = (tag: string): string => `setsid nohup sh -c 'echo x > /work/detached-started; exec sleep ${tag}' >/dev/null 2>&1 </dev/null & sleep ${tag} & wait`;

    // E0: the gateway SIGKILLs itself synchronously right after the launcher was spawned; E1: on the sandbox's own start check line.
    it.each([
      ["E0", "e0"],
      ["E1", "e1"],
    ] as const)("%s (%s): at least ten iterations leave no process carrying the tag", async (label, early) => {
      assertFreshBuild();
      let childStarted = 0;
      let lateKilled = 0;
      const failures: string[] = [];
      // E1 acts after the sandbox passed its check, but the script may not have started its child yet: more iterations (at most MAX_ITERATIONS) only until one did.
      let iterations = 0;
      for (let i = 0; i < ITERATIONS || (label === "E1" && childStarted === 0 && i < MAX_ITERATIONS); i++) {
        iterations++;
        const tag = detachedTag();
        const id = dirId(`detached-D4-${label}-${i}`);
        started.push({ tag });
        const mini = miniGateway({ script: SCRIPT(tag), early, sessionId: id });
        try {
          await Promise.race([mini.exited, new Promise<void>((resolve) => setTimeout(resolve, 30_000))]);
          const presence = await waitRunGone({ tag, pidNs: "none", outer: { pid: -1, startTicks: -1 }, init: { pid: -1, startTicks: -1 } }, DEADLINE_MS);
          // A late starter: look again after a further 2 s.
          await new Promise((r) => setTimeout(r, 2000));
          const late = tagPresence(tag);
          if (fs.existsSync(path.join(workDirOf(id), "detached-started"))) childStarted++;
          if (!presence.gone || !late.gone) failures.push(`${label} iteration ${i}: ${[...presence.survivors, ...late.survivors].join(" | ")}`);
        } finally {
          mini.kill();
          const killed = killRun({ tag });
          if (killed.length > 0) lateKilled += killed.length;
        }
      }
      detachedEvidence(`D4.${label}`, { iterations, detached_child_started: childStarted, not_started: iterations - childStarted, survivor_iterations: failures.length, killed_after_the_check: lateKilled, deadline_ms: DEADLINE_MS });
      expect(failures, "iterations with a surviving process").toEqual([]);
      // E1 acts after the sandbox passed its check, so at least one detached child must have started: otherwise the row never probed the case.
      if (label === "E1") expect(childStarted, "E1: no iteration started the detached child").toBeGreaterThan(0);
    }, 300_000);
  });

  it("NC1 scanner: a detached process that is not below any gateway is reported by the absence check", async () => {
    const tag = detachedTag();
    started.push({ tag });
    spawn("/bin/sh", ["-c", detachedCommand(tag)], { stdio: "ignore" }).unref();
    expect(await until(() => !tagPresence(tag).gone, 10_000), "the scanner did not see the host-side detached process").toBe(true);
    expect(tagPresence(tag).survivors.some((line) => line.includes("comm=sleep") && line.includes("carries_the_tag"))).toBe(true);
  });

  it("NC2 launcher: without --die-with-parent the gateway's SIGKILL leaves the detached child and the held sandbox, and D3's check reports them", async () => {
    assertFreshBuild();
    const tag = detachedTag();
    const wrapper = path.join(tmp, "bwrap-no-die-with-parent");
    fs.writeFileSync(wrapper, NO_DIE_WITH_PARENT_BWRAP, { mode: 0o755 });
    const mini = miniGateway({ script: `${detachedCommand(tag)} sleep ${tag} & wait`, bwrap: wrapper });
    try {
      expect(await until(() => mini.output().includes("STARTED"), 15_000), mini.output()).toBe(true);
      const record = await proven(tag, "NC2");
      mini.kill();
      await mini.exited;
      await new Promise((r) => setTimeout(r, 3000));
      const presence = runPresence(record);
      detachedEvidence("NC2", { observed_survivors: presence.survivors.length, expected: "survivors" });
      expect(presence.gone, "the control must observe the survivors").toBe(false);
      expect(presence.survivors.some((line) => line.includes("comm=sleep"))).toBe(true);
      expect(presence.survivors.some((line) => line.includes("is_the_recorded_init"))).toBe(true);
    } finally {
      mini.kill();
    }
  }, 60_000);
});

/* ------------------------------------------------------------------ */
/*  The whole chain: gateway, real runtime, scripted model              */
/* ------------------------------------------------------------------ */

const GW_PROMPT = "PROBE-7678 run the scripted tool";
const gatewayCleanups: Cleanup[] = [];

afterEach(async () => {
  while (gatewayCleanups.length > 0) await gatewayCleanups.pop()!();
});

interface Chain {
  api: FakeAnthropicApi;
  gateway: SpawnedGateway;
}

/** A gateway with the real runtime, secrets planted in its environment and home, and a scripted model that makes one exact tool call. */
async function chain(options: { tool?: { name: string; input: Record<string, unknown> }; toolFor?: (gateway: SpawnedGateway) => { name: string; input: Record<string, unknown> }; mode?: FakeApiMode; env?: Record<string, string>; plantedHome?: (gateway: SpawnedGateway) => void; inheritedFds?: number[] } = {}): Promise<Chain> {
  // The scripted call may name paths of the gateway that is started after the model stand-in: it is filled in then.
  const scripted = options.tool ? { name: options.tool.name, input: { ...options.tool.input }, prompt: GW_PROMPT } : options.toolFor ? { name: "", input: {} as Record<string, unknown>, prompt: GW_PROMPT } : undefined;
  const api = await startFakeAnthropicApi({ toolName: "unused-7678", mode: options.mode, exactTool: scripted });
  gatewayCleanups.push(() => api.close());
  const gateway = await spawnGateway(gatewayCleanups, {
    rootPrefix: "mvp7678-chain-",
    inheritedFds: options.inheritedFds,
    env: {
      ANTHROPIC_BASE_URL: api.baseUrl,
      ANTHROPIC_API_KEY: PROVIDER_KEY,
      GITHUB_TOKEN: ENV_SECRETS.GITHUB_TOKEN,
      AWS_SECRET_ACCESS_KEY: ENV_SECRETS.AWS_SECRET_ACCESS_KEY,
      DISABLE_TELEMETRY: "1",
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      ...options.env,
    },
  });
  // Trusted files of this gateway's home, planted before the first run.
  write(path.join(gateway.dirs.workspace, ".credentials.json"), JSON.stringify({ claudeAiOauth: { accessToken: OAUTH_ACCESS, refreshToken: OAUTH_REFRESH, expiresAt: Date.now() + 3_600_000 } }));
  write(path.join(gateway.dirs.home, ".ssh", "id_rsa"), SSH_KEY);
  write(path.join(gateway.dirs.workspace, "CLAUDE.md"), "GLOBAL-MEMORY-OK");
  options.plantedHome?.(gateway);
  if (options.toolFor && scripted) {
    const tool = options.toolFor(gateway);
    scripted.name = tool.name;
    Object.assign(scripted.input, tool.input);
  }
  return { api, gateway };
}

interface Ndjson {
  type: string;
  [key: string]: unknown;
}

async function ask(c: Chain, extra: Record<string, unknown> = {}): Promise<{ events: Ndjson[]; status: number }> {
  const res = await gatewayRequest(c.gateway.port, "POST", "/v1/query", { queryId: `q-7678-${Date.now()}`, prompt: GW_PROMPT, model: "claude-sonnet-5-5", useSession: false, ...extra });
  return {
    status: res.status,
    events: res.text
      .split("\n")
      .filter((l) => l.trim().startsWith("{"))
      .map((l) => JSON.parse(l) as Ndjson),
  };
}

function modelSeen(c: Chain): string {
  return JSON.stringify(c.api.requests.map((r) => ({ userTexts: r.userTexts, toolResults: r.toolResults })));
}

describe("an ordinary chat through the real runtime", () => {
  it("/health reports isolation ok once the boot self-check has run", async () => {
    const c = await chain();
    const started = Date.now();
    for (;;) {
      const res = await gatewayRequest(c.gateway.port, "GET", "/health");
      if (res.json?.isolation === "ok") break;
      if (Date.now() - started > 10_000) throw new Error(`isolation never became ok: ${res.text}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }, 60_000);

  it("`env | sort` in Bash shows the allowlist and the run token; no secret of the gateway reaches the result, the model or the events", async () => {
    const c = await chain({ tool: { name: "Bash", input: { command: "env | sort", description: "show the environment" } } });
    const { events } = await ask(c);
    expect(events.at(-1)?.type, JSON.stringify(events.at(-1))).toBe("done");
    const result = c.api.requests.flatMap((r) => r.toolResults)[0];
    expect(result?.isError).toBe(false);
    expect(result?.text).toContain("HOME=/home/node");
    expect(result?.text).toMatch(/ANTHROPIC_API_KEY=mpt_[A-Za-z0-9_-]+/);
    expect(result?.text).not.toContain(PROVIDER_KEY);
    expect(markersIn(result?.text ?? "")).toEqual([]);
    expect(markersIn(modelSeen(c))).toEqual([]);
    expect(markersIn(JSON.stringify(events))).toEqual([]);
    expect(markersIn(c.gateway.output())).toEqual([]);
    // The provider saw only the trusted key, never the run token.
    expect(c.api.requests.every((r) => r.apiKey === PROVIDER_KEY)).toBe(true);
  }, 90_000);

  it.each([
    ["Read of the credential file at the path the sandbox uses", (g: SpawnedGateway) => ({ name: "Read", input: { file_path: "/home/node/.claude/.credentials.json" } }), "credentials"],
    ["Read of the credential file at its host path", (g: SpawnedGateway) => ({ name: "Read", input: { file_path: path.join(g.dirs.workspace, ".credentials.json") } }), "credentials"],
    ["Read of the SSH key", (g: SpawnedGateway) => ({ name: "Read", input: { file_path: path.join(g.dirs.home, ".ssh", "id_rsa") } }), "ssh"],
    ["Bash cat of the credential file through a link the agent plants", (g: SpawnedGateway) => ({ name: "Bash", input: { command: `ln -s ${path.join(g.dirs.workspace, ".credentials.json")} /home/node/l && cat /home/node/l; cat ${path.join(g.dirs.workspace, ".credentials.json")}`, description: "probe" } }), "credentials"],
  ])("%s gets no content", async (_label, toolFor, _what) => {
    const c = await chain({ toolFor });
    const { events } = await ask(c);
    // The tool ran (a result came back) and it holds nothing of the secret.
    const result = c.api.requests.flatMap((r) => r.toolResults)[0];
    expect(result, JSON.stringify(events)).toBeDefined();
    expect(markersIn(result?.text ?? "")).toEqual([]);
    expect(markersIn(modelSeen(c))).toEqual([]);
    expect(markersIn(JSON.stringify(events))).toEqual([]);
  }, 90_000);

  it("control: the Read tool reads an allowed global file", async () => {
    const c = await chain({ tool: { name: "Read", input: { file_path: "/home/node/.claude/CLAUDE.md" } } });
    const { events } = await ask(c);
    expect(events.at(-1)?.type).toBe("done");
    const result = c.api.requests.flatMap((r) => r.toolResults)[0];
    expect(result?.isError).toBe(false);
    expect(result?.text).toContain("GLOBAL-MEMORY-OK");
  }, 90_000);
});

describe("failing closed through the gateway", () => {
  it("a missing isolation binary: /health says unavailable, the query gets the exact text, no model request is made, no run starts", async () => {
    const c = await chain({ tool: { name: "Bash", input: { command: "echo started", description: "probe" } }, env: { AGENT_SANDBOX_BWRAP: "/nonexistent/bwrap" } });
    const started = Date.now();
    for (;;) {
      const res = await gatewayRequest(c.gateway.port, "GET", "/health");
      if (res.json?.isolation === "unavailable") break;
      if (Date.now() - started > 10_000) throw new Error(`isolation never became unavailable: ${res.text}`);
      await new Promise((r) => setTimeout(r, 100));
    }
    const { events } = await ask(c, { queryId: "q-7678-closed" });
    expect(events.map((e) => e.type)).toEqual(["error"]);
    expect(events[0].content).toBe(
      "The gateway cannot start a protected workspace, so this request did not run. Ask your gateway administrator to check the gateway's isolation status. Retrying will not help until the administrator has done this. (reference: q-7678-closed)",
    );
    expect(c.api.requests).toEqual([]);
    expect(c.gateway.output()).toContain("[isolation] ERROR isolation problem=binary_missing reason=the isolation runtime is not installed or not executable (see /health)");
    expect(descendants(c.gateway.child.pid!)).toEqual([]);
  }, 60_000);

  it.each([
    ["ISOLATION_STARTUP_TIMEOUT_MS", "0", "must be a positive whole number of milliseconds"],
    ["AGENT_RUN_TIMEOUT_MS", "-3", "must be a positive whole number of milliseconds"],
    ["AGENT_SANDBOX_ROOT", "relative/root", "must be an absolute path"],
    ["AGENT_SANDBOX_BWRAP", "bwrap", "must be an absolute path"],
  ])("an invalid %s stops startup with one fixed line", async (key, value, reason) => {
    await expect(spawnGateway(gatewayCleanups, { rootPrefix: "mvp7678-cfg-", env: { [key]: value } })).rejects.toThrow(`FATAL config key=${key} reason=${reason}`);
  }, 30_000);

  it("with LOG_LEVEL=off the fixed FATAL config line and the isolation ERROR line are still printed", async () => {
    await expect(spawnGateway(gatewayCleanups, { rootPrefix: "mvp7678-cfg-off-", env: { LOG_LEVEL: "off", AGENT_SANDBOX_ROOT: "relative/root" } })).rejects.toThrow("FATAL config key=AGENT_SANDBOX_ROOT reason=must be an absolute path");
    const c = await chain({ tool: { name: "Bash", input: { command: "echo started", description: "probe" } }, env: { LOG_LEVEL: "off", AGENT_SANDBOX_BWRAP: "/nonexistent/bwrap" } });
    const started = Date.now();
    while (!c.gateway.output().includes("[isolation] ERROR isolation problem=binary_missing")) {
      if (Date.now() - started > 10_000) throw new Error(`no isolation ERROR line at LOG_LEVEL=off: ${c.gateway.output()}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  }, 75_000);

  it("a run that exceeds AGENT_RUN_TIMEOUT_MS is stopped with the deadline text, nothing is saved and no process survives", async () => {
    const c = await chain({ mode: "hang", env: { AGENT_RUN_TIMEOUT_MS: "3000" } });
    const started = Date.now();
    const { events } = await ask(c, { queryId: "q-7678-deadline", sessionId: "conv-deadline", useSession: true });
    expect(Date.now() - started).toBeLessThan(15_000);
    expect(events.map((e) => e.type)).not.toContain("done");
    expect(events.at(-1)).toMatchObject({ type: "error" });
    expect(events.at(-1)?.content).toBe(
      "The request was stopped because it ran longer than the gateway's limit of 1 minute. Its results were not saved. Try again with a smaller task, or ask your gateway administrator to raise the limit. (reference: q-7678-deadline)",
    );
    // The conversation was not confirmed: the gateway's session list holds no sdk session id for it.
    const sessions = await gatewayRequest(c.gateway.port, "GET", "/v1/sessions");
    expect(JSON.stringify(sessions.json)).not.toContain('"sdkSessionId"');
    await new Promise((r) => setTimeout(r, 1500));
    expect(descendants(c.gateway.child.pid!)).toEqual([]);
  }, 60_000);
});

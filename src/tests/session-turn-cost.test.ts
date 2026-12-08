/**
 * Turn cost of a resumed conversation (sessions.ts recordSessionCost, query.ts): the runtime restores its cost state
 * on resume, so `total_cost_usd` of a resumed turn is the running total of the SDK session. The `done` event's
 * `costUsd` is the cost of this turn only; `sessionCostUsd` carries the reported total. The agent run is mocked.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import express from "express";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let dir: string;
const runQuery = vi.fn();

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "session-turn-cost-"));
  process.env.SESSION_PERSIST_PATH = path.join(dir, "sessions.json");
  process.env.TOOLS_PERSIST_PATH = path.join(dir, "tools.json");
  process.env.MCP_SERVERS_PERSIST_PATH = path.join(dir, "mcp-servers.json");
  process.env.AGENT_SANDBOX_ROOT = path.join(dir, "store");
  fs.mkdirSync(path.join(dir, "store", "sessions"), { recursive: true, mode: 0o700 });
  vi.spyOn(console, "log").mockImplementation(() => {});
  runQuery.mockReset();
  vi.resetModules();
});

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env.SESSION_PERSIST_PATH;
  delete process.env.TOOLS_PERSIST_PATH;
  delete process.env.MCP_SERVERS_PERSIST_PATH;
  delete process.env.AGENT_SANDBOX_ROOT;
  fs.rmSync(dir, { recursive: true, force: true });
});

async function app(): Promise<express.Express> {
  vi.doMock("../agent.js", () => ({ runQuery: (...args: unknown[]) => runQuery(...args), DEFAULT_TOOLS: [] }));
  const { queryRouter } = await import("../query.js");
  const server = express();
  server.use(express.json());
  server.use((req, _res, next) => {
    req.clientLabel = "reqlift";
    next();
  });
  server.use(queryRouter);
  return server;
}

function result(sdkSessionId: string, totalCostUsd: number) {
  return { response: "answer", resultData: { session_id: sdkSessionId, usage: { input_tokens: 1, output_tokens: 1 }, modelUsage: {}, total_cost_usd: totalCostUsd } };
}

async function done(server: express.Express, body: Record<string, unknown>): Promise<{ costUsd: number; sessionCostUsd: number }> {
  const res = await request(server).post("/v1/query").send({ model: "m", prompt: "hi", ...body });
  const events = res.text.split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l) as Record<string, unknown>);
  const last = events.at(-1) as { type: string; costUsd: number; sessionCostUsd: number };
  expect(last.type).toBe("done");
  return last;
}

describe("turn cost of a conversation", () => {
  it("a resumed turn reports the difference to the session total, the total stays visible", async () => {
    const server = await app();
    runQuery.mockResolvedValueOnce(result("sdk-1", 1.5));
    expect(await done(server, { queryId: "q1", sessionId: "c1" })).toMatchObject({ costUsd: 1.5, sessionCostUsd: 1.5 });
    runQuery.mockResolvedValueOnce(result("sdk-1", 2.25));
    const second = await done(server, { queryId: "q2", sessionId: "c1" });
    expect(second.costUsd).toBeCloseTo(0.75, 10);
    expect(second.sessionCostUsd).toBe(2.25);
    runQuery.mockResolvedValueOnce(result("sdk-1", 2.25));
    expect((await done(server, { queryId: "q3", sessionId: "c1" })).costUsd).toBe(0);
  });

  it("the stored total survives a gateway restart", async () => {
    runQuery.mockResolvedValueOnce(result("sdk-1", 10));
    await done(await app(), { queryId: "q1", sessionId: "c1" });
    expect((await import("../sessions.js")).flushSessions()).toBe(true);
    const stored = JSON.parse(fs.readFileSync(process.env.SESSION_PERSIST_PATH!, "utf8")) as { sessionsByLabel: Record<string, Record<string, { sdkCost?: { sdkSessionId: string; totalUsd: number } }>> };
    expect(stored.sessionsByLabel.reqlift.c1.sdkCost).toEqual({ sdkSessionId: "sdk-1", totalUsd: 10 });
    vi.resetModules();
    const restarted = await app();
    (await import("../sessions.js")).loadSessions();
    runQuery.mockResolvedValueOnce(result("sdk-1", 10.4));
    expect((await done(restarted, { queryId: "q2", sessionId: "c1" })).costUsd).toBeCloseTo(0.4, 10);
  });

  it("a new SDK session or a lower total counts in full", async () => {
    const server = await app();
    runQuery.mockResolvedValueOnce(result("sdk-1", 5));
    await done(server, { queryId: "q1", sessionId: "c1" });
    runQuery.mockResolvedValueOnce(result("sdk-2", 7));
    expect((await done(server, { queryId: "q2", sessionId: "c1" })).costUsd).toBe(7);
    runQuery.mockResolvedValueOnce(result("sdk-2", 0.3));
    expect((await done(server, { queryId: "q3", sessionId: "c1" })).costUsd).toBe(0.3);
  });

  it("conversations do not share a total; a request without a conversation reports the runtime value", async () => {
    const server = await app();
    runQuery.mockResolvedValueOnce(result("sdk-a", 3));
    await done(server, { queryId: "q1", sessionId: "a" });
    runQuery.mockResolvedValueOnce(result("sdk-b", 4));
    expect((await done(server, { queryId: "q2", sessionId: "b" })).costUsd).toBe(4);
    runQuery.mockResolvedValueOnce(result("sdk-x", 0.9));
    expect((await done(server, { queryId: "q3", useSession: false })).costUsd).toBe(0.9);
  });
});

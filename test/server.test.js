"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createTraceXApp } = require("../server.js");

function rawGetStatus(port, reqPath) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: "127.0.0.1", port, path: reqPath }, res => {
      res.resume();
      resolve(res.statusCode);
    });
    req.on("error", reject);
  });
}

test("Server exposes authenticated telemetry, process, gate, and audit endpoints while blocking raw source access", async () => {
  const tmpSandbox = fs.mkdtempSync(path.join(os.tmpdir(), "tracex-srv-"));
  const mockInspector = {
    async snapshot() {
      return {
        processes: [{ pid: 4000, name: "node", cpuSec: 1.1, memMB: 45, threads: 6, path: "node", ports: [{ proto: "TCP", port: 3000 }] }],
        sockets: [{ proto: "TCP", localAddr: "127.0.0.1", localPort: 3000, state: "LISTENING", pid: 4000, processName: "node" }],
        summary: { totalProcesses: 1, totalSockets: 1, listeningPorts: 1, establishedSockets: 0, topMem: [], topCpu: [] }
      };
    }
  };

  const app = createTraceXApp({ sandboxRoot: tmpSandbox, processInspector: mockInspector });
  await new Promise(resolve => app.server.listen(0, "127.0.0.1", resolve));
  const { port } = app.server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // Allowed UI assets work, server source & traversal blocked
    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.match(await home.text(), /TraceX Host Observatory/);

    assert.equal(await rawGetStatus(port, "/server.js"), 403);
    assert.equal(await rawGetStatus(port, "/../../secret.txt"), 403);
    assert.equal(await rawGetStatus(port, "/%2e%2e/%2e%2e/secret.txt"), 403);

    // Unauthenticated gate calls rejected
    const unauth = await fetch(`${base}/api/gate/files`);
    assert.equal(unauth.status, 401);

    // Login as user1 (operator)
    const loginRes = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "user1", password: "user123" })
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    const token = loginData.token;
    assert.ok(token);

    // Telemetry & processes endpoints
    const tele = await (await fetch(`${base}/api/telemetry`)).json();
    assert.equal(tele.source, "node-host");
    const procs = await (await fetch(`${base}/api/processes`)).json();
    assert.equal(procs.summary.totalProcesses, 1);

    // Write & read through Secure Gate
    const writeRes = await fetch(`${base}/api/gate/file`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-tracex-token": token },
      body: JSON.stringify({ path: "logs/app.txt", content: "audit verified" })
    });
    assert.equal(writeRes.status, 200);

    const readRes = await fetch(`${base}/api/gate/file?path=logs/app.txt`, {
      headers: { "x-tracex-token": token }
    });
    assert.equal(readRes.status, 200);
    assert.equal((await readRes.json()).content, "audit verified");

    // Traversal blocked with 403
    const trav = await fetch(`${base}/api/gate/file?path=../server.js`, {
      headers: { "x-tracex-token": token }
    });
    assert.equal(trav.status, 403);

    // Operator cannot export audit (403); admin can (200)
    const expOp = await fetch(`${base}/api/audit/export`, { headers: { "x-tracex-token": token } });
    assert.equal(expOp.status, 403);

    await fetch(`${base}/api/auth/switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-tracex-token": token },
      body: JSON.stringify({ username: "admin" })
    });

    const expAdmin = await fetch(`${base}/api/audit/export`, { headers: { "x-tracex-token": token } });
    assert.equal(expAdmin.status, 200);
    const snap = await expAdmin.json();
    assert.ok(snap.logs.length >= 4);

    // Spawn and inspect worker process endpoint
    const spRes = await fetch(`${base}/api/gate/spawn`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-tracex-token": token },
      body: JSON.stringify({ label: "srv_w1", memLimitMB: 32, durationSec: 10 })
    });
    assert.equal(spRes.status, 200);
    const spData = await spRes.json();
    assert.equal(spData.ok, true);

    const wkRes = await fetch(`${base}/api/gate/workers`, { headers: { "x-tracex-token": token } });
    assert.equal(wkRes.status, 200);
    assert.equal((await wkRes.json()).active.length, 1);
  } finally {
    await new Promise(resolve => app.server.close(resolve));
    fs.rmSync(tmpSandbox, { recursive: true, force: true });
  }
});

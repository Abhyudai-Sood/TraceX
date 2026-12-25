"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { HostTelemetryCollector } = require("../src/host/telemetry.js");
const {
  HostProcessInspector,
  parseWindowsNetstat,
  parseWindowsProcessesJson,
  parseUnixPs,
  splitHostPort
} = require("../src/host/processes.js");

test("HostTelemetryCollector captures real OS CPU, memory, disks, and rolling history", () => {
  const collector = new HostTelemetryCollector({ maxHistory: 5 });
  const snap1 = collector.sample();
  const snap2 = collector.sample();

  assert.equal(snap2.source, "node-host");
  assert.ok(snap2.cpuCores >= 1);
  assert.equal(snap2.perCore.length, snap2.cpuCores);
  assert.ok(snap2.totalMemMB > 0);
  assert.ok(snap2.usedMemPct >= 0 && snap2.usedMemPct <= 100);
  assert.ok(Array.isArray(snap2.disks) && snap2.disks.length >= 1);
  assert.ok(snap2.history.length >= 2 && snap2.history.length <= 5);
  assert.ok(snap1.timestamp <= snap2.timestamp);
});

test("Windows netstat and process parsers map listening ports to PIDs accurately", () => {
  assert.deepEqual(splitHostPort("127.0.0.1:3000"), { addr: "127.0.0.1", port: 3000 });
  assert.deepEqual(splitHostPort("[::]:8080"), { addr: "[::]", port: 8080 });

  const netOut = [
    "Active Connections",
    "  Proto  Local Address          Foreign Address        State           PID",
    "  TCP    127.0.0.1:3000         0.0.0.0:0              LISTENING       4120",
    "  TCP    192.168.1.5:51234      142.250.190.78:443     ESTABLISHED     8800",
    "  UDP    0.0.0.0:5353           *:*                                    1204"
  ].join("\n");

  const sockets = parseWindowsNetstat(netOut);
  assert.equal(sockets.length, 3);
  assert.equal(sockets[0].localPort, 3000);
  assert.equal(sockets[0].state, "LISTENING");
  assert.equal(sockets[2].proto, "UDP");

  const procs = parseWindowsProcessesJson(JSON.stringify([
    { Id: 4120, ProcessName: "node", CPU: 1.5, WorkingSet64: 52428800, Threads: 10, Path: "C:\\Program Files\\nodejs\\node.exe" },
    { Id: 8800, ProcessName: "chrome", CPU: 22.1, WorkingSet64: 314572800, Threads: 42, Path: "C:\\chrome.exe" }
  ]));
  assert.equal(procs.length, 2);
  assert.equal(procs[0].memMB, 50);

  const unixProcs = parseUnixPs("  101 systemd         0.2  12288   1 /sbin/init\n  555 node            1.4  65536   8 node server.js");
  assert.equal(unixProcs.length, 2);
  assert.equal(unixProcs[1].memMB, 64);
});

test("HostProcessInspector correlates listening ports onto matching processes", async () => {
  const mockExec = (file, _args, _opts, cb) => {
    if (file.includes("powershell")) {
      cb(null, JSON.stringify([
        { Id: 4120, ProcessName: "node", CPU: 2.0, WorkingSet64: 67108864, Threads: 8, Path: "C:\\node.exe" }
      ]));
    } else {
      cb(null, "  TCP    127.0.0.1:3000         0.0.0.0:0              LISTENING       4120\n");
    }
  };

  const inspector = new HostProcessInspector({ platform: "win32", execFn: mockExec });
  const snap = await inspector.snapshot(true);
  assert.equal(snap.summary.totalProcesses, 1);
  assert.equal(snap.summary.listeningPorts, 1);
  assert.equal(snap.processes[0].ports[0].port, 3000);
  assert.equal(snap.sockets[0].processName, "node");
});

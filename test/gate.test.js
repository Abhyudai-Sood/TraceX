"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { USERS, ERRNO } = require("../src/security/policy.js");
const { SecurityAuditEngine, formatStrace } = require("../src/security/audit.js");
const { SecureGate } = require("../src/security/gate.js");

function makeTempGate() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tracex-gate-"));
  const audit = new SecurityAuditEngine();
  const mockInspector = {
    async snapshot() {
      return {
        processes: [
          { pid: 4, name: "System", cpuSec: 100, memMB: 10, threads: 120, path: "", ports: [] },
          { pid: 999999, name: "worker_test", cpuSec: 0.1, memMB: 12, threads: 1, path: "", ports: [] }
        ]
      };
    }
  };
  const gate = new SecureGate({ sandboxRoot: tmpDir, audit, processInspector: mockInspector });
  return { tmpDir, audit, gate };
}

test("SecureGate blocks path traversal and sensitive credential patterns with -EACCES", () => {
  const { tmpDir, audit, gate } = makeTempGate();
  try {
    const admin = USERS.admin;
    const traversal = gate.readFile(admin, "../package.json");
    assert.equal(traversal.ok, false);
    assert.equal(traversal.errno.code, ERRNO.EACCES.code);

    const secretRead = gate.readFile(admin, ".env");
    assert.equal(secretRead.ok, false);
    assert.equal(secretRead.errno.code, ERRNO.EACCES.code);

    const keyWrite = gate.writeFile(admin, "keys/server.key", "secret");
    assert.equal(keyWrite.ok, false);
    assert.equal(keyWrite.errno.code, ERRNO.EACCES.code);

    assert.ok(audit.alerts.some(a => a.rule === "path_traversal_probe"));
    assert.ok(audit.getStats().threatScore >= 20);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SecureGate enforces RBAC across admin, operator (user1), and viewer (guest)", async () => {
  const { tmpDir, gate } = makeTempGate();
  try {
    // Guest cannot list, write, or execute commands
    assert.equal(gate.listFiles(USERS.guest, "").errno.code, ERRNO.EACCES.code);
    assert.equal(gate.writeFile(USERS.guest, "test.txt", "hi").errno.code, ERRNO.EACCES.code);
    assert.equal((await gate.execCommand(USERS.guest, "uptime")).errno.code, ERRNO.EACCES.code);

    // Operator can write and read inside sandbox, and run safe diagnostics, but cannot delete
    const w = gate.writeFile(USERS.user1, "logs/test.log", "hello gate");
    assert.equal(w.ok, true);
    const r = gate.readFile(USERS.user1, "logs/test.log");
    assert.equal(r.ok, true);
    assert.equal(r.content, "hello gate");
    assert.equal(gate.deleteFile(USERS.user1, "logs/test.log").errno.code, ERRNO.EACCES.code);

    // Admin can delete
    assert.equal(gate.deleteFile(USERS.admin, "logs/test.log").ok, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SecureGate blocks command injection, forbidden binaries, and protected PID kills", async () => {
  const { tmpDir, audit, gate } = makeTempGate();
  try {
    const inj = await gate.execCommand(USERS.admin, "whoami && dir");
    assert.equal(inj.ok, false);
    assert.equal(inj.errno.code, ERRNO.EPERM.code);

    const forbidden = await gate.execCommand(USERS.admin, "rm -rf /");
    assert.equal(forbidden.ok, false);
    assert.equal(forbidden.errno.code, ERRNO.EPERM.code);

    // Allowed safe in-process & real Node binary execution
    const nodeVer = await gate.execCommand(USERS.user1, "node -v");
    assert.equal(nodeVer.ok, true);
    assert.match(nodeVer.stdout, /^v\d+\./);

    const lsOut = await gate.execCommand(USERS.user1, "ls");
    assert.equal(lsOut.ok, true);
    assert.match(lsOut.stdout, /README\.txt/);

    // Protected PIDs (0, 4, process.pid) cannot be killed even by admin
    const killSys = await gate.killProcess(USERS.admin, 4);
    assert.equal(killSys.ok, false);
    assert.equal(killSys.errno.code, ERRNO.EPERM.code);

    const killSelf = await gate.killProcess(USERS.admin, process.pid);
    assert.equal(killSelf.ok, false);
    assert.equal(killSelf.errno.code, ERRNO.EPERM.code);

    assert.ok(audit.alerts.some(a => a.rule === "cmd_injection_attempt"));
    assert.ok(audit.alerts.some(a => a.rule === "protected_pid_kill"));
    assert.match(formatStrace(audit.logs[0]), /SYS_/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SecureGate spawns memory-capped worker processes, enforces fork cap (-EAGAIN), and allows admin kill", async () => {
  const { tmpDir, audit, gate } = makeTempGate();
  gate.maxWorkers = 2;
  try {
    // Guest blocked from spawning
    const guestSpawn = gate.spawnWorker(USERS.guest, { label: "g1" });
    assert.equal(guestSpawn.ok, false);
    assert.equal(guestSpawn.errno.code, ERRNO.EACCES.code);

    // Operator spawns 2 real workers
    const w1 = gate.spawnWorker(USERS.user1, { label: "op_w1", memLimitMB: 32, durationSec: 10 });
    const w2 = gate.spawnWorker(USERS.user1, { label: "op_w2", memLimitMB: 48, durationSec: 10 });
    assert.equal(w1.ok && w2.ok, true);
    assert.equal(gate.listWorkers().active.length, 2);

    // 3rd spawn hits maxWorkers (-EAGAIN)
    const w3 = gate.spawnWorker(USERS.user1, { label: "op_w3" });
    assert.equal(w3.ok, false);
    assert.equal(w3.errno.code, ERRNO.EAGAIN.code);
    assert.ok(audit.alerts.some(a => a.rule === "fork_limit_reached"));

    // Operator cannot kill worker, admin can
    const opKill = await gate.killProcess(USERS.user1, w1.worker.pid);
    assert.equal(opKill.ok, false);
    assert.equal(opKill.errno.code, ERRNO.EACCES.code);

    const admKill = await gate.killProcess(USERS.admin, w1.worker.pid);
    assert.equal(admKill.ok, true);
    assert.equal(gate.listWorkers().active.length, 1);
    assert.ok(audit.getStats().syscallCounts.SYS_FORK_SANDBOX >= 3);
  } finally {
    gate.shutdownWorkers();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

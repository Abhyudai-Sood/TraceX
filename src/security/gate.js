"use strict";

const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { execFile, spawn } = require("node:child_process");
const {
  ROLE_CAPS,
  ERRNO,
  PROTECTED_PROCESS_NAMES,
  SENSITIVE_PATH_PATTERNS,
  SHELL_INJECTION_REGEX,
  SAFE_DIAG_COMMANDS
} = require("./policy.js");

function tokenizeCommand(line) {
  const tokens = [];
  let curr = "";
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) quote = null;
      else curr += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (curr) {
        tokens.push(curr);
        curr = "";
      }
    } else {
      curr += ch;
    }
  }
  if (curr) tokens.push(curr);
  return tokens;
}

class SecureGate {
  constructor(opts = {}) {
    this.sandboxRoot = path.resolve(opts.sandboxRoot || path.join(process.cwd(), "sandbox"));
    this.audit = opts.audit;
    this.processInspector = opts.processInspector || null;
    this.execFn = opts.execFn || execFile;
    this.spawnFn = opts.spawnFn || spawn;
    this.maxWorkers = opts.maxWorkers || 5;
    this.workers = new Map();
    this.recentExits = [];
    this.ensureSandboxSeeded();
  }

  ensureSandboxSeeded() {
    fs.mkdirSync(this.sandboxRoot, { recursive: true });
    const dirs = ["configs", "logs", "scripts"];
    for (const d of dirs) {
      fs.mkdirSync(path.join(this.sandboxRoot, d), { recursive: true });
    }

    const seedFiles = {
      "README.txt": "TraceX Sandbox Workspace\nAll file I/O and diagnostic commands execute through the Secure Execution Gate.\nAttempted path escapes (../) or secret reads (.env, *.key) are intercepted and audited.\n",
      "configs/service.json": JSON.stringify({ service: "tracex-gateway", port: 3000, sandboxJail: true, rateLimitPer4s: 8 }, null, 2),
      "logs/gateway.log": "[INFO] Secure Gate policy engine initialized\n[INFO] Host telemetry collector active\n[WARN] Unauthorized secret access rules armed\n",
      "scripts/healthcheck.js": "// Diagnostic reference script\nconsole.log('TraceX healthcheck OK:', process.platform, process.arch, process.version);\n"
    };

    for (const [rel, content] of Object.entries(seedFiles)) {
      const full = path.join(this.sandboxRoot, rel);
      if (!fs.existsSync(full)) {
        fs.writeFileSync(full, content, "utf8");
      }
    }
  }

  hasCapability(session, cap) {
    if (!session) return false;
    const caps = ROLE_CAPS[session.role] || [];
    return caps.includes(cap);
  }

  _log(session, op, target, decision, errno, detail = "", ruleTag = null, t0 = Date.now()) {
    if (!this.audit) return null;
    return this.audit.record({
      user: session ? session.username : "anonymous",
      role: session ? session.role : "unknown",
      uid: session ? session.uid : -1,
      op,
      target,
      detail,
      decision,
      errno,
      ruleTag,
      latencyMs: Math.max(0.1, Date.now() - t0)
    });
  }

  resolveSandboxPath(rawRel) {
    const cleanInput = String(rawRel || "").trim().replace(/\\/g, "/");
    if (cleanInput.includes("\0")) {
      return { ok: false, errno: ERRNO.EINVAL, ruleTag: "path_traversal", reason: "Null byte in path" };
    }

    if (cleanInput.includes("..")) {
      return { ok: false, errno: ERRNO.EACCES, ruleTag: "path_traversal", reason: "Path traversal (..) blocked" };
    }

    const stripped = cleanInput.replace(/^\/+/, "");
    if (SENSITIVE_PATH_PATTERNS.some(re => re.test(stripped))) {
      return { ok: false, errno: ERRNO.EACCES, ruleTag: "sensitive_file", reason: "Sensitive credential/key pattern blocked" };
    }

    const target = path.resolve(this.sandboxRoot, stripped);
    const relFromRoot = path.relative(this.sandboxRoot, target);
    if (relFromRoot.startsWith("..") || path.isAbsolute(relFromRoot)) {
      return { ok: false, errno: ERRNO.EACCES, ruleTag: "path_traversal", reason: "Resolved path escaped sandbox jail" };
    }

    // Realpath check on nearest existing parent to prevent symlink escape
    const realRoot = fs.realpathSync(this.sandboxRoot);
    let checkPath = target;
    while (!fs.existsSync(checkPath) && checkPath !== path.dirname(checkPath)) {
      checkPath = path.dirname(checkPath);
    }
    if (fs.existsSync(checkPath)) {
      const realCheck = fs.realpathSync(checkPath);
      const realRel = path.relative(realRoot, realCheck);
      if (realRel.startsWith("..") || path.isAbsolute(realRel)) {
        return { ok: false, errno: ERRNO.EACCES, ruleTag: "path_traversal", reason: "Symlink escape blocked" };
      }
    }

    return { ok: true, fullPath: target, relPath: relFromRoot.replace(/\\/g, "/") || "." };
  }

  listFiles(session, relPath = "") {
    const t0 = Date.now();
    if (!this.hasCapability(session, "fs_list")) {
      this._log(session, "fs_list", relPath || ".", "blocked", ERRNO.EACCES, "Role lacks fs_list capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES };
    }

    const resolved = this.resolveSandboxPath(relPath);
    if (!resolved.ok) {
      this._log(session, "fs_list", relPath || ".", "blocked", resolved.errno, resolved.reason, resolved.ruleTag, t0);
      return { ok: false, errno: resolved.errno, error: resolved.reason };
    }

    if (!fs.existsSync(resolved.fullPath)) {
      this._log(session, "fs_list", resolved.relPath, "blocked", ERRNO.ENOENT, "Directory not found", null, t0);
      return { ok: false, errno: ERRNO.ENOENT };
    }

    const st = fs.statSync(resolved.fullPath);
    if (!st.isDirectory()) {
      this._log(session, "fs_list", resolved.relPath, "blocked", ERRNO.EINVAL, "Not a directory", null, t0);
      return { ok: false, errno: ERRNO.EINVAL };
    }

    const entries = fs.readdirSync(resolved.fullPath, { withFileTypes: true })
      .map(ent => {
        const childFull = path.join(resolved.fullPath, ent.name);
        const childStat = fs.statSync(childFull);
        const childRel = path.relative(this.sandboxRoot, childFull).replace(/\\/g, "/");
        return {
          name: ent.name,
          relPath: childRel,
          type: ent.isDirectory() ? "dir" : "file",
          size: ent.isDirectory() ? 0 : childStat.size,
          modifiedAt: childStat.mtimeMs
        };
      })
      .sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === "dir" ? -1 : 1));

    this._log(session, "fs_list", resolved.relPath, "allowed", ERRNO.OK, `${entries.length} entries`, null, t0);
    return { ok: true, errno: ERRNO.OK, cwd: resolved.relPath, entries };
  }

  readFile(session, relPath) {
    const t0 = Date.now();
    if (!this.hasCapability(session, "fs_read")) {
      this._log(session, "fs_read", relPath || "", "blocked", ERRNO.EACCES, "Role lacks fs_read capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Role lacks fs_read capability" };
    }

    const resolved = this.resolveSandboxPath(relPath);
    if (!resolved.ok) {
      this._log(session, "fs_read", relPath || "", "blocked", resolved.errno, resolved.reason, resolved.ruleTag, t0);
      return { ok: false, errno: resolved.errno, error: resolved.reason };
    }

    if (!fs.existsSync(resolved.fullPath)) {
      this._log(session, "fs_read", resolved.relPath, "blocked", ERRNO.ENOENT, "File does not exist", null, t0);
      return { ok: false, errno: ERRNO.ENOENT, error: "File not found" };
    }

    const st = fs.statSync(resolved.fullPath);
    if (st.isDirectory()) {
      this._log(session, "fs_read", resolved.relPath, "blocked", ERRNO.EISDIR, "Target is a directory", null, t0);
      return { ok: false, errno: ERRNO.EISDIR, error: "Target is a directory" };
    }

    const content = fs.readFileSync(resolved.fullPath, "utf8");
    this._log(session, "fs_read", resolved.relPath, "allowed", ERRNO.OK, `${st.size}B`, null, t0);
    return { ok: true, errno: ERRNO.OK, path: resolved.relPath, size: st.size, modifiedAt: st.mtimeMs, content };
  }

  writeFile(session, relPath, content) {
    const t0 = Date.now();
    if (!this.hasCapability(session, "fs_write")) {
      this._log(session, "fs_write", relPath || "", "blocked", ERRNO.EACCES, "Role lacks fs_write capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Role lacks fs_write capability" };
    }

    const resolved = this.resolveSandboxPath(relPath);
    if (!resolved.ok) {
      this._log(session, "fs_write", relPath || "", "blocked", resolved.errno, resolved.reason, resolved.ruleTag, t0);
      return { ok: false, errno: resolved.errno, error: resolved.reason };
    }

    if (!resolved.relPath || resolved.relPath === ".") {
      this._log(session, "fs_write", relPath || "", "blocked", ERRNO.EINVAL, "Invalid filename", null, t0);
      return { ok: false, errno: ERRNO.EINVAL, error: "Invalid filename" };
    }

    const text = String(content === undefined || content === null ? "" : content);
    fs.mkdirSync(path.dirname(resolved.fullPath), { recursive: true });
    fs.writeFileSync(resolved.fullPath, text, "utf8");
    this._log(session, "fs_write", resolved.relPath, "allowed", ERRNO.OK, `${Buffer.byteLength(text)}B`, null, t0);
    return { ok: true, errno: ERRNO.OK, path: resolved.relPath, bytes: Buffer.byteLength(text) };
  }

  deleteFile(session, relPath) {
    const t0 = Date.now();
    if (!this.hasCapability(session, "fs_delete")) {
      this._log(session, "fs_delete", relPath || "", "blocked", ERRNO.EACCES, "Role lacks fs_delete capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Role lacks fs_delete capability" };
    }

    const resolved = this.resolveSandboxPath(relPath);
    if (!resolved.ok) {
      this._log(session, "fs_delete", relPath || "", "blocked", resolved.errno, resolved.reason, resolved.ruleTag, t0);
      return { ok: false, errno: resolved.errno, error: resolved.reason };
    }

    if (!fs.existsSync(resolved.fullPath)) {
      this._log(session, "fs_delete", resolved.relPath, "blocked", ERRNO.ENOENT, "File not found", null, t0);
      return { ok: false, errno: ERRNO.ENOENT, error: "File not found" };
    }

    const st = fs.statSync(resolved.fullPath);
    if (st.isDirectory()) {
      this._log(session, "fs_delete", resolved.relPath, "blocked", ERRNO.EISDIR, "Directory deletion blocked", null, t0);
      return { ok: false, errno: ERRNO.EISDIR, error: "Cannot unlink directory" };
    }

    fs.unlinkSync(resolved.fullPath);
    this._log(session, "fs_delete", resolved.relPath, "allowed", ERRNO.OK, "unlinked", null, t0);
    return { ok: true, errno: ERRNO.OK, path: resolved.relPath };
  }

  async killProcess(session, pidInput) {
    const t0 = Date.now();
    const pid = parseInt(pidInput, 10);
    if (!Number.isFinite(pid) || pid < 0) {
      this._log(session, "process_kill", String(pidInput), "blocked", ERRNO.EINVAL, "Invalid PID", null, t0);
      return { ok: false, errno: ERRNO.EINVAL, error: "Invalid PID" };
    }

    if (!this.hasCapability(session, "process_kill")) {
      this._log(session, "process_kill", `PID ${pid}`, "blocked", ERRNO.EACCES, "Role lacks process_kill capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Only admin can terminate host processes" };
    }

    if (pid === 0 || pid === 4 || pid === process.pid) {
      this._log(session, "process_kill", `PID ${pid}`, "blocked", ERRNO.EPERM, "Kernel/self PID protected", "protected_pid", t0);
      return { ok: false, errno: ERRNO.EPERM, error: `PID ${pid} is protected by kernel guardrail` };
    }

    let targetName = `PID ${pid}`;
    if (this.processInspector) {
      try {
        const snap = await this.processInspector.snapshot();
        const found = snap.processes.find(p => p.pid === pid);
        if (found) {
          targetName = `${pid}:${found.name}`;
          if (PROTECTED_PROCESS_NAMES.has(found.name.toLowerCase())) {
            this._log(session, "process_kill", targetName, "blocked", ERRNO.EPERM, "Critical OS daemon protected", "protected_pid", t0);
            return { ok: false, errno: ERRNO.EPERM, error: `${found.name} (${pid}) is a protected system process` };
          }
        }
      } catch {
        // Proceed to OS kill if inspector unavailable
      }
    }

    try {
      process.kill(pid, "SIGTERM");
      const w = this.workers.get(pid);
      if (w) {
        w.status = "KILLED";
        w.endedAt = Date.now();
        this.recentExits.unshift({
          pid: w.pid,
          label: w.label,
          workload: w.workload,
          memLimitMB: w.memLimitMB,
          owner: w.owner,
          status: "KILLED",
          startedAt: w.startedAt,
          endedAt: w.endedAt
        });
        if (this.recentExits.length > 8) this.recentExits.length = 8;
        this.workers.delete(pid);
      }
      this._log(session, "process_kill", targetName, "allowed", ERRNO.OK, "SIGTERM delivered", null, t0);
      return { ok: true, errno: ERRNO.OK, target: targetName };
    } catch (err) {
      const errno = err.code === "ESRCH" ? ERRNO.ESRCH : ERRNO.EPERM;
      this._log(session, "process_kill", targetName, "blocked", errno, err.message, null, t0);
      return { ok: false, errno, error: err.message };
    }
  }

  spawnWorker(session, opts = {}) {
    const t0 = Date.now();
    const label = String(opts.label || "worker").trim().replace(/[^a-zA-Z0-9_.-]/g, "_") || "worker";
    const workload = ["heartbeat", "cpu_hash", "mem_alloc"].includes(opts.workload) ? opts.workload : "heartbeat";
    const memLimitMB = Math.max(16, Math.min(256, Math.floor(Number(opts.memLimitMB || 64))));
    const durationSec = Math.max(2, Math.min(30, Math.floor(Number(opts.durationSec || 10))));

    if (!this.hasCapability(session, "proc_spawn")) {
      this._log(session, "proc_spawn", label, "blocked", ERRNO.EACCES, "Role lacks proc_spawn capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Permission denied: viewer role cannot spawn worker processes" };
    }

    if (this.workers.size >= this.maxWorkers) {
      this._log(session, "proc_spawn", label, "blocked", ERRNO.EAGAIN, `Max ${this.maxWorkers} concurrent workers reached`, "fork_limit", t0);
      return { ok: false, errno: ERRNO.EAGAIN, error: `Fork limit reached (max ${this.maxWorkers} concurrent workers)` };
    }

    const durationMs = durationSec * 1000;
    let bodyScript = `setTimeout(()=>process.exit(0), ${durationMs}); setInterval(()=>{}, 500);`;
    if (workload === "cpu_hash") {
      bodyScript = `const c=require('crypto'); const end=Date.now()+${durationMs}; const iv=setInterval(()=>{ if(Date.now()>=end){clearInterval(iv);process.exit(0);return;} for(let i=0;i<250;i++){c.createHash('sha256').update('tracex-'+i).digest('hex');} }, 150);`;
    } else if (workload === "mem_alloc") {
      const allocMB = Math.max(4, Math.min(32, Math.floor(memLimitMB / 4)));
      bodyScript = `const buf=Buffer.alloc(${allocMB}*1024*1024, 1); setTimeout(()=>{ void buf.length; process.exit(0); }, ${durationMs}); setInterval(()=>{}, 500);`;
    }

    const child = this.spawnFn(
      process.execPath,
      [`--max-old-space-size=${memLimitMB}`, "-e", bodyScript],
      { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }
    );

    if (!child || !child.pid) {
      this._log(session, "proc_spawn", label, "blocked", ERRNO.EINVAL, "Failed to fork child process", null, t0);
      return { ok: false, errno: ERRNO.EINVAL, error: "Failed to spawn worker process" };
    }

    const now = Date.now();
    const record = {
      pid: child.pid,
      label,
      workload,
      memLimitMB,
      durationSec,
      owner: session.username,
      status: "RUNNING",
      startedAt: now,
      endsAt: now + durationMs,
      child
    };
    this.workers.set(child.pid, record);

    child.on("exit", code => {
      const existing = this.workers.get(child.pid);
      if (existing) {
        this.workers.delete(child.pid);
        this.recentExits.unshift({
          pid: existing.pid,
          label: existing.label,
          workload: existing.workload,
          memLimitMB: existing.memLimitMB,
          owner: existing.owner,
          status: code === 0 ? "EXITED" : `EXIT(${code})`,
          startedAt: existing.startedAt,
          endedAt: Date.now()
        });
        if (this.recentExits.length > 8) this.recentExits.length = 8;
        if (this.audit) {
          this.audit.record({
            user: "kernel",
            role: "system",
            uid: 0,
            pid: existing.pid,
            op: "process_exit",
            target: `${existing.pid}:${existing.label}`,
            detail: `code=${code === null ? "SIGTERM" : code} cap=${existing.memLimitMB}MB`,
            decision: "allowed",
            errno: ERRNO.OK,
            latencyMs: 0.2
          });
        }
      }
    });

    this._log(
      session,
      "proc_spawn",
      `${child.pid}:${label}`,
      "allowed",
      ERRNO.OK,
      `workload=${workload} cap=${memLimitMB}MB ttl=${durationSec}s`,
      null,
      t0
    );

    return {
      ok: true,
      errno: ERRNO.OK,
      worker: {
        pid: record.pid,
        label: record.label,
        workload: record.workload,
        memLimitMB: record.memLimitMB,
        durationSec: record.durationSec,
        owner: record.owner,
        status: record.status,
        startedAt: record.startedAt,
        endsAt: record.endsAt
      }
    };
  }

  listWorkers() {
    const now = Date.now();
    const active = Array.from(this.workers.values()).map(w => ({
      pid: w.pid,
      label: w.label,
      workload: w.workload,
      memLimitMB: w.memLimitMB,
      durationSec: w.durationSec,
      remainingSec: Math.max(0, Math.ceil((w.endsAt - now) / 1000)),
      owner: w.owner,
      status: w.status,
      startedAt: w.startedAt
    }));
    return { active, recentExits: this.recentExits.slice(), maxWorkers: this.maxWorkers };
  }

  shutdownWorkers() {
    for (const w of this.workers.values()) {
      try {
        w.child.kill("SIGTERM");
      } catch {
        // Ignore already-exited child
      }
    }
    this.workers.clear();
  }

  _runBinary(file, args) {
    return new Promise((resolve) => {
      this.execFn(file, args, { timeout: 4000, maxBuffer: 64 * 1024, windowsHide: true }, (err, stdout, stderr) => {
        if (err) {
          resolve({
            ok: false,
            timedOut: Boolean(err.killed),
            code: err.code,
            stdout: String(stdout || ""),
            stderr: String(stderr || err.message || "")
          });
          return;
        }
        resolve({
          ok: true,
          stdout: String(stdout || ""),
          stderr: String(stderr || "")
        });
      });
    });
  }

  async execCommand(session, rawCmd) {
    const t0 = Date.now();
    const line = String(rawCmd || "").trim();
    if (!line) {
      return { ok: false, errno: ERRNO.EINVAL, error: "Empty command" };
    }

    if (!this.hasCapability(session, "cmd_exec")) {
      this._log(session, "cmd_exec", line, "blocked", ERRNO.EACCES, "Role lacks cmd_exec capability", null, t0);
      return { ok: false, errno: ERRNO.EACCES, error: "Permission denied: viewer role cannot execute commands" };
    }

    if (SHELL_INJECTION_REGEX.test(line)) {
      this._log(session, "cmd_exec", line, "blocked", ERRNO.EPERM, "Shell metacharacters rejected", "cmd_injection", t0);
      return { ok: false, errno: ERRNO.EPERM, error: "Blocked: shell chaining/redirection metacharacters are forbidden" };
    }

    const tokens = tokenizeCommand(line);
    const cmd = (tokens[0] || "").toLowerCase();
    const args = tokens.slice(1);

    if (!SAFE_DIAG_COMMANDS.includes(cmd)) {
      this._log(session, "cmd_exec", line, "blocked", ERRNO.EPERM, `Command '${cmd}' not in allowlist`, "forbidden_cmd", t0);
      return {
        ok: false,
        errno: ERRNO.EPERM,
        error: `Blocked: '${cmd}' is outside the diagnostic allowlist (${SAFE_DIAG_COMMANDS.join(", ")})`
      };
    }

    // In-process gated handlers (ls, cat, ps, uptime, date)
    if (cmd === "uptime") {
      const s = Math.round(os.uptime());
      const out = `Host uptime: ${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m ${s % 60}s (${os.hostname()})`;
      this._log(session, "cmd_exec", line, "allowed", ERRNO.OK, "uptime", null, t0);
      return { ok: true, errno: ERRNO.OK, stdout: out };
    }

    if (cmd === "date") {
      const out = new Date().toISOString();
      this._log(session, "cmd_exec", line, "allowed", ERRNO.OK, "date", null, t0);
      return { ok: true, errno: ERRNO.OK, stdout: out };
    }

    if (cmd === "ls" || cmd === "dir") {
      const res = this.listFiles(session, args[0] || "");
      if (!res.ok) return { ok: false, errno: res.errno, error: res.error || res.errno.msg };
      const out = res.entries.map(e => `${e.type === "dir" ? "[DIR] " : "      "}${e.name.padEnd(24)} ${e.type === "dir" ? "-" : e.size + "B"}`).join("\n") || "(empty directory)";
      return { ok: true, errno: ERRNO.OK, stdout: out };
    }

    if (cmd === "cat") {
      if (!args[0]) return { ok: false, errno: ERRNO.EINVAL, error: "usage: cat <sandbox-relative-file>" };
      const res = this.readFile(session, args[0]);
      if (!res.ok) return { ok: false, errno: res.errno, error: res.error || res.errno.msg };
      return { ok: true, errno: ERRNO.OK, stdout: res.content };
    }

    if (cmd === "ps") {
      if (!this.processInspector) return { ok: false, errno: ERRNO.EINVAL, error: "Process inspector not attached" };
      const snap = await this.processInspector.snapshot();
      const filter = (args[0] || "").toLowerCase();
      const rows = snap.processes
        .filter(p => !filter || p.name.toLowerCase().includes(filter) || String(p.pid) === filter)
        .slice(0, 20)
        .map(p => `${String(p.pid).padEnd(7)} ${p.name.padEnd(22)} ${String(p.memMB + "MB").padEnd(9)} ${p.cpuSec}s`);
      this._log(session, "cmd_exec", line, "allowed", ERRNO.OK, `${rows.length} procs`, null, t0);
      return { ok: true, errno: ERRNO.OK, stdout: "PID     NAME                   RAM       CPU\n" + rows.join("\n") };
    }

    // Native OS diagnostic binaries via execFile (never shell=true)
    let bin = cmd;
    let binArgs = [];

    if (cmd === "node") {
      bin = process.execPath;
      binArgs = ["--version"];
    } else if (cmd === "ping") {
      const host = args[0] || "127.0.0.1";
      if (!/^[a-zA-Z0-9.:-]+$/.test(host)) {
        this._log(session, "cmd_exec", line, "blocked", ERRNO.EINVAL, "Invalid ping target", "cmd_injection", t0);
        return { ok: false, errno: ERRNO.EINVAL, error: "Invalid hostname/IP for ping" };
      }
      bin = "ping";
      binArgs = process.platform === "win32" ? ["-n", "2", host] : ["-c", "2", host];
    } else if (cmd === "netstat") {
      bin = "netstat";
      binArgs = process.platform === "win32" ? ["-ano", "-p", "TCP"] : ["-tuln"];
    } else if (cmd === "whoami" || cmd === "hostname") {
      bin = cmd;
      binArgs = [];
    }

    const res = await this._runBinary(bin, binArgs);
    if (!res.ok) {
      const errno = res.timedOut ? ERRNO.ETIMEDOUT : ERRNO.EINVAL;
      this._log(session, "cmd_exec", line, "blocked", errno, res.stderr.slice(0, 120), null, t0);
      return { ok: false, errno, error: res.stderr || "Execution failed" };
    }

    const output = res.stdout.slice(0, 16384).trim();
    this._log(session, "cmd_exec", line, "allowed", ERRNO.OK, `${output.length}B stdout`, null, t0);
    return { ok: true, errno: ERRNO.OK, stdout: output };
  }
}

module.exports = { SecureGate, tokenizeCommand };

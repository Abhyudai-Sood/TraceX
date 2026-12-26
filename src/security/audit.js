"use strict";

const { SYSCALL_MAP, ERRNO } = require("./policy.js");

class SecurityAuditEngine {
  constructor(opts = {}) {
    this.maxLogs = opts.maxLogs || 500;
    this.maxAlerts = opts.maxAlerts || 30;
    this.logs = [];
    this.alerts = [];
    this.nextId = 1;
  }

  record(event) {
    const syscall = SYSCALL_MAP[event.op] || String(event.op || "SYS_UNKNOWN").toUpperCase();
    const errnoObj = event.errno || (event.decision === "allowed" ? ERRNO.OK : ERRNO.EACCES);

    const entry = {
      id: this.nextId++,
      ts: event.ts || Date.now(),
      user: event.user || "anonymous",
      role: event.role || "unknown",
      uid: event.uid !== undefined ? event.uid : -1,
      pid: event.pid !== undefined ? event.pid : process.pid,
      op: event.op,
      syscall,
      target: String(event.target || ""),
      detail: String(event.detail || ""),
      decision: event.decision || "allowed",
      errnoCode: errnoObj.code !== undefined ? errnoObj.code : 0,
      errnoName: errnoObj.name || "OK",
      ruleTag: event.ruleTag || null,
      latencyMs: event.latencyMs !== undefined ? Math.max(0, Math.round(event.latencyMs * 10) / 10) : 0.4
    };

    this.logs.push(entry);
    if (this.logs.length > this.maxLogs) {
      this.logs.splice(0, this.logs.length - this.maxLogs);
    }

    this._evaluateRules(entry);
    return entry;
  }

  _pushAlert(sev, rule, msg, ts) {
    const now = ts || Date.now();
    if (this.alerts.length && this.alerts[0].rule === rule && (now - this.alerts[0].ts) < 3000) {
      return;
    }
    this.alerts.unshift({ sev, rule, msg, ts: now });
    if (this.alerts.length > this.maxAlerts) {
      this.alerts.length = this.maxAlerts;
    }
  }

  _evaluateRules(latest) {
    const L = this.logs.length;
    const ts = latest.ts;

    if (latest.decision === "blocked") {
      if (latest.ruleTag === "path_traversal" || latest.ruleTag === "sensitive_file") {
        this._pushAlert(
          "critical",
          "path_traversal_probe",
          `Blocked ${latest.ruleTag.replace("_", " ")} by ${latest.user}: ${latest.syscall}("${latest.target}") -> ${latest.errnoName}`,
          ts
        );
      } else if (latest.ruleTag === "cmd_injection" || latest.ruleTag === "forbidden_cmd") {
        this._pushAlert(
          "critical",
          "cmd_injection_attempt",
          `Blocked unsafe command by ${latest.user}: "${latest.target}" (${latest.detail})`,
          ts
        );
      } else if (latest.ruleTag === "protected_pid") {
        this._pushAlert(
          "critical",
          "protected_pid_kill",
          `Blocked attempt by ${latest.user} to terminate protected process ${latest.target}`,
          ts
        );
      } else if (latest.ruleTag === "fork_limit") {
        this._pushAlert(
          "high",
          "fork_limit_reached",
          `Blocked worker spawn by ${latest.user}: concurrent sandbox limit reached (${latest.errnoName})`,
          ts
        );
      }
    }

    // Rule: 3 consecutive blocked operations by same user
    if (L >= 3) {
      const last3 = this.logs.slice(-3);
      if (last3.every(x => x.decision === "blocked" && x.user === last3[0].user)) {
        this._pushAlert(
          "high",
          "consecutive_denials",
          `${last3[0].user}: 3 consecutive policy violations (${last3.map(x => x.syscall).join(", ")})`,
          ts
        );
      }
    }

    // Rule: Burst of >= 8 calls in < 4 seconds
    if (L >= 8) {
      const slice8 = this.logs.slice(-8);
      const dt = slice8[7].ts - slice8[0].ts;
      if (dt < 4000) {
        this._pushAlert(
          "high",
          "rate_burst",
          `High syscall burst: 8 gated operations within ${Math.max(1, Math.round(dt / 1000))}s`,
          ts
        );
      }
    }

    // Rule: >= 60% blocked in last 15 ops (min 5)
    const recent = this.logs.slice(-15);
    if (recent.length >= 5) {
      const blocked = recent.filter(e => e.decision === "blocked").length;
      if (blocked / recent.length >= 0.6) {
        this._pushAlert(
          "high",
          "high_deny_ratio",
          `Elevated policy violation ratio: ${blocked}/${recent.length} (${Math.round((blocked / recent.length) * 100)}%)`,
          ts
        );
      }
    }
  }

  getStats() {
    const total = this.logs.length;
    const allowed = this.logs.filter(l => l.decision === "allowed").length;
    const blocked = total - allowed;

    const recent = this.logs.slice(-15);
    const recentBlocked = recent.filter(l => l.decision === "blocked").length;
    const recentAlerts = this.alerts.slice(0, 6);
    const criticalCount = recentAlerts.filter(a => a.sev === "critical").length;
    const highCount = recentAlerts.filter(a => a.sev === "high").length;

    let threatScore = 0;
    if (recent.length) {
      threatScore += Math.round((recentBlocked / recent.length) * 45);
    }
    threatScore += criticalCount * 22 + highCount * 10;
    threatScore = Math.min(100, threatScore);

    const posture = threatScore >= 60 ? "CRITICAL" : threatScore >= 25 ? "ELEVATED" : "NOMINAL";
    const syscallCounts = {};
    for (const l of this.logs) {
      syscallCounts[l.syscall] = (syscallCounts[l.syscall] || 0) + 1;
    }
    return { total, allowed, blocked, threatScore, posture, syscallCounts };
  }

  clear() {
    this.logs = [];
    this.alerts = [];
    this.nextId = 1;
  }

  exportSnapshot() {
    return {
      exportedAt: new Date().toISOString(),
      stats: this.getStats(),
      alerts: this.alerts.slice(),
      logs: this.logs.slice()
    };
  }
}

function formatStrace(entry) {
  const t = new Date(entry.ts).toTimeString().split(" ")[0];
  const ret = entry.decision === "allowed" ? "0 (OK)" : `${entry.errnoCode} (${entry.errnoName})`;
  const detail = entry.detail ? `, "${entry.detail}"` : "";
  return `[${t}] uid=${entry.uid} user=${entry.user} ${entry.syscall}("${entry.target}"${detail}) = ${ret} <${entry.latencyMs}ms>`;
}

module.exports = { SecurityAuditEngine, formatStrace };

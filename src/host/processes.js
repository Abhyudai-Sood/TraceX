"use strict";

const { execFile } = require("node:child_process");

function splitHostPort(endpoint) {
  const s = String(endpoint || "").trim();
  if (!s || s === "*:*") return { addr: "*", port: null };
  // IPv6 bracket form: [::]:3000 or [::1]:8080
  if (s.startsWith("[")) {
    const closeIdx = s.lastIndexOf("]");
    if (closeIdx !== -1) {
      const addr = s.slice(0, closeIdx + 1);
      const rest = s.slice(closeIdx + 1);
      const port = rest.startsWith(":") ? parseInt(rest.slice(1), 10) : null;
      return { addr, port: Number.isFinite(port) ? port : null };
    }
  }
  const colonIdx = s.lastIndexOf(":");
  if (colonIdx === -1) return { addr: s, port: null };
  const portPart = s.slice(colonIdx + 1);
  const port = portPart === "*" ? null : parseInt(portPart, 10);
  return {
    addr: s.slice(0, colonIdx),
    port: Number.isFinite(port) ? port : null
  };
}

function parseWindowsNetstat(output) {
  const sockets = [];
  const lines = String(output || "").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const proto = parts[0];
    if (proto !== "TCP" && proto !== "UDP") continue;

    if (proto === "TCP" && parts.length >= 5) {
      const local = splitHostPort(parts[1]);
      const remote = splitHostPort(parts[2]);
      const state = parts[3];
      const pid = parseInt(parts[4], 10);
      if (!Number.isFinite(pid)) continue;
      sockets.push({
        proto,
        localAddr: local.addr,
        localPort: local.port,
        remoteAddr: remote.addr,
        remotePort: remote.port,
        state,
        pid
      });
    } else if (proto === "UDP" && parts.length >= 4) {
      const local = splitHostPort(parts[1]);
      const pid = parseInt(parts[parts.length - 1], 10);
      if (!Number.isFinite(pid)) continue;
      sockets.push({
        proto,
        localAddr: local.addr,
        localPort: local.port,
        remoteAddr: "*",
        remotePort: null,
        state: "LISTEN",
        pid
      });
    }
  }
  return sockets;
}

function parseWindowsProcessesJson(rawJson) {
  const text = String(rawJson || "").trim();
  if (!text) return [];
  const parsed = JSON.parse(text);
  const arr = Array.isArray(parsed) ? parsed : [parsed];
  return arr
    .filter(p => p && p.Id !== undefined)
    .map(p => ({
      pid: Number(p.Id),
      name: String(p.ProcessName || "unknown"),
      cpuSec: p.CPU !== null && p.CPU !== undefined ? Number(p.CPU) : 0,
      memMB: Math.round((Number(p.WorkingSet64 || 0) / (1024 * 1024)) * 10) / 10,
      threads: Number(p.Threads || 0),
      path: p.Path ? String(p.Path) : ""
    }));
}

function parseUnixPs(output) {
  const procs = [];
  const lines = String(output || "").split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const m = line.match(/^(\d+)\s+(\S+)\s+([\d.]+)\s+(\d+)\s+(\d+)\s+(.*)$/);
    if (!m) continue;
    procs.push({
      pid: parseInt(m[1], 10),
      name: m[2],
      cpuSec: parseFloat(m[3]) || 0,
      memMB: Math.round((parseInt(m[4], 10) / 1024) * 10) / 10,
      threads: parseInt(m[5], 10) || 1,
      path: m[6] || ""
    });
  }
  return procs;
}

function execAsync(execFn, file, args, timeout = 5000) {
  return new Promise((resolve, reject) => {
    execFn(file, args, { timeout, maxBuffer: 4 * 1024 * 1024, windowsHide: true }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stdout);
    });
  });
}

class HostProcessInspector {
  constructor(opts = {}) {
    this.ttlMs = opts.ttlMs || 3500;
    this.execFn = opts.execFn || execFile;
    this.platform = opts.platform || process.platform;
    this._cache = null;
    this._lastAt = 0;
    this._inflight = null;
  }

  async _collect() {
    let processes = [];
    let sockets = [];
    let degradedReason = null;

    if (this.platform === "win32") {
      const psScript = "Get-Process | Select-Object Id,ProcessName,@{N='CPU';E={if($_.CPU -ne $null){[math]::Round($_.CPU,2)}else{0}}},WorkingSet64,@{N='Threads';E={$_.Threads.Count}},Path | ConvertTo-Json -Compress";
      const [psRes, netRes] = await Promise.allSettled([
        execAsync(this.execFn, "powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", psScript], 6000),
        execAsync(this.execFn, "netstat.exe", ["-ano"], 4000)
      ]);

      if (psRes.status === "fulfilled") {
        try {
          processes = parseWindowsProcessesJson(psRes.value);
        } catch (err) {
          degradedReason = `Process parse error: ${err.message}`;
        }
      } else {
        degradedReason = psRes.reason ? psRes.reason.message : "Process inspection unavailable";
      }

      if (netRes.status === "fulfilled") {
        sockets = parseWindowsNetstat(netRes.value);
      }
    } else {
      const [psRes, ssRes] = await Promise.allSettled([
        execAsync(this.execFn, "ps", ["-eo", "pid=,comm=,%cpu=,rss=,nlwp=,args="], 4000),
        execAsync(this.execFn, "ss", ["-tuln"], 3000)
      ]);
      if (psRes.status === "fulfilled") {
        processes = parseUnixPs(psRes.value);
      } else {
        degradedReason = psRes.reason ? psRes.reason.message : "ps unavailable";
      }
      if (ssRes.status === "fulfilled") {
        // Minimal ss fallback if needed
        sockets = [];
      }
    }

    const nameByPid = new Map();
    const portsByPid = new Map();
    for (const p of processes) {
      nameByPid.set(p.pid, p.name);
      portsByPid.set(p.pid, []);
    }

    const enrichedSockets = sockets.map(s => {
      const procName = nameByPid.get(s.pid) || (s.pid === 0 ? "Idle" : s.pid === 4 ? "System" : `PID ${s.pid}`);
      if (s.state === "LISTENING" || s.state === "LISTEN") {
        if (!portsByPid.has(s.pid)) portsByPid.set(s.pid, []);
        const list = portsByPid.get(s.pid);
        if (s.localPort !== null && !list.some(item => item.port === s.localPort && item.proto === s.proto)) {
          list.push({ proto: s.proto, port: s.localPort, addr: s.localAddr });
        }
      }
      return Object.assign({}, s, { processName: procName });
    });

    const enrichedProcs = processes
      .map(p => ({
        pid: p.pid,
        name: p.name,
        cpuSec: p.cpuSec,
        memMB: p.memMB,
        threads: p.threads,
        path: p.path,
        ports: (portsByPid.get(p.pid) || []).slice().sort((a, b) => a.port - b.port)
      }))
      .sort((a, b) => b.memMB - a.memMB || b.cpuSec - a.cpuSec || a.pid - b.pid);

    const listeningSockets = enrichedSockets.filter(s => s.state === "LISTENING" || s.state === "LISTEN");
    const establishedSockets = enrichedSockets.filter(s => s.state === "ESTABLISHED");

    return {
      processes: enrichedProcs,
      sockets: enrichedSockets,
      summary: {
        totalProcesses: enrichedProcs.length,
        totalSockets: enrichedSockets.length,
        listeningPorts: listeningSockets.length,
        establishedSockets: establishedSockets.length,
        topMem: enrichedProcs.slice(0, 6),
        topCpu: enrichedProcs.slice().sort((a, b) => b.cpuSec - a.cpuSec).slice(0, 6),
        degradedReason
      },
      collectedAt: Date.now()
    };
  }

  async snapshot(force = false) {
    const now = Date.now();
    if (!force && this._cache && (now - this._lastAt) < this.ttlMs) {
      return this._cache;
    }
    if (this._inflight) return this._inflight;

    this._inflight = this._collect()
      .then(data => {
        this._cache = data;
        this._lastAt = Date.now();
        this._inflight = null;
        return data;
      })
      .catch(err => {
        this._inflight = null;
        throw err;
      });

    return this._inflight;
  }
}

module.exports = {
  HostProcessInspector,
  parseWindowsNetstat,
  parseWindowsProcessesJson,
  parseUnixPs,
  splitHostPort
};

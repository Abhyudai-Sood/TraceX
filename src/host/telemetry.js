"use strict";

const os = require("node:os");
const fs = require("node:fs");

class HostTelemetryCollector {
  constructor(opts = {}) {
    this.maxHistory = opts.maxHistory || 60;
    this.diskCacheMs = opts.diskCacheMs || 10000;
    this.history = [];
    this._prevCpus = os.cpus().map(c => Object.assign({}, c.times));
    this._lastSnapshot = null;
    this._cachedDisks = null;
    this._lastDiskAt = 0;
    this._timer = null;

    // Seed initial reading so charts are immediately populated
    this.sample();
  }

  _computeCpu() {
    const curr = os.cpus();
    let totalIdle = 0;
    let totalAll = 0;
    const perCore = [];

    for (let i = 0; i < curr.length; i++) {
      const c = curr[i];
      const prev = this._prevCpus[i] || c.times;
      const idle = Math.max(0, c.times.idle - prev.idle);
      const busy =
        Math.max(0, c.times.user - prev.user) +
        Math.max(0, c.times.nice - prev.nice) +
        Math.max(0, c.times.sys - prev.sys) +
        Math.max(0, c.times.irq - prev.irq);
      const total = busy + idle;
      const corePct = total > 0 ? Math.round((busy / total) * 1000) / 10 : 0;

      totalIdle += idle;
      totalAll += total;
      perCore.push({
        core: i,
        model: c.model.trim(),
        speedMHz: c.speed,
        usagePct: corePct
      });
    }

    this._prevCpus = curr.map(c => Object.assign({}, c.times));
    const overallPct = totalAll > 0 ? Math.round((1 - totalIdle / totalAll) * 1000) / 10 : 0;
    return { overallPct, perCore };
  }

  getDiskVolumes(force = false) {
    const now = Date.now();
    if (!force && this._cachedDisks && (now - this._lastDiskAt) < this.diskCacheMs) {
      return this._cachedDisks;
    }

    const volumes = [];
    const mounts = [];

    if (process.platform === "win32") {
      for (let code = 67; code <= 90; code++) {
        const drive = String.fromCharCode(code) + ":\\";
        try {
          if (fs.existsSync(drive)) mounts.push(drive);
        } catch {
          // Ignore inaccessible drives
        }
      }
    } else {
      mounts.push("/");
    }

    for (const mount of mounts) {
      try {
        const st = fs.statfsSync(mount);
        const bsize = Number(st.bsize || 4096);
        const totalBytes = Number(st.blocks || 0) * bsize;
        const availBytes = Number(st.bavail !== undefined ? st.bavail : st.bfree || 0) * bsize;
        if (totalBytes <= 0) continue;
        const usedBytes = Math.max(0, totalBytes - availBytes);
        const totalGB = Math.round((totalBytes / (1024 ** 3)) * 10) / 10;
        const freeGB = Math.round((availBytes / (1024 ** 3)) * 10) / 10;
        const usedGB = Math.round((usedBytes / (1024 ** 3)) * 10) / 10;
        const usedPct = Math.round((usedBytes / totalBytes) * 1000) / 10;
        volumes.push({ mount, totalGB, usedGB, freeGB, usedPct });
      } catch {
        // Skip unreadable mount
      }
    }

    this._cachedDisks = volumes;
    this._lastDiskAt = now;
    return volumes;
  }

  getNetworkInterfaces() {
    const ifaces = os.networkInterfaces();
    const out = [];
    for (const [name, addrs] of Object.entries(ifaces)) {
      if (!Array.isArray(addrs)) continue;
      for (const a of addrs) {
        if (a.internal) continue;
        out.push({
          name,
          family: a.family,
          address: a.address,
          netmask: a.netmask,
          mac: a.mac
        });
      }
    }
    return out;
  }

  sample() {
    const { overallPct, perCore } = this._computeCpu();
    const totalMemMB = Math.round(os.totalmem() / (1024 * 1024));
    const freeMemMB = Math.round(os.freemem() / (1024 * 1024));
    const usedMemMB = Math.max(0, totalMemMB - freeMemMB);
    const usedMemPct = totalMemMB > 0 ? Math.round((usedMemMB / totalMemMB) * 1000) / 10 : 0;
    const memUsage = process.memoryUsage();
    const now = Date.now();
    const label = new Date(now).toTimeString().split(" ")[0];

    this.history.push({
      ts: now,
      label,
      cpuUsagePct: overallPct,
      usedMemPct,
      usedMemMB
    });
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory);
    }

    const cpus = os.cpus();
    this._lastSnapshot = {
      source: "node-host",
      platform: os.platform(),
      arch: os.arch(),
      release: os.release(),
      hostname: os.hostname(),
      uptimeSec: Math.round(os.uptime()),
      nodeVersion: process.version,
      pid: process.pid,
      cpuModel: cpus[0] ? cpus[0].model.trim() : "unknown",
      cpuCores: cpus.length,
      cpuUsagePct: overallPct,
      perCore,
      loadavg: os.loadavg().map(v => Math.round(v * 100) / 100),
      totalMemMB,
      usedMemMB,
      freeMemMB,
      usedMemPct,
      processRssMB: Math.round(memUsage.rss / (1024 * 1024)),
      heapUsedMB: Math.round(memUsage.heapUsed / (1024 * 1024)),
      disks: this.getDiskVolumes(),
      interfaces: this.getNetworkInterfaces(),
      history: this.history.slice(),
      timestamp: now
    };

    return this._lastSnapshot;
  }

  getLatest() {
    return this._lastSnapshot || this.sample();
  }

  startSampling(intervalMs = 1500) {
    if (this._timer) return;
    // Take one quick follow-up sample so CPU delta isn't 0% on first UI paint
    setTimeout(() => this.sample(), 220);
    this._timer = setInterval(() => this.sample(), intervalMs);
    if (this._timer.unref) this._timer.unref();
  }

  stopSampling() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}

module.exports = { HostTelemetryCollector };

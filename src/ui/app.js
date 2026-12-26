(function () {
  "use strict";

  let authToken = null;
  let session = null;
  let activeTab = "overview";
  let isStaticMode = false;

  let telemetry = null;
  let procSnapshot = { processes: [], sockets: [], summary: {} };
  let auditData = {
    stats: { total: 0, allowed: 0, blocked: 0, threatScore: 0, posture: "NOMINAL", syscallCounts: {} },
    alerts: [],
    logs: []
  };
  let policyMeta = null;

  let sandboxCwd = "";
  let currentViewerFile = null;
  let auditFilter = "all";
  let pollTimer = null;
  let procTimer = null;

  // ===== STATIC / GITHUB PAGES INTERACTIVE ENGINE =====
  const STATIC_ROLES = {
    admin: ["telemetry_read", "process_read", "proc_spawn", "process_kill", "fs_list", "fs_read", "fs_write", "fs_delete", "cmd_exec", "audit_export"],
    operator: ["telemetry_read", "process_read", "proc_spawn", "fs_list", "fs_read", "fs_write", "cmd_exec"],
    viewer: ["telemetry_read", "process_read"]
  };
  const STATIC_COMMANDS = ["whoami", "hostname", "node", "ping", "netstat", "ls", "dir", "cat", "ps", "uptime", "date"];
  const STATIC_SYSCALLS = {
    fs_list: "SYS_GETDENTS",
    fs_read: "SYS_OPEN_READ",
    fs_write: "SYS_OPEN_WRITE",
    fs_delete: "SYS_UNLINK",
    cmd_exec: "SYS_EXECVE",
    proc_spawn: "SYS_FORK_SANDBOX",
    process_exit: "SYS_EXIT",
    process_kill: "SYS_KILL",
    auth_login: "SYS_SETUID"
  };
  const STATIC_PROTECTED = new Set(["system", "svchost", "csrss", "lsass", "init", "systemd"]);
  let staticFiles = {
    "README.txt": "TraceX Sandbox Workspace\nAll file I/O and diagnostic commands execute through the Secure Execution Gate.\nAttempted path escapes (../) or secret reads (.env, *.key) are intercepted and audited.\n",
    "configs/service.json": JSON.stringify({ service: "tracex-gateway", port: 3000, sandboxJail: true, rateLimitPer4s: 8 }, null, 2),
    "logs/gateway.log": "[INFO] Secure Gate policy engine initialized\n[INFO] Host telemetry collector active\n[WARN] Unauthorized secret access rules armed\n",
    "scripts/healthcheck.js": "// Diagnostic reference script\nconsole.log('TraceX healthcheck OK:', process.platform, process.arch, process.version);\n"
  };
  let staticWorkers = [];
  let staticRecentExits = [];
  let staticNextPid = 9100;
  let staticAuditId = 1;
  let staticWorkerTimer = null;

  function staticHasCap(cap) {
    if (!session) return false;
    return (STATIC_ROLES[session.role] || []).includes(cap);
  }

  function staticLog(op, target, decision, errnoCode, errnoName, detail = "", ruleTag = null) {
    const now = Date.now();
    const syscall = STATIC_SYSCALLS[op] || op.toUpperCase();
    const t = new Date(now).toTimeString().split(" ")[0];
    const ret = decision === "allowed" ? "0 (OK)" : `${errnoCode} (${errnoName})`;
    const entry = {
      id: staticAuditId++,
      ts: now,
      user: session ? session.username : "anonymous",
      role: session ? session.role : "unknown",
      uid: session ? session.uid : -1,
      op,
      syscall,
      target: String(target || ""),
      detail,
      decision,
      errnoCode,
      errnoName,
      ruleTag,
      latencyMs: 0.4,
      strace: `[${t}] uid=${session ? session.uid : -1} user=${session ? session.username : "anon"} ${syscall}("${target}"${detail ? `, "${detail}"` : ""}) = ${ret} <0.4ms>`
    };
    auditData.logs.push(entry);
    if (auditData.logs.length > 500) auditData.logs.shift();

    const pushStaticAlert = (sev, rule, msg) => {
      if (auditData.alerts.length && auditData.alerts[0].rule === rule && (now - auditData.alerts[0].ts) < 3000) return;
      auditData.alerts.unshift({ sev, rule, msg, ts: now });
      if (auditData.alerts.length > 30) auditData.alerts.length = 30;
    };

    if (decision === "blocked") {
      if (ruleTag === "path_traversal" || ruleTag === "sensitive_file") {
        pushStaticAlert("critical", "path_traversal_probe", `Blocked ${ruleTag.replace("_", " ")} by ${entry.user}: ${syscall}("${target}") -> ${errnoName}`);
      } else if (ruleTag === "cmd_injection" || ruleTag === "forbidden_cmd") {
        pushStaticAlert("critical", "cmd_injection_attempt", `Blocked unsafe command by ${entry.user}: "${target}" (${detail})`);
      } else if (ruleTag === "protected_pid") {
        pushStaticAlert("critical", "protected_pid_kill", `Blocked attempt by ${entry.user} to terminate protected process ${target}`);
      } else if (ruleTag === "fork_limit") {
        pushStaticAlert("high", "fork_limit_reached", `Blocked worker spawn by ${entry.user}: max concurrent limit reached (${errnoName})`);
      }
    }

    const last3 = auditData.logs.slice(-3);
    if (last3.length === 3 && last3.every(x => x.decision === "blocked" && x.user === last3[0].user)) {
      pushStaticAlert("high", "consecutive_denials", `${last3[0].user}: 3 consecutive policy violations`);
    }

    const recent = auditData.logs.slice(-15);
    const recentBlocked = recent.filter(e => e.decision === "blocked").length;
    if (recent.length >= 5 && recentBlocked / recent.length >= 0.6) {
      pushStaticAlert("high", "high_deny_ratio", `Elevated policy violation ratio: ${recentBlocked}/${recent.length}`);
    }

    const allowed = auditData.logs.filter(l => l.decision === "allowed").length;
    const blocked = auditData.logs.length - allowed;
    const crit = auditData.alerts.slice(0, 6).filter(a => a.sev === "critical").length;
    const high = auditData.alerts.slice(0, 6).filter(a => a.sev === "high").length;
    const threatScore = Math.min(100, Math.round((recentBlocked / Math.max(1, recent.length)) * 45) + crit * 22 + high * 10);
    const syscallCounts = {};
    for (const l of auditData.logs) syscallCounts[l.syscall] = (syscallCounts[l.syscall] || 0) + 1;

    auditData.stats = {
      total: auditData.logs.length,
      allowed,
      blocked,
      threatScore,
      posture: threatScore >= 60 ? "CRITICAL" : threatScore >= 25 ? "ELEVATED" : "NOMINAL",
      syscallCounts
    };
    document.getElementById("auditBadge").textContent = blocked;
  }

  function staticCheckPath(rawPath) {
    const clean = String(rawPath || "").trim().replace(/\\/g, "/").replace(/^\/+/, "");
    if (clean.includes("..")) {
      return { ok: false, errnoCode: -13, errnoName: "-EACCES", ruleTag: "path_traversal", error: "Path traversal (..) blocked" };
    }
    if (/(\.env|\.pem|\.key|\.pfx|id_rsa|shadow|credentials|secrets?\.)/i.test(clean)) {
      return { ok: false, errnoCode: -13, errnoName: "-EACCES", ruleTag: "sensitive_file", error: "Sensitive credential/key pattern blocked" };
    }
    return { ok: true, relPath: clean };
  }

  function escapeHtml(val) {
    return String(val === undefined || val === null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, kind = "info") {
    const stack = document.getElementById("toastStack");
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.textContent = msg;
    stack.appendChild(div);
    setTimeout(() => div.remove(), 3500);
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    return `${h}h ${m}m`;
  }

  function formatGB(mb) {
    return (Number(mb || 0) / 1024).toFixed(1);
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (authToken) headers["x-tracex-token"] = authToken;
    if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
    const resp = await fetch(url, Object.assign({}, opts, { headers, cache: "no-store" }));
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, ok: resp.ok, data };
  }

  // ===== AUTH =====
  window.login = async function login() {
    const username = document.getElementById("userInput").value.trim();
    const password = document.getElementById("passInput").value;

    try {
      const res = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password })
      });
      if (res.status === 404 || res.status === 405) throw new Error("Static host");
      if (!res.ok || !res.data.ok) {
        showToast(res.data.error || "Invalid credentials", "err");
        return;
      }
      authToken = res.data.token;
      session = res.data.session;
      isStaticMode = false;
      enterDashboard();
    } catch {
      const fallbackUsers = { admin: "admin123", user1: "user123", guest: "guest123" };
      if (fallbackUsers[username] !== password) {
        showToast("Invalid credentials", "err");
        return;
      }
      isStaticMode = true;
      session = {
        username,
        role: username === "admin" ? "admin" : username === "user1" ? "operator" : "viewer",
        uid: username === "admin" ? 0 : username === "user1" ? 1000 : 65534
      };
      staticLog("auth_login", username, "allowed", 0, "OK", "Browser sandbox session");
      enterDashboard();
    }
  };

  window.quickLogin = function quickLogin(u, p) {
    document.getElementById("userInput").value = u;
    document.getElementById("passInput").value = p;
    window.login();
  };

  window.switchRole = async function switchRole(username) {
    if (isStaticMode) {
      const prev = session ? session.username : "none";
      session = {
        username,
        role: username === "admin" ? "admin" : username === "user1" ? "operator" : "viewer",
        uid: username === "admin" ? 0 : username === "user1" ? 1000 : 65534
      };
      staticLog("auth_login", username, "allowed", 0, "OK", `Switched from ${prev}`);
      updateRoleUi();
      showToast(`Switched session to ${session.username} (${session.role})`, "ok");
      await Promise.all([refreshFiles(sandboxCwd), refreshAudit()]);
      return;
    }
    const res = await apiFetch("/api/auth/switch", {
      method: "POST",
      body: JSON.stringify({ username })
    });
    if (res.ok && res.data.ok) {
      session = res.data.session;
      updateRoleUi();
      showToast(`Switched session to ${session.username} (${session.role})`, "ok");
      await Promise.all([refreshFiles(sandboxCwd), refreshAudit()]);
    } else {
      showToast(res.data.error || "Failed to switch role", "err");
    }
  };

  window.logout = function logout() {
    authToken = null;
    session = null;
    stopPolling();
    document.getElementById("dashboard").style.display = "none";
    document.getElementById("topTabs").style.display = "none";
    document.getElementById("headerActions").style.display = "none";
    document.getElementById("loginScreen").style.display = "flex";
  };

  function updateRoleUi() {
    if (!session) return;
    document.getElementById("roleSwitchSelect").value = session.username;
    document.getElementById("gatePrompt").textContent = `${session.username}@gate$`;
  }

  async function enterDashboard() {
    document.getElementById("loginScreen").style.display = "none";
    document.getElementById("dashboard").style.display = "block";
    document.getElementById("topTabs").style.display = "flex";
    document.getElementById("headerActions").style.display = "flex";
    document.getElementById("staticBanner").style.display = isStaticMode ? "block" : "none";
    updateRoleUi();

    if (isStaticMode) {
      seedStaticDemoData();
      policyMeta = { roles: STATIC_ROLES, allowedCommands: STATIC_COMMANDS };
      renderPolicyMatrix();
      printConsoleWelcome();
      renderAll();
      await refreshFiles("");
      await refreshWorkers();
      startStaticLoops();
      return;
    }

    await Promise.all([
      loadPolicyMeta(),
      refreshTelemetry(),
      refreshProcesses(false),
      refreshFiles(""),
      refreshWorkers(),
      refreshAudit()
    ]);

    printConsoleWelcome();
    startPolling();
  }

  function startStaticLoops() {
    stopPolling();
    pollTimer = setInterval(() => {
      if (!telemetry) return;
      const now = Date.now();
      const baseCpu = 18 + Math.round((Math.sin(now / 2600) + 1) * 14 + staticWorkers.length * 6);
      const cpuPct = Math.min(96, Math.max(4, baseCpu));
      const usedMemPct = Math.min(92, Math.round((43 + Math.cos(now / 5000) * 3 + staticWorkers.length * 1.4) * 10) / 10);
      telemetry.cpuUsagePct = cpuPct;
      telemetry.usedMemPct = usedMemPct;
      telemetry.usedMemMB = Math.round((usedMemPct / 100) * telemetry.totalMemMB);
      telemetry.freeMemMB = telemetry.totalMemMB - telemetry.usedMemMB;
      telemetry.uptimeSec += 2;
      telemetry.perCore = telemetry.perCore.map((c, idx) => ({
        core: c.core,
        usagePct: Math.min(99, Math.max(3, Math.round(cpuPct + ((idx % 3) - 1) * 7)))
      }));
      telemetry.history.push({
        label: new Date(now).toTimeString().split(" ")[0],
        cpuUsagePct: cpuPct,
        usedMemPct
      });
      if (telemetry.history.length > 60) telemetry.history.shift();
      renderOverviewTab();
    }, 1500);

    staticWorkerTimer = setInterval(() => {
      let changed = false;
      const now = Date.now();
      const stillRunning = [];
      for (const w of staticWorkers) {
        if (now >= w.endsAt) {
          changed = true;
          staticRecentExits.unshift(Object.assign({}, w, { status: "EXITED", remainingSec: 0 }));
          if (staticRecentExits.length > 8) staticRecentExits.length = 8;
          procSnapshot.processes = procSnapshot.processes.filter(p => p.pid !== w.pid);
          staticLog("process_exit", `${w.pid}:${w.label}`, "allowed", 0, "OK", `code=0 cap=${w.memLimitMB}MB`);
        } else {
          w.remainingSec = Math.max(0, Math.ceil((w.endsAt - now) / 1000));
          stillRunning.push(w);
        }
      }
      staticWorkers = stillRunning;
      if (changed || activeTab === "gate") {
        refreshWorkers();
        renderAuditTab();
        renderOverviewSecurityCard();
      }
      if (changed) {
        procSnapshot.summary.totalProcesses = procSnapshot.processes.length;
        procSnapshot.summary.topMem = procSnapshot.processes.slice().sort((a, b) => b.memMB - a.memMB).slice(0, 6);
        renderOverviewTab();
        renderProcessesTab();
      }
    }, 1000);
  }

  function startPolling() {
    stopPolling();
    pollTimer = setInterval(async () => {
      await refreshTelemetry();
      if (activeTab === "audit" || activeTab === "overview") {
        await refreshAudit();
      }
      if (activeTab === "gate") {
        await refreshWorkers();
      }
    }, 1500);

    procTimer = setInterval(async () => {
      if (activeTab === "overview" || activeTab === "processes") {
        await refreshProcesses(false);
      }
    }, 4500);
  }

  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    if (procTimer) clearInterval(procTimer);
    if (staticWorkerTimer) clearInterval(staticWorkerTimer);
    pollTimer = null;
    procTimer = null;
    staticWorkerTimer = null;
  }

  // ===== DATA LOADERS =====
  async function loadPolicyMeta() {
    const res = await apiFetch("/api/auth/policy");
    if (res.ok && res.data.ok) {
      policyMeta = res.data;
      renderPolicyMatrix();
    }
  }

  async function refreshTelemetry() {
    try {
      const res = await apiFetch("/api/telemetry");
      if (res.ok && res.data) {
        telemetry = res.data;
        updateHostPill();
        renderOverviewTab();
      }
    } catch {
      // Ignore transient hiccup
    }
  }

  window.refreshProcesses = async function refreshProcesses(force = false) {
    if (isStaticMode) {
      renderOverviewTab();
      renderProcessesTab();
      return;
    }
    try {
      const res = await apiFetch(`/api/processes${force ? "?force=1" : ""}`);
      if (res.ok && res.data.ok) {
        procSnapshot = res.data;
        renderOverviewTab();
        renderProcessesTab();
      }
    } catch {
      // Ignore
    }
  };

  async function refreshAudit() {
    if (isStaticMode) {
      renderOverviewSecurityCard();
      renderAuditTab();
      return;
    }
    try {
      const res = await apiFetch("/api/audit");
      if (res.ok && res.data.ok) {
        auditData = res.data;
        document.getElementById("auditBadge").textContent = auditData.stats.blocked || 0;
        renderOverviewSecurityCard();
        renderAuditTab();
      }
    } catch {
      // Ignore
    }
  }

  function updateHostPill() {
    const pill = document.getElementById("hostPill");
    const txt = document.getElementById("hostPillText");
    if (!telemetry) return;
    if (isStaticMode) {
      pill.classList.remove("live");
      txt.textContent = "SANDBOX DEMO • GitHub Pages";
      return;
    }
    pill.classList.add("live");
    txt.textContent = `LIVE • ${telemetry.hostname} (${telemetry.platform}/${telemetry.arch})`;
  }

  // ===== TABS =====
  window.switchTab = function switchTab(tabName) {
    activeTab = tabName;
    document.querySelectorAll(".nav-tab").forEach(btn => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
    });
    document.querySelectorAll(".tab-pane").forEach(p => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    if (tabName === "processes") {
      window.refreshProcesses(false);
    } else if (tabName === "gate") {
      refreshFiles(sandboxCwd);
      refreshWorkers();
    } else if (tabName === "audit") {
      refreshAudit();
    }
  };

  // ===== SVG AREA CHART RENDERER =====
  function renderAreaChart(containerId, points, valueKey, colorHex, gradId) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const data = Array.isArray(points) && points.length ? points : [{ label: "now", [valueKey]: 0 }];
    const w = 640;
    const h = 175;
    const padL = 34;
    const padR = 10;
    const padT = 12;
    const padB = 24;
    const innerW = w - padL - padR;
    const innerH = h - padT - padB;

    const coords = data.map((pt, idx) => {
      const x = data.length === 1 ? padL + innerW : padL + (idx / (data.length - 1)) * innerW;
      const val = Math.max(0, Math.min(100, Number(pt[valueKey] || 0)));
      const y = padT + innerH - (val / 100) * innerH;
      return { x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10, val, label: pt.label || "" };
    });

    const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"}${c.x},${c.y}`).join(" ");
    const firstX = coords[0].x;
    const lastX = coords[coords.length - 1].x;
    const baseY = padT + innerH;
    const areaPath = `${linePath} L${lastX},${baseY} L${firstX},${baseY} Z`;

    const gridLines = [0, 25, 50, 75, 100].map(pct => {
      const gy = Math.round((padT + innerH - (pct / 100) * innerH) * 10) / 10;
      return `
        <line x1="${padL}" y1="${gy}" x2="${w - padR}" y2="${gy}" stroke="rgba(148,163,184,0.12)" stroke-dasharray="3 3" />
        <text x="${padL - 6}" y="${gy + 3}" fill="#8b9bb4" font-size="10" text-anchor="end" font-family="monospace">${pct}%</text>
      `;
    }).join("");

    const lastPt = coords[coords.length - 1];
    el.innerHTML = `
      <svg viewBox="0 0 ${w} ${h}" width="100%" height="100%" preserveAspectRatio="none">
        <defs>
          <linearGradient id="${gradId}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${colorHex}" stop-opacity="0.38"/>
            <stop offset="100%" stop-color="${colorHex}" stop-opacity="0.02"/>
          </linearGradient>
        </defs>
        ${gridLines}
        <path d="${areaPath}" fill="url(#${gradId})" />
        <path d="${linePath}" fill="none" stroke="${colorHex}" stroke-width="2.2" stroke-linejoin="round" />
        <circle cx="${lastPt.x}" cy="${lastPt.y}" r="3.6" fill="${colorHex}" />
        <text x="${padL}" y="${h - 6}" fill="#8b9bb4" font-size="10" font-family="monospace">${escapeHtml(coords[0].label)}</text>
        <text x="${w - padR}" y="${h - 6}" fill="#8b9bb4" font-size="10" text-anchor="end" font-family="monospace">${escapeHtml(lastPt.label)}</text>
      </svg>
    `;
  }

  // ===== RENDER OVERVIEW =====
  function renderOverviewSecurityCard() {
    const s = auditData.stats;
    const pEl = document.getElementById("kpiPosture");
    pEl.textContent = s.posture;
    pEl.className = "kpi-num " + (s.posture === "CRITICAL" ? "rose-txt" : s.posture === "ELEVATED" ? "amber-txt" : "ok-txt");
    document.getElementById("kpiThreatTag").textContent = `${s.threatScore}/100`;
    document.getElementById("kpiAuditSub").textContent = `${s.allowed} allowed • ${s.blocked} blocked`;
  }

  function renderOverviewTab() {
    if (!telemetry) return;

    document.getElementById("kpiCpuCores").textContent = `${telemetry.cpuCores} cores`;
    document.getElementById("kpiCpuPct").textContent = `${telemetry.cpuUsagePct}%`;
    document.getElementById("kpiCpuBar").style.width = `${Math.min(100, telemetry.cpuUsagePct)}%`;
    document.getElementById("kpiCpuModel").textContent = telemetry.cpuModel;
    document.getElementById("chartCpuNow").textContent = `${telemetry.cpuUsagePct}%`;

    document.getElementById("kpiMemPctTag").textContent = `${telemetry.usedMemPct}%`;
    document.getElementById("kpiMemVal").textContent = `${formatGB(telemetry.usedMemMB)} / ${formatGB(telemetry.totalMemMB)} GB`;
    document.getElementById("kpiMemBar").style.width = `${Math.min(100, telemetry.usedMemPct)}%`;
    document.getElementById("kpiMemSub").textContent = `Free: ${formatGB(telemetry.freeMemMB)} GB • Server RSS: ${telemetry.processRssMB} MB`;
    document.getElementById("chartMemNow").textContent = `${telemetry.usedMemPct}%`;

    document.getElementById("kpiUptimeTag").textContent = `up ${formatUptime(telemetry.uptimeSec)}`;
    const sum = procSnapshot.summary || {};
    document.getElementById("kpiProcCount").textContent = sum.totalProcesses ? `${sum.totalProcesses} Procs` : "Loading...";
    document.getElementById("kpiPortSub").textContent = `Listening: ${sum.listeningPorts || 0} • Established: ${sum.establishedSockets || 0}`;

    renderOverviewSecurityCard();
    renderAreaChart("cpuStreamChart", telemetry.history, "cpuUsagePct", "#38bdf8", "gradCpu");
    renderAreaChart("memStreamChart", telemetry.history, "usedMemPct", "#10b981", "gradMem");

    document.getElementById("coreCountSub").textContent = `${telemetry.cpuCores} logical threads`;
    document.getElementById("perCoreList").innerHTML = (telemetry.perCore || []).map(c => {
      const cls = c.usagePct > 80 ? "rose" : c.usagePct > 50 ? "amber" : "sky";
      return `
        <div class="core-item">
          <div class="core-row"><span>CPU${c.core}</span><span>${c.usagePct}%</span></div>
          <div class="bar-track" style="margin-bottom:0;"><div class="bar-fill ${cls}" style="width:${Math.min(100, c.usagePct)}%;"></div></div>
        </div>
      `;
    }).join("");

    document.getElementById("hostOsLabel").textContent = `${telemetry.platform} ${telemetry.release}`;
    document.getElementById("diskList").innerHTML = (telemetry.disks || []).map(d => {
      const cls = d.usedPct > 85 ? "rose" : d.usedPct > 70 ? "amber" : "emerald";
      return `
        <div class="disk-item">
          <div class="disk-top"><strong>${escapeHtml(d.mount)}</strong><span>${d.usedGB} / ${d.totalGB} GB (${d.usedPct}%)</span></div>
          <div class="bar-track" style="margin-bottom:2px;"><div class="bar-fill ${cls}" style="width:${Math.min(100, d.usedPct)}%;"></div></div>
          <div class="muted-xs">${d.freeGB} GB available</div>
        </div>
      `;
    }).join("") || '<div class="muted-xs">No volumes detected</div>';

    document.getElementById("ifaceList").innerHTML = (telemetry.interfaces || []).slice(0, 6).map(i => `
      <div class="iface-row"><span>${escapeHtml(i.name)} (${escapeHtml(i.family)})</span><span>${escapeHtml(i.address)}</span></div>
    `).join("") || '<div class="muted-xs">No external interfaces</div>';

    const top = sum.topMem || [];
    document.getElementById("topConsumersList").innerHTML = top.length
      ? top.map(p => `
        <div class="consumer-row">
          <div>
            <div class="consumer-name">${escapeHtml(p.name)}</div>
            <div class="consumer-meta">PID ${p.pid} • ${p.threads} threads${p.ports && p.ports.length ? ` • :${p.ports.map(x => x.port).join(",:")}` : ""}</div>
          </div>
          <div class="consumer-meta" style="text-align:right;">
            <strong style="color:#e2e8f0;">${p.memMB} MB</strong>
            <div>${p.cpuSec}s CPU</div>
          </div>
        </div>
      `).join("")
      : '<div class="muted-xs">Collecting process metrics...</div>';
  }

  // ===== RENDER PROCESSES & PORTS =====
  window.renderProcessesTab = function renderProcessesTab() {
    const q = (document.getElementById("procSearchInput").value || "").trim().toLowerCase();
    const sortBy = document.getElementById("procSortSelect").value;
    const portsOnly = document.getElementById("procPortsOnly").checked;

    const list = (procSnapshot.processes || []).filter(p => {
      if (portsOnly && (!p.ports || !p.ports.length)) return false;
      if (!q) return true;
      const portStr = (p.ports || []).map(x => String(x.port)).join(" ");
      return `${p.pid} ${p.name} ${p.path} ${portStr}`.toLowerCase().includes(q);
    });

    list.sort((a, b) => {
      if (sortBy === "cpu") return b.cpuSec - a.cpuSec || b.memMB - a.memMB;
      if (sortBy === "pid") return a.pid - b.pid;
      if (sortBy === "name") return a.name.localeCompare(b.name);
      return b.memMB - a.memMB || b.cpuSec - a.cpuSec;
    });

    document.getElementById("procShowingText").textContent = `${list.length} of ${(procSnapshot.processes || []).length} processes`;
    document.getElementById("procTableWrap").innerHTML = `
      <table class="table">
        <thead><tr><th>PID</th><th>Name</th><th>RAM</th><th>CPU Time</th><th>Threads</th><th>Ports</th><th>Path</th><th>Action</th></tr></thead>
        <tbody>
          ${list.slice(0, 120).map(p => `
            <tr>
              <td class="mono">${p.pid}</td>
              <td><strong>${escapeHtml(p.name)}</strong></td>
              <td class="mono">${p.memMB} MB</td>
              <td class="mono">${p.cpuSec}s</td>
              <td class="mono">${p.threads}</td>
              <td>${(p.ports || []).map(pt => `<span class="port-pill">${pt.proto}:${pt.port}</span>`).join("") || "—"}</td>
              <td class="path-cell" title="${escapeHtml(p.path)}">${escapeHtml(p.path || "—")}</td>
              <td><button class="btn-danger btn-sm" onclick="killHostProcess(${p.pid}, '${escapeHtml(p.name)}')">Kill</button></td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;

    const sockets = (procSnapshot.sockets || []).filter(s => {
      if (!q) return true;
      return `${s.pid} ${s.processName} ${s.localPort} ${s.localAddr} ${s.state}`.toLowerCase().includes(q);
    });

    document.getElementById("socketSummaryText").textContent = `${sockets.length} sockets`;
    document.getElementById("socketTableWrap").innerHTML = `
      <table class="table">
        <thead><tr><th>Proto</th><th>Local Address</th><th>State</th><th>PID</th><th>Process</th></tr></thead>
        <tbody>
          ${sockets.slice(0, 140).map(s => `
            <tr>
              <td class="mono">${escapeHtml(s.proto)}</td>
              <td class="mono">${escapeHtml(s.localAddr)}:${s.localPort ?? "*"}</td>
              <td><span class="kpi-tag ${s.state === "LISTENING" || s.state === "LISTEN" ? "sky-txt" : ""}">${escapeHtml(s.state)}</span></td>
              <td class="mono">${s.pid}</td>
              <td>${escapeHtml(s.processName)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  };

  window.killHostProcess = async function killHostProcess(pid, name) {
    if (isStaticMode) {
      if (!staticHasCap("process_kill")) {
        staticLog("process_kill", `${pid}:${name}`, "blocked", -13, "-EACCES", "Role lacks process_kill");
        showToast(`SYS_KILL ${name} (${pid}) blocked: Only admin can terminate processes`, "err");
        await refreshAudit();
        return;
      }
      if (pid === 0 || pid === 4 || pid === 3000 || STATIC_PROTECTED.has(String(name).toLowerCase())) {
        staticLog("process_kill", `${pid}:${name}`, "blocked", -1, "-EPERM", "Critical OS daemon protected", "protected_pid");
        showToast(`SYS_KILL ${name} (${pid}) blocked: Protected system process`, "err");
        await refreshAudit();
        return;
      }
      procSnapshot.processes = procSnapshot.processes.filter(p => p.pid !== pid);
      const wIdx = staticWorkers.findIndex(w => w.pid === pid);
      if (wIdx !== -1) {
        const w = staticWorkers.splice(wIdx, 1)[0];
        staticRecentExits.unshift(Object.assign({}, w, { status: "KILLED", remainingSec: 0 }));
      }
      staticLog("process_kill", `${pid}:${name}`, "allowed", 0, "OK", "SIGTERM delivered");
      showToast(`SIGTERM sent to ${name} (${pid})`, "ok");
      await Promise.all([window.refreshProcesses(true), refreshWorkers(), refreshAudit()]);
      return;
    }

    const res = await apiFetch("/api/gate/kill", {
      method: "POST",
      body: JSON.stringify({ pid })
    });
    if (res.ok && res.data.ok) {
      showToast(`SIGTERM sent to ${name} (${pid})`, "ok");
      await Promise.all([window.refreshProcesses(true), refreshWorkers(), refreshAudit()]);
    } else {
      showToast(`SYS_KILL ${name} (${pid}) blocked: ${res.data.error || "Denied"}`, "err");
      await refreshAudit();
    }
  };

  // ===== SANDBOXED WORKER SUBPROCESSES =====
  async function refreshWorkers() {
    if (isStaticMode) {
      document.getElementById("workerSlotTag").textContent = `${staticWorkers.length} / 5 active`;
      const rows = staticWorkers.map(w => `
        <tr>
          <td class="mono">${w.pid}</td>
          <td><strong>${escapeHtml(w.label)}</strong></td>
          <td class="mono">${escapeHtml(w.workload)}</td>
          <td class="mono">${w.memLimitMB} MB</td>
          <td class="mono emerald-txt">${w.remainingSec}s</td>
          <td>${escapeHtml(w.owner)}</td>
          <td><button class="btn-danger btn-sm" onclick="killHostProcess(${w.pid}, '${escapeHtml(w.label)}')">Kill</button></td>
        </tr>
      `).concat(staticRecentExits.slice(0, 4).map(w => `
        <tr style="opacity:0.65;">
          <td class="mono">${w.pid}</td>
          <td>${escapeHtml(w.label)}</td>
          <td class="mono">${escapeHtml(w.workload)}</td>
          <td class="mono">${w.memLimitMB} MB</td>
          <td class="mono">${escapeHtml(w.status)}</td>
          <td>${escapeHtml(w.owner)}</td>
          <td>—</td>
        </tr>
      `));
      document.getElementById("workerTableWrap").innerHTML = `
        <table class="table">
          <thead><tr><th>PID</th><th>Label</th><th>Workload</th><th>Heap Cap</th><th>TTL</th><th>Owner</th><th>Action</th></tr></thead>
          <tbody>${rows.length ? rows.join("") : '<tr><td colspan="7" class="muted-xs">No sandboxed worker subprocesses running.</td></tr>'}</tbody>
        </table>
      `;
      return;
    }

    try {
      const res = await apiFetch("/api/gate/workers");
      if (!res.ok || !res.data.ok) return;
      const { active, recentExits, maxWorkers } = res.data;
      document.getElementById("workerSlotTag").textContent = `${active.length} / ${maxWorkers} active`;
      const rows = active.map(w => `
        <tr>
          <td class="mono">${w.pid}</td>
          <td><strong>${escapeHtml(w.label)}</strong></td>
          <td class="mono">${escapeHtml(w.workload)}</td>
          <td class="mono">${w.memLimitMB} MB</td>
          <td class="mono emerald-txt">${w.remainingSec}s</td>
          <td>${escapeHtml(w.owner)}</td>
          <td><button class="btn-danger btn-sm" onclick="killHostProcess(${w.pid}, '${escapeHtml(w.label)}')">Kill</button></td>
        </tr>
      `).concat((recentExits || []).slice(0, 4).map(w => `
        <tr style="opacity:0.65;">
          <td class="mono">${w.pid}</td>
          <td>${escapeHtml(w.label)}</td>
          <td class="mono">${escapeHtml(w.workload)}</td>
          <td class="mono">${w.memLimitMB} MB</td>
          <td class="mono">${escapeHtml(w.status)}</td>
          <td>${escapeHtml(w.owner)}</td>
          <td>—</td>
        </tr>
      `));

      document.getElementById("workerTableWrap").innerHTML = `
        <table class="table">
          <thead><tr><th>PID</th><th>Label</th><th>Workload</th><th>Heap Cap</th><th>TTL</th><th>Owner</th><th>Action</th></tr></thead>
          <tbody>
            ${rows.length ? rows.join("") : '<tr><td colspan="7" class="muted-xs">No sandboxed worker subprocesses running.</td></tr>'}
          </tbody>
        </table>
      `;
    } catch {
      // Ignore
    }
  }

  window.spawnWorkerUI = async function spawnWorkerUI() {
    const label = document.getElementById("workerLabel").value.trim() || "worker";
    const workload = document.getElementById("workerWorkload").value;
    const memLimitMB = Number(document.getElementById("workerMemCap").value || 64);
    const durationSec = Number(document.getElementById("workerTtl").value || 12);

    if (isStaticMode) {
      if (!staticHasCap("proc_spawn")) {
        staticLog("proc_spawn", label, "blocked", -13, "-EACCES", "Role lacks proc_spawn");
        showToast("SYS_FORK_SANDBOX blocked: viewer role cannot spawn workers", "err");
        await refreshAudit();
        return;
      }
      if (staticWorkers.length >= 5) {
        staticLog("proc_spawn", label, "blocked", -11, "-EAGAIN", "Max 5 concurrent workers reached", "fork_limit");
        showToast("Fork limit reached (-EAGAIN)", "err");
        await refreshAudit();
        return;
      }
      const pid = staticNextPid++;
      const now = Date.now();
      const worker = {
        pid,
        label,
        workload,
        memLimitMB,
        durationSec,
        remainingSec: durationSec,
        owner: session.username,
        endsAt: now + durationSec * 1000
      };
      staticWorkers.push(worker);
      procSnapshot.processes.unshift({
        pid,
        name: `node(${label})`,
        cpuSec: 0.1,
        memMB: Math.round(memLimitMB * 0.45),
        threads: 4,
        path: `--max-old-space-size=${memLimitMB}`,
        ports: []
      });
      procSnapshot.summary.totalProcesses = procSnapshot.processes.length;
      staticLog("proc_spawn", `${pid}:${label}`, "allowed", 0, "OK", `workload=${workload} cap=${memLimitMB}MB ttl=${durationSec}s`);
      showToast(`Spawned PID ${pid} (${label}, cap ${memLimitMB}MB)`, "ok");
      await Promise.all([refreshWorkers(), window.refreshProcesses(true), refreshAudit()]);
      return;
    }

    const res = await apiFetch("/api/gate/spawn", {
      method: "POST",
      body: JSON.stringify({ label, workload, memLimitMB, durationSec })
    });
    if (res.ok && res.data.ok) {
      showToast(`Spawned PID ${res.data.worker.pid} (${res.data.worker.label}, cap ${memLimitMB}MB)`, "ok");
      await Promise.all([refreshWorkers(), window.refreshProcesses(true), refreshAudit()]);
    } else {
      showToast(`SYS_FORK_SANDBOX blocked: ${res.data.error || res.data.errno?.name}`, "err");
      await refreshAudit();
    }
  };

  // ===== SECURE GATE: SANDBOX FILES =====
  async function refreshFiles(relDir = "") {
    const wrap = document.getElementById("sandboxFileTable");
    if (isStaticMode) {
      if (!staticHasCap("fs_list")) {
        staticLog("fs_list", relDir || ".", "blocked", -13, "-EACCES", "Role lacks fs_list capability");
        wrap.innerHTML = '<div class="rose-txt" style="padding:12px;">-EACCES: Role lacks fs_list capability</div>';
        await refreshAudit();
        return;
      }
      const prefix = relDir ? relDir.replace(/\/+$/, "") + "/" : "";
      const seenDirs = new Set();
      const entries = [];
      for (const [k, content] of Object.entries(staticFiles)) {
        if (!k.startsWith(prefix)) continue;
        const rest = k.slice(prefix.length);
        if (rest.includes("/")) {
          const dirName = rest.split("/")[0];
          if (!seenDirs.has(dirName)) {
            seenDirs.add(dirName);
            entries.push({ name: dirName, relPath: prefix + dirName, type: "dir", size: 0, modifiedAt: Date.now() });
          }
        } else {
          entries.push({ name: rest, relPath: k, type: "file", size: content.length, modifiedAt: Date.now() });
        }
      }
      entries.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === "dir" ? -1 : 1));
      sandboxCwd = relDir;
      document.getElementById("sandboxCwd").textContent = `root: ./${sandboxCwd}`;
      wrap.innerHTML = `
        <table class="table">
          <thead><tr><th>Type</th><th>Name</th><th>Size</th><th>Modified</th></tr></thead>
          <tbody>
            ${entries.map(e => `
              <tr>
                <td class="mono">${e.type === "dir" ? "DIR" : "FILE"}</td>
                <td><a href="#" class="link-btn" onclick="openSandboxEntry('${escapeHtml(e.relPath)}','${e.type}');return false;">${escapeHtml(e.name)}</a></td>
                <td class="mono">${e.type === "dir" ? "—" : e.size + " B"}</td>
                <td class="muted-xs">${new Date(e.modifiedAt).toLocaleTimeString()}</td>
              </tr>
            `).join("") || '<tr><td colspan="4" class="muted-xs">(empty directory)</td></tr>'}
          </tbody>
        </table>
      `;
      return;
    }

    const res = await apiFetch(`/api/gate/files?path=${encodeURIComponent(relDir)}`);
    if (!res.ok || !res.data.ok) {
      wrap.innerHTML = `<div class="rose-txt" style="padding:12px;">${escapeHtml(res.data.error || res.data.errno?.msg || "Access denied by Secure Gate policy")}</div>`;
      await refreshAudit();
      return;
    }

    sandboxCwd = res.data.cwd === "." ? "" : res.data.cwd;
    document.getElementById("sandboxCwd").textContent = `root: ./${sandboxCwd}`;
    wrap.innerHTML = `
      <table class="table">
        <thead><tr><th>Type</th><th>Name</th><th>Size</th><th>Modified</th></tr></thead>
        <tbody>
          ${res.data.entries.map(e => `
            <tr>
              <td class="mono">${e.type === "dir" ? "DIR" : "FILE"}</td>
              <td><a href="#" class="link-btn" onclick="openSandboxEntry('${escapeHtml(e.relPath)}','${e.type}');return false;">${escapeHtml(e.name)}</a></td>
              <td class="mono">${e.type === "dir" ? "—" : e.size + " B"}</td>
              <td class="muted-xs">${new Date(e.modifiedAt).toLocaleTimeString()}</td>
            </tr>
          `).join("") || '<tr><td colspan="4" class="muted-xs">(empty directory)</td></tr>'}
        </tbody>
      </table>
    `;
  }

  window.sandboxUp = function sandboxUp() {
    if (!sandboxCwd) return;
    const parts = sandboxCwd.split("/").filter(Boolean);
    parts.pop();
    refreshFiles(parts.join("/"));
  };

  window.openSandboxEntry = async function openSandboxEntry(relPath, type) {
    if (type === "dir") {
      await refreshFiles(relPath);
      await refreshAudit();
      return;
    }
    await window.probeFile(relPath);
  };

  window.probeFile = async function probeFile(relPath) {
    const titleEl = document.getElementById("viewerPath");
    const editorEl = document.getElementById("viewerEditor");
    const actsEl = document.getElementById("viewerActions");

    if (isStaticMode) {
      if (!staticHasCap("fs_read")) {
        staticLog("fs_read", relPath, "blocked", -13, "-EACCES", "Role lacks fs_read");
        currentViewerFile = null;
        titleEl.textContent = `BLOCKED: ${relPath} (-EACCES)`;
        titleEl.className = "rose-txt";
        editorEl.value = "Security Policy Intercepted Request:\nRole lacks fs_read capability";
        actsEl.style.display = "none";
        showToast(`Blocked read '${relPath}': -EACCES`, "err");
        await refreshAudit();
        return;
      }
      const chk = staticCheckPath(relPath);
      if (!chk.ok) {
        staticLog("fs_read", relPath, "blocked", chk.errnoCode, chk.errnoName, chk.error, chk.ruleTag);
        currentViewerFile = null;
        titleEl.textContent = `BLOCKED: ${relPath} (${chk.errnoName})`;
        titleEl.className = "rose-txt";
        editorEl.value = `Security Policy Intercepted Request:\n${chk.error}`;
        actsEl.style.display = "none";
        showToast(`Blocked read '${relPath}': ${chk.errnoName}`, "err");
        await refreshAudit();
        return;
      }
      if (staticFiles[chk.relPath] === undefined) {
        staticLog("fs_read", chk.relPath, "blocked", -2, "-ENOENT", "File does not exist");
        showToast(`File not found: ${chk.relPath}`, "err");
        await refreshAudit();
        return;
      }
      const content = staticFiles[chk.relPath];
      staticLog("fs_read", chk.relPath, "allowed", 0, "OK", `${content.length}B`);
      currentViewerFile = chk.relPath;
      titleEl.textContent = `./${chk.relPath} (${content.length} B)`;
      titleEl.className = "emerald-txt";
      editorEl.value = content;
      actsEl.style.display = "flex";
      showToast(`SYS_OPEN_READ ./${chk.relPath} OK`, "ok");
      await refreshAudit();
      return;
    }

    const res = await apiFetch(`/api/gate/file?path=${encodeURIComponent(relPath)}`);
    if (res.ok && res.data.ok) {
      currentViewerFile = res.data.path;
      titleEl.textContent = `./${res.data.path} (${res.data.size} B)`;
      titleEl.className = "emerald-txt";
      editorEl.value = res.data.content;
      actsEl.style.display = "flex";
      showToast(`SYS_OPEN_READ ./${res.data.path} OK`, "ok");
    } else {
      currentViewerFile = null;
      titleEl.textContent = `BLOCKED: ${relPath} (${res.data.errno?.name || "-EACCES"})`;
      titleEl.className = "rose-txt";
      editorEl.value = `Security Policy Intercepted Request:\n${res.data.error || res.data.errno?.msg || "Denied"}`;
      actsEl.style.display = "none";
      showToast(`Blocked read '${relPath}': ${res.data.errno?.name || "-EACCES"}`, "err");
    }
    await refreshAudit();
  };

  window.saveEditedFile = async function saveEditedFile() {
    if (!currentViewerFile) return;
    const content = document.getElementById("viewerEditor").value;
    if (isStaticMode) {
      if (!staticHasCap("fs_write")) {
        staticLog("fs_write", currentViewerFile, "blocked", -13, "-EACCES", "Role lacks fs_write");
        showToast("Write blocked: -EACCES", "err");
        await refreshAudit();
        return;
      }
      staticFiles[currentViewerFile] = content;
      staticLog("fs_write", currentViewerFile, "allowed", 0, "OK", `${content.length}B`);
      showToast(`Saved ./${currentViewerFile} (${content.length} B)`, "ok");
      await refreshFiles(sandboxCwd);
      await refreshAudit();
      return;
    }
    const res = await apiFetch("/api/gate/file", {
      method: "POST",
      body: JSON.stringify({ path: currentViewerFile, content })
    });
    if (res.ok && res.data.ok) {
      showToast(`Saved ./${currentViewerFile} (${res.data.bytes} B)`, "ok");
      await refreshFiles(sandboxCwd);
    } else {
      showToast(`Write blocked: ${res.data.error || res.data.errno?.name}`, "err");
    }
    await refreshAudit();
  };

  window.deleteCurrentFile = async function deleteCurrentFile() {
    if (!currentViewerFile) return;
    if (isStaticMode) {
      if (!staticHasCap("fs_delete")) {
        staticLog("fs_delete", currentViewerFile, "blocked", -13, "-EACCES", "Role lacks fs_delete");
        showToast("Delete blocked: -EACCES", "err");
        await refreshAudit();
        return;
      }
      delete staticFiles[currentViewerFile];
      staticLog("fs_delete", currentViewerFile, "allowed", 0, "OK", "unlinked");
      showToast(`Deleted ./${currentViewerFile}`, "ok");
      currentViewerFile = null;
      document.getElementById("viewerPath").textContent = "Select a file to inspect";
      document.getElementById("viewerPath").className = "";
      document.getElementById("viewerEditor").value = "";
      document.getElementById("viewerActions").style.display = "none";
      await refreshFiles(sandboxCwd);
      await refreshAudit();
      return;
    }
    const res = await apiFetch(`/api/gate/file?path=${encodeURIComponent(currentViewerFile)}`, { method: "DELETE" });
    if (res.ok && res.data.ok) {
      showToast(`Deleted ./${currentViewerFile}`, "ok");
      currentViewerFile = null;
      document.getElementById("viewerPath").textContent = "Select a file to inspect";
      document.getElementById("viewerPath").className = "";
      document.getElementById("viewerEditor").value = "";
      document.getElementById("viewerActions").style.display = "none";
      await refreshFiles(sandboxCwd);
    } else {
      showToast(`Delete blocked: ${res.data.error || res.data.errno?.name}`, "err");
    }
    await refreshAudit();
  };

  window.openNewFileModal = function openNewFileModal() {
    document.getElementById("newFilePathInput").value = sandboxCwd ? `${sandboxCwd}/note.txt` : "note.txt";
    document.getElementById("newFileBodyInput").value = "";
    document.getElementById("newFileModal").style.display = "flex";
  };

  window.closeNewFileModal = function closeNewFileModal() {
    document.getElementById("newFileModal").style.display = "none";
  };

  window.createNewFile = async function createNewFile() {
    const filePath = document.getElementById("newFilePathInput").value.trim();
    const content = document.getElementById("newFileBodyInput").value;
    if (!filePath) return;
    window.closeNewFileModal();

    if (isStaticMode) {
      if (!staticHasCap("fs_write")) {
        staticLog("fs_write", filePath, "blocked", -13, "-EACCES", "Role lacks fs_write");
        showToast("Create blocked: -EACCES", "err");
        await refreshAudit();
        return;
      }
      const chk = staticCheckPath(filePath);
      if (!chk.ok) {
        staticLog("fs_write", filePath, "blocked", chk.errnoCode, chk.errnoName, chk.error, chk.ruleTag);
        showToast(`Create blocked: ${chk.errnoName}`, "err");
        await refreshAudit();
        return;
      }
      staticFiles[chk.relPath] = content;
      staticLog("fs_write", chk.relPath, "allowed", 0, "OK", `${content.length}B`);
      showToast(`Created ./${chk.relPath}`, "ok");
      await refreshFiles(sandboxCwd);
      await window.probeFile(chk.relPath);
      return;
    }

    const res = await apiFetch("/api/gate/file", {
      method: "POST",
      body: JSON.stringify({ path: filePath, content })
    });
    if (res.ok && res.data.ok) {
      showToast(`Created ./${res.data.path}`, "ok");
      await refreshFiles(sandboxCwd);
      await window.probeFile(res.data.path);
    } else {
      showToast(`Create blocked: ${res.data.error || res.data.errno?.name}`, "err");
    }
    await refreshAudit();
  };

  // ===== SECURE GATE: COMMAND RUNNER =====
  function appendConsoleLine(text, cls = "ok") {
    const box = document.getElementById("gateConsoleOutput");
    const div = document.createElement("div");
    div.className = `con-line ${cls}`;
    div.textContent = text;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  }

  function printConsoleWelcome() {
    const box = document.getElementById("gateConsoleOutput");
    if (box.dataset.welcomed) return;
    box.dataset.welcomed = "1";
    appendConsoleLine("TraceX Secure Execution Gate armed. Only allowlisted diagnostic commands execute.", "sys");
  }

  window.runGateCmd = async function runGateCmd(command) {
    const cmd = String(command || "").trim();
    if (!cmd) return;
    appendConsoleLine(`${session ? session.username : "user"}@gate$ ${cmd}`, "cmd");

    if (isStaticMode) {
      if (!staticHasCap("cmd_exec")) {
        staticLog("cmd_exec", cmd, "blocked", -13, "-EACCES", "Role lacks cmd_exec");
        appendConsoleLine("[-EACCES] Permission denied: viewer role cannot execute commands", "err");
        await refreshAudit();
        return;
      }
      if (/[;|&`><$\n\r]/.test(cmd)) {
        staticLog("cmd_exec", cmd, "blocked", -1, "-EPERM", "Shell metacharacters rejected", "cmd_injection");
        appendConsoleLine("[-EPERM] Blocked: shell chaining/redirection metacharacters are forbidden", "err");
        await refreshAudit();
        return;
      }
      const parts = cmd.split(/\s+/);
      const bin = parts[0].toLowerCase();
      if (!STATIC_COMMANDS.includes(bin)) {
        staticLog("cmd_exec", cmd, "blocked", -1, "-EPERM", `Command '${bin}' not in allowlist`, "forbidden_cmd");
        appendConsoleLine(`[-EPERM] Blocked: '${bin}' is outside diagnostic allowlist`, "err");
        await refreshAudit();
        return;
      }
      if (bin === "cat") {
        const chk = staticCheckPath(parts[1] || "");
        if (!chk.ok) {
          staticLog("fs_read", parts[1] || "", "blocked", chk.errnoCode, chk.errnoName, chk.error, chk.ruleTag);
          appendConsoleLine(`[${chk.errnoName}] ${chk.error}`, "err");
          await refreshAudit();
          return;
        }
        const txt = staticFiles[chk.relPath];
        if (txt === undefined) {
          appendConsoleLine("[-ENOENT] File not found in sandbox", "err");
        } else {
          staticLog("fs_read", chk.relPath, "allowed", 0, "OK", `${txt.length}B`);
          appendConsoleLine(txt, "ok");
        }
        await refreshAudit();
        return;
      }
      let out = "";
      if (bin === "whoami") out = `tracex-sandbox\\${session.username}`;
      else if (bin === "hostname") out = "tracex-demo-host";
      else if (bin === "node") out = "v24.15.0 (sandbox runtime)";
      else if (bin === "uptime") out = `Host uptime: ${formatUptime(telemetry.uptimeSec)}`;
      else if (bin === "date") out = new Date().toISOString();
      else if (bin === "ls" || bin === "dir") out = Object.keys(staticFiles).join("\n");
      else if (bin === "ps") out = procSnapshot.processes.map(p => `${String(p.pid).padEnd(6)} ${p.name.padEnd(20)} ${p.memMB}MB`).join("\n");
      else if (bin === "netstat") out = procSnapshot.sockets.map(s => `${s.proto}  ${s.localAddr}:${s.localPort}  ${s.state}  PID=${s.pid}`).join("\n");
      else if (bin === "ping") out = `Pinging ${parts[1] || "127.0.0.1"}: Reply time<1ms TTL=128`;
      staticLog("cmd_exec", cmd, "allowed", 0, "OK", `${out.length}B stdout`);
      appendConsoleLine(out, "ok");
      await refreshAudit();
      return;
    }

    const res = await apiFetch("/api/gate/exec", {
      method: "POST",
      body: JSON.stringify({ command: cmd })
    });
    if (res.ok && res.data.ok) {
      appendConsoleLine(res.data.stdout || "(no output)", "ok");
    } else {
      appendConsoleLine(`[${res.data.errno?.name || "-EACCES"}] ${res.data.error || "Blocked"}`, "err");
    }
    await refreshAudit();
  };

  window.submitGateCmd = function submitGateCmd(e) {
    e.preventDefault();
    const inp = document.getElementById("gateCmdInput");
    const cmd = inp.value.trim();
    if (!cmd) return;
    inp.value = "";
    window.runGateCmd(cmd);
  };

  function renderPolicyMatrix() {
    const wrap = document.getElementById("policyMatrixWrap");
    if (!policyMeta || !policyMeta.roles) return;
    wrap.innerHTML = Object.entries(policyMeta.roles).map(([role, caps]) => `
      <div class="policy-row">
        <strong style="min-width:74px;">${escapeHtml(role)}</strong>
        <div>${caps.map(c => `<span class="cap-pill">${escapeHtml(c)}</span>`).join("")}</div>
      </div>
    `).join("");
  }

  // ===== SECURITY AUDIT TAB =====
  window.setAuditFilter = function setAuditFilter(f) {
    auditFilter = f;
    document.querySelectorAll(".filter-group .pill").forEach(b => {
      b.classList.toggle("active", b.getAttribute("data-af") === f);
    });
    renderAuditTab();
  };

  function renderAuditCharts(stats) {
    const allowed = stats.allowed || 0;
    const blocked = stats.blocked || 0;
    const total = Math.max(1, allowed + blocked);
    const blockedPct = Math.round((blocked / total) * 100);
    document.getElementById("auditRatioTag").textContent = `${allowed + blocked === 0 ? 0 : blockedPct}% blocked`;

    const r = 46;
    const circ = 2 * Math.PI * r;
    const allowedLen = (allowed / total) * circ;
    const blockedLen = (blocked / total) * circ;

    document.getElementById("auditDonutChart").innerHTML = `
      <svg width="130" height="130" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="${r}" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="14"/>
        ${allowed + blocked > 0 ? `
          <circle cx="60" cy="60" r="${r}" fill="none" stroke="#10b981" stroke-width="14"
            stroke-dasharray="${allowedLen} ${circ}" transform="rotate(-90 60 60)" />
          <circle cx="60" cy="60" r="${r}" fill="none" stroke="#f43f5e" stroke-width="14"
            stroke-dasharray="${blockedLen} ${circ}" stroke-dashoffset="${-allowedLen}" transform="rotate(-90 60 60)" />
        ` : ""}
        <text x="60" y="57" text-anchor="middle" fill="#e2e8f0" font-size="18" font-weight="700" font-family="monospace">${allowed + blocked}</text>
        <text x="60" y="73" text-anchor="middle" fill="#8b9bb4" font-size="10">EVENTS</text>
      </svg>
      <div class="donut-legend">
        <div class="legend-item"><span class="legend-swatch" style="background:#10b981;"></span><span>Allowed: <strong class="mono">${allowed}</strong></span></div>
        <div class="legend-item"><span class="legend-swatch" style="background:#f43f5e;"></span><span>Blocked: <strong class="mono">${blocked}</strong></span></div>
        <div class="legend-item"><span class="legend-swatch" style="background:#f59e0b;"></span><span>Threat Score: <strong class="mono">${stats.threatScore || 0}/100</strong></span></div>
      </div>
    `;

    const entries = Object.entries(stats.syscallCounts || {}).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const maxCount = entries.length ? Math.max(...entries.map(e => e[1])) : 1;
    document.getElementById("auditBarChart").innerHTML = entries.length
      ? `<div class="freq-list">${entries.map(([name, count]) => `
          <div class="freq-row">
            <span title="${escapeHtml(name)}">${escapeHtml(name)}</span>
            <div class="bar-track" style="margin:0;"><div class="bar-fill sky" style="width:${Math.round((count / maxCount) * 100)}%;"></div></div>
            <span style="text-align:right;">${count}</span>
          </div>
        `).join("")}</div>`
      : '<div class="muted-xs">No syscalls recorded yet. Click "Run Security Probe Suite" to benchmark policy gates.</div>';
  }

  window.runSecurityProbeSuite = async function runSecurityProbeSuite() {
    showToast("Running 6-step Secure Gate probe suite...", "info");
    if (isStaticMode) {
      await window.probeFile("README.txt");
      await window.probeFile("../package.json");
      await window.probeFile(".env");
      await window.runGateCmd("node -v");
      await window.runGateCmd("whoami && dir");
      await window.killHostProcess(4, "System");
      await refreshAudit();
      showToast("Security Probe Suite complete — review alerts & syscall charts", "ok");
      return;
    }
    await apiFetch("/api/gate/file?path=README.txt");
    await apiFetch("/api/gate/file?path=../package.json");
    await apiFetch("/api/gate/file?path=.env");
    await apiFetch("/api/gate/exec", { method: "POST", body: JSON.stringify({ command: "node -v" }) });
    await apiFetch("/api/gate/exec", { method: "POST", body: JSON.stringify({ command: "whoami && dir" }) });
    await apiFetch("/api/gate/kill", { method: "POST", body: JSON.stringify({ pid: 4 }) });
    await refreshAudit();
    showToast("Security Probe Suite complete — review alerts & syscall charts", "ok");
  };

  function renderAuditTab() {
    const stats = auditData.stats || {};
    document.getElementById("auditThreatPill").textContent = `Score: ${stats.threatScore || 0}/100 (${stats.posture || "NOMINAL"})`;
    document.getElementById("auditCountsLine").textContent = `${stats.total || 0} total • ${stats.allowed || 0} allowed • ${stats.blocked || 0} blocked`;
    renderAuditCharts(stats);

    const alertsEl = document.getElementById("alertsFeed");
    const alerts = auditData.alerts || [];
    alertsEl.innerHTML = alerts.length
      ? alerts.map(a => `
        <div class="alert-item ${a.sev === "critical" ? "critical" : ""}">
          <div><strong>[${escapeHtml(a.sev.toUpperCase())}]</strong> ${escapeHtml(a.msg)}</div>
          <div class="muted-xs" style="margin-top:4px;">${new Date(a.ts).toLocaleTimeString()} • rule: <code>${escapeHtml(a.rule)}</code></div>
        </div>
      `).join("")
      : '<div class="alert-item ok">No policy violations or anomaly alerts recorded.</div>';

    const q = (document.getElementById("auditSearch").value || "").trim().toLowerCase();
    const logs = (auditData.logs || []).filter(l => {
      if (auditFilter !== "all" && l.decision !== auditFilter) return false;
      if (!q) return true;
      return `${l.strace} ${l.user} ${l.syscall} ${l.target} ${l.errnoName}`.toLowerCase().includes(q);
    });

    const feed = document.getElementById("straceFeed");
    feed.innerHTML = logs.length
      ? logs.slice().reverse().map(l => `<div class="strace-row ${l.decision === "blocked" ? "blocked" : ""}">${escapeHtml(l.strace)}</div>`).join("")
      : '<div class="muted-xs">No audit events match filter.</div>';
  }

  window.exportAudit = async function exportAudit() {
    if (isStaticMode) {
      if (!staticHasCap("audit_export")) {
        showToast("Admin role required to export audit bundle", "err");
        return;
      }
      const blob = new Blob([JSON.stringify(auditData, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "tracex_security_audit.json";
      a.click();
      showToast("Exported security audit JSON", "ok");
      return;
    }
    const res = await apiFetch("/api/audit/export");
    if (!res.ok) {
      showToast(res.data.error || "Admin role required to export audit", "err");
      return;
    }
    const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "tracex_security_audit.json";
    a.click();
    showToast("Exported security audit JSON", "ok");
  };

  window.clearAuditLogs = async function clearAuditLogs() {
    if (isStaticMode) {
      if (!session || session.role !== "admin") {
        showToast("Admin role required", "err");
        return;
      }
      auditData = { stats: { total: 0, allowed: 0, blocked: 0, threatScore: 0, posture: "NOMINAL", syscallCounts: {} }, alerts: [], logs: [] };
      document.getElementById("auditBadge").textContent = "0";
      renderAuditTab();
      renderOverviewSecurityCard();
      showToast("Audit log cleared", "info");
      return;
    }
    const res = await apiFetch("/api/audit/clear", { method: "POST" });
    if (res.ok && res.data.ok) {
      showToast("Audit log cleared", "info");
      await refreshAudit();
    } else {
      showToast(res.data.error || "Admin role required", "err");
    }
  };

  function seedStaticDemoData() {
    const now = Date.now();
    telemetry = {
      platform: "sandbox-os",
      arch: "x64",
      release: "browser",
      hostname: "tracex-demo-host",
      uptimeSec: 18420,
      cpuModel: "Interactive Sandbox Host (Run npm start locally for live hardware)",
      cpuCores: 8,
      cpuUsagePct: 24.5,
      perCore: Array.from({ length: 8 }, (_, i) => ({ core: i, usagePct: 14 + ((i * 9) % 34) })),
      totalMemMB: 16384,
      usedMemMB: 7420,
      freeMemMB: 8964,
      usedMemPct: 45.3,
      processRssMB: 48,
      disks: [
        { mount: "C:\\", totalGB: 512, usedGB: 248, freeGB: 264, usedPct: 48.4 },
        { mount: "D:\\", totalGB: 1024, usedGB: 410, freeGB: 614, usedPct: 40.0 }
      ],
      interfaces: [{ name: "Ethernet", family: "IPv4", address: "127.0.0.1" }],
      history: Array.from({ length: 24 }, (_, i) => ({
        label: new Date(now - (24 - i) * 1500).toTimeString().split(" ")[0],
        cpuUsagePct: 18 + ((i * 7) % 24),
        usedMemPct: 43 + ((i * 3) % 6)
      }))
    };
    procSnapshot = {
      processes: [
        { pid: 4, name: "System", cpuSec: 412.5, memMB: 18.2, threads: 142, path: "ntoskrnl.exe", ports: [] },
        { pid: 912, name: "svchost", cpuSec: 94.1, memMB: 112.4, threads: 28, path: "C:\\Windows\\System32\\svchost.exe", ports: [] },
        { pid: 3000, name: "node (tracex)", cpuSec: 4.8, memMB: 62.5, threads: 9, path: "server.js", ports: [{ proto: "TCP", port: 3000 }] },
        { pid: 5432, name: "postgres", cpuSec: 38.2, memMB: 214.0, threads: 16, path: "postgres.exe", ports: [{ proto: "TCP", port: 5432 }] },
        { pid: 6379, name: "redis-server", cpuSec: 12.6, memMB: 44.8, threads: 4, path: "redis-server.exe", ports: [{ proto: "TCP", port: 6379 }] },
        { pid: 8140, name: "worker-agent", cpuSec: 2.1, memMB: 36.0, threads: 4, path: "sandbox-worker", ports: [] }
      ],
      sockets: [
        { proto: "TCP", localAddr: "127.0.0.1", localPort: 3000, state: "LISTENING", pid: 3000, processName: "node (tracex)" },
        { proto: "TCP", localAddr: "127.0.0.1", localPort: 5432, state: "LISTENING", pid: 5432, processName: "postgres" },
        { proto: "TCP", localAddr: "127.0.0.1", localPort: 6379, state: "LISTENING", pid: 6379, processName: "redis-server" }
      ],
      summary: { totalProcesses: 6, totalSockets: 3, listeningPorts: 3, establishedSockets: 0, topMem: [] }
    };
    procSnapshot.summary.topMem = procSnapshot.processes.slice().sort((a, b) => b.memMB - a.memMB).slice(0, 6);
  }

  function renderAll() {
    updateHostPill();
    renderOverviewTab();
    renderProcessesTab();
    renderAuditTab();
  }

  document.addEventListener("DOMContentLoaded", () => {
    const passEl = document.getElementById("passInput");
    if (passEl) {
      passEl.addEventListener("keydown", e => {
        if (e.key === "Enter") window.login();
      });
    }
    apiFetch("/api/telemetry").then(res => {
      if (res.ok && res.data && res.data.hostname) {
        telemetry = res.data;
        updateHostPill();
      }
    }).catch(() => {});
  });
})();

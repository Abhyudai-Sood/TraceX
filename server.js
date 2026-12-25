"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const { HostTelemetryCollector } = require("./src/host/telemetry.js");
const { HostProcessInspector } = require("./src/host/processes.js");
const { USERS, ROLE_CAPS, SAFE_DIAG_COMMANDS, ERRNO } = require("./src/security/policy.js");
const { SecurityAuditEngine, formatStrace } = require("./src/security/audit.js");
const { SecureGate } = require("./src/security/gate.js");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const ROOT_DIR = __dirname;

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon"
};

const ALLOWED_STATIC_PREFIXES = ["index.html", "tracex_index.html", "tracex_style.css", "logo.png", "src/ui/"];

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", chunk => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function createTraceXApp(opts = {}) {
  const telemetry = opts.telemetry || new HostTelemetryCollector();
  const processInspector = opts.processInspector || new HostProcessInspector();
  const audit = opts.audit || new SecurityAuditEngine();
  const gate = opts.gate || new SecureGate({
    sandboxRoot: opts.sandboxRoot || path.join(ROOT_DIR, "sandbox"),
    audit,
    processInspector
  });

  const sessions = new Map();

  function getSession(req) {
    const token = req.headers["x-tracex-token"];
    if (!token || typeof token !== "string") return null;
    return sessions.get(token) || null;
  }

  function createSessionForUser(userRec) {
    const token = crypto.randomUUID();
    const session = {
      username: userRec.username,
      role: userRec.role,
      uid: userRec.uid,
      label: userRec.label
    };
    sessions.set(token, session);
    return { token, session };
  }

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://127.0.0.1");
    let decodedPath;
    try {
      decodedPath = decodeURIComponent(urlObj.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("400 Bad Request");
      return;
    }

    // ===== API ROUTES =====
    if (decodedPath === "/api/auth/login" && req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const uname = String(body.username || "").trim();
        const pwd = String(body.password || "");
        const rec = USERS[uname];
        if (!rec || rec.pwd !== pwd) {
          audit.record({
            user: uname || "unknown",
            role: "unauthenticated",
            uid: -1,
            op: "auth_login",
            target: uname || "unknown",
            detail: "Invalid password",
            decision: "blocked",
            errno: ERRNO.EACCES
          });
          sendJson(res, 401, { ok: false, error: "Invalid username or password" });
          return;
        }
        const created = createSessionForUser(rec);
        audit.record({
          user: rec.username,
          role: rec.role,
          uid: rec.uid,
          op: "auth_login",
          target: rec.username,
          detail: "Session authenticated",
          decision: "allowed",
          errno: ERRNO.OK
        });
        sendJson(res, 200, { ok: true, token: created.token, session: created.session });
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
      }
      return;
    }

    if (decodedPath === "/api/auth/switch" && req.method === "POST") {
      const current = getSession(req);
      if (!current) {
        sendJson(res, 401, { ok: false, error: "Authentication required" });
        return;
      }
      try {
        const body = await readJsonBody(req);
        const uname = String(body.username || "").trim();
        const rec = USERS[uname];
        if (!rec) {
          sendJson(res, 404, { ok: false, error: "Unknown user" });
          return;
        }
        const token = req.headers["x-tracex-token"];
        const updated = {
          username: rec.username,
          role: rec.role,
          uid: rec.uid,
          label: rec.label
        };
        sessions.set(token, updated);
        audit.record({
          user: updated.username,
          role: updated.role,
          uid: updated.uid,
          op: "auth_login",
          target: updated.username,
          detail: `Switched from ${current.username}`,
          decision: "allowed",
          errno: ERRNO.OK
        });
        sendJson(res, 200, { ok: true, token, session: updated });
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err.message });
      }
      return;
    }

    if (decodedPath === "/api/auth/policy" && req.method === "GET") {
      sendJson(res, 200, {
        ok: true,
        roles: ROLE_CAPS,
        allowedCommands: SAFE_DIAG_COMMANDS
      });
      return;
    }

    if (decodedPath === "/api/telemetry" && req.method === "GET") {
      sendJson(res, 200, telemetry.getLatest());
      return;
    }

    if (decodedPath === "/api/processes" && req.method === "GET") {
      try {
        const force = urlObj.searchParams.get("force") === "1";
        const data = await processInspector.snapshot(force);
        sendJson(res, 200, Object.assign({ ok: true }, data));
      } catch (err) {
        sendJson(res, 500, { ok: false, error: err.message });
      }
      return;
    }

    if (decodedPath === "/api/audit" && req.method === "GET") {
      const logs = audit.logs.slice(-150).map(entry => Object.assign({}, entry, { strace: formatStrace(entry) }));
      sendJson(res, 200, {
        ok: true,
        stats: audit.getStats(),
        alerts: audit.alerts,
        logs
      });
      return;
    }

    if (decodedPath === "/api/audit/export" && req.method === "GET") {
      const session = getSession(req);
      if (!session || !gate.hasCapability(session, "audit_export")) {
        sendJson(res, 403, { ok: false, error: "Admin role required to export audit bundle" });
        return;
      }
      sendJson(res, 200, audit.exportSnapshot());
      return;
    }

    if (decodedPath === "/api/audit/clear" && req.method === "POST") {
      const session = getSession(req);
      if (!session || session.role !== "admin") {
        sendJson(res, 403, { ok: false, error: "Admin role required to clear audit logs" });
        return;
      }
      audit.clear();
      sendJson(res, 200, { ok: true });
      return;
    }

    // Protected Secure Gate endpoints require a valid session token
    if (decodedPath.startsWith("/api/gate/")) {
      const session = getSession(req);
      if (!session) {
        sendJson(res, 401, { ok: false, error: "Authentication required" });
        return;
      }

      if (decodedPath === "/api/gate/files" && req.method === "GET") {
        const rel = urlObj.searchParams.get("path") || "";
        const resObj = gate.listFiles(session, rel);
        sendJson(res, resObj.ok ? 200 : 403, resObj);
        return;
      }

      if (decodedPath === "/api/gate/file" && req.method === "GET") {
        const rel = urlObj.searchParams.get("path") || "";
        const resObj = gate.readFile(session, rel);
        const status = resObj.ok ? 200 : (resObj.errno.code === ERRNO.ENOENT.code ? 404 : 403);
        sendJson(res, status, resObj);
        return;
      }

      if (decodedPath === "/api/gate/file" && req.method === "POST") {
        try {
          const body = await readJsonBody(req);
          const resObj = gate.writeFile(session, body.path || "", body.content || "");
          sendJson(res, resObj.ok ? 200 : 403, resObj);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err.message });
        }
        return;
      }

      if (decodedPath === "/api/gate/file" && req.method === "DELETE") {
        const rel = urlObj.searchParams.get("path") || "";
        const resObj = gate.deleteFile(session, rel);
        const status = resObj.ok ? 200 : (resObj.errno.code === ERRNO.ENOENT.code ? 404 : 403);
        sendJson(res, status, resObj);
        return;
      }

      if (decodedPath === "/api/gate/exec" && req.method === "POST") {
        try {
          const body = await readJsonBody(req);
          const resObj = await gate.execCommand(session, body.command || "");
          sendJson(res, resObj.ok ? 200 : 403, resObj);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err.message });
        }
        return;
      }

      if (decodedPath === "/api/gate/kill" && req.method === "POST") {
        try {
          const body = await readJsonBody(req);
          const resObj = await gate.killProcess(session, body.pid);
          sendJson(res, resObj.ok ? 200 : 403, resObj);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err.message });
        }
        return;
      }

      if (decodedPath === "/api/gate/workers" && req.method === "GET") {
        sendJson(res, 200, Object.assign({ ok: true }, gate.listWorkers()));
        return;
      }

      if (decodedPath === "/api/gate/spawn" && req.method === "POST") {
        try {
          const body = await readJsonBody(req);
          const resObj = gate.spawnWorker(session, body);
          const status = resObj.ok ? 200 : (resObj.errno.code === ERRNO.EAGAIN.code ? 429 : 403);
          sendJson(res, status, resObj);
        } catch (err) {
          sendJson(res, 400, { ok: false, error: err.message });
        }
        return;
      }
    }

    // ===== STATIC ASSET SERVING (ALLOWLISTED UI ONLY) =====
    const relPath = (decodedPath === "/" ? "index.html" : decodedPath.replace(/^\/+/, "")).replace(/\\/g, "/");
    const resolved = path.resolve(ROOT_DIR, relPath);
    if (!resolved.startsWith(ROOT_DIR + path.sep) && resolved !== ROOT_DIR) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("403 Forbidden");
      return;
    }

    const isAllowedStatic = ALLOWED_STATIC_PREFIXES.some(prefix =>
      prefix.endsWith("/") ? relPath.startsWith(prefix) : relPath === prefix
    );
    if (!isAllowedStatic) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("403 Forbidden");
      return;
    }

    fs.readFile(resolved, (err, data) => {
      if (err) {
        res.writeHead(err.code === "ENOENT" ? 404 : 500, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(err.code === "ENOENT" ? "404 Not Found" : "500 Internal Server Error");
        return;
      }
      const ext = path.extname(resolved).toLowerCase();
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      res.end(data);
    });
  });

  server.on("close", () => {
    telemetry.stopSampling();
    gate.shutdownWorkers();
  });

  return { server, telemetry, processInspector, audit, gate };
}

if (require.main === module) {
  const app = createTraceXApp();
  app.telemetry.startSampling(1500);
  // Warm process cache immediately on boot
  app.processInspector.snapshot().catch(() => {});
  app.server.listen(PORT, HOST, () => {
    console.log(`TraceX v3.0 Host Observatory running at http://${HOST}:${PORT}`);
  });
}

module.exports = { createTraceXApp };

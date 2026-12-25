# TraceX v3.0 — Real Host OS Monitor & Secure Execution Gate

**TraceX** is a zero-dependency Node.js host observability platform and policy-enforced **Secure System Call & Execution Gate**. Built directly on native OS interfaces (`node:os`, `node:fs`, `node:child_process`, `fs.statfsSync`) with a Grafana-style dark dashboard, it provides live host CPU/RAM/disk/process/port monitoring alongside an RBAC-enforced execution and filesystem boundary with real-time `strace`-style security auditing.

---

## Architecture Overview

```mermaid
flowchart LR
  UI["Observability UI (index.html + src/ui/app.js)"] -->|"HTTP REST + Token"| Server["HTTP Server (server.js)"]
  Server --> Telemetry["HostTelemetryCollector (src/host/telemetry.js)"]
  Server --> Procs["HostProcessInspector (src/host/processes.js)"]
  Server --> Gate["SecureGate Policy Proxy (src/security/gate.js)"]
  Gate -->|"Jailed I/O"| Sandbox["./sandbox Workspace"]
  Gate -->|"No-Shell execFile Allowlist"| OS["Host OS Binaries & process.kill"]
  Gate --> Audit["SecurityAuditEngine (src/security/audit.js)"]
```

---

## Core Capabilities

### 1. Real-Time Host Telemetry (`src/host/telemetry.js`)
- **CPU & Per-Core Load:** Computes real CPU delta utilization overall and per logical core from `os.cpus()`, streaming into a 60-point rolling history chart.
- **Memory & Process Footprint:** Live total/used/free system RAM alongside TraceX Node.js RSS and heap consumption.
- **Disk Volumes & Network Interfaces:** Probes mounted volumes via native `fs.statfsSync` and active interfaces via `os.networkInterfaces()`.

### 2. Live OS Process & Socket Explorer (`src/host/processes.js`)
- **Process Enumeration:** Queries live host processes (`Get-Process` on Windows / `ps` on Unix) with PID, name, RAM working set, CPU time, thread count, and executable path.
- **Socket & Port Correlation:** Parses `netstat -ano` / `ss` to map active `LISTENING` and `ESTABLISHED` TCP/UDP sockets directly onto their owning PIDs.
- **Search, Sort & Protected Termination:** Filter by process name, PID, or port; inspect memory/CPU consumers; and issue `SIGTERM` strictly through the Secure Gate.

### 3. Policy-Enforced Secure Execution Gate (`src/security/gate.js` & `src/security/policy.js`)
All filesystem, process-kill, and diagnostic execution calls pass through `SecureGate`:
- **RBAC Capabilities:**
  - `admin` (`admin123`, uid `0`): Telemetry, process kill (non-protected PIDs), sandbox R/W/delete, diagnostic exec, audit export/clear.
  - `user1` (`user123`, uid `1000`, `operator`): Telemetry, sandbox R/W (no delete), safe diagnostic exec, no process kill.
  - `guest` (`guest123`, uid `65534`, `viewer`): Read-only telemetry & process/socket viewing (`-EACCES` on writes/exec/kill).
- **Path Jailing & Secret Guard:** `path.resolve` + `fs.realpathSync` containment strictly within `./sandbox`, rejecting `..` escapes and sensitive patterns (`.env`, `.pem`, `.key`, `id_rsa`, `shadow`, `credentials`) with `-EACCES`.
- **Zero-Shell Command Allowlist:** Uses `execFile` (never `shell: true`), rejects shell metacharacters (`;`, `&&`, `|`, `` ` ``, `>`), and restricts commands to an explicit diagnostic allowlist (`whoami`, `hostname`, `node`, `ping`, `netstat`, `ls`, `cat`, `ps`, `uptime`, `date`).
- **Protected OS PID Guardrail:** Prevents terminating PID `0`, `4`, TraceX's own PID, and critical system daemons (`System`, `csrss`, `lsass`, `svchost`, `init`, `systemd`) with `-EPERM`.
- **Memory-Capped Worker Subprocesses (`SYS_FORK_SANDBOX`):** Spawns real Node.js child processes bounded by `--max-old-space-size`, auto-exit TTL, and a concurrent fork cap (`-EAGAIN`), trackable in the live OS process table and terminable by `admin`.

### 4. Security Audit, Charts & Anomaly Engine (`src/security/audit.js`)
- Generates structured `strace`-style audit entries (`[time] uid=... user=... SYS_OPEN_READ(...) = -13 (-EACCES) <0.4ms>`).
- Displays real-time **Allow vs. Block Donut** & **Syscall Frequency** charts alongside a 1-click **Run Security Probe Suite** benchmark.
- Evaluates **5 real-time anomaly detection rules** to calculate a `0–100` threat score (`NOMINAL`, `ELEVATED`, `CRITICAL`):
  1. Path traversal / sensitive file probe (`path_traversal_probe`)
  2. Command injection / forbidden binary attempt (`cmd_injection_attempt`)
  3. Protected system PID kill attempt (`protected_pid_kill`)
  4. 3+ consecutive policy violations (`consecutive_denials`)
  5. Syscall rate burst / high denial ratio (`rate_burst`, `high_deny_ratio`)

---

## Quick Start

### Prerequisites
- **Node.js `>= 18`** (tested on Node.js v24) — zero external `npm` dependencies.

### Start Live Host Observatory
```bash
npm start
```
Open `http://127.0.0.1:3000` in your browser and launch with **Admin**, **Operator (`user1`)**, or **Viewer (`guest`)**.

### Run Test Suite
```bash
npm test
```
Runs `node --test test/*.test.js` covering host telemetry, process/port parsing, RBAC/path-jail/command-injection security tests, and end-to-end HTTP server verification.

---

## Deployment

### 1. GitHub Pages (Static Interactive Portfolio Demo)
Merging to `main` triggers [`.github/workflows/ci-pages.yml`](.github/workflows/ci-pages.yml), which runs `npm test` and deploys the static frontend bundle (`index.html`, `tracex_style.css`, `src/ui/app.js`) to GitHub Pages. When opened without the Node.js server, TraceX automatically activates **Interactive Browser Sandbox Mode** with streaming telemetry, sample OS processes/sockets, an in-browser `./sandbox` file jail, worker spawning, and the 6-step **Security Probe Suite**.

### 2. Full Live Host Container Deployment (Docker / Render)
To deploy the full Node.js `server.js` backend monitoring a live Linux container host:
- **Docker:**
  ```bash
  docker build -t tracex .
  docker run -p 3000:3000 tracex
  ```
- **Render:** Connect the repository and apply [`render.yaml`](render.yaml) (runs `npm test` at build time and starts `HOST=0.0.0.0 node server.js` with health check `/api/telemetry`).

---

## Project Structure

```text
TraceX/
├── index.html                 # Single-page observability dashboard
├── tracex_index.html          # Redirect wrapper for legacy v1 URL
├── tracex_style.css           # Dark observability UI styling
├── server.js                  # HTTP API + allowlisted static server
├── package.json               # Zero-dependency npm start / test scripts
├── logo.png                   # Brand icon
├── sandbox/                   # Default jailed workspace directory
├── src/
│   ├── host/
│   │   ├── telemetry.js       # CPU, per-core, RAM, disk & NIC collector
│   │   └── processes.js       # Host process & netstat socket correlator
│   ├── security/
│   │   ├── policy.js          # Users, RBAC caps, errnos & guardrails
│   │   ├── audit.js           # Strace logger & 5 anomaly detection rules
│   │   └── gate.js            # Path jail, execFile allowlist & kill gate
│   └── ui/
│       └── app.js             # Live polling, SVG area charts & UI controller
└── test/
    ├── telemetry.test.js      # Telemetry, netstat & process parser tests
    ├── gate.test.js           # Traversal, injection, RBAC & PID guard tests
    └── server.test.js         # End-to-end HTTP & auth/audit API tests
```

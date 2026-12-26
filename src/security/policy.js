"use strict";

const USERS = {
  admin: { username: "admin", pwd: "admin123", role: "admin", uid: 0, label: "Administrator (root)" },
  user1: { username: "user1", pwd: "user123", role: "operator", uid: 1000, label: "Operator (user1)" },
  guest: { username: "guest", pwd: "guest123", role: "viewer", uid: 65534, label: "Viewer (guest)" }
};

const ROLE_CAPS = {
  admin: [
    "telemetry_read",
    "process_read",
    "proc_spawn",
    "process_kill",
    "fs_list",
    "fs_read",
    "fs_write",
    "fs_delete",
    "cmd_exec",
    "audit_export"
  ],
  operator: [
    "telemetry_read",
    "process_read",
    "proc_spawn",
    "fs_list",
    "fs_read",
    "fs_write",
    "cmd_exec"
  ],
  viewer: [
    "telemetry_read",
    "process_read"
  ]
};

const SYSCALL_MAP = {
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

const ERRNO = {
  OK:        { code: 0,    name: "OK",         msg: "Success" },
  EPERM:     { code: -1,   name: "-EPERM",     msg: "Operation not permitted by kernel guardrail" },
  ENOENT:    { code: -2,   name: "-ENOENT",    msg: "No such file or directory" },
  ESRCH:     { code: -3,   name: "-ESRCH",     msg: "No such process" },
  E2BIG:     { code: -7,   name: "-E2BIG",     msg: "Output exceeded safety buffer" },
  EAGAIN:    { code: -11,  name: "-EAGAIN",    msg: "Resource limit reached (max concurrent workers)" },
  EACCES:    { code: -13,  name: "-EACCES",    msg: "Permission denied by Secure Gate policy" },
  EISDIR:    { code: -21,  name: "-EISDIR",    msg: "Is a directory" },
  EINVAL:    { code: -22,  name: "-EINVAL",    msg: "Invalid argument" },
  ETIMEDOUT: { code: -110, name: "-ETIMEDOUT", msg: "Command timed out" }
};

const PROTECTED_PROCESS_NAMES = new Set([
  "idle",
  "system",
  "smss",
  "csrss",
  "wininit",
  "services",
  "lsass",
  "svchost",
  "winlogon",
  "dwm",
  "explorer",
  "registry",
  "memcompression",
  "init",
  "systemd",
  "launchd",
  "kernel_task"
]);

const SENSITIVE_PATH_PATTERNS = [
  /\.env($|\.)/i,
  /\.pem$/i,
  /\.key$/i,
  /\.pfx$/i,
  /id_rsa/i,
  /id_ed25519/i,
  /shadow$/i,
  /credentials/i,
  /secrets?\./i
];

const SHELL_INJECTION_REGEX = /[;|&`><$\n\r]/;
const SAFE_DIAG_COMMANDS = ["whoami", "hostname", "node", "ping", "netstat", "ls", "dir", "cat", "ps", "uptime", "date"];

module.exports = {
  USERS,
  ROLE_CAPS,
  SYSCALL_MAP,
  ERRNO,
  PROTECTED_PROCESS_NAMES,
  SENSITIVE_PATH_PATTERNS,
  SHELL_INJECTION_REGEX,
  SAFE_DIAG_COMMANDS
};

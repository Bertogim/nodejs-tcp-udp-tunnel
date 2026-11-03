// client.js

// By Bertogim
// v1.7.0

const net = require("net");
const dgram = require("dgram");
const tls = require("tls");
const fs = require("fs");
const path = require("path");
const readline = require("readline");
const crypto = require("crypto");

const VERSION = "1.7.0";

// TLS-PSK on the worker control channel (no certificates required). The key is
// derived from the same token the server uses, so it must match on both ends.
const TLS_MAGIC = Buffer.from("TUNS");
const TLS_IDENTITY = "TUN1";
const TLS_CIPHERS = "PSK-AES256-GCM-SHA384:PSK-AES128-GCM-SHA256:PSK-CHACHA20-POLY1305";

// --- CLI arguments ---
// Usage: node client.js [config.json] [--tls] [--log-dir <path>] [--no-log]
function parseArgs(argv) {
  const opts = { positional: [], logDir: null, noLog: false, version: false, help: false, tls: false, showIp: false, hideIp: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--no-log" || a === "--no-logs") opts.noLog = true;
    else if (a === "--log-dir") opts.logDir = argv[++i] || null;
    else if (a.startsWith("--log-dir=")) opts.logDir = a.slice("--log-dir=".length);
    else if (a === "--tls") opts.tls = true;
    else if (a === "--no-tls") opts.tls = false;
    else if (a === "--showip" || a === "--show-ip") opts.showIp = true;
    else if (a === "--hideip" || a === "--hide-ip") opts.hideIp = true;
    else if (a === "--version" || a === "-v") opts.version = true;
    else if (a === "--help" || a === "-h") opts.help = true;
    else opts.positional.push(a);
  }
  return opts;
}
const ARGS = parseArgs(process.argv.slice(2));

// --- IP display privacy (default: mask the last 2 octets in logs) ---
// The choice can be set with --showip/--hideip, SHOW_IP/HIDE_IP, a live stdin
// command, and it persists to ip-settings.json next to this file.
const IP_SETTINGS_FILE = path.join(__dirname, "ip-settings.json");
const IP_FLAG_TRUE = /^(1|true|yes|on)$/i;

function loadIpMode() {
  if (ARGS.showIp) return "show";
  if (ARGS.hideIp) return "hide";
  if (IP_FLAG_TRUE.test(process.env.SHOW_IP || "")) return "show";
  if (IP_FLAG_TRUE.test(process.env.HIDE_IP || "")) return "hide";
  try {
    const parsed = JSON.parse(fs.readFileSync(IP_SETTINGS_FILE, "utf8"));
    if (parsed && parsed.ipMode === "show") return "show";
  } catch { }
  return "hide";
}

let ipMode = loadIpMode();

function saveIpMode() {
  try { fs.writeFileSync(IP_SETTINGS_FILE, JSON.stringify({ ipMode }, null, 2)); } catch { }
}

function setIpMode(mode) {
  if (mode !== "show" && mode !== "hide") return;
  ipMode = mode;
  saveIpMode();
  console.log(`[*] IP display: ${mode === "show" ? "showip (full addresses in logs)" : "hideip (last 2 octets masked in logs)"}`);
}

function maskIP(ip) {
  let s = String(ip || "");
  if (s.startsWith("::ffff:")) s = s.slice(7); // IPv4-mapped IPv6 -> plain IPv4
  const m4 = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m4) return `${m4[1]}.${m4[2]}.xxx.xxx`;
  if (s.indexOf(":") !== -1) {
    const i = s.lastIndexOf(":");
    if (i > 0) return s.slice(0, i) + ":xxxx";
  }
  return s;
}

function displayIP(ip) { return ipMode === "show" ? String(ip) : maskIP(ip); }
function displayAddr(ip, port) {
  const shown = displayIP(ip);
  if (port === undefined || port === null || port === "") return shown;
  return shown + ":" + port;
}
// Masks "ip:port" session keys (the source endpoint of a remote client).
function displayKey(key) {
  const m = String(key).match(/^(.*):(\d{1,5})$/);
  if (!m) return displayIP(key);
  return displayIP(m[1]) + ":" + m[2];
}

// --- Logging (optional and configurable) ---
// Disable with --no-log (or NO_LOG=1); change the directory with --log-dir <path> (or LOG_DIR).
const NO_LOG = ARGS.noLog || /^(1|true|yes|on)$/i.test(process.env.NO_LOG || "");
const LOG_DIR = ARGS.logDir || process.env.LOG_DIR || path.join(__dirname, "worker-logs");

const getLogFileName = () => {
  const now = new Date();
  const year = now.getFullYear();
  const month = String(now.getMonth() + 1).padStart(2, '0');
  const day = String(now.getDate()).padStart(2, '0');
  const hours = String(now.getHours()).padStart(2, '0');
  const minutes = String(now.getMinutes()).padStart(2, '0');
  const seconds = String(now.getSeconds()).padStart(2, '0');
  return `${year}-${month}-${day}_${hours}-${minutes}-${seconds}.txt`;
};

let logFilePath = null;
let logStream = null;
let logClosed = false;

const originalLog = console.log;

function ensureLogStream() {
  if (NO_LOG) return;
  if (logStream && !logStream.destroyed) return;
  if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });
  logFilePath = path.join(LOG_DIR, getLogFileName());
  logStream = fs.createWriteStream(logFilePath, { flags: "a" });
  logStream.on("error", (err) => {
    originalLog.call(console, `[log-stream-error] ${err.message}`);
  });
}

// --- Pretty console UI (self-contained, no deps, TTY-aware, no flicker) ---
// When stdout is a TTY we pin a small status block at the bottom and print
// event logs above it using cursor movement (never a full console.clear()).
// When it is not a TTY (service / piped to a file) we emit plain, greppable
// lines and only dump stats every 30s so logs stay clean.
const _out = process.stdout;
const _isTTY = _out.isTTY === true;
const _useColor = _isTTY && !process.env.NO_COLOR;
const STATS_INTERVAL_MS = parseInt(process.env.STATS_INTERVAL_MS || "30000", 10);
const C = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m",
  cyan: "\x1b[36m", gray: "\x1b[90m",
};
const paint = (code, s) => (_useColor ? code + s + C.reset : s);

function fmtEvent(msg) {
  if (!_useColor) return msg;
  const time = paint(C.gray, new Date().toTimeString().slice(0, 8));
  let body = msg;
  if (msg.startsWith("[+] ")) body = paint(C.green, "[+]") + " " + msg.slice(4);
  else if (msg.startsWith("[-] ")) body = paint(C.red, "[-]") + " " + msg.slice(4);
  else if (msg.startsWith("[*] ")) body = paint(C.cyan, "[*]") + " " + msg.slice(4);
  return time + " " + body;
}

const ui = (() => {
  let drawn = 0;
  let lastRows = null;   // one-column layout ([label, value] pairs)
  let lastCols = null;   // multi-column layout (array of row-groups)
  let lastNonTtyAt = 0;
  const width = () => _out.columns || 100;
  const vlen = (s) => _useColor ? String(s).replace(/\x1b\[[0-9;]*m/g, "").length : String(s).length;
  const vpad = (s, n) => { const pad = n - vlen(s); return pad > 0 ? s + " ".repeat(pad) : s; };

  // Truncates a (possibly colored) string to `max` visible characters while
  // keeping ANSI sequences intact; the caller appends the ellipsis.
  function truncVis(s, max) {
    const re = /\x1b\[[0-9;]*m/g;
    let out = "";
    let vis = 0;
    let last = 0;
    while (vis < max) {
      const m = re.exec(s);
      const end = m ? m.index : s.length;
      const plain = s.slice(last, end);
      const need = max - vis;
      if (plain.length >= need) { out += plain.slice(0, need); break; }
      out += plain;
      vis += plain.length;
      if (!m) break;
      out += m[0];
      last = re.lastIndex;
    }
    return out;
  }

  function clear() {
    if (!_isTTY || drawn === 0) return;
    _out.write("\x1b[1A\x1b[2K".repeat(drawn));
    drawn = 0;
  }
  function drawRows(rows) {
    const labelWidth = rows.reduce((m, [k]) => Math.max(m, k.length + 1), 0);
    const lines = rows.map(([k, v]) => {
      let val = String(v);
      const room = Math.max(0, width() - labelWidth - 2);
      if (vlen(val) > room) val = truncVis(val, Math.max(0, room - 1)) + "…";
      const label = paint(C.cyan, k + ":") + " ".repeat(labelWidth - (k.length + 1));
      return label + " " + val;
    });
    _out.write(lines.join("\n") + "\n");
    drawn = lines.length;
  }
  // Renders row-groups (segments) as side-by-side columns. Uses as many
  // columns as the terminal fits — up to one column per segment — with at
  // least COL_GAP blank characters between columns; each column truncates its
  // values to its own share of the terminal width.
  const COL_GAP = 4;
  const MIN_COL_WIDTH = 26;
  function drawCols(segments) {
    const total = Math.max(24, width());
    // Pick the column count: all segments if they fit, otherwise merge the
    // leading segments and keep the trailing ones (traffic / IP lists) whole.
    let k = segments.length;
    while (k > 1 && total - COL_GAP * (k - 1) < k * MIN_COL_WIDTH) k--;
    let cols;
    if (k >= segments.length) cols = segments.map((g) => g.slice());
    else if (k === 1) cols = [[].concat(...segments)];
    else cols = [[].concat(...segments.slice(0, segments.length - (k - 1)))].concat(
      segments.slice(-(k - 1)).map((g) => g.slice()));
    const colWidth = Math.max(14, Math.floor((total - COL_GAP * (cols.length - 1)) / cols.length));
    const rendered = cols.map((rows) => {
      const labelWidth = rows.reduce((m, [k]) => Math.max(m, k.length + 1), 0);
      return rows.map(([k, v]) => {
        let val = String(v);
        const room = Math.max(0, colWidth - labelWidth - 2);
        if (vlen(val) > room) val = truncVis(val, Math.max(0, room - 1)) + "…";
        const label = paint(C.cyan, k + ":") + " ".repeat(labelWidth - (k.length + 1));
        return vpad(label + " " + val, colWidth);
      });
    });
    const maxRows = Math.max(1, ...cols.map((g) => g.length));
    const lines = [];
    for (let i = 0; i < maxRows; i++) {
      const row = [];
      for (let c = 0; c < rendered.length; c++) row.push(rendered[c][i] || " ".repeat(colWidth));
      lines.push(row.join(" ".repeat(COL_GAP)));
    }
    _out.write(lines.join("\n") + "\n");
    drawn = lines.length;
  }
  return {
    log(msg) {
      let m = String(msg);
      // Keep what is painted to the terminal within the terminal width
      // (long IP lists should never wrap). Files/log lines keep full length.
      if (_isTTY) {
        const bodyMax = Math.max(1, width() - (_useColor ? 9 : 0)); // reserve HH:MM:SS + space
        if (m.length > bodyMax) m = m.slice(0, Math.max(1, bodyMax - 1)) + "…";
      }
      const line = fmtEvent(m);
      if (!_isTTY) { _out.write(line + "\n"); return; }
      clear();
      _out.write(line + "\n");
      if (lastCols) drawCols(lastCols);
      else if (lastRows) drawRows(lastRows);
    },
    status(rows) {
      lastCols = null;
      lastRows = rows;
      if (_isTTY) { clear(); drawRows(rows); return; }
      const now = Date.now();
      if (now - lastNonTtyAt < STATS_INTERVAL_MS) return;
      lastNonTtyAt = now;
      _out.write("[stats] " + rows.map(([k, v]) => `${k}=${v}`).join(" ") + "\n");
    },
    statusCols(groups) {
      lastRows = null;
      lastCols = groups;
      if (_isTTY) { clear(); drawCols(groups); return; }
      const now = Date.now();
      if (now - lastNonTtyAt < STATS_INTERVAL_MS) return;
      lastNonTtyAt = now;
      const flat = [];
      for (const g of groups) flat.push(...g);
      _out.write("[stats] " + flat.map(([k, v]) => `${k}=${v}`).join(" ") + "\n");
    },
    banner(title, subtitle) {
      if (!_isTTY) return;
      const bar = paint(C.cyan, "─".repeat(Math.min(width(), Math.max(24, title.length + 8))));
      _out.write("\n" + bar + "\n");
      _out.write(" " + paint(C.bold, title) + "\n");
      if (subtitle) _out.write(" " + paint(C.gray, subtitle) + "\n");
      _out.write(bar + "\n\n");
    },
    good(v) { return paint(C.green, v); },
    bad(v) { return paint(C.red, v); },
    dim(v) { return paint(C.gray, v); },
  };
})();

console.log = function (...args) {
  const message = args.map(arg => typeof arg === 'object' ? JSON.stringify(arg) : String(arg)).join(' ');
  if (!NO_LOG && !logClosed) {
    ensureLogStream();
    logStream.write(`[${new Date().toISOString()}] ${message}\n`);
  }
  ui.log(message);
};

// --- CLI help ---
function printHelp() {
  originalLog.call(console, `nodejs-tcp-udp-tunnel client v${VERSION}

Usage: node client.js [config.json] [options]

Options:
  --tls                Encrypt the worker control connection (server must use --tls)
  --showip             Show full IP addresses in logs (saved to ip-settings.json)
  --hideip             Mask the last 2 octets of IPs again (default, saved to ip-settings.json)
  --log-dir <path>     Directory for log files (default worker-logs/)
  --no-log             Disable file logging
  -h, --help           Show this help and exit
  -v, --version        Show version and exit

Torrent proxy: set "socks": { "enabled": true, "socket": "127.0.0.1:1080" }
in client.json and point qBittorrent's SOCKS5 proxy at it (see README).

Environment: TLS=1, SHOW_IP/HIDE_IP, NO_LOG, LOG_DIR, UDP_SESSION_TIMEOUT_MS, MAX_UDP_SESSIONS.`);
}

// --- Graceful shutdown (Pterodactyl-friendly: SIGTERM/SIGINT only) ---
const cleanupHooks = [];
let shuttingDown = false;
let exited = false;
function registerCleanup(fn) { cleanupHooks.push(fn); }
function shutdown(reason, code) {
  if (shuttingDown) return;
  shuttingDown = true;
  const finish = () => { if (exited) return; exited = true; process.exit(code || 0); };
  console.log(`[*] Shutting down (${reason})...`);
  logClosed = true;
  for (const hook of cleanupHooks) { try { hook(); } catch { } }
  if (logStream && !logStream.destroyed) {
    try { logStream.end(finish); } catch { finish(); }
    setTimeout(finish, 1500);
  } else {
    finish();
  }
}
process.on("SIGINT", () => shutdown("SIGINT", 0));
process.on("SIGTERM", () => shutdown("SIGTERM", 0));
process.on("SIGHUP", () => shutdown("SIGHUP", 0));
process.on("SIGQUIT", () => shutdown("SIGQUIT", 0));
process.on("uncaughtException", (err) => {
  console.log(`[-] uncaughtException: ${err && err.stack ? err.stack : err}`);
  shutdown("uncaughtException", 1);
});
process.on("unhandledRejection", (err) => {
  console.log(`[-] unhandledRejection: ${err && err.stack ? err.stack : err}`);
  shutdown("unhandledRejection", 1);
});

function StartTunnel(VPS_NAME, TOKEN, VPS_IP, VPS_PORT, LOCAL_TCP_HOST, LOCAL_TCP_PORT, LOCAL_UDP_HOST, LOCAL_UDP_PORT, ENABLE_HTTP_PORT, LOCAL_HTTP_HOST, LOCAL_HTTP_PORT, ENABLE_TLS, ENABLE_SOCKS, SOCKS_HOST, SOCKS_PORT) {

  const BUFFER_SIZE = 256 * 1024; // 256KB

  // Idle timeout and hard cap for per-source UDP sessions. A live game flow
  // (hundreds of pps) keeps refreshing lastSeen, so it is never evicted; only
  // truly idle endpoints are reclaimed.
  const UDP_SESSION_TIMEOUT_MS = parseInt(process.env.UDP_SESSION_TIMEOUT_MS || "60000", 10);
  const MAX_UDP_SESSIONS = parseInt(process.env.MAX_UDP_SESSIONS || "4096", 10);
  const psk = crypto.createHash("sha256").update(TOKEN).digest();

  const localIntervals = [];
  const every = (fn, ms) => { const id = setInterval(fn, ms); localIntervals.push(id); return id; };

  // --- Cheap traffic counters (O(1) per packet: just an increment). Rates are
  // sampled once per stats tick, so they never touch the hot path. ---
  let traffic = { packets: 0, bytes: 0 };
  const countTraffic = (bytes) => { traffic.packets++; traffic.bytes += bytes; };
  let lastTrafficAt = Date.now();
  const fmtBandwidth = (bps) => {
    if (bps >= 1024 * 1024) return (bps / (1024 * 1024)).toFixed(1) + " MB/s";
    if (bps >= 1024) return (bps / 1024).toFixed(1) + " KB/s";
    return Math.round(bps) + " B/s";
  };

  // Message types
  const MSG_TYPE = {
    TCP_OPEN: 0x01,
    TCP_DATA: 0x02,
    TCP_CLOSE: 0x03,
    UDP_IN: 0x04,
    UDP_OUT: 0x05,
    AUTH_HELLO: 0x10,
    AUTH_OK: 0x11,
    AUTH_FAIL: 0x12,
    HEARTBEAT_PING: 0x20,
    HEARTBEAT_PONG: 0x21,
    TCP_PAUSE: 0x30,
    TCP_RESUME: 0x31,
    // Torrent/proxy mode: outbound connections are opened by the server, so
    // peers and trackers see the public server address, not ours.
    TCP_OPEN_OUT: 0x06,
    TCP_OPEN_OK: 0x07,
    TCP_OPEN_FAIL: 0x08,
    UDP_ASSOC_OPEN: 0x09,
    UDP_ASSOC_IN: 0x0A,
    UDP_ASSOC_OUT: 0x0B,
    UDP_ASSOC_CLOSE: 0x0C,
  };

  const CONTROL_KEEPALIVE_DELAY_MS = 30_000;
  const HEARTBEAT_INTERVAL_MS = 15_000;
  const HEARTBEAT_TIMEOUT_MS = 45_000;
  const UDP_TUNNEL_HELLO_INTERVAL_MS = 10_000;
  const WORKER_UDP_AUTH_PREFIX = "TUN1UDP";

  const tcpSessions = new Map(); // sid -> { socket, ready, pending: Buffer[], port, host, writeBlocked, _drainListenerAttached }
  const udpSessions = new Map(); // srcKey -> { socket, ready, pending }

  let control = null;
  let controlGen = 0;
  let udpControl = null;
  let controlAuthenticated = false;
  let udpControlAuthenticated = false;
  let heartbeatInterval = null;
  let udpHelloInterval = null;
  let lastHeartbeatAt = 0;

  // Keep standalone operation when no addons are configured.
  const addons = (process.env.TUNNEL_ADDONS || process.env.TUNNEL_ADDON_SOCKET)
    ? (function () {
      const module = { exports: {} };
// Explicitly enabled, trusted local JavaScript addons. Not a security sandbox.
'use strict';
const fs = require('fs');
const path = require('path');
const net = require('net');
const MAX_DATA = 48 * 1024;
module.exports = function createAddons(options) {
  const handlers = new Map();
  const validType = type => Number.isInteger(type) && type >= 0x80 && type <= 0xef;
  const report = err => console.error('[addon] ' + (err && err.message || err));
  function send(type, data, transport = 'tcp') {
    if (!validType(type) || !Buffer.isBuffer(data) || data.length > MAX_DATA ||
        !['tcp', 'udp'].includes(transport)) return false;
    return options.send(type, data, transport);
  }
  function dispatch(msg, transport) {
    if (!validType(msg.type)) return false;
    const data = msg.data || Buffer.alloc(0);
    if (data.length > MAX_DATA) return true;
    const handler = handlers.get(msg.type);
    if (handler) {
      try {
        Promise.resolve(handler(Buffer.from(data), {
          role: options.role, transport, sid: msg.sid,
          reply: payload => send(msg.type, payload, transport)
        })).catch(report);
      } catch (err) { report(err); }
    }
    return true; // Unknown addon messages never enter normal tunnel handlers.
  }
  const api = Object.freeze({
    role: options.role, send,
    onMessage(type, handler) {
      if (!validType(type) || typeof handler !== 'function' || handlers.has(type))
        throw new Error('Invalid or duplicate addon type: ' + type);
      handlers.set(type, handler);
    }
  });
  for (const filename of (process.env.TUNNEL_ADDONS || '').split(path.delimiter).filter(Boolean)) {
    const setup = require(path.resolve(filename));
    if (typeof setup !== 'function') throw new Error('Addon must export a setup function');
    setup(api);
  }
  if (options.role === 'client' && process.env.TUNNEL_ADDON_SOCKET) {
    const socketPath = path.resolve(process.env.TUNNEL_ADDON_SOCKET);
    const bridge = net.createServer(sock => {
      let pending = '';
      let count = 0;
      sock.setTimeout(2000, () => sock.destroy());
      sock.on('error', report);
      sock.on('data', chunk => {
        pending += chunk.toString('utf8');
        if (Buffer.byteLength(pending) > MAX_DATA * 2) return sock.destroy();
        let end;
        while ((end = pending.indexOf('\n')) >= 0) {
          const line = pending.slice(0, end);
          pending = pending.slice(end + 1);
          if (++count > 32) return sock.destroy();
          try {
            const msg = JSON.parse(line);
            const data = Buffer.from(JSON.stringify(msg.payload));
            const ok = send(msg.type, data, msg.transport || 'tcp');
            sock.write(JSON.stringify({ ok }) + '\n');
          } catch (err) { report(err); sock.destroy(); return; }
        }
      });
    });
    bridge.maxConnections = 16;
    bridge.on('error', report);
    bridge.listen(socketPath, () => {
      try { fs.chmodSync(socketPath, 0o600); }
      catch (err) { report(err); bridge.close(); }
    });
    // Never unlink an existing path: another process may own it.
  }
  return { dispatch };
};

      return module.exports;
    })()({
      role: 'client',
      send(type, data, transport) {
      if (transport === 'udp') {
        return udpControlAuthenticated && sendUdpTunnelMessage(type, 0, data);
      }
      if (!controlAuthenticated || !control || control.destroyed ||
          control.writableLength > 256 * 1024) return false;
      sendMessage(type, 0, data);
      return true;
      }
    }) : { dispatch() { return false; } };

  // ---- Backpressure: local -> control ----
  const pausedLocalSockets = new Set();

  function onControlDrain() {
    for (const s of tcpSessions.values()) {
      const sock = s.socket;
      if (sock && !sock.destroyed && pausedLocalSockets.has(sock) && !s.remotePaused) {
        sock.resume();
      }
    }
    pausedLocalSockets.clear();
  }

  // ---- Backpressure: control -> local ----
  let blockedWritesCount = 0;

  function pauseControlIfNeeded() {
    if (control && !control.isPaused()) {
      control.pause();
    }
  }

  function resumeControlIfPossible() {
    if (blockedWritesCount === 0 && control && control.isPaused()) {
      control.resume();
    }
  }

  every(() => {
    const workerTcpStatus = (control && !control.destroyed && controlAuthenticated) ? "YES" : "NO";
    const workerUdpStatus = (udpControl && !udpControl.destroyed && udpControlAuthenticated) ? "YES" : "NO";

    const now = Date.now();
    const elapsed = (now - lastTrafficAt) / 1000;
    lastTrafficAt = now;
    let pps = 0, bps = 0;
    if (elapsed > 0) { pps = Math.round(traffic.packets / elapsed); bps = traffic.bytes / elapsed; }
    traffic = { packets: 0, bytes: 0 };

    ui.statusCols([
      [
        ["Tunnel", VPS_NAME],
        ["Worker TCP", ui[(workerTcpStatus === "YES") ? "good" : "bad"](workerTcpStatus)],
        ["Worker UDP", ui[(workerUdpStatus === "YES") ? "good" : "bad"](workerUdpStatus)],
        ["SOCKS", ENABLE_SOCKS ? `${SOCKS_HOST}:${SOCKS_PORT}` : ui.dim("off")],
      ],
      [
        ["TCP sessions", String(tcpSessions.size)],
        ["UDP sessions", String(udpSessions.size)],
      ],
      [
        ["PPs", String(pps)],
        ["Bandwidth", fmtBandwidth(bps)],
        ["Connections", String(tcpSessions.size + udpSessions.size)],
      ],
    ]);
  }, 1000);

  // Reclaim idle UDP sessions so a long-running worker does not leak one socket
  // per distinct source endpoint. Active flows refresh lastSeen on every packet.
  every(() => {
    const now = Date.now();
    for (const [key, s] of udpSessions) {
      if (now - (s.lastSeen || 0) > UDP_SESSION_TIMEOUT_MS) closeUdpSession(key);
    }
  }, Math.min(Math.max(5000, Math.floor(UDP_SESSION_TIMEOUT_MS / 2)), 30000));

  // ==================== Length-Prefixed Binary Protocol ====================

  function encodeMessage(type, sid, data) {
    const dataLen = data ? data.length : 0;
    const payloadLen = 1 + 4 + 4 + dataLen;
    const totalLen = 4 + payloadLen;

    const buf = Buffer.allocUnsafe(totalLen);
    buf.writeUInt32BE(totalLen, 0);
    buf.writeUInt8(type, 4);
    buf.writeUInt32BE(sid, 5);
    buf.writeUInt32BE(dataLen, 9);

    if (data && dataLen > 0) {
      data.copy(buf, 13);
    }

    return buf;
  }

  function createBinaryParser(onMessage) {
    let buffer = Buffer.allocUnsafe(BUFFER_SIZE);
    let offset = 0;

    return (chunk) => {
      if (offset + chunk.length > buffer.length) {
        const newSize = Math.max(buffer.length * 2, offset + chunk.length);
        const newBuf = Buffer.allocUnsafe(newSize);
        buffer.copy(newBuf, 0, 0, offset);
        buffer = newBuf;
      }
      chunk.copy(buffer, offset);
      offset += chunk.length;

      let pos = 0;
      while (pos + 4 <= offset) {
        const msgLen = buffer.readUInt32BE(pos);

        if (msgLen < 13 || msgLen > 1024 * 1024) {
          pos++;
          continue;
        }

        if (offset - pos < msgLen) break;

        const type = buffer[pos + 4];
        const sid = buffer.readUInt32BE(pos + 5);
        const dataLen = buffer.readUInt32BE(pos + 9);

        const expectedPayloadLen = 1 + 4 + 4 + dataLen;
        const expectedTotalLen = 4 + expectedPayloadLen;

        if (msgLen !== expectedTotalLen) {
          pos++;
          continue;
        }

        const data = dataLen > 0 ? Buffer.from(buffer.slice(pos + 13, pos + 13 + dataLen)) : null;

        try { onMessage({ type, sid, data }); } catch (e) { console.log("[-] error processing message:", e.message); }
        pos += msgLen;
      }

      if (pos > 0) {
        if (pos < offset) {
          buffer.copy(buffer, 0, pos, offset);
        }
        offset -= pos;
      }

      if (offset > 0 && buffer.length > BUFFER_SIZE * 4) {
        const newBuf = Buffer.allocUnsafe(Math.max(BUFFER_SIZE, offset));
        buffer.copy(newBuf, 0, 0, offset);
        buffer = newBuf;
      }
    };
  }

  function decodeSingleMessage(packet) {
    if (!packet || packet.length < 13) return null;

    const msgLen = packet.readUInt32BE(0);
    if (msgLen !== packet.length || msgLen > 1024 * 1024) return null;

    const type = packet.readUInt8(4);
    const sid = packet.readUInt32BE(5);
    const dataLen = packet.readUInt32BE(9);
    const expectedTotalLen = 13 + dataLen;

    if (msgLen !== expectedTotalLen) return null;

    return {
      type,
      sid,
      data: dataLen > 0 ? packet.subarray(13, 13 + dataLen) : null,
    };
  }

  function sendMessage(type, sid, data) {
    if (!control || control.destroyed) return true; // without control, no restriction
    const msg = encodeMessage(type, sid, data);
    return control.write(msg);
  }

  function sendUdpTunnelMessage(type, sid, data) {
    if (!udpControl) return false;

    const packet = encodeMessage(type, sid, data);
    udpControl.send(packet, (err) => {
      if (err) {
        console.log(`[-] udp tunnel send error: ${err.message}`);
      }
    });
    return true;
  }

  function stopHeartbeat() {
    if (heartbeatInterval) {
      clearInterval(heartbeatInterval);
      heartbeatInterval = null;
    }
  }

  function stopUdpHello() {
    if (udpHelloInterval) {
      clearInterval(udpHelloInterval);
      udpHelloInterval = null;
    }
  }

  function sendUdpHello() {
    sendUdpTunnelMessage(MSG_TYPE.AUTH_HELLO, 0, Buffer.from(`${WORKER_UDP_AUTH_PREFIX} ${TOKEN}`));
  }

  function startUdpHello() {
    stopUdpHello();
    sendUdpHello();
    udpHelloInterval = setInterval(() => {
      sendUdpHello();
    }, UDP_TUNNEL_HELLO_INTERVAL_MS);
  }

  function startHeartbeat() {
    stopHeartbeat();
    lastHeartbeatAt = Date.now();

    heartbeatInterval = setInterval(() => {
      if (!control || control.destroyed || !controlAuthenticated) return;

      const now = Date.now();
      if (now - lastHeartbeatAt > HEARTBEAT_TIMEOUT_MS) {
        console.log("[-] heartbeat timeout, reconnecting control tunnel");
        try { control.destroy(); } catch { }
        return;
      }

      sendMessage(MSG_TYPE.HEARTBEAT_PING, 0, null);
    }, HEARTBEAT_INTERVAL_MS);
  }

  function closeAllSessions() {
    for (const [, s] of tcpSessions) {
      try { s.socket.destroy(); } catch { }
      s.pending = []; // free queues
    }
    tcpSessions.clear();
    pausedLocalSockets.clear();
    blockedWritesCount = 0;
    resumeControlIfPossible();

    for (const [, s] of udpSessions) {
      try { s.socket.close(); } catch { }
      s.pending = [];
    }
    udpSessions.clear();

    // SOCKS5 UDP associations die with the tunnel (their control sockets too).
    for (const key of Array.from(socksUdpAssocs.keys())) {
      const assoc = socksUdpAssocs.get(key);
      if (assoc) { try { assoc.sock.destroy(); } catch { } }
      closeSocksUdpAssoc(Number(key));
    }
  }

  // Helper to establish local connection (TCP or HTTP)
  function connectLocal(sid, s) {
    // If already have a socket, do nothing
    if (s.socket) return;

    const sock = net.connect({ port: s.port, host: s.host, highWaterMark: BUFFER_SIZE });
    sock.setNoDelay(true);
    s.socket = sock;
    s._reconnecting = false;

    sock.on("connect", () => {
      s.ready = true;
      if (s.remotePaused) sock.pause();
      console.log(`[*] local TCP session ${sid} connected to ${s.host}:${s.port}`);
      for (const chunk of s.pending) sock.write(chunk);
      s.pending = [];
    });

    sock.on("data", (chunk) => {
      countTraffic(chunk.length);
      const ok = sendMessage(MSG_TYPE.TCP_DATA, sid, chunk);
      if (!ok && !pausedLocalSockets.has(sock)) {
        sock.pause();
        pausedLocalSockets.add(sock);
      }
    });

    sock.on("close", () => {
      if (!s._reconnecting) {
        console.log(`[-] local TCP session ${sid} closed`);
        sendMessage(MSG_TYPE.TCP_CLOSE, sid, null);
        pausedLocalSockets.delete(sock);
        if (s.writeBlocked) {
          s.writeBlocked = false;
          blockedWritesCount--;
          resumeControlIfPossible();
        }
        // Clear pending to free memory
        s.pending = [];
        tcpSessions.delete(String(sid));
      } else {
        s.socket = null;
        s.ready = false;
      }
    });

    sock.on("error", (err) => {
      console.log(`[-] local TCP session ${sid} error: ${err.message}`);
      if (
        ENABLE_HTTP_PORT &&
        s.port === LOCAL_HTTP_PORT &&
        s.host === LOCAL_HTTP_HOST &&
        (err.code === 'ECONNREFUSED' || err.code === 'ENOTFOUND')
      ) {
        console.log(`[*] HTTP port not available, falling back to TCP for session ${sid}`);
        s._reconnecting = true;
        s.port = LOCAL_TCP_PORT;
        s.host = LOCAL_TCP_HOST;
        try { sock.destroy(); } catch { }
        connectLocal(sid, s);
      } else {
        try { sock.destroy(); } catch { }
      }
    });
  }

  function handleTcpData(sid, data) {
    const s = tcpSessions.get(String(sid));
    if (!s) return;

    if (!s.socket && ENABLE_HTTP_PORT) {
      let port = LOCAL_TCP_PORT;
      let host = LOCAL_TCP_HOST;

      if (data && data.length > 0) {
        const str = data.toString("ascii", 0, Math.min(10, data.length));
        if (/^[A-Z]+\s/.test(str)) {
          port = LOCAL_HTTP_PORT;
          host = LOCAL_HTTP_HOST;
        }
      }
      s.port = port;
      s.host = host;
      connectLocal(sid, s);
      s.pending.push(data);
      return;
    }

    if (!s.socket) {
      s.port = LOCAL_TCP_PORT;
      s.host = LOCAL_TCP_HOST;
      connectLocal(sid, s);
      s.pending.push(data);
      return;
    }

    if (s.ready) {
      countTraffic(data.length);
      const canWrite = s.socket.write(data);
      if (!canWrite && !s.writeBlocked) {
        s.writeBlocked = true;
        blockedWritesCount++;
        pauseControlIfNeeded();
        if (!s._drainListenerAttached) {
          s._drainListenerAttached = true;
          s.socket.once("drain", () => {
            if (s.writeBlocked) {
              s.writeBlocked = false;
              blockedWritesCount--;
              resumeControlIfPossible();
            }
            s._drainListenerAttached = false;
          });
        }
      }
    } else {
      s.pending.push(data);
    }
  }

  function createTcpSession(sid) {
    const state = {
      socket: null,
      ready: false,
      pending: [],
      port: LOCAL_TCP_PORT,
      host: LOCAL_TCP_HOST,
      writeBlocked: false,
      _drainListenerAttached: false,
      remotePaused: false,
    };

    tcpSessions.set(String(sid), state);

    if (ENABLE_HTTP_PORT) {
      return;
    }

    const sock = net.connect({ port: state.port, host: state.host, highWaterMark: BUFFER_SIZE });
    sock.setNoDelay(true);
    state.socket = sock;

    sock.on("connect", () => {
      state.ready = true;
      if (state.remotePaused) sock.pause();
      console.log(`[*] local TCP session ${sid} connected to ${state.host}:${state.port}`);
      for (const chunk of state.pending) sock.write(chunk);
      state.pending = [];
    });

    sock.on("data", (chunk) => {
      countTraffic(chunk.length);
      const ok = sendMessage(MSG_TYPE.TCP_DATA, sid, chunk);
      if (!ok && !pausedLocalSockets.has(sock)) {
        sock.pause();
        pausedLocalSockets.add(sock);
      }
    });

    sock.on("close", () => {
      console.log(`[-] local TCP session ${sid} closed`);
      sendMessage(MSG_TYPE.TCP_CLOSE, sid, null);
      pausedLocalSockets.delete(sock);
      if (state.writeBlocked) {
        state.writeBlocked = false;
        blockedWritesCount--;
        resumeControlIfPossible();
      }
      state.pending = []; // free
      tcpSessions.delete(String(sid));
    });

    sock.on("error", (err) => {
      console.log(`[-] local TCP session ${sid} error: ${err.message}`);
      try { sock.destroy(); } catch { }
    });
  }

  // ==================== SOCKS5 torrent proxy (local listener) ====================
  // qBittorrent talks to this listener on loopback. Every CONNECT (and every
  // UDP ASSOCIATE datagram) goes through the tunnel and the *server* opens it,
  // so peers and trackers see the public server's address instead of ours.
  // Incoming peers keep using the normal port forward (server -> local TCP/UDP
  // port), which is what makes us reachable while behind NAT.
  const socksUdpAssocs = new Map(); // channel sid -> { socket, clientAddr, sock }
  let socksServer = null;
  let nextSocksSid = 0x80000000;    // server-allocated sids are small, so no clash

  function allocSocksSid() {
    const sid = nextSocksSid;
    nextSocksSid = nextSocksSid >= 0xffffff00 ? 0x80000000 : nextSocksSid + 1;
    return sid;
  }

  function formatIPv6(buf, off) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(off + i * 2).toString(16));
    return parts.join(":");
  }

  function ipv4ToBuffer(host) {
    const m = String(host).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return null;
    const out = Buffer.alloc(4);
    for (let i = 0; i < 4; i++) {
      const n = Number(m[i + 1]);
      if (n > 255) return null;
      out[i] = n;
    }
    return out;
  }

  function ipv6ToBuffer(host) {
    const str = String(host);
    const mapped = str.startsWith("::ffff:") ? ipv4ToBuffer(str.slice(7)) : null;
    if (mapped) return Buffer.concat([Buffer.alloc(10), Buffer.from([0xff, 0xff]), mapped]);
    const dbl = str.indexOf("::");
    if (dbl !== -1 && str.indexOf("::", dbl + 1) !== -1) return null;
    const expand = (part) => {
      const groups = [];
      if (!part) return groups;
      for (const g of part.split(":")) {
        if (g.includes(".")) {
          const v4 = ipv4ToBuffer(g);
          if (!v4) return null;
          groups.push(v4.readUInt16BE(0), v4.readUInt16BE(2));
        } else {
          if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
          groups.push(parseInt(g, 16));
        }
      }
      return groups;
    };
    let groups;
    if (dbl === -1) {
      groups = expand(str);
      if (!groups || groups.length !== 8) return null;
    } else {
      const head = expand(str.slice(0, dbl));
      const tail = expand(str.slice(dbl + 2));
      if (!head || !tail) return null;
      const fill = 8 - head.length - tail.length;
      if (fill < 0) return null;
      groups = head.concat(new Array(fill).fill(0), tail);
    }
    const out = Buffer.alloc(16);
    for (let i = 0; i < 8; i++) out.writeUInt16BE(groups[i] & 0xffff, i * 2);
    return out;
  }

  // "host:port" as used inside proxy frames (last colon separates the port).
  function parseTargetString(text) {
    const s = String(text || "");
    const i = s.lastIndexOf(":");
    if (i <= 0) return null;
    const host = s.slice(0, i).replace(/^\[/, "").replace(/\]$/, "");
    const port = parseInt(s.slice(i + 1), 10);
    if (!host || !Number.isInteger(port) || port <= 0 || port > 65535) return null;
    return { host, port };
  }

  // SOCKS5 address (ATYP + addr + port). Returns { more: true } when the buffer
  // is incomplete, { host, port, end } on success and null when malformed.
  function readSocksAddr(buf, off) {
    if (off >= buf.length) return { more: true };
    const atyp = buf[off];
    let p = off + 1;
    let host;
    if (atyp === 0x01) {
      if (buf.length < p + 4) return { more: true };
      host = `${buf[p]}.${buf[p + 1]}.${buf[p + 2]}.${buf[p + 3]}`;
      p += 4;
    } else if (atyp === 0x03) {
      if (buf.length < p + 1) return { more: true };
      const len = buf[p];
      p += 1;
      if (buf.length < p + len) return { more: true };
      host = buf.toString("utf8", p, p + len);
      p += len;
    } else if (atyp === 0x04) {
      if (buf.length < p + 16) return { more: true };
      host = formatIPv6(buf, p);
      p += 16;
    } else {
      return null;
    }
    if (buf.length < p + 2) return { more: true };
    return { host, port: buf.readUInt16BE(p), end: p + 2 };
  }

  function socksReply(sock, code) {
    // ATYP 1 + 0.0.0.0:0 is valid for CONNECT replies (BND.ADDR is ignored).
    const b = Buffer.alloc(10);
    b[0] = 0x05; b[1] = code; b[2] = 0x00; b[3] = 0x01;
    try { sock.write(b); } catch { }
  }

  function socksReplyUdp(sock, host, port) {
    const ip = ipv4ToBuffer(host) || Buffer.from([127, 0, 0, 1]);
    const b = Buffer.alloc(10);
    b[0] = 0x05; b[1] = 0x00; b[2] = 0x00; b[3] = 0x01;
    ip.copy(b, 4);
    b.writeUInt16BE(port, 8);
    try { sock.write(b); } catch { }
  }

  function socksUdpHeader(host, port) {
    const v4 = ipv4ToBuffer(host);
    const v6 = v4 ? null : ipv6ToBuffer(host);
    const addr = v4 || v6;
    if (addr) {
      const b = Buffer.alloc(4 + addr.length + 2);
      b[3] = v4 ? 0x01 : 0x04;
      addr.copy(b, 4);
      b.writeUInt16BE(port, 4 + addr.length);
      return b;
    }
    const name = Buffer.from(String(host), "utf8");
    if (!name.length || name.length > 255) return null;
    const b = Buffer.alloc(4 + 1 + name.length + 2);
    b[3] = 0x03;
    b[4] = name.length;
    name.copy(b, 5);
    b.writeUInt16BE(port, 5 + name.length);
    return b;
  }

  function closeSocksUdpAssoc(sid) {
    const key = String(sid);
    const assoc = socksUdpAssocs.get(key);
    if (!assoc) return;
    socksUdpAssocs.delete(key);
    try { assoc.socket.close(); } catch { }
    sendMessage(MSG_TYPE.UDP_ASSOC_CLOSE, sid, null);
  }

  function startSocksUdpAssociate(sock) {
    if (!controlAuthenticated) {
      socksReply(sock, 0x01); // tunnel not ready
      try { sock.end(); } catch { }
      return;
    }

    const sid = allocSocksSid();
    const socket = dgram.createSocket("udp4");
    const assoc = { socket, sid, clientAddr: null, sock };
    socksUdpAssocs.set(String(sid), assoc);
    let done = false;

    socket.on("message", (msg, rinfo) => {
      if (msg.length < 4) return;
      if (msg[2] !== 0x00) return; // FRAG: fragmentation is not supported
      const at = readSocksAddr(msg, 3);
      if (!at || at.more) return;
      if (!at.port) return;
      const payload = msg.subarray(at.end);
      if (!payload.length) return;
      assoc.clientAddr = rinfo;
      countTraffic(payload.length);
      sendMessage(
        MSG_TYPE.UDP_ASSOC_IN,
        sid,
        Buffer.concat([Buffer.from(`${at.host}:${at.port}`), Buffer.from([0]), payload])
      );
    });

    socket.on("error", () => {
      if (done) return;
      done = true;
      closeSocksUdpAssoc(sid);
    });

    // The relay address is advertised in the reply, so it can stay on IPv4
    // loopback even if the SOCKS listener itself is on ::1.
    const udpHost = net.isIP(SOCKS_HOST) === 4 && SOCKS_HOST !== "0.0.0.0" ? SOCKS_HOST : "127.0.0.1";
    socket.bind(0, udpHost, () => {
      if (sock.destroyed) {
        if (!done) { done = true; closeSocksUdpAssoc(sid); }
        return;
      }
      socksReplyUdp(sock, udpHost, socket.address().port);
      sendMessage(MSG_TYPE.UDP_ASSOC_OPEN, sid, null);
      console.log(`[*] SOCKS5 UDP relay on ${udpHost}:${socket.address().port}`);
    });

    const cleanup = () => {
      if (done) return;
      done = true;
      closeSocksUdpAssoc(sid);
    };
    sock.on("close", cleanup);
    sock.on("error", () => { try { sock.destroy(); } catch { } });
  }

  function startSocksConnect(sock, host, port) {
    if (!controlAuthenticated) {
      socksReply(sock, 0x01); // tunnel not ready
      try { sock.end(); } catch { }
      return;
    }

    const sid = allocSocksSid();
    const session = {
      socket: sock,
      ready: false,
      pending: [],
      port,
      host,
      writeBlocked: false,
      _drainListenerAttached: false,
      remotePaused: false,
      socks: true,
      connectTimer: null,
    };
    tcpSessions.set(String(sid), session);

    const drop = () => {
      if (session.connectTimer) { clearTimeout(session.connectTimer); session.connectTimer = null; }
      pausedLocalSockets.delete(sock);
      if (session.writeBlocked) {
        session.writeBlocked = false;
        blockedWritesCount--;
        resumeControlIfPossible();
      }
      session.pending = [];
      tcpSessions.delete(String(sid));
    };

    sock.on("data", (chunk) => {
      countTraffic(chunk.length);
      const ok = sendMessage(MSG_TYPE.TCP_DATA, sid, chunk);
      if (!ok && !pausedLocalSockets.has(sock)) {
        sock.pause();
        pausedLocalSockets.add(sock);
      }
    });

    sock.on("close", () => {
      drop();
      sendMessage(MSG_TYPE.TCP_CLOSE, sid, null);
    });

    sock.on("error", () => { try { sock.destroy(); } catch { } });

    session.connectTimer = setTimeout(() => {
      if (session.ready) return;
      console.log(`[-] SOCKS5 CONNECT ${host}:${port} timed out`);
      socksReply(sock, 0x06); // TTL expired
      try { sock.end(); } catch { }
      drop();
      sendMessage(MSG_TYPE.TCP_CLOSE, sid, null);
    }, 30000);

    sendMessage(MSG_TYPE.TCP_OPEN_OUT, sid, Buffer.from(`${host}:${port}`));
  }

  function handleSocksConnection(sock) {
    sock.setNoDelay(true);
    let buf = Buffer.alloc(0);
    let stage = "greeting";
    let finished = false;

    const finish = () => {
      finished = true;
      sock.removeListener("data", onData);
    };

    const onData = (chunk) => {
      if (finished) return;
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;

      if (stage === "greeting") {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05) { finish(); try { sock.destroy(); } catch { } return; }
        const n = buf[1];
        if (buf.length < 2 + n) return;
        const methods = buf.subarray(2, 2 + n);
        buf = buf.subarray(2 + n);
        if (!methods.includes(0x00)) {
          console.log("[-] SOCKS5 client offered no supported auth method");
          try { sock.end(Buffer.from([0x05, 0xff])); } catch { }
          return finish();
        }
        try { sock.write(Buffer.from([0x05, 0x00])); } catch { }
        stage = "request";
      }

      if (stage === "request") {
        if (buf.length < 4) return;
        if (buf[0] !== 0x05) { finish(); try { sock.destroy(); } catch { } return; }
        const cmd = buf[1];
        const at = readSocksAddr(buf, 3);
        if (!at) {
          socksReply(sock, 0x08); // address type not supported
          try { sock.end(); } catch { }
          return finish();
        }
        if (at.more) return;
        buf = buf.subarray(at.end);

        if (cmd === 0x01) {          // CONNECT
          finish();
          sock.pause();
          startSocksConnect(sock, at.host, at.port);
          return;
        }
        if (cmd === 0x03) {          // UDP ASSOCIATE
          finish();
          startSocksUdpAssociate(sock);
          return;
        }
        socksReply(sock, 0x07);      // command not supported
        try { sock.end(); } catch { }
        finish();
      }
    };

    sock.on("data", onData);
    sock.on("error", () => { try { sock.destroy(); } catch { } });
  }

  if (ENABLE_SOCKS) {
    socksServer = net.createServer(handleSocksConnection);
    socksServer.on("error", (err) => console.log(`[-] SOCKS5 server error: ${err.message}`));
    socksServer.listen(SOCKS_PORT, SOCKS_HOST, () => {
      console.log(`[+] SOCKS5 torrent proxy listening on ${SOCKS_HOST}:${SOCKS_PORT}`);
      const loopback = SOCKS_HOST === "127.0.0.1" || SOCKS_HOST === "::1" || SOCKS_HOST === "localhost";
      if (!loopback) {
        console.log(`[!] SOCKS5 has no authentication: keep ${SOCKS_HOST}:${SOCKS_PORT} on loopback or it becomes an open proxy`);
      }
    });
  }

  function closeUdpSession(key) {    const s = udpSessions.get(key);
    if (!s) return;
    udpSessions.delete(key);
    s.pending = [];
    try { s.socket.close(); } catch { }
  }

  // Evict the least-recently-used UDP session when the hard cap is reached, so
  // a flood of distinct source ports cannot grow memory without bound.
  function evictUdpSessionsIfNeeded() {
    while (udpSessions.size >= MAX_UDP_SESSIONS) {
      let oldestKey = null;
      let oldest = Infinity;
      for (const [key, s] of udpSessions) {
        if ((s.lastSeen || 0) < oldest) { oldest = s.lastSeen || 0; oldestKey = key; }
      }
      if (oldestKey === null) break;
      closeUdpSession(oldestKey);
    }
  }

  function getUdpSession(srcKey) {
    let s = udpSessions.get(srcKey);
    if (s) { s.lastSeen = Date.now(); return s; }

    evictUdpSessionsIfNeeded();

    const sock = dgram.createSocket("udp4");
    const state = { socket: sock, ready: false, pending: [], lastSeen: Date.now() };

    sock.on("error", (err) => {
      console.log(`[-] UDP session ${displayKey(srcKey)} error: ${err.message}`);
      try { sock.close(); } catch { }
    });

    sock.on("message", (msg) => {
      countTraffic(msg.length);
      const srcKeyBuf = Buffer.from(srcKey);
      const data = Buffer.concat([srcKeyBuf, Buffer.from([0]), msg]);
      if (!udpControlAuthenticated || !sendUdpTunnelMessage(MSG_TYPE.UDP_OUT, 0, data)) {
        sendMessage(MSG_TYPE.UDP_OUT, 0, data);
      }
    });

    console.log(`[*] UDP session ${displayKey(srcKey)} creating local socket to ${LOCAL_UDP_HOST}:${LOCAL_UDP_PORT}`);
    sock.connect(LOCAL_UDP_PORT, LOCAL_UDP_HOST, () => {
      state.ready = true;
      console.log(`[*] UDP session ${displayKey(srcKey)} connected to local ${LOCAL_UDP_HOST}:${LOCAL_UDP_PORT}`);
      for (const buf of state.pending) {
        sock.send(buf, (err) => {
          if (err) {
            console.log(`[-] UDP session ${displayKey(srcKey)} send error: ${err.message}`);
          } else {
            console.log(`[*] UDP session ${displayKey(srcKey)} flushed ${buf.length} bytes pending`);
          }
        });
      }
      state.pending = [];
    });

    s = state;
    udpSessions.set(srcKey, s);
    return s;
  }

  function handleServerMessage(msg) {
    if (controlAuthenticated && addons.dispatch(msg, 'tcp')) return;
    try {
      const { type, sid, data } = msg;

      if (type === MSG_TYPE.TCP_OPEN) {
        createTcpSession(sid);
        return;
      }

      if (type === MSG_TYPE.TCP_DATA) {
        handleTcpData(sid, data);
        return;
      }

      if (type === MSG_TYPE.TCP_CLOSE) {
        const s = tcpSessions.get(String(sid));
        if (s) {
          try { s.socket.destroy(); } catch { }
          s.pending = [];
          tcpSessions.delete(String(sid));
        }
        return;
      }

      // Pause/resume: the server may send them, but we handle carefully
      if (type === MSG_TYPE.TCP_PAUSE) {
        const s = tcpSessions.get(String(sid));
        if (s) s.remotePaused = true;
        if (s && s.socket && !s.socket.destroyed) {
          s.socket.pause();
          console.log(`[*] Session ${sid} paused (received from server)`);
        }
        return;
      }

      if (type === MSG_TYPE.TCP_RESUME) {
        const s = tcpSessions.get(String(sid));
        if (s) s.remotePaused = false;
        if (s && s.socket && !s.socket.destroyed && !pausedLocalSockets.has(s.socket)) {
          s.socket.resume();
          console.log(`[*] Session ${sid} resumed (received from server)`);
        }
        return;
      }

      if (type === MSG_TYPE.TCP_OPEN_OK) {
        const s = tcpSessions.get(String(sid));
        if (!s || !s.socks) return;
        if (s.connectTimer) { clearTimeout(s.connectTimer); s.connectTimer = null; }
        socksReply(s.socket, 0x00);
        s.ready = true;
        console.log(`[*] SOCKS5 CONNECT ${s.host}:${s.port}`);
        if (!s.socket.destroyed && !pausedLocalSockets.has(s.socket) && !s.remotePaused) s.socket.resume();
        return;
      }

      if (type === MSG_TYPE.TCP_OPEN_FAIL) {
        const s = tcpSessions.get(String(sid));
        if (!s || !s.socks) return;
        if (s.connectTimer) { clearTimeout(s.connectTimer); s.connectTimer = null; }
        const reason = data ? data.toString() : "";
        socksReply(s.socket, /not allowed/.test(reason) ? 0x02 : 0x05);
        try { s.socket.end(); } catch { }
        tcpSessions.delete(String(sid));
        console.log(`[-] SOCKS5 CONNECT ${s.host}:${s.port} failed (${reason || "error"})`);
        return;
      }

      if (type === MSG_TYPE.UDP_ASSOC_OUT) {
        const assoc = socksUdpAssocs.get(String(sid));
        if (!assoc || !assoc.clientAddr || !data) return;
        const nullIdx = data.indexOf(0);
        if (nullIdx <= 0) return;
        const target = parseTargetString(data.toString("utf8", 0, nullIdx));
        if (!target) return;
        const payload = data.subarray(nullIdx + 1);
        const header = socksUdpHeader(target.host, target.port);
        if (!header) return;
        countTraffic(payload.length);
        try {
          assoc.socket.send(Buffer.concat([header, payload]), assoc.clientAddr.port, assoc.clientAddr.address, () => { });
        } catch { }
        return;
      }

      if (type === MSG_TYPE.UDP_IN) {
        const nullIdx = data.indexOf(0);
        if (nullIdx === -1) return;
        const srcKey = data.slice(0, nullIdx).toString();
        const payload = data.slice(nullIdx + 1);
        countTraffic(payload.length);

        const s = getUdpSession(srcKey);
        if (s.ready) {
          s.socket.send(payload, (err) => {
            if (err) console.log(`[-] UDP send error for ${displayKey(srcKey)}: ${err.message}`);
          });
        } else {
          s.pending.push(payload);
        }
        return;
      }

      if (type === MSG_TYPE.AUTH_OK) {
        controlAuthenticated = true;
        lastHeartbeatAt = Date.now();
        startHeartbeat();
        console.log("[+] authenticated");
        return;
      }

      if (type === MSG_TYPE.AUTH_FAIL) {
        console.log("[-] auth failed");
        control.destroy();
        return;
      }

      if (type === MSG_TYPE.HEARTBEAT_PING) {
        lastHeartbeatAt = Date.now();
        sendMessage(MSG_TYPE.HEARTBEAT_PONG, 0, null);
        return;
      }

      if (type === MSG_TYPE.HEARTBEAT_PONG) {
        lastHeartbeatAt = Date.now();
        return;
      }
    } catch (e) {
      console.log("[-] bad frame:", e.message);
    }
  }

  function handleUdpTunnelMessage(packet) {
    const msg = decodeSingleMessage(packet);
    if (!msg) return;
    if (udpControlAuthenticated && addons.dispatch(msg, 'udp')) return;

    try {
      const { type, data } = msg;

      if (type === MSG_TYPE.AUTH_OK) {
        if (!udpControlAuthenticated) {
          udpControlAuthenticated = true;
          console.log("[+] UDP tunnel authenticated");
        }
        return;
      }

      if (type !== MSG_TYPE.UDP_IN || !data) return;

      const nullIdx = data.indexOf(0);
      if (nullIdx === -1) return;
      const srcKey = data.slice(0, nullIdx).toString();
      const payload = data.slice(nullIdx + 1);
      countTraffic(payload.length);

      const s = getUdpSession(srcKey);
      if (s.ready) {
        s.socket.send(payload, (err) => {
          if (err) console.log(`[-] UDP send error for ${displayKey(srcKey)}: ${err.message}`);
        });
      } else {
        s.pending.push(payload);
      }
    } catch (e) {
      console.log(`[-] bad udp tunnel frame: ${e.message}`);
    }
  }

  function connectUdpControl() {
    if (udpControl) {
      stopUdpHello();
      udpControlAuthenticated = false;
      try { udpControl.close(); } catch { }
    }

    udpControl = dgram.createSocket("udp4");
    udpControlAuthenticated = false;

    udpControl.on("message", handleUdpTunnelMessage);
    udpControl.on("error", (err) => {
      console.log(`[-] udp control socket error: ${err.message}`);
    });
    udpControl.on("close", () => {
      udpControlAuthenticated = false;
      stopUdpHello();
      if (!shuttingDown) setTimeout(connectUdpControl, 2000);
    });

    udpControl.connect(VPS_PORT, VPS_IP, () => {
      console.log("[+] UDP tunnel connected to VPS");
      startUdpHello();
    });
  }

  function connectControl() {
    if (shuttingDown) return;
    console.log("[*] connecting...");
    controlAuthenticated = false;
    stopHeartbeat();

    const gen = ++controlGen;
    let downCalled = false;
    let bound = false;
    const isCurrent = () => gen === controlGen && !shuttingDown;

    const down = () => {
      if (downCalled || !isCurrent()) return;
      downCalled = true;
      console.log("[-] control disconnected, retrying...");
      controlAuthenticated = false;
      stopHeartbeat();
      closeAllSessions();
      setTimeout(() => { if (gen === controlGen && !shuttingDown) connectControl(); }, 2000);
    };

    const bindControl = (sock) => {
      bound = true;
      control = sock;
      sock.on("drain", onControlDrain);
      sock.on("data", createBinaryParser(handleServerMessage));
      sock.on("error", (err) => console.log(`[-] control socket error: ${err.message}`));
      try { sock.setNoDelay(true); sock.setKeepAlive(true, CONTROL_KEEPALIVE_DELAY_MS); } catch { }
      sendMessage(MSG_TYPE.AUTH_HELLO, 0, Buffer.from(`TUN1 ${TOKEN}`));
    };

    const raw = net.connect({ port: VPS_PORT, host: VPS_IP, highWaterMark: BUFFER_SIZE });
    raw.on("error", (err) => { if (!bound) console.log(`[-] control socket error: ${err.message}`); });
    raw.on("close", down);

    raw.on("connect", () => {
      if (!isCurrent()) return;

      if (!ENABLE_TLS) {
        console.log("[+] connected to VPS");
        bindControl(raw);
        return;
      }

      // Announce the worker marker, then run the TLS-PSK handshake on the same
      // socket. The ClientHello rides right behind the marker.
      raw.write(TLS_MAGIC);
      const tlsSock = tls.connect({
        socket: raw,
        ciphers: TLS_CIPHERS,
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.2",
        pskCallback: () => ({ psk, identity: TLS_IDENTITY }),
        rejectUnauthorized: false,
      }, () => {
        if (!isCurrent()) return;
        console.log("[+] connected to VPS (TLS)");
        bindControl(tlsSock);
      });
      tlsSock.on("error", (err) => console.log(`[-] TLS control error: ${err.message}`));
    });
  }

  function cleanup() {
    for (const id of localIntervals) { try { clearInterval(id); } catch { } }
    localIntervals.length = 0;
    stopHeartbeat();
    stopUdpHello();
    closeAllSessions();
    try { if (socksServer) socksServer.close(); } catch { }
    try { if (control) control.destroy(); } catch { }
    try { if (udpControl) udpControl.close(); } catch { }
  }
  registerCleanup(cleanup);

  connectControl();
  connectUdpControl();
}

// If an argument is passed, use it; otherwise use "client.json" in the current directory
const CONFIG_PATH = ARGS.positional[0]
  ? path.resolve(process.cwd(), ARGS.positional[0])
  : path.join(__dirname, "client.json");

const EXAMPLE_CONFIG = {
  config: [{
    vps: { socket: "IP:PORT", token: "YOUR_TOKEN_HERE" },
    tcp: { enabled: true, socket: "127.0.0.1:7000" },
    udp: { enabled: true, socket: "127.0.0.1:7000" },
    http: { comment: "Detects HTTP to send to another socket. This can break some specific server-first games", enabled: false, socket: "127.0.0.1:8080" },
    socks: { comment: "Local SOCKS5 proxy for torrent clients (qBittorrent). Outbound traffic exits through the public server, so peers and trackers see the server IP. No authentication: keep it on 127.0.0.1", enabled: false, socket: "127.0.0.1:1080" },
    tls: { comment: "Encrypt the control channel with the server. The server must be started with --tls or TLS=1", enabled: false }
  }]
};

function parseSocket(str, context) {
  const parts = String(str).split(":");
  if (parts.length !== 2 || !parts[0]) {
    throw new Error(`[CONFIG ERROR] Invalid format in ${context}: "${str}". Expected "ip:port" (e.g. 127.0.0.1:8000)`);
  }
  const host = parts[0];
  const port = parseInt(parts[1], 10);
  if (isNaN(port) || port <= 0 || port > 65535) {
    throw new Error(`[CONFIG ERROR] Port in ${context} ("${parts[1]}") is not a valid number.`);
  }
  return { host, port };
}

function isValidSocket(str) {
  try { parseSocket(str, "x"); return true; } catch { return false; }
}

// --- Interactive first-run setup (only when stdin/stdout are a TTY) ---
async function runSetup() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = (q, def) => new Promise((resolve) => {
    rl.question(def ? `${q} [${def}]: ` : `${q}: `, (a) => resolve(a.trim()));
  });
  const askSocket = async (q, def) => {
    for (;;) {
      const answer = def ? ((await ask(q, def)) || def) : await ask(q);
      if (answer && isValidSocket(answer)) return answer;
      ui.log("[-] Invalid, expected IP:port (e.g. 127.0.0.1:8000)");
    }
  };

  ui.banner("nodejs-tcp-udp-tunnel — setup", "no config found, a few quick questions");
  console.log("Config not detected, asking for setup.");

  const vpsSocket = await askSocket("server socket (IP:port)");

  let token = "";
  while (!token) {
    token = await ask("token");
    if (!token) ui.log("[-] Token is required");
  }

  let mode = "";
  while (!["1", "2", "3"].includes(mode)) {
    mode = (await ask("mode: 1 tcp, 2 udp, 3 tcp+udp", "3")) || "3";
  }

  const tcpSocket = await askSocket("tcp socket (IP:port)");
  const udpSocket = await askSocket("udp socket (IP:port) (Enter for same as TCP)", tcpSocket);

  let httpAnswer = "pending";
  while (!["", "1", "2"].includes(httpAnswer)) {
    httpAnswer = await ask("add http redirection to another socket? 1 no, 2 yes (Enter for no)", "1");
  }
  let httpSocket = "127.0.0.1:8080";
  if (httpAnswer === "2") httpSocket = await askSocket("http socket (IP:port)", "127.0.0.1:8080");

  let socksAnswer = "pending";
  while (!["", "1", "2"].includes(socksAnswer)) {
    socksAnswer = await ask("enable the local SOCKS5 torrent proxy (qBittorrent)? 1 no, 2 yes (Enter for no)", "1");
  }
  let socksSocket = "127.0.0.1:1080";
  if (socksAnswer === "2") socksSocket = await askSocket("socks socket (IP:port)", "127.0.0.1:1080");

  let tlsAnswer = "pending";
  while (!["", "1", "2"].includes(tlsAnswer)) {
    tlsAnswer = await ask("encrypt the control channel with TLS? 1 no, 2 yes (Enter for no)", "1");
  }

  rl.close();

  const config = {
    config: [{
      vps: { socket: vpsSocket, token },
      tcp: { enabled: mode === "1" || mode === "3", socket: tcpSocket },
      udp: { enabled: mode === "2" || mode === "3", socket: udpSocket },
      http: { comment: EXAMPLE_CONFIG.config[0].http.comment, enabled: httpAnswer === "2", socket: httpSocket },
      socks: { comment: EXAMPLE_CONFIG.config[0].socks.comment, enabled: socksAnswer === "2", socket: socksSocket },
      tls: { comment: EXAMPLE_CONFIG.config[0].tls.comment, enabled: tlsAnswer === "2" }
    }]
  };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 4));
  console.log(`[+] Config saved to ${CONFIG_PATH}`);
}

// --- MAIN / CONFIGURATION LOADING ---
async function main() {
  if (ARGS.help) { printHelp(); process.exit(0); }
  if (ARGS.version) { originalLog.call(console, VERSION); process.exit(0); }

  if (!fs.existsSync(CONFIG_PATH)) {
    if (process.stdin.isTTY) {
      await runSetup();
    } else {
      fs.writeFileSync(CONFIG_PATH, JSON.stringify(EXAMPLE_CONFIG, null, 4));
      console.log("Generated client.json. Configure it and restart.");
      process.exit(0);
    }
  }

  const { config } = JSON.parse(fs.readFileSync(CONFIG_PATH));
  const TLS_FROM_ENV = ARGS.tls || /^(1|true|yes|on)$/i.test(process.env.TLS || process.env.TLS_ENABLED || "");
  ui.banner(`nodejs-tcp-udp-tunnel v${VERSION}`, "worker client");
  console.log(NO_LOG ? "[*] Logging disabled" : `[*] Logging to ${LOG_DIR}`);
  console.log(ipMode === "show"
    ? "[*] IP display: showip (full addresses in logs)"
    : "[*] IP display: hideip (last 2 octets masked in logs)");
  if (ARGS.showIp || ARGS.hideIp) saveIpMode(); // persist an explicit CLI choice

  config.forEach(c => {
    const vpsData = parseSocket(c.vps.socket, "VPS SOCKET");
    const tcpData = parseSocket(c.tcp.socket, "TCP SOCKET");
    const udpData = parseSocket(c.udp.socket, "UDP SOCKET");
    const httpData = parseSocket(c.http.socket, "HTTP SOCKET");
    const enableSocks = !!(c.socks && c.socks.enabled);
    const socksData = parseSocket((c.socks && c.socks.socket) || "127.0.0.1:1080", "SOCKS SOCKET");
    const enableTls = TLS_FROM_ENV || !!(c.tls && c.tls.enabled);

    console.log(`[*] Configuring instance: ${c.vps.socket}`);
    console.log(`[*] TCP: ${c.tcp.enabled ? "on" : "off"} ${c.tcp.socket}`);
    console.log(`[*] UDP: ${c.udp.enabled ? "on" : "off"} ${c.udp.socket}`);
    console.log(`[*] HTTP: ${c.http.enabled ? "on" : "off"} ${c.http.socket}`);
    console.log(`[*] SOCKS5: ${enableSocks ? "on" : "off"} ${socksData.host}:${socksData.port}`);
    console.log(`[*] TLS: ${enableTls ? "on" : "off"}`);

    StartTunnel(c.vps.socket, c.vps.token, vpsData.host, vpsData.port, tcpData.host, tcpData.port, udpData.host, udpData.port, c.http.enabled, httpData.host, httpData.port, enableTls, enableSocks, socksData.host, socksData.port)
  });

  // Stopping is handled exclusively by the signal handlers above (SIGINT,
  // SIGTERM...). Nothing here reacts to stdin commands or EOF: some hosts
  // deliver an immediate stdin EOF at boot, which used to stop the process by
  // itself. stdin is only used for the live "showip"/"hideip" toggles.
  if (process.stdin && !process.stdin.destroyed) {
    process.stdin.on("data", (d) => {
      const line = d.toString().trim().toLowerCase();
      if (line === "showip") setIpMode("show");
      else if (line === "hideip") setIpMode("hide");
    });
    try { process.stdin.resume(); } catch { }
  }
}

main().catch((err) => {
  console.log(`[-] ${err.message}`);
  process.exit(1);
});

#!/usr/bin/env node
// server-lite.js — minimal, CPU-optimized server (v1.7.0-compatible protocol).
//
// Only the essentials: token auth + TCP tunnel + UDP tunnel. Everything else is
// gone: no addons, no SOCKS/torrent proxy, no IP blacklist, no per-IP rate
// limits, no bandwidth-heavy UI, no file logging, no IP masking, no stdin
// commands. A minimal one-line status (worker TCP/UDP state, sessions, traffic
// rates) is printed every 30s. What remains is the wire protocol the standard client
// speaks, with a hot path tuned for throughput:
//
//   - Zero-copy fast path in the frame parser: a chunk that is exactly one
//     complete frame is dispatched as a view, with no staging-buffer copy.
//   - No per-chunk accounting (no Date.now(), no counters) on data frames.
//   - Worker writes are corked header+payload so the OS sees a single writev.
//
// TLS-PSK on the worker control channel stays enabled by default (its cost is
// one handshake per control connection, not per data frame) so it works with
// the unmodified client. Disable with --notls or NOTLS=1.
//
// Usage: node server-lite.js [port] [--notls] [--bind <ip>]

const net = require("net");
const tls = require("tls");
const dgram = require("dgram");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const VERSION = "1.7.1";
const _tty = process.stdout.isTTY === true;

// TLS-PSK (no certificates) for the worker control channel. Same parameters as
// the standard server: identity "TUN1", magic "TUNS", key = SHA-256(token).
const TLS_MAGIC = Buffer.from("TUNS");
const TLS_IDENTITY = "TUN1";
const TLS_CIPHERS = "PSK-AES256-GCM-SHA384:PSK-AES128-GCM-SHA256:PSK-CHACHA20-POLY1305";

const MSG_TYPE = {
  TCP_OPEN: 0x01,
  TCP_DATA: 0x02,
  TCP_CLOSE: 0x03,
  UDP_IN: 0x04,
  UDP_OUT: 0x05,
  AUTH_HELLO: 0x10,
  AUTH_OK: 0x11,
  HEARTBEAT_PING: 0x20,
  HEARTBEAT_PONG: 0x21,
  TCP_PAUSE: 0x30,
  TCP_RESUME: 0x31,
};

// --- CLI ---
function parseArgs(argv) {
  const opts = { positional: [], tls: true, bind: null, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--notls" || a === "--no-tls") opts.tls = false;
    else if (a === "--tls") opts.tls = true;
    else if (a === "--bind") opts.bind = argv[++i] || null;
    else if (a.startsWith("--bind=")) opts.bind = a.slice("--bind=".length);
    else if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--version" || a === "-v") opts.version = true;
    else opts.positional.push(a);
  }
  return opts;
}
const ARGS = parseArgs(process.argv.slice(2));

if (ARGS.help) {
  console.log(`nodejs-tcp-udp-tunnel server-lite v${VERSION}

Minimal server: token auth + TCP tunnel + UDP tunnel, nothing else.
Same protocol as the standard server; use it with the unmodified client.

Usage: node server-lite.js [port] [options]

Options:
  --notls              Disable TLS-PSK on the worker control connection
  --bind <ip>          Address to listen on (default 0.0.0.0)
  -h, --help           Show help and exit
  -v, --version        Show version and exit

Environment: SERVER_PORT/PORT, BIND_HOST, NOTLS=1, MAX_CONNECTIONS,
MAX_UDP_CLIENTS, MAX_PER_SESSION_QUEUE, CLIENT_SOCKET_HIGH_WATERMARK.`);
  process.exit(0);
}
if (ARGS.version) { console.log(VERSION); process.exit(0); }

function getPort() {
  const fromArgs = parseInt(ARGS.positional.find((a) => /^\d+$/.test(a)), 10);
  if (Number.isInteger(fromArgs) && fromArgs > 0 && fromArgs <= 65535) return fromArgs;
  const env = parseInt(process.env.SERVER_PORT || process.env.PORT, 10);
  if (Number.isInteger(env) && env > 0 && env <= 65535) return env;
  return null;
}

function getToken() {
  const tokenPath = path.join(__dirname, "token");
  if (fs.existsSync(tokenPath)) {
    const token = fs.readFileSync(tokenPath, "utf8").trim();
    if (token.length > 0) { console.log(`[*] Token loaded from ${tokenPath}`); return token; }
  }
  const newToken = crypto.randomBytes(64).toString("hex");
  fs.writeFileSync(tokenPath, newToken, { mode: 0o600 });
  console.log(`[*] New token generated and saved to ${tokenPath}`);
  return newToken;
}

const safeEqual = (a, b) => {
  const ab = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
};

async function main() {
  const PORT = getPort();
  if (!PORT) { console.log("Usage: node server-lite.js [port]"); process.exit(1); }
  const TOKEN = getToken();
  const TLS_ENABLED = ARGS.tls && !/^(1|true|yes|on)$/i.test(process.env.NOTLS || process.env.NO_TLS || "");
  const BIND_HOST = ARGS.bind || process.env.BIND_HOST || "0.0.0.0";

  const STAGING = 256 * 1024;                    // parser staging buffer
  const MAX_MSG = 1024 * 1024;                   // max frame size
  const MAX_AUTH_DATA = 4096;
  const WORKER_HANDSHAKE_TIMEOUT_MS = 250;
  const AUTH_TIMEOUT_MS = parseInt(process.env.AUTH_TIMEOUT_MS || "2000", 10);
  const MAX_CONNECTIONS = parseInt(process.env.MAX_CONNECTIONS || "4096", 10);
  const MAX_UDP_CLIENTS = parseInt(process.env.MAX_UDP_CLIENTS || "10000", 10);
  const HWM = parseInt(process.env.CLIENT_SOCKET_HIGH_WATERMARK || String(256 * 1024), 10);
  const MAX_PER_SESSION_QUEUE = parseInt(process.env.MAX_PER_SESSION_QUEUE || String(4 * 1024 * 1024), 10);
  const GLOBAL_QUEUE_BUDGET = parseInt(process.env.GLOBAL_QUEUE_BUDGET || String(64 * 1024 * 1024), 10);
  const CONTROL_KEEPALIVE_DELAY_MS = 30_000;
  const WORKER_HEARTBEAT_TIMEOUT_MS = 45_000;
  const WORKER_UDP_TIMEOUT_MS = 45_000;
  const UDP_CLIENT_TIMEOUT_MS = 60 * 1000;
  const TCP_AUTH_PAYLOAD = `TUN1 ${TOKEN}`;
  const UDP_AUTH_PAYLOAD = `TUN1UDP ${TOKEN}`;

  console.log(TLS_ENABLED
    ? "[*] Control TLS: ENABLED (TLS-PSK 1.2, key derived from the token)"
    : "[*] Control TLS: disabled (--notls)");
  console.log(`[*] lite mode: no addons, no blacklist, no rate limits (status line every 30s)`);

  let worker = null;
  let workerConnected = false;
  let workerUdpEndpoint = null;

  const tcpSessions = new Map();   // sid(string) -> session
  const udpClients = new Map();    // "ip:port" -> { address, port, lastSeen }
  let nextSid = 1;
  let totalQueuedBytes = 0;

  // --- Tiny status UI: O(1) per frame (one integer increment each), sampled
  // and rendered only once per status tick, never inside the hot path. ---
  const good = (s) => (_tty ? `\x1b[32m${s}\x1b[39m` : s);
  const bad = (s) => (_tty ? `\x1b[31m${s}\x1b[39m` : s);
  let totalConnections = 0;
  let trafficIn = { packets: 0, bytes: 0 };   // clients -> worker
  let trafficOut = { packets: 0, bytes: 0 };  // worker -> clients
  const countIn = (n) => { trafficIn.packets++; trafficIn.bytes += n; };
  const countOut = (n) => { trafficOut.packets++; trafficOut.bytes += n; };
  const fmtRate = (bps) => {
    if (bps >= 1024 * 1024) return (bps / (1024 * 1024)).toFixed(1) + "MB/s";
    if (bps >= 1024) return (bps / 1024).toFixed(1) + "kB/s";
    return Math.round(bps) + "B/s";
  };
  const fmtCount = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n));

  const udpServer = dgram.createSocket("udp4");

  function encodeMessage(type, sid, data) {
    const dataLen = data ? data.length : 0;
    const buf = Buffer.allocUnsafe(13 + dataLen);
    buf.writeUInt32BE(13 + dataLen, 0);
    buf.writeUInt8(type, 4);
    buf.writeUInt32BE(sid, 5);
    buf.writeUInt32BE(dataLen, 9);
    if (dataLen > 0) data.copy(buf, 13);
    return buf;
  }

  // Header + payload are queued as two buffers under one cork: the OS writes
  // them together (single writev), no payload copy needed.
  function sendToWorker(type, sid, data) {
    if (!workerConnected || !worker || worker.destroyed) return false;
    const dataLen = data ? data.length : 0;
    const header = Buffer.allocUnsafe(13);
    header.writeUInt32BE(13 + dataLen, 0);
    header.writeUInt8(type, 4);
    header.writeUInt32BE(sid, 5);
    header.writeUInt32BE(dataLen, 9);
    if (dataLen === 0) return worker.write(header);
    worker.cork();
    const ok = worker.write(header) && worker.write(data);
    worker.uncork();
    return ok;
  }

  // --- Worker frame parser ---
  // Fast path: a chunk that is exactly one complete frame is dispatched as a
  // zero-copy view into the caller's buffer (we never write back into it).
  // Slow path: stage into a reusable buffer and copy each payload out.
  function createParser(onMessage) {
    let staging = Buffer.allocUnsafe(STAGING);
    let offset = 0;

    const dispatch = (type, sid, data) => {
      try { onMessage(type, sid, data); } catch { }
    };

    return (chunk) => {
      if (offset === 0 && chunk.length >= 13 && chunk.length <= MAX_MSG) {
        const total = chunk.readUInt32BE(0);
        if (total === chunk.length) {
          const dataLen = chunk.readUInt32BE(9);
          if (total >= 13 && total === 13 + dataLen) {
            dispatch(chunk[4], chunk.readUInt32BE(5), dataLen > 0 ? chunk.subarray(13) : null);
            return;
          }
        }
      }

      if (offset + chunk.length > staging.length) {
        let size = Math.min(MAX_MSG + 13, Math.max(staging.length * 2, offset + chunk.length));
        if (size < offset + chunk.length) size = offset + chunk.length;
        const next = Buffer.allocUnsafe(size);
        staging.copy(next, 0, 0, offset);
        staging = next;
      }
      chunk.copy(staging, offset);
      offset += chunk.length;

      let pos = 0;
      while (pos + 13 <= offset) {
        const total = staging.readUInt32BE(pos);
        if (total < 13 || total > MAX_MSG || pos + total > offset) break;
        const dataLen = staging.readUInt32BE(pos + 9);
        if (total !== 13 + dataLen) { pos++; continue; } // desync: skip a byte
        const data = dataLen > 0 ? Buffer.from(staging.subarray(pos + 13, pos + 13 + dataLen)) : null;
        dispatch(staging[pos + 4], staging.readUInt32BE(pos + 5), data);
        pos += total;
      }
      if (pos > 0) {
        if (pos < offset) staging.copy(staging, 0, pos, offset);
        offset -= pos;
        if (offset === 0 && staging.length > STAGING) staging = Buffer.allocUnsafe(STAGING);
      }
    };
  }

  // --- Worker control connection ---
  function handleWorkerConnection(sock, firstChunk) {
    let authenticated = false;
    const authTimer = setTimeout(() => {
      if (!authenticated) sock.destroy();
    }, AUTH_TIMEOUT_MS);
    sock.once("close", () => clearTimeout(authTimer));
    sock.once("error", () => clearTimeout(authTimer));

    const parse = createParser((type, sid, data) => {
      if (!authenticated) {
        if (type !== MSG_TYPE.AUTH_HELLO || !data || !safeEqual(data.toString("utf8", 0, data.length), TCP_AUTH_PAYLOAD)) {
          sock.destroy();
          return;
        }
        authenticated = true;
        clearTimeout(authTimer);
        if (workerConnected) { sock.destroy(); return; } // single worker
        console.log(`[+] Worker TCP connected${_tty ? " " + good("YES") : ""}`);
        worker = sock;
        worker.setNoDelay(true);
        worker.setKeepAlive(true, CONTROL_KEEPALIVE_DELAY_MS);
        worker.lastHeartbeatAt = Date.now();
        workerConnected = true;
        worker.write(encodeMessage(MSG_TYPE.AUTH_OK, 0, null));

        worker.on("drain", () => {
          for (const session of tcpSessions.values()) {
            if (!session.workerBlocked) continue;
            session.workerBlocked = false;
            if (session.socket && !session.socket.destroyed && session.socket.isPaused()) session.socket.resume();
          }
        });

        // Re-attach sessions that were waiting for a worker.
        for (const [sid, session] of tcpSessions) {
          const n = Number(sid);
          sendToWorker(MSG_TYPE.TCP_OPEN, n, null);
          if (session.early) {
            for (const chunk of session.early) sendToWorker(MSG_TYPE.TCP_DATA, n, chunk);
            session.early = null;
          }
          if (session.paused) sendToWorker(MSG_TYPE.TCP_PAUSE, n, null);
          if (session.socket && !session.socket.destroyed) session.socket.resume();
        }

        sock.on("close", () => {
          if (worker === sock) {
            worker = null;
            workerConnected = false;
            console.log(`[-] Worker TCP disconnected${_tty ? " " + bad("NO") : ""}`);
            for (const session of tcpSessions.values()) {
              session.workerBlocked = false;
              if (session.socket && !session.socket.destroyed) session.socket.pause();
            }
          }
          workerUdpEndpoint = null;
        });
        sock.on("error", () => { });
        return;
      }

      if (type === MSG_TYPE.HEARTBEAT_PING) {
        worker.lastHeartbeatAt = Date.now();
        worker.write(encodeMessage(MSG_TYPE.HEARTBEAT_PONG, 0, null));
        return;
      }
      if (type === MSG_TYPE.HEARTBEAT_PONG) { worker.lastHeartbeatAt = Date.now(); return; }

      if (type === MSG_TYPE.TCP_DATA) {
        const session = tcpSessions.get(String(sid));
        const sockClient = session && session.socket;
        if (!sockClient || sockClient.destroyed) return;
        countOut(data ? data.length : 0);

        if (session.paused) {
          session.queue.push(data);
          session.queueSize += data.length;
          totalQueuedBytes += data.length;
          if (session.queueSize > MAX_PER_SESSION_QUEUE || totalQueuedBytes > GLOBAL_QUEUE_BUDGET) {
            totalQueuedBytes -= session.queueSize;
            session.queue = [];
            session.queueSize = 0;
            sockClient.destroy();
            tcpSessions.delete(String(sid));
            sendToWorker(MSG_TYPE.TCP_CLOSE, sid, null);
          }
          return;
        }
        if (!sockClient.write(data)) {
          session.paused = true;
          sendToWorker(MSG_TYPE.TCP_PAUSE, sid, null);
        }
        return;
      }

      if (type === MSG_TYPE.TCP_CLOSE) {
        const session = tcpSessions.get(String(sid));
        if (session) {
          if (session.socket && !session.socket.destroyed) {
            session.socket.removeListener("drain", session.onDrain);
            session.socket.destroy();
          }
          totalQueuedBytes -= session.queueSize;
          session.queue = [];
          session.queueSize = 0;
          session.paused = false;
          session.workerBlocked = false;
        }
        tcpSessions.delete(String(sid));
        return;
      }

      if (type === MSG_TYPE.UDP_OUT) {
        if (!data) return;
        const nullIdx = data.indexOf(0);
        if (nullIdx === -1) return;
        const entry = udpClients.get(data.toString("utf8", 0, nullIdx));
        if (!entry) return;
        entry.lastSeen = Date.now();
        countOut(data.length - nullIdx - 1);
        udpServer.send(data.subarray(nullIdx + 1), entry.port, entry.address, () => { });
        return;
      }
    });

    if (firstChunk && firstChunk.length) parse(firstChunk);
    sock.on("data", parse);
  }

  function isWorkerHandshakeChunk(chunk) {
    if (chunk.length < 13) return false;
    const msgLen = chunk.readUInt32BE(0);
    if (msgLen < 13 || msgLen > MAX_AUTH_DATA || chunk[4] !== MSG_TYPE.AUTH_HELLO) return false;
    const dataLen = chunk.readUInt32BE(9);
    if (dataLen > MAX_AUTH_DATA) return false;
    if (chunk.length < 13 + dataLen) return true; // partial: keep reading
    if (dataLen < TCP_AUTH_PAYLOAD.length) return false;
    return safeEqual(chunk.toString("utf8", 13, 13 + TCP_AUTH_PAYLOAD.length), TCP_AUTH_PAYLOAD);
  }

  // --- Public TCP client (the tunneled service's visitors) ---
  function handlePublicTcp(sock, firstChunk) {
    sock.setNoDelay(true);
    sock.setKeepAlive(true, CONTROL_KEEPALIVE_DELAY_MS);

    if (tcpSessions.size >= MAX_CONNECTIONS) { sock.destroy(); return; }

    totalConnections++;
    const sid = nextSid++;
    const key = String(sid);
    const session = { socket: sock, queue: [], queueSize: 0, paused: false, workerBlocked: false, early: null };
    tcpSessions.set(key, session);

    session.onDrain = () => {
      if (!session.paused || sock.destroyed) return;
      while (session.queue.length > 0) {
        const chunk = session.queue.shift();
        session.queueSize -= chunk.length;
        totalQueuedBytes -= chunk.length;
        if (!sock.write(chunk)) return;
      }
      session.paused = false;
      sendToWorker(MSG_TYPE.TCP_RESUME, sid, null);
    };
    sock.on("drain", session.onDrain);

    const teardown = () => {
      sock.removeListener("drain", session.onDrain);
      totalQueuedBytes -= session.queueSize;
      session.queue = [];
      session.queueSize = 0;
      tcpSessions.delete(key);
      if (workerConnected) sendToWorker(MSG_TYPE.TCP_CLOSE, sid, null);
    };

    if (!workerConnected) {
      // Hold the connection (and its first bytes) until a worker shows up.
      sock.pause();
      session.early = firstChunk && firstChunk.length ? [firstChunk] : null;
      return;
    }
    sendToWorker(MSG_TYPE.TCP_OPEN, sid, null);
    if (firstChunk && firstChunk.length) sendToWorker(MSG_TYPE.TCP_DATA, sid, firstChunk);

    sock.on("data", (chunk) => {
      if (workerConnected) {
        countIn(chunk.length);
        // If the worker cannot keep up, stop reading from this client.
        if (!sendToWorker(MSG_TYPE.TCP_DATA, sid, chunk) && !sock.isPaused()) {
          session.workerBlocked = true;
          sock.pause();
        }
      } else if (!sock.isPaused()) {
        sock.pause();
      }
    });
    sock.on("close", teardown);
    sock.on("error", teardown);
  }

  // --- UDP ---
  function handleClientUdpPacket(msg, rinfo) {
    countIn(msg.length);
    const srcKey = rinfo.address + ":" + rinfo.port;
    let entry = udpClients.get(srcKey);
    if (!entry) {
      if (udpClients.size >= MAX_UDP_CLIENTS) return;
      entry = { address: rinfo.address, port: rinfo.port, lastSeen: Date.now() };
      udpClients.set(srcKey, entry);
    } else {
      entry.lastSeen = Date.now();
    }

    if (!workerConnected) return;

    if (workerUdpEndpoint) {
      const keyLen = srcKey.length;
      const buf = Buffer.allocUnsafe(13 + keyLen + 1 + msg.length);
      buf.writeUInt32BE(13 + keyLen + 1 + msg.length, 0);
      buf.writeUInt8(MSG_TYPE.UDP_IN, 4);
      buf.writeUInt32BE(0, 5);
      buf.writeUInt32BE(keyLen + 1 + msg.length, 9);
      buf.write(srcKey, 13, keyLen, "utf8");
      buf[13 + keyLen] = 0;
      msg.copy(buf, 13 + keyLen + 1);
      udpServer.send(buf, workerUdpEndpoint.port, workerUdpEndpoint.address, () => { });
    } else if (worker && !worker.destroyed) {
      worker.write(encodeMessage(MSG_TYPE.UDP_IN, 0, Buffer.concat([Buffer.from(srcKey), Buffer.from([0]), msg])));
    }
  }

  function handleWorkerUdpMessage(msg, rinfo) {
    if (msg.length < 13) return;
    const totalLen = msg.readUInt32BE(0);
    if (totalLen !== msg.length) return;
    if (msg[4] !== MSG_TYPE.UDP_OUT) return;
    const dataLen = msg.readUInt32BE(9);
    if (13 + dataLen !== totalLen) return;

    const nullIdx = msg.indexOf(0, 13);
    if (nullIdx === -1) return;
    const entry = udpClients.get(msg.toString("utf8", 13, nullIdx));
    if (!entry) return;
    entry.lastSeen = Date.now();
    countOut(13 + dataLen - (nullIdx + 1));
    udpServer.send(msg.subarray(nullIdx + 1, 13 + dataLen), entry.port, entry.address, () => { });
  }

  udpServer.on("message", (msg, rinfo) => {
    // Worker auth ("TUN1UDP <token>").
    if (msg.length >= 13 && msg[4] === MSG_TYPE.AUTH_HELLO) {
      const totalLen = msg.readUInt32BE(0);
      const dataLen = msg.readUInt32BE(9);
      if (totalLen === msg.length && 13 + dataLen === totalLen && totalLen <= MAX_AUTH_DATA &&
        msg.length >= 13 + UDP_AUTH_PAYLOAD.length &&
        safeEqual(msg.toString("utf8", 13, 13 + UDP_AUTH_PAYLOAD.length), UDP_AUTH_PAYLOAD)) {
        const firstOrNewIp = !workerUdpEndpoint || workerUdpEndpoint.address !== rinfo.address;
        workerUdpEndpoint = { address: rinfo.address, port: rinfo.port, lastSeen: Date.now() };
        if (firstOrNewIp) console.log(`[+] Worker UDP endpoint registered (${rinfo.address}:${rinfo.port})`);
        udpServer.send(encodeMessage(MSG_TYPE.AUTH_OK, 0, null), rinfo.port, rinfo.address, () => { });
        return;
      }
    }

    if (workerUdpEndpoint && rinfo.address === workerUdpEndpoint.address && rinfo.port === workerUdpEndpoint.port) {
      workerUdpEndpoint.lastSeen = Date.now();
      handleWorkerUdpMessage(msg, rinfo);
      return;
    }

    if (workerConnected) handleClientUdpPacket(msg, rinfo);
  });
  udpServer.on("error", () => { });

  // --- TLS-PSK control server ---
  let tlsServer = null;
  if (TLS_ENABLED) {
    const psk = crypto.createHash("sha256").update(TOKEN).digest();
    tlsServer = tls.createServer({
      ciphers: TLS_CIPHERS,
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.2",
      pskCallback: (socket, identity) => (identity === TLS_IDENTITY ? { psk, identity } : null),
    }, (tlsSock) => handleWorkerConnection(tlsSock, null));
    tlsServer.on("error", () => { });
  }

  // --- Listeners ---
  const tcpServer = net.createServer({ highWaterMark: HWM, pauseOnConnect: false }, (sock) => {
    sock.setNoDelay(true);

    let classified = false;
    const handshakeTimer = setTimeout(() => {
      if (classified) return;
      classified = true;
      handlePublicTcp(sock, null);
    }, WORKER_HANDSHAKE_TIMEOUT_MS);
    sock.on("error", () => { if (!classified) { classified = true; clearTimeout(handshakeTimer); } });
    sock.on("close", () => { if (!classified) { classified = true; clearTimeout(handshakeTimer); } });

    sock.once("data", (firstChunk) => {
      if (classified) return;
      clearTimeout(handshakeTimer);
      classified = true;

      if (TLS_ENABLED) {
        if (firstChunk.length >= TLS_MAGIC.length && firstChunk.subarray(0, TLS_MAGIC.length).equals(TLS_MAGIC)) {
          sock.pause();
          const rest = firstChunk.subarray(TLS_MAGIC.length);
          if (rest.length) sock.unshift(rest);
          tlsServer.emit("connection", sock);
          return;
        }
        // Plaintext worker handshake while TLS is required: downgrade attempt.
        if (isWorkerHandshakeChunk(firstChunk)) { sock.destroy(); return; }
        handlePublicTcp(sock, firstChunk);
        return;
      }

      if (isWorkerHandshakeChunk(firstChunk)) handleWorkerConnection(sock, firstChunk);
      else handlePublicTcp(sock, firstChunk);
    });
  });
  tcpServer.maxConnections = MAX_CONNECTIONS;

  // Timers of one tick each (10s), trivial CPU cost:
  //   - stale worker heartbeat / UDP endpoint watchdog
  //   - stale UDP client sweep
  //   - one status line every 3rd tick (30s): worker TCP/UDP state, session
  //     counts and traffic rates sampled from the O(1) counters.
  let tick = 0;
  let lastInBytes = 0, lastOutBytes = 0;
  setInterval(() => {
    if (worker && !worker.destroyed && Date.now() - (worker.lastHeartbeatAt || 0) > WORKER_HEARTBEAT_TIMEOUT_MS) {
      console.log("[-] worker heartbeat timed out, closing stale control socket");
      worker.destroy();
    }
    if (workerUdpEndpoint && Date.now() - workerUdpEndpoint.lastSeen > WORKER_UDP_TIMEOUT_MS) {
      console.log("[-] Worker UDP endpoint timed out");
      workerUdpEndpoint = null;
    }
    const now = Date.now();
    for (const [key, client] of udpClients) {
      if (now - client.lastSeen > UDP_CLIENT_TIMEOUT_MS) udpClients.delete(key);
    }

    if (++tick % 3 === 0) {
      const inBps = (trafficIn.bytes - lastInBytes) / 30;
      const outBps = (trafficOut.bytes - lastOutBytes) / 30;
      lastInBytes = trafficIn.bytes;
      lastOutBytes = trafficOut.bytes;
      const tcp = workerConnected ? good("YES") : bad("NO");
      const udp = workerUdpEndpoint ? good("YES") : bad("NO");
      console.log(`[status] Worker TCP=${tcp} UDP=${udp} | tcpSessions=${tcpSessions.size} udpClients=${udpClients.size} | conns=${fmtCount(totalConnections)} pkt=${fmtCount(trafficIn.packets + trafficOut.packets)} | down=${fmtRate(outBps)} up=${fmtRate(inBps)}`);
    }
  }, 10_000).unref();

  // --- Shutdown ---
  function shutdown(reason, code) {
    console.log(`[*] Shutting down (${reason})...`);
    try { tcpServer.close(); } catch { }
    try { udpServer.close(); } catch { }
    if (tlsServer) { try { tlsServer.close(); } catch { } }
    for (const session of tcpSessions.values()) { try { if (session.socket) session.socket.destroy(); } catch { } }
    tcpSessions.clear();
    udpClients.clear();
    if (worker) { try { worker.destroy(); } catch { } }
    process.exit(code || 0);
  }
  process.on("SIGINT", () => shutdown("SIGINT", 0));
  process.on("SIGTERM", () => shutdown("SIGTERM", 0));
  process.on("uncaughtException", (err) => { console.log(`[-] uncaughtException: ${err && err.message}`); shutdown("uncaughtException", 1); });
  process.on("unhandledRejection", () => { });

  tcpServer.listen(PORT, BIND_HOST, () => console.log(`[*] TCP listening on ${BIND_HOST}:${PORT}`));
  udpServer.bind(PORT, BIND_HOST, () => console.log(`[*] UDP listening on ${BIND_HOST}:${PORT} - ready`));
}

main().catch((err) => { console.log(`[-] ${err && err.message}`); process.exit(1); });

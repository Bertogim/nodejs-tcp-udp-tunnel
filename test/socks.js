const { spawn } = require('child_process');
const net = require('net');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO = process.argv[2] || path.join(__dirname, '..');
const ASSERT = process.env.ASSERT === '1';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function freeUdpPort() {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    s.on('error', reject);
    s.bind(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

function startEcho(tcpPort, udpPort) {
  const tcp = net.createServer((sock) => {
    sock.on('error', () => {});
    sock.on('data', (d) => sock.write(d));
  });
  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg, rinfo) => udp.send(msg, rinfo.port, rinfo.address));
  return new Promise((resolve, reject) => {
    tcp.on('error', reject);
    udp.on('error', reject);
    tcp.listen(tcpPort, '127.0.0.1', () => udp.bind(udpPort, '127.0.0.1', () => resolve({ tcp, udp })));
  });
}

function waitForOutput(child, pattern, timeoutMs, tag) {
  return new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error(`timeout waiting for ${pattern} in ${tag}`)), timeoutMs);
    const onData = (d) => {
      buf += d.toString();
      if (pattern.test(buf)) { clearTimeout(timer); child.stdout.off('data', onData); resolve(); }
    };
    child.stdout.on('data', onData);
    child.on('exit', (code) => {
      if (code !== null && code !== 0) { clearTimeout(timer); reject(new Error(`${tag} exited early with code ${code}`)); }
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Minimal SOCKS5 client used by the assertions.
function socksRequest(socksPort, req) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(socksPort, '127.0.0.1');
    sock.setNoDelay(true);
    let buf = Buffer.alloc(0);
    let stage = 0;
    const fail = (e) => { try { sock.destroy(); } catch {} reject(e); };
    sock.on('error', reject);
    sock.on('connect', () => sock.write(Buffer.from([0x05, 0x01, 0x00])));
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0) {
        if (buf.length < 2) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return fail(new Error('SOCKS method rejected'));
        buf = buf.subarray(2);
        stage = 1;
        sock.write(req);
      }
      if (stage === 1) {
        if (buf.length < 10) return;
        if (buf[0] !== 0x05) return fail(new Error('bad SOCKS reply version'));
        const rep = buf[1];
        const relayPort = buf.readUInt16BE(8);
        sock.removeListener('data', onData);
        resolve({ sock, rep, relayPort });
      }
    };
    sock.on('data', onData);
  });
}

function connectRequest(host, port) {
  const name = Buffer.from(host);
  const b = Buffer.alloc(4 + 1 + name.length + 2);
  b[0] = 0x05; b[1] = 0x01; b[2] = 0x00; b[3] = 0x03;
  b[4] = name.length;
  name.copy(b, 5);
  b.writeUInt16BE(port, 5 + name.length);
  return b;
}

// UDP ASSOCIATE with ATYP 1 and 0.0.0.0:0 (the relay address comes in the reply).
function udpAssociate(socksPort) {
  const b = Buffer.from([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
  return socksRequest(socksPort, b);
}

function udpRequest(host, port, payload) {
  let head;
  if (net.isIP(host) === 4) {
    const octets = host.split('.').map(Number);
    head = Buffer.alloc(10);
    head[3] = 0x01;
    head[4] = octets[0]; head[5] = octets[1]; head[6] = octets[2]; head[7] = octets[3];
    head.writeUInt16BE(port, 8);
  } else {
    // ATYP 3 (domain name): lets the test check that the server resolves and
    // policy-checks hostnames instead of trusting the name.
    const name = Buffer.from(host);
    head = Buffer.alloc(5 + name.length + 2);
    head[3] = 0x03;
    head[4] = name.length;
    name.copy(head, 5);
    head.writeUInt16BE(port, 5 + name.length);
  }
  return Buffer.concat([head, payload]);
}

async function startStack(originTcp, originUdp, allowPrivate) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tunnel-socks-'));
  fs.copyFileSync(path.join(REPO, 'server.js'), path.join(tmp, 'server.js'));
  fs.copyFileSync(path.join(REPO, 'client.js'), path.join(tmp, 'client.js'));
  const token = 'tok_' + 'd'.repeat(60);
  fs.writeFileSync(path.join(tmp, 'token'), token, { mode: 0o600 });

  const serverPort = await freePort();
  const socksPort = await freePort();
  fs.writeFileSync(path.join(tmp, 'client.json'), JSON.stringify({
    config: [{
      vps: { socket: `127.0.0.1:${serverPort}`, token },
      tcp: { enabled: true, socket: `127.0.0.1:${originTcp}` },
      udp: { enabled: true, socket: `127.0.0.1:${originUdp}` },
      http: { enabled: false, socket: `127.0.0.1:${originTcp}` },
      socks: { enabled: true, socket: `127.0.0.1:${socksPort}` },
      tls: { enabled: false },
    }],
  }, null, 2));

  const env = { ...process.env, SERVER_PORT: String(serverPort) };
  for (const key of ['PROXY_ALLOW_PRIVATE_TARGETS', 'NO_COLOR', 'NO_LOG']) delete env[key];
  env.NO_LOG = '1';
  if (allowPrivate) env.PROXY_ALLOW_PRIVATE_TARGETS = '1';

  const server = spawn(process.execPath, ['server.js'], { cwd: tmp, env });
  const client = spawn(process.execPath, ['client.js'], { cwd: tmp, env });

  await waitForOutput(server, /TCP listening/, 10000, 'server');
  await waitForOutput(client, /SOCKS5 torrent proxy listening/, 10000, 'client');
  await waitForOutput(client, /\[\+\] authenticated/, 10000, 'client');
  await sleep(300);

  return { tmp, server, client, serverPort, socksPort };
}

(async () => {
  const result = { ok: false, checks: {} };
  const originTcp = await freePort();
  const originUdp = await freeUdpPort();
  const origin = await startEcho(originTcp, originUdp);

  let allowed = null;
  let denied = null;
  try {
    allowed = await startStack(originTcp, originUdp, true);

    // --- TCP CONNECT through the tunnel (the server dials the origin) ---
    const { sock, rep } = await socksRequest(allowed.socksPort, connectRequest('127.0.0.1', originTcp));
    result.checks.connectReply = rep;
    if (rep !== 0) throw new Error(`SOCKS CONNECT rejected with ${rep}`);

    const payload = Buffer.from('hello-torrent-tunnel-' + Date.now());
    const tcpEcho = await new Promise((resolve) => {
      const t = setTimeout(() => resolve(null), 5000);
      sock.on('data', (d) => { clearTimeout(t); resolve(d); });
      sock.write(payload);
    });
    result.checks.tcpEchoOk = !!tcpEcho && tcpEcho.equals(payload);
    try { sock.destroy(); } catch {}

    // --- Bulk transfer with a stalled reader: the server must apply
    // per-session backpressure (TCP_PAUSE/TCP_RESUME) to this proxy session and
    // the echoed bytes must come back intact once the reader resumes.
    const bulk = Buffer.allocUnsafe(2 * 1024 * 1024);
    for (let i = 0; i < bulk.length; i++) bulk[i] = i & 0xff;
    const bulkSock = await socksRequest(allowed.socksPort, connectRequest('127.0.0.1', originTcp));
    if (bulkSock.rep !== 0) throw new Error(`bulk SOCKS CONNECT rejected with ${bulkSock.rep}`);
    let received = 0;
    let mismatch = null;
    let pausedOnce = false;
    bulkSock.sock.on('data', (chunk) => {
      for (let i = 0; i < chunk.length; i++) {
        if (chunk[i] !== ((received + i) & 0xff)) { mismatch = `mismatch at ${received + i}`; break; }
      }
      received += chunk.length;
    });
    bulkSock.sock.write(bulk);
    await sleep(200);
    bulkSock.sock.pause();
    pausedOnce = true;
    await sleep(400);
    bulkSock.sock.resume();
    const bulkDeadline = Date.now() + 20000;
    while (Date.now() < bulkDeadline && received < bulk.length && !mismatch) await sleep(50);
    result.checks.bulkBytes = received;
    result.checks.bulkOk = pausedOnce && !mismatch && received === bulk.length;
    result.checks.bulkMismatch = mismatch;
    try { bulkSock.sock.destroy(); } catch {}

    // --- UDP ASSOCIATE through the tunnel ---
    const assoc = await udpAssociate(allowed.socksPort);
    result.checks.udpAssocReply = assoc.rep;
    if (assoc.rep !== 0) throw new Error(`SOCKS UDP ASSOCIATE rejected with ${assoc.rep}`);

    const reply = await new Promise((resolve) => {
      const udp = dgram.createSocket('udp4');
      const t = setTimeout(() => { try { udp.close(); } catch {} resolve(null); }, 5000);
      udp.on('message', (m) => { clearTimeout(t); try { udp.close(); } catch {} resolve(m); });
      udp.send(udpRequest('127.0.0.1', originUdp, Buffer.from('udp-echo')), assoc.relayPort, '127.0.0.1');
    });
    // Reply carries the SOCKS5 UDP header: RSV(2) FRAG(1) ATYP(1) ADDR(4) PORT(2).
    const udpOk = !!reply && reply.length > 10 && reply.subarray(10).toString() === 'udp-echo';
    result.checks.udpEchoOk = udpOk;
    result.checks.udpReplyTarget = reply ? `${reply[4]}.${reply[5]}.${reply[6]}.${reply[7]}:${reply.readUInt16BE(8)}` : null;
    try { assoc.sock.destroy(); } catch {}

    // --- Private destinations are refused by default ---
    denied = await startStack(originTcp, originUdp, false);
    const blocked = await socksRequest(denied.socksPort, connectRequest('127.0.0.1', originTcp));
    result.checks.blockedReply = blocked.rep;
    result.checks.blockedOk = blocked.rep === 0x02;
    try { blocked.sock.destroy(); } catch {}

    // UDP is refused too, including through a hostname that resolves to loopback.
    const blockedUdp = await udpAssociate(denied.socksPort);
    result.checks.blockedUdpAssocReply = blockedUdp.rep;
    const blockedUdpReply = await new Promise((resolve) => {
      const udp = dgram.createSocket('udp4');
      const t = setTimeout(() => { try { udp.close(); } catch {} resolve(null); }, 2000);
      udp.on('message', (m) => { clearTimeout(t); try { udp.close(); } catch {} resolve(m); });
      udp.send(udpRequest('localhost', originUdp, Buffer.from('nope')), blockedUdp.relayPort, '127.0.0.1');
    });
    result.checks.blockedUdpOk = blockedUdp.rep === 0 && blockedUdpReply === null;
    try { blockedUdp.sock.destroy(); } catch {}

    result.ok = result.checks.tcpEchoOk && result.checks.bulkOk && udpOk && result.checks.blockedOk && result.checks.blockedUdpOk;
  } catch (e) {
    result.error = e.message;
  } finally {
    for (const stack of [allowed, denied]) {
      if (!stack) continue;
      for (const p of [stack.client, stack.server]) { try { p.kill('SIGKILL'); } catch {} }
    }
    try { origin.tcp.close(); } catch {}
    try { origin.udp.close(); } catch {}
  }

  console.log(JSON.stringify(result));
  if (ASSERT && !result.ok) process.exit(1);
})();

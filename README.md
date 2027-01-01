# Node.js TCP/UDP Tunneling System on a Single Port

Run a standalone tunnel without dependencies on a Node.js hosting and make local TCP and UDP services accessible from anywhere using a single public port.

It can also be used as a **SOCKS5 torrent proxy for qBittorrent** when you are behind NAT: your outbound peer/tracker connections leave from the public server (so nothing at home is exposed and no public IP is needed), while the same public port accepts incoming peers and forwards them to your local client. See [Torrent Proxy (qBittorrent)](#torrent-proxy-qbittorrent).

---

## Quick Setup

Follow these steps in order. You do not need to clone the repository; just download the two main files.

### Prerequisites

- Node.js (v14 or newer) installed on both the public server and your local machine.
- A public server (Node.js hosting, VPS, cloud instance) with a public IP and an open port (both TCP and UDP must be allowed in the firewall).

---

### 1. Get the files

Download `server.js` and `client.js` directly from the [releases](https://github.com/Bertogim/nodejs-tcp-udp-tunnel/releases) section.  

---

### 2. Server setup (on the public hosting)

- Place `server.js` on the server.
- Run it passing the port as an argument. If you omit the port, you will be prompted to enter one.

```bash
node server.js 8080
```

- On first start, the server creates a `token` file in its directory. This file contains a random 64‑byte hex string. **Copy this token**, you will need it for the client.

- The server automatically creates a `server-logs/` folder and writes a new log file per run (timestamped). See [Logging](#logging) to change the directory or disable it.

- The server listens on all interfaces (`0.0.0.0`) by default. Use `--bind <ip>` to restrict it, `--notls` to disable the encrypted control channel (TLS is on by default), and `--blacklist <file>` to load deny‑listed IPs. Run `node server.js --help` for all options (see [Command Line Flags](#command-line-flags)).

---

### 3. Client setup (on your local machine)

- Place `client.js` on your local machine.
- Create a configuration file named `client.json` in the same directory. If the client is run without it, an interactive setup wizard will ask a few questions and write the file for you (when run in a terminal). If run without a terminal (e.g. as a service) and without a config, it writes a commented example instead.

The wizard asks:

```
server socket (IP:port): 203.0.113.10:9000
token: <the token from the server>
mode: 1 tcp, 2 udp, 3 tcp+udp [3]:
tcp socket (IP:port): 127.0.0.1:25565
udp socket (IP:port) (Enter for same as TCP) [127.0.0.1:25565]:
add http redirection to another socket? 1 no, 2 yes (Enter for no) [1]:
enable the local SOCKS5 torrent proxy (qBittorrent)? 1 no, 2 yes (Enter for no) [1]:
```

The control channel is encrypted with TLS by default; start the client with `--notls` if you need plaintext (the server must then run with `--notls` too).

- The `client.json` file must have this structure:

```json
{
    "config": [
        {
            "vps": {
                "socket": "IP:PORT",
                "token": "YOUR_TOKEN_HERE"
            },
            "tcp": {
                "enabled": true,
                "socket": "LOCALIP:PORT"
            },
            "udp": {
                "enabled": true,
                "socket": "LOCALIP:PORT"
            },
            "http": {
                "enabled": false,
                "socket": "LOCALIP:PORT"
            },
            "socks": {
                "enabled": false,
                "socket": "127.0.0.1:1080"
            }
        }
    ]
}
```

Explanation of the fields:

- **`vps.socket`**: public IP and port of your server.
- **`vps.token`**: the token you copied from the server's `token` file.
- **`tcp.socket`**: address and port of the local TCP service you want to expose (e.g., `127.0.0.1:22` for SSH, `127.0.0.1:25565` for Minecraft).
- **`udp.socket`**: address and port of the local UDP service.
- **`http`** (optional): when enabled (`enabled: true`), the client inspects the first bytes of each new TCP connection. If it looks like an HTTP request (starts with `GET`, `POST`, etc.), it routes to the specified HTTP port instead of the TCP port. **Caution**: This can break some specific server-first games.
- **`socks`** (optional): when enabled (`enabled: true`), the client also listens on that address as a **SOCKS5 proxy** and forwards every connection through the tunnel, so it leaves from the public server. This is the torrent mode: point qBittorrent at it. Keep it on `127.0.0.1`, it has no authentication. See [Torrent Proxy (qBittorrent)](#torrent-proxy-qbittorrent).

TLS is **on by default** on both sides and is controlled with the `--notls` flag, not the config file. See [Control Channel Security (TLS)](#control-channel-security-tls).

Run the client:

```bash
node client.js
```

If your config is in another location:

```bash
node client.js /path/to/your/config.json
```

- The client creates a `worker-logs/` folder and writes a new log file per run. See [Logging](#logging) to change the directory or disable it.

---

Once both are running, your local services are accessible from the internet via the public server's IP and port.

---

## How It Works

### Architecture

```
[Internet]  →  [Node.js Server: server.js]  ↔  [Client: client.js]  →  [Local Services]
```

- The server listens on a single port for both TCP and UDP.
- The client establishes a persistent TCP control connection to the server and authenticates with the token.
- The client also opens a UDP control socket to the server for efficient UDP forwarding.
- Incoming traffic is encapsulated into length‑prefixed binary frames and forwarded to the client, which then connects to the local services.
- In torrent mode the client also listens as a SOCKS5 proxy on loopback. Those connections are opened by the *server* (they are outgoing from the public side, so peers see the server's address) and relayed over the same control connection.
- Heartbeats keep the connection alive; if broken, the client automatically reconnects.

### Protocol (Binary Frames)

Each message has the format:

```
[4 bytes: total length] [1 byte: type] [4 bytes: session ID] [4 bytes: data length] [data...]
```

Message types include:
- `TCP_OPEN`, `TCP_DATA`, `TCP_CLOSE`
- `TCP_PAUSE`, `TCP_RESUME` (per-session flow control)
- `UDP_IN`, `UDP_OUT`
- `AUTH_HELLO`, `AUTH_OK`, `AUTH_FAIL`
- `HEARTBEAT_PING`, `HEARTBEAT_PONG`
- `TCP_OPEN_OUT`, `TCP_OPEN_OK`, `TCP_OPEN_FAIL` (torrent mode: the worker asks the server to dial a destination)
- `UDP_ASSOC_OPEN`, `UDP_ASSOC_IN`, `UDP_ASSOC_OUT`, `UDP_ASSOC_CLOSE` (torrent mode: SOCKS5 UDP relay channels)

Authentication is performed by sending `TUN1 <token>` inside an `AUTH_HELLO` message.

### Flow Control and Memory Management

- The parser buffer is capped at 1 MB to prevent memory exhaustion.
- Each TCP session has a queue limit of 4 MB (`MAX_PER_SESSION_QUEUE`); if exceeded, the session is force‑closed.
- A global buffer budget of 64 MB (`GLOBAL_QUEUE_BUDGET`) caps the total memory used by slow clients across all sessions.
- Per‑session backpressure: when a single client's connection cannot keep up, the server pauses *only that session* (via `TCP_PAUSE`/`TCP_RESUME`) instead of stalling the whole worker.
- Uplink backpressure: if the worker control socket is congested, the server pauses reading from the affected public socket until it drains.
- The client also pauses reading from local sockets when its control connection's write buffer is full. These mechanisms ensure stability under heavy load.

---

## Torrent Proxy (qBittorrent)

Typical problem: you are behind NAT (or CGNAT), you cannot accept incoming peers, and you do not want to expose your home IP. The tunnel solves both directions with the same public server and port:

```
qBittorrent --(SOCKS5 on 127.0.0.1)--> client.js ==tunnel==> server.js --> peers / trackers   (outbound)
peers --> server.js:PORT ==tunnel==> client.js --> qBittorrent listening port                 (inbound)
```

- **Outbound** (you connect to peers and trackers): qBittorrent uses the local SOCKS5 listener; every connection is opened by the server, so the remote side only sees the server's address.
- **Inbound** (peers connect to you): they reach `SERVER_IP:PORT`; the server forwards it to your local qBittorrent port, exactly like any other tunneled TCP/UDP service. That is what makes you reachable while behind NAT.

### 1. Server

```bash
node server.js 9000
```

Nothing else is needed: the torrent mode is driven by the client, and the control channel is TLS‑encrypted by default so the token is not sent in clear text. By default the server refuses to open connections to loopback/private/link-local destinations, so an authenticated worker cannot use it to reach the server's own LAN; if you really need that, start it with `--allow-private-targets`.

### 2. Client

`client.json`:

```json
{
    "config": [
        {
            "vps": { "socket": "203.0.113.10:9000", "token": "YOUR_TOKEN_HERE" },
            "tcp": { "enabled": true, "socket": "127.0.0.1:9000" },
            "udp": { "enabled": true, "socket": "127.0.0.1:9000" },
            "http": { "enabled": false, "socket": "127.0.0.1:8080" },
            "socks": { "enabled": true, "socket": "127.0.0.1:1080" }
        }
    ]
}
```

`tcp.socket` and `udp.socket` point to your **qBittorrent listening port**, and that port should be the **same number as the tunnel port** (`9000` here). qBittorrent announces its listening port to trackers, so it has to match the public port peers will connect to.

### 3. qBittorrent

Options → Connection:

1. **Port used for incoming connections**: `9000` (the same number as the server port).
2. **Proxy Server**: type `SOCKS5`, host `127.0.0.1`, port `1080`, no authentication.
3. Enable the options that route **peer connections** and **general/tracker traffic** through the proxy (`Use proxy for peer connections` and `Use proxy for general purposes`; on versions that show `Use proxy only for torrents`, leave it off). This is what makes trackers see the server's address.
4. Disable **uTP**, **DHT**, **PeX** and **LSD** to begin with: they create a lot of small UDP flows and the tunnel is optimized for TCP. UDP is relayed too (SOCKS5 `UDP ASSOCIATE`, useful for UDP trackers), but it travels over the control channel.

With tracker announces proxied, the tracker records the server's IP and your listening port, so incoming peers connect to the server and are forwarded to you. If you prefer to announce without proxying trackers, set qBittorrent's "IP address to announce to trackers" to the server's public IP instead and keep the incoming port forwarding.

### Torrent mode limitations

- All BitTorrent traffic goes through the public server: its bandwidth and monthly transfer quota are the limit.
- The data plane is **not** encrypted by TLS (only the control channel is). Between home and server the tunnel uses its own framing, but that is not cryptographic protection; layer WireGuard/SSH on top if you need it.
- The SOCKS5 listener has no authentication and is meant for `127.0.0.1`. Do not expose it to your LAN or the internet.
- The UDP relay is IPv4-only, there is one worker per server, and IPv6 peers are not reached through the relay.

---

## Token Management

- The server generates the token automatically on first start and saves it in a `token` file (permissions: read/write only for the owner).
- To regenerate the token, delete the `token` file and restart the server.
- The client must use the same token in its `client.json`.

---

## Control Channel Security (TLS)

The worker control connection (the TCP link between the server and the client that carries the token and all tunnel metadata) is encrypted by default with **TLS‑PSK 1.2**. No certificates are needed — the pre‑shared key is derived automatically from the token (`SHA‑256(token)`), so there is nothing extra to configure or exchange.

- **Server**: TLS is required by default and the server **refuses plaintext worker handshakes** (`plaintext worker rejected (TLS required)`), so an attacker cannot force a downgrade. Start it with `--notls` (or `NOTLS=1`) if you really want plaintext.
- **Client**: TLS is enabled by default too. Start it with `--notls` (or `NOTLS=1`) to disable it. There is no `tls` block in `client.json` anymore; the flag is the only switch.
- Both sides must agree: a TLS client cannot connect to a `--notls` server and vice versa. (`--tls` is still accepted on both sides as a redundant no‑op.)
- Ciphers: `PSK-AES256-GCM-SHA384`, `PSK-AES128-GCM-SHA256`, `PSK-CHACHA20-POLY1305` (TLS 1.2 only).

> **Note on the data plane**: TLS protects the control channel only. Forwarded TCP data and UDP datagrams still travel between server and client as they always did. For full end‑to‑end encryption of the *tunneled* traffic you still need to layer your own encryption on top (e.g. WireGuard, an SSH tunnel on another port, or application‑level TLS like Minecraft's built‑in encryption).

---

## IP Blacklist (with CIDR subnets)

The server can block IP addresses from using the tunnel. Both TCP connections and UDP datagrams from a blocked source are dropped immediately.

- **IPv4 and IPv6** are supported, including **CIDR subnets**: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`. IPv4 addresses are matched against their IPv4‑mapped form.
- **File formats**: one entry per line, `#` comments and blank lines allowed. Entries can also be separated by commas or semicolons.

Load blacklist entries from any of these (all are combined; invalid lines are ignored with a warning):

| Source | How |
|--------|-----|
| `--blacklist <file>` | CLI flag (recommended) |
| `BLACKLIST_FILE=<path>` | Environment variable |
| `IP_BLACKLIST="1.2.3.4, 5.6.7.0/24"` | Environment variable with inline entries |
| `blacklist.txt` | Auto‑loaded from the server's own directory if present |

Example `blacklist.txt`:

```
# deny one host
198.51.100.10
# deny a whole /24
198.51.100.0/24
# deny an IPv6 prefix
2001:db8:dead::/48
```

When the blacklist is active the server logs `IP blacklist active: N entries from <sources>` at startup, and each blocked attempt is logged (throttled per IP).

---

## IP Privacy in Logs (showip / hideip)

By default both the server and the client **mask the last 2 octets** of every IP address they print, so log files and consoles never leak full visitor/source addresses:

```
IPv4  203.0.113.10:51234  ->  203.0.xxx.xxx:51234
IPv6  2001:db8::1:51234   ->  2001:db8::xxxx:51234   (last 16 bits masked)
```

- Log lines are also kept **within the terminal width** — long IP lists in the stats block are truncated with `…` instead of wrapping.
- **`showip`** reveals full addresses; **`hideip`** masks them again.
- The choice persists to **`ip-settings.json`** next to the script (`{ "ipMode": "show" | "hide" }`), so a restart keeps your last choice. The file is written once you toggle; the default (hide) never creates it.

You can switch the mode in three ways (all equivalent):

| How | Example |
|-----|---------|
| CLI flag | `node server.js 8080 --showip` (persisted) |
| Environment | `SHOW_IP=1 node server.js` or `HIDE_IP=1 node client.js` |
| Live stdin command | write `showip` / `hideip` + Enter to the process stdin (Pterodactyl console) |

On startup the current mode is logged: `[*] IP display: hideip (last 2 octets masked in logs)` or `[*] IP display: showip (full addresses in logs)`, and toggling at runtime prints the same line so you can confirm the switch took effect.

> The server's own bind address (`BIND_HOST`/`--bind`, e.g. `0.0.0.0`) is kept verbatim — it is your public configuration, not a third‑party address.

---

## Graceful Shutdown (Pterodactyl-compatible)

Both processes shut down cleanly on `SIGINT` (Ctrl‑C), `SIGTERM`, `SIGHUP` and `SIGQUIT`. **Stdin is never used for stopping** — earlier versions also stopped on a command or EOF on stdin, but some hosts (Wings included) deliver an immediate stdin EOF at boot, which made the server stop by itself right after starting. Stopping now depends only on signals, so nothing can kill the process accidentally.

On shutdown the process closes listeners, drops active sessions/worker connections, closes the log file, and exits promptly (well under Pterodactyl's 30 s kill grace). This matters on Pterodactyl/Wings because the panel can stop a server in different ways:

| Pterodactyl stop mechanism | What the process sees | Result |
|----------------------------|----------------------|--------|
| `SIGTERM` (default docker stop) | `SIGTERM` signal | Clean shutdown |
| Egg stop command `^C` | `SIGINT` (Ctrl‑C) | Clean shutdown |

Shutdown is idempotent — repeated signals during teardown are ignored and cannot hang the process.

---

## Command Line Flags

Server (`node server.js [port] [options]`):

| Flag | Description |
|------|-------------|
| `--bind <ip>` | Address to listen on (default `0.0.0.0`) |
| `--notls` | Disable TLS‑PSK on the worker control connection (TLS is on by default) |
| `--allow-private-targets` | Let the torrent proxy reach loopback/private addresses (off by default) |
| `--blacklist <file>` | Load IP/CIDR blacklist entries from a file |
| `--showip` | Show full IP addresses in logs (saved to `ip-settings.json`) |
| `--hideip` | Mask the last 2 octets of IPs again (default, saved to `ip-settings.json`) |
| `--log-dir <path>` | Directory for log files (default `server-logs/`) |
| `--no-log` | Disable file logging |
| `-h, --help` | Show help and exit |
| `-v, --version` | Show version and exit |

Client (`node client.js [config.json] [options]`):

| Flag | Description |
|------|-------------|
| `--notls` | Disable TLS on the worker control connection (TLS is on by default; the server must use `--notls` too) |
| `--showip` | Show full IP addresses in logs (saved to `ip-settings.json`) |
| `--hideip` | Mask the last 2 octets of IPs again (default, saved to `ip-settings.json`) |
| `--log-dir <path>` | Directory for log files (default `worker-logs/`) |
| `--no-log` | Disable file logging |
| `-h, --help` | Show help and exit |
| `-v, --version` | Show version and exit |

`--version` and `--help` work on both programs, so you can always check the exact semantics:

```bash
node server.js --help
node client.js --version
```

---

## Monitoring

Both server and client print periodic statistics to the console:

- **Server** (every 5 s): worker TCP/UDP status, paused TCP sessions, **packets/s (PPs)**, **bandwidth**, current **Connections** (TCP + UDP flows) of tunneled traffic, **Proxy TCP/Proxy UDP** (torrent mode sessions), connected IP addresses, recent IPs (last 5 minutes), active session IPs.
- **Client** (every 1 s): worker TCP/UDP status, the SOCKS5 listener address (or `off`), number of active TCP/UDP sessions, **packets/s (PPs)**, **bandwidth** and current **Connections** (TCP + UDP sessions) of tunneled traffic.

PPs and bandwidth are sampled once per tick from plain counters (an increment per packet), so they add no per-packet work and no measurable overhead to the forwarding path.

In a terminal the stats are shown as a **pinned status block** at the bottom while event logs scroll above it (colored, no full‑screen clears). The block lays out the metrics and the IP lists as **side‑by‑side columns** with at least 4 blank characters between them; when the terminal is wide enough it uses **three columns** (worker state | PPs/bandwidth/Connections | IP lists on the server; tunnel/worker | sessions | PPs/bandwidth/Connections on the client), falling back to two (or one) columns on narrower terminals. Each column truncates its values with `…` to its own share of the terminal width, so long IP lists never wrap or push the metrics out of view.

When output is not a terminal (piped or run as a service) the client prints plain, greppable lines and stats are emitted only every 30 seconds (tunable with `STATS_INTERVAL_MS`). Statistics are console‑only and are not written to log files.

---

## Logging

Both `server.js` and `client.js` write a timestamped log file per run (`server-logs/` and `worker-logs/` by default). Logging is optional and the directory is configurable.

| Option | CLI flag | Environment variable |
|--------|----------|----------------------|
| Change the log directory | `--log-dir <path>` | `LOG_DIR=<path>` |
| Disable file logging | `--no-log` | `NO_LOG=1` |

Examples:

```bash
node server.js 8080 --log-dir /var/log/tunnel
node server.js 8080 --no-log
LOG_DIR=/var/log/tunnel node client.js
NO_LOG=1 node client.js /path/to/config.json
```

- The log directory is created automatically if it does not exist.
- When logging is disabled the program still prints everything to the console; only the file is skipped.

---

## Writing Addons

Both programs include their addon loader. No separate loader file or npm
package is required.

Addons are **trusted JavaScript code**, not sandboxed plugins. They run with
the same permissions as the process. Install only code you trust, keep handlers
short, and avoid blocking filesystem operations or expensive work in handlers.

### Install a server addon

Create an `addons/` directory beside `server.js`:

```text
server.js
token
addons/
  example.js
```

The server loads direct, regular `.js` files from this directory at startup,
in filename order. Subdirectories and symbolic links are not automatically
loaded. Restart after adding, editing or removing an addon.

Keep your existing startup command and port:

```bash
node server.js 8080
```

A successfully loaded addon prints `[addon] loaded example.js`. A failed server
addon is reported without stopping the tunnel; its pending registrations are
discarded. Duplicate message types or datagram prefixes are rejected.

### Addon module and framed-message API

Export a synchronous setup function using CommonJS:

```javascript
// addons/example.js
module.exports = function setup(api) {
  api.onMessage(0x81, (data, context) => {
    if (data.length > 1024) return;

    if (api.role === 'server') {
      context.reply(Buffer.from('Message received', 'utf8'));
    } else {
      console.log('[example] ' + data.toString('utf8'));
    }
  });
};
```

The setup function registers handlers immediately. Do not make setup `async`.
Message handlers may return promises; rejected handler promises are reported.

- `api.role`: `"server"` or `"client"`.
- `api.onMessage(type, handler)`: register a handler for a framed addon message.
  Types **`0x80` through `0xef`** are reserved for addons. Choose an unused type
  and use the same type on both ends.
- `api.send(type, buffer, transport)`: send a `Buffer` through the authenticated
  worker connection. Transport is `"tcp"` by default or `"udp"`.
- `context.transport`: incoming transport, `"tcp"` or `"udp"`.
- `context.sid`: incoming frame session ID. The addon send API uses session ID
  zero; it does not open a normal forwarded session.
- `context.reply(buffer)`: reply using the same message type and transport.
  Replies go to the connected worker/server, not an arbitrary public client.

Framed addon payloads are limited to **48 KiB**. Unknown addon message types
are consumed without entering the normal tunnel handlers.

A `false` send result means the send was not accepted, for example because
the connection is unavailable, authentication is incomplete, or the TCP queue
is congested. A `true` result is **not** an application-level acknowledgement.
There is no persistent retry queue. TCP provides ordered delivery while connected;
UDP may lose, duplicate or reorder packets.

These messages reuse tunnel authentication. They do **not** add encryption.

### Enable an addon on the client

Unlike the server, the client does not automatically scan `addons/`.
Enable its addon files explicitly:

```bash
TUNNEL_ADDONS=./addons/example.js node client.js
```

Paths are resolved relative to the working directory. Multiple paths use the
platform path delimiter, `:` on Linux:

```bash
TUNNEL_ADDONS=./addons/example.js:./addons/another.js node client.js
```

The server also accepts `TUNNEL_ADDONS` in addition to its automatic directory
scan. Avoid loading the same addon twice through different paths.

To send a periodic example message, save this as a separate client addon:

```javascript
// addons/sender.js
module.exports = function setup(api) {
  if (api.role !== 'client') return;

  const timer = setInterval(() => {
    // Sending can return false before authentication or during disconnection.
    api.send(0x81, Buffer.from('Hello from an addon', 'utf8'), 'tcp');
  }, 10000);

  timer.unref();
};
```

Enable both client files:

```bash
TUNNEL_ADDONS=./addons/example.js:./addons/sender.js node client.js
```

The server's `example.js` replies to type `0x81`; the client's `example.js`
prints that reply. The client sender does not register a second handler for
the same type.

Client addon setup errors can stop client startup. Test addons before deploying.

### Receive standalone UDP messages on the server

Server addons can also register a separate UDP message format, without requiring
a tunnel worker:

```javascript
// addons/datagram-validator.js
module.exports = function setup(api) {
  if (api.role !== 'server') return;

  api.onDatagram('APPMSG01', payload => {
    // The eight-byte prefix has already been removed.
    // This example deliberately accepts no messages:
    // implement and verify authentication before processing payload.
    return;
  });
};
```

`api.onDatagram(prefix, handler)` is **server-only**:

- The prefix must be exactly eight uppercase ASCII letters or digits.
- The packet format is `[8-byte prefix][addon-defined payload]`.
- The entire packet, including its prefix, must not exceed **49,152 bytes**.
- Matching packets are routed to the addon before normal UDP forwarding.
- A matching packet is consumed even if the handler rejects or ignores it.
- The handler receives only the payload, not a reply function or sender address.

**A prefix is routing, not authentication.** These standalone packets bypass
worker authentication. Before accepting them, implement authentication,
replay protection, payload validation, resource limits and an appropriate
confidentiality strategy. Do not expose an unauthenticated file-writing,
command-execution or forwarding handler.

Use a unique prefix that will not collide with traffic forwarded by the tunnel.
The datagram API does not provide automatic replies, delivery confirmation,
encryption or retries.

---

## Testing

The test suite spins up a real `server.js` + `client.js` + local origin service on loopback ports and checks behaviour end to end. It needs `git` (used to fetch the `v1.0.0` baseline for the regression test) and is Linux/macOS only (memory/CPU sampling reads `/proc`). No dev dependencies are required.

```bash
npm test        # full correctness suite (11 suites, see below)
npm run bench   # throughput + CPU benchmark (tune with N_READERS, DURATION_MS)
```

Individual suites:

```bash
npm run test:e2e          # slow-client isolation + stream integrity + UDP round-trip
npm run test:regression   # asserts the old v1.0.0 server FAILS the isolation check
npm run test:uplink       # upstream (client -> origin) byte-exact echo
npm run test:udp          # steady-state UDP flow is not throttled (game-style burst)
npm run test:mem          # asserts server RSS stays bounded under 100 slow clients
npm run test:auth         # wrong token is rejected; incomplete handshake times out; logs throttled
npm run test:ratelimit    # per-IP connection rate limit drops excess connections
npm run test:tls          # TLS control channel: works end-to-end, plaintext/wrong-token rejected
npm run test:blacklist    # IP blacklist: single IP + CIDR blocked on TCP and UDP
npm run test:privacy      # IP display privacy (hideip default, showip/hideip, persistence) + PPs/Bandwidth stats
npm run test:socks        # torrent mode: SOCKS5 CONNECT + UDP ASSOCIATE through the tunnel, private targets refused (IP or hostname)
```

The `test:regression` suite is the sensitivity check: it runs the pre-optimization `v1.0.0` server and expects it to stall a fast client while another client is paused. If that ever stops failing, the isolation guarantee has regressed.

---

## Security

### What is protected

- **Strong token**: 64 random bytes (`crypto.randomBytes(64)`, 1024 bits), stored in `token` with `0600` permissions. The comparison uses `crypto.timingSafeEqual` (constant time).
- **A failed/forged auth cannot hijack the worker**: the live worker reference is only replaced *after* a successful token check; a bad handshake only drops the attacker's own socket. A second connection presenting a valid token while a worker is already connected is rejected.
- **Auth deadline**: an unauthenticated TCP connection that looks like a worker handshake is closed after `AUTH_TIMEOUT_MS` (default 2 s), so a fake candidate cannot hold a socket or buffer.
- **Bounded pre-auth parsing**: handshake payloads are capped (`MAX_AUTH_DATA`, 4 KB).
- **Per-IP rate limiting** on TCP connections, plus a hard `MAX_CONNECTIONS` cap, so a connection flood cannot exhaust file descriptors/RAM. UDP limits only the rate of **new** endpoints per IP; established flows (e.g. game traffic) are never throttled.
- **Bounded bookkeeping**: `udpClients`, `sessionIPs` and `recentConnections` have hard caps, and repeated failure logs are throttled per IP.
- **The torrent proxy is worker-only and target-restricted**: outbound connections can only be requested by an authenticated worker, are capped in number, and by default destinations in loopback/private/link-local ranges are refused so the server cannot be used to reach its own LAN.

### What is NOT protected (threat model)

- **Transport encryption is on by default.** The control connection is encrypted with TLS‑PSK from the start, so the token never travels in the clear; start both sides with `--notls` if you really want plaintext (see [Control Channel Security (TLS)](#control-channel-security-tls)). While TLS is enabled the server rejects plaintext worker handshakes, protecting against token theft by on‑path/MITM attackers. Without TLS, run the tunnel only over a trusted network.
- **Forwarded traffic is not encrypted.** TLS protects the *control* channel; the tunneled TCP/UDP data is still relayed unencrypted. If the tunneled service carries sensitive data you should layer your own encryption on top.
- **UDP is unauthenticated per datagram** and cannot be encrypted by this design; source addresses are spoofable, so UDP tunnels can be abused as relays/amplifiers.
- **The public port is an open relay by design.** Anyone who can reach it gets their TCP connection forwarded to your local service. Security of that service (SSH keys, game auth, etc.) is what actually protects it.
- **The torrent-mode SOCKS5 listener has no authentication.** It is bound to `127.0.0.1` by default and is meant to be used only by local applications; binding it to `0.0.0.0` turns it into an open proxy on your LAN. The client logs a warning when you do that.
- **In torrent mode the public server is your exit node.** It sees your peer/tracker traffic and its IP is the one peers and trackers record. Traffic between your machine and the server is not encrypted by TLS (the control channel is).
- Limits are **soft** protections for availability, not confidentiality.

---

## Environment Variables (Server)

| Variable       | Description                           | Default |
|----------------|---------------------------------------|---------|
| `PORT` / `SERVER_PORT` | Port to listen on (also positional arg) | (prompt) |
| `BIND_HOST`    | Address to listen on (also `--bind`) | `0.0.0.0` |
| `NOTLS` / `NO_TLS` | Set to `1`/`true` to disable TLS‑PSK on the control channel (also `--notls`) | TLS enabled |
| `IP_BLACKLIST` | Inline IP/CIDR blacklist entries, comma/`;`/newline separated | (none) |
| `BLACKLIST_FILE` | Load IP/CIDR blacklist entries from a file (also `--blacklist`) | (none) |
| `SHOW_IP` / `HIDE_IP` | Set `SHOW_IP=1` to reveal full IPs, `HIDE_IP=1` to mask the last 2 octets (also `--showip`/`--hideip`; persisted to `ip-settings.json`) | `hide` (masked) |
| `STATS_INTERVAL_MS` | Min interval between `[stats]` lines when output is not a TTY | `30000` (30 s) |
| `LOG_DIR`      | Directory for log files (also `--log-dir`) | `server-logs/` |
| `NO_LOG`       | Set to `1` to disable file logging (also `--no-log`) | (enabled) |
| `CLIENT_SOCKET_HIGH_WATERMARK` | Write buffer threshold (bytes) for public client sockets before backpressure kicks in | `262144` (256 KB) |
| `MAX_PER_SESSION_QUEUE` | Max queued bytes for a single slow client before its session is force‑closed | `4194304` (4 MB) |
| `GLOBAL_QUEUE_BUDGET` | Max total queued bytes across all slow clients before sessions are force‑closed | `67108864` (64 MB) |
| `AUTH_TIMEOUT_MS` | Max time an unauthenticated worker candidate may hold its socket | `2000` |
| `MAX_CONNECTIONS` | Hard cap on concurrent TCP connections | `4096` |
| `CONN_RATE_LIMIT_PER_IP` | Max new TCP connections per IP per second | `50` |
| `UDP_NEW_CLIENT_RATE_LIMIT_PER_IP` | Max **new** UDP client endpoints per IP per second (does not limit steady-state packet flow) | `50` |
| `LOG_FAIL_THROTTLE_MS` | Minimum interval between failure logs for the same IP | `10000` |
| `MAX_UDP_CLIENTS` | Hard cap on tracked UDP client endpoints | `10000` |
| `MAX_SESSION_IPS` | Hard cap on tracked session/recent IPs | `100000` |
| `MAX_PROXY_SESSIONS` | Max concurrent outbound (torrent proxy) TCP sessions | `2048` |
| `MAX_PROXY_UDP_CHANNELS` | Max concurrent SOCKS5 UDP relay channels | `16` |
| `PROXY_UDP_TIMEOUT_MS` | Idle timeout for a SOCKS5 UDP relay channel | `60000` (60 s) |
| `PROXY_ALLOW_PRIVATE_TARGETS` | Set to `1`/`true` to let the torrent proxy reach loopback/private destinations (also `--allow-private-targets`) | (disabled) |

---

## Environment Variables (Client)

| Variable       | Description                           | Default |
|----------------|---------------------------------------|---------|
| `NOTLS` / `NO_TLS` | Set to `1`/`true` to disable TLS on the control channel (also `--notls`) | TLS enabled |
| `SHOW_IP` / `HIDE_IP` | Set `SHOW_IP=1` to reveal full IPs, `HIDE_IP=1` to mask the last 2 octets (also `--showip`/`--hideip`; persisted to `ip-settings.json`) | `hide` (masked) |
| `STATS_INTERVAL_MS` | Min interval between `[stats]` lines when output is not a TTY | `30000` (30 s) |
| `LOG_DIR`      | Directory for log files (also `--log-dir`) | `worker-logs/` |
| `NO_LOG`       | Set to `1` to disable file logging (also `--no-log`) | (enabled) |
| `UDP_SESSION_TIMEOUT_MS` | Idle timeout for per‑source UDP sessions. Active flows refresh on every packet, so game traffic is never evicted | `60000` (60 s) |
| `MAX_UDP_SESSIONS` | Hard cap on tracked per‑source UDP sessions (LRU eviction when full) | `4096` |

---

## Troubleshooting

| Symptom | Likely Cause | Solution |
|---------|--------------|----------|
| Connection refused | Server not running or firewall blocking port | Start the server; allow TCP and UDP on the port in the firewall. |
| Authentication failed | Token mismatch | Copy the exact token from the server's `token` file to `client.json`. |
| "TLS required" / connection drops instantly | One side has TLS on and the other off | Match both sides: TLS is on by default, so either remove `--notls` from the side that has it, or add `--notls` to both. |
| IP is blocked (TCP dropped / UDP ignored) | Blacklist entry matches the source IP | Remove the IP/CIDR from `blacklist.txt`, `--blacklist <file>`, or `IP_BLACKLIST`. |
| Both sides agree on TLS but connection still fails | `token` file predates TLS / was regenerated | TLS derives its key from the token — delete `token`, restart the server, and copy the new value to the client. |
| UDP not working | UDP port blocked or client UDP socket not connected | Ensure both TCP and UDP are open on the hosting firewall. Check client logs for UDP errors. |
| qBittorrent cannot connect through the proxy | SOCKS5 listener off, tunnel down, or wrong port | The client log must show `SOCKS5 torrent proxy listening` and `[+] authenticated`; while the tunnel is down the SOCKS5 listener rejects connections on purpose. |
| Peers cannot connect back to me | Announced port does not match the public port | Use the same port number for the tunnel and qBittorrent's listening port, and route tracker announces through the proxy (or set the announce IP). |
| SOCKS5 CONNECT fails with "not allowed" | The destination is loopback/private | Expected: the server refuses private targets. Only use `--allow-private-targets` when you trust the worker. |
| Torrents are slow or UDP trackers fail | uTP/DHT/LSD create many small UDP flows | Disable uTP, DHT, PeX and LSD; the relay is optimized for TCP. |
| High memory usage | Too many slow clients buffering data | Lower `GLOBAL_QUEUE_BUDGET` or `MAX_PER_SESSION_QUEUE` (env vars on the server). |
| Client disconnects repeatedly | Heartbeat timeout | Check network stability; increase `HEARTBEAT_TIMEOUT_MS` in the code if needed. |

---

## License

This project is licensed under the GNU General Public License v3.0 or later (GPL-3.0-or-later). See the [LICENSE](LICENSE) file for the full text. You are free to use, modify, and redistribute it under the terms of that license.

---

## Contributing

Contributions are welcome. Please open an issue or pull request for improvements, bug fixes, or new features.
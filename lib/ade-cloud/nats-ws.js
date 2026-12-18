/**
 * Zero-dependency Node 22+ NATS client supporting:
 * - wss://host:port over TLS 1.3 (direct or via HTTPS_PROXY HTTP CONNECT tunnel + SSL_CERT_FILE)
 * - nats://host:port over plain TCP (Tailscale-only Mac BRIDGE intake)
 * - NATS v2 .creds NKey/JWT challenge-response authentication
 * - PUB / HPUB (with Nats-Msg-Id) / SUB / MSG / HMSG / PING / PONG
 *
 * Designed for locked-down cloud sandboxes with zero npm install required.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";
import { EventEmitter } from "node:events";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B32_DECODE = (() => {
  const m = new Int8Array(128).fill(-1);
  for (let i = 0; i < B32_ALPHABET.length; i++) m[B32_ALPHABET.charCodeAt(i)] = i;
  return m;
})();

function crc16(buf) {
  let crc = 0;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i] << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function base32DecodeStrict(str) {
  if (typeof str !== "string" || str.length === 0) throw new Error("empty base32 input");
  const out = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128 || B32_DECODE[code] === -1) throw new Error("invalid base32 character");
    value = (value << 5) | B32_DECODE[code];
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) throw new Error("non-zero trailing base32 bits");
  return Buffer.from(out);
}

function base32Encode(buf) {
  let out = "";
  let bits = 0;
  let value = 0;
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32_ALPHABET[(value >> bits) & 31];
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function parseNatsCreds(credsText) {
  const jwtMatch = credsText.match(
    /-----BEGIN NATS USER JWT-----\r?\n([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\r?\n------END NATS USER JWT------/
  );
  const seedMatch = credsText.match(
    /-----BEGIN USER NKEY SEED-----\r?\n(SU[A-Z2-7]{56})\r?\n------END USER NKEY SEED------/
  );
  if (!jwtMatch || !seedMatch) {
    throw new Error("invalid NATS .creds file (missing USER JWT or USER NKEY SEED)");
  }
  const seed = seedMatch[1];
  const raw = base32DecodeStrict(seed);
  if (raw.length !== 36) throw new Error("invalid NKey seed byte length");
  const payload = raw.subarray(0, 34);
  if (raw.readUInt16LE(34) !== crc16(payload)) throw new Error("NKey seed CRC16 mismatch");
  const rawSeed = payload.subarray(2, 34);
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, rawSeed]),
    format: "der",
    type: "pkcs8",
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: "der", type: "spki" });
  const rawPub = pubDer.subarray(SPKI_ED25519_PREFIX.length);
  const pubPayload = Buffer.concat([Buffer.from([20 << 3]), rawPub]); // 'U'
  const pubCheck = Buffer.alloc(2);
  pubCheck.writeUInt16LE(crc16(pubPayload), 0);
  const nkey = base32Encode(Buffer.concat([pubPayload, pubCheck]));
  return {
    jwt: jwtMatch[1],
    nkey,
    signNonce(nonce) {
      return crypto.sign(null, Buffer.from(nonce, "utf8"), privKey).toString("base64url");
    },
  };
}

function shouldBypassProxy(hostname, noProxyEnv) {
  if (!noProxyEnv) return false;
  const host = hostname.toLowerCase();
  for (const raw of noProxyEnv.split(",")) {
    const entry = raw.trim().toLowerCase().replace(/:\d+$/, "");
    if (!entry) continue;
    if (entry === "*") return true;
    const bare = entry.startsWith(".") ? entry.slice(1) : entry;
    if (host === bare || host.endsWith(`.${bare}`)) return true;
  }
  return false;
}

export function resolveProxyForUrl(targetUrl, env = process.env) {
  const u = new URL(targetUrl);
  if (u.protocol !== "wss:" && u.protocol !== "https:") return null;
  const noProxy = env.NO_PROXY || env.no_proxy || "";
  if (shouldBypassProxy(u.hostname, noProxy)) return null;
  const proxy = env.HTTPS_PROXY || env.https_proxy || "";
  if (!proxy) return null;
  return new URL(proxy);
}

function loadExtraCa(env = process.env, explicitCaFile = null) {
  const paths = [];
  if (explicitCaFile) paths.push(explicitCaFile);
  if (env.SSL_CERT_FILE) paths.push(env.SSL_CERT_FILE);
  if (env.NODE_EXTRA_CA_CERTS) paths.push(env.NODE_EXTRA_CA_CERTS);
  const certs = [];
  for (const p of paths) {
    if (p && fs.existsSync(p)) {
      certs.push(fs.readFileSync(p, "utf8"));
    }
  }
  return certs.length > 0 ? [...tls.rootCertificates, ...certs] : undefined;
}

async function openHttpConnectTunnel(proxyUrl, targetHost, targetPort, timeoutMs, ca) {
  const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === "https:" ? 443 : 80);
  const useTlsProxy = proxyUrl.protocol === "https:";
  const sock = await new Promise((resolve, reject) => {
    const s = useTlsProxy
      ? tls.connect({
          host: proxyUrl.hostname,
          port: proxyPort,
          servername: proxyUrl.hostname,
          minVersion: "TLSv1.2",
          ca,
        })
      : net.connect({ host: proxyUrl.hostname, port: proxyPort });
    const timer = setTimeout(() => {
      s.destroy(new Error("proxy connect timeout"));
    }, timeoutMs);
    const onOk = () => {
      clearTimeout(timer);
      s.removeListener("error", onErr);
      resolve(s);
    };
    const onErr = (err) => {
      clearTimeout(timer);
      reject(err);
    };
    s.once(useTlsProxy ? "secureConnect" : "connect", onOk);
    s.once("error", onErr);
  });

  const authority = `${targetHost}:${targetPort}`;
  let req = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
  if (proxyUrl.username || proxyUrl.password) {
    const cred = Buffer.from(
      `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`
    ).toString("base64");
    req += `Proxy-Authorization: Basic ${cred}\r\n`;
  }
  req += "\r\n";

  return new Promise((resolve, reject) => {
    let headerBuf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error("proxy CONNECT response timeout"));
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      sock.removeListener("data", onData);
      sock.removeListener("error", onErr);
      sock.removeListener("close", onClose);
    }
    function onErr(err) {
      cleanup();
      reject(err);
    }
    function onClose() {
      cleanup();
      reject(new Error("proxy closed connection during CONNECT"));
    }
    function onData(chunk) {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      if (headerBuf.length > 16384) {
        cleanup();
        sock.destroy();
        reject(new Error("proxy CONNECT response headers too large"));
        return;
      }
      const idx = headerBuf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      cleanup();
      const statusLine = headerBuf.subarray(0, idx).toString("latin1").split("\r\n")[0] || "";
      if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
        sock.destroy();
        reject(new Error(`proxy CONNECT refused: ${statusLine.slice(0, 80)}`));
        return;
      }
      const leftover = headerBuf.subarray(idx + 4);
      if (leftover.length > 0) sock.unshift(leftover);
      resolve(sock);
    }
    sock.on("data", onData);
    sock.once("error", onErr);
    sock.once("close", onClose);
    sock.write(req);
  });
}

const MAX_WS_FRAME_BYTES = 4 * 1024 * 1024;
const MAX_WS_BUF_BYTES = 8 * 1024 * 1024;
const MAX_NATS_BUF_BYTES = 4 * 1024 * 1024;
const MAX_NATS_LINE_BYTES = 65536;
const MAX_NATS_MSG_BYTES = 2 * 1024 * 1024;
const NON_NEG_INT_RE = /^(?:0|[1-9][0-9]{0,9})$/;

class MinimalWsTransport extends EventEmitter {
  constructor(tlsSocket, initialBytes = null) {
    super();
    this.sock = tlsSocket;
    this.buf = Buffer.alloc(0);
    this._initialBytes = initialBytes && initialBytes.length > 0 ? Buffer.from(initialBytes) : null;
    this._started = false;
    this._inFragment = false;
    this.closed = false;
    tlsSocket.pause();
    tlsSocket.on("error", (e) => this.emit("error", e));
    tlsSocket.on("close", () => {
      this.closed = true;
      this.emit("close");
    });
  }

  start() {
    if (this._started) return;
    this._started = true;
    this.sock.on("data", (c) => this._onData(c));
    if (this._initialBytes) {
      const init = this._initialBytes;
      this._initialBytes = null;
      this._onData(init);
    }
    if (!this.closed && !this.sock.destroyed) {
      this.sock.resume();
    }
  }

  sendBinary(payloadBuf) {
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
    const mask = crypto.randomBytes(4);
    let header;
    if (payload.length < 126) {
      header = Buffer.alloc(6);
      header[0] = 0x82; // FIN + binary
      header[1] = 0x80 | payload.length;
      mask.copy(header, 2);
    } else if (payload.length < 65536) {
      header = Buffer.alloc(8);
      header[0] = 0x82;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(payload.length, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = 0x82;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.allocUnsafe(payload.length);
    for (let i = 0; i < payload.length; i++) {
      masked[i] = payload[i] ^ mask[i & 3];
    }
    this.sock.write(Buffer.concat([header, masked]));
  }

  _sendControl(opcode, payloadBuf) {
    const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf || "");
    const mask = crypto.randomBytes(4);
    const header = Buffer.alloc(6);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | payload.length;
    mask.copy(header, 2);
    const masked = Buffer.allocUnsafe(payload.length);
    for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i & 3];
    this.sock.write(Buffer.concat([header, masked]));
  }

  _protocolError(msg) {
    this.closed = true;
    this.buf = Buffer.alloc(0);
    this.sock.destroy(new Error(`WebSocket protocol error: ${msg}`));
  }

  _onData(chunk) {
    if (this.closed) return;
    if (this.buf.length + chunk.length > MAX_WS_BUF_BYTES) {
      this._protocolError("buffer exceeds 8 MiB limit");
      return;
    }
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      if (rsv !== 0) {
        this._protocolError("non-zero RSV bits");
        return;
      }
      if (masked) {
        this._protocolError("server frame must not be masked");
        return;
      }
      const isControl = opcode >= 0x8;
      if (isControl && !fin) {
        this._protocolError("fragmented control frame");
        return;
      }
      if (![0x0, 0x1, 0x2, 0x8, 0x9, 0xa].includes(opcode)) {
        this._protocolError(`unsupported opcode ${opcode}`);
        return;
      }
      let len = b1 & 0x7f;
      let offset = 2;
      if (isControl && len >= 126) {
        this._protocolError("control frame payload exceeds 125 bytes");
        return;
      }
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_WS_FRAME_BYTES)) {
          this._protocolError("frame exceeds 4 MiB limit");
          return;
        }
        len = Number(big);
        offset = 10;
      }
      if (len > MAX_WS_FRAME_BYTES) {
        this._protocolError("frame exceeds 4 MiB limit");
        return;
      }
      if (this.buf.length < offset + len) return;
      const body = this.buf.subarray(offset, offset + len);
      this.buf = this.buf.subarray(offset + len);
      if (opcode === 0x8) {
        this.close();
        return;
      }
      if (opcode === 0x9) {
        this._sendControl(0xa, body);
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode === 0x0) {
        if (!this._inFragment) {
          this._protocolError("unexpected continuation frame");
          return;
        }
        if (fin) this._inFragment = false;
      } else {
        if (this._inFragment) {
          this._protocolError("new data frame while fragmented message open");
          return;
        }
        if (!fin) this._inFragment = true;
      }
      this.emit("data", Buffer.from(body));
    }
  }

  close() {
    if (!this.closed) {
      this.closed = true;
      try {
        this._sendControl(0x8, Buffer.alloc(0));
      } catch {}
      this.sock.end();
      const t = setTimeout(() => {
        if (!this.sock.destroyed) this.sock.destroy();
      }, 1000);
      t.unref?.();
      this.sock.once("close", () => clearTimeout(t));
    }
  }

  abort() {
    this.closed = true;
    this.sock.destroy();
  }
}

async function openWssTransport(targetUrl, { timeoutMs = 15000, caFile = null, env = process.env } = {}) {
  const u = new URL(targetUrl);
  const port = Number(u.port) || 443;
  const host = u.hostname;
  const path = `${u.pathname || "/"}${u.search || ""}`;
  const ca = loadExtraCa(env, caFile);
  const proxyUrl = resolveProxyForUrl(targetUrl, env);

  let rawSocket = null;
  if (proxyUrl) {
    rawSocket = await openHttpConnectTunnel(proxyUrl, host, port, timeoutMs, ca);
  }

  const tlsSock = await new Promise((resolve, reject) => {
    const opts = {
      servername: net.isIP(host) ? undefined : host,
      minVersion: "TLSv1.3",
      ca,
      rejectUnauthorized: true,
    };
    const s = rawSocket ? tls.connect({ ...opts, socket: rawSocket }) : tls.connect({ ...opts, host, port });
    const timer = setTimeout(() => s.destroy(new Error("TLS 1.3 handshake timeout")), timeoutMs);
    s.once("secureConnect", () => {
      clearTimeout(timer);
      resolve(s);
    });
    s.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  const wsKey = crypto.randomBytes(16).toString("base64");
  const expectedAccept = crypto
    .createHash("sha1")
    .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest("base64");

  const hostHdr = port === 443 ? host : `${host}:${port}`;
  const upgradeReq =
    `GET ${path} HTTP/1.1\r\n` +
    `Host: ${hostHdr}\r\n` +
    `Upgrade: websocket\r\n` +
    `Connection: Upgrade\r\n` +
    `Sec-WebSocket-Key: ${wsKey}\r\n` +
    `Sec-WebSocket-Version: 13\r\n\r\n`;

  const leftover = await new Promise((resolve, reject) => {
    let hdrBuf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      tlsSock.destroy();
      reject(new Error("WebSocket upgrade timeout"));
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      tlsSock.removeListener("data", onData);
      tlsSock.removeListener("error", onErr);
    }
    function onErr(err) {
      cleanup();
      reject(err);
    }
    function onData(chunk) {
      hdrBuf = Buffer.concat([hdrBuf, chunk]);
      const idx = hdrBuf.indexOf("\r\n\r\n");
      const headerLen = idx === -1 ? hdrBuf.length : idx;
      if (headerLen > 16384) {
        cleanup();
        tlsSock.destroy();
        reject(new Error("WebSocket upgrade headers too large"));
        return;
      }
      if (idx === -1) return;
      cleanup();
      const hdrText = hdrBuf.subarray(0, idx).toString("latin1");
      const lines = hdrText.split("\r\n");
      if (!/^HTTP\/1\.1 101\b/.test(lines[0] || "")) {
        tlsSock.destroy();
        reject(new Error(`WebSocket upgrade failed: ${(lines[0] || "").slice(0, 80)}`));
        return;
      }
      let accept = "";
      for (const ln of lines.slice(1)) {
        const sep = ln.indexOf(":");
        if (sep > 0 && ln.slice(0, sep).trim().toLowerCase() === "sec-websocket-accept") {
          accept = ln.slice(sep + 1).trim();
        }
      }
      if (accept !== expectedAccept) {
        tlsSock.destroy();
        reject(new Error("WebSocket Sec-WebSocket-Accept mismatch"));
        return;
      }
      resolve(hdrBuf.subarray(idx + 4));
    }
    tlsSock.on("data", onData);
    tlsSock.once("error", onErr);
    tlsSock.write(upgradeReq);
  });

  return new MinimalWsTransport(tlsSock, leftover);
}

async function openTcpTransport(targetUrl, { timeoutMs = 15000 } = {}) {
  const u = new URL(targetUrl);
  const port = Number(u.port) || 4222;
  const host = u.hostname;
  const sock = await new Promise((resolve, reject) => {
    const s = net.connect({ host, port });
    const timer = setTimeout(() => s.destroy(new Error("NATS TCP connect timeout")), timeoutMs);
    s.once("connect", () => {
      clearTimeout(timer);
      s.pause();
      resolve(s);
    });
    s.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
  const emitter = new EventEmitter();
  let started = false;
  sock.on("error", (e) => emitter.emit("error", e));
  sock.on("close", () => emitter.emit("close"));
  emitter.start = () => {
    if (started) return;
    started = true;
    sock.on("data", (c) => emitter.emit("data", c));
    sock.resume();
  };
  emitter.sendBinary = (buf) => sock.write(buf);
  emitter.close = () => {
    sock.end();
    const t = setTimeout(() => {
      if (!sock.destroyed) sock.destroy();
    }, 1000);
    t.unref?.();
    sock.once("close", () => clearTimeout(t));
  };
  emitter.abort = () => sock.destroy();
  return emitter;
}

export class NatsClient extends EventEmitter {
  constructor(transport) {
    super();
    this.transport = transport;
    this.buf = Buffer.alloc(0);
    this.serverInfo = null;
    this.nextSid = 1;
    this.subs = new Map();
    this._pongWaiters = [];
    this._requestWaiters = new Set();
    this._infoWaiter = null;
    this._closing = false;
    this._terminalError = null;
    this.transport.on("data", (c) => this._onBytes(c));
    this.transport.on("error", (e) => this._failAll(e));
    this.transport.on("close", () => {
      if (!this._closing) {
        this._failAll(new Error("NATS connection closed"));
      }
      this.emit("close");
    });
    if (typeof this.transport.start === "function") {
      this.transport.start();
    }
  }

  _failAll(err) {
    if (!this._terminalError) {
      this._terminalError = err;
    }
    const finalErr = this._terminalError;
    if (this._infoWaiter) {
      const w = this._infoWaiter;
      this._infoWaiter = null;
      w.reject(finalErr);
    }
    while (this._pongWaiters.length) {
      this._pongWaiters.shift().reject(finalErr);
    }
    for (const rw of Array.from(this._requestWaiters)) {
      this._requestWaiters.delete(rw);
      rw.reject(finalErr);
    }
    if (this.listenerCount("error") > 0) {
      this.emit("error", finalErr);
    }
  }

  _assertOpen() {
    if (this._terminalError) {
      throw this._terminalError;
    }
    if (this._closing || this.transport.closed) {
      throw new Error("NATS connection closed");
    }
  }

  _protocolAbort(msg) {
    const err = new Error(`NATS protocol error: ${msg}`);
    this.buf = Buffer.alloc(0);
    this._closing = true;
    try {
      this.abort();
    } catch {}
    this._failAll(err);
  }

  _onBytes(chunk) {
    if (this._closing) return;
    if (this.buf.length + chunk.length > MAX_NATS_BUF_BYTES) {
      this._protocolAbort("receive buffer exceeds 4 MiB limit");
      return;
    }
    this.buf = Buffer.concat([this.buf, chunk]);
    while (this.buf.length > 0) {
      const crlf = this.buf.indexOf("\r\n");
      if (crlf === -1) {
        if (this.buf.length > MAX_NATS_LINE_BYTES) {
          this._protocolAbort("control line exceeds 64 KiB limit");
        }
        return;
      }
      if (crlf > MAX_NATS_LINE_BYTES) {
        this._protocolAbort("control line exceeds 64 KiB limit");
        return;
      }
      const line = this.buf.subarray(0, crlf).toString("utf8");
      if (line.startsWith("MSG ") || line.startsWith("HMSG ")) {
        const parts = line.split(" ");
        const isHmsg = parts[0] === "HMSG";
        const validArity = isHmsg ? (parts.length === 5 || parts.length === 6) : (parts.length === 4 || parts.length === 5);
        if (!validArity) {
          this._protocolAbort(`malformed ${parts[0]} header arity`);
          return;
        }
        const subject = parts[1];
        const sid = parts[2];
        let reply = null;
        let hdrStr = "0";
        let totalStr = "0";
        if (isHmsg) {
          if (parts.length === 5) {
            hdrStr = parts[3];
            totalStr = parts[4];
          } else {
            reply = parts[3];
            hdrStr = parts[4];
            totalStr = parts[5];
          }
        } else if (parts.length === 4) {
          totalStr = parts[3];
        } else {
          reply = parts[3];
          totalStr = parts[4];
        }
        if (!NON_NEG_INT_RE.test(hdrStr) || !NON_NEG_INT_RE.test(totalStr)) {
          this._protocolAbort(`invalid ${parts[0]} length token`);
          return;
        }
        const hdrBytes = Number(hdrStr);
        const totalBytes = Number(totalStr);
        if (
          !Number.isSafeInteger(hdrBytes) ||
          !Number.isSafeInteger(totalBytes) ||
          totalBytes > MAX_NATS_MSG_BYTES ||
          hdrBytes > totalBytes
        ) {
          this._protocolAbort(`invalid ${parts[0]} byte bounds`);
          return;
        }
        const need = crlf + 2 + totalBytes + 2;
        if (this.buf.length < need) return;
        if (this.buf[crlf + 2 + totalBytes] !== 0x0d || this.buf[crlf + 2 + totalBytes + 1] !== 0x0a) {
          this._protocolAbort(`${parts[0]} payload missing terminating CRLF`);
          return;
        }
        const bodySlice = this.buf.subarray(crlf + 2, crlf + 2 + totalBytes);
        this.buf = this.buf.subarray(need);
        const headersRaw = isHmsg ? bodySlice.subarray(0, hdrBytes).toString("utf8") : "";
        const payload = isHmsg ? Buffer.from(bodySlice.subarray(hdrBytes)) : Buffer.from(bodySlice);
        const handler = this.subs.get(sid);
        if (handler) handler({ subject, sid, reply, headersRaw, payload });
        continue;
      }
      this.buf = this.buf.subarray(crlf + 2);
      if (line.startsWith("INFO ")) {
        try {
          const parsed = JSON.parse(line.slice(5));
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("INFO payload must be JSON object");
          }
          this.serverInfo = parsed;
        } catch {
          this._protocolAbort("malformed INFO JSON");
          return;
        }
        if (this._infoWaiter) {
          const w = this._infoWaiter;
          this._infoWaiter = null;
          w.resolve(this.serverInfo);
        }
      } else if (line === "PING") {
        this.transport.sendBinary(Buffer.from("PONG\r\n", "utf8"));
      } else if (line === "PONG") {
        if (this._pongWaiters.length) this._pongWaiters.shift().resolve();
      } else if (line.startsWith("-ERR ")) {
        this._failAll(new Error(`NATS server error: ${line.slice(5)}`));
      }
    }
  }

  async connectWithCreds(credsObj, timeoutMs = 15000) {
    this._assertOpen();
    const info = this.serverInfo || await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("timeout waiting for NATS INFO")), timeoutMs);
      this._infoWaiter = {
        resolve: (v) => { clearTimeout(t); resolve(v); },
        reject: (e) => { clearTimeout(t); reject(e); },
      };
    });
    const connectOpts = {
      verbose: false,
      pedantic: false,
      tls_required: false,
      name: "ade-cloud-client",
      lang: "node",
      version: "ade-cloud-1",
      protocol: 1,
      headers: true,
      no_responders: true,
    };
    if (credsObj) {
      connectOpts.jwt = credsObj.jwt;
      connectOpts.nkey = credsObj.nkey;
      if (info.nonce) {
        connectOpts.sig = credsObj.signNonce(info.nonce);
      }
    }
    this.transport.sendBinary(Buffer.from(`CONNECT ${JSON.stringify(connectOpts)}\r\n`, "utf8"));
    await this.flush(timeoutMs);
    return info;
  }

  async flush(timeoutMs = 10000) {
    this._assertOpen();
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("NATS PING/PONG flush timeout")), timeoutMs);
      this._pongWaiters.push({
        resolve: () => { clearTimeout(t); resolve(); },
        reject: (e) => { clearTimeout(t); reject(e); },
      });
      this.transport.sendBinary(Buffer.from("PING\r\n", "utf8"));
    });
  }

  publish(subject, payload, { reply = null, headers = null } = {}) {
    this._assertOpen();
    const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8");
    if (headers && Object.keys(headers).length > 0) {
      let hdrStr = "NATS/1.0\r\n";
      for (const [k, v] of Object.entries(headers)) {
        if (/[\r\n:]/.test(k) || /[\r\n]/.test(String(v))) {
          throw new Error("invalid NATS header character");
        }
        hdrStr += `${k}: ${v}\r\n`;
      }
      hdrStr += "\r\n";
      const hdrBuf = Buffer.from(hdrStr, "utf8");
      const total = hdrBuf.length + data.length;
      const cmd = reply
        ? `HPUB ${subject} ${reply} ${hdrBuf.length} ${total}\r\n`
        : `HPUB ${subject} ${hdrBuf.length} ${total}\r\n`;
      this.transport.sendBinary(Buffer.concat([Buffer.from(cmd, "utf8"), hdrBuf, data, Buffer.from("\r\n")]));
    } else {
      const cmd = reply ? `PUB ${subject} ${reply} ${data.length}\r\n` : `PUB ${subject} ${data.length}\r\n`;
      this.transport.sendBinary(Buffer.concat([Buffer.from(cmd, "utf8"), data, Buffer.from("\r\n")]));
    }
  }

  subscribe(subject, handler) {
    this._assertOpen();
    const sid = String(this.nextSid++);
    this.subs.set(sid, handler);
    this.transport.sendBinary(Buffer.from(`SUB ${subject} ${sid}\r\n`, "utf8"));
    return () => {
      this.subs.delete(sid);
      if (!this._closing && !this._terminalError && !this.transport.closed) {
        this.transport.sendBinary(Buffer.from(`UNSUB ${sid}\r\n`, "utf8"));
      }
    };
  }

  async request(subject, payload, { timeoutMs = 10000, inboxPrefix = "_INBOX", headers = null } = {}) {
    this._assertOpen();
    const reply = `${inboxPrefix}.${crypto.randomBytes(8).toString("hex")}`;
    return new Promise((resolve, reject) => {
      let unsub = null;
      const waiter = {
        reject: (err) => {
          clearTimeout(timer);
          if (unsub) unsub();
          reject(err);
        },
      };
      this._requestWaiters.add(waiter);
      const timer = setTimeout(() => {
        this._requestWaiters.delete(waiter);
        if (unsub) unsub();
        reject(new Error(`NATS request timeout on ${subject}`));
      }, timeoutMs);
      unsub = this.subscribe(reply, (msg) => {
        clearTimeout(timer);
        this._requestWaiters.delete(waiter);
        unsub();
        resolve(msg);
      });
      try {
        this.publish(subject, payload, { reply, headers });
      } catch (err) {
        clearTimeout(timer);
        this._requestWaiters.delete(waiter);
        if (unsub) unsub();
        reject(err);
      }
    });
  }

  async jetstreamPublish(subject, payload, { timeoutMs = 10000, inboxPrefix = "_INBOX", headers = null, expectedStream = null } = {}) {
    const resp = await this.request(subject, payload, { timeoutMs, inboxPrefix, headers });
    if (resp.headersRaw && resp.headersRaw.includes("503")) {
      throw new Error(`JetStream publish unavailable (503 no responders) on ${subject}`);
    }
    let ack;
    try {
      ack = JSON.parse(resp.payload.toString("utf8"));
    } catch {
      throw new Error("JetStream publish ACK is not valid JSON");
    }
    if (!ack || typeof ack !== "object" || Array.isArray(ack)) {
      throw new Error("JetStream publish ACK is malformed");
    }
    if (ack.error) {
      throw new Error(`JetStream publish error: ${ack.error.description || ack.error.code || "rejected"}`);
    }
    if (typeof ack.stream !== "string" || !ack.stream || !Number.isSafeInteger(ack.seq) || ack.seq < 1) {
      throw new Error("JetStream publish ACK missing valid stream or positive seq");
    }
    if (expectedStream && ack.stream !== expectedStream) {
      throw new Error(`JetStream publish ACK stream ${ack.stream} does not match expected ${expectedStream}`);
    }
    return { stream: ack.stream, seq: ack.seq, duplicate: Boolean(ack.duplicate) };
  }

  close() {
    this._closing = true;
    this.transport.close();
  }

  abort() {
    this._closing = true;
    if (typeof this.transport.abort === "function") {
      this.transport.abort();
    } else {
      this.transport.close();
    }
  }
}

export async function connectNats({ serverUrl, credsFile = null, caFile = null, timeoutMs = 15000, env = process.env }) {
  const u = new URL(serverUrl);
  if (u.protocol !== "wss:" && u.protocol !== "nats:") {
    throw new Error(`unsupported NATS URL scheme: ${u.protocol} (expected wss: or nats:)`);
  }
  // Load and validate credentials BEFORE opening any network transport so invalid creds never leak a socket.
  const credsObj = credsFile ? parseNatsCreds(fs.readFileSync(credsFile, "utf8")) : null;
  const transport =
    u.protocol === "wss:"
      ? await openWssTransport(serverUrl, { timeoutMs, caFile, env })
      : await openTcpTransport(serverUrl, { timeoutMs });
  const client = new NatsClient(transport);
  try {
    await client.connectWithCreds(credsObj, timeoutMs);
    return client;
  } catch (err) {
    try {
      client.abort();
    } catch {}
    throw err;
  }
}

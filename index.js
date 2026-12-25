// Minimal web app: / -> ok, /WS -> VLESS over WebSocket, /sub -> base64 subscription.
// No dependencies. UUID and node list come from environment variables so the
// public repo contains no usable credential.
const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || '').toLowerCase();
const WS_PATH = process.env.WS_PATH || '/WS';

function uuidToBytes(uuid) {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex');
}

function loadNodes() {
  // NODES env: "备注|host,备注|host"  (preferred; set on Railway)
  if (process.env.NODES) {
    return process.env.NODES.split(',').map(s => {
      const [name, host] = s.split('|').map(x => x.trim());
      return { name, host };
    }).filter(n => n.name && n.host);
  }
  try {
    return JSON.parse(fs.readFileSync(path.join(__dirname, 'nodes.json'), 'utf8'));
  } catch { return []; }
}

function subscription() {
  const lines = loadNodes().map(({ name, host }) =>
    `vless://${UUID}@${host}:443?encryption=none&security=tls&type=ws&host=${host}&path=${encodeURIComponent(WS_PATH)}#${encodeURIComponent(name)}`
  );
  return Buffer.from(lines.join('\n'), 'utf8').toString('base64');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(subscription());
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  }
});

// ---- WebSocket framing ----
function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
}
function encodeFrame(data, opcode = 2) {
  const len = data.length;
  let head;
  if (len < 126) { head = Buffer.from([0x80 | opcode, len]); }
  else if (len < 65536) { head = Buffer.alloc(4); head[0] = 0x80 | opcode; head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[0] = 0x80 | opcode; head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  return Buffer.concat([head, data]);
}
class FrameParser {
  constructor(onMessage, onPing, onClose) {
    this.buf = Buffer.alloc(0); this.onMessage = onMessage;
    this.onPing = onPing; this.onClose = onClose; this.frag = [];
  }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0, opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < off + 2) return; len = this.buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (this.buf.length < off + 8) return; len = Number(this.buf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (this.buf.length < off + 4) return; mask = this.buf.subarray(off, off + 4); off += 4; }
      if (this.buf.length < off + len) return;
      let payload = Buffer.from(this.buf.subarray(off, off + len));
      this.buf = this.buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      if (opcode === 9) { this.onPing(payload); continue; }
      if (opcode === 8) { this.onClose(); return; }
      if (opcode === 0 || opcode === 1 || opcode === 2) {
        this.frag.push(payload);
        if (fin) { const msg = Buffer.concat(this.frag); this.frag = []; this.onMessage(msg); }
      }
    }
  }
}

// ---- VLESS ----
function parseVlessHeader(buf) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const uuid = buf.subarray(1, 17);
  if (!UUID || !uuid.equals(uuidToBytes(UUID))) return { error: 'bad uuid' };
  let off = 17;
  const addonLen = buf[off]; off += 1 + addonLen;
  if (buf.length < off + 4) return null;
  const cmd = buf[off]; off += 1;
  const port = buf.readUInt16BE(off); off += 2;
  const addrType = buf[off]; off += 1;
  let host;
  if (addrType === 1) { host = [...buf.subarray(off, off + 4)].join('.'); off += 4; }
  else if (addrType === 2) { const l = buf[off]; off += 1; host = buf.subarray(off, off + l).toString(); off += l; }
  else if (addrType === 3) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(buf.readUInt16BE(off + i * 2).toString(16));
    host = parts.join(':'); off += 16;
  } else return { error: 'bad addr type' };
  return { version, cmd, port, host, rest: buf.subarray(off) };
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== WS_PATH || !req.headers['sec-websocket-key']) {
    socket.write('HTTP/1.1 404 Not Found\r\n\r\n'); socket.destroy(); return;
  }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAccept(req.headers['sec-websocket-key'])}\r\n\r\n`
  );
  let target = null, headerDone = false, pending = [];
  const send = (data) => { if (!socket.destroyed) socket.write(encodeFrame(data)); };
  const parser = new FrameParser((msg) => {
    if (!headerDone) {
      const h = parseVlessHeader(msg);
      if (!h || h.error || h.cmd !== 1) { socket.destroy(); return; }
      headerDone = true;
      target = net.connect(h.port, h.host, () => {
        send(Buffer.from([h.version, 0]));
        if (h.rest.length) target.write(h.rest);
        for (const p of pending) target.write(p);
        pending = [];
      });
      target.on('data', send);
      target.on('error', () => socket.destroy());
      target.on('close', () => socket.destroy());
    } else if (target && target.writable) {
      if (target.connecting) pending.push(msg); else target.write(msg);
    }
  }, (p) => { if (!socket.destroyed) socket.write(encodeFrame(p, 10)); },
     () => { if (target) target.destroy(); socket.destroy(); });
  socket.on('data', (c) => parser.push(c));
  socket.on('error', () => { if (target) target.destroy(); });
  socket.on('close', () => { if (target) target.destroy(); });
});

server.listen(PORT, () => console.log(`listening on ${PORT}`));

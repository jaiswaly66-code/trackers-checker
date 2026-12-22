const express = require('express');
const dgram = require('dgram');
const crypto = require('crypto');
const dns = require('dns').promises;
const { URL } = require('url');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.static(__dirname));

const TIMEOUT_MS = 3500;   // 3.5s per attempt (fast + live trackers ke liye kaafi)
const CONCURRENCY = 50;    // 50 parallel checks (fast speed, kam packet drop)
const UDP_RETRIES = 1;     // 1 retry (max 7s per dead tracker instead of 18s)
const dnsCache = new Map();

async function resolveHost(host) {
  if (dnsCache.has(host)) return dnsCache.get(host);
  try {
    const res = await dns.lookup(host, { family: 4 });
    dnsCache.set(host, res.address);
    return res.address;
  } catch {
    dnsCache.set(host, null);
    return null;
  }
}

function checkUdpOnce(ip, port, infoHashHex) {
  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    const infoHash = Buffer.from(infoHashHex, 'hex');
    const peerId = crypto.randomBytes(20);
    let done = false;

    const finish = (status, details) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { socket.close(); } catch {}
      resolve({ status, details });
    };

    const timer = setTimeout(() => finish('FAILED', 'Timeout'), TIMEOUT_MS);

    const txId1 = crypto.randomBytes(4);
    const connReq = Buffer.alloc(16);
    connReq.writeBigUInt64BE(0x41727101980n, 0);
    connReq.writeUInt32BE(0, 8);
    txId1.copy(connReq, 12);

    socket.on('error', (err) => finish('FAILED', err.code || 'Socket Error'));

    socket.on('message', (msg) => {
      if (msg.length >= 16 && msg.readUInt32BE(0) === 0 && msg.subarray(4, 8).equals(txId1)) {
        const connId = msg.subarray(8, 16);
        const txId2 = crypto.randomBytes(4);
        const annReq = Buffer.alloc(98);
        connId.copy(annReq, 0);
        annReq.writeUInt32BE(1, 8);
        txId2.copy(annReq, 12);
        infoHash.copy(annReq, 16);
        peerId.copy(annReq, 36);
        annReq.writeInt32BE(-1, 92);
        annReq.writeUInt16BE(6881, 96);
        socket.send(annReq, port, ip);
      } else if (msg.length >= 20 && msg.readUInt32BE(0) === 1) {
        const leechers = msg.readUInt32BE(12);
        const seeders = msg.readUInt32BE(16);
        finish('SUCCESS', `Live UDP (S:${seeders}, L:${leechers})`);
      }
    });

    socket.send(connReq, port, ip);
  });
}

async function checkUdp(trackerUrl, infoHashHex) {
  let parsed;
  try {
    parsed = new URL(trackerUrl);
  } catch {
    return { status: 'FAILED', details: 'Invalid URL' };
  }

  const host = parsed.hostname;
  const port = parseInt(parsed.port || '80', 10);
  const ip = await resolveHost(host);
  if (!ip) return { status: 'FAILED', details: 'DNS Dead' };

  let lastResult = { status: 'FAILED', details: 'Timeout' };
  for (let attempt = 0; attempt <= UDP_RETRIES; attempt++) {
    lastResult = await checkUdpOnce(ip, port, infoHashHex);
    if (lastResult.status === 'SUCCESS') return lastResult;
    if (lastResult.details !== 'Timeout') return lastResult;
  }
  return lastResult;
}

async function checkHttp(trackerUrl, infoHashHex) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const encodedHash = infoHashHex.match(/.{1,2}/g).map(b => '%' + b).join('');
    const sep = trackerUrl.includes('?') ? '&' : '?';
    const url = `${trackerUrl.replace(/\/+$/, '')}${sep}info_hash=${encodedHash}&peer_id=-NT0001-123456789012&port=6881&uploaded=0&downloaded=0&left=0&compact=1&event=started`;

    const res = await fetch(url, { signal: controller.signal });
    const text = await res.text();
    clearTimeout(timer);

    if (res.status === 200 && !text.toLowerCase().includes('failure reason')) {
      return { status: 'SUCCESS', details: 'Live HTTP 200' };
    }
    return { status: 'FAILED', details: `HTTP ${res.status}` };
  } catch (e) {
    clearTimeout(timer);
    return { status: 'FAILED', details: e.name === 'AbortError' ? 'Timeout' : 'Network Error' };
  }
}

app.post('/check-bulk', async (req, res) => {
  const items = req.body.items || [];
  const results = new Array(items.length);
  let index = 0;

  async function worker() {
    while (index < items.length) {
      const i = index++;
      const { hash, url } = items[i];
      if (!/^[0-9a-fA-F]{40}$/.test(hash)) {
        results[i] = { hash, url, status: 'FAILED', details: 'Invalid Hash' };
        continue;
      }
      const lower = url.toLowerCase();
      let r;
      if (lower.startsWith('udp://')) r = await checkUdp(url, hash);
      else if (lower.startsWith('http://') || lower.startsWith('https://')) r = await checkHttp(url, hash);
      else r = { status: 'FAILED', details: 'Unsupported URL' };

      results[i] = { hash, url, ...r };
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
  res.json({ results });
});

app.listen(PORT, () => console.log(`Team Tracker Checker running on port ${PORT}`));

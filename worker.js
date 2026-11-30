import { connect } from "cloudflare:sockets";

const REDIRECT_URL = "https://devilxitdev.gamer.gd";
const TTL_MS = 20000;
const FIREBASE_DB_URL = "https://devil-56ceb-default-rtdb.firebaseio.com";

// بيانات السيرفر الأصلي (مخفية داخل الـ Worker ولا تُرسل للمستخدم)
const UPSTREAM_HOST = "2.25.5.142";
const UPSTREAM_PORT = 8443;
const UPSTREAM_SNI = "serv.aimhack.shop";
const UPSTREAM_USER = "AMHK-05A3-30BA-0B8D";
const UPSTREAM_PASS = "AMHK-05A3-30BA-0B8D";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "X-Access-Key, X-HTTP-Method-Override, Content-Type",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
};

const tempSubs = new Map();

function pruneExpiredSubs() {
  const now = Date.now();
  for (const [k, v] of tempSubs.entries()) {
    if (now > v.expiresAt) tempSubs.delete(k);
  }
}

function createTempSub(content, expire = 0, key = "") {
  pruneExpiredSubs();
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const token = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  tempSubs.set(token, {
    content: String(content),
    expire: Number(expire) || 0,
    key: String(key || "").trim().toUpperCase(),
    expiresAt: Date.now() + TTL_MS,
  });
  return token;
}

function getValidTempSub(token) {
  pruneExpiredSubs();
  if (!/^[a-f0-9]{48}$/.test(token)) return null;
  const entry = tempSubs.get(token);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    tempSubs.delete(token);
    return null;
  }
  return entry;
}

function consumeTempSub(token) {
  tempSubs.delete(token);
}

function extractHwid(req) {
  return (req.headers.get("hwid") || req.headers.get("x-hwid") || "")
    .trim()
    .toLowerCase();
}

function isHappUserAgent(req) {
  const ua = (req.headers.get("user-agent") || "").trim().toLowerCase();
  return ua.includes("happ");
}

function keyToUuid(key) {
  // تحويل ثابت للمفتاح إلى صيغة UUID صالحة لـ VLESS
  const clean = String(key || "DEFAULT").toUpperCase().replace(/[^A-Z0-9]/g, "");
  let h1 = 0x811c9dc5, h2 = 0x1b873593, h3 = 0x85ebca6b, h4 = 0xc2b2ae35;
  for (let i = 0; i < clean.length; i++) {
    const c = clean.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x01000193) >>> 0;
    h3 = Math.imul(h3 ^ (c * 3), 0x01000193) >>> 0;
    h4 = Math.imul(h4 ^ (c + 17), 0x01000193) >>> 0;
  }
  const hex =
    h1.toString(16).padStart(8, "0") +
    h2.toString(16).padStart(8, "0") +
    h3.toString(16).padStart(8, "0") +
    h4.toString(16).padStart(8, "0");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function buildClientRelayConfig(workerHost, clientUuid) {
  return JSON.stringify({
    remarks: "DevilXit-Relay",
    inbounds: [
      {
        tag: "socks",
        listen: "127.0.0.1",
        port: 10808,
        protocol: "socks",
        settings: { auth: "noauth", udp: true },
        sniffing: {
          enabled: true,
          destOverride: ["http", "tls", "quic"],
          routeOnly: false,
        },
      },
      {
        tag: "http",
        listen: "127.0.0.1",
        port: 10809,
        protocol: "http",
        settings: { auth: "noauth", udp: true },
        sniffing: {
          enabled: true,
          destOverride: ["http", "tls", "quic"],
          routeOnly: false,
        },
      },
    ],
    outbounds: [
      {
        tag: "proxy",
        protocol: "vless",
        settings: {
          vnext: [
            {
              address: workerHost,
              port: 443,
              users: [
                {
                  id: clientUuid,
                  encryption: "none",
                },
              ],
            },
          ],
        },
        streamSettings: {
          network: "ws",
          security: "tls",
          tlsSettings: {
            serverName: workerHost,
          },
          wsSettings: {
            path: "/ws",
            headers: {
              Host: workerHost,
            },
          },
        },
      },
      {
        tag: "direct",
        protocol: "freedom",
      },
    ],
    routing: {
      domainStrategy: "AsIs",
      rules: [
        {
          type: "field",
          domain: [
            "full:clientbp.ggpolarbear.com",
            "full:loginbp.ggpolarbear.com",
            "full:core-bs.ggpolarbear.com",
            "full:core-bs.freefiremobile.com",
            "full:core-tata.freefireind.in",
            "full:core-gmc.freefiremobile.com",
            "full:client.ind.freefiremobile.com",
            "full:client.us.freefiremobile.com",
            "full:sgnetwork.ggblueshark.com",
            "full:menetwork.ggblueshark.com",
            "full:bdnetwork.ggpolarbear.com",
            "full:100067.connect.garena.com",
            "full:100067.msdk.garena.com",
            "full:clientbp.ppmainecoonghj.com",
            "full:loginbp.ppmainecoonghj.com",
            "full:ffmconnect.ppmainecoonghj.com",
            "full:ffmmsdk.ppmainecoonghj.com",
            "regexp:^(clientbp|loginbp|core-[a-z0-9]+|[a-z]+network|ffmconnect|ffmmsdk)\\.",
          ],
          outboundTag: "proxy",
        },
        {
          type: "field",
          ip: [
            "0.0.0.0/24","101.32.114.0/23","101.33.44.0/22","102.217.238.0/24","103.103.244.0/24","103.108.100.0/22","103.117.4.0/22","103.123.54.0/23","103.127.228.0/22","103.16.32.0/22","103.215.127.0/24","103.219.200.0/22","103.237.102.0/23","103.247.204.0/22","103.248.57.0/24","103.248.58.0/23","103.52.145.0/24","103.60.16.0/22","103.62.54.0/24","103.69.179.0/24","104.166.132.0/23","104.166.144.0/22","104.166.148.0/22","104.166.175.0/24","104.166.185.0/24","104.166.191.0/24","107.151.141.0/24","107.151.192.0/24","107.151.193.0/24","107.151.240.0/24","107.151.241.0/24","107.151.242.0/24","124.108.136.0/22","124.108.140.0/23","124.108.149.0/24","124.108.150.0/23","124.108.152.0/21","124.108.160.0/21","124.108.172.0/22","124.108.191.0/24","124.156.200.0/22","124.156.204.0/22","124.158.133.0/24","124.158.134.0/23","124.158.142.0/23","128.1.113.0/24","128.1.189.0/24","128.1.200.0/24","128.1.63.0/24","128.14.102.0/23","128.14.136.0/23","128.14.206.0/24","128.14.38.0/24","128.14.63.0/24","128.14.89.0/24","129.226.144.0/24","129.226.200.0/22","129.226.220.0/22","134.168.233.0/24","134.168.234.0/24","139.180.158.0/24","143.92.112.0/23","143.92.116.0/23","143.92.118.0/24","143.92.120.0/21","148.153.101.0/24","148.153.11.0/24","148.153.112.0/23","148.153.116.0/23","148.153.143.0/24","148.153.168.0/22","148.153.206.0/23","148.153.222.0/24","148.153.246.0/24","148.153.248.0/23","148.153.67.0/24","148.153.84.0/23","148.153.92.0/23","148.222.64.0/20","148.222.80.0/22","148.222.84.0/23","148.222.88.0/21","149.28.55.0/24","15.235.220.0/24","15.235.231.0/24","15.235.233.0/24","150.109.24.0/22","150.129.42.0/24","152.233.63.0/24","154.203.154.0/23","154.206.73.0/24","154.223.134.0/23","154.93.32.0/24","154.93.46.0/24","154.93.86.0/24","154.95.68.0/24","154.95.81.0/24","156.227.242.0/24","156.59.144.0/23","156.59.154.0/24","156.59.194.0/23","156.59.242.0/23","156.59.251.0/24","156.59.64.0/22","156.59.70.0/23","162.128.241.0/24","162.128.242.0/24","162.128.249.0/24","162.128.32.0/24","162.128.54.0/24","162.128.61.0/24","162.128.80.0/24","162.128.82.0/24","163.227.196.0/24","163.53.247.0/24","169.197.96.0/22","185.23.183.0/24","192.169.117.0/24","192.169.124.0/23","193.118.34.0/23","194.26.72.0/24","198.44.169.0/24","199.182.238.0/24","202.181.64.0/23","202.181.67.0/24","202.181.68.0/24","202.181.70.0/23","202.181.72.0/21","202.181.80.0/21","202.73.16.0/21","202.81.100.0/23","202.81.104.0/21","202.81.112.0/20","202.81.96.0/22","204.3.212.0/24","207.148.69.0/24","210.17.80.0/24","23.236.112.0/23","23.251.37.0/24","23.251.41.0/24","23.251.51.0/24","23.251.61.0/24","23.90.133.0/24","23.90.134.0/24","23.90.141.0/24","34.126.122.0/24","34.126.175.0/24","34.126.239.0/24","34.126.81.0/24","34.87.109.0/24","34.87.170.0/24","34.87.24.0/24","35.185.188.0/24","35.187.246.0/24","35.198.211.0/24","35.198.221.0/24","38.54.120.0/24","38.54.21.0/24","38.54.44.0/23","38.54.70.0/24","38.54.78.0/23","43.128.121.0/24","43.129.35.0/24","43.129.43.0/24","43.133.146.0/24","43.133.150.0/24","43.133.153.0/24","43.133.154.0/24","43.133.40.0/24","43.133.41.0/24","43.134.101.0/24","43.134.103.0/24","43.134.118.0/24","43.134.168.0/24","43.134.170.0/24","43.134.182.0/24","43.134.232.0/24","43.134.233.0/24","43.134.241.0/24","43.134.28.0/24","43.134.45.0/24","43.134.64.0/24","43.134.90.0/24","43.134.94.0/24","43.152.104.0/24","43.152.105.0/24","43.153.208.0/24","43.153.209.0/24","43.153.215.0/24","43.156.134.0/24","43.156.14.0/24","43.156.141.0/24","43.156.151.0/24","43.156.167.0/24","43.156.177.0/24","43.156.199.0/24","43.156.200.0/24","43.156.203.0/24","43.156.205.0/24","43.156.209.0/24","43.156.26.0/24","43.156.31.0/24","43.156.40.0/24","43.156.7.0/24","43.157.195.0/24","43.157.197.0/24","43.157.200.0/24","43.157.204.0/24","43.157.206.0/24","43.157.208.0/24","43.157.209.0/24","43.157.210.0/24","43.157.211.0/24","43.157.224.0/24","43.157.227.0/24","43.157.228.0/24","43.157.230.0/24","43.157.242.0/24","43.157.250.0/24","43.157.251.0/24","43.163.105.0/24","43.163.108.0/24","43.163.119.0/24","43.163.126.0/24","43.163.88.0/24","43.163.96.0/24","43.173.0.0/23","43.173.170.0/24","43.173.171.0/24","43.173.2.0/23","43.173.29.0/24","43.252.184.0/22","43.252.210.0/24","45.119.216.0/22","45.119.240.0/22","45.121.212.0/24","45.251.28.0/22","59.153.158.0/24","60.199.50.0/24","66.253.15.0/24","82.200.131.0/24","98.96.251.0/24","98.98.12.0/22","98.98.140.0/23","98.98.162.0/24","98.98.189.0/24","98.98.220.0/23","98.98.29.0/24","98.98.32.0/24","98.98.33.0/24","98.98.34.0/24",
          ],
          outboundTag: "proxy",
        },
        {
          type: "field",
          network: "tcp",
          port: "39000-39999",
          outboundTag: "proxy",
        },
        {
          type: "field",
          network: "udp",
          port: "10000-10999",
          outboundTag: "proxy",
        },
        {
          type: "field",
          domain: [
            "full:event-vodka.freefireind.in",
            "full:indevent.ggblueshark.com",
            "full:sgevent.ggblueshark.com",
            "full:meevent.ggblueshark.com",
            "full:thevent.ggblueshark.com",
            "full:sacevent.ggblueshark.com",
            "full:idevent.ggblueshark.com",
            "full:bdevent.ggpolarbear.com",
            "regexp:event\\.gg(blueshark|polarbear)\\.com$",
            "full:gin.freefireind.in",
            "full:gin.freefiremobile.com",
            "full:vodka.freefireind.in",
            "full:dl.castle.freefiremobile.com",
            "full:dl.cdn.freefiremobile.com",
            "full:dl-core.cdn.freefiremobile.com",
            "full:dl.gmc.freefiremobile.com",
            "full:dl.aw.freefiremobile.com",
            "full:dl.dir.freefiremobile.com",
            "full:dl.bs.freefiremobile.com",
            "full:dl.ak.freefiremobile.com",
            "full:dl-sg-production.freefiremobile.com",
            "full:dl-tata.freefireind.in",
            "full:dl-bs.ggpolarbear.com",
            "domain:freefiremobile-a.akamaihd.net",
            "full:client.aimhack.shop",
          ],
          outboundTag: "direct",
        },
        {
          type: "field",
          network: "tcp,udp",
          outboundTag: "direct",
        },
      ],
    },
  });
}

function buildAnnounceResponse(
  message,
  title = "HWID MISMATCH⛔",
  nodeRemark = "RESET YOUR KEY",
) {
  const announceB64 = btoa(unescape(encodeURIComponent(message)));
  const titleB64 = btoa(unescape(encodeURIComponent(title)));

  const fakeSub = JSON.stringify({
    remarks: nodeRemark,
    inbounds: [
      {
        tag: "socks",
        listen: "127.0.0.1",
        port: 10808,
        protocol: "socks",
        settings: { auth: "noauth", udp: true },
      },
    ],
    outbounds: [
      {
        tag: "proxy",
        protocol: "socks",
        settings: {
          servers: [
            {
              address: "127.0.0.1",
              port: 65535,
              users: [{ user: "RESET-YOUR-KEY", pass: "RESET-YOUR-KEY" }],
            },
          ],
        },
      },
    ],
    routing: {
      domainStrategy: "AsIs",
      rules: [{ type: "field", network: "tcp,udp", outboundTag: "proxy" }],
    },
  });

  return new Response(fakeSub, {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Profile-Title": `base64:${titleB64}`,
      "announce": `base64:${announceB64}`,
      ...CORS_HEADERS,
    },
  });
}

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function uuidBytesToString(bytes) {
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

async function isUuidAllowed(uuidStr, env) {
  const dbSecret = encodeURIComponent((env.FIREBASE_DB_SECRET || "").trim());
  if (!dbSecret) return false;
  const res = await fetch(`${FIREBASE_DB_URL}/keys.json?auth=${dbSecret}`);
  if (!res.ok) return false;
  const allKeys = await res.json();
  if (!allKeys || typeof allKeys !== "object") return false;

  const nowSec = Math.floor(Date.now() / 1000);
  for (const [k, data] of Object.entries(allKeys)) {
    if (!data || typeof data !== "object") continue;
    if (keyToUuid(k) === uuidStr) {
      if (data.Banned === true || data.active === false) return false;
      let exp = Number(data.expiry || 0);
      let act = Number(data.activated_at || 0);
      if (exp > 1e12) exp = Math.floor(exp / 1000);
      if (act > 1e12) act = Math.floor(act / 1000);
      const actualExp = exp > 0 && exp < 1000000000 ? (act > 0 ? act + exp : 0) : exp;
      if (actualExp > 0 && nowSec >= actualExp) return false;
      return true;
    }
  }
  return false;
}

function parseVlessHeader(buf) {
  if (buf.byteLength < 24) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const version = buf[0];
  const uuid = uuidBytesToString(buf.subarray(1, 17));
  const addonsLen = buf[17];
  let offset = 18 + addonsLen;
  if (buf.byteLength < offset + 4) return null;

  const cmd = buf[offset]; // 1 = TCP, 2 = UDP
  const targetPort = view.getUint16(offset + 1, false);
  const atyp = buf[offset + 3];
  offset += 4;

  let targetHost = "";
  if (atyp === 1) {
    if (buf.byteLength < offset + 4) return null;
    targetHost = `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
    offset += 4;
  } else if (atyp === 2) {
    const len = buf[offset];
    offset += 1;
    if (buf.byteLength < offset + len) return null;
    targetHost = new TextDecoder().decode(buf.subarray(offset, offset + len));
    offset += len;
  } else if (atyp === 3) {
    if (buf.byteLength < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(view.getUint16(offset + i, false).toString(16));
    }
    targetHost = parts.join(":");
    offset += 16;
  } else {
    return null;
  }

  return {
    version,
    uuid,
    cmd,
    targetHost,
    targetPort,
    payloadOffset: offset,
  };
}

async function readExact(reader, buffer, needed) {
  let out = buffer;
  while (out.length < needed) {
    const { value, done } = await reader.read();
    if (done || !value) throw new Error("Unexpected EOF during SOCKS5 handshake");
    const merged = new Uint8Array(out.length + value.length);
    merged.set(out, 0);
    merged.set(value, out.length);
    out = merged;
  }
  return out;
}

async function openUpstreamSocks5(targetHost, targetPort) {
  // 1. اتصال TCP + TLS بسيرفر Aimhack الأصلي
  const socket = connect(
    { hostname: UPSTREAM_HOST, port: UPSTREAM_PORT },
    { secureTransport: "on", allowHalfOpen: false },
  );

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  let buf = new Uint8Array(0);

  // 2. مصافحة SOCKS5 الأولية (دعم Username/Password)
  await writer.write(new Uint8Array([0x05, 0x01, 0x02]));
  buf = await readExact(reader, buf, 2);
  if (buf[0] !== 0x05 || buf[1] !== 0x02) {
    throw new Error("SOCKS5 auth method rejected");
  }
  buf = buf.subarray(2);

  // 3. إرسال اسم المستخدم وكلمة المرور المخفيين
  const enc = new TextEncoder();
  const uBytes = enc.encode(UPSTREAM_USER);
  const pBytes = enc.encode(UPSTREAM_PASS);
  const authPacket = new Uint8Array(3 + uBytes.length + pBytes.length);
  authPacket[0] = 0x01;
  authPacket[1] = uBytes.length;
  authPacket.set(uBytes, 2);
  authPacket[2 + uBytes.length] = pBytes.length;
  authPacket.set(pBytes, 3 + uBytes.length);
  await writer.write(authPacket);

  buf = await readExact(reader, buf, 2);
  if (buf[1] !== 0x00) {
    throw new Error("SOCKS5 authentication failed");
  }
  buf = buf.subarray(2);

  // 4. إرسال طلب CONNECT للوجهة النهائية
  const hostBytes = enc.encode(targetHost);
  const reqPacket = new Uint8Array(7 + hostBytes.length);
  reqPacket[0] = 0x05;
  reqPacket[1] = 0x01; // CONNECT
  reqPacket[2] = 0x00;
  reqPacket[3] = 0x03; // Domain
  reqPacket[4] = hostBytes.length;
  reqPacket.set(hostBytes, 5);
  reqPacket[5 + hostBytes.length] = (targetPort >> 8) & 0xff;
  reqPacket[6 + hostBytes.length] = targetPort & 0xff;
  await writer.write(reqPacket);

  buf = await readExact(reader, buf, 4);
  if (buf[1] !== 0x00) {
    throw new Error(`SOCKS5 connect failed: ${buf[1]}`);
  }
  const repAtyp = buf[3];
  let addrLen = 0;
  if (repAtyp === 1) addrLen = 4;
  else if (repAtyp === 3) {
    buf = await readExact(reader, buf, 5);
    addrLen = 1 + buf[4];
  } else if (repAtyp === 4) addrLen = 16;

  buf = await readExact(reader, buf, 4 + addrLen + 2);
  const leftover = buf.subarray(4 + addrLen + 2);

  return { socket, writer, reader, leftover };
}

function handleVlessWebSocket(req, env) {
  const pair = new WebSocketPair();
  const [clientWs, serverWs] = Object.values(pair);
  serverWs.accept();

  let upstreamWriter = null;
  let initialized = false;
  let closed = false;

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { serverWs.close(); } catch {}
    try { upstreamWriter?.close(); } catch {}
  };

  serverWs.addEventListener("message", async (event) => {
    try {
      const chunk =
        event.data instanceof ArrayBuffer
          ? new Uint8Array(event.data)
          : new TextEncoder().encode(String(event.data));

      if (!initialized) {
        initialized = true;
        const parsed = parseVlessHeader(chunk);
        if (!parsed || parsed.cmd !== 1) {
          closeAll();
          return;
        }

        const allowed = await isUuidAllowed(parsed.uuid, env);
        if (!allowed) {
          closeAll();
          return;
        }

        const { writer, reader, leftover } = await openUpstreamSocks5(
          parsed.targetHost,
          parsed.targetPort,
        );
        upstreamWriter = writer;

        // إرسال ترويسة استجابة VLESS أولاً + البيانات المتبقية
        let sentVlessHeader = false;
        const sendToClient = (data) => {
          if (!sentVlessHeader) {
            sentVlessHeader = true;
            const out = new Uint8Array(2 + data.length);
            out[0] = parsed.version;
            out[1] = 0x00;
            out.set(data, 2);
            serverWs.send(out);
          } else {
            serverWs.send(data);
          }
        };

        if (leftover.length > 0) {
          sendToClient(leftover);
        }

        const initialPayload = chunk.subarray(parsed.payloadOffset);
        if (initialPayload.length > 0) {
          await upstreamWriter.write(initialPayload);
        }

        (async () => {
          try {
            while (!closed) {
              const { value, done } = await reader.read();
              if (done) break;
              if (value && value.length > 0) {
                sendToClient(value);
              }
            }
          } catch {} finally {
            closeAll();
          }
        })();
      } else if (upstreamWriter) {
        await upstreamWriter.write(chunk);
      }
    } catch {
      closeAll();
    }
  });

  serverWs.addEventListener("close", closeAll);
  serverWs.addEventListener("error", closeAll);

  return new Response(null, { status: 101, webSocket: clientWs });
}

export default {
  async fetch(req, env) {
    try {
      if (req.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      const url = new URL(req.url);

      // 1. نفق WebSocket للاتصال الفعلي (مخفي عن المستخدم)
      if (
        url.pathname === "/ws" &&
        (req.headers.get("Upgrade") || "").toLowerCase() === "websocket"
      ) {
        return handleVlessWebSocket(req, env);
      }

      // 2. مسار جلب الاشتراك المؤقت داخل Happ
      if (url.pathname === "/s" && req.method === "GET") {
        if (!isHappUserAgent(req)) {
          return new Response("Forbidden", {
            status: 403,
            headers: {
              "Cache-Control": "no-store, no-cache, must-revalidate",
              ...CORS_HEADERS,
            },
          });
        }

        const token = (url.searchParams.get("t") || "").trim().toLowerCase();
        const entry = getValidTempSub(token);
        if (!entry) {
          return new Response("Token Expired or Already Used", {
            status: 410,
            headers: {
              "Cache-Control": "no-store, no-cache, must-revalidate",
              ...CORS_HEADERS,
            },
          });
        }

        const reqHwid = extractHwid(req);
        if (!reqHwid || !/^[a-f0-9]{8,64}$/i.test(reqHwid)) {
          return buildAnnounceResponse(
            "HWID Missing or Invalid: Open this subscription inside Happ on your bound device.",
          );
        }

        if (entry.key) {
          const dbSecret = encodeURIComponent(
            (env.FIREBASE_DB_SECRET || "").trim(),
          );
          const encodedKey = encodeURIComponent(entry.key);
          const keyEndpoint = `${FIREBASE_DB_URL}/keys/${encodedKey}.json?auth=${dbSecret}`;

          const keyRes = await fetch(keyEndpoint);
          const keyData = keyRes.ok ? await keyRes.json() : null;

          if (!keyData || typeof keyData !== "object") {
            return buildAnnounceResponse("Invalid Key or Subscription.");
          }

          if (keyData.Banned === true || keyData.active === false) {
            return buildAnnounceResponse("Key Disabled or Banned.");
          }

          const boundHwid = String(keyData.hwid || "").trim().toLowerCase();

          if (!boundHwid) {
            const saveRes = await fetch(
              `${FIREBASE_DB_URL}/keys/${encodedKey}/hwid.json?auth=${dbSecret}`,
              {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(reqHwid),
              },
            );
            if (!saveRes.ok) {
              return jsonRes({ error: "Failed to bind HWID" }, 502);
            }
          } else if (boundHwid !== reqHwid) {
            return buildAnnounceResponse(
              "HWID Mismatch: This subscription is locked to another device. Ask the seller to reset HWID.",
            );
          }
        }

        // حذف التوكن فقط بعد التحقق الناجح وتسليم الاشتراك
        consumeTempSub(token);

        const headers = {
          "Content-Type": "application/json; charset=utf-8",
          "Profile-Title": "DEVILXIT CLIENT",
          "Profile-Update-Interval": "24",
          "Cache-Control": "no-store, no-cache, must-revalidate",
          ...CORS_HEADERS,
        };
        if (entry.expire > 0) {
          headers["Subscription-Userinfo"] =
            `upload=0; download=0; total=0; expire=${entry.expire}`;
        }

        return new Response(entry.content, { status: 200, headers });
      }

      const providedKey = (req.headers.get("X-Access-Key") || "").trim();
      const acceptHeader = req.headers.get("Accept") || "";

      if (
        req.method === "GET" &&
        !providedKey &&
        acceptHeader.includes("text/html")
      ) {
        return Response.redirect(REDIRECT_URL, 302);
      }

      const expectedKey = (env.ACCESS_KEY || "").trim();
      if (!expectedKey || expectedKey.length < 5) {
        return new Response("Server misconfigured", {
          status: 500,
          headers: CORS_HEADERS,
        });
      }

      if (!providedKey || providedKey !== expectedKey) {
        return new Response("Forbidden: Invalid Access Key", {
          status: 403,
          headers: CORS_HEADERS,
        });
      }

      if (url.pathname === "/auth/admin" && req.method === "POST") {
        return await verifyAdminPassword(req, env);
      }

      if (url.pathname === "/encrypt" && req.method === "POST") {
        return await encryptSubscriptionUrl(req, url);
      }

      const methodOverride = req.headers.get("X-HTTP-Method-Override");
      const actualMethod = methodOverride
        ? methodOverride.toUpperCase()
        : req.method;

      url.host = "devil-56ceb-default-rtdb.firebaseio.com";
      url.searchParams.set("auth", env.FIREBASE_DB_SECRET || "");

      const newHeaders = new Headers();
      newHeaders.set("Content-Type", "application/json");

      const modifiedRequest = new Request(url.toString(), {
        method: actualMethod,
        headers: newHeaders,
        body: ["GET", "HEAD"].includes(actualMethod)
          ? undefined
          : await req.text(),
        redirect: "follow",
      });

      const response = await fetch(modifiedRequest);
      const bodyText = await response.text();
      return new Response(bodyText, {
        status: response.status,
        headers: {
          "Content-Type":
            response.headers.get("content-type") || "application/json",
          ...CORS_HEADERS,
        },
      });
    } catch (error) {
      return jsonRes(
        {
          error: "Worker top-level error",
          detail: String(error?.message || error),
        },
        500,
      );
    }
  },
};

async function encryptSubscriptionUrl(req, reqUrl) {
  try {
    const rawBody = await req.text();
    let body = {};
    try {
      body = rawBody ? JSON.parse(rawBody) : {};
    } catch {
      return jsonRes({ error: "Invalid JSON body", rawBody }, 400);
    }

    const expire = Number(body?.expire || 0);
    const key = typeof body?.key === "string" ? body.key.trim().toUpperCase() : "";
    const clientUuid = keyToUuid(key);

    // توليد كونفيغ الوسيط تلقائياً باسم نطاق الـ Worker والـ UUID الخاص بالمفتاح
    const subContent = buildClientRelayConfig(reqUrl.hostname, clientUuid);
    const token = createTempSub(subContent, expire, key);
    const targetUrl = `${reqUrl.origin}/s?t=${token}`;

    const apiRes = await fetch("https://crypto.happ.su/api-v2.php", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0",
      },
      body: JSON.stringify({ url: targetUrl }),
    });

    const rawText = await apiRes.text();
    let parsed = null;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }

    const encrypted =
      (parsed &&
        (parsed.encrypted_link ||
          parsed.encrypted_url ||
          parsed.url ||
          parsed.crypt_url ||
          parsed.data)) ||
      (rawText.trim().startsWith("happ://") ? rawText.trim() : null);

    if (!apiRes.ok || typeof encrypted !== "string" || !encrypted.trim()) {
      return jsonRes(
        {
          error: "Upstream encrypt failed",
          status: apiRes.status,
          raw: rawText.slice(0, 300),
        },
        502,
      );
    }

    return jsonRes({ url: encrypted.trim() }, 200);
  } catch (error) {
    return jsonRes(
      { error: "Encrypt fetch error", detail: String(error?.message || error) },
      502,
    );
  }
}

async function verifyAdminPassword(req, env) {
  try {
    const body = await req.json();
    const provided = String(body?.password || "").trim();
    const adminPass = String(env.ADMIN_PASSWORD || "").trim();

    if (!adminPass) {
      return jsonRes({ success: false, error: "Not configured" }, 500);
    }
    if (provided === adminPass) {
      return jsonRes({ success: true }, 200);
    }
    return jsonRes({ success: false, error: "Invalid password" }, 401);
  } catch {
    return jsonRes({ success: false }, 400);
  }
}

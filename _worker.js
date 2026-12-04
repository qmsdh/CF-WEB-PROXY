/**
 * CF-WEB-PROXY — Cloudflare Pages (_worker.js) / Workers 单文件网页代理加速站（KV 多节点后台版）
 *
 * 为什么采用 KV 存储而非环境变量？
 * - 无需配置任何敏感环境变量（无需 PROXYIP/SOCKS5 等变量），避免 Cloudflare Pages 二次部署受限
 * - 所有 ProxyIP / William TXT / SOCKS5 / HTTP 节点均保存在 KV 中，通过网页后台随时增删改、批量导入、测速、设默认
 * - 前端首页可直接下拉/点选任意已启用节点，选中后自动带节点访问并贯穿全站静态/动态资源与重定向
 *
 * 部署方式（Cloudflare Pages）：
 * 1. 将本文件命名为 `_worker.js` 放在根目录部署到 Cloudflare Pages（Direct Upload 或 Git 仓库）
 * 2. Pages 项目 -> Settings -> Bindings -> 添加 KV 命名空间绑定，变量名填写：`EDGE_KV`
 *    （也自动兼容 `APP_KV` / `KV`；绑定后重新部署一次即可，以后修改节点完全无需再部署）
 * 3. 可选环境变量（不填也可直接用，首次登录后在后台修改密码即可）：
 *    - ADMIN_USER  (默认 admin)
 *    - ADMIN_PASS  (默认 admin123)
 *    - AUTH_SECRET (可选，未填时自动生成 32 字节随机密钥并持久化在 KV)
 *
 * 核心路由与 ProxyIP 引擎（与参考 _worker.js 完全一致）：
 * - 非 CF 网站（如 GitHub、普通独立站等）：Worker 原生直连，流式零缓冲转发
 * - CF 托管网站（命中 CF 官方 IPv4/IPv6 CIDR、.pages.dev/.workers.dev/.cloudflare.com
 *   或直连触发 522/530/1003 拦截）：自动走当前选中（或默认）节点的 ProxyIP + 纯 WebCrypto RFC 8446 TLS 1.3 客户端
 *   （P-256 + HKDF-SHA256 + AES-128-GCM），携带真实目标域名 SNI 直通 CF 边缘！
 */

import { connect } from 'cloudflare:sockets';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

const KV_STATE_KEY = 'edgeaccel_state_v1';
const ADMIN_COOKIE_NAME = '__edgeaccel_admin';
const NODE_COOKIE_NAME = '__edgeaccel_node';
const ORIGIN_COOKIE_NAME = '__edgeaccel_origin';
const TOKEN_TTL_SEC = 86400 * 7;

// ============================================================================
// 基础字节、加密与认证工具（纯 Web Crypto API）
// ============================================================================
function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function findSequence(buf, seq) {
  outer: for (let i = 0; i <= buf.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (buf[i + j] !== seq[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function u16be(n) {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}

function u24be(n) {
  return new Uint8Array([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(byteLen = 16) {
  const b = new Uint8Array(byteLen);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

function timingSafeEqual(a, b) {
  const sa = String(a || '');
  const sb = String(b || '');
  if (sa.length !== sb.length) return false;
  let diff = 0;
  for (let i = 0; i < sa.length; i++) {
    diff |= sa.charCodeAt(i) ^ sb.charCodeAt(i);
  }
  return diff === 0;
}

function base64EncodeUtf8(str) {
  const bytes = encoder.encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64DecodeUtf8(b64) {
  const bin = atob(b64);
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return decoder.decode(bytes);
}

async function hashPassword(password, salt = randomHex(16)) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: encoder.encode(salt), iterations: 60000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return `pbkdf2$${salt}$${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.startsWith('pbkdf2$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const computed = await hashPassword(password, parts[1]);
  return timingSafeEqual(computed, storedHash);
}

async function hmacSign(payload, secret) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

async function makeAuthToken(username, secret) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL_SEC;
  const payload = base64EncodeUtf8(JSON.stringify({ u: username, exp }));
  const sig = await hmacSign(payload, secret);
  return `${payload}.${sig}`;
}

async function verifyAuthToken(token, state, env) {
  if (!token || !token.includes('.')) return false;
  const idx = token.indexOf('.');
  const payload = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const secret = env?.AUTH_SECRET || state.secret;
  const expected = await hmacSign(payload, secret);
  if (!timingSafeEqual(expected, sig)) return false;
  try {
    const decoded = JSON.parse(base64DecodeUtf8(payload));
    if (!decoded || !decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) return false;
    return decoded.u === state.admin.username;
  } catch {
    return false;
  }
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toAsciiHeaderValue(str) {
  return String(str || '').replace(/[^\x20-\x7e]/g, (ch) => encodeURIComponent(ch));
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort('timeout'), timeoutMs);
  try {
    return await fetch(url, { ...opts, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// ============================================================================
// KV 存储层（内置同 Isolate 写入修订缓存，防止 CF KV 60 秒最终一致性回滚）
// ============================================================================
const isolateStateCaches = new Map();

function getKvBinding(env) {
  return env?.EDGE_KV || env?.APP_KV || env?.KV || null;
}

function getStateCacheKey(env) {
  const kv = getKvBinding(env);
  return String(kv?.__cacheNamespace || 'default');
}

async function defaultState(env) {
  const defaultUser = String(env?.ADMIN_USER || 'admin').trim() || 'admin';
  const defaultPass = String(env?.ADMIN_PASS || 'admin123');
  return {
    _rev: 0,
    secret: env?.AUTH_SECRET || randomHex(32),
    admin: {
      username: defaultUser,
      passwordHash: await hashPassword(defaultPass),
      isDefaultPass: !env?.ADMIN_PASS && defaultPass === 'admin123',
    },
    settings: {
      siteTitle: 'CF-WEB-PROXY',
      siteSubtitle: '全静态/动态资源自动代理 · 非 CF 站点原生直连，CF 托管站点自动走所选 ProxyIP + 纯 JS TLS 1.3 出口',
      timeoutSec: 15,
      allowUserSelectNode: true,
      autoFailover: true,
      defaultNodeId: '',
    },
    nodes: [],
  };
}

function normalizeNode(n) {
  return {
    id: String(n?.id || `n_${randomHex(6)}`),
    name: String(n?.name || '未命名节点').trim().slice(0, 60) || '未命名节点',
    region: String(n?.region || '').trim().toUpperCase().slice(0, 16),
    address: String(n?.address || '').trim(),
    enabled: n?.enabled !== false,
    remark: String(n?.remark || '').trim().slice(0, 120),
    createdAt: Number(n?.createdAt || Math.floor(Date.now() / 1000)),
    lastTest: n?.lastTest && typeof n.lastTest === 'object' ? n.lastTest : null,
  };
}

function normalizeStateData(parsed, def) {
  const out = parsed && typeof parsed === 'object' ? parsed : {};
  out._rev = Number(out._rev || 0);
  out.settings = { ...def.settings, ...(out.settings || {}) };
  out.settings.timeoutSec = Math.max(5, Math.min(30, Number(out.settings.timeoutSec || 15)));
  out.settings.allowUserSelectNode = out.settings.allowUserSelectNode !== false;
  out.settings.autoFailover = out.settings.autoFailover !== false;
  out.settings.defaultNodeId = String(out.settings.defaultNodeId || '');
  if (!out.secret) out.secret = def.secret;
  if (!out.admin?.username || !out.admin?.passwordHash) out.admin = def.admin;
  out.nodes = Array.isArray(out.nodes) ? out.nodes.map(normalizeNode).filter((n) => n.address) : [];

  // 若默认节点不存在或被删，自动指向首个启用节点
  if (out.settings.defaultNodeId && !out.nodes.some((n) => n.id === out.settings.defaultNodeId)) {
    const firstEnabled = out.nodes.find((n) => n.enabled);
    out.settings.defaultNodeId = firstEnabled ? firstEnabled.id : '';
  }
  return out;
}

async function loadState(env) {
  const kv = getKvBinding(env);
  if (!kv) {
    return { data: await defaultState(env), kvBound: false };
  }
  const cacheKey = getStateCacheKey(env);
  const cached = isolateStateCaches.get(cacheKey);
  try {
    const raw = await kv.get(KV_STATE_KEY);
    if (!raw) {
      if (cached && Date.now() - cached.savedAt < 90000) {
        return { data: JSON.parse(cached.raw), kvBound: true };
      }
      const init = await defaultState(env);
      const initRaw = JSON.stringify(init);
      await kv.put(KV_STATE_KEY, initRaw);
      isolateStateCaches.set(cacheKey, { rev: init._rev, raw: initRaw, savedAt: Date.now() });
      return { data: init, kvBound: true };
    }
    const parsed = JSON.parse(raw);
    const kvRev = Number(parsed?._rev || 0);
    if (cached && kvRev < cached.rev && Date.now() - cached.savedAt < 120000) {
      return { data: JSON.parse(cached.raw), kvBound: true };
    }
    const def = await defaultState(env);
    const normalized = normalizeStateData(parsed, def);
    isolateStateCaches.set(cacheKey, { rev: normalized._rev, raw: JSON.stringify(normalized), savedAt: Date.now() });
    return { data: normalized, kvBound: true };
  } catch {
    if (cached) {
      return { data: JSON.parse(cached.raw), kvBound: true };
    }
    return { data: await defaultState(env), kvBound: true };
  }
}

async function saveState(env, data) {
  const kv = getKvBinding(env);
  if (!kv) return false;
  const cacheKey = getStateCacheKey(env);
  const cached = isolateStateCaches.get(cacheKey);
  const prevRev = Math.max(Number(data._rev || 0), Number(cached?.rev || 0));
  data._rev = prevRev + 1;
  const raw = JSON.stringify(data);
  await kv.put(KV_STATE_KEY, raw);
  isolateStateCaches.set(cacheKey, { rev: data._rev, raw, savedAt: Date.now() });
  return true;
}

// ============================================================================
// IP 工具与 Cloudflare 官方网段识别（仅 CF 目标走 ProxyIP）
// ============================================================================
function isIPv4(s) {
  return /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(String(s || '').trim());
}

function isIPv6(s) {
  const c = String(s || '').trim().replace(/^\[|\]$/g, '');
  return c.includes(':') && /^[0-9a-fA-F:]+$/.test(c);
}

function isIp(s) {
  return isIPv4(s) || isIPv6(s);
}

function isPrivateIp(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (isIPv4(clean)) {
    const p = clean.split('.').map(Number);
    return (
      p[0] === 0
      || p[0] === 10
      || p[0] === 127
      || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
      || (p[0] === 169 && p[1] === 254)
      || (p[0] === 172 && p[1] >= 16 && p[1] <= 31)
      || (p[0] === 192 && p[1] === 168)
    );
  }
  const lower = clean.toLowerCase();
  return lower === '::1' || lower === '::' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:');
}

function ipv4ToInt(ip) {
  const p = ip.split('.').map(Number);
  return (((p[0] << 24) >>> 0) + ((p[1] << 16) >>> 0) + ((p[2] << 8) >>> 0) + (p[3] >>> 0)) >>> 0;
}

function ipv4ToBytes(ip) {
  return Uint8Array.from(ip.split('.').map((n) => Number(n) & 0xff));
}

function ipv6ToBytes(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '');
  const parts = clean.split('::');
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const full = [...left, ...Array(missing).fill('0'), ...right];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(full[i] || '0', 16) || 0;
    out[i * 2] = (val >> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

const CF_IPV4_CIDRS = [
  ['173.245.48.0', 20], ['103.21.244.0', 22], ['103.22.200.0', 22], ['103.31.4.0', 22],
  ['141.101.64.0', 18], ['108.162.192.0', 18], ['190.93.240.0', 20], ['188.114.96.0', 20],
  ['197.234.240.0', 22], ['198.41.128.0', 17], ['162.158.0.0', 15], ['104.16.0.0', 13],
  ['104.24.0.0', 14], ['172.64.0.0', 13], ['131.0.72.0', 22], ['1.1.1.0', 24], ['1.0.0.0', 24],
].map(([net, bits]) => ({
  net: ipv4ToInt(net),
  mask: bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0),
}));

const CF_IPV6_CIDRS = [
  ['2400:cb00::', 32], ['2606:4700::', 32], ['2803:f800::', 32],
  ['2405:b500::', 32], ['2405:8100::', 32], ['2a06:98c0::', 29], ['2c0f:f248::', 32],
].map(([net, bits]) => ({ bytes: ipv6ToBytes(net), bits }));

function isCloudflareIp(ip) {
  const clean = String(ip || '').trim().replace(/^\[|\]$/g, '');
  if (!clean) return false;
  if (isIPv4(clean)) {
    const val = ipv4ToInt(clean);
    return CF_IPV4_CIDRS.some((c) => ((val & c.mask) >>> 0) === ((c.net & c.mask) >>> 0));
  }
  if (isIPv6(clean)) {
    const b = ipv6ToBytes(clean);
    return CF_IPV6_CIDRS.some((c) => {
      const fullBytes = Math.floor(c.bits / 8);
      for (let i = 0; i < fullBytes; i++) {
        if (b[i] !== c.bytes[i]) return false;
      }
      const rem = c.bits % 8;
      if (rem > 0) {
        const mask = (0xff << (8 - rem)) & 0xff;
        if ((b[fullBytes] & mask) !== (c.bytes[fullBytes] & mask)) return false;
      }
      return true;
    });
  }
  return false;
}

function isCloudflareTarget(host, resolvedIp) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (isCloudflareIp(h) || isCloudflareIp(resolvedIp)) return true;
  return h.endsWith('.workers.dev')
    || h.endsWith('.pages.dev')
    || h.endsWith('.cloudflare.com')
    || h.endsWith('.cloudflare.net')
    || h === 'cloudflare.com';
}

function isCfBlockedError(err) {
  const msg = String(err?.message || err || '').toLowerCase();
  return msg.includes('cloudflare')
    || msg.includes('cannot connect to the specified address')
    || msg.includes('proxy request failed')
    || msg.includes('tcp loop')
    || msg.includes('1003')
    || msg.includes('disallowed');
}

const DOH_CACHE_TTL_MS = 300_000;
const DOH_CACHE_MAX = 500;
const dohHostCache = new Map();
const cfFallbackHostCache = new Map();

function markHostAsCfFallback(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return;
  if (cfFallbackHostCache.size >= DOH_CACHE_MAX) {
    const oldest = cfFallbackHostCache.keys().next().value;
    if (oldest !== undefined) cfFallbackHostCache.delete(oldest);
  }
  cfFallbackHostCache.set(clean, Date.now() + DOH_CACHE_TTL_MS);
}

function isMarkedCfFallback(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const exp = cfFallbackHostCache.get(clean);
  if (!exp) return false;
  if (Date.now() > exp) {
    cfFallbackHostCache.delete(clean);
    return false;
  }
  return true;
}

async function resolveHostDoH(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!clean) return '';
  if (isIp(clean)) return clean;

  const now = Date.now();
  const cached = dohHostCache.get(clean);
  if (cached && cached.expiresAt > now) {
    return cached.ip;
  }

  let resolved = '';
  outer: for (const type of ['A', 'AAAA']) {
    for (const base of ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']) {
      try {
        const resp = await fetchWithTimeout(
          `${base}?name=${encodeURIComponent(clean)}&type=${type}`,
          { headers: { Accept: 'application/dns-json' } },
          3500
        );
        if (resp.ok) {
          const json = await resp.json();
          const ans = (json.Answer || []).find((a) => (type === 'A' ? a.type === 1 : a.type === 28));
          if (ans?.data && isIp(ans.data)) {
            resolved = ans.data;
            break outer;
          }
        }
      } catch {
        // try next DoH
      }
    }
  }

  if (dohHostCache.size >= DOH_CACHE_MAX) {
    const oldest = dohHostCache.keys().next().value;
    if (oldest !== undefined) dohHostCache.delete(oldest);
  }
  dohHostCache.set(clean, { ip: resolved, expiresAt: now + (resolved ? DOH_CACHE_TTL_MS : 30_000) });
  return resolved;
}

// ============================================================================
// 纯 WebCrypto RFC 8446 TLS 1.3 客户端（支持任意 SNI，彻底解决 ProxyIP TLS 问题）
// Cipher: TLS_AES_128_GCM_SHA256 (0x1301) · Group: secp256r1 (P-256)
// ============================================================================
async function tlsSha256(data) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

async function tlsHmacSha256(keyBytes, data) {
  const k = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

async function tlsHkdfExtract(salt, ikm) {
  return tlsHmacSha256(salt.length ? salt : new Uint8Array(32), ikm);
}

async function tlsHkdfExpandLabel(secret, label, context, length) {
  const lbl = encoder.encode('tls13 ' + label);
  const hkdfLabel = concatBytes(
    new Uint8Array([(length >> 8) & 0xff, length & 0xff, lbl.length]),
    lbl,
    new Uint8Array([context.length]),
    context
  );
  let out = new Uint8Array(0);
  let prev = new Uint8Array(0);
  let counter = 1;
  while (out.length < length) {
    prev = await tlsHmacSha256(secret, concatBytes(prev, hkdfLabel, new Uint8Array([counter++])));
    out = concatBytes(out, prev);
  }
  return out.slice(0, length);
}

async function tlsDeriveSecret(secret, label, transcriptBytes) {
  const hash = await tlsSha256(transcriptBytes);
  return tlsHkdfExpandLabel(secret, label, hash, 32);
}

function tlsBuildNonce(iv, seq) {
  const nonce = new Uint8Array(iv);
  let s = BigInt(seq);
  for (let i = 11; i >= 4; i--) {
    nonce[i] ^= Number(s & 0xffn);
    s >>= 8n;
  }
  return nonce;
}

async function tlsImportAesKey(rawKey) {
  return crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

async function tlsEncryptRecord(aesKey, iv, seq, innerType, plaintext) {
  const inner = concatBytes(plaintext, new Uint8Array([innerType]));
  const ctLen = inner.length + 16;
  const header = new Uint8Array([0x17, 0x03, 0x03, (ctLen >> 8) & 0xff, ctLen & 0xff]);
  const nonce = tlsBuildNonce(iv, seq);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: header, tagLength: 128 },
    aesKey,
    inner
  ));
  return concatBytes(header, ct);
}

async function tlsDecryptRecord(aesKey, iv, seq, recordHeader, ciphertext) {
  const nonce = tlsBuildNonce(iv, seq);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: recordHeader, tagLength: 128 },
    aesKey,
    ciphertext
  ));
  let end = plain.length - 1;
  while (end >= 0 && plain[end] === 0) end--;
  if (end < 0) throw new Error('TLS 1.3 记录缺少内容类型字节');
  return { innerType: plain[end], content: plain.subarray(0, end) };
}

function tlsExt(type, body) {
  return concatBytes(u16be(type), u16be(body.length), body);
}

function tlsBuildClientHello(sni, clientPubRaw) {
  const random = new Uint8Array(32);
  const sessionId = new Uint8Array(32);
  crypto.getRandomValues(random);
  crypto.getRandomValues(sessionId);

  const exts = [];
  const cleanSni = String(sni || '').trim().replace(/^\[|\]$/g, '');
  if (cleanSni && !isIp(cleanSni)) {
    const sniBytes = encoder.encode(cleanSni);
    const entry = concatBytes(new Uint8Array([0x00]), u16be(sniBytes.length), sniBytes);
    exts.push(tlsExt(0x0000, concatBytes(u16be(entry.length), entry)));
  }
  exts.push(tlsExt(0x000a, new Uint8Array([0x00, 0x02, 0x00, 0x17])));
  exts.push(tlsExt(0x000d, new Uint8Array([
    0x00, 0x10,
    0x04, 0x03,
    0x08, 0x04,
    0x04, 0x01,
    0x05, 0x03,
    0x08, 0x05,
    0x05, 0x01,
    0x08, 0x06,
    0x06, 0x01,
  ])));
  const alpnProto = encoder.encode('http/1.1');
  const alpnEntry = concatBytes(new Uint8Array([alpnProto.length]), alpnProto);
  exts.push(tlsExt(0x0010, concatBytes(u16be(alpnEntry.length), alpnEntry)));
  exts.push(tlsExt(0x002d, new Uint8Array([0x01, 0x01])));
  exts.push(tlsExt(0x002b, new Uint8Array([0x02, 0x03, 0x04])));
  const ksEntry = concatBytes(u16be(0x0017), u16be(clientPubRaw.length), clientPubRaw);
  exts.push(tlsExt(0x0033, concatBytes(u16be(ksEntry.length), ksEntry)));

  const extBytes = concatBytes(...exts);
  const body = concatBytes(
    new Uint8Array([0x03, 0x03]),
    random,
    new Uint8Array([sessionId.length]),
    sessionId,
    new Uint8Array([0x00, 0x02, 0x13, 0x01]),
    new Uint8Array([0x01, 0x00]),
    u16be(extBytes.length),
    extBytes
  );
  const hsMsg = concatBytes(new Uint8Array([0x01]), u24be(body.length), body);
  const record = concatBytes(new Uint8Array([0x16, 0x03, 0x01]), u16be(hsMsg.length), hsMsg);
  return { hsMsg, record };
}

function tlsParseServerHello(hsMsg) {
  if (hsMsg.length < 42 || hsMsg[0] !== 0x02) throw new Error('TLS 1.3 ServerHello 格式无效');
  let p = 6;
  const srvRandom = hsMsg.subarray(p, p + 32);
  p += 32;
  const hrrMagic = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91];
  if (hrrMagic.every((v, i) => srvRandom[i] === v)) {
    throw new Error('服务端要求 HelloRetryRequest（不支持 P-256 密钥交换）');
  }
  const sidLen = hsMsg[p++];
  p += sidLen;
  const cipher = (hsMsg[p] << 8) | hsMsg[p + 1];
  p += 2;
  if (cipher !== 0x1301) throw new Error(`服务端返回了非预期的密码套件 0x${cipher.toString(16)}`);
  p += 1;
  const extTotalLen = (hsMsg[p] << 8) | hsMsg[p + 1];
  p += 2;
  const extEnd = p + extTotalLen;

  let serverPubRaw = null;
  let versionOk = false;
  while (p + 4 <= extEnd && p + 4 <= hsMsg.length) {
    const extType = (hsMsg[p] << 8) | hsMsg[p + 1];
    const extLen = (hsMsg[p + 2] << 8) | hsMsg[p + 3];
    p += 4;
    const extData = hsMsg.subarray(p, p + extLen);
    p += extLen;
    if (extType === 0x002b && extData.length >= 2) {
      versionOk = extData[0] === 0x03 && extData[1] === 0x04;
    } else if (extType === 0x0033 && extData.length >= 4) {
      const grp = (extData[0] << 8) | extData[1];
      const klen = (extData[2] << 8) | extData[3];
      if (grp === 0x0017 && extData.length >= 4 + klen) {
        serverPubRaw = extData.slice(4, 4 + klen);
      }
    }
  }
  if (!versionOk || !serverPubRaw) {
    throw new Error('服务端未协商 TLS 1.3 或未返回 P-256 key_share');
  }
  return { serverPubRaw };
}

async function readWithDeadline(reader, deadlineMs) {
  const rem = deadlineMs - Date.now();
  if (rem <= 0) throw new Error('读取超时');
  let timer;
  try {
    return await Promise.race([
      reader.read(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('读取超时')), rem);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function readExactFromReader(reader, bufRef, need, deadlineMs) {
  while (bufRef.buf.length < need) {
    const { value, done } = await readWithDeadline(reader, deadlineMs);
    if (done) throw new Error('连接提前关闭');
    bufRef.buf = concatBytes(bufRef.buf, value);
  }
  const out = bufRef.buf.slice(0, need);
  bufRef.buf = bufRef.buf.slice(need);
  return out;
}

async function connectTls13OverSocket(rawSocket, sni, initialBuf = new Uint8Array(0), deadlineMs = Date.now() + 10000) {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const { hsMsg: chMsg, record: chRecord } = tlsBuildClientHello(sni, clientPubRaw);

  const rawWriter = rawSocket.writable.getWriter();
  const rawReader = rawSocket.readable.getReader();
  const bufRef = { buf: initialBuf };

  const readTlsRecord = async () => {
    const hdr = await readExactFromReader(rawReader, bufRef, 5, deadlineMs);
    const type = hdr[0];
    const len = (hdr[3] << 8) | hdr[4];
    if (len > 18432) throw new Error(`TLS 记录长度异常: ${len}`);
    const payload = len > 0 ? await readExactFromReader(rawReader, bufRef, len, deadlineMs) : new Uint8Array(0);
    return { type, header: hdr, payload };
  };

  try {
    await rawWriter.write(chRecord);

    let shMsg = null;
    let plainHsBuf = new Uint8Array(0);
    while (!shMsg) {
      const rec = await readTlsRecord();
      if (rec.type === 0x15) {
        const desc = rec.payload[1] ?? 0;
        throw new Error(`TLS 握手被服务端拒绝 (alert=${desc}, SNI=${sni || 'none'})`);
      }
      if (rec.type === 0x14) continue;
      if (rec.type !== 0x16) throw new Error(`预期 Handshake 记录，收到 type=${rec.type}`);
      plainHsBuf = concatBytes(plainHsBuf, rec.payload);
      if (plainHsBuf.length >= 4) {
        const mLen = (plainHsBuf[1] << 16) | (plainHsBuf[2] << 8) | plainHsBuf[3];
        if (plainHsBuf.length >= 4 + mLen) {
          shMsg = plainHsBuf.slice(0, 4 + mLen);
          plainHsBuf = plainHsBuf.slice(4 + mLen);
        }
      }
    }

    const { serverPubRaw } = tlsParseServerHello(shMsg);
    const srvPubKey = await crypto.subtle.importKey('raw', serverPubRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const sharedSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: srvPubKey }, kp.privateKey, 256));

    const empty = new Uint8Array(0);
    const zeros = new Uint8Array(32);
    const earlySecret = await tlsHkdfExtract(zeros, zeros);
    const derived1 = await tlsDeriveSecret(earlySecret, 'derived', empty);
    const hsSecret = await tlsHkdfExtract(derived1, sharedSecret);

    let transcript = concatBytes(chMsg, shMsg);
    const cHsSecret = await tlsDeriveSecret(hsSecret, 'c hs traffic', transcript);
    const sHsSecret = await tlsDeriveSecret(hsSecret, 's hs traffic', transcript);

    const cHsKey = await tlsImportAesKey(await tlsHkdfExpandLabel(cHsSecret, 'key', empty, 16));
    const cHsIv = await tlsHkdfExpandLabel(cHsSecret, 'iv', empty, 12);
    const sHsKey = await tlsImportAesKey(await tlsHkdfExpandLabel(sHsSecret, 'key', empty, 16));
    const sHsIv = await tlsHkdfExpandLabel(sHsSecret, 'iv', empty, 12);

    let sHsSeq = 0;
    let encHsBuf = new Uint8Array(0);
    let serverFinishedSeen = false;

    while (!serverFinishedSeen) {
      const rec = await readTlsRecord();
      if (rec.type === 0x14) continue;
      if (rec.type === 0x15) {
        throw new Error(`TLS 加密握手告警 (alert=${rec.payload[1] ?? 0})`);
      }
      if (rec.type !== 0x17) throw new Error(`预期加密握手记录，收到 type=${rec.type}`);
      const dec = await tlsDecryptRecord(sHsKey, sHsIv, sHsSeq++, rec.header, rec.payload);
      if (dec.innerType === 0x15) {
        throw new Error(`TLS 内部告警 (alert=${dec.content[1] ?? 0})`);
      }
      if (dec.innerType !== 0x16) continue;
      encHsBuf = concatBytes(encHsBuf, dec.content);

      while (encHsBuf.length >= 4) {
        const msgType = encHsBuf[0];
        const msgLen = (encHsBuf[1] << 16) | (encHsBuf[2] << 8) | encHsBuf[3];
        if (encHsBuf.length < 4 + msgLen) break;
        const fullMsg = encHsBuf.slice(0, 4 + msgLen);
        encHsBuf = encHsBuf.slice(4 + msgLen);
        transcript = concatBytes(transcript, fullMsg);
        if (msgType === 0x14) {
          serverFinishedSeen = true;
          break;
        }
      }
    }

    const derived2 = await tlsDeriveSecret(hsSecret, 'derived', empty);
    const masterSecret = await tlsHkdfExtract(derived2, zeros);
    const cAppSecret = await tlsDeriveSecret(masterSecret, 'c ap traffic', transcript);
    const sAppSecret = await tlsDeriveSecret(masterSecret, 's ap traffic', transcript);

    const cAppKey = await tlsImportAesKey(await tlsHkdfExpandLabel(cAppSecret, 'key', empty, 16));
    const cAppIv = await tlsHkdfExpandLabel(cAppSecret, 'iv', empty, 12);
    const sAppKey = await tlsImportAesKey(await tlsHkdfExpandLabel(sAppSecret, 'key', empty, 16));
    const sAppIv = await tlsHkdfExpandLabel(sAppSecret, 'iv', empty, 12);

    const cFinKey = await tlsHkdfExpandLabel(cHsSecret, 'finished', empty, 32);
    const cVerifyData = await tlsHmacSha256(cFinKey, await tlsSha256(transcript));
    const cFinMsg = concatBytes(new Uint8Array([0x14]), u24be(cVerifyData.length), cVerifyData);
    const ccsRecord = new Uint8Array([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    const cFinRecord = await tlsEncryptRecord(cHsKey, cHsIv, 0, 0x16, cFinMsg);
    await rawWriter.write(concatBytes(ccsRecord, cFinRecord));

    let cAppSeq = 0;
    let sAppSeq = 0;
    let closed = false;

    const closeAll = async () => {
      if (closed) return;
      closed = true;
      try { rawWriter.releaseLock(); } catch {}
      try { rawReader.releaseLock(); } catch {}
      try { await rawSocket.close(); } catch {}
    };

    const readable = new ReadableStream({
      async pull(controller) {
        if (closed) {
          try { controller.close(); } catch {}
          return;
        }
        try {
          while (!closed) {
            while (bufRef.buf.length < 5) {
              const { value, done } = await rawReader.read();
              if (done) { controller.close(); return; }
              bufRef.buf = concatBytes(bufRef.buf, value);
            }
            const hdr = bufRef.buf.slice(0, 5);
            const recType = hdr[0];
            const recLen = (hdr[3] << 8) | hdr[4];
            if (recLen > 18432) throw new Error(`TLS 应用记录长度异常: ${recLen}`);
            bufRef.buf = bufRef.buf.slice(5);
            while (bufRef.buf.length < recLen) {
              const { value, done } = await rawReader.read();
              if (done) { controller.close(); return; }
              bufRef.buf = concatBytes(bufRef.buf, value);
            }
            const payload = bufRef.buf.slice(0, recLen);
            bufRef.buf = bufRef.buf.slice(recLen);

            if (recType === 0x14) continue;
            if (recType === 0x15) { controller.close(); return; }
            if (recType !== 0x17) continue;

            const dec = await tlsDecryptRecord(sAppKey, sAppIv, sAppSeq++, hdr, payload);
            if (dec.innerType === 0x17) {
              if (dec.content.length > 0) {
                controller.enqueue(dec.content);
                return;
              }
            } else if (dec.innerType === 0x16) {
              continue;
            } else if (dec.innerType === 0x15) {
              controller.close();
              return;
            }
          }
        } catch (err) {
          if (!closed) controller.error(err);
          else { try { controller.close(); } catch {} }
        }
      },
      async cancel() {
        await closeAll();
      },
    });

    const writable = new WritableStream({
      async write(chunk) {
        const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        const MAX_REC = 16000;
        for (let off = 0; off < bytes.length; off += MAX_REC) {
          const slice = bytes.subarray(off, Math.min(bytes.length, off + MAX_REC));
          const rec = await tlsEncryptRecord(cAppKey, cAppIv, cAppSeq++, 0x17, slice);
          await rawWriter.write(rec);
        }
      },
      async close() {
        await closeAll();
      },
      async abort() {
        await closeAll();
      },
    });

    return {
      opened: Promise.resolve({}),
      readable,
      writable,
      close: closeAll,
    };
  } catch (err) {
    try { rawWriter.releaseLock(); } catch {}
    try { rawReader.releaseLock(); } catch {}
    try { await rawSocket.close(); } catch {}
    throw err;
  }
}

// ============================================================================
// ProxyIP（含 William TXT 自动补 :443）/ SOCKS5 / HTTP CONNECT 多节点引擎
// （完全基于 KV 节点池，不依赖任何敏感环境变量）
// ============================================================================
function parseProxyAuthHostPort(address, defaultPort) {
  const clean = String(address || '').split('#')[0].trim();
  const lastAt = clean.lastIndexOf('@');
  let hostPart = lastAt === -1 ? clean : clean.slice(lastAt + 1);
  let authPart = lastAt === -1 ? '' : clean.slice(0, lastAt);
  let username = '';
  let password = '';

  if (authPart) {
    authPart = authPart.replaceAll('%3D', '=').replaceAll('%3d', '=');
    if (!authPart.includes(':') && /^[A-Za-z0-9+/=_-]+$/.test(authPart)) {
      try {
        const decoded = atob(authPart.replace(/-/g, '+').replace(/_/g, '/'));
        if (decoded.includes(':')) authPart = decoded;
      } catch {
        // ignore
      }
    }
    const colon = authPart.indexOf(':');
    if (colon !== -1) {
      username = decodeURIComponent(authPart.slice(0, colon));
      password = decodeURIComponent(authPart.slice(colon + 1));
    }
  }

  let hostname = hostPart;
  let port = defaultPort;
  let explicitPort = false;

  if (hostPart.includes(']:')) {
    const idx = hostPart.lastIndexOf(']:');
    hostname = hostPart.slice(0, idx + 1);
    const p = parseInt(hostPart.slice(idx + 2).replace(/[^\d]/g, ''), 10);
    if (p > 0 && p <= 65535) { port = p; explicitPort = true; }
  } else if (hostPart.includes(':') && !hostPart.startsWith('[')) {
    const idx = hostPart.lastIndexOf(':');
    const p = parseInt(hostPart.slice(idx + 1).replace(/[^\d]/g, ''), 10);
    if (p > 0 && p <= 65535) {
      hostname = hostPart.slice(0, idx);
      port = p;
      explicitPort = true;
    }
  }

  return { username, password, hostname: hostname.trim(), port, explicitPort };
}

const TXT_PROXY_CACHE_TTL_MS = 300_000;
const txtProxyCache = new Map();

function isWilliamDomain(hostname) {
  const lower = String(hostname || '').toLowerCase();
  return lower.includes('william') || lower.includes('realneoman');
}

function unquoteTxtData(data) {
  const s = String(data || '').trim();
  if (!s) return '';
  if (s.startsWith('"') && s.endsWith('"')) {
    return s.slice(1, -1).replace(/"\s+"/g, '').replace(/\\"/g, '"');
  }
  return s;
}

function parseTxtProxyRecords(txtStrings, label = 'ProxyIP·TXT') {
  const out = [];
  const seen = new Set();
  for (const rawStr of txtStrings) {
    const text = unquoteTxtData(rawStr);
    if (!text) continue;
    if (/^(v=spf|v=dmarc|v=dkim|google-site-verification|cloudflare-verify|apple-domain-verification|ms=|facebook-domain-verification|docusign|atlassian)/i.test(text)) {
      continue;
    }
    const tokens = text.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean);
    for (const tok of tokens) {
      const clean = tok.split('#')[0].trim();
      if (!clean) continue;
      let entry = null;
      const lower = clean.toLowerCase();
      if (lower.includes('.tp') && /\.tp\d+/.test(lower)) {
        const tpMatch = lower.match(/\.tp(\d+)/);
        const port = tpMatch ? parseInt(tpMatch[1], 10) : 443;
        entry = {
          type: 'proxyip',
          hostname: clean,
          port: (port > 0 && port <= 65535) ? port : 443,
          explicitPort: true,
          label,
        };
      } else {
        const parsed = parseProxyAuthHostPort(clean, 443);
        const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
        const validHost = isIp(bareHost) || (parsed.explicitPort && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(bareHost));
        if (validHost) {
          entry = {
            type: 'proxyip',
            hostname: parsed.hostname,
            port: parsed.explicitPort ? parsed.port : 443,
            explicitPort: true,
            label,
          };
        }
      }
      if (entry) {
        const key = `${entry.hostname.toLowerCase()}:${entry.port}`;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(entry);
        }
      }
    }
  }
  return out;
}

async function resolveTxtProxyEntries(domain, forceWilliam = false, bypassCache = false) {
  const cleanDomain = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!cleanDomain || isIp(cleanDomain)) return [];

  const now = Date.now();
  const cached = txtProxyCache.get(cleanDomain);
  if (!bypassCache && cached && cached.expiresAt > now) {
    return cached.entries.map((e) => ({ ...e }));
  }

  const label = (forceWilliam || isWilliamDomain(cleanDomain)) ? 'William-TXT' : 'ProxyIP·TXT';
  const dohEndpoints = [
    `https://1.1.1.1/dns-query?name=${encodeURIComponent(cleanDomain)}&type=TXT`,
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(cleanDomain)}&type=TXT`,
    `https://dns.google/resolve?name=${encodeURIComponent(cleanDomain)}&type=TXT`,
  ];

  let txtStrings = [];
  for (const url of dohEndpoints) {
    try {
      const resp = await fetchWithTimeout(url, { headers: { Accept: 'application/dns-json' } }, 4000);
      if (!resp.ok) continue;
      const json = await resp.json();
      const answers = Array.isArray(json?.Answer) ? json.Answer : [];
      const found = answers
        .filter((a) => a && (a.type === 16 || String(a.type).toUpperCase() === 'TXT') && a.data)
        .map((a) => String(a.data));
      if (found.length > 0) {
        txtStrings = found;
        break;
      }
    } catch {
      // fallback to next DoH
    }
  }

  const entries = parseTxtProxyRecords(txtStrings, label);
  txtProxyCache.set(cleanDomain, {
    expiresAt: now + TXT_PROXY_CACHE_TTL_MS,
    entries,
  });
  return entries.map((e) => ({ ...e }));
}

function parseSingleProxyEntry(rawToken, cfColo = 'SJC') {
  const token = String(rawToken || '').trim();
  if (!token) return null;

  if (token.toLowerCase() === 'auto') {
    return {
      type: 'proxyip',
      hostname: `${cfColo || 'SJC'}.proxyIP.cmliuSSSS.NET`,
      port: 443,
      explicitPort: true,
      label: 'ProxyIP(auto)',
    };
  }

  const txtPrefix = token.match(/^txt:(?:\/\/)?(.+)$/i);
  if (txtPrefix) {
    const dom = txtPrefix[1].split('#')[0].trim().replace(/\/.*$/, '');
    if (!dom) return null;
    return {
      type: 'proxyip',
      hostname: dom,
      port: 443,
      explicitPort: true,
      forceTxt: true,
      isWilliam: isWilliamDomain(dom),
      label: isWilliamDomain(dom) ? 'William-TXT' : 'ProxyIP·TXT',
    };
  }

  const s5Match = token.match(/^socks5?:\/\/(.+)$/i);
  if (s5Match) {
    const parsed = parseProxyAuthHostPort(s5Match[1], 1080);
    if (!parsed.hostname) return null;
    return { type: 'socks5', ...parsed, label: 'SOCKS5' };
  }

  const httpMatch = token.match(/^https?:\/\/(.+)$/i);
  if (httpMatch) {
    const parsed = parseProxyAuthHostPort(httpMatch[1], 8080);
    if (!parsed.hostname) return null;
    return { type: 'http', ...parsed, label: 'HTTP Proxy' };
  }

  const lower = token.toLowerCase();
  if (lower.includes('.tp')) {
    const tpMatch = lower.match(/\.tp(\d+)/);
    const port = tpMatch ? parseInt(tpMatch[1], 10) : 443;
    return {
      type: 'proxyip',
      hostname: token,
      port: (port > 0 && port <= 65535) ? port : 443,
      explicitPort: true,
      label: 'ProxyIP',
    };
  }

  const parsed = parseProxyAuthHostPort(token, 443);
  if (!parsed.hostname) return null;
  const bare = parsed.hostname.replace(/^\[|\]$/g, '');
  const william = !isIp(bare) && isWilliamDomain(bare);
  return {
    type: 'proxyip',
    hostname: parsed.hostname,
    port: parsed.explicitPort ? parsed.port : 443,
    explicitPort: parsed.explicitPort,
    forceTxt: william,
    isWilliam: william,
    label: william ? 'William-TXT' : 'ProxyIP',
  };
}

function detectAddressModeHint(address) {
  const first = String(address || '').split(/[\r\n,]+/).map((s) => s.trim()).find(Boolean) || '';
  if (!first) return 'unknown';
  if (/^socks5?:\/\//i.test(first)) return 'SOCKS5';
  if (/^https?:\/\//i.test(first)) return 'HTTP';
  if (/^auto$/i.test(first)) return 'Auto';
  if (/^txt:/i.test(first)) return 'TXT';
  if (isWilliamDomain(first)) return 'William-TXT';
  if (/\.tp\d+/i.test(first)) return 'TP-ProxyIP';
  return 'ProxyIP';
}

async function resolveNodeEntries(node, cfColo = 'SJC', bypassTxtCache = false) {
  const rawEntries = String(node?.address || '')
    .split(/[\r\n,]+/)
    .map((s) => parseSingleProxyEntry(s, cfColo))
    .filter(Boolean);

  if (rawEntries.length === 0) {
    return { entries: [], txtResolvedCount: 0, mode: '' };
  }

  const entries = [];
  let txtResolvedCount = 0;
  let hasWilliamTxt = false;
  let hasGenericTxt = false;

  for (const entry of rawEntries) {
    const bare = String(entry.hostname || '').replace(/^\[|\]$/g, '');
    const isDomainProxy = entry.type === 'proxyip' && !isIp(bare) && bare.includes('.');
    const shouldQueryTxt = isDomainProxy && (entry.forceTxt || !entry.explicitPort);

    if (shouldQueryTxt) {
      const txtEntries = await resolveTxtProxyEntries(bare, !!entry.isWilliam, bypassTxtCache);
      if (txtEntries.length > 0) {
        txtResolvedCount += txtEntries.length;
        if (entry.isWilliam) hasWilliamTxt = true;
        else hasGenericTxt = true;
        for (const te of txtEntries) {
          entries.push({ ...te, nodeId: node.id, nodeName: node.name });
        }
        continue;
      }
    }
    entries.push({ ...entry, nodeId: node.id, nodeName: node.name });
  }

  if (entries.length > 1) {
    for (let i = entries.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [entries[i], entries[j]] = [entries[j], entries[i]];
    }
  }

  let mode = entries[0]?.type || '';
  if (hasWilliamTxt) mode = 'william-txt';
  else if (hasGenericTxt) mode = 'proxyip-txt';

  return { entries, txtResolvedCount, mode };
}

function getEffectiveNodesForRequest(state, selectedNodeId) {
  const enabledNodes = (state.nodes || []).filter((n) => n.enabled && n.address);
  if (enabledNodes.length === 0) {
    return { activeNode: null, defaultNode: null, orderedNodes: [] };
  }

  const defaultNode = enabledNodes.find((n) => n.id === state.settings.defaultNodeId) || enabledNodes[0];
  let activeNode = defaultNode;
  if (state.settings.allowUserSelectNode && selectedNodeId && selectedNodeId !== 'default') {
    const found = enabledNodes.find((n) => n.id === selectedNodeId);
    if (found) activeNode = found;
  }

  const orderedNodes = [activeNode];
  if (state.settings.autoFailover) {
    if (defaultNode.id !== activeNode.id) orderedNodes.push(defaultNode);
    for (const n of enabledNodes) {
      if (!orderedNodes.some((x) => x.id === n.id) && orderedNodes.length < 4) {
        orderedNodes.push(n);
      }
    }
  }

  return { activeNode, defaultNode, orderedNodes };
}

async function resolveProxyConfigFromKv(state, request, overrideNodeId = '') {
  const cfColo = request?.cf?.colo || 'SJC';
  const cookies = parseCookies(request?.headers?.get('cookie'));
  const selectedNodeId = overrideNodeId || cookies[NODE_COOKIE_NAME] || '';
  const { activeNode, defaultNode, orderedNodes } = getEffectiveNodesForRequest(state, selectedNodeId);

  if (!activeNode || orderedNodes.length === 0) {
    return {
      configured: false,
      activeNode: null,
      defaultNode: null,
      mode: '',
      entries: [],
      txtResolvedCount: 0,
      cfColo,
    };
  }

  // 解析主节点（以及开启自动故障转移时的备用节点）
  const entries = [];
  let primaryMode = '';
  let primaryTxtCount = 0;

  for (let i = 0; i < orderedNodes.length; i++) {
    const node = orderedNodes[i];
    const resolved = await resolveNodeEntries(node, cfColo, false);
    if (i === 0) {
      primaryMode = resolved.mode || detectAddressModeHint(node.address);
      primaryTxtCount = resolved.txtResolvedCount;
    }
    // 每个节点最多取前 3 个解析项进入候选序列，避免故障转移过长
    entries.push(...resolved.entries.slice(0, 3));
  }

  return {
    configured: entries.length > 0,
    activeNode,
    defaultNode,
    mode: primaryMode,
    entries,
    txtResolvedCount: primaryTxtCount,
    cfColo,
  };
}

// 筛选当前目标允许使用的代理列表：ProxyIP 仅用于 CF 目标，SOCKS5/HTTP 正向代理可通用
function getEligibleProxies(proxyConfig, targetIsCf, directFailedWithCfBlock = false) {
  if (!proxyConfig?.configured) return [];
  const allowProxyIp = targetIsCf || directFailedWithCfBlock;
  return proxyConfig.entries.filter((e) => {
    if (e.type === 'proxyip') return allowProxyIp;
    return true;
  });
}

async function waitSocketOpened(openedPromise, timeoutMs, errMsg) {
  let timer;
  try {
    await Promise.race([
      openedPromise,
      new Promise((_, rej) => {
        timer = setTimeout(() => rej(new Error(errMsg)), Math.max(500, timeoutMs));
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function socks5Connect(targetHost, targetPort, proxyEntry, { useTls = false, sni = '', deadlineMs }) {
  const cleanTarget = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  let socket = connect(
    { hostname: proxyEntry.hostname, port: proxyEntry.port },
    { secureTransport: 'off', allowHalfOpen: false }
  );

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  const bufRef = { buf: new Uint8Array(0) };

  try {
    const methods = proxyEntry.username ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0]);
    await writer.write(methods);
    const greet = await readExactFromReader(reader, bufRef, 2, deadlineMs);
    if (greet[0] !== 0x05) throw new Error(`SOCKS5 版本异常: ${greet[0]}`);
    if (greet[1] === 0xff) throw new Error('SOCKS5 服务器拒绝认证方式');

    if (greet[1] === 0x02) {
      if (!proxyEntry.username) throw new Error('SOCKS5 代理需要用户名和密码');
      const uBytes = encoder.encode(proxyEntry.username);
      const pBytes = encoder.encode(proxyEntry.password || '');
      await writer.write(concatBytes(new Uint8Array([0x01, uBytes.length]), uBytes, new Uint8Array([pBytes.length]), pBytes));
      const authRes = await readExactFromReader(reader, bufRef, 2, deadlineMs);
      if (authRes[0] !== 0x01 || authRes[1] !== 0x00) throw new Error('SOCKS5 用户名或密码认证失败');
    }

    let dstAddr;
    if (isIPv4(cleanTarget)) {
      dstAddr = concatBytes(new Uint8Array([0x01]), ipv4ToBytes(cleanTarget));
    } else if (isIPv6(cleanTarget)) {
      dstAddr = concatBytes(new Uint8Array([0x04]), ipv6ToBytes(cleanTarget));
    } else {
      const dom = encoder.encode(cleanTarget);
      dstAddr = concatBytes(new Uint8Array([0x03, dom.length]), dom);
    }
    await writer.write(concatBytes(new Uint8Array([0x05, 0x01, 0x00]), dstAddr, u16be(targetPort)));

    const repHead = await readExactFromReader(reader, bufRef, 4, deadlineMs);
    if (repHead[0] !== 0x05 || repHead[1] !== 0x00) throw new Error(`SOCKS5 CONNECT 被拒绝 (code=${repHead[1]})`);
    const atyp = repHead[3];
    if (atyp === 0x01) await readExactFromReader(reader, bufRef, 6, deadlineMs);
    else if (atyp === 0x03) {
      const dlen = (await readExactFromReader(reader, bufRef, 1, deadlineMs))[0];
      await readExactFromReader(reader, bufRef, dlen + 2, deadlineMs);
    } else if (atyp === 0x04) await readExactFromReader(reader, bufRef, 18, deadlineMs);
    else throw new Error(`SOCKS5 响应地址类型不支持: ${atyp}`);

    writer.releaseLock();
    reader.releaseLock();

    const via = proxyEntry.nodeName ? `${proxyEntry.nodeName} · SOCKS5` : 'SOCKS5';
    if (useTls) {
      socket = await connectTls13OverSocket(socket, sni || cleanTarget, bufRef.buf, deadlineMs);
      return { socket, initialBuf: new Uint8Array(0), via };
    }
    return { socket, initialBuf: bufRef.buf, via };
  } catch (err) {
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
    throw err;
  }
}

async function httpConnect(targetHost, targetPort, proxyEntry, { useTls = false, sni = '', deadlineMs }) {
  const cleanTarget = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  const formattedTarget = isIPv6(cleanTarget) ? `[${cleanTarget}]` : cleanTarget;
  let socket = connect(
    { hostname: proxyEntry.hostname, port: proxyEntry.port },
    { secureTransport: 'off', allowHalfOpen: false }
  );

  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();

  try {
    let req = `CONNECT ${formattedTarget}:${targetPort} HTTP/1.1\r\nHost: ${formattedTarget}:${targetPort}\r\n`;
    if (proxyEntry.username) {
      req += `Proxy-Authorization: Basic ${base64EncodeUtf8(`${proxyEntry.username}:${proxyEntry.password || ''}`)}\r\n`;
    }
    req += `User-Agent: Mozilla/5.0\r\nProxy-Connection: Keep-Alive\r\nConnection: Keep-Alive\r\n\r\n`;
    await writer.write(encoder.encode(req));

    let buf = new Uint8Array(0);
    const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
    while (true) {
      const idx = findSequence(buf, crlfcrlf);
      if (idx !== -1) {
        const hdr = decoder.decode(buf.subarray(0, idx));
        const leftover = buf.slice(idx + 4);
        const firstLine = hdr.split('\r\n')[0] || '';
        if (!/^HTTP\/1\.[01]\s+200\b/i.test(firstLine)) {
          throw new Error(`HTTP 代理 CONNECT 失败: ${firstLine}`);
        }
        writer.releaseLock();
        reader.releaseLock();
        const via = proxyEntry.nodeName ? `${proxyEntry.nodeName} · HTTP Proxy` : 'HTTP Proxy';
        if (useTls) {
          socket = await connectTls13OverSocket(socket, sni || cleanTarget, leftover, deadlineMs);
          return { socket, initialBuf: new Uint8Array(0), via };
        }
        return { socket, initialBuf: leftover, via };
      }
      const { value, done } = await readWithDeadline(reader, deadlineMs);
      if (done) throw new Error('HTTP 代理连接中断');
      buf = concatBytes(buf, value);
      if (buf.length > 16384) throw new Error('HTTP 代理响应头过长');
    }
  } catch (err) {
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { await socket.close(); } catch {}
    throw err;
  }
}

async function openOutboundSocket(targetHost, targetPort, { useTls = false, sni = '', proxyEntry = null, deadlineMs }) {
  const cleanHost = String(targetHost || '').trim().replace(/^\[|\]$/g, '');
  const targetSni = String(sni || cleanHost).trim().replace(/^\[|\]$/g, '');

  if (!proxyEntry) {
    const socket = connect(
      { hostname: cleanHost, port: targetPort },
      { secureTransport: useTls ? 'on' : 'off', allowHalfOpen: false }
    );
    await waitSocketOpened(socket.opened, deadlineMs - Date.now(), '连接超时');
    return { socket, initialBuf: new Uint8Array(0), via: '' };
  }

  if (proxyEntry.type === 'socks5') {
    return await socks5Connect(cleanHost, targetPort, proxyEntry, { useTls, sni: targetSni, deadlineMs });
  }
  if (proxyEntry.type === 'http') {
    return await httpConnect(cleanHost, targetPort, proxyEntry, { useTls, sni: targetSni, deadlineMs });
  }

  // ProxyIP 反代连接（始终连接 ProxyIP 的反代端口，默认 443；TLS 使用纯 JS TLS 1.3 携带真实目标 SNI！）
  const label = proxyEntry.label || 'ProxyIP';
  const proxyVia = proxyEntry.nodeName ? `${proxyEntry.nodeName} · ${label}` : label;
  const proxyPort = proxyEntry.port || 443;
  const rawSock = connect(
    { hostname: proxyEntry.hostname, port: proxyPort },
    { secureTransport: 'off', allowHalfOpen: false }
  );
  await waitSocketOpened(
    rawSock.opened,
    deadlineMs - Date.now(),
    `ProxyIP (${proxyEntry.hostname}:${proxyPort}) 连接超时`
  );

  if (!useTls) {
    return { socket: rawSock, initialBuf: new Uint8Array(0), via: proxyVia };
  }

  const tlsSock = await connectTls13OverSocket(rawSock, targetSni, new Uint8Array(0), deadlineMs);
  return { socket: tlsSock, initialBuf: new Uint8Array(0), via: proxyVia };
}

// ============================================================================
// 全功能流式 HTTP/1.1 代理客户端（运行在 ProxyIP + 纯 JS TLS 1.3 Socket 之上）
// ============================================================================
const SKIP_REQ_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailers', 'transfer-encoding', 'upgrade', 'cdn-loop', 'x-forwarded-for',
  'x-forwarded-proto', 'x-forwarded-host', 'x-real-ip', 'true-client-ip',
  'cf-connecting-ip', 'cf-ipcountry', 'cf-ray', 'cf-visitor', 'cf-worker',
]);

const INTERNAL_COOKIE_PREFIXES = [
  `${ORIGIN_COOKIE_NAME}=`,
  `${NODE_COOKIE_NAME}=`,
  `${ADMIN_COOKIE_NAME}=`,
];

function stripInternalCookies(cookieHeader) {
  return String(cookieHeader || '')
    .split(';')
    .map((c) => c.trim())
    .filter((c) => c && !INTERNAL_COOKIE_PREFIXES.some((p) => c.startsWith(p)))
    .join('; ');
}

function buildForwardHeaders(incomingHeaders, targetUrl, proxyOrigin, forRawSocket = false) {
  const out = new Headers();
  for (const [k, v] of incomingHeaders.entries()) {
    const lk = k.toLowerCase();
    if (SKIP_REQ_HEADERS.has(lk) || lk.startsWith('cf-')) continue;
    if (lk === 'cookie') {
      const filtered = stripInternalCookies(v);
      if (filtered) out.set('cookie', filtered);
      continue;
    }
    if (lk === 'origin') {
      out.set('origin', targetUrl.origin);
      continue;
    }
    if (lk === 'referer') {
      const refTarget = extractTargetFromProxyUrl(v, proxyOrigin);
      out.set('referer', refTarget || `${targetUrl.origin}/`);
      continue;
    }
    if (forRawSocket && lk === 'accept-encoding') {
      continue;
    }
    out.append(k, v);
  }
  if (!out.has('user-agent')) {
    out.set('user-agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36');
  }
  if (forRawSocket) {
    out.set('accept-encoding', 'gzip');
  }
  return out;
}

function createChunkedBodyStream(reader, initialBuf, cleanup) {
  const crlf = new Uint8Array([13, 10]);
  let buf = initialBuf;
  let state = 'size';
  let chunkRem = 0;

  return new ReadableStream({
    async pull(controller) {
      try {
        while (true) {
          if (state === 'done') {
            controller.close();
            await cleanup();
            return;
          }
          if (state === 'size') {
            let idx = findSequence(buf, crlf);
            while (idx === -1) {
              const { value, done } = await reader.read();
              if (done) {
                state = 'done';
                controller.close();
                await cleanup();
                return;
              }
              buf = concatBytes(buf, value);
              idx = findSequence(buf, crlf);
              if (buf.length > 8192 && idx === -1) throw new Error('Chunked 长度行异常');
            }
            const line = decoder.decode(buf.subarray(0, idx));
            buf = buf.slice(idx + 2);
            const hex = line.split(';')[0].trim();
            if (!hex || !/^[0-9a-fA-F]+$/.test(hex)) {
              state = 'done';
              controller.close();
              await cleanup();
              return;
            }
            chunkRem = parseInt(hex, 16);
            if (chunkRem === 0) {
              state = 'done';
              controller.close();
              await cleanup();
              return;
            }
            state = 'data';
          }

          if (state === 'data') {
            if (buf.length === 0) {
              const { value, done } = await reader.read();
              if (done) {
                state = 'done';
                controller.close();
                await cleanup();
                return;
              }
              buf = value;
            }
            const take = Math.min(buf.length, chunkRem);
            const out = buf.slice(0, take);
            buf = buf.slice(take);
            chunkRem -= take;
            if (chunkRem === 0) state = 'crlf';
            if (out.length > 0) {
              controller.enqueue(out);
              return;
            }
          }

          if (state === 'crlf') {
            while (buf.length < 2) {
              const { value, done } = await reader.read();
              if (done) {
                state = 'done';
                controller.close();
                await cleanup();
                return;
              }
              buf = concatBytes(buf, value);
            }
            buf = buf.slice(2);
            state = 'size';
          }
        }
      } catch (err) {
        await cleanup();
        controller.error(err);
      }
    },
    async cancel() {
      await cleanup();
    },
  });
}

function createFixedLengthBodyStream(reader, initialBuf, contentLength, cleanup) {
  let remaining = contentLength;
  let buf = initialBuf;

  return new ReadableStream({
    async pull(controller) {
      try {
        if (remaining <= 0) {
          controller.close();
          await cleanup();
          return;
        }
        if (buf.length > 0) {
          const take = Math.min(buf.length, remaining);
          const out = buf.slice(0, take);
          buf = buf.slice(take);
          remaining -= take;
          controller.enqueue(out);
          if (remaining <= 0) {
            controller.close();
            await cleanup();
          }
          return;
        }
        const { value, done } = await reader.read();
        if (done) {
          remaining = 0;
          controller.close();
          await cleanup();
          return;
        }
        const take = Math.min(value.length, remaining);
        remaining -= take;
        controller.enqueue(take === value.length ? value : value.slice(0, take));
        if (remaining <= 0) {
          controller.close();
          await cleanup();
        }
      } catch (err) {
        await cleanup();
        controller.error(err);
      }
    },
    async cancel() {
      await cleanup();
    },
  });
}

function createEofBodyStream(reader, initialBuf, cleanup) {
  let first = initialBuf;
  return new ReadableStream({
    async pull(controller) {
      try {
        if (first && first.length > 0) {
          const out = first;
          first = null;
          controller.enqueue(out);
          return;
        }
        const { value, done } = await reader.read();
        if (done) {
          controller.close();
          await cleanup();
          return;
        }
        controller.enqueue(value);
      } catch (err) {
        await cleanup();
        controller.error(err);
      }
    },
    async cancel() {
      await cleanup();
    },
  });
}

async function fetchViaProxySocket(targetUrl, method, forwardHeaders, reqBodyBytes, proxyEntries, timeoutMs = 15000) {
  const useTls = targetUrl.protocol === 'https:';
  const port = Number(targetUrl.port || (useTls ? 443 : 80));
  const path = `${targetUrl.pathname || '/'}${targetUrl.search || ''}`;
  const hostHeader = targetUrl.port ? `${targetUrl.hostname}:${targetUrl.port}` : targetUrl.hostname;

  const lines = [`${method} ${path} HTTP/1.1`, `Host: ${hostHeader}`];
  for (const [k, v] of forwardHeaders.entries()) {
    const lk = k.toLowerCase();
    if (lk === 'host' || lk === 'connection' || lk === 'content-length') continue;
    lines.push(`${k}: ${v}`);
  }
  if (reqBodyBytes && reqBodyBytes.length > 0) {
    lines.push(`Content-Length: ${reqBodyBytes.length}`);
  } else if (['POST', 'PUT', 'PATCH'].includes(method.toUpperCase())) {
    lines.push('Content-Length: 0');
  }
  lines.push('Connection: close', '', '');
  const reqHeadBytes = encoder.encode(lines.join('\r\n'));

  const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
  let lastErr = '';

  for (const entry of proxyEntries.slice(0, 5)) {
    const deadlineMs = Date.now() + timeoutMs;
    let socket = null;
    let reader = null;
    let writer = null;
    let handedOff = false;

    try {
      const opened = await openOutboundSocket(targetUrl.hostname, port, {
        useTls,
        sni: targetUrl.hostname,
        proxyEntry: entry,
        deadlineMs,
      });
      socket = opened.socket;
      writer = socket.writable.getWriter();
      reader = socket.readable.getReader();

      await writer.write(reqHeadBytes);
      if (reqBodyBytes && reqBodyBytes.length > 0) {
        await writer.write(reqBodyBytes);
      }
      try { writer.releaseLock(); } catch {}
      writer = null;

      let buf = opened.initialBuf || new Uint8Array(0);
      let status = 0;
      let statusText = 'OK';
      let respHeaders = new Headers();

      while (true) {
        let sep = findSequence(buf, crlfcrlf);
        while (sep === -1) {
          const { value, done } = await readWithDeadline(reader, deadlineMs);
          if (done) throw new Error('代理上游未返回完整响应头即关闭连接');
          buf = concatBytes(buf, value);
          sep = findSequence(buf, crlfcrlf);
          if (buf.length > 65536 && sep === -1) throw new Error('上游 HTTP 响应头过大');
        }
        const hdrText = decoder.decode(buf.subarray(0, sep));
        buf = buf.slice(sep + 4);

        const hdrLines = hdrText.split('\r\n');
        const statusMatch = (hdrLines[0] || '').match(/^HTTP\/\S+\s+(\d{3})(?:\s+(.*))?$/i);
        if (!statusMatch) throw new Error(`无效的上游 HTTP 响应状态行: ${(hdrLines[0] || '').slice(0, 80)}`);

        status = Number(statusMatch[1]);
        statusText = statusMatch[2] || '';
        respHeaders = new Headers();
        for (let i = 1; i < hdrLines.length; i++) {
          const colon = hdrLines[i].indexOf(':');
          if (colon > 0) {
            const name = hdrLines[i].slice(0, colon).trim();
            const val = hdrLines[i].slice(colon + 1).trim();
            try { respHeaders.append(name, val); } catch {}
          }
        }

        if (status >= 100 && status < 200 && status !== 101) continue;
        break;
      }

      let cleaned = false;
      const cleanup = async () => {
        if (cleaned) return;
        cleaned = true;
        try { reader?.releaseLock(); } catch {}
        try { await socket?.close(); } catch {}
      };

      const noBody = method.toUpperCase() === 'HEAD' || status === 204 || status === 304 || (status >= 100 && status < 200);
      if (noBody) {
        await cleanup();
        return {
          ok: true,
          via: opened.via,
          rawSocket: true,
          response: new Response(null, { status, statusText, headers: respHeaders }),
        };
      }

      const te = (respHeaders.get('transfer-encoding') || '').toLowerCase();
      const clRaw = respHeaders.get('content-length');
      let bodyStream;

      if (te.includes('chunked')) {
        respHeaders.delete('transfer-encoding');
        bodyStream = createChunkedBodyStream(reader, buf, cleanup);
      } else if (clRaw !== null && /^\d+$/.test(clRaw.trim())) {
        bodyStream = createFixedLengthBodyStream(reader, buf, Number(clRaw.trim()), cleanup);
      } else {
        bodyStream = createEofBodyStream(reader, buf, cleanup);
      }

      handedOff = true;
      return {
        ok: true,
        via: opened.via,
        rawSocket: true,
        response: new Response(bodyStream, { status, statusText, headers: respHeaders }),
      };
    } catch (err) {
      lastErr = String(err?.message || err);
    } finally {
      if (!handedOff) {
        try { writer?.releaseLock(); } catch {}
        try { reader?.releaseLock(); } catch {}
        try { await socket?.close(); } catch {}
      }
    }
  }

  return { ok: false, error: lastErr || 'ProxyIP 代理请求失败' };
}

// ============================================================================
// WebSocket 代理引擎（支持直连 + ProxyIP 纯 JS TLS 1.3 桥接）
// ============================================================================
function encodeWsFrame(payloadBytes, opcode = 0x02) {
  const len = payloadBytes.length;
  let header;
  if (len <= 125) {
    header = new Uint8Array([0x80 | (opcode & 0x0f), 0x80 | len]);
  } else if (len <= 65535) {
    header = new Uint8Array([0x80 | (opcode & 0x0f), 0x80 | 126, (len >> 8) & 0xff, len & 0xff]);
  } else {
    header = new Uint8Array(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    new DataView(header.buffer).setBigUint64(2, BigInt(len), false);
  }
  const mask = new Uint8Array(4);
  crypto.getRandomValues(mask);
  const masked = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payloadBytes[i] ^ mask[i & 3];
  }
  return concatBytes(header, mask, masked);
}

async function handleWebSocketViaProxySocket(targetUrl, request, proxyEntries, timeoutMs) {
  const useTls = targetUrl.protocol === 'https:' || targetUrl.protocol === 'wss:';
  const port = Number(targetUrl.port || (useTls ? 443 : 80));
  const path = `${targetUrl.pathname || '/'}${targetUrl.search || ''}`;
  const hostHeader = targetUrl.port ? `${targetUrl.hostname}:${targetUrl.port}` : targetUrl.hostname;
  const httpOrigin = `${useTls ? 'https' : 'http'}://${hostHeader}`;

  const keyBytes = new Uint8Array(16);
  crypto.getRandomValues(keyBytes);
  let keyBin = '';
  for (const b of keyBytes) keyBin += String.fromCharCode(b);
  const wsKey = btoa(keyBin);

  const subProto = request.headers.get('sec-websocket-protocol');
  const filteredCookie = stripInternalCookies(request.headers.get('cookie') || '');

  const lines = [
    `GET ${path} HTTP/1.1`,
    `Host: ${hostHeader}`,
    `Origin: ${httpOrigin}`,
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Key: ${wsKey}`,
    'Sec-WebSocket-Version: 13',
    `User-Agent: ${request.headers.get('user-agent') || 'Mozilla/5.0'}`,
  ];
  if (subProto) lines.push(`Sec-WebSocket-Protocol: ${subProto}`);
  if (filteredCookie) lines.push(`Cookie: ${filteredCookie}`);
  lines.push('', '');
  const reqBytes = encoder.encode(lines.join('\r\n'));

  const crlfcrlf = new Uint8Array([13, 10, 13, 10]);
  let lastErr = '';

  for (const entry of proxyEntries.slice(0, 5)) {
    const deadlineMs = Date.now() + timeoutMs;
    let socket = null;
    try {
      const opened = await openOutboundSocket(targetUrl.hostname, port, {
        useTls,
        sni: targetUrl.hostname,
        proxyEntry: entry,
        deadlineMs,
      });
      socket = opened.socket;
      const writer = socket.writable.getWriter();
      const reader = socket.readable.getReader();
      await writer.write(reqBytes);

      let buf = opened.initialBuf || new Uint8Array(0);
      let respProto = '';
      while (true) {
        const idx = findSequence(buf, crlfcrlf);
        if (idx !== -1) {
          const hdrStr = decoder.decode(buf.subarray(0, idx));
          buf = buf.slice(idx + 4);
          if (!/^HTTP\/1\.1\s+101\b/i.test(hdrStr.split('\r\n')[0] || '')) {
            throw new Error(`WebSocket 握手失败: ${(hdrStr.split('\r\n')[0] || '').slice(0, 80)}`);
          }
          const pm = hdrStr.match(/^sec-websocket-protocol:\s*(.+)$/im);
          if (pm) respProto = pm[1].trim();
          break;
        }
        const { value, done } = await readWithDeadline(reader, deadlineMs);
        if (done) throw new Error('WebSocket 握手中断');
        buf = concatBytes(buf, value);
        if (buf.length > 16384) throw new Error('WebSocket 响应头过长');
      }

      const [client, server] = Object.values(new WebSocketPair());
      server.accept();

      let closed = false;
      const closeBridge = async () => {
        if (closed) return;
        closed = true;
        try { server.close(); } catch {}
        try { writer.releaseLock(); } catch {}
        try { reader.releaseLock(); } catch {}
        try { await socket.close(); } catch {}
      };

      server.addEventListener('message', (evt) => {
        if (closed) return;
        const isText = typeof evt.data === 'string';
        const payload = isText ? encoder.encode(evt.data) : new Uint8Array(evt.data);
        writer.write(encodeWsFrame(payload, isText ? 0x01 : 0x02)).catch(closeBridge);
      });
      server.addEventListener('close', () => {
        writer.write(encodeWsFrame(new Uint8Array(0), 0x08)).catch(() => {}).finally(closeBridge);
      });
      server.addEventListener('error', closeBridge);

      (async () => {
        const ensure = async (n) => {
          while (buf.length < n) {
            const { value, done } = await reader.read();
            if (done) return false;
            buf = concatBytes(buf, value);
          }
          return true;
        };
        let fragOpcode = 0;
        let fragChunks = [];
        try {
          while (!closed) {
            if (!(await ensure(2))) break;
            const b0 = buf[0];
            const b1 = buf[1];
            buf = buf.slice(2);
            const fin = (b0 & 0x80) !== 0;
            const opcode = b0 & 0x0f;
            const masked = (b1 & 0x80) !== 0;
            let plen = b1 & 0x7f;
            if (plen === 126) {
              if (!(await ensure(2))) break;
              plen = (buf[0] << 8) | buf[1];
              buf = buf.slice(2);
            } else if (plen === 127) {
              if (!(await ensure(8))) break;
              plen = Number(new DataView(buf.buffer, buf.byteOffset, 8).getBigUint64(0, false));
              buf = buf.slice(8);
            }
            let maskKey = null;
            if (masked) {
              if (!(await ensure(4))) break;
              maskKey = buf.slice(0, 4);
              buf = buf.slice(4);
            }
            let payload = new Uint8Array(0);
            if (plen > 0) {
              if (!(await ensure(plen))) break;
              payload = buf.slice(0, plen);
              buf = buf.slice(plen);
              if (maskKey) {
                for (let i = 0; i < plen; i++) payload[i] ^= maskKey[i & 3];
              }
            }

            if (opcode === 0x08) break;
            if (opcode === 0x09) {
              await writer.write(encodeWsFrame(payload, 0x0a));
              continue;
            }
            if (opcode === 0x0a) continue;

            if (opcode !== 0x00) {
              fragOpcode = opcode;
              fragChunks = [payload];
            } else {
              fragChunks.push(payload);
            }
            if (fin) {
              const full = fragChunks.length === 1 ? fragChunks[0] : concatBytes(...fragChunks);
              fragChunks = [];
              if (fragOpcode === 0x01) server.send(decoder.decode(full));
              else server.send(full);
            }
          }
        } catch {
          // ignore
        } finally {
          await closeBridge();
        }
      })();

      const outHeaders = new Headers();
      if (respProto) outHeaders.set('Sec-WebSocket-Protocol', respProto);
      outHeaders.set('X-Proxy-Route', toAsciiHeaderValue(`ws-proxy [${opened.via}]`));
      return new Response(null, { status: 101, webSocket: client, headers: outHeaders });
    } catch (err) {
      lastErr = String(err?.message || err);
      if (socket) { try { await socket.close(); } catch {} }
    }
  }
  return new Response(`WebSocket 代理失败: ${lastErr}`, { status: 502 });
}

// ============================================================================
// URL 提取、重写、CSS/HTML/Cookie/Redirect 处理器
// ============================================================================
const IGNORED_URL_SCHEME_RE = /^(?:data:|blob:|javascript:|mailto:|tel:|sms:|about:|chrome:|chrome-extension:|#)/i;

function repairCollapsedScheme(raw) {
  return raw.replace(/^(https?|wss?):\/([^/])/i, '$1://$2');
}

function extractTargetFromProxyUrl(fullUrl, proxyOrigin) {
  if (!fullUrl) return '';
  try {
    const u = new URL(fullUrl);
    if (u.origin !== proxyOrigin) return '';
    const candidate = repairCollapsedScheme(u.pathname.slice(1) + u.search + u.hash);
    if (/^(?:https?|wss?):\/\//i.test(candidate)) {
      return new URL(candidate).href;
    }
  } catch {}
  return '';
}

function rewriteUrl(rawUrl, baseUrl, proxyOrigin) {
  if (rawUrl === null || rawUrl === undefined) return rawUrl;
  const trimmed = String(rawUrl).trim();
  if (!trimmed || IGNORED_URL_SCHEME_RE.test(trimmed)) return rawUrl;

  if (
    trimmed.startsWith(`${proxyOrigin}/http://`)
    || trimmed.startsWith(`${proxyOrigin}/https://`)
    || trimmed.startsWith(`${proxyOrigin}/ws://`)
    || trimmed.startsWith(`${proxyOrigin}/wss://`)
  ) {
    return trimmed;
  }

  let input = trimmed;
  if (input.startsWith(`${proxyOrigin}/`)) {
    input = input.slice(proxyOrigin.length);
  }

  try {
    const resolved = new URL(input, baseUrl);
    if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
      return `${proxyOrigin}/${resolved.href}`;
    }
    if (resolved.protocol === 'ws:' || resolved.protocol === 'wss:') {
      const wsProxyOrigin = proxyOrigin.replace(/^http/i, 'ws');
      return `${wsProxyOrigin}/${resolved.href}`;
    }
  } catch {
    return rawUrl;
  }
  return rawUrl;
}

function rewriteSrcset(srcset, baseUrl, proxyOrigin) {
  if (!srcset || typeof srcset !== 'string') return srcset;
  const out = [];
  let i = 0;
  const len = srcset.length;

  while (i < len) {
    while (i < len && /[\s,]/.test(srcset[i])) i++;
    if (i >= len) break;

    const urlStart = i;
    while (i < len && !/\s/.test(srcset[i])) i++;
    let urlPart = srcset.slice(urlStart, i);

    let trailingComma = false;
    if (urlPart.endsWith(',')) {
      trailingComma = true;
      urlPart = urlPart.slice(0, -1);
    }

    let descPart = '';
    if (!trailingComma) {
      const descStart = i;
      while (i < len && srcset[i] !== ',') i++;
      descPart = srcset.slice(descStart, i).trim();
      if (i < len && srcset[i] === ',') i++;
    }

    const rewritten = rewriteUrl(urlPart, baseUrl, proxyOrigin);
    out.push(descPart ? `${rewritten} ${descPart}` : rewritten);
  }
  return out.join(', ');
}

function rewriteCss(cssText, baseUrl, proxyOrigin) {
  if (!cssText) return cssText;
  let result = cssText.replace(
    /@import\s+(?:url\(\s*)?(['"])([^'"]+)\1(?:\s*\))?/gi,
    (match, quote, urlVal) => {
      if (IGNORED_URL_SCHEME_RE.test(urlVal.trim())) return match;
      const rw = rewriteUrl(urlVal, baseUrl, proxyOrigin);
      return match.replace(urlVal, rw);
    }
  );
  result = result.replace(
    /url\(\s*(['"]?)([^)'"]+)\1\s*\)/gi,
    (match, quote, urlVal) => {
      const trimmed = urlVal.trim();
      if (!trimmed || IGNORED_URL_SCHEME_RE.test(trimmed)) return match;
      const rw = rewriteUrl(trimmed, baseUrl, proxyOrigin);
      return `url(${quote}${rw}${quote})`;
    }
  );
  return result;
}

function rewriteSetCookie(cookieStr, proxyIsHttps) {
  const parts = String(cookieStr || '').split(';');
  if (parts.length === 0) return cookieStr;
  let nameVal = parts[0].trim();
  const attrs = [];
  let hasPath = false;

  if (!proxyIsHttps) {
    nameVal = nameVal.replace(/^__(?:Host|Secure)-/i, '');
  }

  for (let i = 1; i < parts.length; i++) {
    const raw = parts[i].trim();
    if (!raw) continue;
    const eq = raw.indexOf('=');
    const k = (eq === -1 ? raw : raw.slice(0, eq)).trim().toLowerCase();
    const v = eq === -1 ? '' : raw.slice(eq + 1).trim();

    if (k === 'domain') continue;
    if (k === 'path') {
      hasPath = true;
      attrs.push('Path=/');
      continue;
    }
    if (k === 'secure') {
      if (proxyIsHttps) attrs.push('Secure');
      continue;
    }
    if (k === 'samesite') {
      if (!proxyIsHttps && v.toLowerCase() === 'none') {
        attrs.push('SameSite=Lax');
      } else {
        attrs.push(raw);
      }
      continue;
    }
    attrs.push(raw);
  }

  if (!hasPath) attrs.push('Path=/');
  return [nameVal, ...attrs].join('; ');
}

function buildClientHookScript(proxyOrigin) {
  const originJson = JSON.stringify(proxyOrigin);
  return `<script data-edgeaccel-hook="1">(function(){
if(window.__EDGEACCEL_HOOKED__)return;
window.__EDGEACCEL_HOOKED__=true;
var PROXY_ORIGIN=${originJson};
var IGNORE_RE=/^(?:data:|blob:|javascript:|mailto:|tel:|sms:|about:|chrome:|chrome-extension:|#)/i;
var SCHEME_RE=/^(?:https?|wss?):\\/\\//i;

function getTargetUrl(){
  var p=location.pathname.slice(1).replace(/^(https?|wss?):\\/([^\\/])/i,'$1://$2');
  if(SCHEME_RE.test(p))return p+location.search+location.hash;
  return location.href;
}
function toProxyUrl(raw,forWs){
  if(raw===null||raw===undefined)return raw;
  var s=String(raw).trim();
  if(!s||IGNORE_RE.test(s))return raw;
  var wsOrigin=PROXY_ORIGIN.replace(/^http/i,'ws');
  if(s.indexOf(PROXY_ORIGIN+'/http://')===0||s.indexOf(PROXY_ORIGIN+'/https://')===0||s.indexOf(wsOrigin+'/ws://')===0||s.indexOf(wsOrigin+'/wss://')===0){
    return s;
  }
  if(s.indexOf('/http://')===0||s.indexOf('/https://')===0){
    return PROXY_ORIGIN+s;
  }
  if(s.indexOf(PROXY_ORIGIN+'/')===0){
    s=s.slice(PROXY_ORIGIN.length);
  }else if(s===PROXY_ORIGIN){
    s='/';
  }
  try{
    var base=getTargetUrl();
    var u=new URL(s,base);
    if(forWs||u.protocol==='ws:'||u.protocol==='wss:'){
      var proto=u.protocol==='http:'?'ws:':(u.protocol==='https:'?'wss:':u.protocol);
      return wsOrigin+'/'+proto+'//'+u.host+u.pathname+u.search+u.hash;
    }
    if(u.protocol==='http:'||u.protocol==='https:'){
      return PROXY_ORIGIN+'/'+u.href;
    }
  }catch(e){}
  return raw;
}
function toProxySrcset(ss){
  if(!ss||typeof ss!=='string')return ss;
  var out=[],i=0,len=ss.length;
  while(i<len){
    while(i<len&&/[\\s,]/.test(ss[i]))i++;
    if(i>=len)break;
    var us=i;
    while(i<len&&!/\\s/.test(ss[i]))i++;
    var u=ss.slice(us,i),tc=false;
    if(u.slice(-1)===','){tc=true;u=u.slice(0,-1);}
    var d='';
    if(!tc){
      var ds=i;
      while(i<len&&ss[i]!==',')i++;
      d=ss.slice(ds,i).trim();
      if(i<len&&ss[i]===',')i++;
    }
    var rw=toProxyUrl(u);
    out.push(d?rw+' '+d:rw);
  }
  return out.join(', ');
}

var origFetch=window.fetch;
if(origFetch){
  window.fetch=function(input,init){
    try{
      if(typeof input==='string'||input instanceof URL){
        input=toProxyUrl(String(input));
      }else if(input&&typeof input==='object'&&typeof input.url==='string'){
        var rw=toProxyUrl(input.url);
        if(rw!==input.url)input=new Request(rw,input);
      }
    }catch(e){}
    return origFetch.call(this,input,init);
  };
}
var origXhrOpen=XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open=function(method,url){
  var args=Array.prototype.slice.call(arguments);
  try{if(args[1])args[1]=toProxyUrl(args[1]);}catch(e){}
  return origXhrOpen.apply(this,args);
};
if(navigator.sendBeacon){
  var origBeacon=navigator.sendBeacon.bind(navigator);
  navigator.sendBeacon=function(url,data){
    try{url=toProxyUrl(url);}catch(e){}
    return origBeacon(url,data);
  };
}
var OrigWS=window.WebSocket;
if(OrigWS){
  window.WebSocket=function(url,protocols){
    var rw=toProxyUrl(url,true);
    return protocols!==undefined?new OrigWS(rw,protocols):new OrigWS(rw);
  };
  window.WebSocket.prototype=OrigWS.prototype;
  window.WebSocket.CONNECTING=OrigWS.CONNECTING;
  window.WebSocket.OPEN=OrigWS.OPEN;
  window.WebSocket.CLOSING=OrigWS.CLOSING;
  window.WebSocket.CLOSED=OrigWS.CLOSED;
}
var OrigES=window.EventSource;
if(OrigES){
  window.EventSource=function(url,cfg){
    return new OrigES(toProxyUrl(url),cfg);
  };
  window.EventSource.prototype=OrigES.prototype;
}
var OrigWorker=window.Worker;
if(OrigWorker){
  window.Worker=function(url,opts){
    var s=String(url||'');
    return new OrigWorker(IGNORE_RE.test(s)?url:toProxyUrl(s),opts);
  };
  window.Worker.prototype=OrigWorker.prototype;
}

function rewriteHistoryUrl(url){
  if(url===null||url===undefined||url==='')return url;
  var rw=toProxyUrl(url);
  if(typeof rw==='string'&&rw.indexOf(PROXY_ORIGIN)===0){
    return rw.slice(PROXY_ORIGIN.length)||'/';
  }
  return url;
}
['pushState','replaceState'].forEach(function(fn){
  var orig=history[fn];
  if(!orig)return;
  history[fn]=function(state,title,url){
    try{if(arguments.length>=3&&url)url=rewriteHistoryUrl(url);}catch(e){}
    return orig.call(this,state,title,url);
  };
});

var origOpen=window.open;
if(origOpen){
  window.open=function(url,name,specs){
    try{if(url)url=toProxyUrl(url);}catch(e){}
    return origOpen.call(this,url,name,specs);
  };
}

var URL_ATTRS={src:1,href:1,action:1,poster:1,formaction:1,data:1};
var origSetAttr=Element.prototype.setAttribute;
Element.prototype.setAttribute=function(name,value){
  try{
    var ln=String(name||'').toLowerCase();
    if(URL_ATTRS[ln]&&typeof value==='string'){
      value=toProxyUrl(value);
    }else if(ln==='srcset'&&typeof value==='string'){
      value=toProxySrcset(value);
    }else if(ln==='integrity'){
      return;
    }
  }catch(e){}
  return origSetAttr.call(this,name,value);
};

function patchProp(proto,prop,isSrcset){
  if(!proto)return;
  var desc=Object.getOwnPropertyDescriptor(proto,prop);
  if(!desc||!desc.set||!desc.configurable)return;
  Object.defineProperty(proto,prop,{
    configurable:true,
    enumerable:desc.enumerable,
    get:desc.get,
    set:function(v){
      try{if(typeof v==='string')v=isSrcset?toProxySrcset(v):toProxyUrl(v);}catch(e){}
      return desc.set.call(this,v);
    }
  });
}
patchProp(window.HTMLScriptElement&&HTMLScriptElement.prototype,'src');
patchProp(window.HTMLImageElement&&HTMLImageElement.prototype,'src');
patchProp(window.HTMLImageElement&&HTMLImageElement.prototype,'srcset',true);
patchProp(window.HTMLLinkElement&&HTMLLinkElement.prototype,'href');
patchProp(window.HTMLAnchorElement&&HTMLAnchorElement.prototype,'href');
patchProp(window.HTMLIFrameElement&&HTMLIFrameElement.prototype,'src');
patchProp(window.HTMLFormElement&&HTMLFormElement.prototype,'action');
patchProp(window.HTMLSourceElement&&HTMLSourceElement.prototype,'src');
patchProp(window.HTMLSourceElement&&HTMLSourceElement.prototype,'srcset',true);
patchProp(window.HTMLMediaElement&&HTMLMediaElement.prototype,'src');

if(navigator.serviceWorker&&navigator.serviceWorker.register){
  navigator.serviceWorker.register=function(){
    return Promise.reject(new Error('ServiceWorker disabled under EdgeAccel proxy'));
  };
}

document.addEventListener('click',function(e){
  var a=e.target&&e.target.closest?e.target.closest('a[href]'):null;
  if(!a)return;
  var raw=a.getAttribute('href');
  if(!raw||IGNORE_RE.test(raw))return;
  var rw=toProxyUrl(raw);
  if(rw&&rw!==raw)origSetAttr.call(a,'href',rw);
},true);
document.addEventListener('submit',function(e){
  var f=e.target;
  if(!f||f.tagName!=='FORM')return;
  var raw=f.getAttribute('action')||getTargetUrl();
  var rw=toProxyUrl(raw);
  if(rw&&rw!==raw)origSetAttr.call(f,'action',rw);
},true);
})();</script>`;
}

function rewriteHtmlResponse(resp, targetUrl, proxyOrigin, injectHook) {
  let baseHref = targetUrl.href;
  const hookHtml = injectHook ? buildClientHookScript(proxyOrigin) : '';
  let hookInjected = !injectHook;

  const rewriteAttr = (el, attrName) => {
    const val = el.getAttribute(attrName);
    if (val !== null) {
      const rw = rewriteUrl(val, baseHref, proxyOrigin);
      if (rw !== val) el.setAttribute(attrName, rw);
    }
  };

  let styleBuf = '';

  const rewriter = new HTMLRewriter()
    .on('head', {
      element(el) {
        if (!hookInjected) {
          el.prepend(hookHtml, { html: true });
          hookInjected = true;
        }
      },
    })
    .on('body', {
      element(el) {
        if (!hookInjected) {
          el.prepend(hookHtml, { html: true });
          hookInjected = true;
        }
      },
    })
    .on('base', {
      element(el) {
        const bh = el.getAttribute('href');
        if (bh) {
          try { baseHref = new URL(bh, targetUrl.href).href; } catch {}
        }
        el.remove();
      },
    })
    .on('meta[http-equiv]', {
      element(el) {
        const eq = (el.getAttribute('http-equiv') || '').trim().toLowerCase();
        if (eq === 'content-security-policy' || eq === 'content-security-policy-report-only') {
          el.remove();
          return;
        }
        if (eq === 'refresh') {
          const content = el.getAttribute('content') || '';
          const m = content.match(/^(\s*\d+\s*;\s*url\s*=\s*)(['"]?)([^'"]+)\2\s*$/i);
          if (m) {
            const rw = rewriteUrl(m[3], baseHref, proxyOrigin);
            el.setAttribute('content', `${m[1]}${m[2]}${rw}${m[2]}`);
          }
        }
      },
    })
    .on('a[href], area[href], link[href], link[imagesrcset]', {
      element(el) {
        rewriteAttr(el, 'href');
        const iss = el.getAttribute('imagesrcset');
        if (iss) el.setAttribute('imagesrcset', rewriteSrcset(iss, baseHref, proxyOrigin));
        if (el.hasAttribute('integrity')) el.removeAttribute('integrity');
      },
    })
    .on('script', {
      element(el) {
        rewriteAttr(el, 'src');
        if (el.hasAttribute('integrity')) el.removeAttribute('integrity');
        if (el.hasAttribute('nonce')) el.removeAttribute('nonce');
      },
    })
    .on('img, iframe, frame, embed, audio, video, source, track, input', {
      element(el) {
        rewriteAttr(el, 'src');
        rewriteAttr(el, 'poster');
        rewriteAttr(el, 'formaction');
        const ss = el.getAttribute('srcset');
        if (ss) el.setAttribute('srcset', rewriteSrcset(ss, baseHref, proxyOrigin));
      },
    })
    .on('form', {
      element(el) {
        const action = el.getAttribute('action');
        if (action !== null) {
          el.setAttribute('action', rewriteUrl(action || baseHref, baseHref, proxyOrigin));
        } else {
          el.setAttribute('action', `${proxyOrigin}/${baseHref}`);
        }
      },
    })
    .on('button[formaction]', {
      element(el) {
        rewriteAttr(el, 'formaction');
      },
    })
    .on('object[data]', {
      element(el) {
        rewriteAttr(el, 'data');
      },
    })
    .on('image[href], use[href], image[xlink\\:href], use[xlink\\:href]', {
      element(el) {
        rewriteAttr(el, 'href');
        rewriteAttr(el, 'xlink:href');
      },
    })
    .on('[data-src], [data-href], [data-url], [data-original], [data-srcset]', {
      element(el) {
        rewriteAttr(el, 'data-src');
        rewriteAttr(el, 'data-href');
        rewriteAttr(el, 'data-url');
        rewriteAttr(el, 'data-original');
        const dss = el.getAttribute('data-srcset');
        if (dss) el.setAttribute('data-srcset', rewriteSrcset(dss, baseHref, proxyOrigin));
      },
    })
    .on('[style]', {
      element(el) {
        const st = el.getAttribute('style');
        if (st && (st.includes('url(') || st.includes('URL('))) {
          el.setAttribute('style', rewriteCss(st, baseHref, proxyOrigin));
        }
      },
    })
    .on('style', {
      element() {
        styleBuf = '';
      },
      text(chunk) {
        styleBuf += chunk.text;
        if (chunk.lastInTextNode) {
          const rw = rewriteCss(styleBuf, baseHref, proxyOrigin);
          styleBuf = '';
          chunk.replace(rw);
        } else {
          chunk.remove();
        }
      },
    });

  return rewriter.transform(resp);
}

// ============================================================================
// 核心请求代理分发（基于 KV 多节点选择 + CF/非CF 智能分流）
// ============================================================================
const STRIP_RESP_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'strict-transport-security',
  'clear-site-data',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'report-to',
  'nel',
  'expect-ct',
  'alt-svc',
  'public-key-pins',
  'connection',
  'keep-alive',
  'transfer-encoding',
]);

function isTextHtml(contentType) {
  const ct = String(contentType || '').toLowerCase();
  return ct.includes('text/html') || ct.includes('application/xhtml+xml');
}

function isTextCss(contentType) {
  return String(contentType || '').toLowerCase().includes('text/css');
}

function shouldInjectHook(request, contentType) {
  if (!isTextHtml(contentType)) return false;
  const dest = (request.headers.get('sec-fetch-dest') || '').toLowerCase();
  const accept = (request.headers.get('accept') || '').toLowerCase();
  if (contentType.toLowerCase().includes('turbo-stream')) return false;
  if (dest && dest !== 'document' && dest !== 'iframe' && dest !== 'frame') return false;
  if (request.headers.get('x-requested-with') === 'XMLHttpRequest' && !accept.includes('text/html')) return false;
  return true;
}

function buildFinalResponseHeaders(upstreamHeaders, targetUrl, proxyOrigin, routeLabel, proxyIsHttps, stripEncodingAndLength = false) {
  const out = new Headers();
  const setCookies = typeof upstreamHeaders.getSetCookie === 'function'
    ? upstreamHeaders.getSetCookie()
    : [];

  for (const [k, v] of upstreamHeaders.entries()) {
    const lk = k.toLowerCase();
    if (lk === 'set-cookie') continue;
    if (STRIP_RESP_HEADERS.has(lk)) continue;
    if (stripEncodingAndLength && (lk === 'content-encoding' || lk === 'content-length')) continue;

    if (lk === 'location') {
      out.set('location', rewriteUrl(v, targetUrl.href, proxyOrigin));
      continue;
    }
    if (lk === 'refresh') {
      const m = v.match(/^(\s*\d+\s*;\s*url\s*=\s*)(['"]?)([^'"]+)\2\s*$/i);
      out.set('refresh', m ? `${m[1]}${m[2]}${rewriteUrl(m[3], targetUrl.href, proxyOrigin)}${m[2]}` : v);
      continue;
    }
    if (lk === 'access-control-allow-origin') continue;
    out.append(k, v);
  }

  for (const ck of setCookies) {
    out.append('set-cookie', rewriteSetCookie(ck, proxyIsHttps));
  }

  out.set('access-control-allow-origin', proxyOrigin);
  out.set('access-control-allow-credentials', 'true');
  out.set('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD');
  out.set('access-control-allow-headers', '*');
  out.set('access-control-expose-headers', '*');
  out.set('x-proxy-route', toAsciiHeaderValue(routeLabel));
  out.set('x-proxy-target', targetUrl.origin);

  return out;
}

async function proxyRequest(request, env, state, targetUrl, proxyUrl) {
  const proxyOrigin = proxyUrl.origin;
  const proxyIsHttps = proxyUrl.protocol === 'https:';
  const timeoutSec = Math.max(5, Math.min(30, Number(state.settings?.timeoutSec || 15)));
  const timeoutMs = timeoutSec * 1000;

  const targetHostLower = targetUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (targetHostLower === proxyUrl.hostname.toLowerCase()) {
    return new Response('禁止循环代理当前加速站自身域名', { status: 400 });
  }
  if (targetHostLower === 'localhost' || isPrivateIp(targetHostLower)) {
    return new Response('出于安全策略，禁止代理内网或本地环回地址', { status: 403 });
  }

  const [resolvedIp, proxyConfig] = await Promise.all([
    resolveHostDoH(targetHostLower),
    resolveProxyConfigFromKv(state, request),
  ]);

  if (resolvedIp && isPrivateIp(resolvedIp)) {
    return new Response('目标域名解析为内网保留 IP，已拒绝访问', { status: 403 });
  }

  const targetIsCf = isCloudflareTarget(targetHostLower, resolvedIp) || isMarkedCfFallback(targetHostLower);
  const cfProxies = getEligibleProxies(proxyConfig, targetIsCf, false);
  const isWsUpgrade = (request.headers.get('upgrade') || '').toLowerCase() === 'websocket';

  // ---------------- WebSocket 代理分支 ----------------
  if (isWsUpgrade) {
    if (targetIsCf && cfProxies.length > 0) {
      return await handleWebSocketViaProxySocket(targetUrl, request, cfProxies, timeoutMs);
    }
    try {
      const wsHttpUrl = targetUrl.href.replace(/^wss:/i, 'https:').replace(/^ws:/i, 'http:');
      const wsHeaders = buildForwardHeaders(request.headers, new URL(wsHttpUrl), proxyOrigin, false);
      wsHeaders.set('upgrade', 'websocket');
      wsHeaders.set('connection', 'Upgrade');
      const wsResp = await fetchWithTimeout(wsHttpUrl, { headers: wsHeaders }, timeoutMs);
      if (wsResp.status === 101) return wsResp;
      if ((wsResp.status === 522 || wsResp.status === 530) && proxyConfig.configured) {
        const fb = getEligibleProxies(proxyConfig, false, true);
        if (fb.length > 0) {
          markHostAsCfFallback(targetHostLower);
          return await handleWebSocketViaProxySocket(targetUrl, request, fb, timeoutMs);
        }
      }
      return wsResp;
    } catch (err) {
      if (isCfBlockedError(err) && proxyConfig.configured) {
        const fb = getEligibleProxies(proxyConfig, false, true);
        if (fb.length > 0) {
          markHostAsCfFallback(targetHostLower);
          return await handleWebSocketViaProxySocket(targetUrl, request, fb, timeoutMs);
        }
      }
      return new Response(`WebSocket 代理失败: ${err?.message || err}`, { status: 502 });
    }
  }

  // ---------------- 普通 HTTP/HTTPS 代理分支 ----------------
  const method = request.method.toUpperCase();
  const hasBody = method !== 'GET' && method !== 'HEAD' && request.body !== null;

  let cachedBodyBytes = null;
  const loadBodyBytes = async () => {
    if (!hasBody) return null;
    if (cachedBodyBytes === null) {
      cachedBodyBytes = new Uint8Array(await request.arrayBuffer());
    }
    return cachedBodyBytes;
  };

  let upstreamResp = null;
  let routeLabel = 'direct';
  let viaRawSocket = false;
  let proxyErr = '';

  // 1. 命中 CF 托管目标且 KV 已配置可用节点：优先走所选/默认节点的 ProxyIP + 纯 JS TLS 1.3
  if (targetIsCf && cfProxies.length > 0) {
    const sockHeaders = buildForwardHeaders(request.headers, targetUrl, proxyOrigin, true);
    const bodyBytes = await loadBodyBytes();
    const pRes = await fetchViaProxySocket(targetUrl, method, sockHeaders, bodyBytes, cfProxies, timeoutMs);
    if (pRes.ok) {
      upstreamResp = pRes.response;
      routeLabel = `proxyip [${pRes.via}]`;
      viaRawSocket = true;
    } else {
      proxyErr = pRes.error;
    }
  }

  // 2. 非 CF 目标 Worker 直接直连（如 GitHub 等），或 CF 目标未配置/节点失败时的兜底直连
  let directErr = '';
  if (!upstreamResp) {
    try {
      const directHeaders = buildForwardHeaders(request.headers, targetUrl, proxyOrigin, false);
      const fetchInit = { method, headers: directHeaders, redirect: 'manual' };
      if (hasBody) {
        fetchInit.body = cachedBodyBytes !== null ? cachedBodyBytes : request.body;
      }
      upstreamResp = await fetchWithTimeout(targetUrl.href, fetchInit, timeoutMs);
      routeLabel = 'direct';
      viaRawSocket = false;
    } catch (err) {
      directErr = String(err?.message || err);
    }
  }

  // 3. 若直连触发 CF 典型拦截 (522/530/1003) 且尚未走过 ProxyIP，自动回退 ProxyIP
  const directLooksCfBlocked = !upstreamResp
    ? isCfBlockedError(directErr)
    : (upstreamResp.status === 522 || upstreamResp.status === 530);

  if (!targetIsCf && directLooksCfBlocked && proxyConfig.configured) {
    const fallbackProxies = getEligibleProxies(proxyConfig, false, true);
    if (fallbackProxies.length > 0) {
      const sockHeaders = buildForwardHeaders(request.headers, targetUrl, proxyOrigin, true);
      const bodyBytes = hasBody && cachedBodyBytes !== null ? cachedBodyBytes : null;
      if (!hasBody || bodyBytes !== null) {
        const pRes = await fetchViaProxySocket(targetUrl, method, sockHeaders, bodyBytes, fallbackProxies, timeoutMs);
        if (pRes.ok) {
          markHostAsCfFallback(targetHostLower);
          upstreamResp = pRes.response;
          routeLabel = `proxyip-fallback [${pRes.via}]`;
          viaRawSocket = true;
          directErr = '';
        }
      }
    }
  }

  if (!upstreamResp) {
    const msg = [
      `目标请求失败: ${targetUrl.href}`,
      targetIsCf && !proxyConfig.configured ? '提示：检测到目标为 Cloudflare 托管站点，请前往 /__admin 后台添加并启用 ProxyIP 节点' : '',
      proxyErr ? `ProxyIP 错误: ${proxyErr}` : '',
      directErr ? `直连错误: ${directErr}` : '',
    ].filter(Boolean).join('\n');
    return new Response(msg, {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'x-proxy-route': 'failed' },
    });
  }

  const contentType = upstreamResp.headers.get('content-type') || '';
  const isRedirect = upstreamResp.status >= 300 && upstreamResp.status < 400 && upstreamResp.headers.has('location');
  const isHtml = !isRedirect && isTextHtml(contentType);
  const isCss = !isRedirect && isTextCss(contentType);
  const willRewriteBody = (isHtml || isCss) && method !== 'HEAD' && upstreamResp.body !== null;

  const finalHeaders = buildFinalResponseHeaders(
    upstreamResp.headers,
    targetUrl,
    proxyOrigin,
    routeLabel,
    proxyIsHttps,
    willRewriteBody
  );

  const fetchDest = (request.headers.get('sec-fetch-dest') || '').toLowerCase();
  if (isHtml || fetchDest === 'document') {
    const secAttr = proxyIsHttps ? '; Secure' : '';
    finalHeaders.append(
      'set-cookie',
      `${ORIGIN_COOKIE_NAME}=${encodeURIComponent(targetUrl.origin)}; Path=/; SameSite=Lax${secAttr}`
    );
  }

  if (!willRewriteBody) {
    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: finalHeaders,
    });
  }

  let bodyForRewrite = upstreamResp.body;
  if (viaRawSocket && upstreamResp.headers.get('content-length') !== '0') {
    const ce = (upstreamResp.headers.get('content-encoding') || '').toLowerCase().trim();
    if (ce === 'gzip' || ce === 'x-gzip') {
      bodyForRewrite = bodyForRewrite.pipeThrough(new DecompressionStream('gzip'));
    } else if (ce === 'deflate') {
      bodyForRewrite = bodyForRewrite.pipeThrough(new DecompressionStream('deflate'));
    }
  }

  if (isCss) {
    const cssText = await new Response(bodyForRewrite).text();
    const rewrittenCss = rewriteCss(cssText, targetUrl.href, proxyOrigin);
    return new Response(rewrittenCss, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: finalHeaders,
    });
  }

  const intermediateResp = new Response(bodyForRewrite, {
    status: upstreamResp.status,
    statusText: upstreamResp.statusText,
    headers: finalHeaders,
  });
  return rewriteHtmlResponse(intermediateResp, targetUrl, proxyOrigin, shouldInjectHook(request, contentType));
}

// ============================================================================
// 后台节点连通性实测（经由 ProxyIP + 纯 JS TLS 1.3 访问 cloudflare.com/cdn-cgi/trace）
// ============================================================================
async function testSingleProxyNode(node, cfColo = 'SJC') {
  const t0 = Date.now();
  const resolved = await resolveNodeEntries(node, cfColo, true);
  if (resolved.entries.length === 0) {
    return {
      ok: false,
      latencyMs: Date.now() - t0,
      resolvedCount: 0,
      mode: detectAddressModeHint(node.address),
      colo: '',
      error: '地址格式无效或 TXT 未解析到有效 IP',
      testedAt: Math.floor(Date.now() / 1000),
    };
  }

  const testUrl = new URL('https://www.cloudflare.com/cdn-cgi/trace');
  const headers = new Headers({
    'user-agent': 'EdgeAccel-Probe/1.0',
    accept: '*/*',
    'accept-encoding': 'identity',
  });
  const res = await fetchViaProxySocket(testUrl, 'GET', headers, null, resolved.entries.slice(0, 3), 8000);
  const latencyMs = Date.now() - t0;

  if (!res.ok) {
    return {
      ok: false,
      latencyMs,
      resolvedCount: resolved.entries.length,
      mode: resolved.mode || detectAddressModeHint(node.address),
      colo: '',
      error: res.error || '连接失败',
      testedAt: Math.floor(Date.now() / 1000),
    };
  }

  let bodyText = '';
  try {
    bodyText = await res.response.text();
  } catch {}
  const coloMatch = bodyText.match(/^colo=([^\r\n]+)/m);
  const ipMatch = bodyText.match(/^ip=([^\r\n]+)/m);
  const locMatch = bodyText.match(/^loc=([^\r\n]+)/m);
  const ok = res.response.status >= 200 && res.response.status < 400 && (!!coloMatch || bodyText.length > 0);

  return {
    ok,
    latencyMs,
    resolvedCount: resolved.entries.length,
    mode: resolved.mode || detectAddressModeHint(node.address),
    colo: coloMatch ? coloMatch[1].trim() : '',
    exitIp: ipMatch ? ipMatch[1].trim() : '',
    loc: locMatch ? locMatch[1].trim() : '',
    httpStatus: res.response.status,
    error: ok ? '' : `HTTP ${res.response.status}`,
    testedAt: Math.floor(Date.now() / 1000),
  };
}

// ============================================================================
// 公开 API（首页状态、脱敏节点列表、路由检测）
// ============================================================================
function sanitizePublicNode(node, defaultNodeId) {
  return {
    id: node.id,
    name: node.name,
    region: node.region,
    remark: node.remark,
    isDefault: node.id === defaultNodeId,
    modeHint: detectAddressModeHint(node.address),
    lastTest: node.lastTest
      ? {
          ok: !!node.lastTest.ok,
          latencyMs: Number(node.lastTest.latencyMs || 0),
          colo: String(node.lastTest.colo || ''),
          testedAt: Number(node.lastTest.testedAt || 0),
        }
      : null,
  };
}

async function handlePublicStatusApi(request, env, state, kvBound) {
  const cookies = parseCookies(request.headers.get('cookie'));
  const selectedNodeId = cookies[NODE_COOKIE_NAME] || '';
  const { activeNode, defaultNode } = getEffectiveNodesForRequest(state, selectedNodeId);
  const enabledNodes = state.nodes.filter((n) => n.enabled && n.address);

  return Response.json({
    kvBound,
    colo: request?.cf?.colo || 'CF Edge',
    siteTitle: state.settings.siteTitle,
    siteSubtitle: state.settings.siteSubtitle,
    timeoutSec: state.settings.timeoutSec,
    allowUserSelectNode: state.settings.allowUserSelectNode,
    autoFailover: state.settings.autoFailover,
    configured: enabledNodes.length > 0,
    totalNodes: enabledNodes.length,
    defaultNodeId: defaultNode ? defaultNode.id : '',
    selectedNodeId: state.settings.allowUserSelectNode ? (selectedNodeId || 'default') : 'default',
    activeNode: activeNode ? sanitizePublicNode(activeNode, defaultNode?.id || '') : null,
    nodes: state.settings.allowUserSelectNode
      ? enabledNodes.map((n) => sanitizePublicNode(n, defaultNode?.id || ''))
      : (defaultNode ? [sanitizePublicNode(defaultNode, defaultNode.id)] : []),
  }, {
    headers: { 'cache-control': 'no-store' },
  });
}

async function handlePublicCheckApi(request, state, url) {
  let raw = (url.searchParams.get('url') || '').trim();
  const nodeParam = (url.searchParams.get('node') || '').trim();
  if (!raw) return Response.json({ ok: false, error: '请输入要检测的网址' }, { status: 400 });
  if (!/^https?:\/\//i.test(raw)) raw = `https://${raw}`;
  let target;
  try {
    target = new URL(raw);
  } catch {
    return Response.json({ ok: false, error: 'URL 格式无效' }, { status: 400 });
  }
  const host = target.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const [resolvedIp, cfg] = await Promise.all([
    resolveHostDoH(host),
    resolveProxyConfigFromKv(state, request, nodeParam),
  ]);
  const isCf = isCloudflareTarget(host, resolvedIp) || isMarkedCfFallback(host);
  const eligible = getEligibleProxies(cfg, isCf, false);

  return Response.json({
    ok: true,
    url: target.href,
    host,
    resolvedIp: resolvedIp || '未解析到公网 IP',
    isCloudflare: isCf,
    route: isCf
      ? (eligible.length > 0
          ? `ProxyIP 出口 → ${cfg.activeNode?.name || '默认节点'} (${eligible[0].label || cfg.mode})`
          : 'CF 目标（未配置可用节点，请前往后台添加 ProxyIP）')
      : 'Worker 原生直连',
    proxyConfigured: cfg.configured,
    activeNodeName: cfg.activeNode?.name || '',
  }, {
    headers: { 'cache-control': 'no-store' },
  });
}

// ============================================================================
// 后台管理 API（路径严格隔离在 /__admin/api/*，配合 Path=/__admin HttpOnly Cookie + Referer 校验）
// ============================================================================
function verifyAdminCsrf(request, proxyOrigin) {
  if (request.method === 'GET' || request.method === 'HEAD') return true;
  const xrw = request.headers.get('x-requested-with');
  const ref = request.headers.get('referer') || '';
  // 浏览器禁止第三方被代理页面的 JS 伪造 Referer，故要求 Referer 必须源自 /__admin
  if (xrw !== 'EdgeAccel-Admin') return false;
  if (ref && !ref.startsWith(`${proxyOrigin}/__admin`)) return false;
  return true;
}

function makeAdminCookie(token, proxyIsHttps, maxAgeSec = TOKEN_TTL_SEC) {
  const sec = proxyIsHttps ? '; Secure' : '';
  return `${ADMIN_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/__admin; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${sec}`;
}

function parseBatchImportLines(text) {
  const lines = String(text || '').split(/\r?\n/);
  const items = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) continue;

    let name = '';
    let address = '';
    let region = '';
    let remark = '';

    if (line.includes('|')) {
      const cols = line.split('|').map((c) => c.trim());
      // 格式：名称 | 地址 | 地区(可选) | 备注(可选)
      if (cols.length >= 2 && cols[1]) {
        name = cols[0];
        address = cols[1];
        region = cols[2] || '';
        remark = cols[3] || '';
      }
    } else if (line.includes('#')) {
      const idx = line.indexOf('#');
      address = line.slice(0, idx).trim();
      name = line.slice(idx + 1).trim();
    } else {
      address = line;
    }

    if (!address) continue;
    if (!name) {
      const cleanAddr = address.replace(/^(?:socks5?|https?|txt):\/\//i, '').split('@').pop();
      name = cleanAddr.slice(0, 36);
    }
    items.push({ name, address, region: region.toUpperCase().slice(0, 16), remark });
  }
  return items;
}

async function handleAdminRoute(request, env, proxyUrl) {
  const proxyOrigin = proxyUrl.origin;
  const proxyIsHttps = proxyUrl.protocol === 'https:';
  const path = proxyUrl.pathname;
  const { data: state, kvBound } = await loadState(env);

  // 后台前端页面
  if (path === '/__admin' || path === '/__admin/') {
    return new Response(renderAdminPage(state.settings.siteTitle, kvBound), {
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-frame-options': 'DENY',
        'content-security-policy': "frame-ancestors 'none'",
      },
    });
  }

  // 以下均为 /__admin/api/* 接口
  if (!verifyAdminCsrf(request, proxyOrigin)) {
    return Response.json({ ok: false, error: '非法请求来源（CSRF 校验失败）' }, { status: 403 });
  }

  const cookies = parseCookies(request.headers.get('cookie'));
  const isAuthed = await verifyAuthToken(cookies[ADMIN_COOKIE_NAME], state, env);

  if (path === '/__admin/api/login' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const u = String(body.username || '').trim();
    const p = String(body.password || '');
    const userOk = timingSafeEqual(u, state.admin.username);
    const passOk = await verifyPassword(p, state.admin.passwordHash);
    if (!userOk || !passOk) {
      return Response.json({ ok: false, error: '用户名或密码错误' }, { status: 401 });
    }
    const token = await makeAuthToken(state.admin.username, env?.AUTH_SECRET || state.secret);
    return Response.json(
      { ok: true, isDefaultPass: !!state.admin.isDefaultPass },
      { headers: { 'set-cookie': makeAdminCookie(token, proxyIsHttps) } }
    );
  }

  if (path === '/__admin/api/logout' && request.method === 'POST') {
    return Response.json(
      { ok: true },
      { headers: { 'set-cookie': makeAdminCookie('', proxyIsHttps, 0) } }
    );
  }

  if (path === '/__admin/api/session' && request.method === 'GET') {
    return Response.json({
      ok: true,
      authenticated: isAuthed,
      kvBound,
      username: isAuthed ? state.admin.username : '',
      isDefaultPass: isAuthed ? !!state.admin.isDefaultPass : false,
    }, { headers: { 'cache-control': 'no-store' } });
  }

  if (!isAuthed) {
    return Response.json({ ok: false, error: '请先登录后台' }, { status: 401 });
  }

  if (path === '/__admin/api/state' && request.method === 'GET') {
    return Response.json({
      ok: true,
      kvBound,
      colo: request?.cf?.colo || 'CF Edge',
      admin: { username: state.admin.username, isDefaultPass: !!state.admin.isDefaultPass },
      settings: state.settings,
      nodes: state.nodes.map((n) => ({ ...n, modeHint: detectAddressModeHint(n.address) })),
    }, { headers: { 'cache-control': 'no-store' } });
  }

  if (!kvBound) {
    return Response.json({ ok: false, error: '尚未绑定 KV 命名空间（EDGE_KV），无法持久化保存修改' }, { status: 500 });
  }

  // 新增或编辑单个节点
  if (path === '/__admin/api/node' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const address = String(body.address || '').trim();
    if (!address) return Response.json({ ok: false, error: '节点地址不能为空' }, { status: 400 });

    const id = String(body.id || '').trim();
    const existingIdx = id ? state.nodes.findIndex((n) => n.id === id) : -1;

    if (existingIdx >= 0) {
      const prev = state.nodes[existingIdx];
      state.nodes[existingIdx] = normalizeNode({
        ...prev,
        name: body.name || prev.name,
        region: body.region !== undefined ? body.region : prev.region,
        address,
        enabled: body.enabled !== undefined ? !!body.enabled : prev.enabled,
        remark: body.remark !== undefined ? body.remark : prev.remark,
        lastTest: address !== prev.address ? null : prev.lastTest,
      });
      if (body.setDefault) state.settings.defaultNodeId = state.nodes[existingIdx].id;
    } else {
      const created = normalizeNode({
        id: `n_${randomHex(6)}`,
        name: body.name || address.slice(0, 36),
        region: body.region || '',
        address,
        enabled: body.enabled !== false,
        remark: body.remark || '',
        createdAt: Math.floor(Date.now() / 1000),
      });
      state.nodes.push(created);
      if (body.setDefault || !state.settings.defaultNodeId) {
        state.settings.defaultNodeId = created.id;
      }
    }

    await saveState(env, state);
    return Response.json({ ok: true, settings: state.settings, nodes: state.nodes });
  }

  // 批量导入节点（支持多行文本或 JSON 节点数组）
  if (path === '/__admin/api/nodes/batch' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const skipDup = body.skipDuplicate !== false;
    const existingAddrs = new Set(state.nodes.map((n) => n.address.toLowerCase()));
    let parsedList = [];

    if (Array.isArray(body.nodes)) {
      parsedList = body.nodes.map((x) => ({
        name: String(x?.name || '').trim(),
        address: String(x?.address || '').trim(),
        region: String(x?.region || '').trim(),
        remark: String(x?.remark || '').trim(),
        enabled: x?.enabled !== false,
      })).filter((x) => x.address);
    } else {
      parsedList = parseBatchImportLines(body.text || '');
    }

    let added = 0;
    let skipped = 0;
    for (const item of parsedList) {
      const key = item.address.toLowerCase();
      if (skipDup && existingAddrs.has(key)) {
        skipped++;
        continue;
      }
      existingAddrs.add(key);
      const created = normalizeNode({
        ...item,
        id: `n_${randomHex(6)}`,
        enabled: item.enabled !== false,
        createdAt: Math.floor(Date.now() / 1000),
      });
      state.nodes.push(created);
      if (!state.settings.defaultNodeId && created.enabled) {
        state.settings.defaultNodeId = created.id;
      }
      added++;
    }

    await saveState(env, state);
    return Response.json({ ok: true, added, skipped, total: state.nodes.length });
  }

  // 设为默认节点
  if (path === '/__admin/api/node/default' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const id = String(body.id || '').trim();
    const target = state.nodes.find((n) => n.id === id);
    if (!target) return Response.json({ ok: false, error: '未找到指定节点' }, { status: 404 });
    target.enabled = true;
    state.settings.defaultNodeId = target.id;
    await saveState(env, state);
    return Response.json({ ok: true, defaultNodeId: target.id });
  }

  // 启停节点
  if (path === '/__admin/api/node/toggle' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const id = String(body.id || '').trim();
    const target = state.nodes.find((n) => n.id === id);
    if (!target) return Response.json({ ok: false, error: '未找到指定节点' }, { status: 404 });
    target.enabled = body.enabled !== undefined ? !!body.enabled : !target.enabled;
    if (!target.enabled && state.settings.defaultNodeId === target.id) {
      const fallback = state.nodes.find((n) => n.enabled && n.id !== target.id);
      state.settings.defaultNodeId = fallback ? fallback.id : '';
    }
    await saveState(env, state);
    return Response.json({ ok: true, enabled: target.enabled, defaultNodeId: state.settings.defaultNodeId });
  }

  // 删除节点（支持单个或批量 ids）
  if (path === '/__admin/api/node/delete' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const ids = new Set(Array.isArray(body.ids) ? body.ids : (body.id ? [body.id] : []));
    if (ids.size === 0) return Response.json({ ok: false, error: '未指定要删除的节点' }, { status: 400 });
    state.nodes = state.nodes.filter((n) => !ids.has(n.id));
    if (ids.has(state.settings.defaultNodeId)) {
      const firstEnabled = state.nodes.find((n) => n.enabled);
      state.settings.defaultNodeId = firstEnabled ? firstEnabled.id : '';
    }
    await saveState(env, state);
    return Response.json({ ok: true, remaining: state.nodes.length, defaultNodeId: state.settings.defaultNodeId });
  }

  // 节点测速
  if (path === '/__admin/api/node/test' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const id = String(body.id || '').trim();
    const target = state.nodes.find((n) => n.id === id);
    if (!target) return Response.json({ ok: false, error: '未找到指定节点' }, { status: 404 });
    const result = await testSingleProxyNode(target, request?.cf?.colo || 'SJC');
    target.lastTest = result;
    await saveState(env, state);
    return Response.json({ ok: true, id: target.id, result });
  }

  // 更新全局设置
  if (path === '/__admin/api/settings' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    if (body.siteTitle !== undefined) state.settings.siteTitle = String(body.siteTitle).trim().slice(0, 60) || 'CF-WEB-PROXY';
    if (body.siteSubtitle !== undefined) state.settings.siteSubtitle = String(body.siteSubtitle).trim().slice(0, 180);
    if (body.timeoutSec !== undefined) state.settings.timeoutSec = Math.max(5, Math.min(30, Number(body.timeoutSec) || 15));
    if (body.allowUserSelectNode !== undefined) state.settings.allowUserSelectNode = !!body.allowUserSelectNode;
    if (body.autoFailover !== undefined) state.settings.autoFailover = !!body.autoFailover;
    await saveState(env, state);
    return Response.json({ ok: true, settings: state.settings });
  }

  // 修改管理员账号密码
  if (path === '/__admin/api/password' && request.method === 'POST') {
    let body = {};
    try { body = await request.json(); } catch {}
    const currentPass = String(body.currentPassword || '');
    const newUser = String(body.newUsername || state.admin.username).trim();
    const newPass = String(body.newPassword || '');

    if (!(await verifyPassword(currentPass, state.admin.passwordHash))) {
      return Response.json({ ok: false, error: '当前密码不正确' }, { status: 400 });
    }
    if (!newUser || newUser.length < 2) {
      return Response.json({ ok: false, error: '用户名至少需要 2 个字符' }, { status: 400 });
    }
    if (newPass.length < 6) {
      return Response.json({ ok: false, error: '新密码至少需要 6 个字符' }, { status: 400 });
    }

    state.admin.username = newUser;
    state.admin.passwordHash = await hashPassword(newPass);
    state.admin.isDefaultPass = false;
    await saveState(env, state);

    const token = await makeAuthToken(state.admin.username, env?.AUTH_SECRET || state.secret);
    return Response.json(
      { ok: true, username: newUser },
      { headers: { 'set-cookie': makeAdminCookie(token, proxyIsHttps) } }
    );
  }

  return Response.json({ ok: false, error: '未知的后台接口' }, { status: 404 });
}

// ============================================================================
// 前端加速首页（带多节点选择器）
// ============================================================================
function renderHomePage(proxyOrigin, state) {
  const safeOrigin = escapeHtml(proxyOrigin);
  const safeTitle = escapeHtml(state.settings.siteTitle || 'CF-WEB-PROXY');
  const safeSub = escapeHtml(state.settings.siteSubtitle || '');

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${safeTitle}</title>
<style>
  :root {
    --bg: #0b1120;
    --card: rgba(17, 24, 39, 0.88);
    --card-2: #162033;
    --border: rgba(148, 163, 184, 0.16);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #6366f1;
    --ok: #22c55e;
    --warn: #f59e0b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    background: radial-gradient(circle at 18% 0%, rgba(56, 189, 248, 0.14), transparent 45%),
                radial-gradient(circle at 82% 8%, rgba(99, 102, 241, 0.14), transparent 45%),
                var(--bg);
    color: var(--text);
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 20px 16px 64px;
  }
  .topbar {
    width: 100%; max-width: 860px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    margin-bottom: 24px;
  }
  .brand { font-weight: 800; font-size: 16px; letter-spacing: -0.01em; color: #f8fafc; display: flex; align-items: center; gap: 8px; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: linear-gradient(135deg, var(--accent), var(--accent-2)); }
  .nav-link {
    text-decoration: none; color: #e2e8f0; font-size: 13px; font-weight: 600;
    padding: 8px 14px; border-radius: 10px;
    background: rgba(148, 163, 184, 0.12); border: 1px solid var(--border);
    transition: background .15s, border-color .15s;
  }
  .nav-link:hover { background: rgba(56, 189, 248, 0.16); border-color: rgba(56, 189, 248, 0.4); color: #fff; }

  .wrap { width: 100%; max-width: 860px; }
  .hero { text-align: center; margin-bottom: 24px; }
  .badge {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 5px 12px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.12); border: 1px solid rgba(56, 189, 248, 0.28);
    color: var(--accent); font-size: 12px; font-weight: 600;
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 8px var(--ok); }
  .dot.warn { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
  h1 {
    margin: 14px 0 8px; font-size: clamp(26px, 4vw, 38px); font-weight: 800; letter-spacing: -0.02em;
    background: linear-gradient(135deg, #f8fafc 30%, #38bdf8 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
  }
  .sub { margin: 0; color: var(--muted); font-size: 14px; line-height: 1.6; }

  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 22px;
    backdrop-filter: blur(12px);
    box-shadow: 0 20px 50px rgba(0,0,0,0.35);
    margin-bottom: 18px;
  }
  .input-row { display: flex; gap: 10px; flex-wrap: wrap; }
  .url-input {
    flex: 1; min-width: 240px; height: 48px; padding: 0 16px;
    border-radius: 12px; border: 1px solid rgba(148, 163, 184, 0.26);
    background: #0f172a; color: var(--text); font-size: 15px; outline: none;
    transition: border-color .2s, box-shadow .2s;
  }
  .url-input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56,189,248,0.18); }
  .btn {
    height: 48px; padding: 0 22px; border: none; border-radius: 12px; cursor: pointer;
    font-size: 14px; font-weight: 600; color: #fff;
    background: linear-gradient(135deg, #0284c7, #4f46e5);
    transition: transform .12s, filter .2s;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  }
  .btn:hover { filter: brightness(1.1); }
  .btn:active { transform: scale(0.98); }
  .btn-ghost {
    background: rgba(148, 163, 184, 0.12); color: var(--text);
    border: 1px solid var(--border); height: 36px; padding: 0 13px; font-size: 12.5px;
  }
  .btn-ghost:hover { background: rgba(148, 163, 184, 0.22); }

  .node-box {
    margin-top: 14px; padding: 14px; border-radius: 12px;
    background: rgba(15, 23, 42, 0.78); border: 1px solid var(--border);
  }
  .node-header {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    margin-bottom: 10px;
  }
  .node-label { font-size: 13px; font-weight: 600; color: #e2e8f0; display: flex; align-items: center; gap: 8px; }
  .node-select {
    min-width: 240px; max-width: 100%; height: 38px; padding: 0 12px;
    border-radius: 10px; border: 1px solid rgba(148, 163, 184, 0.28);
    background: #0b1222; color: var(--text); font-size: 13px; outline: none;
  }
  .node-select:focus { border-color: var(--accent); }
  .node-pills { display: flex; flex-wrap: wrap; gap: 8px; }
  .node-pill {
    padding: 6px 11px; border-radius: 10px; font-size: 12px; cursor: pointer;
    background: var(--card-2); color: #cbd5e1; border: 1px solid var(--border);
    display: inline-flex; align-items: center; gap: 6px;
    transition: all .15s;
  }
  .node-pill:hover { border-color: rgba(56, 189, 248, 0.5); color: #fff; }
  .node-pill.active {
    background: rgba(56, 189, 248, 0.18);
    border-color: var(--accent);
    color: #fff;
    box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.14);
  }
  .tag-mini {
    font-size: 10px; padding: 1px 5px; border-radius: 5px;
    background: rgba(99, 102, 241, 0.22); color: #c7d2fe; font-weight: 700;
  }
  .tag-ok { background: rgba(34, 197, 94, 0.18); color: #86efac; }
  .tag-def { background: rgba(245, 158, 11, 0.2); color: #fcd34d; }

  .preview-bar {
    margin-top: 14px; padding: 11px 14px; border-radius: 10px;
    background: rgba(15, 23, 42, 0.85); border: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    font-size: 13px;
  }
  .preview-url {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    color: var(--accent); word-break: break-all; flex: 1;
  }
  .opts { margin-top: 12px; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px; font-size: 13px; color: var(--muted); }
  .opts label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .shortcuts { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 14px; }
  .chip {
    padding: 6px 12px; border-radius: 999px; font-size: 12px; cursor: pointer;
    background: var(--card-2); color: #cbd5e1; border: 1px solid var(--border);
    transition: border-color .15s, color .15s;
  }
  .chip:hover { border-color: var(--accent); color: #fff; }

  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin-bottom: 18px; }
  .stat {
    background: rgba(17, 24, 39, 0.78); border: 1px solid var(--border);
    border-radius: 14px; padding: 16px;
  }
  .stat-k { font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .stat-v { font-size: 15px; font-weight: 700; color: var(--text); word-break: break-all; }
  .stat-d { font-size: 12px; color: var(--muted); margin-top: 6px; line-height: 1.5; }

  .section-title { font-size: 14px; font-weight: 700; margin: 0 0 12px; color: #e2e8f0; }
  .code-list { display: flex; flex-direction: column; gap: 8px; }
  .code-item {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    background: #0f172a; border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; color: #cbd5e1;
    overflow-x: auto;
  }
  .check-result {
    margin-top: 12px; padding: 12px 14px; border-radius: 10px;
    background: #0f172a; border: 1px solid var(--border); font-size: 13px; line-height: 1.7;
    display: none;
  }
  footer { margin-top: 12px; font-size: 12px; color: var(--muted); text-align: center; }
</style>
</head>
<body>
<div class="topbar">
  <div class="brand"><span class="brand-dot"></span>${safeTitle}</div>
  <a class="nav-link" href="/__admin">后台管理</a>
</div>

<div class="wrap">
  <div class="hero">
    <div class="badge" id="statusBadge"><span class="dot"></span>正在加载 KV 节点池...</div>
    <h1>${safeTitle}</h1>
    <p class="sub">${safeSub}</p>
  </div>

  <div class="card">
    <form id="proxyForm" autocomplete="off">
      <div class="input-row">
        <input id="urlInput" class="url-input" type="text" placeholder="输入目标网址，例如 https://github.com/ 或 www.cloudflare.com" autofocus>
        <button class="btn" type="submit">加速访问</button>
      </div>
    </form>

    <div class="node-box" id="nodeBox">
      <div class="node-header">
        <div class="node-label">CF 站点出口节点（非 CF 站点自动直连）</div>
        <select id="nodeSelect" class="node-select">
          <option value="default">加载节点列表中...</option>
        </select>
      </div>
      <div class="node-pills" id="nodePills"></div>
    </div>

    <div class="preview-bar">
      <span class="preview-url" id="previewUrl">${safeOrigin}/https://github.com/</span>
      <div style="display:flex;gap:8px;">
        <button class="btn btn-ghost" type="button" id="copyBtn">复制链接</button>
        <button class="btn btn-ghost" type="button" id="checkBtn">检测分流路由</button>
      </div>
    </div>

    <div class="opts">
      <label><input type="checkbox" id="newTabChk"> 新标签页打开</label>
      <span>全站资源自动代理 · 重定向保持代理 · Cookie · Fetch/XHR · WebSocket</span>
    </div>

    <div class="shortcuts">
      <span class="chip" data-url="https://github.com/">GitHub（直连）</span>
      <span class="chip" data-url="https://raw.githubusercontent.com/">GitHub Raw</span>
      <span class="chip" data-url="https://www.cloudflare.com/cdn-cgi/trace">CF Trace（ProxyIP）</span>
      <span class="chip" data-url="https://developers.cloudflare.com/">CF Docs（ProxyIP）</span>
      <span class="chip" data-url="https://zh.wikipedia.org/">Wikipedia</span>
      <span class="chip" data-url="https://huggingface.co/">HuggingFace</span>
    </div>

    <div class="check-result" id="checkResult"></div>
  </div>

  <div class="grid">
    <div class="stat">
      <div class="stat-k">非 CF 目标策略</div>
      <div class="stat-v">Worker 高速直连</div>
      <div class="stat-d">如 GitHub、普通独立站、VPS 与非 CF CDN，直接流式转发，零额外跳数。</div>
    </div>
    <div class="stat">
      <div class="stat-k">当前选中 CF 出口</div>
      <div class="stat-v" id="activeNodeText">读取中...</div>
      <div class="stat-d" id="activeNodeDesc">命中 CF CIDR / .pages.dev / .workers.dev 或 522/530 时走所选节点的 ProxyIP + 纯 JS TLS 1.3。</div>
    </div>
    <div class="stat">
      <div class="stat-k">当前边缘节点 / 节点池</div>
      <div class="stat-v" id="coloText">-</div>
      <div class="stat-d" id="nodeCountText">等待状态接口返回...</div>
    </div>
  </div>

  <div class="card">
    <h2 class="section-title">快捷用法示例</h2>
    <div class="code-list">
      <div class="code-item">
        <span>${safeOrigin}/https://github.com/</span>
        <button class="btn btn-ghost" type="button" onclick="copyText('${safeOrigin}/https://github.com/')">复制</button>
      </div>
      <div class="code-item">
        <span>git clone ${safeOrigin}/https://github.com/user/repo.git</span>
        <button class="btn btn-ghost" type="button" onclick="copyText('git clone ${safeOrigin}/https://github.com/user/repo.git')">复制</button>
      </div>
      <div class="code-item">
        <span>curl -LO ${safeOrigin}/https://github.com/user/repo/releases/latest/download/app.tar.gz</span>
        <button class="btn btn-ghost" type="button" onclick="copyText('curl -LO ${safeOrigin}/https://github.com/user/repo/releases/latest/download/app.tar.gz')">复制</button>
      </div>
    </div>
  </div>

  <footer>节点池完全保存在 Cloudflare KV，无需配置任何敏感环境变量 · 可在 <a href="/__admin" style="color:var(--accent);">后台管理</a> 添加多个 ProxyIP 节点并设置默认出口。</footer>
</div>

<script>
const ORIGIN = location.origin;
const NODE_COOKIE = '${NODE_COOKIE_NAME}';
const urlInput = document.getElementById('urlInput');
const previewUrl = document.getElementById('previewUrl');
const newTabChk = document.getElementById('newTabChk');
const checkResult = document.getElementById('checkResult');
const nodeSelect = document.getElementById('nodeSelect');
const nodePills = document.getElementById('nodePills');

let publicState = null;

function setNodeCookie(nodeId) {
  const sec = location.protocol === 'https:' ? '; Secure' : '';
  if (!nodeId || nodeId === 'default') {
    document.cookie = NODE_COOKIE + '=; Path=/; Max-Age=0; SameSite=Lax' + sec;
    try { localStorage.removeItem(NODE_COOKIE); } catch {}
  } else {
    document.cookie = NODE_COOKIE + '=' + encodeURIComponent(nodeId) + '; Path=/; Max-Age=2592000; SameSite=Lax' + sec;
    try { localStorage.setItem(NODE_COOKIE, nodeId); } catch {}
  }
}

function getSelectedNodeId() {
  return nodeSelect.value || 'default';
}

function normalizeInput(raw) {
  let s = String(raw || '').trim();
  if (!s) return '';
  if (s.startsWith(ORIGIN + '/')) s = s.slice(ORIGIN.length + 1);
  if (!/^https?:\\/\\//i.test(s)) s = 'https://' + s;
  return s;
}

function updatePreview() {
  const norm = normalizeInput(urlInput.value) || 'https://github.com/';
  previewUrl.textContent = ORIGIN + '/' + norm;
}

function copyText(text) {
  navigator.clipboard?.writeText(text).then(() => {
    const btn = document.getElementById('copyBtn');
    const prev = btn.textContent;
    btn.textContent = '已复制';
    setTimeout(() => { btn.textContent = prev; }, 1200);
  }).catch(() => {});
}

function updateActiveNodeCard() {
  if (!publicState) return;
  const selId = getSelectedNodeId();
  const nodes = publicState.nodes || [];
  let active = null;
  if (selId === 'default') {
    active = nodes.find((n) => n.isDefault) || nodes[0] || null;
  } else {
    active = nodes.find((n) => n.id === selId) || nodes.find((n) => n.isDefault) || nodes[0] || null;
  }
  const activeText = document.getElementById('activeNodeText');
  if (active) {
    activeText.textContent = active.name + (active.region ? ' [' + active.region + ']' : '');
  } else {
    activeText.textContent = '暂未添加节点';
  }
  document.querySelectorAll('.node-pill').forEach((p) => {
    p.classList.toggle('active', p.dataset.id === selId);
  });
}

function selectNode(id) {
  nodeSelect.value = id;
  setNodeCookie(id);
  updateActiveNodeCard();
}

function renderNodeSelector(d) {
  const nodes = d.nodes || [];
  const defNode = nodes.find((n) => n.isDefault) || nodes[0] || null;
  nodeSelect.innerHTML = '';
  nodePills.innerHTML = '';

  if (nodes.length === 0) {
    const opt = document.createElement('option');
    opt.value = 'default';
    opt.textContent = '暂无可用节点（请先去后台管理添加）';
    nodeSelect.appendChild(opt);
    nodeSelect.disabled = true;
    nodePills.innerHTML = '<a href="/__admin" style="font-size:12px;color:#38bdf8;text-decoration:none;">前往后台管理添加 ProxyIP 节点 →</a>';
    return;
  }

  nodeSelect.disabled = !d.allowUserSelectNode;

  const defOpt = document.createElement('option');
  defOpt.value = 'default';
  defOpt.textContent = '默认线路' + (defNode ? '（' + defNode.name + (defNode.region ? ' · ' + defNode.region : '') + '）' : '');
  nodeSelect.appendChild(defOpt);

  if (d.allowUserSelectNode) {
    nodes.forEach((n) => {
      const opt = document.createElement('option');
      opt.value = n.id;
      const lat = n.lastTest && n.lastTest.ok ? ' · ' + n.lastTest.latencyMs + 'ms' : '';
      const reg = n.region ? ' [' + n.region + ']' : '';
      opt.textContent = n.name + reg + (n.isDefault ? ' ★默认' : '') + lat;
      nodeSelect.appendChild(opt);
    });
  }

  let initial = d.selectedNodeId || 'default';
  try {
    const saved = localStorage.getItem(NODE_COOKIE);
    if (d.allowUserSelectNode && saved && nodes.some((n) => n.id === saved)) {
      initial = saved;
    }
  } catch {}
  if (initial !== 'default' && !nodes.some((n) => n.id === initial)) {
    initial = 'default';
  }
  nodeSelect.value = initial;
  setNodeCookie(initial);

  // 快速点选胶囊（最多展示前 12 个，更多可在下拉框选择）
  if (d.allowUserSelectNode) {
    const defPill = document.createElement('button');
    defPill.type = 'button';
    defPill.className = 'node-pill';
    defPill.dataset.id = 'default';
    defPill.innerHTML = '<span class="tag-mini tag-def">默认</span>' + (defNode ? defNode.name : '自动');
    defPill.onclick = () => selectNode('default');
    nodePills.appendChild(defPill);

    nodes.slice(0, 12).forEach((n) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'node-pill';
      btn.dataset.id = n.id;
      let html = '';
      if (n.region) html += '<span class="tag-mini">' + n.region + '</span>';
      html += '<span>' + n.name.replace(/</g, '&lt;') + '</span>';
      if (n.lastTest && n.lastTest.ok) {
        html += '<span class="tag-mini tag-ok">' + n.lastTest.latencyMs + 'ms</span>';
      }
      btn.innerHTML = html;
      btn.onclick = () => selectNode(n.id);
      nodePills.appendChild(btn);
    });
  }
  updateActiveNodeCard();
}

nodeSelect.addEventListener('change', () => {
  setNodeCookie(nodeSelect.value);
  updateActiveNodeCard();
});

urlInput.addEventListener('input', updatePreview);

function goProxy(target) {
  setNodeCookie(getSelectedNodeId());
  const dest = ORIGIN + '/' + target;
  if (newTabChk.checked) window.open(dest, '_blank', 'noopener');
  else location.href = dest;
}

document.getElementById('proxyForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const target = normalizeInput(urlInput.value);
  if (!target) { urlInput.focus(); return; }
  goProxy(target);
});

document.getElementById('copyBtn').addEventListener('click', () => {
  copyText(previewUrl.textContent);
});

document.querySelectorAll('.chip').forEach((el) => {
  el.addEventListener('click', () => {
    urlInput.value = el.dataset.url;
    updatePreview();
    goProxy(el.dataset.url);
  });
});

document.getElementById('checkBtn').addEventListener('click', async () => {
  const target = normalizeInput(urlInput.value) || 'https://github.com/';
  checkResult.style.display = 'block';
  checkResult.textContent = '正在通过 DoH 检测目标网段与分流策略...';
  try {
    const sel = getSelectedNodeId();
    const r = await fetch('/__proxy/check?url=' + encodeURIComponent(target) + '&node=' + encodeURIComponent(sel));
    const j = await r.json();
    if (!j.ok) {
      checkResult.textContent = '检测失败：' + (j.error || '未知错误');
      return;
    }
    checkResult.innerHTML =
      '<div><strong>目标主机：</strong>' + j.host + '（DoH 解析 IP：<code>' + j.resolvedIp + '</code>）</div>' +
      '<div><strong>是否 CF 站点：</strong>' + (j.isCloudflare ? '<span style="color:#f59e0b">是（Cloudflare 托管）</span>' : '<span style="color:#22c55e">否（非 CF 站点）</span>') + '</div>' +
      '<div><strong>实际路由方式：</strong><strong style="color:#38bdf8">' + j.route + '</strong></div>';
  } catch (err) {
    checkResult.textContent = '检测请求异常：' + err;
  }
});

fetch('/__proxy/status').then((r) => r.json()).then((d) => {
  publicState = d;
  const badge = document.getElementById('statusBadge');
  const coloText = document.getElementById('coloText');
  const nodeCountText = document.getElementById('nodeCountText');
  coloText.textContent = (d.colo || 'CF Edge') + ' · ' + d.totalNodes + ' 个节点';
  if (!d.kvBound) {
    badge.innerHTML = '<span class="dot warn"></span>尚未绑定 EDGE_KV（仅直连模式）';
    nodeCountText.textContent = '请在 Pages Settings -> Bindings 绑定 KV 变量名 EDGE_KV';
  } else if (d.configured) {
    badge.innerHTML = '<span class="dot"></span>KV 节点池已就绪 · 共 ' + d.totalNodes + ' 个启用出口';
    nodeCountText.textContent = (d.autoFailover ? '已开启故障自动切换' : '单节点固定模式') + ' · 超时 ' + d.timeoutSec + 's';
  } else {
    badge.innerHTML = '<span class="dot warn"></span>KV 已绑定，暂无节点（请前往后台管理添加）';
    nodeCountText.textContent = '点击右上角“后台管理”添加 ProxyIP 节点';
  }
  renderNodeSelector(d);
}).catch(() => {});
</script>
</body>
</html>`;
}

// ============================================================================
// 后台管理页面（/__admin）：节点 CRUD、批量导入、设为默认、测速、系统设置与改密
// ============================================================================
function renderAdminPage(siteTitle, kvBound) {
  const safeTitle = escapeHtml(siteTitle || 'CF-WEB-PROXY');
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${safeTitle} — 后台管理</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #111827;
    --card-2: #162033;
    --border: rgba(148, 163, 184, 0.16);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif;
    background: var(--bg); color: var(--text);
    padding: 20px 16px 64px;
  }
  .container { max-width: 1040px; margin: 0 auto; }
  .topbar {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
    padding-bottom: 16px; border-bottom: 1px solid var(--border); margin-bottom: 20px;
  }
  .title { font-size: 20px; font-weight: 800; display: flex; align-items: center; gap: 10px; }
  .pill { font-size: 12px; padding: 3px 10px; border-radius: 999px; font-weight: 600; }
  .pill-ok { background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.3); }
  .pill-warn { background: rgba(245,158,11,0.16); color: #fcd34d; border: 1px solid rgba(245,158,11,0.3); }
  .pill-err { background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.3); }
  .pill-info { background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.3); }

  .card {
    background: var(--card); border: 1px solid var(--border);
    border-radius: 14px; padding: 20px; margin-bottom: 16px;
  }
  .login-box { max-width: 420px; margin: 60px auto; }
  h2, h3 { margin: 0 0 14px; }
  .field { margin-bottom: 14px; }
  .field label { display: block; font-size: 12.5px; color: var(--muted); margin-bottom: 6px; }
  input[type=text], input[type=password], input[type=number], textarea, select {
    width: 100%; padding: 10px 12px; border-radius: 10px;
    border: 1px solid rgba(148,163,184,0.26); background: #0f172a; color: var(--text);
    font-size: 13.5px; outline: none; font-family: inherit;
  }
  textarea { min-height: 120px; resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
  input:focus, textarea:focus, select:focus { border-color: var(--accent); }

  .btn {
    height: 38px; padding: 0 16px; border: none; border-radius: 10px; cursor: pointer;
    font-size: 13px; font-weight: 600; color: #fff;
    background: linear-gradient(135deg, #0284c7, #4f46e5);
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    text-decoration: none;
  }
  .btn:hover { filter: brightness(1.1); }
  .btn:disabled { opacity: 0.5; cursor: not-allowed; }
  .btn-sm { height: 30px; padding: 0 10px; font-size: 12px; border-radius: 8px; }
  .btn-ghost { background: rgba(148,163,184,0.12); color: #e2e8f0; border: 1px solid var(--border); }
  .btn-ghost:hover { background: rgba(148,163,184,0.22); }
  .btn-danger { background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }
  .btn-danger:hover { background: rgba(239,68,68,0.3); }
  .btn-ok { background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.35); }

  .alert {
    padding: 12px 14px; border-radius: 10px; font-size: 13px; margin-bottom: 16px; line-height: 1.6;
  }
  .alert-warn { background: rgba(245,158,11,0.12); border: 1px solid rgba(245,158,11,0.32); color: #fde68a; }
  .alert-err { background: rgba(239,68,68,0.12); border: 1px solid rgba(239,68,68,0.32); color: #fecaca; }

  .tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  .tab {
    padding: 9px 16px; border-radius: 10px; cursor: pointer; font-size: 13.5px; font-weight: 600;
    background: var(--card); border: 1px solid var(--border); color: var(--muted);
  }
  .tab.active { background: rgba(56,189,248,0.16); border-color: var(--accent); color: #fff; }

  .toolbar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; justify-content: space-between; margin-bottom: 14px; }
  .toolbar-left, .toolbar-right { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

  .node-list { display: flex; flex-direction: column; gap: 10px; }
  .node-item {
    background: #0f172a; border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px;
  }
  .node-item.is-default { border-color: rgba(245,158,11,0.55); background: rgba(245,158,11,0.05); }
  .node-item.is-disabled { opacity: 0.55; }
  .node-main { flex: 1; min-width: 240px; }
  .node-title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
  .node-name { font-weight: 700; font-size: 15px; }
  .node-addr { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; color: var(--accent); word-break: break-all; }
  .node-meta { font-size: 12px; color: var(--muted); margin-top: 5px; display: flex; flex-wrap: wrap; gap: 10px; }
  .node-actions { display: flex; gap: 6px; flex-wrap: wrap; }

  .row-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .switch-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid var(--border); }
  .switch-row:last-child { border-bottom: none; }

  .modal-bg {
    position: fixed; inset: 0; background: rgba(2,6,23,0.78); backdrop-filter: blur(4px);
    display: none; align-items: center; justify-content: center; padding: 16px; z-index: 999;
  }
  .modal-bg.open { display: flex; }
  .modal { background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 22px; width: 100%; max-width: 540px; max-height: 90vh; overflow-y: auto; }
  .toast {
    position: fixed; bottom: 24px; right: 24px; padding: 11px 16px; border-radius: 10px;
    background: #1e293b; border: 1px solid var(--accent); color: #fff; font-size: 13px;
    box-shadow: 0 12px 30px rgba(0,0,0,0.45); display: none; z-index: 1000;
  }
</style>
</head>
<body>
<div class="container">
  <div class="topbar">
    <div class="title">
      <span>CF-WEB-PROXY 后台管理</span>
      <span class="pill ${kvBound ? 'pill-ok' : 'pill-err'}">${kvBound ? 'KV 已绑定' : 'KV 未绑定'}</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <a class="btn btn-ghost" href="/">返回加速首页</a>
      <button class="btn btn-ghost" id="logoutBtn" style="display:none;">退出登录</button>
    </div>
  </div>

  ${!kvBound ? `<div class="alert alert-err">
    <strong>未检测到 KV 命名空间绑定！</strong> 请在 Cloudflare Pages 项目 → <strong>Settings → Bindings → Add → KV namespace</strong> 中添加绑定，变量名填写 <code>EDGE_KV</code>（也兼容 <code>APP_KV</code> / <code>KV</code>），保存并重新部署一次即可启用多节点持久化管理。
  </div>` : ''}

  <!-- 登录卡片 -->
  <div class="card login-box" id="loginCard" style="display:none;">
    <h2>管理员登录</h2>
    <p style="font-size:13px;color:var(--muted);margin-top:-6px;margin-bottom:16px;">默认账号 <code>admin</code>，默认密码 <code>admin123</code>（首次登录后请在“系统设置”修改密码）。</p>
    <form id="loginForm">
      <div class="field">
        <label>用户名</label>
        <input type="text" id="loginUser" value="admin" required>
      </div>
      <div class="field">
        <label>密码</label>
        <input type="password" id="loginPass" placeholder="请输入密码" required>
      </div>
      <div id="loginErr" style="color:#fca5a5;font-size:12.5px;margin-bottom:12px;display:none;"></div>
      <button class="btn" type="submit" style="width:100%;">登录后台</button>
    </form>
  </div>

  <!-- 主管理区 -->
  <div id="adminApp" style="display:none;">
    <div class="alert alert-warn" id="defaultPassAlert" style="display:none;">
      当前仍在使用默认密码 <code>admin123</code>，建议立即切换到「系统设置与安全」修改管理员密码。
    </div>

    <div class="tabs">
      <button class="tab active" data-tab="nodes">ProxyIP 节点池管理</button>
      <button class="tab" data-tab="settings">系统设置与安全</button>
    </div>

    <!-- Tab 1: 节点池 -->
    <div id="tab-nodes">
      <div class="card">
        <div class="toolbar">
          <div class="toolbar-left">
            <button class="btn" id="addNodeBtn">+ 添加节点</button>
            <button class="btn btn-ghost" id="batchBtn">批量导入</button>
            <button class="btn btn-ghost" id="testAllBtn">全部测速</button>
            <button class="btn btn-ghost" id="exportBtn">导出 JSON</button>
          </div>
          <div class="toolbar-right">
            <input type="text" id="searchInput" placeholder="搜索名称 / 地区 / 地址..." style="width:220px;height:38px;">
          </div>
        </div>
        <div class="node-list" id="nodeList"></div>
      </div>
    </div>

    <!-- Tab 2: 设置与改密 -->
    <div id="tab-settings" style="display:none;">
      <div class="card">
        <h3>站点与分流设置</h3>
        <div class="row-2">
          <div class="field">
            <label>站点标题</label>
            <input type="text" id="setTitle">
          </div>
          <div class="field">
            <label>单请求超时（秒，5~30）</label>
            <input type="number" id="setTimeout" min="5" max="30">
          </div>
        </div>
        <div class="field">
          <label>站点副标题</label>
          <input type="text" id="setSubtitle">
        </div>
        <div class="switch-row">
          <div>
            <div style="font-size:13.5px;font-weight:600;">允许前端自由选择出口节点</div>
            <div style="font-size:12px;color:var(--muted);">开启后访客可在首页选择任意已启用的节点；关闭则统一走默认节点。</div>
          </div>
          <input type="checkbox" id="setAllowSelect" style="width:18px;height:18px;">
        </div>
        <div class="switch-row">
          <div>
            <div style="font-size:13.5px;font-weight:600;">节点失败自动故障转移</div>
            <div style="font-size:12px;color:var(--muted);">当前选中节点连不上 CF 边缘时，自动顺延尝试默认节点及其他已启用节点。</div>
          </div>
          <input type="checkbox" id="setFailover" style="width:18px;height:18px;">
        </div>
        <div style="margin-top:16px;">
          <button class="btn" id="saveSettingsBtn">保存设置</button>
        </div>
      </div>

      <div class="card">
        <h3>修改管理员账号与密码</h3>
        <div class="row-2">
          <div class="field">
            <label>当前密码</label>
            <input type="password" id="curPass" placeholder="输入当前密码">
          </div>
          <div class="field">
            <label>新用户名</label>
            <input type="text" id="newUser">
          </div>
          <div class="field">
            <label>新密码（至少 6 位）</label>
            <input type="password" id="newPass" placeholder="输入新密码">
          </div>
        </div>
        <button class="btn" id="savePassBtn">更新账号密码</button>
      </div>
    </div>
  </div>
</div>

<!-- 新增/编辑节点弹窗 -->
<div class="modal-bg" id="nodeModal">
  <div class="modal">
    <h3 id="nodeModalTitle">添加 ProxyIP 节点</h3>
    <input type="hidden" id="editNodeId">
    <div class="row-2">
      <div class="field">
        <label>节点名称（前端展示用）</label>
        <input type="text" id="editName" placeholder="例如：韩国 William 节点">
      </div>
      <div class="field">
        <label>地区标签（可选）</label>
        <input type="text" id="editRegion" placeholder="例如：KR / JP / SG / US">
      </div>
    </div>
    <div class="field">
      <label>节点地址（支持 William TXT / IP:端口 / 逗号池 / .tp443 / auto / txt:// / socks5:// / http://）</label>
      <input type="text" id="editAddress" placeholder="例如：kr.william.us.ci 或 1.2.3.4:443,5.6.7.8:8443">
    </div>
    <div class="field">
      <label>备注（可选）</label>
      <input type="text" id="editRemark" placeholder="例如：自动查 TXT 轮询">
    </div>
    <div style="display:flex;gap:18px;margin-bottom:16px;font-size:13px;">
      <label style="display:flex;align-items:center;gap:6px;"><input type="checkbox" id="editEnabled" checked> 启用该节点</label>
      <label style="display:flex;align-items:center;gap:6px;"><input type="checkbox" id="editSetDefault"> 设为默认出口</label>
    </div>
    <div style="display:flex;justify-content:flex-end;gap:8px;">
      <button class="btn btn-ghost" type="button" onclick="closeModal('nodeModal')">取消</button>
      <button class="btn" type="button" id="saveNodeBtn">保存节点</button>
    </div>
  </div>
</div>

<!-- 批量导入弹窗 -->
<div class="modal-bg" id="batchModal">
  <div class="modal">
    <h3>批量导入 ProxyIP 节点</h3>
    <p style="font-size:12.5px;color:var(--muted);line-height:1.6;margin-top:-6px;">
      每行一个节点，支持以下任意格式（也支持直接粘贴之前导出的 JSON）：<br>
      • <code>kr.william.us.ci#韩国William</code><br>
      • <code>日本高速 | jp.william.us.ci | JP | 备注</code><br>
      • <code>1.2.3.4:443</code>（自动命名）
    </p>
    <div class="field">
      <textarea id="batchText" placeholder="kr.william.us.ci#韩国 William&#10;jp.william.us.ci#日本 William&#10;sg.william.us.ci#新加坡 William&#10;1.2.3.4:443#自建反代"></textarea>
    </div>
    <label style="display:flex;align-items:center;gap:6px;font-size:13px;margin-bottom:14px;">
      <input type="checkbox" id="batchSkipDup" checked> 跳过已存在的相同地址
    </label>
    <div style="display:flex;justify-content:flex-end;gap:8px;">
      <button class="btn btn-ghost" type="button" onclick="closeModal('batchModal')">取消</button>
      <button class="btn" type="button" id="runBatchBtn">开始导入</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let appState = null;

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => { el.style.display = 'none'; }, 2600);
}

function openModal(id) { document.getElementById(id).classList.add('open'); }
function closeModal(id) { document.getElementById(id).classList.remove('open'); }

async function api(path, method = 'GET', body = null) {
  const opts = {
    method,
    headers: { 'X-Requested-With': 'EdgeAccel-Admin' },
    credentials: 'same-origin',
  };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const json = await resp.json().catch(() => ({ ok: false, error: 'HTTP ' + resp.status }));
  return { status: resp.status, ...json };
}

function esc(s) {
  return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function renderNodes() {
  const list = document.getElementById('nodeList');
  const kw = (document.getElementById('searchInput').value || '').trim().toLowerCase();
  const defId = appState.settings.defaultNodeId;
  const nodes = (appState.nodes || []).filter((n) => {
    if (!kw) return true;
    return (n.name + ' ' + n.region + ' ' + n.address + ' ' + n.remark).toLowerCase().includes(kw);
  });

  if (nodes.length === 0) {
    list.innerHTML = '<div style="text-align:center;padding:36px 12px;color:var(--muted);font-size:13.5px;">暂无匹配节点，点击上方「+ 添加节点」或「批量导入」开始添加 ProxyIP。</div>';
    return;
  }

  list.innerHTML = nodes.map((n) => {
    const isDef = n.id === defId;
    const lt = n.lastTest;
    let testBadge = '<span class="pill pill-info">未测速</span>';
    if (lt) {
      testBadge = lt.ok
        ? '<span class="pill pill-ok">' + lt.latencyMs + 'ms' + (lt.colo ? ' · ' + esc(lt.colo) : '') + (lt.resolvedCount > 1 ? ' (' + lt.resolvedCount + ' IP)' : '') + '</span>'
        : '<span class="pill pill-err" title="' + esc(lt.error || '') + '">失败: ' + esc((lt.error || '').slice(0, 28)) + '</span>';
    }
    return '<div class="node-item ' + (isDef ? 'is-default ' : '') + (!n.enabled ? 'is-disabled' : '') + '">'
      + '<div class="node-main">'
      +   '<div class="node-title-row">'
      +     '<span class="node-name">' + esc(n.name) + '</span>'
      +     (isDef ? '<span class="pill pill-warn">★ 默认出口</span>' : '')
      +     (n.region ? '<span class="pill pill-info">' + esc(n.region) + '</span>' : '')
      +     '<span class="pill" style="background:rgba(148,163,184,0.14);color:#cbd5e1;">' + esc(n.modeHint || 'ProxyIP') + '</span>'
      +     testBadge
      +     (!n.enabled ? '<span class="pill pill-err">已停用</span>' : '')
      +   '</div>'
      +   '<div class="node-addr">' + esc(n.address) + '</div>'
      +   (n.remark ? '<div class="node-meta"><span>备注：' + esc(n.remark) + '</span></div>' : '')
      + '</div>'
      + '<div class="node-actions">'
      +   (!isDef ? '<button class="btn btn-sm btn-ok" onclick="setDefaultNode(\\'' + n.id + '\\')">设为默认</button>' : '')
      +   '<button class="btn btn-sm btn-ghost" id="test-btn-' + n.id + '" onclick="testNode(\\'' + n.id + '\\')">测速</button>'
      +   '<button class="btn btn-sm btn-ghost" onclick="editNode(\\'' + n.id + '\\')">编辑</button>'
      +   '<button class="btn btn-sm btn-ghost" onclick="toggleNode(\\'' + n.id + '\\',' + (!n.enabled) + ')">' + (n.enabled ? '停用' : '启用') + '</button>'
      +   '<button class="btn btn-sm btn-danger" onclick="deleteNode(\\'' + n.id + '\\')">删除</button>'
      + '</div>'
      + '</div>';
  }).join('');
}

async function refreshState() {
  const res = await api('/__admin/api/state');
  if (!res.ok) {
    if (res.status === 401) showLogin();
    return;
  }
  appState = res;
  document.getElementById('loginCard').style.display = 'none';
  document.getElementById('adminApp').style.display = 'block';
  document.getElementById('logoutBtn').style.display = 'inline-flex';
  document.getElementById('defaultPassAlert').style.display = res.admin.isDefaultPass ? 'block' : 'none';

  document.getElementById('setTitle').value = res.settings.siteTitle || '';
  document.getElementById('setSubtitle').value = res.settings.siteSubtitle || '';
  document.getElementById('setTimeout').value = res.settings.timeoutSec || 15;
  document.getElementById('setAllowSelect').checked = !!res.settings.allowUserSelectNode;
  document.getElementById('setFailover').checked = !!res.settings.autoFailover;
  document.getElementById('newUser').value = res.admin.username || 'admin';
  renderNodes();
}

function showLogin() {
  document.getElementById('loginCard').style.display = 'block';
  document.getElementById('adminApp').style.display = 'none';
  document.getElementById('logoutBtn').style.display = 'none';
}

document.getElementById('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('loginErr');
  errEl.style.display = 'none';
  const res = await api('/__admin/api/login', 'POST', {
    username: document.getElementById('loginUser').value,
    password: document.getElementById('loginPass').value,
  });
  if (!res.ok) {
    errEl.textContent = res.error || '登录失败';
    errEl.style.display = 'block';
    return;
  }
  toast('登录成功');
  await refreshState();
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await api('/__admin/api/logout', 'POST');
  showLogin();
  toast('已退出登录');
});

document.querySelectorAll('.tab').forEach((t) => {
  t.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((x) => x.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('tab-nodes').style.display = t.dataset.tab === 'nodes' ? 'block' : 'none';
    document.getElementById('tab-settings').style.display = t.dataset.tab === 'settings' ? 'block' : 'none';
  });
});

document.getElementById('searchInput').addEventListener('input', renderNodes);

document.getElementById('addNodeBtn').addEventListener('click', () => {
  document.getElementById('nodeModalTitle').textContent = '添加 ProxyIP 节点';
  document.getElementById('editNodeId').value = '';
  document.getElementById('editName').value = '';
  document.getElementById('editRegion').value = '';
  document.getElementById('editAddress').value = '';
  document.getElementById('editRemark').value = '';
  document.getElementById('editEnabled').checked = true;
  document.getElementById('editSetDefault').checked = (appState?.nodes?.length || 0) === 0;
  openModal('nodeModal');
});

window.editNode = (id) => {
  const n = (appState.nodes || []).find((x) => x.id === id);
  if (!n) return;
  document.getElementById('nodeModalTitle').textContent = '编辑 ProxyIP 节点';
  document.getElementById('editNodeId').value = n.id;
  document.getElementById('editName').value = n.name;
  document.getElementById('editRegion').value = n.region || '';
  document.getElementById('editAddress').value = n.address;
  document.getElementById('editRemark').value = n.remark || '';
  document.getElementById('editEnabled').checked = !!n.enabled;
  document.getElementById('editSetDefault').checked = n.id === appState.settings.defaultNodeId;
  openModal('nodeModal');
};

document.getElementById('saveNodeBtn').addEventListener('click', async () => {
  const res = await api('/__admin/api/node', 'POST', {
    id: document.getElementById('editNodeId').value,
    name: document.getElementById('editName').value,
    region: document.getElementById('editRegion').value,
    address: document.getElementById('editAddress').value,
    remark: document.getElementById('editRemark').value,
    enabled: document.getElementById('editEnabled').checked,
    setDefault: document.getElementById('editSetDefault').checked,
  });
  if (!res.ok) { toast(res.error || '保存失败'); return; }
  closeModal('nodeModal');
  toast('节点已保存到 KV');
  await refreshState();
});

document.getElementById('batchBtn').addEventListener('click', () => {
  document.getElementById('batchText').value = '';
  openModal('batchModal');
});

document.getElementById('runBatchBtn').addEventListener('click', async () => {
  const raw = document.getElementById('batchText').value.trim();
  if (!raw) { toast('请输入要导入的内容'); return; }
  let payload = { text: raw, skipDuplicate: document.getElementById('batchSkipDup').checked };
  if (raw.startsWith('[') || raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw);
      const arr = Array.isArray(parsed) ? parsed : parsed.nodes;
      if (Array.isArray(arr)) payload = { nodes: arr, skipDuplicate: payload.skipDuplicate };
    } catch {}
  }
  const res = await api('/__admin/api/nodes/batch', 'POST', payload);
  if (!res.ok) { toast(res.error || '导入失败'); return; }
  closeModal('batchModal');
  toast('成功导入 ' + res.added + ' 个节点' + (res.skipped ? '（跳过重复 ' + res.skipped + ' 个）' : ''));
  await refreshState();
});

document.getElementById('exportBtn').addEventListener('click', () => {
  const data = JSON.stringify({ nodes: (appState.nodes || []).map(({ name, region, address, enabled, remark }) => ({ name, region, address, enabled, remark })) }, null, 2);
  navigator.clipboard?.writeText(data).then(() => toast('已复制节点 JSON 到剪贴板')).catch(() => {
    const blob = new Blob([data], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'cf-web-proxy-nodes.json';
    a.click();
  });
});

window.setDefaultNode = async (id) => {
  const res = await api('/__admin/api/node/default', 'POST', { id });
  if (!res.ok) { toast(res.error || '操作失败'); return; }
  toast('已设为默认出口节点');
  await refreshState();
};

window.toggleNode = async (id, enabled) => {
  const res = await api('/__admin/api/node/toggle', 'POST', { id, enabled });
  if (!res.ok) { toast(res.error || '操作失败'); return; }
  toast(enabled ? '节点已启用' : '节点已停用');
  await refreshState();
};

window.deleteNode = async (id) => {
  if (!confirm('确认删除该 ProxyIP 节点？')) return;
  const res = await api('/__admin/api/node/delete', 'POST', { id });
  if (!res.ok) { toast(res.error || '删除失败'); return; }
  toast('节点已删除');
  await refreshState();
};

window.testNode = async (id) => {
  const btn = document.getElementById('test-btn-' + id);
  if (btn) { btn.disabled = true; btn.textContent = '测速中...'; }
  const res = await api('/__admin/api/node/test', 'POST', { id });
  if (!res.ok) {
    toast(res.error || '测速请求失败');
  } else if (res.result?.ok) {
    toast('测速成功：' + res.result.latencyMs + 'ms (' + (res.result.colo || 'OK') + ')');
  } else {
    toast('测速失败：' + (res.result?.error || '不可用'));
  }
  await refreshState();
};

document.getElementById('testAllBtn').addEventListener('click', async () => {
  const list = (appState?.nodes || []).filter((n) => n.enabled);
  if (list.length === 0) { toast('没有已启用的节点可测速'); return; }
  const btn = document.getElementById('testAllBtn');
  btn.disabled = true;
  for (let i = 0; i < list.length; i++) {
    btn.textContent = '测速中 (' + (i + 1) + '/' + list.length + ')';
    await api('/__admin/api/node/test', 'POST', { id: list[i].id });
  }
  btn.disabled = false;
  btn.textContent = '全部测速';
  toast('全部节点测速完成');
  await refreshState();
});

document.getElementById('saveSettingsBtn').addEventListener('click', async () => {
  const res = await api('/__admin/api/settings', 'POST', {
    siteTitle: document.getElementById('setTitle').value,
    siteSubtitle: document.getElementById('setSubtitle').value,
    timeoutSec: Number(document.getElementById('setTimeout').value),
    allowUserSelectNode: document.getElementById('setAllowSelect').checked,
    autoFailover: document.getElementById('setFailover').checked,
  });
  if (!res.ok) { toast(res.error || '保存失败'); return; }
  toast('系统设置已保存');
  await refreshState();
});

document.getElementById('savePassBtn').addEventListener('click', async () => {
  const res = await api('/__admin/api/password', 'POST', {
    currentPassword: document.getElementById('curPass').value,
    newUsername: document.getElementById('newUser').value,
    newPassword: document.getElementById('newPass').value,
  });
  if (!res.ok) { toast(res.error || '修改失败'); return; }
  document.getElementById('curPass').value = '';
  document.getElementById('newPass').value = '';
  toast('账号密码已更新');
  await refreshState();
});

// 初始化登录态检查
api('/__admin/api/session').then((s) => {
  if (s.authenticated) refreshState();
  else showLogin();
}).catch(showLogin);
</script>
</body>
</html>`;
}

// ============================================================================
// Worker / CF Pages Advanced Mode 主入口
// ============================================================================
export default {
  async fetch(request, env, ctx) {
    const proxyUrl = new URL(request.url);
    const proxyOrigin = proxyUrl.origin;

    // 1. 后台管理路由（隔离在 /__admin 与 /__admin/api/*）
    if (proxyUrl.pathname === '/__admin' || proxyUrl.pathname.startsWith('/__admin/')) {
      return await handleAdminRoute(request, env, proxyUrl);
    }

    // 预检请求快速放行
    if (request.method === 'OPTIONS' && !proxyUrl.pathname.startsWith('/__proxy/')) {
      const targetCandidate = repairCollapsedScheme(proxyUrl.pathname.slice(1));
      if (!/^(?:https?|wss?):\/\//i.test(targetCandidate)) {
        return new Response(null, {
          status: 204,
          headers: {
            'access-control-allow-origin': proxyOrigin,
            'access-control-allow-credentials': 'true',
            'access-control-allow-methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD',
            'access-control-allow-headers': request.headers.get('access-control-request-headers') || '*',
            'access-control-max-age': '86400',
          },
        });
      }
    }

    const { data: state, kvBound } = await loadState(env);

    // 2. 首页与内置状态接口
    if (proxyUrl.pathname === '/' || proxyUrl.pathname === '') {
      return new Response(renderHomePage(proxyOrigin, state), {
        headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    if (proxyUrl.pathname === '/__proxy/status') {
      return await handlePublicStatusApi(request, env, state, kvBound);
    }
    if (proxyUrl.pathname === '/__proxy/check') {
      return await handlePublicCheckApi(request, state, proxyUrl);
    }
    if (proxyUrl.pathname === '/robots.txt' && !request.headers.get('referer')) {
      return new Response('User-agent: *\nDisallow: /\n', {
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    }

    // 3. 解析显式代理目标：/https://github.com/... 或被规范化的 /https:/github.com/...
    const rawRest = repairCollapsedScheme(proxyUrl.pathname.slice(1) + proxyUrl.search);
    if (/^(?:https?|wss?):\/\//i.test(rawRest)) {
      let targetUrl;
      try {
        targetUrl = new URL(rawRest);
      } catch {
        return new Response(`无效的目标 URL: ${rawRest}`, { status: 400 });
      }
      return await proxyRequest(request, env, state, targetUrl, proxyUrl);
    }

    // 4. 透明回退：处理被代理页面漏掉重写的根相对请求（如 JS 内部拼接 /api/xxx、动态 import、/favicon.ico）
    let fallbackOrigin = '';
    const refHeader = request.headers.get('referer');
    if (refHeader) {
      const refTarget = extractTargetFromProxyUrl(refHeader, proxyOrigin);
      if (refTarget) {
        try { fallbackOrigin = new URL(refTarget).origin; } catch {}
      }
    }
    if (!fallbackOrigin) {
      const cookies = parseCookies(request.headers.get('cookie'));
      const savedOrigin = cookies[ORIGIN_COOKIE_NAME];
      if (savedOrigin && /^https?:\/\//i.test(savedOrigin)) {
        try { fallbackOrigin = new URL(savedOrigin).origin; } catch {}
      }
    }

    if (fallbackOrigin) {
      const resolvedTarget = new URL(proxyUrl.pathname + proxyUrl.search, fallbackOrigin);
      const isNav = request.method === 'GET'
        && (
          (request.headers.get('sec-fetch-mode') || '').toLowerCase() === 'navigate'
          || (request.headers.get('sec-fetch-dest') || '').toLowerCase() === 'document'
        );
      if (isNav) {
        return Response.redirect(`${proxyOrigin}/${resolvedTarget.href}`, 302);
      }
      return await proxyRequest(request, env, state, resolvedTarget, proxyUrl);
    }

    // 5. 若用户直接在地址栏输入 `/github.com/foo`，自动补 https:// 跳转
    const firstSeg = proxyUrl.pathname.slice(1).split('/')[0] || '';
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(?::\d+)?$/i.test(firstSeg) && !/\.(ico|png|jpg|jpeg|gif|svg|css|js|map|txt|xml|json)$/i.test(firstSeg)) {
      return Response.redirect(`${proxyOrigin}/https://${proxyUrl.pathname.slice(1)}${proxyUrl.search}`, 302);
    }

    return new Response('未找到目标代理地址，请访问首页输入完整 URL（格式：/https://example.com/）', {
      status: 404,
      headers: { 'content-type': 'text/plain; charset=utf-8' },
    });
  },
};

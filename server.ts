import "dotenv/config";
import crypto from "crypto";
import dns from "dns/promises";
import express from "express";
import fs from "fs";
import net from "net";
import path from "path";
import { fileURLToPath } from "url";
import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(__dirname, ".data");
const AUTH_STORE_PATH = path.join(DATA_DIR, "auth-store.json");

// Ephemeral fallback secret if AUTH_SESSION_SECRET is not provided in env
const SESSION_SECRET =
  process.env.AUTH_SESSION_SECRET && process.env.AUTH_SESSION_SECRET.length >= 16
    ? process.env.AUTH_SESSION_SECRET
    : crypto.randomBytes(32).toString("hex");

const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours max token lifetime
const CHALLENGE_TTL_MS = 2 * 60 * 1000; // 2 minutes WebAuthn challenge TTL
const MAX_AUTH_FAILURES = 5;
const LOCKOUT_MS = 60 * 1000; // 60 seconds cooldown after 5 failures

interface AuditRequestBody {
  configText?: string;
  equipmentType?: string;
  auditStandard?: string;
}

interface TcpTargetInput {
  id: string;
  host: string;
  port: number;
  description?: string;
}

interface TcpCheckRequestBody {
  targets?: TcpTargetInput[];
  timeoutMs?: number;
}

interface TcpProbeResult {
  id: string;
  host: string;
  port: number;
  description: string;
  status: "OPEN" | "CLOSED";
  latencyMs: number | null;
  detail: string;
}

interface StoredWebAuthnCredential {
  id: string;
  label: string;
  attachment?: "platform" | "any";
  publicKeySpki: string; // base64 SPKI DER
  alg: number;
  signCount: number;
  createdAt: string;
}

interface DeviceAuthRecord {
  pinSalt: string | null;
  pinHash: string | null;
  tokenVersion: number;
  credentials: StoredWebAuthnCredential[];
  updatedAt: string;
}

interface AuthStoreData {
  devices: Record<string, DeviceAuthRecord>;
}

const MAX_STORED_DEVICES = 250;
const SETUP_MAX_PER_HOUR = 12;
const MAX_RATE_LIMIT_ENTRIES = 2000;
const MAX_QUOTA_ENTRIES = 2000;
const MAX_PENDING_CHALLENGES = 500;
const MAX_WEBAUTHN_CREDENTIALS = 10;

function pruneMapIfFull<V>(map: Map<string, V>, maxEntries: number, isExpired?: (val: V) => boolean) {
  if (map.size < maxEntries) return;
  if (isExpired) {
    for (const [k, v] of map.entries()) {
      if (isExpired(v)) map.delete(k);
    }
  }
  while (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

interface PendingChallenge {
  challenge: string; // base64url
  deviceId: string;
  rpId: string;
  expectedHost: string;
  expiresAt: number;
}

interface RateLimitEntry {
  failures: number;
  lockedUntil: number;
}

const pendingChallenges = new Map<string, PendingChallenge>();
const authRateLimits = new Map<string, RateLimitEntry>();

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function emptyDeviceRecord(): DeviceAuthRecord {
  return {
    pinSalt: null,
    pinHash: null,
    tokenVersion: 1,
    credentials: [],
    updatedAt: new Date().toISOString(),
  };
}

function readAuthStore(): AuthStoreData {
  try {
    if (fs.existsSync(AUTH_STORE_PATH)) {
      const raw = fs.readFileSync(AUTH_STORE_PATH, "utf-8");
      const parsed = JSON.parse(raw) as Partial<AuthStoreData>;
      if (parsed.devices && typeof parsed.devices === "object") {
        return { devices: parsed.devices };
      }
    }
  } catch {
    // fallback empty store
  }
  return { devices: {} };
}

function getDeviceRecord(store: AuthStoreData, deviceId: string): DeviceAuthRecord {
  const existing = store.devices[deviceId];
  if (existing && typeof existing === "object") {
    return {
      pinSalt: typeof existing.pinSalt === "string" ? existing.pinSalt : null,
      pinHash: typeof existing.pinHash === "string" ? existing.pinHash : null,
      tokenVersion:
        typeof existing.tokenVersion === "number" && existing.tokenVersion >= 1
          ? existing.tokenVersion
          : 1,
      credentials: Array.isArray(existing.credentials) ? existing.credentials : [],
      updatedAt: typeof existing.updatedAt === "string" ? existing.updatedAt : new Date().toISOString(),
    };
  }
  return emptyDeviceRecord();
}

function writeDeviceRecord(store: AuthStoreData, deviceId: string, record: DeviceAuthRecord) {
  ensureDataDir();
  const nextDevices: Record<string, DeviceAuthRecord> = {
    ...store.devices,
    [deviceId]: {
      ...record,
      updatedAt: new Date().toISOString(),
    },
  };
  const keys = Object.keys(nextDevices);
  if (keys.length > MAX_STORED_DEVICES) {
    const sorted = keys
      .filter((k) => k !== deviceId)
      .sort((a, b) => Date.parse(nextDevices[a]?.updatedAt || "") - Date.parse(nextDevices[b]?.updatedAt || ""));
    while (Object.keys(nextDevices).length > MAX_STORED_DEVICES && sorted.length > 0) {
      const evict = sorted.shift();
      if (evict) delete nextDevices[evict];
    }
  }
  const nextStore: AuthStoreData = { devices: nextDevices };
  const tmpPath = `${AUTH_STORE_PATH}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(nextStore, null, 2), { mode: 0o600 });
  fs.renameSync(tmpPath, AUTH_STORE_PATH);
}

function parseValidatedDeviceId(req: express.Request): string | null {
  const rawHeader = req.headers["x-device-id"];
  const candidate =
    typeof rawHeader === "string"
      ? rawHeader.trim()
      : typeof req.body?.deviceId === "string"
        ? req.body.deviceId.trim()
        : "";
  if (/^[a-zA-Z0-9_-]{16,64}$/.test(candidate)) {
    return candidate;
  }
  return null;
}

function getEnvPin(): string | null {
  const raw = (process.env.APP_ACCESS_PIN || "").trim();
  return raw.length > 0 ? raw : null;
}

function isValidPinFormat(pin: string): boolean {
  return /^\d{4,8}$/.test(pin);
}

function hashPinScrypt(pin: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(pin, salt, 64).toString("hex");
  return { salt, hash: derived };
}

function verifyPinConstantTime(pin: string, record: DeviceAuthRecord): boolean {
  const envPin = getEnvPin();
  if (envPin) {
    const a = crypto.createHash("sha256").update(pin).digest();
    const b = crypto.createHash("sha256").update(envPin).digest();
    return crypto.timingSafeEqual(a, b);
  }
  if (!record.pinSalt || !record.pinHash) {
    return false;
  }
  const { hash } = hashPinScrypt(pin, record.pinSalt);
  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(record.pinHash, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function signSessionToken(deviceId: string, tokenVersion = 1): { token: string; expiresAt: number } {
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const payload = Buffer.from(
    JSON.stringify({
      sub: "tssr-operator",
      deviceId,
      ver: tokenVersion,
      iat: now,
      exp: expiresAt,
      jti: crypto.randomUUID(),
    })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");
  return { token: `${payload}.${sig}`, expiresAt };
}

function verifySessionToken(token: string): { valid: boolean; deviceId?: string; ver?: number } {
  const parts = token.split(".");
  if (parts.length !== 2) return { valid: false };
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return { valid: false };

  const expectedSig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payloadB64)
    .digest("base64url");

  const a = Buffer.from(sigB64);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false };
  }

  try {
    const decoded = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as {
      exp?: number;
      deviceId?: string;
      ver?: number;
    };
    if (
      typeof decoded.exp === "number" &&
      decoded.exp > Date.now() &&
      typeof decoded.deviceId === "string" &&
      /^[a-zA-Z0-9_-]{16,64}$/.test(decoded.deviceId)
    ) {
      return {
        valid: true,
        deviceId: decoded.deviceId,
        ver: typeof decoded.ver === "number" ? decoded.ver : 1,
      };
    }
    return { valid: false };
  } catch {
    return { valid: false };
  }
}

function getClientKey(req: express.Request): string {
  const raw = req.ip || req.socket.remoteAddress || "unknown";
  return raw.replace(/^::ffff:/, "") || "unknown";
}

function checkRateLimit(clientKey: string): { allowed: boolean; retryAfterSec: number } {
  const entry = authRateLimits.get(clientKey);
  if (!entry) return { allowed: true, retryAfterSec: 0 };
  if (entry.lockedUntil > Date.now()) {
    return {
      allowed: false,
      retryAfterSec: Math.ceil((entry.lockedUntil - Date.now()) / 1000),
    };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function recordAuthFailure(clientKey: string): { locked: boolean; retryAfterSec: number; remaining: number } {
  const now = Date.now();
  pruneMapIfFull(authRateLimits, MAX_RATE_LIMIT_ENTRIES, (v) => v.lockedUntil > 0 && v.lockedUntil <= now);
  const current = authRateLimits.get(clientKey) || { failures: 0, lockedUntil: 0 };
  const failures = (current.lockedUntil > 0 && current.lockedUntil <= now ? 0 : current.failures) + 1;
  if (failures >= MAX_AUTH_FAILURES) {
    const lockedUntil = now + LOCKOUT_MS;
    authRateLimits.set(clientKey, { failures: 0, lockedUntil });
    return { locked: true, retryAfterSec: Math.ceil(LOCKOUT_MS / 1000), remaining: 0 };
  }
  authRateLimits.set(clientKey, { failures, lockedUntil: 0 });
  return { locked: false, retryAfterSec: 0, remaining: MAX_AUTH_FAILURES - failures };
}

const setupQuotaMap = new Map<string, number[]>();

function checkAndConsumeSetupQuota(clientIp: string): boolean {
  const now = Date.now();
  const cutoff = now - 60 * 60 * 1000;
  pruneMapIfFull(setupQuotaMap, MAX_QUOTA_ENTRIES, (arr) => arr.every((t) => t <= cutoff));
  const recent = (setupQuotaMap.get(clientIp) || []).filter((t) => t > cutoff);
  if (recent.length >= SETUP_MAX_PER_HOUR) {
    setupQuotaMap.set(clientIp, recent);
    return false;
  }
  recent.push(now);
  setupQuotaMap.set(clientIp, recent);
  return true;
}

function checkDualRateLimit(clientIp: string, deviceId: string): { allowed: boolean; retryAfterSec: number } {
  const ipLimit = checkRateLimit(`ip:${clientIp}`);
  if (!ipLimit.allowed) return ipLimit;
  return checkRateLimit(`dev:${deviceId}`);
}

function recordDualAuthFailure(clientIp: string, deviceId: string): { locked: boolean; retryAfterSec: number; remaining: number } {
  const ipRes = recordAuthFailure(`ip:${clientIp}`);
  const devRes = recordAuthFailure(`dev:${deviceId}`);
  if (ipRes.locked || devRes.locked) {
    return {
      locked: true,
      retryAfterSec: Math.max(ipRes.retryAfterSec, devRes.retryAfterSec),
      remaining: 0,
    };
  }
  return {
    locked: false,
    retryAfterSec: 0,
    remaining: Math.min(ipRes.remaining, devRes.remaining),
  };
}

function clearDualAuthFailures(clientIp: string, deviceId: string) {
  authRateLimits.delete(`ip:${clientIp}`);
  authRateLimits.delete(`dev:${deviceId}`);
}

const AUDIT_MAX_CHARS = Math.max(1000, Number(process.env.AUDIT_MAX_CHARS || 8000));
const AUDIT_QUOTA_MAX = Math.max(1, Number(process.env.AUDIT_MAX_REQUESTS_PER_HOUR || 5));
const AUDIT_GLOBAL_MAX = Math.max(AUDIT_QUOTA_MAX * 10, 60);
const AUDIT_QUOTA_WINDOW_MS = 60 * 60 * 1000;

interface AuditQuotaEntry {
  timestamps: number[];
}

const auditQuotaMap = new Map<string, AuditQuotaEntry>();
let globalAuditTimestamps: number[] = [];

function getAuditQuotaStatus(clientIp: string): {
  limit: number;
  used: number;
  remaining: number;
  resetAt: number;
  maxChars: number;
} {
  const now = Date.now();
  const cutoff = now - AUDIT_QUOTA_WINDOW_MS;
  const key = `ip:${clientIp}`;
  const entry = auditQuotaMap.get(key);
  const valid = entry ? entry.timestamps.filter((t) => t > cutoff) : [];
  if (entry && valid.length !== entry.timestamps.length) {
    auditQuotaMap.set(key, { timestamps: valid });
  }
  const used = valid.length;
  const remaining = Math.max(0, AUDIT_QUOTA_MAX - used);
  const resetAt = valid.length > 0 ? valid[0] + AUDIT_QUOTA_WINDOW_MS : now + AUDIT_QUOTA_WINDOW_MS;
  return { limit: AUDIT_QUOTA_MAX, used, remaining, resetAt, maxChars: AUDIT_MAX_CHARS };
}

function consumeAuditQuota(clientIp: string): {
  allowed: boolean;
  limit: number;
  used: number;
  remaining: number;
  resetAt: number;
  maxChars: number;
} {
  const now = Date.now();
  const cutoff = now - AUDIT_QUOTA_WINDOW_MS;
  globalAuditTimestamps = globalAuditTimestamps.filter((t) => t > cutoff);
  const status = getAuditQuotaStatus(clientIp);
  if (status.remaining <= 0 || globalAuditTimestamps.length >= AUDIT_GLOBAL_MAX) {
    return { allowed: false, ...status };
  }
  const key = `ip:${clientIp}`;
  pruneMapIfFull(auditQuotaMap, MAX_QUOTA_ENTRIES, (e) => e.timestamps.every((t) => t <= cutoff));
  const entry = auditQuotaMap.get(key) || { timestamps: [] };
  const valid = entry.timestamps.filter((t) => t > cutoff);
  valid.push(now);
  auditQuotaMap.set(key, { timestamps: valid });
  globalAuditTimestamps.push(now);
  return {
    allowed: true,
    limit: AUDIT_QUOTA_MAX,
    used: valid.length,
    remaining: Math.max(0, AUDIT_QUOTA_MAX - valid.length),
    resetAt: valid[0] + AUDIT_QUOTA_WINDOW_MS,
    maxChars: AUDIT_MAX_CHARS,
  };
}

function resolveRequestHostname(req: express.Request): string {
  const candidate = (req.hostname || "").trim().toLowerCase();
  if (/^[a-z0-9.-]{1,253}$/.test(candidate) && !candidate.includes("..")) {
    return candidate;
  }
  return "localhost";
}

function isAllowedWebAuthnOrigin(origin: string, expectedHost: string): boolean {
  try {
    const parsed = new URL(origin);
    if (parsed.hostname.toLowerCase() !== expectedHost.toLowerCase()) {
      return false;
    }
    if (parsed.protocol === "https:") return true;
    return (
      parsed.protocol === "http:" &&
      (expectedHost === "localhost" || expectedHost === "127.0.0.1")
    );
  } catch {
    return false;
  }
}

function cleanupExpiredChallenges() {
  const now = Date.now();
  pruneMapIfFull(pendingChallenges, MAX_PENDING_CHALLENGES, (v) => v.expiresAt <= now);
  for (const [k, v] of pendingChallenges.entries()) {
    if (v.expiresAt <= now) {
      pendingChallenges.delete(k);
    }
  }
}

function requireAuth(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) {
    res.status(401).json({ error: "Authentification requise. Veuillez déverrouiller la session." });
    return;
  }
  const token = header.slice(7).trim();
  const verified = verifySessionToken(token);
  if (!verified.valid || !verified.deviceId) {
    res.status(401).json({ error: "Session expirée ou invalide. Veuillez vous réauthentifier." });
    return;
  }

  if (!getEnvPin()) {
    const store = readAuthStore();
    const record = getDeviceRecord(store, verified.deviceId);
    if (!record.pinHash || !record.pinSalt || record.tokenVersion !== verified.ver) {
      res.status(401).json({ error: "Session révoquée ou expirée. Veuillez vous réauthentifier." });
      return;
    }
  }

  res.locals.authDeviceId = verified.deviceId;
  next();
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

function isBlockedIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 Loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local & Cloud Metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 192.88.99.0/24 6to4 relay
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // Multicast (224/4) & Reserved/Broadcast (240/4)
  return false;
}

function expandIpv6Hextets(ip: string): number[] | null {
  const clean = ip.toLowerCase();
  if (clean.includes("%")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const octets = tok.split(".").map(Number);
        if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
          return null;
        }
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parsePart(halves[0]);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parsePart(halves[1]);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(ip: string): boolean {
  const hextets = expandIpv6Hextets(ip);
  if (!hextets) return true;
  const allZeroExceptLast = hextets.slice(0, 7).every((h) => h === 0);
  if (allZeroExceptLast && (hextets[7] === 0 || hextets[7] === 1)) return true; // :: / ::1
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    (hextets[5] === 0xffff || hextets[5] === 0)
  ) {
    const v4 = `${(hextets[6] >> 8) & 0xff}.${hextets[6] & 0xff}.${(hextets[7] >> 8) & 0xff}.${hextets[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  if ((hextets[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA private
  if ((hextets[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((hextets[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 site-local
  if ((hextets[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (hextets[0] === 0x2002) return true; // 2002::/16 6to4 transition (embeds arbitrary IPv4)
  if (hextets[0] === 0x2001 && hextets[1] === 0x0000) return true; // 2001::/32 Teredo tunneling
  if (hextets[0] === 0x2001 && hextets[1] === 0x0002 && hextets[2] === 0x0000) return true; // 2001:2::/48 benchmarking
  if (hextets[0] === 0x2001 && ((hextets[1] & 0xfff0) === 0x0010 || (hextets[1] & 0xfff0) === 0x0020)) return true; // ORCHID
  if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return true; // 2001:db8::/32 doc
  if (hextets[0] === 0x3fff && (hextets[1] & 0xf000) === 0x0000) return true; // 3fff::/20 doc RFC 9637
  if (hextets[0] === 0x0100 && hextets[1] === 0 && hextets[2] === 0 && hextets[3] === 0) return true; // 100::/64 discard
  if (hextets[0] === 0x0064 && hextets[1] === 0xff9b && hextets[2] === 0x0001) return true; // 64:ff9b:1::/48 NAT64 local
  if (hextets[0] === 0x0064 && hextets[1] === 0xff9b) {
    const v4 = `${(hextets[6] >> 8) & 0xff}.${hextets[6] & 0xff}.${(hextets[7] >> 8) & 0xff}.${hextets[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  return false;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
]);

async function resolvePublicTarget(
  rawHost: string
): Promise<{ ok: true; ip: string; family: 4 | 6 } | { ok: false; reason: string }> {
  let host = rawHost.trim().toLowerCase();
  if (!host || host.length > 253) {
    return { ok: false, reason: "Nom d'hôte invalide." };
  }
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (/[\s/\\@?#%]/.test(host)) {
    return { ok: false, reason: "Caractères interdits dans la cible." };
  }

  const ipType = net.isIP(host);
  if (ipType === 4) {
    if (isBlockedIpv4(host)) {
      return { ok: false, reason: "Cible privée ou locale bloquée depuis le cloud (utilisez la simulation terrain)" };
    }
    return { ok: true, ip: host, family: 4 };
  }
  if (ipType === 6) {
    if (isBlockedIpv6(host)) {
      return { ok: false, reason: "Cible IPv6 privée ou locale bloquée depuis le cloud (utilisez la simulation terrain)" };
    }
    return { ok: true, ip: host, family: 6 };
  }

  const normalizedName = host.replace(/\.+$/, "");
  if (
    !normalizedName ||
    BLOCKED_HOSTNAMES.has(normalizedName) ||
    normalizedName.endsWith(".local") ||
    normalizedName.endsWith(".localhost") ||
    normalizedName.endsWith(".internal") ||
    normalizedName.endsWith(".arpa") ||
    !/^[a-z0-9.-]+$/.test(normalizedName) ||
    normalizedName.includes("..")
  ) {
    return { ok: false, reason: "Nom d'hôte interne ou non routable bloqué." };
  }

  try {
    const records = await dns.lookup(normalizedName, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return { ok: false, reason: "Hôte introuvable (DNS)." };
    }
    for (const rec of records) {
      if (rec.family === 4 && isBlockedIpv4(rec.address)) {
        return { ok: false, reason: "L'hôte résout vers une IP privée/locale bloquée (utilisez la simulation terrain)" };
      }
      if (rec.family === 6 && isBlockedIpv6(rec.address)) {
        return { ok: false, reason: "L'hôte résout vers une IPv6 privée/locale bloquée (utilisez la simulation terrain)" };
      }
    }
    const chosen = records.find((r) => r.family === 4) || records[0];
    return { ok: true, ip: chosen.address, family: chosen.family === 6 ? 6 : 4 };
  } catch {
    return { ok: false, reason: "Hôte introuvable (DNS)." };
  }
}

async function probeSingleTcp(
  target: TcpTargetInput,
  timeoutMs: number
): Promise<TcpProbeResult> {
  const resolved = await resolvePublicTarget(target.host);
  if (!resolved.ok) {
    return {
      id: target.id,
      host: target.host,
      port: target.port,
      description: target.description || "",
      status: "CLOSED",
      latencyMs: null,
      detail: resolved.reason,
    };
  }

  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (status: "OPEN" | "CLOSED", detail: string) => {
      if (settled) return;
      settled = true;
      const elapsed = Date.now() - start;
      try {
        socket.destroy();
      } catch {
        // ignore destroy error
      }
      resolve({
        id: target.id,
        host: target.host,
        port: target.port,
        description: target.description || "",
        status,
        latencyMs: status === "OPEN" ? elapsed : null,
        detail,
      });
    };

    socket.setTimeout(timeoutMs);

    socket.on("connect", () => {
      finish("OPEN", "Connexion TCP établie");
    });

    socket.on("timeout", () => {
      finish("CLOSED", `Expiration délai (${timeoutMs} ms)`);
    });

    socket.on("error", (err: NodeJS.ErrnoException) => {
      const code = err.code || "ERR_SOCKET";
      finish("CLOSED", `Échec connexion (${code})`);
    });

    try {
      socket.connect({
        port: target.port,
        host: resolved.ip,
        family: resolved.family,
      });
    } catch {
      finish("CLOSED", "Erreur socket");
    }
  });
}

async function startServer() {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "256kb" }));
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (req.path.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store");
    }
    next();
  });

  // --- AUTHENTICATION & BIOMETRICS ROUTES ---

  app.get("/api/auth/status", (req, res) => {
    const deviceId = parseValidatedDeviceId(req);
    const envManaged = Boolean(getEnvPin());
    if (!deviceId) {
      res.json({
        requiresSetup: !envManaged,
        envManaged,
        authenticated: false,
        hasBiometrics: false,
        credentials: [],
      });
      return;
    }
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    const hasStoredPin = Boolean(record.pinHash && record.pinSalt);
    const header = req.headers.authorization || "";
    const verified = header.startsWith("Bearer ")
      ? verifySessionToken(header.slice(7).trim())
      : { valid: false };
    const authenticated =
      verified.valid &&
      verified.deviceId === deviceId &&
      (envManaged || (hasStoredPin && verified.ver === record.tokenVersion));

    res.json({
      requiresSetup: !envManaged && !hasStoredPin,
      envManaged,
      authenticated,
      hasBiometrics: record.credentials.length > 0,
      credentials: authenticated
        ? record.credentials.map((c) => ({
            id: c.id,
            label: c.label,
            attachment: c.attachment || "platform",
            createdAt: c.createdAt,
          }))
        : [],
    });
  });

  app.post("/api/auth/setup-pin", (req, res) => {
    const deviceId = parseValidatedDeviceId(req);
    if (!deviceId) {
      res.status(400).json({ error: "Identifiant d'installation invalide ou manquant." });
      return;
    }
    const clientIp = getClientKey(req);
    if (!checkAndConsumeSetupQuota(clientIp)) {
      res.status(429).json({
        error: "Trop de configurations initiales depuis cette adresse. Réessayez plus tard.",
      });
      return;
    }

    const envPin = getEnvPin();
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    if (envPin || (record.pinHash && record.pinSalt)) {
      res.status(409).json({
        error: "Un code PIN est déjà configuré sur cette installation.",
      });
      return;
    }

    const pin = typeof req.body?.pin === "string" ? req.body.pin.trim() : "";
    if (!isValidPinFormat(pin)) {
      res.status(400).json({
        error: "Le code PIN doit contenir entre 4 et 8 chiffres uniquement.",
      });
      return;
    }

    const { salt, hash } = hashPinScrypt(pin);
    writeDeviceRecord(store, deviceId, {
      ...record,
      pinSalt: salt,
      pinHash: hash,
      tokenVersion: 1,
    });

    const session = signSessionToken(deviceId, 1);
    res.json({ token: session.token, expiresAt: session.expiresAt });
  });

  app.post("/api/auth/verify-pin", (req, res) => {
    const deviceId = parseValidatedDeviceId(req);
    if (!deviceId) {
      res.status(400).json({ error: "Identifiant d'installation invalide ou manquant." });
      return;
    }
    const clientIp = getClientKey(req);
    const limit = checkDualRateLimit(clientIp, deviceId);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Trop de tentatives échouées. Réessayez dans ${limit.retryAfterSec} secondes.`,
        retryAfterSec: limit.retryAfterSec,
      });
      return;
    }

    const pin = typeof req.body?.pin === "string" ? req.body.pin.trim() : "";
    if (!isValidPinFormat(pin)) {
      res.status(400).json({ error: "Format de code PIN invalide (4 à 8 chiffres)." });
      return;
    }

    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    if (!getEnvPin() && (!record.pinHash || !record.pinSalt)) {
      res.status(400).json({ error: "Aucun code PIN configuré sur cette installation." });
      return;
    }

    if (!verifyPinConstantTime(pin, record)) {
      const fail = recordDualAuthFailure(clientIp, deviceId);
      if (fail.locked) {
        res.status(429).json({
          error: `Code PIN incorrect. Accès temporairement verrouillé pendant ${fail.retryAfterSec}s.`,
          retryAfterSec: fail.retryAfterSec,
        });
        return;
      }
      res.status(401).json({
        error: `Code PIN incorrect (${fail.remaining} essai(s) restant(s)).`,
      });
      return;
    }

    clearDualAuthFailures(clientIp, deviceId);
    const session = signSessionToken(deviceId, record.tokenVersion);
    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      envManaged: Boolean(getEnvPin()),
    });
  });

  app.post("/api/auth/change-pin", requireAuth, (req, res) => {
    if (getEnvPin()) {
      res.status(400).json({
        error: "Le code PIN est géré par la variable d'environnement APP_ACCESS_PIN.",
      });
      return;
    }

    const deviceId = String(res.locals.authDeviceId || "");
    if (!deviceId) {
      res.status(401).json({ error: "Session invalide." });
      return;
    }
    const clientIp = getClientKey(req);
    const limit = checkDualRateLimit(clientIp, deviceId);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Trop de tentatives échouées. Réessayez dans ${limit.retryAfterSec} secondes.`,
        retryAfterSec: limit.retryAfterSec,
      });
      return;
    }

    const currentPin = typeof req.body?.currentPin === "string" ? req.body.currentPin.trim() : "";
    const newPin = typeof req.body?.newPin === "string" ? req.body.newPin.trim() : "";

    if (!isValidPinFormat(newPin)) {
      res.status(400).json({
        error: "Le nouveau code PIN doit contenir entre 4 et 8 chiffres.",
      });
      return;
    }

    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    if (!verifyPinConstantTime(currentPin, record)) {
      const fail = recordDualAuthFailure(clientIp, deviceId);
      if (fail.locked) {
        res.status(429).json({
          error: `Code PIN actuel incorrect. Accès temporairement verrouillé pendant ${fail.retryAfterSec}s.`,
          retryAfterSec: fail.retryAfterSec,
        });
        return;
      }
      res.status(401).json({
        error: `Code PIN actuel incorrect (${fail.remaining} essai(s) restant(s)).`,
      });
      return;
    }

    clearDualAuthFailures(clientIp, deviceId);
    const { salt, hash } = hashPinScrypt(newPin);
    const nextVersion = record.tokenVersion + 1;
    writeDeviceRecord(store, deviceId, {
      ...record,
      pinSalt: salt,
      pinHash: hash,
      tokenVersion: nextVersion,
    });

    const nextSession = signSessionToken(deviceId, nextVersion);
    res.json({ ok: true, token: nextSession.token, expiresAt: nextSession.expiresAt });
  });

  app.post("/api/auth/reset", requireAuth, (req, res) => {
    if (getEnvPin()) {
      res.status(400).json({
        error: "Le code PIN est géré par la variable d'environnement APP_ACCESS_PIN.",
      });
      return;
    }
    const deviceId = String(res.locals.authDeviceId || "");
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    writeDeviceRecord(store, deviceId, {
      ...emptyDeviceRecord(),
      tokenVersion: record.tokenVersion + 1,
    });
    res.json({ ok: true });
  });

  // --- WEBAUTHN BIOMETRICS ROUTES ---

  app.post("/api/auth/webauthn/register-options", requireAuth, (req, res) => {
    cleanupExpiredChallenges();
    const deviceId = String(res.locals.authDeviceId || "");
    if (!deviceId) {
      res.status(401).json({ error: "Session invalide." });
      return;
    }
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    if (record.credentials.length >= MAX_WEBAUTHN_CREDENTIALS) {
      res.status(400).json({ error: `Nombre maximal d'appareils biométriques atteint (${MAX_WEBAUTHN_CREDENTIALS}).` });
      return;
    }
    const hostname = resolveRequestHostname(req);
    const challenge = crypto.randomBytes(32).toString("base64url");
    const challengeId = crypto.randomUUID();
    const attachment = req.body?.attachment === "any" ? "any" : "platform";

    pendingChallenges.set(challengeId, {
      challenge,
      deviceId,
      rpId: hostname,
      expectedHost: hostname,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    const authenticatorSelection =
      attachment === "platform"
        ? {
            authenticatorAttachment: "platform",
            userVerification: "required",
            residentKey: "preferred",
          }
        : {
            userVerification: "preferred",
            residentKey: "preferred",
          };

    res.json({
      challengeId,
      options: {
        rp: {
          name: "NetOps TSSR Studio",
          id: hostname,
        },
        user: {
          id: Buffer.from("netops-tssr-operator").toString("base64url"),
          name: "technicien@netops-tssr",
          displayName: "Opérateur NetOps TSSR",
        },
        challenge,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 }, // ES256
          { type: "public-key", alg: -257 }, // RS256
        ],
        timeout: 60000,
        attestation: "none",
        excludeCredentials: record.credentials.map((c) => ({
          id: c.id,
          type: "public-key",
        })),
        authenticatorSelection,
      },
    });
  });

  app.post("/api/auth/webauthn/register-verify", requireAuth, (req, res) => {
    cleanupExpiredChallenges();
    const { challengeId, credentialId, clientDataJSON, publicKeySpki, alg, label, attachment } =
      req.body || {};

    if (
      typeof challengeId !== "string" ||
      typeof credentialId !== "string" ||
      typeof clientDataJSON !== "string" ||
      typeof publicKeySpki !== "string"
    ) {
      res.status(400).json({ error: "Données WebAuthn incomplètes." });
      return;
    }

    const deviceId = String(res.locals.authDeviceId || "");
    if (!deviceId) {
      res.status(401).json({ error: "Session invalide." });
      return;
    }
    const pending = pendingChallenges.get(challengeId);
    pendingChallenges.delete(challengeId);
    if (!pending || pending.expiresAt <= Date.now() || pending.deviceId !== deviceId) {
      res.status(400).json({ error: "Défi biométrique expiré. Veuillez réessayer." });
      return;
    }

    try {
      const clientData = JSON.parse(
        Buffer.from(clientDataJSON, "base64url").toString("utf-8")
      ) as { type?: string; challenge?: string; origin?: string };

      if (clientData.type !== "webauthn.create") {
        res.status(400).json({ error: "Type clientData WebAuthn invalide." });
        return;
      }
      if (clientData.challenge !== pending.challenge) {
        res.status(400).json({ error: "Défi WebAuthn discordant." });
        return;
      }
      if (!clientData.origin || !isAllowedWebAuthnOrigin(clientData.origin, pending.expectedHost)) {
        res.status(400).json({ error: "Origine WebAuthn non autorisée." });
        return;
      }
      if (credentialId.length > 512 || publicKeySpki.length > 2048 || (alg !== -7 && alg !== -257)) {
        res.status(400).json({ error: "Paramètres d'algorithme ou de clé biométrique invalides." });
        return;
      }

      // Validate that publicKeySpki parses as a real DER SPKI key
      crypto.createPublicKey({
        key: Buffer.from(publicKeySpki, "base64"),
        format: "der",
        type: "spki",
      });

      const store = readAuthStore();
      const record = getDeviceRecord(store, deviceId);
      const safeLabel =
        typeof label === "string" && label.trim().length > 0
          ? label.trim().slice(0, 64)
          : "Authentificateur biométrique";
      const safeAttachment = attachment === "any" ? "any" : "platform";

      const filtered = record.credentials.filter((c) => c.id !== credentialId);
      if (filtered.length >= MAX_WEBAUTHN_CREDENTIALS) {
        res.status(400).json({ error: `Nombre maximal d'appareils biométriques atteint (${MAX_WEBAUTHN_CREDENTIALS}).` });
        return;
      }
      filtered.push({
        id: credentialId,
        label: safeLabel,
        attachment: safeAttachment,
        publicKeySpki,
        alg,
        signCount: 0,
        createdAt: new Date().toISOString(),
      });

      writeDeviceRecord(store, deviceId, { ...record, credentials: filtered });
      res.json({
        ok: true,
        credentials: filtered.map((c) => ({
          id: c.id,
          label: c.label,
          attachment: c.attachment || "platform",
          createdAt: c.createdAt,
        })),
      });
    } catch {
      res.status(400).json({ error: "Échec de validation de la clé publique biométrique." });
    }
  });

  app.post("/api/auth/webauthn/login-options", (req, res) => {
    cleanupExpiredChallenges();
    const deviceId = parseValidatedDeviceId(req);
    if (!deviceId) {
      res.status(400).json({ error: "Identifiant d'installation invalide." });
      return;
    }
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    if (record.credentials.length === 0) {
      res.status(404).json({ error: "Aucun appareil biométrique enregistré sur cette installation." });
      return;
    }

    const hostname = resolveRequestHostname(req);
    const challenge = crypto.randomBytes(32).toString("base64url");
    const challengeId = crypto.randomUUID();

    pendingChallenges.set(challengeId, {
      challenge,
      deviceId,
      rpId: hostname,
      expectedHost: hostname,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    const hasAnyCrossPlatform = record.credentials.some((c) => c.attachment === "any");
    res.json({
      challengeId,
      options: {
        challenge,
        timeout: 60000,
        rpId: hostname,
        userVerification: hasAnyCrossPlatform ? "preferred" : "required",
        allowCredentials: record.credentials.map((c) => ({
          id: c.id,
          type: "public-key",
        })),
      },
    });
  });

  app.post("/api/auth/webauthn/login-verify", (req, res) => {
    const deviceId = parseValidatedDeviceId(req);
    if (!deviceId) {
      res.status(400).json({ error: "Identifiant d'installation invalide." });
      return;
    }
    const clientIp = getClientKey(req);
    const limit = checkDualRateLimit(clientIp, deviceId);
    if (!limit.allowed) {
      res.status(429).json({
        error: `Trop de tentatives. Réessayez dans ${limit.retryAfterSec} secondes.`,
        retryAfterSec: limit.retryAfterSec,
      });
      return;
    }

    cleanupExpiredChallenges();
    const { challengeId, credentialId, clientDataJSON, authenticatorData, signature } =
      req.body || {};

    if (
      typeof challengeId !== "string" ||
      typeof credentialId !== "string" ||
      typeof clientDataJSON !== "string" ||
      typeof authenticatorData !== "string" ||
      typeof signature !== "string"
    ) {
      res.status(400).json({ error: "Assertion WebAuthn incomplète." });
      return;
    }

    const pending = pendingChallenges.get(challengeId);
    pendingChallenges.delete(challengeId);
    if (!pending || pending.expiresAt <= Date.now() || pending.deviceId !== deviceId) {
      res.status(400).json({ error: "Défi biométrique expiré. Veuillez réessayer." });
      return;
    }

    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    const credIndex = record.credentials.findIndex((c) => c.id === credentialId);
    if (credIndex === -1) {
      recordDualAuthFailure(clientIp, deviceId);
      res.status(401).json({ error: "Identifiant biométrique inconnu." });
      return;
    }

    const cred = record.credentials[credIndex];

    try {
      const clientDataBuf = Buffer.from(clientDataJSON, "base64url");
      const clientData = JSON.parse(clientDataBuf.toString("utf-8")) as {
        type?: string;
        challenge?: string;
        origin?: string;
      };

      if (
        clientData.type !== "webauthn.get" ||
        clientData.challenge !== pending.challenge ||
        !clientData.origin ||
        !isAllowedWebAuthnOrigin(clientData.origin, pending.expectedHost)
      ) {
        recordDualAuthFailure(clientIp, deviceId);
        res.status(401).json({ error: "Assertion clientData WebAuthn invalide." });
        return;
      }

      const authDataBuf = Buffer.from(authenticatorData, "base64url");
      if (authDataBuf.length < 37) {
        res.status(400).json({ error: "authenticatorData invalide." });
        return;
      }

      const rpIdHash = authDataBuf.subarray(0, 32);
      const expectedRpIdHash = crypto.createHash("sha256").update(pending.rpId).digest();
      if (!crypto.timingSafeEqual(rpIdHash, expectedRpIdHash)) {
        recordDualAuthFailure(clientIp, deviceId);
        res.status(401).json({ error: "RP ID WebAuthn discordant." });
        return;
      }

      const flags = authDataBuf[32];
      const userPresent = (flags & 0x01) !== 0;
      const userVerified = (flags & 0x04) !== 0;
      const requireUv = cred.attachment !== "any";
      if (!userPresent || (requireUv && !userVerified)) {
        recordDualAuthFailure(clientIp, deviceId);
        res.status(401).json({ error: "Vérification biométrique utilisateur requise." });
        return;
      }

      const signCount = authDataBuf.readUInt32BE(33);
      if (cred.signCount > 0 && signCount > 0 && signCount <= cred.signCount) {
        recordDualAuthFailure(clientIp, deviceId);
        res.status(401).json({ error: "Compteur de signature incohérent." });
        return;
      }

      const clientDataHash = crypto.createHash("sha256").update(clientDataBuf).digest();
      const signedPayload = Buffer.concat([authDataBuf, clientDataHash]);
      const sigBuf = Buffer.from(signature, "base64url");
      const pubKey = crypto.createPublicKey({
        key: Buffer.from(cred.publicKeySpki, "base64"),
        format: "der",
        type: "spki",
      });

      const isSignatureValid =
        cred.alg === -257
          ? crypto.verify("sha256", signedPayload, pubKey, sigBuf)
          : crypto.verify(
              "sha256",
              signedPayload,
              { key: pubKey, dsaEncoding: "der" },
              sigBuf
            );

      if (!isSignatureValid) {
        recordDualAuthFailure(clientIp, deviceId);
        res.status(401).json({ error: "Signature biométrique invalide." });
        return;
      }

      if (signCount > cred.signCount) {
        const nextCredentials = [...record.credentials];
        nextCredentials[credIndex] = { ...cred, signCount };
        writeDeviceRecord(store, deviceId, { ...record, credentials: nextCredentials });
      }

      clearDualAuthFailures(clientIp, deviceId);
      const session = signSessionToken(deviceId, record.tokenVersion);
      res.json({ token: session.token, expiresAt: session.expiresAt });
    } catch {
      recordDualAuthFailure(clientIp, deviceId);
      res.status(401).json({ error: "Échec de vérification biométrique." });
    }
  });

  app.delete("/api/auth/webauthn/credentials/:id", requireAuth, (req, res) => {
    const deviceId = String(res.locals.authDeviceId || "");
    if (!deviceId) {
      res.status(401).json({ error: "Session invalide." });
      return;
    }
    const targetId = req.params.id;
    const store = readAuthStore();
    const record = getDeviceRecord(store, deviceId);
    const nextCreds = record.credentials.filter((c) => c.id !== targetId);
    writeDeviceRecord(store, deviceId, { ...record, credentials: nextCreds });
    res.json({
      ok: true,
      credentials: nextCreds.map((c) => ({
        id: c.id,
        label: c.label,
        attachment: c.attachment || "platform",
        createdAt: c.createdAt,
      })),
    });
  });

  // --- PROTECTED APPLICATION API ROUTES ---

  const ALLOWED_EQUIPMENT_TYPES = new Set([
    "Auto-détection",
    "Cisco IOS",
    "HPE ArubaOS-CX",
    "MikroTik RouterOS",
    "FortiGate FortiOS",
    "pfSense / OPNsense",
    "Windows Server PowerShell",
    "Linux Bash / SSH / Netplan",
  ]);

  const ALLOWED_AUDIT_STANDARDS = new Set([
    "Bonnes pratiques ANSSI",
    "Durcissement terrain",
    "Dépannage syntaxique",
  ]);

  app.get("/api/audit/quota", requireAuth, (req, res) => {
    const clientIp = getClientKey(req);
    const quota = getAuditQuotaStatus(clientIp);
    res.json({
      configured: Boolean(getGeminiClient()),
      ...quota,
    });
  });

  app.post("/api/audit", requireAuth, async (req, res) => {
    const body = req.body as AuditRequestBody;
    const configText = typeof body?.configText === "string" ? body.configText.trim() : "";
    const equipmentType = ALLOWED_EQUIPMENT_TYPES.has(String(body?.equipmentType || ""))
      ? String(body.equipmentType)
      : "Auto-détection";
    const auditStandard = ALLOWED_AUDIT_STANDARDS.has(String(body?.auditStandard || ""))
      ? String(body.auditStandard)
      : "Bonnes pratiques ANSSI";

    if (!configText) {
      res.status(400).json({
        error: "La configuration à analyser est vide.",
      });
      return;
    }

    if (configText.length > AUDIT_MAX_CHARS) {
      res.status(400).json({
        error: `Configuration trop volumineuse (${configText.length} caractères). Limite d'accès restreint : ${AUDIT_MAX_CHARS} caractères maximum.`,
      });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          "Clé API Gemini serveur non configurée. Ajoutez GEMINI_API_KEY dans les Secrets serveur ou utilisez l'audit statique local gratuit.",
      });
      return;
    }

    const clientIp = getClientKey(req);
    const quota = consumeAuditQuota(clientIp);
    if (!quota.allowed) {
      const retryMin = Math.max(1, Math.ceil((quota.resetAt - Date.now()) / 60000));
      res.status(429).json({
        error: `Quota d'accès IA restreint atteint (${quota.limit} audits/heure). Réessayez dans ${retryMin} min ou utilisez l'audit statique local gratuit.`,
        quota,
      });
      return;
    }

    const systemInstruction = `Tu es exclusivement un auditeur cybersécurité et architecte systèmes & réseaux senior (niveau TSSR/Ingénieur NOC, référentiels ANSSI / CIS Benchmarks).
Périmètre strict : n'analyse uniquement que des configurations réseau, pare-feu, switch, routeur ou scripts d'administration système. Refuse poliment toute requête hors-sujet en renvoyant un score de 0 et un constat Info.
Critères obligatoires :
1. Détecte l'équipement ou la plateforme exacte si "Auto-détection" est sélectionné.
2. Évalue la conformité et la sécurité selon le niveau exigé (${auditStandard}), en attribuant un score réaliste sur 100.
3. Identifie toutes les failles de sécurité, erreurs syntaxiques, incohérences de routage/VLAN, protocoles non chiffrés (Telnet, HTTP, SNMPv1/v2c public), mots de passe en clair, règles any/any, ports access laissés en VLAN 1 par défaut, absence de DHCP Snooping / Port-Security / SSHv2, etc.
4. Classe chaque constat avec une sévérité exacte parmi : "Critique", "Élevé", "Moyen", "Info".
5. Fournis un champ "correctedConfig" contenant la configuration complète corrigée et durcie, en conservant autant que possible la structure, l'indentation et les blocs valides d'origine afin qu'une comparaison ligne à ligne (diff) soit claire et exploitable en production.`;

    const prompt = `Équipement déclaré : ${equipmentType}
Niveau d'exigence : ${auditStandard}

Configuration à auditer :
\`\`\`
${configText}
\`\`\``;

    try {
      const response = await ai.models.generateContent({
        model: "gemini-4-hydrogen",
        contents: prompt,
        config: {
          systemInstruction,
          maxOutputTokens: 4096,
          thinkingConfig: { thinkingLevel: ThinkingLevel.MEDIUM },
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              score: {
                type: Type.INTEGER,
                description: "Score global de sécurité et conformité entre 0 et 100.",
              },
              detectedPlatform: {
                type: Type.STRING,
                description: "Plateforme ou OS réseau détecté (ex: Cisco IOS, FortiOS, PowerShell, Linux).",
              },
              summary: {
                type: Type.STRING,
                description: "Résumé exécutif concis et actionnable en français (2-4 phrases).",
              },
              findings: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    severity: {
                      type: Type.STRING,
                      description: "Exactement une valeur parmi : Critique, Élevé, Moyen, Info",
                    },
                    title: { type: Type.STRING },
                    lineHint: {
                      type: Type.STRING,
                      description: "Section ou ligne concernée (ex: line vty 0 4)",
                    },
                    snippet: {
                      type: Type.STRING,
                      description: "Extrait exact vulnérable ou erroné de la configuration.",
                    },
                    risk: {
                      type: Type.STRING,
                      description: "Explication technique du risque ou de l'erreur.",
                    },
                    patch: {
                      type: Type.STRING,
                      description: "Commandes CLI ou script exact à appliquer pour corriger.",
                    },
                  },
                  required: ["id", "severity", "title", "lineHint", "snippet", "risk", "patch"],
                },
              },
              correctedConfig: {
                type: Type.STRING,
                description: "Configuration complète corrigée et durcie prête pour la production.",
              },
            },
            required: ["score", "detectedPlatform", "summary", "findings", "correctedConfig"],
          },
        },
      });

      const rawText = (response.text || "").trim();
      if (!rawText) {
        res.status(502).json({
          error: "Réponse vide retournée par le modèle Gemini.",
        });
        return;
      }

      const parsed = JSON.parse(rawText) as Record<string, unknown>;
      const allowedSeverities = new Set(["Critique", "Élevé", "Moyen", "Info"]);
      const rawFindings = Array.isArray(parsed.findings) ? parsed.findings.slice(0, 50) : [];
      const findings = rawFindings.map((item, idx) => {
        const obj = (item && typeof item === "object" ? item : {}) as Record<string, unknown>;
        const rawSev = String(obj.severity || "Info");
        return {
          id: String(obj.id || `finding-${idx + 1}`).slice(0, 64),
          severity: allowedSeverities.has(rawSev) ? rawSev : "Info",
          title: String(obj.title || "Anomalie détectée").slice(0, 200),
          lineHint: String(obj.lineHint || "").slice(0, 160),
          snippet: String(obj.snippet || "").slice(0, 400),
          risk: String(obj.risk || "").slice(0, 600),
          patch: String(obj.patch || "").slice(0, 800),
        };
      });
      res.json({
        score: typeof parsed.score === "number" ? Math.min(100, Math.max(0, Math.round(parsed.score))) : 0,
        detectedPlatform: String(parsed.detectedPlatform || equipmentType).slice(0, 80),
        summary: String(parsed.summary || "").slice(0, 1500),
        findings,
        correctedConfig: String(parsed.correctedConfig || "").slice(0, 50000),
        quota,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "";
      if (message.includes("429") || message.includes("RESOURCE_EXHAUSTED")) {
        res.status(429).json({
          error: "Limite de débit Gemini atteinte. Réessayez dans un instant ou utilisez l'audit statique local.",
        });
        return;
      }
      if (message.includes("403") || message.includes("PERMISSION_DENIED") || message.includes("API_KEY_INVALID")) {
        res.status(403).json({
          error: "Clé API Gemini serveur refusée ou expirée. Utilisez l'audit statique local gratuit.",
        });
        return;
      }
      res.status(500).json({
        error: "Erreur lors de l'analyse Gemini. Utilisez l'audit statique local en secours.",
      });
    }
  });

  app.post("/api/tcp-check", requireAuth, async (req, res) => {
    const body = req.body as TcpCheckRequestBody;
    const targets = Array.isArray(body?.targets) ? body.targets.slice(0, 32) : [];
    const timeoutMs = Math.min(Math.max(Number(body?.timeoutMs) || 1200, 200), 5000);

    if (targets.length === 0) {
      res.status(400).json({ error: "Aucune cible TCP fournie." });
      return;
    }

    const sanitized = targets.filter(
      (t) =>
        typeof t?.host === "string" &&
        t.host.trim().length > 0 &&
        t.host.trim().length <= 253 &&
        Number.isInteger(Number(t.port)) &&
        Number(t.port) >= 1 &&
        Number(t.port) <= 65535
    );

    if (sanitized.length === 0) {
      res.status(400).json({ error: "Aucune cible TCP valide fournie." });
      return;
    }

    const results = await Promise.all(
      sanitized.map((target) =>
        probeSingleTcp(
          {
            id: String(target.id || `${target.host}:${target.port}`).slice(0, 64),
            host: target.host.trim(),
            port: Number(target.port),
            description: typeof target.description === "string" ? target.description.slice(0, 120) : "",
          },
          timeoutMs
        )
      )
    );

    res.json({
      executedAt: new Date().toISOString(),
      timeoutMs,
      results,
    });
  });

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
        watch: null,
      },
      plugins: [
        {
          name: "disable-hmr-client-websocket",
          enforce: "post",
          transform(code, id) {
            if (id.replace(/\\/g, "/").endsWith("vite/dist/client/client.mjs")) {
              return {
                code: code.replace(
                  "transport.connect(createHMRHandler(handleMessage));",
                  "transport.send = async () => {}; transport.connect = async () => {}; /* HMR WebSocket disabled */"
                ),
                map: null,
              };
            }
          },
        },
      ],
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get("*", (_req, res) => {
        res.sendFile(path.join(distDir, "index.html"));
      });
    }
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`NetOps TSSR Studio server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});

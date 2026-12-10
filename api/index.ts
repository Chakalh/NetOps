import crypto from "crypto";
import express from "express";
import net from "net";
import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";

interface StoredWebAuthnCredential {
  id: string;
  label: string;
  attachment?: "platform" | "any";
  publicKeySpki: string;
  alg: number;
  signCount: number;
  createdAt: string;
}

interface StatelessVaultPayload {
  deviceId: string;
  pinSalt: string | null;
  pinHash: string | null;
  credentials: StoredWebAuthnCredential[];
  updatedAt: string;
}

interface PendingChallengePayload {
  challenge: string;
  deviceId: string;
  rpId: string;
  expectedHost: string;
  expiresAt: number;
}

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

const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const CHALLENGE_TTL_MS = 3 * 60 * 1000;

function getStatelessSecret(): string {
  if (process.env.AUTH_SESSION_SECRET && process.env.AUTH_SESSION_SECRET.length >= 16) {
    return process.env.AUTH_SESSION_SECRET;
  }
  const seed = [
    process.env.GEMINI_API_KEY || "",
    process.env.VERCEL_DEPLOYMENT_ID || "",
    process.env.VERCEL_PROJECT_ID || "",
    process.env.VERCEL_URL || "",
    "netops-tssr-vercel-stateless",
  ].join("|");
  return crypto.createHash("sha256").update(seed).digest("hex");
}

function getEnvPin(): string | null {
  const raw = (process.env.APP_ACCESS_PIN || "").trim();
  return raw.length > 0 ? raw : null;
}

function isValidPinFormat(pin: string): boolean {
  return /^\d{4,8}$/.test(pin);
}

function resolveRequestDeviceId(req: express.Request): string {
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
  return "default-device";
}

function resolveRequestHostname(req: express.Request): string {
  const rawHost =
    (typeof req.headers["x-forwarded-host"] === "string" && req.headers["x-forwarded-host"]) ||
    (typeof req.headers.host === "string" && req.headers.host) ||
    "localhost";
  const firstHost = rawHost.split(",")[0].trim();
  return firstHost.split(":")[0] || "localhost";
}

function signBlob<T>(payload: T): string {
  const secret = getStatelessSecret();
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf-8").toString("base64url");
  const sigB64 = crypto.createHmac("sha256", secret).update(payloadB64).digest("base64url");
  return `${payloadB64}.${sigB64}`;
}

function verifyBlob<T>(token: string): T | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const secret = getStatelessSecret();
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(payloadB64)
    .digest("base64url");

  const a = Buffer.from(sigB64);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    return JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf-8")) as T;
  } catch {
    return null;
  }
}

function extractVaultBlob(req: express.Request, deviceId: string): StatelessVaultPayload | null {
  const raw =
    (typeof req.headers["x-vault-blob"] === "string" && req.headers["x-vault-blob"].trim()) ||
    (typeof req.body?.vaultBlob === "string" && req.body.vaultBlob.trim()) ||
    "";
  if (!raw) return null;
  const parsed = verifyBlob<StatelessVaultPayload>(raw);
  if (!parsed || parsed.deviceId !== deviceId) return null;
  return parsed;
}

function hashPinScrypt(pin: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(pin, salt, 64).toString("hex");
  return { salt, hash: derived };
}

function verifyPinConstantTime(pin: string, vault: StatelessVaultPayload | null): boolean {
  const envPin = getEnvPin();
  if (envPin) {
    const a = crypto.createHash("sha256").update(pin).digest();
    const b = crypto.createHash("sha256").update(envPin).digest();
    return crypto.timingSafeEqual(a, b);
  }
  if (!vault?.pinSalt || !vault?.pinHash) return false;
  const { hash } = hashPinScrypt(pin, vault.pinSalt);
  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(vault.pinHash, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function signSessionToken(deviceId: string): { token: string; expiresAt: number } {
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const token = signBlob({
    sub: "tssr-operator",
    deviceId,
    iat: now,
    exp: expiresAt,
    jti: crypto.randomUUID(),
  });
  return { token, expiresAt };
}

function verifySessionToken(token: string): { valid: boolean; deviceId?: string } {
  const decoded = verifyBlob<{ exp?: number; deviceId?: string }>(token);
  if (!decoded || typeof decoded.exp !== "number" || decoded.exp <= Date.now()) {
    return { valid: false };
  }
  return {
    valid: true,
    deviceId: typeof decoded.deviceId === "string" ? decoded.deviceId : "default-device",
  };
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
  const verified = verifySessionToken(header.slice(7).trim());
  if (!verified.valid) {
    res.status(401).json({ error: "Session expirée ou invalide. Veuillez vous réauthentifier." });
    return;
  }
  res.locals.authDeviceId = verified.deviceId || "default-device";
  next();
}

function probeSingleTcp(target: TcpTargetInput, timeoutMs: number): Promise<TcpProbeResult> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    const started = Date.now();
    let settled = false;

    const finish = (status: "OPEN" | "CLOSED", detail: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({
        id: target.id,
        host: target.host,
        port: target.port,
        description: target.description || "",
        status,
        latencyMs: status === "OPEN" ? Math.max(1, Date.now() - started) : null,
        detail,
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish("OPEN", "Connexion TCP établie"));
    socket.once("timeout", () => finish("CLOSED", `Expiration (${timeoutMs} ms)`));
    socket.once("error", (err: NodeJS.ErrnoException) => {
      if (err.code === "ECONNREFUSED") {
        finish("CLOSED", "Connexion refusée (RST)");
      } else if (err.code === "ENOTFOUND") {
        finish("CLOSED", "Hôte introuvable (DNS)");
      } else if (err.code === "ETIMEDOUT" || err.code === "EHOSTUNREACH" || err.code === "ENETUNREACH") {
        finish("CLOSED", "Hôte/réseau injoignable");
      } else {
        finish("CLOSED", err.message || "Erreur réseau");
      }
    });

    try {
      socket.connect(target.port, target.host);
    } catch (err) {
      finish("CLOSED", err instanceof Error ? err.message : "Erreur socket");
    }
  });
}

const app = express();
app.use(express.json({ limit: "2mb" }));

app.get("/api/auth/status", (req, res) => {
  const deviceId = resolveRequestDeviceId(req);
  const vault = extractVaultBlob(req, deviceId);
  const envManaged = Boolean(getEnvPin());
  const hasStoredPin = Boolean(vault?.pinHash && vault?.pinSalt);
  const header = req.headers.authorization || "";
  const verified = header.startsWith("Bearer ")
    ? verifySessionToken(header.slice(7).trim())
    : { valid: false };
  const authenticated = verified.valid && verified.deviceId === deviceId;

  res.json({
    mode: "serverless",
    requiresSetup: !envManaged && !hasStoredPin,
    envManaged,
    authenticated,
    hasBiometrics: Boolean(vault?.credentials?.length),
    credentials: authenticated
      ? (vault?.credentials || []).map((c) => ({
          id: c.id,
          label: c.label,
          attachment: c.attachment || "platform",
          createdAt: c.createdAt,
        }))
      : [],
  });
});

app.post("/api/auth/setup-pin", (req, res) => {
  const deviceId = resolveRequestDeviceId(req);
  const existingVault = extractVaultBlob(req, deviceId);
  const envPin = getEnvPin();
  if (envPin || (existingVault?.pinHash && existingVault?.pinSalt)) {
    res.status(409).json({ error: "Un code PIN est déjà configuré sur cette installation." });
    return;
  }

  const pin = typeof req.body?.pin === "string" ? req.body.pin.trim() : "";
  if (!isValidPinFormat(pin)) {
    res.status(400).json({ error: "Le code PIN doit contenir entre 4 et 8 chiffres uniquement." });
    return;
  }

  const { salt, hash } = hashPinScrypt(pin);
  const nextVault: StatelessVaultPayload = {
    deviceId,
    pinSalt: salt,
    pinHash: hash,
    credentials: existingVault?.credentials || [],
    updatedAt: new Date().toISOString(),
  };

  const session = signSessionToken(deviceId);
  res.json({
    token: session.token,
    expiresAt: session.expiresAt,
    vaultBlob: signBlob(nextVault),
  });
});

app.post("/api/auth/verify-pin", (req, res) => {
  const deviceId = resolveRequestDeviceId(req);
  const vault = extractVaultBlob(req, deviceId);
  const pin = typeof req.body?.pin === "string" ? req.body.pin.trim() : "";

  if (!isValidPinFormat(pin)) {
    res.status(400).json({ error: "Format de code PIN invalide (4 à 8 chiffres)." });
    return;
  }

  if (!getEnvPin() && (!vault?.pinHash || !vault?.pinSalt)) {
    res.status(400).json({ error: "Aucun code PIN configuré sur cette installation." });
    return;
  }

  if (!verifyPinConstantTime(pin, vault)) {
    res.status(401).json({ error: "Code PIN incorrect." });
    return;
  }

  const session = signSessionToken(deviceId);
  res.json({ token: session.token, expiresAt: session.expiresAt });
});

app.post("/api/auth/change-pin", requireAuth, (req, res) => {
  if (getEnvPin()) {
    res.status(400).json({
      error: "Le code PIN est géré par la variable d'environnement APP_ACCESS_PIN.",
    });
    return;
  }

  const deviceId = String(res.locals.authDeviceId || "default-device");
  const vault = extractVaultBlob(req, deviceId);
  const currentPin = typeof req.body?.currentPin === "string" ? req.body.currentPin.trim() : "";
  const newPin = typeof req.body?.newPin === "string" ? req.body.newPin.trim() : "";

  if (!isValidPinFormat(newPin)) {
    res.status(400).json({ error: "Le nouveau code PIN doit contenir entre 4 et 8 chiffres." });
    return;
  }

  if (!verifyPinConstantTime(currentPin, vault)) {
    res.status(401).json({ error: "Code PIN actuel incorrect." });
    return;
  }

  const { salt, hash } = hashPinScrypt(newPin);
  const nextVault: StatelessVaultPayload = {
    deviceId,
    pinSalt: salt,
    pinHash: hash,
    credentials: vault?.credentials || [],
    updatedAt: new Date().toISOString(),
  };

  res.json({ ok: true, vaultBlob: signBlob(nextVault) });
});

app.post("/api/auth/reset", requireAuth, (_req, res) => {
  res.json({ ok: true });
});

app.post("/api/auth/webauthn/register-options", requireAuth, (req, res) => {
  const deviceId = String(res.locals.authDeviceId || "default-device");
  const vault = extractVaultBlob(req, deviceId);
  const hostname = resolveRequestHostname(req);
  const challenge = crypto.randomBytes(32).toString("base64url");
  const attachment = req.body?.attachment === "any" ? "any" : "platform";

  const challengeId = signBlob<PendingChallengePayload>({
    challenge,
    deviceId,
    rpId: hostname,
    expectedHost: hostname,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });

  const authenticatorSelection =
    attachment === "platform"
      ? { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }
      : { userVerification: "preferred", residentKey: "preferred" };

  res.json({
    challengeId,
    options: {
      rp: { name: "NetOps TSSR Studio", id: hostname },
      user: {
        id: Buffer.from(`netops-${deviceId}`).toString("base64url"),
        name: "technicien@netops-tssr",
        displayName: "Opérateur NetOps TSSR",
      },
      challenge,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      timeout: 60000,
      attestation: "none",
      excludeCredentials: (vault?.credentials || []).map((c) => ({ id: c.id, type: "public-key" })),
      authenticatorSelection,
    },
  });
});

app.post("/api/auth/webauthn/register-verify", requireAuth, (req, res) => {
  const deviceId = String(res.locals.authDeviceId || "default-device");
  const vault = extractVaultBlob(req, deviceId);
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

  const pending = verifyBlob<PendingChallengePayload>(challengeId);
  if (!pending || pending.expiresAt <= Date.now() || pending.deviceId !== deviceId) {
    res.status(400).json({ error: "Défi biométrique expiré. Veuillez réessayer." });
    return;
  }

  try {
    const clientData = JSON.parse(
      Buffer.from(clientDataJSON, "base64url").toString("utf-8")
    ) as { type?: string; challenge?: string; origin?: string };

    if (
      clientData.type !== "webauthn.create" ||
      clientData.challenge !== pending.challenge ||
      !clientData.origin ||
      new URL(clientData.origin).hostname !== pending.expectedHost
    ) {
      res.status(400).json({ error: "Validation clientData WebAuthn invalide." });
      return;
    }

    crypto.createPublicKey({
      key: Buffer.from(publicKeySpki, "base64"),
      format: "der",
      type: "spki",
    });

    const safeLabel =
      typeof label === "string" && label.trim().length > 0
        ? label.trim().slice(0, 64)
        : "Authentificateur biométrique";
    const safeAttachment = attachment === "any" ? "any" : "platform";

    const filtered = (vault?.credentials || []).filter((c) => c.id !== credentialId);
    filtered.push({
      id: credentialId,
      label: safeLabel,
      attachment: safeAttachment,
      publicKeySpki,
      alg: typeof alg === "number" ? alg : -7,
      signCount: 0,
      createdAt: new Date().toISOString(),
    });

    const nextVault: StatelessVaultPayload = {
      deviceId,
      pinSalt: vault?.pinSalt || null,
      pinHash: vault?.pinHash || null,
      credentials: filtered,
      updatedAt: new Date().toISOString(),
    };

    res.json({
      ok: true,
      vaultBlob: signBlob(nextVault),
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
  const deviceId = resolveRequestDeviceId(req);
  const vault = extractVaultBlob(req, deviceId);
  if (!vault?.credentials?.length) {
    res.status(404).json({ error: "Aucun appareil biométrique enregistré sur cette installation." });
    return;
  }

  const hostname = resolveRequestHostname(req);
  const challenge = crypto.randomBytes(32).toString("base64url");
  const challengeId = signBlob<PendingChallengePayload>({
    challenge,
    deviceId,
    rpId: hostname,
    expectedHost: hostname,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });

  const hasAnyCrossPlatform = vault.credentials.some((c) => c.attachment === "any");
  res.json({
    challengeId,
    options: {
      challenge,
      timeout: 60000,
      rpId: hostname,
      userVerification: hasAnyCrossPlatform ? "preferred" : "required",
      allowCredentials: vault.credentials.map((c) => ({ id: c.id, type: "public-key" })),
    },
  });
});

app.post("/api/auth/webauthn/login-verify", (req, res) => {
  const deviceId = resolveRequestDeviceId(req);
  const vault = extractVaultBlob(req, deviceId);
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

  const pending = verifyBlob<PendingChallengePayload>(challengeId);
  if (!pending || pending.expiresAt <= Date.now() || pending.deviceId !== deviceId) {
    res.status(400).json({ error: "Défi biométrique expiré. Veuillez réessayer." });
    return;
  }

  const cred = vault?.credentials?.find((c) => c.id === credentialId);
  if (!cred) {
    res.status(401).json({ error: "Identifiant biométrique inconnu." });
    return;
  }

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
      new URL(clientData.origin).hostname !== pending.expectedHost
    ) {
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
      res.status(401).json({ error: "RP ID WebAuthn discordant." });
      return;
    }

    const flags = authDataBuf[32];
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    if (!userPresent || (cred.attachment !== "any" && !userVerified)) {
      res.status(401).json({ error: "Vérification biométrique utilisateur requise." });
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
        : crypto.verify("sha256", signedPayload, { key: pubKey, dsaEncoding: "der" }, sigBuf);

    if (!isSignatureValid) {
      res.status(401).json({ error: "Signature biométrique invalide." });
      return;
    }

    const session = signSessionToken(deviceId);
    res.json({ token: session.token, expiresAt: session.expiresAt });
  } catch {
    res.status(401).json({ error: "Échec de vérification biométrique." });
  }
});

app.delete("/api/auth/webauthn/credentials/:id", requireAuth, (req, res) => {
  const deviceId = String(res.locals.authDeviceId || "default-device");
  const vault = extractVaultBlob(req, deviceId);
  const targetId = req.params.id;
  const nextCreds = (vault?.credentials || []).filter((c) => c.id !== targetId);

  const nextVault: StatelessVaultPayload = {
    deviceId,
    pinSalt: vault?.pinSalt || null,
    pinHash: vault?.pinHash || null,
    credentials: nextCreds,
    updatedAt: new Date().toISOString(),
  };

  res.json({
    ok: true,
    vaultBlob: signBlob(nextVault),
    credentials: nextCreds.map((c) => ({
      id: c.id,
      label: c.label,
      attachment: c.attachment || "platform",
      createdAt: c.createdAt,
    })),
  });
});

const AUDIT_MAX_CHARS = Math.max(1000, Number(process.env.AUDIT_MAX_CHARS || 8000));
const AUDIT_QUOTA_MAX = Math.max(1, Number(process.env.AUDIT_MAX_REQUESTS_PER_HOUR || 5));
const AUDIT_QUOTA_WINDOW_MS = 60 * 60 * 1000;

interface SignedAuditQuotaPayload {
  deviceId: string;
  timestamps: number[];
}

function readSignedAuditTimestamps(req: express.Request, deviceId: string): number[] {
  const raw =
    (typeof req.headers["x-audit-quota"] === "string" && req.headers["x-audit-quota"].trim()) ||
    (typeof req.body?.quotaToken === "string" && req.body.quotaToken.trim()) ||
    "";
  if (!raw) return [];
  const parsed = verifyBlob<SignedAuditQuotaPayload>(raw);
  if (!parsed || parsed.deviceId !== deviceId || !Array.isArray(parsed.timestamps)) {
    return [];
  }
  const cutoff = Date.now() - AUDIT_QUOTA_WINDOW_MS;
  return parsed.timestamps.filter((t) => typeof t === "number" && t > cutoff);
}

function buildQuotaSummary(deviceId: string, timestamps: number[]) {
  const now = Date.now();
  const used = timestamps.length;
  const remaining = Math.max(0, AUDIT_QUOTA_MAX - used);
  const resetAt = timestamps.length > 0 ? timestamps[0] + AUDIT_QUOTA_WINDOW_MS : now + AUDIT_QUOTA_WINDOW_MS;
  return {
    limit: AUDIT_QUOTA_MAX,
    used,
    remaining,
    resetAt,
    maxChars: AUDIT_MAX_CHARS,
    quotaToken: signBlob<SignedAuditQuotaPayload>({ deviceId, timestamps }),
  };
}

app.get("/api/audit/quota", requireAuth, (req, res) => {
  const deviceId = String(res.locals.authDeviceId || "default-device");
  const timestamps = readSignedAuditTimestamps(req, deviceId);
  const apiKey = process.env.GEMINI_API_KEY;
  const configured = Boolean(apiKey && apiKey !== "MY_GEMINI_API_KEY");
  res.json({
    configured,
    ...buildQuotaSummary(deviceId, timestamps),
  });
});

app.post("/api/audit", requireAuth, async (req, res) => {
  const body = req.body as AuditRequestBody & { quotaToken?: string };
  const configText = (body?.configText || "").trim();
  const equipmentType = body?.equipmentType || "Auto-détection";
  const auditStandard = body?.auditStandard || "Bonnes pratiques ANSSI";

  if (!configText) {
    res.status(400).json({ error: "La configuration à analyser est vide." });
    return;
  }

  if (configText.length > AUDIT_MAX_CHARS) {
    res.status(400).json({
      error: `Configuration trop volumineuse (${configText.length} caractères). Limite d'accès restreint : ${AUDIT_MAX_CHARS} caractères maximum.`,
    });
    return;
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === "MY_GEMINI_API_KEY") {
    res.status(503).json({
      error: "Clé API Gemini serveur non configurée. Ajoutez GEMINI_API_KEY dans les variables d'environnement Vercel ou utilisez l'audit statique local gratuit.",
    });
    return;
  }

  const deviceId = String(res.locals.authDeviceId || "default-device");
  const prevTimestamps = readSignedAuditTimestamps(req, deviceId);
  if (prevTimestamps.length >= AUDIT_QUOTA_MAX) {
    const quota = buildQuotaSummary(deviceId, prevTimestamps);
    const retryMin = Math.max(1, Math.ceil((quota.resetAt - Date.now()) / 60000));
    res.status(429).json({
      error: `Quota d'accès IA restreint atteint (${AUDIT_QUOTA_MAX} audits/heure). Réessayez dans ${retryMin} min ou utilisez l'audit statique local gratuit.`,
      quota,
    });
    return;
  }

  const nextTimestamps = [...prevTimestamps, Date.now()];
  const quota = buildQuotaSummary(deviceId, nextTimestamps);

  const ai = new GoogleGenAI({ apiKey });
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
            score: { type: Type.INTEGER },
            detectedPlatform: { type: Type.STRING },
            summary: { type: Type.STRING },
            findings: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  id: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  title: { type: Type.STRING },
                  lineHint: { type: Type.STRING },
                  snippet: { type: Type.STRING },
                  risk: { type: Type.STRING },
                  patch: { type: Type.STRING },
                },
                required: ["id", "severity", "title", "lineHint", "snippet", "risk", "patch"],
              },
            },
            correctedConfig: { type: Type.STRING },
          },
          required: ["score", "detectedPlatform", "summary", "findings", "correctedConfig"],
        },
      },
    });

    const rawText = (response.text || "").trim();
    if (!rawText) {
      res.status(502).json({ error: "Réponse vide retournée par le modèle Gemini." });
      return;
    }

    res.json({
      ...JSON.parse(rawText),
      quota,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Erreur inconnue lors de l'audit.";
    let status = 500;
    if (message.includes("429") || message.includes("RESOURCE_EXHAUSTED")) status = 429;
    else if (message.includes("403") || message.includes("PERMISSION_DENIED") || message.includes("API_KEY_INVALID")) status = 403;
    res.status(status).json({ error: message });
  }
});

app.post("/api/tcp-check", requireAuth, async (req, res) => {
  const body = req.body as TcpCheckRequestBody;
  const targets = Array.isArray(body?.targets) ? body.targets.slice(0, 64) : [];
  const timeoutMs = Math.min(Math.max(Number(body?.timeoutMs) || 1200, 200), 5000);

  if (targets.length === 0) {
    res.status(400).json({ error: "Aucune cible TCP fournie." });
    return;
  }

  const sanitized = targets.filter(
    (t) =>
      typeof t.host === "string" &&
      t.host.trim().length > 0 &&
      Number.isInteger(Number(t.port)) &&
      Number(t.port) >= 1 &&
      Number(t.port) <= 65535
  );

  const results = await Promise.all(
    sanitized.map((target) =>
      probeSingleTcp(
        {
          id: String(target.id || `${target.host}:${target.port}`),
          host: target.host.trim(),
          port: Number(target.port),
          description: target.description || "",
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

export default app;

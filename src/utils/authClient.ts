import { getInstallationId, resetCurrentInstallationId } from "./deviceId";

export type AuthBackendMode = "server" | "serverless" | "local";

export interface BiometricCredentialItem {
  id: string;
  label: string;
  attachment?: "platform" | "any";
  publicKeySpki?: string;
  alg?: number;
  signCount?: number;
  createdAt: string;
}

export interface AuthStatusResult {
  mode: AuthBackendMode;
  requiresSetup: boolean;
  envManaged: boolean;
  authenticated: boolean;
  hasBiometrics: boolean;
  credentials: BiometricCredentialItem[];
}

export interface LocalVaultData {
  pinSalt: string;
  pinHash: string;
  credentials: BiometricCredentialItem[];
  failures: number;
  lockedUntil: number;
  updatedAt: string;
}

export class AuthPinError extends Error {
  retryAfterSec?: number;
  constructor(message: string, retryAfterSec?: number) {
    super(message);
    this.name = "AuthPinError";
    this.retryAfterSec = retryAfterSec;
  }
}

const LOCAL_VAULT_PREFIX = "netops_local_vault_v1_";
const SERVER_VAULT_BLOB_PREFIX = "netops_server_vault_blob_v1_";
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_FAILURES = 5;
const LOCKOUT_MS = 60 * 1000;

function getLocalVaultKey(): string {
  return `${LOCAL_VAULT_PREFIX}${getInstallationId()}`;
}

function getServerVaultBlobKey(): string {
  return `${SERVER_VAULT_BLOB_PREFIX}${getInstallationId()}`;
}

export function getSavedVaultBlob(): string | null {
  try {
    return localStorage.getItem(getServerVaultBlobKey());
  } catch {
    return null;
  }
}

export function saveVaultBlob(blob: string | undefined | null): void {
  if (!blob) return;
  try {
    localStorage.setItem(getServerVaultBlobKey(), blob);
  } catch {
    // ignore storage quota errors
  }
}

export function readLocalVault(): LocalVaultData | null {
  try {
    const raw = localStorage.getItem(getLocalVaultKey());
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<LocalVaultData>;
    if (typeof parsed.pinSalt === "string" && typeof parsed.pinHash === "string") {
      return {
        pinSalt: parsed.pinSalt,
        pinHash: parsed.pinHash,
        credentials: Array.isArray(parsed.credentials) ? parsed.credentials : [],
        failures: typeof parsed.failures === "number" ? parsed.failures : 0,
        lockedUntil: typeof parsed.lockedUntil === "number" ? parsed.lockedUntil : 0,
        updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      };
    }
  } catch {
    // ignore corrupted entry
  }
  return null;
}

export function writeLocalVault(vault: LocalVaultData): void {
  try {
    localStorage.setItem(getLocalVaultKey(), JSON.stringify(vault));
  } catch {
    // ignore storage quota errors
  }
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hashPinPbkdf2(pin: string, saltHex?: string): Promise<{ salt: string; hash: string }> {
  const saltBytes = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pin),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes as BufferSource,
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  return {
    salt: bytesToHex(saltBytes),
    hash: bytesToHex(new Uint8Array(derivedBits)),
  };
}

export function makeLocalSessionToken(): { token: string; expiresAt: number } {
  const rand = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  return {
    token: `local-session-${rand}`,
    expiresAt: Date.now() + SESSION_TTL_MS,
  };
}

export function isLocalSessionToken(token: string | null | undefined): boolean {
  return typeof token === "string" && token.startsWith("local-session-");
}

function isJsonResponse(resp: Response): boolean {
  const ct = resp.headers.get("content-type") || "";
  return ct.toLowerCase().includes("application/json");
}

async function savePinToLocalVault(
  pin: string,
  credentials?: BiometricCredentialItem[]
): Promise<void> {
  const { salt, hash } = await hashPinPbkdf2(pin);
  const existing = readLocalVault();
  writeLocalVault({
    pinSalt: salt,
    pinHash: hash,
    credentials: credentials ?? existing?.credentials ?? [],
    failures: 0,
    lockedUntil: 0,
    updatedAt: new Date().toISOString(),
  });
  if (typeof navigator !== "undefined" && navigator.storage?.persist) {
    void navigator.storage.persist().catch(() => {});
  }
}

async function verifyPinAgainstLocalVault(pin: string): Promise<LocalVaultData> {
  const vault = readLocalVault();
  if (!vault) {
    throw new AuthPinError("Aucun code PIN configuré sur cette installation.");
  }

  const now = Date.now();
  if (vault.lockedUntil > now) {
    const retryAfterSec = Math.ceil((vault.lockedUntil - now) / 1000);
    throw new AuthPinError(
      `Trop de tentatives échouées. Réessayez dans ${retryAfterSec} secondes.`,
      retryAfterSec
    );
  }

  const { hash } = await hashPinPbkdf2(pin, vault.pinSalt);
  if (!constantTimeEqualHex(hash, vault.pinHash)) {
    const nextFailures = vault.failures + 1;
    if (nextFailures >= MAX_FAILURES) {
      writeLocalVault({
        ...vault,
        failures: 0,
        lockedUntil: Date.now() + LOCKOUT_MS,
      });
      throw new AuthPinError(
        "Code PIN incorrect. Accès temporairement verrouillé pendant 60s.",
        60
      );
    }
    writeLocalVault({
      ...vault,
      failures: nextFailures,
      lockedUntil: 0,
    });
    throw new AuthPinError(
      `Code PIN incorrect (${MAX_FAILURES - nextFailures} essai(s) restant(s)).`
    );
  }

  const clearedVault: LocalVaultData = {
    ...vault,
    failures: 0,
    lockedUntil: 0,
  };
  writeLocalVault(clearedVault);
  return clearedVault;
}

export async function fetchAuthStatus(authToken: string | null): Promise<AuthStatusResult> {
  const localVault = readLocalVault();
  if (isLocalSessionToken(authToken)) {
    return {
      mode: "local",
      requiresSetup: !localVault,
      envManaged: false,
      authenticated: true,
      hasBiometrics: Boolean(localVault?.credentials?.length),
      credentials: localVault ? localVault.credentials : [],
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3000);

  try {
    const headers: Record<string, string> = {
      "X-Device-Id": getInstallationId(),
    };
    const vaultBlob = getSavedVaultBlob();
    if (vaultBlob) {
      headers["X-Vault-Blob"] = vaultBlob;
    }
    if (authToken) {
      headers.Authorization = `Bearer ${authToken}`;
    }

    const resp = await fetch("/api/auth/status", {
      headers,
      signal: controller.signal,
    });

    if (resp.ok && isJsonResponse(resp)) {
      const data = await resp.json();
      const mode: AuthBackendMode = data.mode === "serverless" ? "serverless" : "server";
      const envManaged = Boolean(data.envManaged);
      const serverRequiresSetup = Boolean(data.requiresSetup);
      // If the server container restarted (ephemeral storage / rotated secret), keep asking for
      // the existing PIN stored in localVault instead of resetting to initial setup.
      const requiresSetup = !envManaged && serverRequiresSetup && !localVault;
      const hasBiometrics = Boolean(
        data.hasBiometrics || (!envManaged && localVault?.credentials?.length)
      );
      return {
        mode,
        requiresSetup,
        envManaged,
        authenticated: Boolean(data.authenticated),
        hasBiometrics,
        credentials: Array.isArray(data.credentials) ? data.credentials : [],
      };
    }
  } catch {
    // Static host (Vercel without API / offline PWA) -> fall through to local PBKDF2 vault
  } finally {
    clearTimeout(timeout);
  }

  return {
    mode: "local",
    requiresSetup: !localVault,
    envManaged: false,
    authenticated: false,
    hasBiometrics: Boolean(localVault?.credentials?.length),
    credentials: [],
  };
}

export async function setupInstallationPin(
  pin: string,
  preferredMode: AuthBackendMode
): Promise<{ token: string; expiresAt: number; mode: AuthBackendMode }> {
  if (preferredMode !== "local") {
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Device-Id": getInstallationId(),
      };
      const existingBlob = getSavedVaultBlob();
      if (existingBlob) headers["X-Vault-Blob"] = existingBlob;

      const resp = await fetch("/api/auth/setup-pin", {
        method: "POST",
        headers,
        body: JSON.stringify({ pin }),
      });

      if (isJsonResponse(resp)) {
        const data = await resp.json();
        if (!resp.ok) {
          throw new AuthPinError(data.error || "Erreur lors de l'enregistrement du PIN.");
        }
        if (data.vaultBlob) {
          saveVaultBlob(data.vaultBlob);
        }
        await savePinToLocalVault(pin, []);
        return { token: data.token, expiresAt: data.expiresAt, mode: preferredMode };
      }
    } catch (err) {
      if (err instanceof AuthPinError) throw err;
      // Non-JSON / 404 / offline -> fall through to local vault setup
    }
  }

  await savePinToLocalVault(pin, []);
  const session = makeLocalSessionToken();
  return { ...session, mode: "local" };
}

export async function verifyInstallationPin(
  pin: string,
  mode: AuthBackendMode
): Promise<{ token: string; expiresAt: number; mode: AuthBackendMode }> {
  if (mode !== "local") {
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Device-Id": getInstallationId(),
      };
      const vaultBlob = getSavedVaultBlob();
      if (vaultBlob) headers["X-Vault-Blob"] = vaultBlob;

      const resp = await fetch("/api/auth/verify-pin", {
        method: "POST",
        headers,
        body: JSON.stringify({ pin, vaultBlob }),
      });

      if (isJsonResponse(resp)) {
        const data = await resp.json();
        if (resp.ok) {
          if (!data.envManaged && !readLocalVault()) {
            await savePinToLocalVault(pin);
          }
          return { token: data.token, expiresAt: data.expiresAt, mode };
        }

        // Server container restarted and lost ephemeral store: verify strictly against localVault first,
        // then re-sync the verified PIN to the restarted server.
        const localVault = readLocalVault();
        if (
          resp.status === 400 &&
          /Aucun code PIN/i.test(String(data.error || "")) &&
          localVault
        ) {
          await verifyPinAgainstLocalVault(pin);
          try {
            const resyncResp = await fetch("/api/auth/setup-pin", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "X-Device-Id": getInstallationId(),
              },
              body: JSON.stringify({ pin }),
            });
            if (resyncResp.ok && isJsonResponse(resyncResp)) {
              const resyncData = await resyncResp.json();
              if (resyncData.vaultBlob) {
                saveVaultBlob(resyncData.vaultBlob);
              }
              return { token: resyncData.token, expiresAt: resyncData.expiresAt, mode };
            }
          } catch {
            // Network dropped during re-sync -> fall back to local verified session
          }
          const localSession = makeLocalSessionToken();
          return { ...localSession, mode: "local" };
        }

        throw new AuthPinError(
          data.error || "Code PIN incorrect.",
          typeof data.retryAfterSec === "number" ? data.retryAfterSec : undefined
        );
      }
    } catch (err) {
      if (err instanceof AuthPinError) throw err;
      // Network offline or static host -> check local vault if present
    }
  }

  await verifyPinAgainstLocalVault(pin);
  const session = makeLocalSessionToken();
  return { ...session, mode: "local" };
}

export async function changeInstallationPin(
  currentPin: string,
  newPin: string,
  authToken: string,
  mode: AuthBackendMode
): Promise<{ token?: string; expiresAt?: number }> {
  if (mode !== "local" && !isLocalSessionToken(authToken)) {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${authToken}`,
      "X-Device-Id": getInstallationId(),
    };
    const vaultBlob = getSavedVaultBlob();
    if (vaultBlob) headers["X-Vault-Blob"] = vaultBlob;

    const resp = await fetch("/api/auth/change-pin", {
      method: "POST",
      headers,
      body: JSON.stringify({ currentPin, newPin, vaultBlob }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.error || "Impossible de modifier le code PIN.");
    }
    if (data.vaultBlob) {
      saveVaultBlob(data.vaultBlob);
    }
    await savePinToLocalVault(newPin);
    return {
      token: typeof data.token === "string" ? data.token : undefined,
      expiresAt: typeof data.expiresAt === "number" ? data.expiresAt : undefined,
    };
  }

  const vault = await verifyPinAgainstLocalVault(currentPin);
  await savePinToLocalVault(newPin, vault.credentials);
  return makeLocalSessionToken();
}

export async function resetInstallationAuth(
  authToken: string,
  mode: AuthBackendMode
): Promise<void> {
  if (mode !== "local" && !isLocalSessionToken(authToken)) {
    try {
      await fetch("/api/auth/reset", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${authToken}`,
          "X-Device-Id": getInstallationId(),
        },
      });
    } catch {
      // Proceed with local installation reset even if offline
    }
  }
  resetCurrentInstallationId();
}

import {
  AuthBackendMode,
  getSavedVaultBlob,
  isLocalSessionToken,
  makeLocalSessionToken,
  readLocalVault,
  saveVaultBlob,
  writeLocalVault,
} from "./authClient";
import { getInstallationId } from "./deviceId";

export interface BiometricCredentialSummary {
  id: string;
  label: string;
  attachment?: WebAuthnAttachmentMode;
  createdAt: string;
}

export type WebAuthnAttachmentMode = "platform" | "any";

export function base64UrlToUint8Array(base64url: string): Uint8Array {
  const padding = "=".repeat((4 - (base64url.length % 4)) % 4);
  const base64 = (base64url + padding).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    arr[i] = raw.charCodeAt(i);
  }
  return arr;
}

export function base64ToUint8Array(base64: string): Uint8Array {
  const raw = atob(base64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    arr[i] = raw.charCodeAt(i);
  }
  return arr;
}

export function arrayBufferToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let str = "";
  for (let i = 0; i < bytes.length; i++) {
    str += String.fromCharCode(bytes[i]);
  }
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let str = "";
  for (let i = 0; i < bytes.length; i++) {
    str += String.fromCharCode(bytes[i]);
  }
  return btoa(str);
}

function derEcdsaToP1363(der: Uint8Array, coordSize = 32): Uint8Array | null {
  if (der.length < 8 || der[0] !== 0x30) return null;
  let offset = 2;
  if (der[1] & 0x80) {
    offset = 2 + (der[1] & 0x7f);
  }
  if (der[offset] !== 0x02) return null;
  const rLen = der[offset + 1];
  const rStart = offset + 2;
  const rBytes = der.slice(rStart, rStart + rLen);
  offset = rStart + rLen;

  if (der[offset] !== 0x02) return null;
  const sLen = der[offset + 1];
  const sStart = offset + 2;
  const sBytes = der.slice(sStart, sStart + sLen);

  const out = new Uint8Array(coordSize * 2);
  const rTrim = rBytes[0] === 0x00 && rBytes.length > coordSize ? rBytes.slice(1) : rBytes;
  const sTrim = sBytes[0] === 0x00 && sBytes.length > coordSize ? sBytes.slice(1) : sBytes;
  if (rTrim.length > coordSize || sTrim.length > coordSize) return null;

  out.set(rTrim, coordSize - rTrim.length);
  out.set(sTrim, coordSize * 2 - sTrim.length);
  return out;
}

export async function checkPlatformBiometricAvailability(): Promise<{
  platformSupported: boolean;
  webauthnSupported: boolean;
  reason?: string;
}> {
  if (typeof window === "undefined" || !window.PublicKeyCredential) {
    return {
      platformSupported: false,
      webauthnSupported: false,
      reason: "WebAuthn n'est pas supporté par ce navigateur.",
    };
  }
  if (!window.isSecureContext) {
    return {
      platformSupported: false,
      webauthnSupported: false,
      reason: "La biométrie requiert une connexion sécurisée HTTPS.",
    };
  }
  try {
    const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    return {
      platformSupported: available,
      webauthnSupported: true,
      reason: available
        ? undefined
        : "Capteur plateforme (Touch ID / Face ID / Windows Hello) non détecté ici. Vous pouvez utiliser un Passkey / clé externe ou ouvrir l'app déployée hors iframe.",
    };
  } catch {
    return {
      platformSupported: false,
      webauthnSupported: true,
      reason: "Capteur plateforme restreint dans cette vue ; essayez en mode Passkey ou après installation.",
    };
  }
}

export function mapWebAuthnError(err: unknown): string {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError") {
      return "Vérification biométrique annulée, expirée ou bloquée par les permissions du navigateur/iframe.";
    }
    if (err.name === "SecurityError") {
      return "Domaine ou politique de sécurité incompatible avec WebAuthn.";
    }
    if (err.name === "InvalidStateError") {
      return "Cet appareil biométrique est déjà enregistré.";
    }
  }
  return err instanceof Error ? err.message : "Échec de l'authentification biométrique.";
}

export async function registerBiometricDevice(
  authToken: string,
  label: string,
  attachment: WebAuthnAttachmentMode = "platform",
  mode: AuthBackendMode = "server"
): Promise<BiometricCredentialSummary[]> {
  if (mode === "local" || isLocalSessionToken(authToken)) {
    return registerBiometricLocal(label, attachment);
  }

  const vaultBlob = getSavedVaultBlob();
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Authorization: `Bearer ${authToken}`,
    "X-Device-Id": getInstallationId(),
  };
  if (vaultBlob) baseHeaders["X-Vault-Blob"] = vaultBlob;

  const optResp = await fetch("/api/auth/webauthn/register-options", {
    method: "POST",
    headers: baseHeaders,
    body: JSON.stringify({ attachment }),
  });
  const optData = await optResp.json();
  if (!optResp.ok) {
    throw new Error(optData.error || "Impossible d'initialiser l'enrôlement biométrique.");
  }

  const serverOpts = optData.options;
  const publicKey: PublicKeyCredentialCreationOptions = {
    rp: serverOpts.rp,
    user: {
      id: base64UrlToUint8Array(serverOpts.user.id) as BufferSource,
      name: serverOpts.user.name,
      displayName: serverOpts.user.displayName,
    },
    challenge: base64UrlToUint8Array(serverOpts.challenge) as BufferSource,
    pubKeyCredParams: serverOpts.pubKeyCredParams,
    timeout: serverOpts.timeout,
    attestation: "none",
    excludeCredentials: (serverOpts.excludeCredentials || []).map(
      (c: { id: string; type: PublicKeyCredentialType }) => ({
        id: base64UrlToUint8Array(c.id) as BufferSource,
        type: c.type,
      })
    ),
    authenticatorSelection: serverOpts.authenticatorSelection,
  };

  const credential = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Enrôlement biométrique annulé.");
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spkiBuffer =
    typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
  if (!spkiBuffer) {
    throw new Error(
      "Ce navigateur ne fournit pas la clé publique SPKI requise pour la vérification."
    );
  }
  const alg =
    typeof response.getPublicKeyAlgorithm === "function"
      ? response.getPublicKeyAlgorithm()
      : -7;

  const credId = arrayBufferToBase64Url(credential.rawId);
  const publicKeySpki = arrayBufferToBase64(spkiBuffer);

  const verifyResp = await fetch("/api/auth/webauthn/register-verify", {
    method: "POST",
    headers: baseHeaders,
    body: JSON.stringify({
      challengeId: optData.challengeId,
      credentialId: credId,
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      publicKeySpki,
      alg,
      label,
      attachment,
      vaultBlob,
    }),
  });

  const verifyData = await verifyResp.json();
  if (!verifyResp.ok) {
    throw new Error(verifyData.error || "Échec de l'enregistrement biométrique.");
  }
  if (verifyData.vaultBlob) {
    saveVaultBlob(verifyData.vaultBlob);
  }

  const localVault = readLocalVault();
  if (localVault) {
    const safeLabel =
      label.trim().length > 0 ? label.trim().slice(0, 64) : "Authentificateur biométrique";
    const nextLocalCreds = localVault.credentials.filter((c) => c.id !== credId);
    nextLocalCreds.push({
      id: credId,
      label: safeLabel,
      attachment,
      publicKeySpki,
      alg,
      signCount: 0,
      createdAt: new Date().toISOString(),
    });
    writeLocalVault({
      ...localVault,
      credentials: nextLocalCreds,
      updatedAt: new Date().toISOString(),
    });
  }

  return verifyData.credentials as BiometricCredentialSummary[];
}

async function registerBiometricLocal(
  label: string,
  attachment: WebAuthnAttachmentMode
): Promise<BiometricCredentialSummary[]> {
  const vault = readLocalVault();
  if (!vault) {
    throw new Error("Configurez d'abord un code PIN sur cette installation.");
  }

  const hostname = window.location.hostname || "localhost";
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = new TextEncoder().encode(`netops-${getInstallationId()}`);

  const publicKey: PublicKeyCredentialCreationOptions = {
    rp: { name: "NetOps TSSR Studio", id: hostname },
    user: {
      id: userId as BufferSource,
      name: "technicien@netops-tssr",
      displayName: "Opérateur NetOps TSSR",
    },
    challenge: challenge as BufferSource,
    pubKeyCredParams: [
      { type: "public-key", alg: -7 },
      { type: "public-key", alg: -257 },
    ],
    timeout: 60000,
    attestation: "none",
    excludeCredentials: vault.credentials.map((c) => ({
      id: base64UrlToUint8Array(c.id) as BufferSource,
      type: "public-key",
    })),
    authenticatorSelection:
      attachment === "platform"
        ? { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }
        : { userVerification: "preferred", residentKey: "preferred" },
  };

  const credential = (await navigator.credentials.create({
    publicKey,
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error("Enrôlement biométrique annulé.");
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spkiBuffer =
    typeof response.getPublicKey === "function" ? response.getPublicKey() : null;
  if (!spkiBuffer) {
    throw new Error(
      "Ce navigateur ne fournit pas la clé publique SPKI requise pour la vérification."
    );
  }
  const alg =
    typeof response.getPublicKeyAlgorithm === "function"
      ? response.getPublicKeyAlgorithm()
      : -7;

  const credentialId = arrayBufferToBase64Url(credential.rawId);
  const safeLabel =
    label.trim().length > 0 ? label.trim().slice(0, 64) : "Authentificateur biométrique";

  const nextCreds = vault.credentials.filter((c) => c.id !== credentialId);
  nextCreds.push({
    id: credentialId,
    label: safeLabel,
    attachment,
    publicKeySpki: arrayBufferToBase64(spkiBuffer),
    alg,
    createdAt: new Date().toISOString(),
  });

  writeLocalVault({
    ...vault,
    credentials: nextCreds,
    updatedAt: new Date().toISOString(),
  });

  return nextCreds.map((c) => ({
    id: c.id,
    label: c.label,
    attachment: c.attachment || "platform",
    createdAt: c.createdAt,
  }));
}

export async function authenticateWithBiometrics(
  mode: AuthBackendMode = "server"
): Promise<{
  token: string;
  expiresAt: number;
  mode: AuthBackendMode;
}> {
  if (mode === "local") {
    const localSession = await authenticateWithBiometricsLocal();
    return { ...localSession, mode: "local" };
  }

  const vaultBlob = getSavedVaultBlob();
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Device-Id": getInstallationId(),
  };
  if (vaultBlob) baseHeaders["X-Vault-Blob"] = vaultBlob;

  let optData: any;
  try {
    const optResp = await fetch("/api/auth/webauthn/login-options", {
      method: "POST",
      headers: baseHeaders,
      body: JSON.stringify({ vaultBlob }),
    });
    if (optResp.status === 404 && readLocalVault()?.credentials?.length) {
      const localSession = await authenticateWithBiometricsLocal();
      return { ...localSession, mode: "local" };
    }
    optData = await optResp.json();
    if (!optResp.ok) {
      throw new Error(optData.error || "Aucun appareil biométrique enregistré.");
    }
  } catch (err) {
    if (err instanceof TypeError && readLocalVault()?.credentials?.length) {
      const localSession = await authenticateWithBiometricsLocal();
      return { ...localSession, mode: "local" };
    }
    throw err;
  }

  const serverOpts = optData.options;
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(serverOpts.challenge) as BufferSource,
    timeout: serverOpts.timeout,
    rpId: serverOpts.rpId,
    userVerification: serverOpts.userVerification || "preferred",
    allowCredentials: (serverOpts.allowCredentials || []).map(
      (c: { id: string; type: PublicKeyCredentialType }) => ({
        id: base64UrlToUint8Array(c.id) as BufferSource,
        type: c.type,
      })
    ),
  };

  const assertion = (await navigator.credentials.get({
    publicKey,
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Authentification biométrique annulée.");
  }

  const response = assertion.response as AuthenticatorAssertionResponse;

  const verifyResp = await fetch("/api/auth/webauthn/login-verify", {
    method: "POST",
    headers: baseHeaders,
    body: JSON.stringify({
      challengeId: optData.challengeId,
      credentialId: arrayBufferToBase64Url(assertion.rawId),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
      signature: arrayBufferToBase64Url(response.signature),
      vaultBlob,
    }),
  });

  const verifyData = await verifyResp.json();
  if (!verifyResp.ok) {
    throw new Error(verifyData.error || "Échec de validation biométrique.");
  }

  if (verifyData.vaultBlob) {
    saveVaultBlob(verifyData.vaultBlob);
  }

  return { token: verifyData.token, expiresAt: verifyData.expiresAt, mode };
}

async function authenticateWithBiometricsLocal(): Promise<{
  token: string;
  expiresAt: number;
}> {
  const vault = readLocalVault();
  if (!vault || vault.credentials.length === 0) {
    throw new Error("Aucun appareil biométrique enregistré sur cette installation.");
  }

  const hostname = window.location.hostname || "localhost";
  const challengeBytes = crypto.getRandomValues(new Uint8Array(32));
  const challengeB64Url = arrayBufferToBase64Url(challengeBytes.buffer);
  const hasCrossPlatform = vault.credentials.some((c) => c.attachment === "any");

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: challengeBytes as BufferSource,
      timeout: 60000,
      rpId: hostname,
      userVerification: hasCrossPlatform ? "preferred" : "required",
      allowCredentials: vault.credentials.map((c) => ({
        id: base64UrlToUint8Array(c.id) as BufferSource,
        type: "public-key",
      })),
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error("Authentification biométrique annulée.");
  }

  const credId = arrayBufferToBase64Url(assertion.rawId);
  const cred = vault.credentials.find((c) => c.id === credId);
  if (!cred || !cred.publicKeySpki) {
    throw new Error("Identifiant biométrique inconnu.");
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  const clientDataBytes = new Uint8Array(response.clientDataJSON);
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as {
    type?: string;
    challenge?: string;
    origin?: string;
  };

  if (
    clientData.type !== "webauthn.get" ||
    clientData.challenge !== challengeB64Url ||
    !clientData.origin ||
    new URL(clientData.origin).hostname !== hostname
  ) {
    throw new Error("Assertion WebAuthn invalide.");
  }

  const authDataBytes = new Uint8Array(response.authenticatorData);
  if (authDataBytes.length < 37) {
    throw new Error("Données d'authentification invalides.");
  }

  const flags = authDataBytes[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  if (!userPresent || (cred.attachment !== "any" && !userVerified)) {
    throw new Error("Vérification biométrique utilisateur requise.");
  }

  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(hostname))
  );
  for (let i = 0; i < 32; i++) {
    if (authDataBytes[i] !== rpIdHash[i]) {
      throw new Error("RP ID WebAuthn discordant.");
    }
  }

  const signCount = new DataView(
    authDataBytes.buffer,
    authDataBytes.byteOffset + 33,
    4
  ).getUint32(0, false);
  const knownSignCount = cred.signCount || 0;
  if (knownSignCount > 0 && signCount > 0 && signCount <= knownSignCount) {
    throw new Error("Compteur de signature incohérent.");
  }

  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", clientDataBytes as BufferSource)
  );
  const signedPayload = new Uint8Array(authDataBytes.length + clientDataHash.length);
  signedPayload.set(authDataBytes, 0);
  signedPayload.set(clientDataHash, authDataBytes.length);

  const spkiBytes = base64ToUint8Array(cred.publicKeySpki);
  const sigBytes = new Uint8Array(response.signature);

  let verified = false;
  if (cred.alg === -257) {
    const key = await crypto.subtle.importKey(
      "spki",
      spkiBytes as BufferSource,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    verified = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      sigBytes as BufferSource,
      signedPayload as BufferSource
    );
  } else {
    const p1363Sig = derEcdsaToP1363(sigBytes, 32);
    if (!p1363Sig) {
      throw new Error("Format de signature biométrique invalide.");
    }
    const key = await crypto.subtle.importKey(
      "spki",
      spkiBytes as BufferSource,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    verified = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      p1363Sig as BufferSource,
      signedPayload as BufferSource
    );
  }

  if (!verified) {
    throw new Error("Signature biométrique invalide.");
  }

  if (signCount > knownSignCount) {
    const nextCreds = vault.credentials.map((c) =>
      c.id === cred.id ? { ...c, signCount } : c
    );
    writeLocalVault({
      ...vault,
      credentials: nextCreds,
      updatedAt: new Date().toISOString(),
    });
  }

  return makeLocalSessionToken();
}

export async function deleteBiometricCredential(
  id: string,
  authToken: string,
  mode: AuthBackendMode
): Promise<BiometricCredentialSummary[]> {
  if (mode === "local" || isLocalSessionToken(authToken)) {
    const vault = readLocalVault();
    if (!vault) return [];
    const nextCreds = vault.credentials.filter((c) => c.id !== id);
    writeLocalVault({
      ...vault,
      credentials: nextCreds,
      updatedAt: new Date().toISOString(),
    });
    return nextCreds.map((c) => ({
      id: c.id,
      label: c.label,
      attachment: c.attachment || "platform",
      createdAt: c.createdAt,
    }));
  }

  const vaultBlob = getSavedVaultBlob();
  const headers: Record<string, string> = {
    Authorization: `Bearer ${authToken}`,
    "X-Device-Id": getInstallationId(),
  };
  if (vaultBlob) headers["X-Vault-Blob"] = vaultBlob;

  const resp = await fetch(`/api/auth/webauthn/credentials/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers,
  });
  const data = await resp.json();
  if (!resp.ok) throw new Error(data.error || "Erreur de suppression.");
  if (data.vaultBlob) {
    saveVaultBlob(data.vaultBlob);
  }
  const localVault = readLocalVault();
  if (localVault) {
    writeLocalVault({
      ...localVault,
      credentials: localVault.credentials.filter((c) => c.id !== id),
      updatedAt: new Date().toISOString(),
    });
  }
  return (data.credentials || []) as BiometricCredentialSummary[];
}

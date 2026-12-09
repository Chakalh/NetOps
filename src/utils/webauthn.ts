export interface BiometricCredentialSummary {
  id: string;
  label: string;
  createdAt: string;
}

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

export async function checkPlatformBiometricAvailability(): Promise<{
  supported: boolean;
  reason?: string;
}> {
  if (typeof window === "undefined" || !window.PublicKeyCredential) {
    return {
      supported: false,
      reason: "WebAuthn n'est pas supporté par ce navigateur.",
    };
  }
  if (!window.isSecureContext) {
    return {
      supported: false,
      reason: "La biométrie requiert un contexte sécurisé HTTPS.",
    };
  }
  try {
    const available = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    if (!available) {
      return {
        supported: false,
        reason:
          "Aucun capteur biométrique plateforme (Touch ID, Face ID, Windows Hello) détecté ou autorisé dans ce contexte.",
      };
    }
    return { supported: true };
  } catch {
    return {
      supported: false,
      reason: "Accès biométrique restreint par la politique du navigateur ou de l'iframe.",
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
  label: string
): Promise<BiometricCredentialSummary[]> {
  const optResp = await fetch("/api/auth/webauthn/register-options", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${authToken}`,
    },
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
      "Ce navigateur ne fournit pas la clé publique SPKI requise pour la vérification serveur."
    );
  }
  const alg =
    typeof response.getPublicKeyAlgorithm === "function"
      ? response.getPublicKeyAlgorithm()
      : -7;

  const verifyResp = await fetch("/api/auth/webauthn/register-verify", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${authToken}`,
    },
    body: JSON.stringify({
      challengeId: optData.challengeId,
      credentialId: arrayBufferToBase64Url(credential.rawId),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      publicKeySpki: arrayBufferToBase64(spkiBuffer),
      alg,
      label,
    }),
  });

  const verifyData = await verifyResp.json();
  if (!verifyResp.ok) {
    throw new Error(verifyData.error || "Échec de l'enregistrement biométrique.");
  }

  return verifyData.credentials as BiometricCredentialSummary[];
}

export async function authenticateWithBiometrics(): Promise<{
  token: string;
  expiresAt: number;
}> {
  const optResp = await fetch("/api/auth/webauthn/login-options", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  const optData = await optResp.json();
  if (!optResp.ok) {
    throw new Error(optData.error || "Aucun appareil biométrique enregistré.");
  }

  const serverOpts = optData.options;
  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(serverOpts.challenge) as BufferSource,
    timeout: serverOpts.timeout,
    rpId: serverOpts.rpId,
    userVerification: "required",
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
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challengeId: optData.challengeId,
      credentialId: arrayBufferToBase64Url(assertion.rawId),
      clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
      authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
      signature: arrayBufferToBase64Url(response.signature),
    }),
  });

  const verifyData = await verifyResp.json();
  if (!verifyResp.ok) {
    throw new Error(verifyData.error || "Échec de validation biométrique.");
  }

  return { token: verifyData.token, expiresAt: verifyData.expiresAt };
}

const BROWSER_INSTALL_KEY = "netops_install_id_browser_v1";
const STANDALONE_INSTALL_KEY = "netops_install_id_standalone_v1";
const AUTH_METHOD_PREF_KEY = "netops_auth_method_pref";
const LOCAL_VAULT_PREFIX = "netops_local_vault_v1_";
const SERVER_VAULT_BLOB_PREFIX = "netops_server_vault_blob_v1_";

export function isStandaloneMode(): boolean {
  if (typeof window === "undefined") return false;
  return (
    window.matchMedia("(display-mode: standalone)").matches ||
    window.matchMedia("(display-mode: window-controls-overlay)").matches ||
    (window.navigator as unknown as { standalone?: boolean }).standalone === true
  );
}

function generateInstallationUuid(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function clearVaultDataForDeviceId(deviceId: string | null) {
  if (!deviceId) return;
  try {
    localStorage.removeItem(`${LOCAL_VAULT_PREFIX}${deviceId}`);
    localStorage.removeItem(`${SERVER_VAULT_BLOB_PREFIX}${deviceId}`);
  } catch {
    // ignore storage errors
  }
}

let inMemoryFallbackId: string | null = null;

export function getInstallationId(): string {
  const storageKey = isStandaloneMode() ? STANDALONE_INSTALL_KEY : BROWSER_INSTALL_KEY;
  try {
    const existing = localStorage.getItem(storageKey);
    if (existing && /^[a-zA-Z0-9_-]{16,64}$/.test(existing)) {
      return existing;
    }
    const created = generateInstallationUuid();
    localStorage.setItem(storageKey, created);
    return created;
  } catch {
    if (!inMemoryFallbackId) {
      inMemoryFallbackId = generateInstallationUuid();
    }
    return inMemoryFallbackId;
  }
}

/**
 * Called automatically when the PWA is installed (appinstalled / accepted prompt)
 * so the newly installed app always starts with a fresh PIN & biometric setup.
 */
export function resetStandaloneInstallationId(): void {
  try {
    const oldStandaloneId = localStorage.getItem(STANDALONE_INSTALL_KEY);
    clearVaultDataForDeviceId(oldStandaloneId);
    const freshId = generateInstallationUuid();
    localStorage.setItem(STANDALONE_INSTALL_KEY, freshId);
    localStorage.setItem(AUTH_METHOD_PREF_KEY, "pin");
  } catch {
    inMemoryFallbackId = generateInstallationUuid();
  }
}

/**
 * Resets the active installation's unlock configuration (PIN, biometrics, preferred method)
 * and issues a fresh installation identifier.
 */
export function resetCurrentInstallationId(): void {
  const storageKey = isStandaloneMode() ? STANDALONE_INSTALL_KEY : BROWSER_INSTALL_KEY;
  try {
    const oldId = localStorage.getItem(storageKey);
    clearVaultDataForDeviceId(oldId);
    const freshId = generateInstallationUuid();
    localStorage.setItem(storageKey, freshId);
    localStorage.setItem(AUTH_METHOD_PREF_KEY, "pin");
  } catch {
    inMemoryFallbackId = generateInstallationUuid();
  }
}

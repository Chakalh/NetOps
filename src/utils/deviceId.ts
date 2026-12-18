const UNIFIED_INSTALL_KEY = "netops_install_id_v1";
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

function isValidDeviceIdFormat(candidate: string | null): candidate is string {
  return Boolean(candidate && /^[a-zA-Z0-9_-]{16,64}$/.test(candidate));
}

function hasStoredVaultForDeviceId(deviceId: string): boolean {
  try {
    return Boolean(
      localStorage.getItem(`${LOCAL_VAULT_PREFIX}${deviceId}`) ||
        localStorage.getItem(`${SERVER_VAULT_BLOB_PREFIX}${deviceId}`)
    );
  } catch {
    return false;
  }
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
  try {
    const unified = localStorage.getItem(UNIFIED_INSTALL_KEY);
    if (isValidDeviceIdFormat(unified)) {
      return unified;
    }

    const legacyKeys = isStandaloneMode()
      ? [STANDALONE_INSTALL_KEY, BROWSER_INSTALL_KEY]
      : [BROWSER_INSTALL_KEY, STANDALONE_INSTALL_KEY];
    const legacyCandidates = legacyKeys
      .map((k) => localStorage.getItem(k))
      .filter(isValidDeviceIdFormat);

    const migrated =
      legacyCandidates.find((id) => hasStoredVaultForDeviceId(id)) || legacyCandidates[0];
    if (migrated) {
      localStorage.setItem(UNIFIED_INSTALL_KEY, migrated);
      return migrated;
    }

    const created = generateInstallationUuid();
    localStorage.setItem(UNIFIED_INSTALL_KEY, created);
    return created;
  } catch {
    if (!inMemoryFallbackId) {
      inMemoryFallbackId = generateInstallationUuid();
    }
    return inMemoryFallbackId;
  }
}

/**
 * Resets the active installation's unlock configuration (PIN, biometrics, preferred method)
 * and issues a fresh installation identifier.
 */
export function resetCurrentInstallationId(): void {
  try {
    for (const key of [UNIFIED_INSTALL_KEY, BROWSER_INSTALL_KEY, STANDALONE_INSTALL_KEY]) {
      const oldId = localStorage.getItem(key);
      clearVaultDataForDeviceId(oldId);
      localStorage.removeItem(key);
    }
    const freshId = generateInstallationUuid();
    localStorage.setItem(UNIFIED_INSTALL_KEY, freshId);
    localStorage.setItem(AUTH_METHOD_PREF_KEY, "pin");
  } catch {
    inMemoryFallbackId = generateInstallationUuid();
  }
}

const BROWSER_INSTALL_KEY = "netops_install_id_browser_v1";
const STANDALONE_INSTALL_KEY = "netops_install_id_standalone_v1";

function isStandaloneMode(): boolean {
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
    return "fallback-ephemeral-device";
  }
}

import { useEffect, useMemo, useState } from "react";
import QRCode from "qrcode";
import {
  Check,
  Copy,
  Download,
  Laptop,
  Monitor,
  QrCode,
  Share,
  Share2,
  Smartphone,
  Terminal,
  WifiOff,
  X,
} from "lucide-react";
import { ClientPlatformOS, useOnlineStatus, usePWAInstall } from "../hooks/usePWAInstall";

type TargetDeviceTab = "android" | "ios" | "windows" | "macos" | "linux";

interface PWAInstallButtonProps {
  compact?: boolean;
  variant?: "default" | "lockscreen";
}

const PLATFORM_TABS: Array<{ id: TargetDeviceTab; label: string }> = [
  { id: "android", label: "Android" },
  { id: "ios", label: "iOS / iPadOS" },
  { id: "windows", label: "Windows" },
  { id: "macos", label: "macOS" },
  { id: "linux", label: "Linux" },
];

function getSafeDeployedUrl(): string {
  if (typeof window === "undefined") return "https://localhost:3000";
  try {
    const parsed = new URL(window.location.href);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
  } catch {
    // ignore
  }
  return "https://localhost:3000";
}

function sanitizeShellUrl(rawUrl: string): string {
  return rawUrl.replace(/[^a-zA-Z0-9:/._\-?=&%]/g, "");
}

function downloadTextArtifact(filename: string, content: string, mimeType = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function mapPlatformToTab(os: ClientPlatformOS): TargetDeviceTab {
  if (os === "android" || os === "ios" || os === "windows" || os === "macos" || os === "linux") {
    return os;
  }
  return "windows";
}

export function PWAInstallButton({ compact = false, variant = "default" }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, platformOS, install } = usePWAInstall();
  const [hubOpen, setHubOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<TargetDeviceTab>(() => mapPlatformToTab(platformOS));
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const deployedUrl = useMemo(() => getSafeDeployedUrl(), []);
  const safeShellUrl = useMemo(() => sanitizeShellUrl(deployedUrl), [deployedUrl]);
  const canWebShare = typeof navigator !== "undefined" && typeof navigator.share === "function";

  useEffect(() => {
    setActiveTab(mapPlatformToTab(platformOS));
  }, [platformOS]);

  useEffect(() => {
    if (!hubOpen) return;
    let active = true;
    QRCode.toDataURL(deployedUrl, {
      width: 176,
      margin: 1,
      color: {
        dark: "#0B1120",
        light: "#F8FAFC",
      },
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl(null);
      });
    return () => {
      active = false;
    };
  }, [hubOpen, deployedUrl]);

  const handleCopyUrl = async () => {
    try {
      await navigator.clipboard.writeText(deployedUrl);
      setCopiedUrl(true);
      setTimeout(() => setCopiedUrl(false), 2000);
    } catch {
      // ignore clipboard restriction
    }
  };

  const handleShareUrl = async () => {
    if (!canWebShare) return;
    try {
      await navigator.share({
        title: "NetOps TSSR Studio",
        text: "Console terrain Systèmes & Réseaux — Installez l'application sur votre appareil.",
        url: deployedUrl,
      });
    } catch {
      // user cancelled share
    }
  };

  const handleDownloadWindowsBat = () => {
    const script = [
      "@echo off",
      "title NetOps TSSR Studio",
      `set "APP_URL=${safeShellUrl}"`,
      'if exist "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe" (',
      '  start "" "%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe" --app=%APP_URL%',
      "  exit /b 0",
      ")",
      'if exist "%ProgramFiles%\\Microsoft\\Edge\\Application\\msedge.exe" (',
      '  start "" "%ProgramFiles%\\Microsoft\\Edge\\Application\\msedge.exe" --app=%APP_URL%',
      "  exit /b 0",
      ")",
      'if exist "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" (',
      '  start "" "%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" --app=%APP_URL%',
      "  exit /b 0",
      ")",
      'start "" "%APP_URL%"',
      "",
    ].join("\r\n");
    downloadTextArtifact("NetOps-TSSR-Studio.bat", script);
  };

  const handleDownloadMacCommand = () => {
    const script = [
      "#!/usr/bin/env bash",
      `APP_URL="${safeShellUrl}"`,
      'if [ -d "/Applications/Google Chrome.app" ]; then',
      '  open -na "Google Chrome" --args --app="$APP_URL"',
      'elif [ -d "/Applications/Microsoft Edge.app" ]; then',
      '  open -na "Microsoft Edge" --args --app="$APP_URL"',
      "else",
      '  open "$APP_URL"',
      "fi",
      "",
    ].join("\n");
    downloadTextArtifact("NetOps-TSSR-Studio.command", script);
  };

  const handleDownloadLinuxDesktop = () => {
    const desktopEntry = [
      "[Desktop Entry]",
      "Version=1.0",
      "Type=Application",
      "Name=NetOps TSSR Studio",
      "Comment=Suite Terrain Systemes et Reseaux",
      `Exec=sh -c 'command -v google-chrome >/dev/null 2>&1 && exec google-chrome --app="${safeShellUrl}" || command -v chromium >/dev/null 2>&1 && exec chromium --app="${safeShellUrl}" || command -v microsoft-edge >/dev/null 2>&1 && exec microsoft-edge --app="${safeShellUrl}" || exec xdg-open "${safeShellUrl}"'`,
      "Icon=network-workgroup",
      "Terminal=false",
      "Categories=Network;System;Utility;",
      "",
    ].join("\n");
    downloadTextArtifact("netops-tssr-studio.desktop", desktopEntry);
  };

  const renderTrigger = () => {
    if (compact) {
      return (
        <button
          type="button"
          onClick={() => setHubOpen(true)}
          className="inline-flex items-center justify-center gap-1.5 px-3 py-2 min-h-[40px] rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 shrink-0" />
          <span>{isInstalled ? "Supports" : "Installer"}</span>
        </button>
      );
    }

    if (variant === "lockscreen") {
      return (
        <div className="flex flex-wrap items-center justify-center gap-2">
          {isInstallable && !isInstalled && (
            <button
              type="button"
              onClick={() => void install()}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 shrink-0" />
              <span>Installer sur cet appareil</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setHubOpen(true)}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-[#080D1A] hover:bg-slate-800 text-slate-300 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <QrCode className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>Installer sur le support de votre choix</span>
          </button>
        </div>
      );
    }

    return (
      <div className="space-y-1.5">
        {isInstallable && !isInstalled && (
          <button
            type="button"
            onClick={() => void install()}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2.5 min-h-[40px] rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>Installer sur cet appareil</span>
          </button>
        )}
        <button
          type="button"
          onClick={() => setHubOpen(true)}
          className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 min-h-[38px] rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <QrCode className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>{isInstalled ? "Installer sur un autre support" : "Choisir le support d'installation"}</span>
        </button>
      </div>
    );
  };

  return (
    <>
      {renderTrigger()}

      {hubOpen && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-3 sm:p-4">
          <div className="w-full max-w-2xl max-h-[92vh] overflow-y-auto rounded-2xl border border-slate-800 bg-[#0F172A] shadow-2xl">
            {/* Modal Header */}
            <div className="px-5 py-4 border-b border-slate-800 bg-[#131C31] flex items-center justify-between sticky top-0 z-10">
              <div className="flex items-center gap-2.5 min-w-0">
                <Monitor className="w-5 h-5 text-cyan-400 shrink-0" />
                <div className="min-w-0">
                  <h2 className="font-display text-sm sm:text-base font-semibold text-slate-100 truncate">
                    Installer sur le support de votre choix
                  </h2>
                  <p className="text-xs text-slate-400 truncate">
                    Android · iOS / iPadOS · Windows · macOS · Linux
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setHubOpen(false)}
                aria-label="Fermer"
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-5 space-y-5">
              {/* Native 1-Click Install Callout when available */}
              {isInstallable && !isInstalled && (
                <div className="rounded-xl border border-cyan-500/40 bg-cyan-500/10 p-4 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5">
                    <div className="text-xs font-semibold text-cyan-200">
                      Installation directe disponible sur cet appareil
                    </div>
                    <p className="text-[11px] text-cyan-100/80">
                      Ajoutez immédiatement NetOps TSSR Studio en application autonome (mode plein écran & hors-ligne).
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void install()}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Installer maintenant</span>
                  </button>
                </div>
              )}

              {/* Deployed URL + QR Code */}
              <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 flex flex-col sm:flex-row items-center gap-4">
                <div className="w-36 h-36 rounded-xl bg-slate-100 p-2 flex items-center justify-center shrink-0 border border-slate-700">
                  {qrDataUrl ? (
                    <img
                      src={qrDataUrl}
                      alt="QR Code vers NetOps TSSR Studio"
                      className="w-full h-full object-contain"
                    />
                  ) : (
                    <QrCode className="w-10 h-10 text-slate-700" />
                  )}
                </div>

                <div className="flex-1 min-w-0 space-y-2.5 text-center sm:text-left w-full">
                  <div>
                    <div className="text-xs font-semibold text-slate-100">
                      Déployer vers un autre téléphone ou poste
                    </div>
                    <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                      Scannez ce QR Code avec l'appareil photo d'un smartphone/tablette ou ouvrez l'adresse ci-dessous sur le poste cible après déploiement :
                    </p>
                  </div>

                  <div className="px-3 py-2 rounded-lg bg-[#0F172A] border border-slate-800 text-[11px] font-mono text-cyan-300 break-all select-all">
                    {deployedUrl}
                  </div>

                  <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2">
                    <button
                      type="button"
                      onClick={() => void handleCopyUrl()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                    >
                      {copiedUrl ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-300">Lien copié</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5 text-cyan-400" />
                          <span>Copier le lien</span>
                        </>
                      )}
                    </button>

                    {canWebShare && (
                      <button
                        type="button"
                        onClick={() => void handleShareUrl()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                      >
                        <Share2 className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Partager</span>
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {/* Target OS Tabs */}
              <div className="space-y-3">
                <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3">
                  {PLATFORM_TABS.map((tab) => {
                    const active = activeTab === tab.id;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActiveTab(tab.id)}
                        className={`px-3 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          active
                            ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                            : "bg-[#080D1A] text-slate-400 hover:text-slate-200 border border-slate-800"
                        }`}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
                </div>

                {activeTab === "android" && (
                  <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 space-y-3 text-xs text-slate-300">
                    <div className="flex items-center gap-2 font-semibold text-emerald-300">
                      <Smartphone className="w-4 h-4" />
                      <span>Installation sur Android (Chrome / Edge / Samsung Internet)</span>
                    </div>
                    <ol className="space-y-2 leading-relaxed">
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">1.</span>
                        Scannez le QR Code ci-dessus ou ouvrez l'URL déployée dans <strong className="text-slate-100">Google Chrome</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">2.</span>
                        Appuyez sur la bannière <strong className="text-slate-100">Installer l'application</strong> ou ouvrez le menu <strong className="text-slate-100">⋮ → Ajouter à l'écran d'accueil → Installer</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">3.</span>
                        L'icône apparaît dans votre tiroir d'applications Android (APK WebAPK natif avec support complet de l'<strong className="text-slate-100">empreinte digitale / reconnaissance faciale</strong>).
                      </li>
                    </ol>
                  </div>
                )}

                {activeTab === "ios" && (
                  <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 space-y-3 text-xs text-slate-300">
                    <div className="flex items-center gap-2 font-semibold text-cyan-300">
                      <Smartphone className="w-4 h-4" />
                      <span>Installation sur iPhone / iPad (iOS / iPadOS)</span>
                    </div>
                    <ol className="space-y-2 leading-relaxed">
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">1.</span>
                        Scannez le QR Code pour ouvrir l'application dans <strong className="text-slate-100">Safari</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">2.</span>
                        Touchez le bouton{" "}
                        <span className="inline-flex items-center gap-1 text-slate-100 font-semibold">
                          Partager <Share className="w-3.5 h-3.5 text-cyan-400 inline" />
                        </span>{" "}
                        puis choisissez <strong className="text-slate-100">Sur l'écran d'accueil</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">3.</span>
                        Validez <strong className="text-slate-100">Ajouter</strong> : l'application s'ouvre sans barre Safari et prend en charge <strong className="text-slate-100">Face ID / Touch ID</strong>.
                      </li>
                    </ol>
                  </div>
                )}

                {activeTab === "windows" && (
                  <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 space-y-3 text-xs text-slate-300">
                    <div className="flex items-center gap-2 font-semibold text-cyan-300">
                      <Laptop className="w-4 h-4" />
                      <span>Installation sur Windows 10 / 11</span>
                    </div>
                    <ol className="space-y-2 leading-relaxed">
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">1.</span>
                        <strong className="text-slate-100">Via Edge ou Chrome :</strong> cliquez sur l'icône d'installation dans la barre d'adresse (ou <strong className="text-slate-100">Menu → Applications → Installer</strong>) pour épingler l'application au Menu Démarrer et à la barre des tâches avec support <strong className="text-slate-100">Windows Hello</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">2.</span>
                        <strong className="text-slate-100">Via lanceur Bureau autonome :</strong> téléchargez le script ci-dessous pour lancer directement cette instance déployée en fenêtre applicative dédiée.
                      </li>
                    </ol>
                    <div className="pt-1 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={handleDownloadWindowsBat}
                        className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Télécharger lanceur Windows (.bat)</span>
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
                      Exécution locale sur votre réseau terrain : utilisez <span className="font-mono text-slate-300">scripts/start-windows.ps1</span> du dépôt.
                    </div>
                  </div>
                )}

                {activeTab === "macos" && (
                  <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 space-y-3 text-xs text-slate-300">
                    <div className="flex items-center gap-2 font-semibold text-emerald-300">
                      <Laptop className="w-4 h-4" />
                      <span>Installation sur macOS (Apple Silicon & Intel)</span>
                    </div>
                    <ol className="space-y-2 leading-relaxed">
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">1.</span>
                        <strong className="text-slate-100">Safari 17+ :</strong> cliquez sur <strong className="text-slate-100">Fichier → Ajouter au Dock…</strong> pour créer une véritable application macOS avec <strong className="text-slate-100">Touch ID</strong> natif.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">2.</span>
                        <strong className="text-slate-100">Chrome / Edge :</strong> utilisez l'icône d'installation dans la barre d'adresse ou le lanceur <span className="font-mono">.command</span> ci-dessous.
                      </li>
                    </ol>
                    <div className="pt-1 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={handleDownloadMacCommand}
                        className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/35 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Télécharger lanceur macOS (.command)</span>
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
                      Après téléchargement : <span className="font-mono text-slate-300">chmod +x NetOps-TSSR-Studio.command</span>. Exécution locale : <span className="font-mono text-slate-300">scripts/start-linux-macos.sh</span>.
                    </div>
                  </div>
                )}

                {activeTab === "linux" && (
                  <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-4 space-y-3 text-xs text-slate-300">
                    <div className="flex items-center gap-2 font-semibold text-sky-300">
                      <Terminal className="w-4 h-4" />
                      <span>Installation sur Linux (Ubuntu, Debian, Fedora, Arch)</span>
                    </div>
                    <ol className="space-y-2 leading-relaxed">
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">1.</span>
                        <strong className="text-slate-100">Chrome / Chromium / Edge :</strong> ouvrez le menu du navigateur et sélectionnez <strong className="text-slate-100">Installer NetOps TSSR Studio</strong>.
                      </li>
                      <li>
                        <span className="font-mono text-cyan-400 mr-2">2.</span>
                        <strong className="text-slate-100">Lanceur GNOME / KDE :</strong> téléchargez le fichier <span className="font-mono">.desktop</span> pré-configuré pour cette URL déployée et placez-le dans <span className="font-mono text-slate-200">~/.local/share/applications/</span>.
                      </li>
                    </ol>
                    <div className="pt-1 flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={handleDownloadLinuxDesktop}
                        className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-sky-500/15 hover:bg-sky-500/25 text-sky-300 border border-sky-500/35 cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Télécharger lanceur Linux (.desktop)</span>
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-400 pt-1 border-t border-slate-800/80">
                      Supporte les clés Passkey / FIDO2 et lecteurs d'empreintes Linux. Mode serveur local : <span className="font-mono text-slate-300">scripts/start-linux-macos.sh</span>.
                    </div>
                  </div>
                )}
              </div>

              <div className="flex justify-end pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setHubOpen(false)}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-100 border border-slate-700 cursor-pointer"
                >
                  Fermer
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

export function OfflineIndicator() {
  const isOnline = useOnlineStatus();

  if (isOnline) return null;

  return (
    <div className="fixed bottom-20 lg:bottom-4 left-4 z-40 inline-flex items-center gap-2 rounded-lg bg-amber-500/15 border border-amber-500/40 backdrop-blur px-3.5 py-2 text-xs font-medium text-amber-200 shadow-lg">
      <WifiOff className="w-3.5 h-3.5 text-amber-400 shrink-0" />
      <span>Mode hors-ligne — Calculateurs et générateurs disponibles</span>
    </div>
  );
}

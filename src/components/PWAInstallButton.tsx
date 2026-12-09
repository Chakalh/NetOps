import { useState } from "react";
import { Download, Laptop, Share, Smartphone, WifiOff, X } from "lucide-react";
import { ClientPlatformOS, useOnlineStatus, usePWAInstall } from "../hooks/usePWAInstall";

interface PWAInstallButtonProps {
  compact?: boolean;
}

function getDesktopLabel(os: ClientPlatformOS): string {
  if (os === "windows") return "App Bureau Windows";
  if (os === "macos") return "App Bureau macOS";
  if (os === "linux") return "App Bureau Linux";
  return "Installer l'app Bureau";
}

export function PWAInstallButton({ compact = false }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, isDesktop, platformOS, install } =
    usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);
  const [showDesktopGuide, setShowDesktopGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  // Native Chromium / Android / Windows / Linux / macOS Chrome & Edge one-click install
  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        className={`inline-flex items-center justify-center gap-2 rounded-lg font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
          compact ? "px-3 py-2 text-xs min-h-[40px]" : "w-full px-3 py-2.5 text-xs min-h-[44px]"
        }`}
      >
        <Download className="w-3.5 h-3.5 shrink-0" />
        <span>Installer l'app</span>
      </button>
    );
  }

  // iOS Safari Add to Home Screen flow
  if (isIOS) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowIOSGuide(true)}
          className={`inline-flex items-center justify-center gap-2 rounded-lg font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            compact ? "px-3 py-2 text-xs min-h-[40px]" : "w-full px-3 py-2.5 text-xs min-h-[44px]"
          }`}
        >
          <Smartphone className="w-3.5 h-3.5 shrink-0" />
          <span>Installer sur iOS</span>
        </button>

        {showIOSGuide && (
          <div className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/70 backdrop-blur-sm p-4">
            <div className="w-full max-w-sm rounded-2xl border border-slate-800 bg-[#0F172A] p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-base font-semibold text-slate-100">
                  Installer sur iPhone / iPad
                </h3>
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  aria-label="Fermer"
                  className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <ol className="space-y-3 text-xs text-slate-300 leading-relaxed">
                <li className="flex items-start gap-2.5">
                  <span className="font-mono text-cyan-400 font-semibold">1.</span>
                  <span>
                    Appuyez sur le bouton{" "}
                    <span className="inline-flex items-center gap-1 text-slate-100 font-semibold">
                      Partager <Share className="w-3.5 h-3.5 text-cyan-400 inline" />
                    </span>{" "}
                    dans la barre Safari.
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <span className="font-mono text-cyan-400 font-semibold">2.</span>
                  <span>
                    Faites défiler et sélectionnez{" "}
                    <strong className="text-slate-100">Sur l'écran d'accueil</strong>.
                  </span>
                </li>
                <li className="flex items-start gap-2.5">
                  <span className="font-mono text-cyan-400 font-semibold">3.</span>
                  <span>
                    Confirmez avec <strong className="text-slate-100">Ajouter</strong> : l'application s'ouvrira en plein écran avec verrouillage PIN & Face ID / Touch ID.
                  </span>
                </li>
              </ol>

              <button
                type="button"
                onClick={() => setShowIOSGuide(false)}
                className="w-full h-11 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-100 border border-slate-700 cursor-pointer"
              >
                Compris
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  // Desktop Windows / macOS / Linux installation & local workstation guide
  if (isDesktop) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowDesktopGuide(true)}
          className={`inline-flex items-center justify-center gap-2 rounded-lg font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            compact ? "px-3 py-2 text-xs min-h-[40px]" : "w-full px-3 py-2 text-xs min-h-[38px]"
          }`}
        >
          <Laptop className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>{getDesktopLabel(platformOS)}</span>
        </button>

        {showDesktopGuide && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
            <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-[#0F172A] p-6 space-y-5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <Laptop className="w-5 h-5 text-cyan-400" />
                  <h3 className="font-display text-base font-semibold text-slate-100">
                    Utiliser en application Bureau (Windows · Linux · macOS)
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setShowDesktopGuide(false)}
                  aria-label="Fermer"
                  className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="space-y-3 text-xs text-slate-300 leading-relaxed">
                <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 space-y-1">
                  <div className="font-semibold text-cyan-300">
                    Windows 10/11 (Edge ou Chrome)
                  </div>
                  <p>
                    Ouvrez l'application dans un onglet dédié puis cliquez sur l'icône d'installation dans la barre d'adresse (ou <strong className="text-slate-100">Menu → Applications → Installer NetOps TSSR Studio</strong>) pour l'épingler à la barre des tâches et au Menu Démarrer.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 space-y-1">
                  <div className="font-semibold text-emerald-300">
                    macOS (Safari 17+ ou Chrome / Edge)
                  </div>
                  <p>
                    Dans Safari, cliquez sur <strong className="text-slate-100">Fichier → Ajouter au Dock…</strong> (support natif Touch ID). Dans Chrome/Edge, utilisez l'icône d'installation dans la barre d'adresse.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 space-y-1">
                  <div className="font-semibold text-sky-300">
                    Linux (Chrome / Chromium / Edge)
                  </div>
                  <p>
                    Cliquez sur <strong className="text-slate-100">Installer NetOps TSSR Studio</strong> depuis le menu du navigateur pour créer un lanceur bureau autonome (<span className="font-mono">.desktop</span>) dans votre environnement GNOME/KDE.
                  </p>
                </div>

                <div className="rounded-xl border border-slate-800/80 bg-[#131C31] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-300">Raccourcis clavier Bureau :</span>
                  <span className="font-mono text-slate-100">
                    Alt+1..5 (Modules) · Alt+L (Verrouiller)
                  </span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => setShowDesktopGuide(false)}
                className="w-full h-10 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-100 border border-slate-700 cursor-pointer"
              >
                Fermer
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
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

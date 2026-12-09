import { useEffect, useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  Delete,
  Fingerprint,
  KeyRound,
  Lock,
  Network,
  ShieldCheck,
  Smartphone,
  Usb,
} from "lucide-react";
import {
  authenticateWithBiometrics,
  checkPlatformBiometricAvailability,
  mapWebAuthnError,
  registerBiometricDevice,
  WebAuthnAttachmentMode,
} from "../utils/webauthn";
import { getInstallationId } from "../utils/deviceId";
import { PWAInstallButton } from "./PWAInstallButton";

export type PreferredAuthMethod = "pin" | "biometric";

interface LockScreenProps {
  requiresSetup: boolean;
  hasBiometrics: boolean;
  envManaged: boolean;
  preferredAuthMethod: PreferredAuthMethod;
  onPreferredAuthMethodChange: (method: PreferredAuthMethod) => void;
  onUnlocked: (token: string, expiresAt: number) => void;
}

export function LockScreen({
  requiresSetup,
  hasBiometrics,
  envManaged,
  preferredAuthMethod,
  onPreferredAuthMethodChange,
  onUnlocked,
}: LockScreenProps) {
  const [pin, setPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [setupStep, setSetupStep] = useState<"enter" | "confirm" | "biometric-offer">("enter");
  const [pendingSession, setPendingSession] = useState<{
    token: string;
    expiresAt: number;
  } | null>(null);

  const [authMethod, setAuthMethod] = useState<PreferredAuthMethod>(() => {
    if (requiresSetup) return "pin";
    if (preferredAuthMethod === "biometric" && hasBiometrics) return "biometric";
    return preferredAuthMethod;
  });

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);

  const [platformBioSupported, setPlatformBioSupported] = useState(false);
  const [webauthnSupported, setWebauthnSupported] = useState(false);
  const [biometricHint, setBiometricHint] = useState<string | null>(null);

  // Post-PIN biometric enrollment choice state
  const [enrollMode, setEnrollMode] = useState<WebAuthnAttachmentMode>("platform");
  const [enrollLabel, setEnrollLabel] = useState("Poste / Mobile TSSR");
  const [enrollingBio, setEnrollingBio] = useState(false);

  useEffect(() => {
    let active = true;
    checkPlatformBiometricAvailability().then((res) => {
      if (!active) return;
      setPlatformBioSupported(res.platformSupported);
      setWebauthnSupported(res.webauthnSupported);
      if (!res.platformSupported && res.reason) {
        setBiometricHint(res.reason);
      }
      if (!res.platformSupported && res.webauthnSupported) {
        setEnrollMode("any");
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (requiresSetup) {
      setAuthMethod("pin");
    } else {
      setAuthMethod(preferredAuthMethod);
    }
  }, [requiresSetup, preferredAuthMethod]);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = setInterval(() => {
      setCooldownSec((s) => (s > 1 ? s - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownSec]);

  const handleSelectMethod = (method: PreferredAuthMethod) => {
    setError(null);
    setAuthMethod(method);
    onPreferredAuthMethodChange(method);
  };

  const activeValue = requiresSetup && setupStep === "confirm" ? confirmPin : pin;

  const appendDigit = (digit: string) => {
    if (submitting || cooldownSec > 0 || authMethod !== "pin" || setupStep === "biometric-offer") {
      return;
    }
    setError(null);
    if (requiresSetup && setupStep === "confirm") {
      if (confirmPin.length < 8) setConfirmPin((p) => p + digit);
    } else {
      if (pin.length < 8) setPin((p) => p + digit);
    }
  };

  const handleBackspace = () => {
    if (submitting || authMethod !== "pin" || setupStep === "biometric-offer") return;
    setError(null);
    if (requiresSetup && setupStep === "confirm") {
      setConfirmPin((p) => p.slice(0, -1));
    } else {
      setPin((p) => p.slice(0, -1));
    }
  };

  const handlePinSubmit = async () => {
    if (submitting || cooldownSec > 0 || authMethod !== "pin" || setupStep === "biometric-offer") {
      return;
    }
    setError(null);

    if (requiresSetup) {
      if (setupStep === "enter") {
        if (pin.length < 4) {
          setError("Le code PIN doit comporter au moins 4 chiffres.");
          return;
        }
        setSetupStep("confirm");
        return;
      }

      if (confirmPin !== pin) {
        setError("Les deux saisies ne correspondent pas. Veuillez recommencer.");
        setPin("");
        setConfirmPin("");
        setSetupStep("enter");
        return;
      }

      setSubmitting(true);
      try {
        const resp = await fetch("/api/auth/setup-pin", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Device-Id": getInstallationId(),
          },
          body: JSON.stringify({ pin }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || "Erreur lors de l'enregistrement du PIN.");
        }
        if (webauthnSupported) {
          setPendingSession({ token: data.token, expiresAt: data.expiresAt });
          setSetupStep("biometric-offer");
        } else {
          onPreferredAuthMethodChange("pin");
          onUnlocked(data.token, data.expiresAt);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Erreur de configuration du PIN.");
        setPin("");
        setConfirmPin("");
        setSetupStep("enter");
      } finally {
        setSubmitting(false);
      }
      return;
    }

    // Unlock verification
    if (pin.length < 4) {
      setError("Saisissez votre code PIN (4 à 8 chiffres).");
      return;
    }

    setSubmitting(true);
    try {
      const resp = await fetch("/api/auth/verify-pin", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Device-Id": getInstallationId(),
        },
        body: JSON.stringify({ pin }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        if (resp.status === 429 && typeof data.retryAfterSec === "number") {
          setCooldownSec(data.retryAfterSec);
        }
        setPin("");
        throw new Error(data.error || "Code PIN incorrect.");
      }
      onUnlocked(data.token, data.expiresAt);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Échec de vérification.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleEnrollDuringSetup = async () => {
    if (!pendingSession || enrollingBio) return;
    setError(null);
    setEnrollingBio(true);
    try {
      await registerBiometricDevice(pendingSession.token, enrollLabel, enrollMode);
      onPreferredAuthMethodChange("biometric");
      onUnlocked(pendingSession.token, pendingSession.expiresAt);
    } catch (err) {
      setError(mapWebAuthnError(err));
    } finally {
      setEnrollingBio(false);
    }
  };

  const handleSkipBiometricSetup = () => {
    if (!pendingSession) return;
    onPreferredAuthMethodChange("pin");
    onUnlocked(pendingSession.token, pendingSession.expiresAt);
  };

  const handleBiometricUnlock = async () => {
    if (submitting || cooldownSec > 0) return;
    setError(null);
    setSubmitting(true);
    try {
      const result = await authenticateWithBiometrics();
      onUnlocked(result.token, result.expiresAt);
    } catch (err) {
      setError(mapWebAuthnError(err));
    } finally {
      setSubmitting(false);
    }
  };

  // Support physical keyboard input on desktop when PIN pad is active
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (authMethod !== "pin" || setupStep === "biometric-offer") return;
      if (e.key >= "0" && e.key <= "9") {
        appendDigit(e.key);
      } else if (e.key === "Backspace") {
        handleBackspace();
      } else if (e.key === "Enter") {
        e.preventDefault();
        void handlePinSubmit();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  });

  const maxDots = 8;

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex flex-col items-center justify-center p-4 gap-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0F172A] p-6 sm:p-8 space-y-5">
        {/* Header */}
        <div className="flex flex-col items-center text-center space-y-2.5">
          <div className="w-12 h-12 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
            {setupStep === "biometric-offer" ? (
              <Fingerprint className="w-6 h-6 text-emerald-400" />
            ) : requiresSetup ? (
              <KeyRound className="w-6 h-6 text-cyan-400" />
            ) : (
              <Lock className="w-6 h-6 text-cyan-400" />
            )}
          </div>

          <div className="space-y-1">
            <div className="inline-flex items-center gap-2 text-xs text-slate-400">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span>NetOps TSSR Studio</span>
            </div>
            <h1 className="font-display text-xl font-semibold text-slate-100">
              {setupStep === "biometric-offer"
                ? "Activer la biométrie ?"
                : requiresSetup
                  ? setupStep === "enter"
                    ? "Première installation : choisissez votre code PIN"
                    : "Confirmez votre code PIN"
                  : "Accès sécurisé requis"}
            </h1>
            <p className="text-xs text-slate-400 max-w-xs mx-auto leading-relaxed">
              {setupStep === "biometric-offer"
                ? "Votre code PIN est enregistré. Choisissez si vous souhaitez également déverrouiller la console par biométrie ou Passkey."
                : requiresSetup
                  ? setupStep === "enter"
                    ? "Choisissez librement un code PIN personnel (4 à 8 chiffres) pour sécuriser cette installation."
                    : "Ressaisissez le même code PIN pour valider son enregistrement sécurisé."
                  : "Sélectionnez votre mode d'authentification (Code PIN ou Biométrie / Passkey)."}
            </p>
            {requiresSetup && (
              <div className="pt-1 flex items-center justify-center gap-2 text-[11px] font-mono text-cyan-300">
                <span className={setupStep === "enter" ? "font-semibold text-cyan-300" : "text-slate-400"}>
                  1. Choisir PIN
                </span>
                <span className="text-slate-600">·</span>
                <span className={setupStep === "confirm" ? "font-semibold text-cyan-300" : "text-slate-400"}>
                  2. Confirmer
                </span>
                <span className="text-slate-600">·</span>
                <span className={setupStep === "biometric-offer" ? "font-semibold text-emerald-300" : "text-slate-400"}>
                  3. Biométrie
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Auth Method Choice Tabs (PIN vs Biometrics) during normal unlock */}
        {!requiresSetup && setupStep !== "biometric-offer" && (
          <div
            role="tablist"
            aria-label="Méthode d'authentification"
            className="grid grid-cols-2 gap-1.5 p-1 rounded-xl bg-[#080D1A] border border-slate-800"
          >
            <button
              type="button"
              role="tab"
              aria-selected={authMethod === "pin"}
              onClick={() => handleSelectMethod("pin")}
              className={`inline-flex items-center justify-center gap-2 h-10 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                authMethod === "pin"
                  ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Code PIN</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={authMethod === "biometric"}
              onClick={() => handleSelectMethod("biometric")}
              className={`inline-flex items-center justify-center gap-2 h-10 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                authMethod === "biometric"
                  ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Fingerprint className="w-3.5 h-3.5" />
              <span>Biométrie</span>
            </button>
          </div>
        )}

        {/* Error / Cooldown */}
        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 text-center">
            {error}
          </div>
        )}

        {cooldownSec > 0 && (
          <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200 text-center font-mono tabular-nums">
            Déverrouillage disponible dans {cooldownSec}s
          </div>
        )}

        {/* Post-PIN Biometric Offer Step */}
        {setupStep === "biometric-offer" && pendingSession ? (
          <div className="space-y-4">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Code PIN configuré avec succès.</span>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-slate-300">
                Type de biométrie souhaité :
              </div>
              <div className="grid grid-cols-1 gap-2">
                <button
                  type="button"
                  onClick={() => setEnrollMode("platform")}
                  className={`flex items-start gap-2.5 p-3 rounded-xl border text-left transition-colors cursor-pointer ${
                    enrollMode === "platform"
                      ? "bg-emerald-500/15 border-emerald-500/40 text-slate-100"
                      : "bg-[#080D1A] border-slate-800 text-slate-300 hover:border-slate-700"
                  }`}
                >
                  <Smartphone className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <div className="text-xs">
                    <div className="font-semibold">Biométrie de cet appareil</div>
                    <div className="text-[11px] text-slate-400">
                      Empreinte digitale, Touch ID, Face ID ou Windows Hello
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setEnrollMode("any")}
                  className={`flex items-start gap-2.5 p-3 rounded-xl border text-left transition-colors cursor-pointer ${
                    enrollMode === "any"
                      ? "bg-emerald-500/15 border-emerald-500/40 text-slate-100"
                      : "bg-[#080D1A] border-slate-800 text-slate-300 hover:border-slate-700"
                  }`}
                >
                  <Usb className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <div className="text-xs">
                    <div className="font-semibold">Passkey / Clé matérielle (USB · NFC · QR)</div>
                    <div className="text-[11px] text-slate-400">
                      Passkey synchronisé ou clé de sécurité FIDO2 externe
                    </div>
                  </div>
                </button>
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-[11px] text-slate-400">Nom de cet appareil</label>
              <input
                type="text"
                value={enrollLabel}
                onChange={(e) => setEnrollLabel(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            {enrollMode === "platform" && !platformBioSupported && biometricHint && (
              <div className="text-[11px] text-amber-300/90 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                {biometricHint}
              </div>
            )}

            <div className="space-y-2 pt-1">
              <button
                type="button"
                disabled={enrollingBio}
                onClick={handleEnrollDuringSetup}
                className="w-full inline-flex items-center justify-center gap-2 h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-xs font-semibold text-slate-950 transition-colors cursor-pointer"
              >
                <Fingerprint className="w-4 h-4" />
                <span>{enrollingBio ? "Enrôlement en cours…" : "Activer la biométrie et accéder"}</span>
              </button>

              <button
                type="button"
                disabled={enrollingBio}
                onClick={handleSkipBiometricSetup}
                className="w-full inline-flex items-center justify-center gap-1.5 h-10 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-300 border border-slate-700 transition-colors cursor-pointer"
              >
                <span>Continuer avec le code PIN uniquement</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        ) : authMethod === "biometric" && !requiresSetup ? (
          /* Dedicated Biometric Unlock View */
          <div className="space-y-4">
            <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-5 flex flex-col items-center text-center space-y-3">
              <div className="w-14 h-14 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center">
                <Fingerprint className="w-7 h-7 text-emerald-400" />
              </div>

              {hasBiometrics && webauthnSupported ? (
                <>
                  <div className="space-y-1">
                    <div className="text-sm font-semibold text-slate-100">
                      Déverrouillage biométrique prêt
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Touchez le capteur (Touch ID, Face ID, Windows Hello, empreinte Android) ou validez votre Passkey.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={submitting || cooldownSec > 0}
                    onClick={handleBiometricUnlock}
                    className="w-full inline-flex items-center justify-center gap-2 h-11 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-xs font-semibold text-slate-950 transition-colors cursor-pointer"
                  >
                    <Fingerprint className="w-4 h-4" />
                    <span>{submitting ? "Vérification…" : "S'authentifier par biométrie"}</span>
                  </button>
                </>
              ) : (
                <>
                  <div className="space-y-1">
                    <div className="text-sm font-semibold text-slate-200">
                      {!hasBiometrics
                        ? "Biométrie non encore enrôlée"
                        : "Biométrie indisponible ici"}
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      {!hasBiometrics
                        ? "Déverrouillez d'abord avec votre code PIN puis activez la biométrie ou un Passkey dans le menu Sécurité."
                        : biometricHint || "Ce navigateur ne permet pas WebAuthn dans ce contexte."}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleSelectMethod("pin")}
                    className="w-full inline-flex items-center justify-center gap-2 h-10 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-xs font-semibold text-cyan-300 transition-colors cursor-pointer"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    <span>Utiliser le code PIN</span>
                  </button>
                </>
              )}
            </div>

            {!platformBioSupported && hasBiometrics && webauthnSupported && biometricHint && (
              <div className="flex items-start gap-2 text-[11px] text-slate-400 leading-relaxed px-1">
                <ShieldCheck className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                <span>{biometricHint}</span>
              </div>
            )}
          </div>
        ) : (
          /* PIN Entry & Keypad */
          <>
            <div className="flex flex-col items-center space-y-2">
              <div
                className="flex items-center justify-center gap-2.5 h-10 px-4 rounded-xl bg-[#080D1A] border border-slate-800"
                aria-label={`${activeValue.length} chiffres saisis`}
              >
                {Array.from({ length: maxDots }).map((_, idx) => {
                  const filled = idx < activeValue.length;
                  const isMinSlot = idx < 4;
                  return (
                    <span
                      key={idx}
                      className={`w-2.5 h-2.5 rounded-full transition-transform ${
                        filled
                          ? "bg-cyan-400 scale-110"
                          : isMinSlot
                            ? "bg-slate-700"
                            : "bg-slate-800/70"
                      }`}
                    />
                  );
                })}
              </div>
              <span className="text-[11px] font-mono tabular-nums text-slate-400">
                {activeValue.length} / 8 chiffres (minimum 4)
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              {["1", "2", "3", "4", "5", "6", "7", "8", "9"].map((digit) => (
                <button
                  key={digit}
                  type="button"
                  disabled={submitting || cooldownSec > 0}
                  onClick={() => appendDigit(digit)}
                  className="h-12 rounded-xl bg-[#080D1A] hover:bg-slate-800 active:bg-slate-700 border border-slate-800 text-base font-mono font-semibold text-slate-100 transition-colors disabled:opacity-40 cursor-pointer"
                >
                  {digit}
                </button>
              ))}

              <button
                type="button"
                disabled={submitting}
                onClick={handleBackspace}
                aria-label="Effacer"
                className="h-12 rounded-xl bg-[#080D1A] hover:bg-slate-800 border border-slate-800 text-slate-300 flex items-center justify-center transition-colors cursor-pointer"
              >
                <Delete className="w-5 h-5" />
              </button>

              <button
                type="button"
                disabled={submitting || cooldownSec > 0}
                onClick={() => appendDigit("0")}
                className="h-12 rounded-xl bg-[#080D1A] hover:bg-slate-800 active:bg-slate-700 border border-slate-800 text-base font-mono font-semibold text-slate-100 transition-colors disabled:opacity-40 cursor-pointer"
              >
                0
              </button>

              <button
                type="button"
                disabled={submitting || cooldownSec > 0 || activeValue.length < 4}
                onClick={handlePinSubmit}
                className="h-12 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-xs font-semibold text-slate-950 transition-colors cursor-pointer"
              >
                {submitting ? "..." : requiresSetup && setupStep === "enter" ? "Suivant" : "Valider"}
              </button>
            </div>

            {requiresSetup && setupStep === "confirm" && (
              <button
                type="button"
                disabled={submitting}
                onClick={() => {
                  setError(null);
                  setConfirmPin("");
                  setSetupStep("enter");
                }}
                className="w-full h-9 rounded-lg bg-slate-800/80 hover:bg-slate-800 text-xs font-medium text-slate-300 border border-slate-700 transition-colors cursor-pointer"
              >
                Modifier le code PIN choisi
              </button>
            )}
          </>
        )}

        {envManaged && (
          <div className="text-[11px] text-slate-500 text-center pt-1">
            Code PIN administré via les secrets serveur (APP_ACCESS_PIN).
          </div>
        )}
      </div>

      {/* Multi-platform install hub available straight from the LockScreen */}
      <PWAInstallButton variant="lockscreen" />
    </div>
  );
}

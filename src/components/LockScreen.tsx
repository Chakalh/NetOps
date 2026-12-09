import { useEffect, useState } from "react";
import { Delete, Fingerprint, KeyRound, Lock, Network, ShieldCheck } from "lucide-react";
import {
  authenticateWithBiometrics,
  checkPlatformBiometricAvailability,
  mapWebAuthnError,
} from "../utils/webauthn";

interface LockScreenProps {
  requiresSetup: boolean;
  hasBiometrics: boolean;
  envManaged: boolean;
  onUnlocked: (token: string, expiresAt: number) => void;
}

export function LockScreen({
  requiresSetup,
  hasBiometrics,
  envManaged,
  onUnlocked,
}: LockScreenProps) {
  const [pin, setPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [setupStep, setSetupStep] = useState<"enter" | "confirm">("enter");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [biometricSupported, setBiometricSupported] = useState(false);
  const [biometricHint, setBiometricHint] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    checkPlatformBiometricAvailability().then((res) => {
      if (!active) return;
      setBiometricSupported(res.supported);
      if (!res.supported && res.reason) {
        setBiometricHint(res.reason);
      }
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = setInterval(() => {
      setCooldownSec((s) => (s > 1 ? s - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownSec]);

  const activeValue = requiresSetup && setupStep === "confirm" ? confirmPin : pin;

  const appendDigit = (digit: string) => {
    if (submitting || cooldownSec > 0) return;
    setError(null);
    if (requiresSetup && setupStep === "confirm") {
      if (confirmPin.length < 8) setConfirmPin((p) => p + digit);
    } else {
      if (pin.length < 8) setPin((p) => p + digit);
    }
  };

  const handleBackspace = () => {
    if (submitting) return;
    setError(null);
    if (requiresSetup && setupStep === "confirm") {
      setConfirmPin((p) => p.slice(0, -1));
    } else {
      setPin((p) => p.slice(0, -1));
    }
  };

  const handlePinSubmit = async () => {
    if (submitting || cooldownSec > 0) return;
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
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ pin }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || "Erreur lors de l'enregistrement du PIN.");
        }
        onUnlocked(data.token, data.expiresAt);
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
        headers: { "Content-Type": "application/json" },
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

  // Support physical keyboard input on desktop
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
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
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#0F172A] p-6 sm:p-8 space-y-6">
        {/* Header */}
        <div className="flex flex-col items-center text-center space-y-3">
          <div className="w-12 h-12 rounded-xl bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center">
            {requiresSetup ? (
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
              {requiresSetup
                ? setupStep === "enter"
                  ? "Définir votre code PIN d'accès"
                  : "Confirmer votre code PIN"
                : "Accès sécurisé requis"}
            </h1>
            <p className="text-xs text-slate-400 max-w-xs mx-auto leading-relaxed">
              {requiresSetup
                ? setupStep === "enter"
                  ? "Choisissez un code PIN de 4 à 8 chiffres pour protéger vos plans d'adressage, configurations et audits."
                  : "Ressaisissez le même code PIN pour valider son enregistrement sécurisé."
                : "Saisissez votre code PIN (4 à 8 chiffres) ou utilisez la biométrie enregistrée pour déverrouiller la console."}
            </p>
          </div>
        </div>

        {/* Masked PIN Dots Indicator */}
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

        {/* Numeric Keypad */}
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

        {/* Biometric Unlock Action */}
        {!requiresSetup && (
          <div className="pt-3 border-t border-slate-800 space-y-2.5">
            {hasBiometrics && biometricSupported ? (
              <button
                type="button"
                disabled={submitting || cooldownSec > 0}
                onClick={handleBiometricUnlock}
                className="w-full inline-flex items-center justify-center gap-2.5 h-11 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-xs font-semibold text-emerald-300 transition-colors cursor-pointer"
              >
                <Fingerprint className="w-4 h-4" />
                <span>Déverrouiller par biométrie (Touch ID / Face ID / Windows Hello)</span>
              </button>
            ) : (
              <div className="flex items-start gap-2 text-[11px] text-slate-400 leading-relaxed">
                <ShieldCheck className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                <span>
                  {!hasBiometrics
                    ? "Biométrie non encore enrôlée : déverrouillez avec votre PIN puis activez la biométrie dans Sécurité."
                    : biometricHint || "Biométrie plateforme indisponible sur cet environnement."}
                </span>
              </div>
            )}

            {envManaged && (
              <div className="text-[11px] text-slate-500 text-center">
                Code PIN administré via les secrets serveur (APP_ACCESS_PIN).
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

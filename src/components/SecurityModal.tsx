import { useEffect, useState } from "react";
import {
  Fingerprint,
  KeyRound,
  Lock,
  Plus,
  Shield,
  Smartphone,
  Trash2,
  Usb,
  X,
} from "lucide-react";
import {
  BiometricCredentialSummary,
  checkPlatformBiometricAvailability,
  deleteBiometricCredential,
  mapWebAuthnError,
  registerBiometricDevice,
  WebAuthnAttachmentMode,
} from "../utils/webauthn";
import {
  AuthBackendMode,
  changeInstallationPin,
  resetInstallationAuth,
} from "../utils/authClient";
import type { PreferredAuthMethod } from "./LockScreen";

interface SecurityModalProps {
  open: boolean;
  onClose: () => void;
  authToken: string;
  authMode: AuthBackendMode;
  envManaged: boolean;
  credentials: BiometricCredentialSummary[];
  onCredentialsChange: (next: BiometricCredentialSummary[]) => void;
  preferredAuthMethod: PreferredAuthMethod;
  onPreferredAuthMethodChange: (method: PreferredAuthMethod) => void;
  autoLockMinutes: number;
  onAutoLockMinutesChange: (mins: number) => void;
  onLockNow: () => void;
  onResetUnlock: () => void;
  onTokenRefreshed?: (token: string) => void;
}

export function SecurityModal({
  open,
  onClose,
  authToken,
  authMode,
  envManaged,
  credentials,
  onCredentialsChange,
  preferredAuthMethod,
  onPreferredAuthMethodChange,
  autoLockMinutes,
  onAutoLockMinutesChange,
  onLockNow,
  onResetUnlock,
  onTokenRefreshed,
}: SecurityModalProps) {
  const [platformBioSupported, setPlatformBioSupported] = useState(false);
  const [webauthnSupported, setWebauthnSupported] = useState(false);
  const [biometricReason, setBiometricReason] = useState<string | null>(null);
  const [enrollAttachment, setEnrollAttachment] = useState<WebAuthnAttachmentMode>("platform");
  const [deviceLabel, setDeviceLabel] = useState("Poste TSSR (Biométrie)");
  const [enrolling, setEnrolling] = useState(false);
  const [bioMsg, setBioMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  // Change PIN form
  const [currentPin, setCurrentPin] = useState("");
  const [newPin, setNewPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [changingPin, setChangingPin] = useState(false);
  const [pinMsg, setPinMsg] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    if (!open) return;
    let active = true;
    checkPlatformBiometricAvailability().then((res) => {
      if (!active) return;
      setPlatformBioSupported(res.platformSupported);
      setWebauthnSupported(res.webauthnSupported);
      setBiometricReason(res.reason || null);
      if (!res.platformSupported && res.webauthnSupported) {
        setEnrollAttachment("any");
      }
    });
    return () => {
      active = false;
    };
  }, [open]);

  if (!open) return null;

  const handleEnrollBiometric = async () => {
    setBioMsg(null);
    setEnrolling(true);
    try {
      const updated = await registerBiometricDevice(
        authToken,
        deviceLabel,
        enrollAttachment,
        authMode
      );
      onCredentialsChange(updated);
      setBioMsg({
        type: "ok",
        text:
          enrollAttachment === "platform"
            ? "Biométrie appareil enregistrée. Vous pouvez désormais déverrouiller la console par biométrie."
            : "Passkey / clé de sécurité enregistrée avec succès.",
      });
    } catch (err) {
      setBioMsg({ type: "err", text: mapWebAuthnError(err) });
    } finally {
      setEnrolling(false);
    }
  };

  const handleDeleteCredential = async (id: string) => {
    setBioMsg(null);
    try {
      const nextCreds = await deleteBiometricCredential(id, authToken, authMode);
      onCredentialsChange(nextCreds);
      if (nextCreds.length === 0 && preferredAuthMethod === "biometric") {
        onPreferredAuthMethodChange("pin");
      }
    } catch (err) {
      setBioMsg({
        type: "err",
        text: err instanceof Error ? err.message : "Impossible de supprimer cet appareil.",
      });
    }
  };

  const handleChangePin = async () => {
    setPinMsg(null);
    if (!/^\d{4,8}$/.test(newPin)) {
      setPinMsg({ type: "err", text: "Le nouveau code PIN doit contenir entre 4 et 8 chiffres." });
      return;
    }
    if (newPin !== confirmPin) {
      setPinMsg({ type: "err", text: "La confirmation ne correspond pas au nouveau code PIN." });
      return;
    }

    setChangingPin(true);
    try {
      const res = await changeInstallationPin(currentPin, newPin, authToken, authMode);
      if (res.token) {
        onTokenRefreshed?.(res.token);
      }
      setCurrentPin("");
      setNewPin("");
      setConfirmPin("");
      setPinMsg({ type: "ok", text: "Code PIN mis à jour avec succès." });
    } catch (err) {
      setPinMsg({
        type: "err",
        text: err instanceof Error ? err.message : "Erreur lors de la modification.",
      });
    } finally {
      setChangingPin(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-800 bg-[#0F172A] shadow-2xl">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-800 bg-[#131C31] flex items-center justify-between sticky top-0 z-10">
          <div className="flex items-center gap-2.5">
            <Shield className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Sécurité d'accès (PIN & Biométrie)
              </h2>
              <p className="text-xs text-slate-400">
                Choix de la méthode d'authentification et protection de session
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 space-y-6">
          {/* Preferred Auth Method Selector */}
          <section className="space-y-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Méthode d'authentification par défaut au déverrouillage
              </h3>
              <p className="text-xs text-slate-400">
                Choisissez l'écran présenté en premier lors du déverrouillage (le code PIN reste toujours disponible en secours).
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <button
                type="button"
                onClick={() => onPreferredAuthMethodChange("pin")}
                className={`flex items-center gap-3 p-3.5 rounded-xl border text-left transition-colors cursor-pointer ${
                  preferredAuthMethod === "pin"
                    ? "bg-cyan-500/15 border-cyan-500/40 text-slate-100"
                    : "bg-[#080D1A] border-slate-800 text-slate-300 hover:border-slate-700"
                }`}
              >
                <KeyRound className="w-4 h-4 text-cyan-400 shrink-0" />
                <div>
                  <div className="text-xs font-semibold">Code PIN (4–8 chiffres)</div>
                  <div className="text-[11px] text-slate-400">Saisie pavé numérique</div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => onPreferredAuthMethodChange("biometric")}
                className={`flex items-center gap-3 p-3.5 rounded-xl border text-left transition-colors cursor-pointer ${
                  preferredAuthMethod === "biometric"
                    ? "bg-emerald-500/15 border-emerald-500/40 text-slate-100"
                    : "bg-[#080D1A] border-slate-800 text-slate-300 hover:border-slate-700"
                }`}
              >
                <Fingerprint className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <div className="text-xs font-semibold">Biométrie / Passkey en priorité</div>
                  <div className="text-[11px] text-slate-400">
                    {credentials.length > 0
                      ? "Touch ID, Face ID, Windows Hello ou Passkey"
                      : "Enrôlez un appareil ci-dessous pour l'utiliser"}
                  </div>
                </div>
              </button>
            </div>
          </section>

          {/* Biometrics Enrollment Section */}
          <section className="pt-5 border-t border-slate-800 space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Fingerprint className="w-4 h-4 text-emerald-400" />
                <span>Appareils biométriques & Passkeys (WebAuthn)</span>
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-400">
                {credentials.length} appareil(s)
              </span>
            </div>

            {webauthnSupported ? (
              <div className="space-y-3 p-3.5 rounded-xl bg-[#080D1A] border border-slate-800">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setEnrollAttachment("platform")}
                    className={`flex items-start gap-2.5 p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                      enrollAttachment === "platform"
                        ? "bg-emerald-500/15 border-emerald-500/40 text-slate-100"
                        : "bg-[#0F172A] border-slate-800 text-slate-300"
                    }`}
                  >
                    <Smartphone className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                    <div className="text-xs">
                      <div className="font-semibold">Biométrie appareil</div>
                      <div className="text-[11px] text-slate-400">
                        Touch ID / Face ID / Windows Hello / Android
                      </div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setEnrollAttachment("any")}
                    className={`flex items-start gap-2.5 p-2.5 rounded-lg border text-left transition-colors cursor-pointer ${
                      enrollAttachment === "any"
                        ? "bg-emerald-500/15 border-emerald-500/40 text-slate-100"
                        : "bg-[#0F172A] border-slate-800 text-slate-300"
                    }`}
                  >
                    <Usb className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                    <div className="text-xs">
                      <div className="font-semibold">Passkey / Clé matérielle</div>
                      <div className="text-[11px] text-slate-400">
                        Clé USB/NFC FIDO2 ou Passkey QR multi-appareils
                      </div>
                    </div>
                  </button>
                </div>

                {enrollAttachment === "platform" && !platformBioSupported && biometricReason && (
                  <div className="text-[11px] text-amber-300/90 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                    {biometricReason}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2.5">
                  <input
                    type="text"
                    value={deviceLabel}
                    onChange={(e) => setDeviceLabel(e.target.value)}
                    placeholder="Nom de cet appareil"
                    className="flex-1 min-w-[180px] px-3 py-2 rounded-lg bg-[#0F172A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    type="button"
                    disabled={enrolling}
                    onClick={handleEnrollBiometric}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/35 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>
                      {enrolling
                        ? "Enrôlement…"
                        : enrollAttachment === "platform"
                          ? "Enrôler biométrie appareil"
                          : "Enrôler Passkey / Clé"}
                    </span>
                  </button>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 text-xs text-slate-400">
                {biometricReason ||
                  "WebAuthn n'est pas disponible dans ce contexte. Le code PIN reste actif."}
              </div>
            )}

            {bioMsg && (
              <div
                className={`rounded-lg px-3.5 py-2.5 text-xs border ${
                  bioMsg.type === "ok"
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                }`}
              >
                {bioMsg.text}
              </div>
            )}

            {credentials.length > 0 && (
              <div className="rounded-xl border border-slate-800 bg-[#080D1A] divide-y divide-slate-800">
                {credentials.map((cred) => (
                  <div
                    key={cred.id}
                    className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                  >
                    <div>
                      <div className="font-medium text-slate-200">{cred.label}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {cred.attachment === "any" ? "Passkey / Clé matérielle" : "Biométrie appareil"} · Ajouté le{" "}
                        {new Date(cred.createdAt).toLocaleDateString("fr-FR")}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeleteCredential(cred.id)}
                      aria-label={`Révoquer ${cred.label}`}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Auto-Lock Timer */}
          <section className="pt-5 border-t border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Verrouillage automatique d'inactivité
                </h3>
                <p className="text-xs text-slate-400">
                  Verrouille automatiquement l'application après une période sans interaction.
                </p>
              </div>
              <select
                value={autoLockMinutes}
                onChange={(e) => onAutoLockMinutesChange(Number(e.target.value))}
                className="px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              >
                <option value={3}>3 minutes</option>
                <option value={5}>5 minutes</option>
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes</option>
                <option value={0}>Désactivé</option>
              </select>
            </div>
          </section>

          {/* Change PIN */}
          <section className="pt-5 border-t border-slate-800 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              <span>Modifier le code PIN</span>
            </div>

            {envManaged ? (
              <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 text-xs text-slate-400">
                Le code PIN est actuellement géré par la variable serveur{" "}
                <span className="font-mono text-slate-300">APP_ACCESS_PIN</span>. Modifiez-la dans le panneau Secrets pour changer le code.
              </div>
            ) : (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <input
                    type="password"
                    inputMode="numeric"
                    autoComplete="current-password"
                    maxLength={8}
                    placeholder="PIN actuel"
                    value={currentPin}
                    onChange={(e) => setCurrentPin(e.target.value.replace(/\D/g, ""))}
                    className="px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                  <input
                    type="password"
                    inputMode="numeric"
                    autoComplete="new-password"
                    maxLength={8}
                    placeholder="Nouveau PIN (4-8 chiffres)"
                    value={newPin}
                    onChange={(e) => setNewPin(e.target.value.replace(/\D/g, ""))}
                    className="px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                  <input
                    type="password"
                    inputMode="numeric"
                    autoComplete="new-password"
                    maxLength={8}
                    placeholder="Confirmer nouveau PIN"
                    value={confirmPin}
                    onChange={(e) => setConfirmPin(e.target.value.replace(/\D/g, ""))}
                    className="px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                {pinMsg && (
                  <div
                    className={`rounded-lg px-3.5 py-2 text-xs border ${
                      pinMsg.type === "ok"
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                        : "border-rose-500/40 bg-rose-500/10 text-rose-300"
                    }`}
                  >
                    {pinMsg.text}
                  </div>
                )}

                <button
                  type="button"
                  disabled={changingPin || !currentPin || newPin.length < 4}
                  onClick={handleChangePin}
                  className="px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 transition-colors cursor-pointer"
                >
                  {changingPin ? "Enregistrement…" : "Mettre à jour le code PIN"}
                </button>
              </div>
            )}
          </section>

          {/* Reset & Immediate Lock Actions */}
          <div className="pt-4 border-t border-slate-800 space-y-3">
            {!envManaged && (
              <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="text-xs text-slate-300">
                  <div className="font-semibold text-slate-200">
                    Réinitialiser la configuration de déverrouillage
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Efface le PIN et les accès biométriques de cette installation pour reconfigurer à neuf.
                  </div>
                </div>
                {confirmReset ? (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={resetting}
                      onClick={async () => {
                        setResetting(true);
                        try {
                          await resetInstallationAuth(authToken, authMode);
                          setConfirmReset(false);
                          onClose();
                          onResetUnlock();
                        } finally {
                          setResetting(false);
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-500 hover:bg-rose-400 text-slate-950 cursor-pointer"
                    >
                      {resetting ? "Réinitialisation…" : "Confirmer"}
                    </button>
                    <button
                      type="button"
                      disabled={resetting}
                      onClick={() => setConfirmReset(false)}
                      className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
                    >
                      Annuler
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmReset(true)}
                    className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 cursor-pointer"
                  >
                    Réinitialiser PIN & Biométrie
                  </button>
                )}
              </div>
            )}

            <div className="flex items-center justify-between">
              <span className="text-xs text-slate-400">
                Besoin de quitter le poste immédiatement ?
              </span>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onLockNow();
                }}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/35 cursor-pointer"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Verrouiller maintenant</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

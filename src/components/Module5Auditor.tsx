import { ChangeEvent, DragEvent, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileCode2,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { AuditReport, AuditSeverity } from "../types/netops";
import { AUDITOR_EXAMPLES } from "../data/auditExamples";
import { computeLineDiff, filterDiffRowsWithContext } from "../utils/diff";
import { maskSensitiveData } from "../utils/secretMasker";
import { runLocalStaticAudit } from "../utils/localStaticAudit";
import { triggerFileDownload } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

type DiffViewMode = "split" | "unified" | "corrected";

const MAX_AUDIT_FILE_BYTES = 512 * 1024;
const MAX_LOCAL_AUDIT_CHARS = 250_000;

interface Module5AuditorProps {
  authToken?: string;
  onAuthExpired?: () => void;
  onReportChange?: (report: AuditReport | null) => void;
  externalConfigSeed?: { id: number; text: string } | null;
}

export function Module5Auditor({
  onReportChange,
  externalConfigSeed,
}: Module5AuditorProps) {
  const [rawConfig, setRawConfig] = useState<string>("");
  const [selectedExampleId, setSelectedExampleId] = useState<string>("");
  const [equipmentType, setEquipmentType] = useState<string>("Auto-détection");
  const [auditStandard, setAuditStandard] = useState<string>("Bonnes pratiques ANSSI");
  const [maskSecrets, setMaskSecrets] = useState<boolean>(true);
  const [maskPublicIps, setMaskPublicIps] = useState<boolean>(true);
  const [isDragging, setIsDragging] = useState<boolean>(false);

  const [apiError, setApiError] = useState<string | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [auditedSourceText, setAuditedSourceText] = useState<string>("");

  const [severityFilter, setSeverityFilter] = useState<"Toutes" | AuditSeverity>("Toutes");
  const [copiedPatchId, setCopiedPatchId] = useState<string | null>(null);

  // Diff viewer controls
  const [diffViewMode, setDiffViewMode] = useState<DiffViewMode>("split");
  const [onlyChangedContext, setOnlyChangedContext] = useState<boolean>(false);
  const [copiedCorrected, setCopiedCorrected] = useState<boolean>(false);
  const [copiedDiffPatch, setCopiedDiffPatch] = useState<boolean>(false);

  const maskPreview = useMemo(() => {
    if (!maskSecrets || !rawConfig) return { maskedText: rawConfig, maskedCount: 0 };
    return maskSensitiveData(rawConfig, maskPublicIps);
  }, [rawConfig, maskSecrets, maskPublicIps]);

  const effectivePayload = maskSecrets ? maskPreview.maskedText : rawConfig;

  useEffect(() => {
    if (externalConfigSeed?.text) {
      setRawConfig(externalConfigSeed.text);
      setEquipmentType("Auto-détection");
      setApiError(null);
    }
  }, [externalConfigSeed]);

  const handleFileRead = async (file: File) => {
    if (file.size > MAX_AUDIT_FILE_BYTES) {
      setApiError("Fichier trop volumineux (limite d'import : 512 Ko maximum).");
      return;
    }
    const content = await file.text();
    if (content.length > MAX_LOCAL_AUDIT_CHARS) {
      setApiError("Contenu trop volumineux pour l'analyse locale (limite : 250 000 caractères).");
      return;
    }
    setRawConfig(content);
    setApiError(null);
  };

  const onFileInput = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) await handleFileRead(file);
    e.target.value = "";
  };

  const onDropFile = async (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) await handleFileRead(file);
  };

  const runOfflineStaticAudit = () => {
    const payloadConfig = effectivePayload;
    if (!payloadConfig.trim()) {
      setApiError("Veuillez coller ou importer une configuration avant de lancer l'audit.");
      return;
    }
    if (payloadConfig.length > MAX_LOCAL_AUDIT_CHARS) {
      setApiError("Configuration trop volumineuse pour l'analyse locale (limite : 250 000 caractères).");
      return;
    }
    setApiError(null);
    const localReport = runLocalStaticAudit(payloadConfig, equipmentType, auditStandard);
    setAuditedSourceText(payloadConfig);
    setReport(localReport);
    onReportChange?.(localReport);
  };

  const diffResult = useMemo(() => {
    if (!report) return null;
    return computeLineDiff(auditedSourceText, report.correctedConfig);
  }, [report, auditedSourceText]);

  const displayedSplitRows = useMemo(() => {
    if (!diffResult) return [];
    if (!onlyChangedContext) return diffResult.rows;
    return filterDiffRowsWithContext(diffResult.rows, 2);
  }, [diffResult, onlyChangedContext]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    if (severityFilter === "Toutes") return report.findings;
    return report.findings.filter((f) => f.severity === severityFilter);
  }, [report, severityFilter]);

  const copyText = async (text: string, onDone: () => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onDone();
    } catch {
      // ignore
    }
  };

  const severityStyles: Record<AuditSeverity, string> = {
    Critique: "text-rose-400 border-rose-500/40 bg-rose-500/10",
    Élevé: "text-amber-300 border-amber-500/40 bg-amber-500/10",
    Moyen: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10",
    Info: "text-slate-300 border-slate-700 bg-slate-800/60",
  };

  return (
    <div className="space-y-6">
      {/* Security Warning Banner */}
      <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 flex items-start gap-3 text-xs text-amber-200">
        <Lock className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
        <div>
          <span className="font-semibold">Hygiène de confidentialité terrain :</span>{" "}
          N'exportez ou ne partagez jamais de secrets de production non masqués (mots de passe réels, clés PSK IPsec, tokens ou IP publiques sensibles). L'option de masquage local ci-dessous anonymise automatiquement ces jetons dans le rapport et le diff généré.
        </div>
      </div>

      {/* Input & Parameters */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <FileCode2 className="w-4 h-4 text-cyan-400" />
              <span>Configuration source à auditer</span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={selectedExampleId}
                onChange={(e) => {
                  const chosen = AUDITOR_EXAMPLES.find((ex) => ex.id === e.target.value);
                  setSelectedExampleId(e.target.value);
                  if (chosen) {
                    setRawConfig(chosen.config);
                    setEquipmentType(chosen.equipmentType);
                    setApiError(null);
                  }
                }}
                aria-label="Charger un exemple de configuration"
                className="max-w-[300px] px-2.5 py-1.5 rounded-lg text-xs font-medium bg-amber-500/15 text-amber-200 border border-amber-500/35 focus:outline-none focus:border-amber-400 cursor-pointer"
              >
                <option value="" className="bg-[#0F172A] text-slate-300">
                  Charger un exemple ({AUDITOR_EXAMPLES.length} modèles)…
                </option>
                {AUDITOR_EXAMPLES.map((ex) => (
                  <option
                    key={ex.id}
                    value={ex.id}
                    className="bg-[#0F172A] text-slate-100"
                  >
                    [{ex.statusLabel}] {ex.label}
                  </option>
                ))}
              </select>

              <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer">
                <Upload className="w-3.5 h-3.5 text-cyan-400" />
                <span>Importer fichier</span>
                <input
                  type="file"
                  accept=".txt,.cfg,.conf,.log,.ps1,.sh"
                  onChange={onFileInput}
                  className="hidden"
                />
              </label>
            </div>
          </div>

          {selectedExampleId && (() => {
            const ex = AUDITOR_EXAMPLES.find((item) => item.id === selectedExampleId);
            if (!ex) return null;
            return (
              <div className="px-4 py-2 border-b border-slate-800 bg-[#0B1222] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <span className="text-slate-300">
                  <span
                    className={
                      ex.statusLabel === "Référence ANSSI"
                        ? "text-emerald-400 font-semibold"
                        : "text-amber-300 font-semibold"
                    }
                  >
                    {ex.statusLabel}
                  </span>
                  <span className="mx-1.5 text-slate-600" aria-hidden="true">·</span>
                  {ex.summary}
                </span>
              </div>
            );
          })()}

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={onDropFile}
            className={`relative transition-colors ${
              isDragging ? "ring-2 ring-cyan-500 bg-cyan-500/5" : ""
            }`}
          >
            <textarea
              value={rawConfig}
              onChange={(e) => setRawConfig(e.target.value)}
              rows={14}
              placeholder="Glissez-déposez un fichier (.txt, .cfg, .conf, .log, .ps1, .sh) ou collez votre running-config / script ici..."
              className="w-full p-4 bg-[#080D1A] text-slate-100 font-mono text-xs leading-6 focus:outline-none resize-y"
            />
          </div>

          <div className="px-4 py-2 border-t border-slate-800 bg-[#0B1222] flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
            <span className="text-slate-400">
              Périmètre : audit statique local réseau, pare-feu &amp; scripts système
            </span>
            <span className="text-slate-300">
              {effectivePayload.trim().length.toLocaleString("fr-FR")} caractères
            </span>
          </div>
        </div>

        {/* Audit Controls */}
        <div className="xl:col-span-4 rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100">Paramètres de l'audit local</h3>

          <div className="space-y-3">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">
                Type d'équipement / OS
              </label>
              <select
                value={equipmentType}
                onChange={(e) => setEquipmentType(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              >
                <option value="Auto-détection">Auto-détection</option>
                <option value="Cisco IOS">Cisco IOS</option>
                <option value="HPE ArubaOS-CX">HPE ArubaOS-CX</option>
                <option value="MikroTik RouterOS">MikroTik RouterOS</option>
                <option value="FortiGate FortiOS">FortiGate FortiOS</option>
                <option value="pfSense / OPNsense">pfSense / OPNsense</option>
                <option value="Windows Server PowerShell">Windows Server PowerShell</option>
                <option value="Linux Bash / SSH / Netplan">Linux Bash / SSH / Netplan</option>
              </select>
            </div>

            <div>
              <label className="block text-[11px] text-slate-400 mb-1">
                Référentiel / Niveau d'exigence
              </label>
              <select
                value={auditStandard}
                onChange={(e) => setAuditStandard(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              >
                <option value="Bonnes pratiques ANSSI">Bonnes pratiques ANSSI</option>
                <option value="Durcissement terrain">Durcissement terrain</option>
                <option value="Dépannage syntaxique">Dépannage syntaxique</option>
              </select>
            </div>

            <div className="pt-2 border-t border-slate-800 space-y-2.5 text-xs">
              <label className="flex items-start gap-2 text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={maskSecrets}
                  onChange={(e) => setMaskSecrets(e.target.checked)}
                  className="mt-0.5"
                />
                <span>
                  Masquer automatiquement les mots de passe, clés PSK et communautés SNMP dans l'audit
                </span>
              </label>

              {maskSecrets && (
                <label className="flex items-start gap-2 text-slate-400 cursor-pointer pl-5">
                  <input
                    type="checkbox"
                    checked={maskPublicIps}
                    onChange={(e) => setMaskPublicIps(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>Masquer aussi les IPv4 publiques (conserve RFC1918 privées)</span>
                </label>
              )}

              {maskSecrets && rawConfig.trim().length > 0 && (
                <div className="text-[11px] font-mono text-emerald-400">
                  {maskPreview.maskedCount} donnée(s) sensible(s) masquée(s) localement
                </div>
              )}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#080D1A] px-3 py-2.5 text-[11px] text-slate-300">
            Exécution 100 % locale (ANSSI / CIS) : aucune donnée transmise vers un service externe, fonctionne hors-ligne et sans quota.
          </div>

          <button
            type="button"
            onClick={runOfflineStaticAudit}
            disabled={!rawConfig.trim()}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>Audit statique local (ANSSI/CIS)</span>
          </button>

          {apiError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{apiError}</span>
            </div>
          )}
        </div>
      </div>

      {/* Structured Report & Diff */}
      {report && diffResult && (
        <div className="space-y-6">
          {/* Score & Summary */}
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 flex flex-col md:flex-row md:items-center justify-between gap-6">
            <div className="space-y-1.5 flex-1">
              <div className="flex items-center gap-2.5 text-xs text-slate-400">
                <span className="font-mono text-cyan-300">{report.detectedPlatform}</span>
                <span aria-hidden="true">·</span>
                <span>{auditStandard}</span>
                <span aria-hidden="true">·</span>
                <span>{report.findings.length} constat(s)</span>
              </div>
              <h3 className="text-base font-semibold text-slate-100">
                Synthèse de l'audit de configuration
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed">{report.summary}</p>
            </div>

            <div className="shrink-0 flex items-center gap-4 px-5 py-3 rounded-xl bg-[#080D1A] border border-slate-800">
              <div>
                <div className="text-[11px] text-slate-400">Score conformité</div>
                <div
                  className={`text-3xl font-display font-bold tabular-nums ${
                    report.score >= 80
                      ? "text-emerald-400"
                      : report.score >= 50
                        ? "text-amber-300"
                        : "text-rose-400"
                  }`}
                >
                  {report.score}
                  <span className="text-sm text-slate-500 font-normal">/100</span>
                </div>
              </div>
            </div>
          </div>

          {/* Findings List */}
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-slate-100">
                Failles & anomalies détectées
              </h3>
              <div className="flex flex-wrap items-center gap-1.5">
                {(["Toutes", "Critique", "Élevé", "Moyen", "Info"] as const).map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`px-3 py-1 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                      severityFilter === sev
                        ? "bg-cyan-500 text-slate-950"
                        : "bg-slate-800 text-slate-300 hover:text-white"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="divide-y divide-slate-800/80">
              {filteredFindings.length === 0 ? (
                <div className="p-6 text-center text-xs text-slate-400">
                  Aucun constat pour ce niveau de sévérité.
                </div>
              ) : (
                filteredFindings.map((finding) => (
                  <div key={finding.id} className="p-5 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <ShieldAlert className="w-4 h-4 text-slate-400" />
                        <span className="text-sm font-semibold text-slate-100">
                          {finding.title}
                        </span>
                      </div>
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono text-slate-400">{finding.lineHint}</span>
                        <span
                          className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${
                            severityStyles[finding.severity] || severityStyles.Info
                          }`}
                        >
                          {finding.severity}
                        </span>
                      </div>
                    </div>

                    <p className="text-xs text-slate-300 leading-relaxed">{finding.risk}</p>

                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                      <div className="rounded-lg bg-[#080D1A] border border-rose-500/25 p-3">
                        <div className="text-[11px] text-rose-300 font-medium mb-1">
                          Extrait concerné
                        </div>
                        <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap break-all">
                          {finding.snippet}
                        </pre>
                      </div>

                      <div className="rounded-lg bg-[#080D1A] border border-emerald-500/25 p-3">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[11px] text-emerald-300 font-medium">
                            Correctif CLI / Script
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              copyText(finding.patch, () => {
                                setCopiedPatchId(finding.id);
                                setTimeout(() => setCopiedPatchId(null), 1500);
                              })
                            }
                            className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer"
                          >
                            {copiedPatchId === finding.id ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                <span>Copié</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3" />
                                <span>Copier le patch</span>
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="text-xs font-mono text-emerald-200 whitespace-pre-wrap break-all">
                          {finding.patch}
                        </pre>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* DIFF VIEWER (SPLIT / UNIFIED / CORRECTED) */}
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-0.5">
                <h3 className="text-sm font-semibold text-slate-100">
                  Comparaison Configuration Origine vs Corrigée
                </h3>
                <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
                  <span className="text-emerald-400">+{diffResult.stats.added} ajoutées</span>
                  <span className="text-amber-300">~{diffResult.stats.modified} modifiées</span>
                  <span className="text-rose-400">-{diffResult.stats.removed} supprimées</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 p-1 rounded-lg bg-[#080D1A] border border-slate-800">
                  <button
                    type="button"
                    onClick={() => setDiffViewMode("split")}
                    className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer ${
                      diffViewMode === "split"
                        ? "bg-cyan-500 text-slate-950"
                        : "text-slate-300 hover:text-white"
                    }`}
                  >
                    Côte-à-Côte
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffViewMode("unified")}
                    className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer ${
                      diffViewMode === "unified"
                        ? "bg-cyan-500 text-slate-950"
                        : "text-slate-300 hover:text-white"
                    }`}
                  >
                    Diff Unifié
                  </button>
                  <button
                    type="button"
                    onClick={() => setDiffViewMode("corrected")}
                    className={`px-2.5 py-1 rounded text-xs font-medium cursor-pointer ${
                      diffViewMode === "corrected"
                        ? "bg-cyan-500 text-slate-950"
                        : "text-slate-300 hover:text-white"
                    }`}
                  >
                    Corrigée seule
                  </button>
                </div>

                {diffViewMode === "split" && (
                  <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={onlyChangedContext}
                      onChange={(e) => setOnlyChangedContext(e.target.checked)}
                    />
                    <span>Uniquement modifiées / proches</span>
                  </label>
                )}

                <button
                  type="button"
                  onClick={() =>
                    copyText(report.correctedConfig, () => {
                      setCopiedCorrected(true);
                      setTimeout(() => setCopiedCorrected(false), 1800);
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  {copiedCorrected ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                  )}
                  <span>Copier la config corrigée</span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    copyText(diffResult.unifiedPatch, () => {
                      setCopiedDiffPatch(true);
                      setTimeout(() => setCopiedDiffPatch(false), 1800);
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  {copiedDiffPatch ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 text-amber-300" />
                  )}
                  <span>Copier patch diff</span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerFileDownload(report.correctedConfig, "config_corrigee_netops.cfg")
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Télécharger</span>
                </button>
              </div>
            </div>

            {/* Split Diff Mode */}
            {diffViewMode === "split" && (
              <div className="max-h-[540px] overflow-auto bg-[#080D1A] font-mono text-xs tabular-nums">
                <div className="grid grid-cols-2 border-b border-slate-800 bg-[#0B1222] text-slate-400 text-[11px] sticky top-0 z-10">
                  <div className="px-4 py-2 border-r border-slate-800">
                    Configuration d'origine (avant)
                  </div>
                  <div className="px-4 py-2">Configuration durcie / corrigée (après)</div>
                </div>

                {displayedSplitRows.map((row, idx) => {
                  if ("hiddenCount" in row) {
                    return (
                      <div
                        key={`ell-${idx}`}
                        className="px-4 py-1.5 text-center text-[11px] text-slate-500 bg-slate-900/40 border-y border-slate-800/60"
                      >
                        ⋯ {row.hiddenCount} ligne(s) inchangée(s) masquée(s) ⋯
                      </div>
                    );
                  }

                  const leftClass =
                    row.type === "removed"
                      ? "bg-rose-500/15 text-rose-200"
                      : row.type === "modified"
                        ? "bg-amber-500/15 text-amber-200"
                        : "text-slate-300";

                  const rightClass =
                    row.type === "added"
                      ? "bg-emerald-500/15 text-emerald-200"
                      : row.type === "modified"
                        ? "bg-amber-500/15 text-amber-200"
                        : "text-slate-300";

                  return (
                    <div
                      key={idx}
                      className="grid grid-cols-2 border-b border-slate-900/70 leading-6"
                    >
                      <div
                        className={`flex items-start border-r border-slate-800/80 px-2 ${leftClass}`}
                      >
                        <span className="w-9 shrink-0 text-right pr-2 text-slate-600 select-none">
                          {row.leftLineNumber ?? ""}
                        </span>
                        <span className="w-4 shrink-0 select-none font-bold">
                          {row.type === "removed" ? "-" : row.type === "modified" ? "~" : " "}
                        </span>
                        <span className="whitespace-pre-wrap break-all">{row.leftText || " "}</span>
                      </div>

                      <div className={`flex items-start px-2 ${rightClass}`}>
                        <span className="w-9 shrink-0 text-right pr-2 text-slate-600 select-none">
                          {row.rightLineNumber ?? ""}
                        </span>
                        <span className="w-4 shrink-0 select-none font-bold">
                          {row.type === "added" ? "+" : row.type === "modified" ? "~" : " "}
                        </span>
                        <span className="whitespace-pre-wrap break-all">{row.rightText || " "}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Unified Diff Mode */}
            {diffViewMode === "unified" && (
              <div className="max-h-[540px] overflow-auto bg-[#080D1A] p-3 font-mono text-xs leading-6 tabular-nums">
                {diffResult.unifiedPatch.split("\n").map((line, idx) => {
                  const style = line.startsWith("+")
                    ? "bg-emerald-500/15 text-emerald-200"
                    : line.startsWith("-")
                      ? "bg-rose-500/15 text-rose-200"
                      : "text-slate-300";
                  return (
                    <div key={idx} className={`px-2 whitespace-pre-wrap break-all ${style}`}>
                      {line || " "}
                    </div>
                  );
                })}
              </div>
            )}

            {/* Corrected Only Mode */}
            {diffViewMode === "corrected" && (
              <div className="max-h-[540px] overflow-auto bg-[#080D1A] p-3 font-mono text-xs leading-6 tabular-nums">
                {report.correctedConfig.split("\n").map((line, idx) => (
                  <div key={idx} className="flex items-start hover:bg-slate-900/50">
                    <span className="w-10 shrink-0 text-right pr-3 text-slate-600 select-none">
                      {idx + 1}
                    </span>
                    <span className="text-emerald-100 whitespace-pre-wrap break-all">
                      {line || " "}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      <LearningSection moduleId="auditor" />
    </div>
  );
}

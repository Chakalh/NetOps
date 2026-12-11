import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  HelpCircle,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { ModuleId, NetOpsScenario } from "../types/netops";
import { HealthCheckItem } from "../utils/scenarioValidator";

interface ScenarioLabPanelProps {
  activeScenario: NetOpsScenario | null;
  checks: HealthCheckItem[];
  onNavigateModule: (mod: ModuleId) => void;
  onApplyAutoFix: () => void;
  onSendFaultyConfigToAuditor?: (configText: string) => void;
}

export function ScenarioLabPanel({
  activeScenario,
  checks,
  onNavigateModule,
  onApplyAutoFix,
  onSendFaultyConfigToAuditor,
}: ScenarioLabPanelProps) {
  const [expanded, setExpanded] = useState(true);
  const [showHint, setShowHint] = useState(false);

  const failingChecks = checks.filter((c) => !c.ok);
  const allFixed = failingChecks.length === 0;

  // Show only when an erroneous scenario was loaded OR when current config has active anomalies
  if (!activeScenario?.isFaulty && allFixed) {
    return null;
  }

  return (
    <div
      className={`rounded-xl border overflow-hidden transition-colors ${
        allFixed
          ? "border-emerald-500/40 bg-emerald-500/10"
          : "border-amber-500/40 bg-[#0F172A]"
      }`}
    >
      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-[#131C31]">
        <div className="flex items-center gap-2.5 min-w-0">
          {allFixed ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          )}
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-100 truncate">
              {allFixed
                ? `Atelier Dépannage validé — Toutes les anomalies sont corrigées (${checks.length}/${checks.length})`
                : activeScenario?.isFaulty
                  ? `Atelier de Dépannage actif · ${failingChecks.length} anomalie(s) à corriger`
                  : `Vérification en direct · ${failingChecks.length} incohérence(s) détectée(s)`}
            </div>
            {activeScenario?.faultSummary && !allFixed && (
              <p className="text-[11px] text-slate-400 truncate">
                {activeScenario.faultSummary}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {!allFixed && activeScenario?.faultHint && (
            <button
              type="button"
              onClick={() => setShowHint((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <HelpCircle className="w-3.5 h-3.5 text-cyan-400" />
              <span>{showHint ? "Masquer l'indice" : "Indice"}</span>
            </button>
          )}

          {!allFixed && activeScenario?.faultyAuditConfig && onSendFaultyConfigToAuditor && (
            <button
              type="button"
              onClick={() => onSendFaultyConfigToAuditor(activeScenario.faultyAuditConfig!)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-amber-300" />
              <span>Auditer extrait (Module 5)</span>
            </button>
          )}

          {!allFixed && (
            <button
              type="button"
              onClick={onApplyAutoFix}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/35 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Appliquer le correctif</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs text-slate-300 hover:text-white hover:bg-slate-800 cursor-pointer"
            aria-label={expanded ? "Réduire" : "Développer"}
          >
            {expanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {expanded && !allFixed && (
        <div className="p-4 space-y-3">
          {showHint && activeScenario?.faultHint && (
            <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2.5 text-xs text-cyan-200">
              <span className="font-semibold">Piste TSSR : </span>
              {activeScenario.faultHint}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {failingChecks.map((item) => {
              const targetMod: ModuleId =
                item.module === "Module 1 (VLSM)" ? "vlsm" : "generator";
              return (
                <div
                  key={item.id}
                  className="rounded-lg border border-amber-500/30 bg-[#080D1A] p-3 flex flex-col justify-between gap-2"
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-mono text-amber-300">{item.module}</span>
                      <span className="font-medium text-rose-300">À corriger</span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100">{item.title}</div>
                    <p className="text-[11px] text-slate-300 leading-relaxed">{item.detail}</p>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {item.fixActionHint}
                    </p>
                  </div>
                  <div>
                    <button
                      type="button"
                      onClick={() => onNavigateModule(targetMod)}
                      className="text-[11px] font-semibold text-cyan-300 hover:text-cyan-200 underline underline-offset-2 cursor-pointer"
                    >
                      Corriger dans {item.module}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

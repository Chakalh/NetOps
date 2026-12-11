import { useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, Search, Sparkles, X } from "lucide-react";
import { NetOpsScenario, ScenarioCategory } from "../types/netops";

interface ScenarioBrowserModalProps {
  open: boolean;
  onClose: () => void;
  scenarios: NetOpsScenario[];
  activeScenarioId: string | null;
  onSelectScenario: (scenario: NetOpsScenario) => void;
}

type HealthFilter = "all" | "healthy" | "faulty";

const CATEGORIES: Array<"Toutes" | ScenarioCategory> = [
  "Toutes",
  "Dépannage & Pannes TSSR",
  "Entreprise & PME",
  "Campus & Éducation",
  "Santé & Critique",
  "Industrie & IoT",
  "Datacenter & Cloud",
  "Collectivité & Commerce",
];

export function ScenarioBrowserModal({
  open,
  onClose,
  scenarios,
  activeScenarioId,
  onSelectScenario,
}: ScenarioBrowserModalProps) {
  const [search, setSearch] = useState("");
  const [healthFilter, setHealthFilter] = useState<HealthFilter>("all");
  const [categoryFilter, setCategoryFilter] = useState<"Toutes" | ScenarioCategory>("Toutes");

  const healthyCount = useMemo(
    () => scenarios.filter((s) => !s.isFaulty).length,
    [scenarios]
  );
  const faultyCount = useMemo(
    () => scenarios.filter((s) => s.isFaulty).length,
    [scenarios]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scenarios.filter((sc) => {
      if (healthFilter === "healthy" && sc.isFaulty) return false;
      if (healthFilter === "faulty" && !sc.isFaulty) return false;
      if (categoryFilter !== "Toutes" && sc.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        sc.title.toLowerCase().includes(q) ||
        sc.tag.toLowerCase().includes(q) ||
        sc.category.toLowerCase().includes(q) ||
        sc.description.toLowerCase().includes(q) ||
        sc.baseCidr.toLowerCase().includes(q)
      );
    });
  }, [scenarios, search, healthFilter, categoryFilter]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-800 bg-[#0F172A] shadow-2xl overflow-hidden">
        {/* Sticky Header */}
        <div className="px-6 py-4 border-b border-slate-800 bg-[#131C31] flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <Sparkles className="w-5 h-5 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-slate-100 truncate">
                Bibliothèque de {scenarios.length} Scénarios TSSR
              </h2>
              <p className="text-xs text-slate-400 truncate">
                {healthyCount} architectures de référence · {faultyCount} cas avec pannes à diagnostiquer et corriger
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer"
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 cursor-pointer shrink-0"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Search & Filters */}
        <div className="px-5 py-3.5 border-b border-slate-800 bg-[#0B1222] space-y-3 shrink-0">
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative flex-1 min-w-[220px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Rechercher par ville, secteur, vendeur (Cisco, FortiGate, IPsec, VLSM…)"
                className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as "Toutes" | ScenarioCategory)}
              className="px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
            >
              {CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-[#080D1A] border border-slate-800">
              <button
                type="button"
                onClick={() => setHealthFilter("all")}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  healthFilter === "all"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                Tous ({scenarios.length})
              </button>
              <button
                type="button"
                onClick={() => setHealthFilter("healthy")}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  healthFilter === "healthy"
                    ? "bg-emerald-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                Sains ({healthyCount})
              </button>
              <button
                type="button"
                onClick={() => setHealthFilter("faulty")}
                className={`px-3 py-1 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  healthFilter === "faulty"
                    ? "bg-amber-400 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                Erronés à corriger ({faultyCount})
              </button>
            </div>

            <span className="text-xs font-mono tabular-nums text-slate-400">
              {filtered.length} résultat(s)
            </span>
          </div>
        </div>

        {/* Scenario List */}
        <div className="flex-1 overflow-y-auto p-5 space-y-2.5">
          {filtered.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-[#080D1A] p-8 text-center text-xs text-slate-400">
              Aucun scénario ne correspond à votre recherche.
            </div>
          ) : (
            filtered.map((sc, idx) => {
              const isSelected = activeScenarioId === sc.id;
              return (
                <div
                  key={sc.id}
                  className={`rounded-xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4 transition-colors ${
                    isSelected
                      ? "border-cyan-500/50 bg-cyan-500/10"
                      : sc.isFaulty
                        ? "border-amber-500/30 bg-[#080D1A] hover:border-amber-500/50"
                        : "border-slate-800 bg-[#080D1A] hover:border-slate-700"
                  }`}
                >
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono tabular-nums text-[11px] text-slate-500">
                        #{String(idx + 1).padStart(3, "0")}
                      </span>
                      <span className="text-sm font-semibold text-slate-100">{sc.title}</span>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      {sc.isFaulty ? (
                        <span className="inline-flex items-center gap-1 font-medium text-amber-300">
                          <AlertTriangle className="w-3 h-3" />
                          <span>Anomalie à corriger</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-400">
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Référence saine</span>
                        </span>
                      )}
                      <span aria-hidden="true">·</span>
                      <span className="text-cyan-300 font-mono">{sc.tag}</span>
                      <span aria-hidden="true">·</span>
                      <span>{sc.category}</span>
                      <span aria-hidden="true">·</span>
                      <span>{sc.difficulty}</span>
                    </div>

                    <p className="text-xs text-slate-400 leading-relaxed">{sc.description}</p>

                    <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-500 tabular-nums">
                      <span>Bloc : {sc.baseCidr}</span>
                      <span aria-hidden="true">·</span>
                      <span>{sc.subnets.length} VLANs</span>
                      <span aria-hidden="true">·</span>
                      <span>{sc.tcpTargets.length} cibles TCP</span>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => onSelectScenario(sc)}
                    className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      sc.isFaulty
                        ? "bg-amber-400 hover:bg-amber-300 text-slate-950"
                        : "bg-emerald-500 hover:bg-emerald-400 text-slate-950"
                    }`}
                  >
                    {sc.isFaulty ? "Charger & Corriger" : "Charger"}
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

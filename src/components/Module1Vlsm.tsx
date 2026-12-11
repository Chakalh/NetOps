import { AlertTriangle, ArrowRight, Download, Plus, Trash2 } from "lucide-react";
import { VlsmSubnetRequest, VlsmSummary } from "../types/netops";
import { exportVlsmToCsv } from "../utils/vlsm";
import { triggerFileDownload } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

interface Module1VlsmProps {
  baseCidr: string;
  onBaseCidrChange: (val: string) => void;
  requests: VlsmSubnetRequest[];
  onRequestsChange: (next: VlsmSubnetRequest[]) => void;
  summary: VlsmSummary;
  onSyncToGenerator: () => void;
}

const SEGMENT_COLORS = [
  "bg-cyan-500",
  "bg-emerald-500",
  "bg-sky-500",
  "bg-teal-400",
  "bg-indigo-500",
  "bg-amber-500",
  "bg-blue-500",
  "bg-emerald-400",
];

export function Module1Vlsm({
  baseCidr,
  onBaseCidrChange,
  requests,
  onRequestsChange,
  summary,
  onSyncToGenerator,
}: Module1VlsmProps) {
  const addSubnet = () => {
    const maxVlan = requests.reduce((acc, r) => Math.max(acc, r.vlanId), 0);
    const nextVlan = Math.min(4094, maxVlan + 10);
    onRequestsChange([
      ...requests,
      {
        id: `vlan-${Date.now()}`,
        name: `Service ${requests.length + 1}`,
        vlanId: nextVlan,
        requiredHosts: 30,
        gatewayPosition: "first",
      },
    ]);
  };

  const updateSubnet = (id: string, patch: Partial<VlsmSubnetRequest>) => {
    onRequestsChange(requests.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const removeSubnet = (id: string) => {
    if (requests.length <= 1) return;
    onRequestsChange(requests.filter((r) => r.id !== id));
  };

  const handleExportCsv = () => {
    const csv = exportVlsmToCsv(summary);
    triggerFileDownload(csv, `plan_adressage_vlsm_${summary.baseNetwork.replace(/\./g, "-")}.csv`, "text/csv;charset=utf-8");
  };

  return (
    <div className="space-y-6">
      {/* Base Block & Actions */}
      <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-1.5 flex-1 min-w-[240px] max-w-md">
            <label
              htmlFor="base-cidr-input"
              className="block text-xs font-medium text-slate-300"
            >
              Réseau IPv4 parent (notation CIDR)
            </label>
            <input
              id="base-cidr-input"
              type="text"
              value={baseCidr}
              onChange={(e) => onBaseCidrChange(e.target.value)}
              placeholder="ex: 10.20.0.0/16 ou 192.168.0.0/16"
              className="w-full px-3.5 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-slate-100 font-mono text-sm focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={addSubnet}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-4 h-4 text-cyan-400" />
              <span>Ajouter un sous-réseau</span>
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={!summary.validBase || summary.subnets.length === 0}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-100 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4 text-emerald-400" />
              <span>Exporter CSV</span>
            </button>

            <button
              type="button"
              onClick={onSyncToGenerator}
              disabled={!summary.validBase || summary.subnets.length === 0}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>Alimenter Générateur & Topologie</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>

        {!summary.validBase && summary.baseError && (
          <div className="mt-4 flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 text-xs text-rose-300">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{summary.baseError}</span>
          </div>
        )}

        {summary.validBase && summary.hasOverflow && (
          <div className="mt-4 flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-300">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              Dépassement d'espace : les besoins en hôtes dépassent la capacité du bloc parent{" "}
              <span className="font-mono">{summary.baseNetwork}/{summary.basePrefix}</span>. Élargissez le préfixe parent.
            </span>
          </div>
        )}

        {/* Visual Allocation Bar */}
        {summary.validBase && (
          <div className="mt-6 pt-5 border-t border-slate-800/80">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5 text-xs">
              <span className="font-medium text-slate-200">
                Occupation du bloc parent{" "}
                <span className="font-mono text-cyan-300">
                  {summary.baseNetwork}/{summary.basePrefix}
                </span>
              </span>
              <div className="flex items-center gap-3 text-slate-400 font-mono tabular-nums">
                <span>
                  Allouées : {summary.totalAllocatedAddresses.toLocaleString("fr-FR")} IP ({summary.usedPct}%)
                </span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-400">
                  Libres : {summary.remainingAddresses.toLocaleString("fr-FR")} IP
                </span>
              </div>
            </div>

            <div className="h-5 w-full rounded-lg bg-[#080D1A] border border-slate-800 overflow-hidden flex">
              {summary.subnets
                .filter((s) => !s.overflow)
                .map((sub, idx) => {
                  const pct = (sub.allocatedSize / summary.totalParentAddresses) * 100;
                  const color = SEGMENT_COLORS[idx % SEGMENT_COLORS.length];
                  return (
                    <div
                      key={sub.id}
                      style={{ width: `${Math.max(pct, 0.8)}%` }}
                      title={`VLAN ${sub.vlanId} (${sub.name}) : ${sub.networkAddress}/${sub.prefix} — ${sub.allocatedSize} IP`}
                      className={`${color} h-full border-r border-[#080D1A] transition-opacity hover:opacity-90`}
                    />
                  );
                })}
            </div>

            <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-xs text-slate-400">
              {summary.subnets.map((sub, idx) => {
                const color = sub.overflow
                  ? "bg-rose-500"
                  : SEGMENT_COLORS[idx % SEGMENT_COLORS.length];
                return (
                  <div key={sub.id} className="inline-flex items-center gap-1.5">
                    <span className={`w-2.5 h-2.5 rounded-sm ${color}`} />
                    <span className="text-slate-300">VLAN {sub.vlanId}</span>
                    <span className="text-slate-500 font-mono">
                      /{sub.prefix} ({sub.allocatedSize})
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Dynamic Input List */}
      <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Besoins par service (triés automatiquement par taille décroissante lors du calcul)
          </h3>
          <span className="text-xs text-slate-400 font-mono tabular-nums">
            {requests.length} sous-réseaux
          </span>
        </div>

        <div className="divide-y divide-slate-800/70">
          {requests.map((req) => (
            <div
              key={req.id}
              className="grid grid-cols-1 md:grid-cols-12 gap-3 px-5 py-3 items-center hover:bg-slate-900/40 transition-colors"
            >
              <div className="md:col-span-4">
                <label className="block text-[11px] text-slate-400 mb-1">Nom du service</label>
                <input
                  type="text"
                  value={req.name}
                  onChange={(e) => updateSubnet(req.id, { name: e.target.value })}
                  className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">ID VLAN</label>
                <input
                  type="number"
                  min={1}
                  max={4094}
                  value={req.vlanId}
                  onChange={(e) => updateSubnet(req.id, { vlanId: Math.max(1, Number(e.target.value) || 1) })}
                  className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="md:col-span-3">
                <label className="block text-[11px] text-slate-400 mb-1">Hôtes requis</label>
                <input
                  type="number"
                  min={1}
                  max={16777214}
                  value={req.requiredHosts}
                  onChange={(e) =>
                    updateSubnet(req.id, { requiredHosts: Math.max(1, Number(e.target.value) || 1) })
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block text-[11px] text-slate-400 mb-1">Passerelle</label>
                <select
                  value={req.gatewayPosition}
                  onChange={(e) =>
                    updateSubnet(req.id, {
                      gatewayPosition: e.target.value === "last" ? "last" : "first",
                    })
                  }
                  className="w-full px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="first">Première IP</option>
                  <option value="last">Dernière IP</option>
                </select>
              </div>

              <div className="md:col-span-1 flex justify-end pt-4 md:pt-4">
                <button
                  type="button"
                  onClick={() => removeSubnet(req.id)}
                  disabled={requests.length <= 1}
                  aria-label={`Supprimer ${req.name}`}
                  className="p-2 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 disabled:opacity-30 transition-colors cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Calculated VLSM Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">
            Plan d'adressage VLSM calculé
          </h3>
          <span className="text-xs text-slate-400">
            Tri décroissant · Alignement binaire exact
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#0B1222] text-slate-400">
                <th className="py-2.5 px-4 font-medium">VLAN</th>
                <th className="py-2.5 px-4 font-medium">Service</th>
                <th className="py-2.5 px-4 font-medium text-right">Requis / Dispo</th>
                <th className="py-2.5 px-4 font-medium text-right">Usage</th>
                <th className="py-2.5 px-4 font-medium">Réseau / CIDR</th>
                <th className="py-2.5 px-4 font-medium">Masque décimal</th>
                <th className="py-2.5 px-4 font-medium">Plage utilisable</th>
                <th className="py-2.5 px-4 font-medium">Broadcast</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
              {summary.subnets.map((sub) => (
                <tr
                  key={sub.id}
                  className={`hover:bg-slate-900/50 transition-colors ${
                    sub.overflow ? "bg-rose-500/10" : ""
                  }`}
                >
                  <td className="py-2.5 px-4 text-cyan-300 font-semibold">{sub.vlanId}</td>
                  <td className="py-2.5 px-4 font-sans text-slate-200 font-medium">
                    {sub.name}
                    {sub.overflow && (
                      <span className="ml-2 text-rose-400 text-[11px]">(Hors bloc)</span>
                    )}
                  </td>
                  <td className="py-2.5 px-4 text-right text-slate-300">
                    {sub.requiredHosts} / {sub.usableHosts}
                  </td>
                  <td className="py-2.5 px-4 text-right">
                    <span
                      className={
                        sub.utilizationPct > 85
                          ? "text-amber-300"
                          : "text-emerald-400"
                      }
                    >
                      {sub.utilizationPct}%
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-slate-100 font-semibold">
                    {sub.networkAddress}/{sub.prefix}
                  </td>
                  <td className="py-2.5 px-4 text-slate-400">{sub.subnetMask}</td>
                  <td className="py-2.5 px-4 text-slate-300">
                    {sub.firstUsableIp} – {sub.lastUsableIp}
                  </td>
                  <td className="py-2.5 px-4 text-slate-400">{sub.broadcastAddress}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <LearningSection moduleId="vlsm" />
    </div>
  );
}

import { AlertTriangle, ArrowRight, Download, Plus, RotateCcw, Trash2 } from "lucide-react";
import { VlsmSubnetRequest, VlsmSummary } from "../types/netops";
import {
  exportVlsmToCsv,
  parseCidr,
  prefixToMask,
  requiredPrefixForHosts,
  usableHostsForPrefix,
} from "../utils/vlsm";
import { triggerFileDownload } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

interface Module1VlsmProps {
  baseCidr: string;
  onBaseCidrChange: (val: string) => void;
  requests: VlsmSubnetRequest[];
  onRequestsChange: (next: VlsmSubnetRequest[]) => void;
  summary: VlsmSummary;
  onSyncToGenerator: () => void;
  ipv6Enabled?: boolean;
  onIpv6EnabledChange?: (enabled: boolean) => void;
  baseIpv6Cidr?: string;
  onBaseIpv6CidrChange?: (val: string) => void;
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

const MASK_PREFIX_OPTIONS = Array.from({ length: 23 }, (_, idx) => 8 + idx); // /8 .. /30

export function Module1Vlsm({
  baseCidr,
  onBaseCidrChange,
  requests,
  onRequestsChange,
  summary,
  onSyncToGenerator,
  ipv6Enabled = false,
  onIpv6EnabledChange,
  baseIpv6Cidr = "fd10:20::/48",
  onBaseIpv6CidrChange,
}: Module1VlsmProps) {
  const parsedBase = parseCidr(baseCidr);
  const hasAnyCustomMask = requests.some(
    (r) => typeof r.customPrefix === "number" && r.customPrefix >= 8 && r.customPrefix <= 30
  );

  const handleParentPrefixChange = (nextPrefix: number) => {
    const ipPart = baseCidr.split("/")[0]?.trim() || summary.baseNetwork || "10.20.0.0";
    onBaseCidrChange(`${ipPart}/${nextPrefix}`);
  };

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
        customPrefix: null,
        gatewayPosition: "first",
      },
    ]);
  };

  const updateSubnet = (id: string, patch: Partial<VlsmSubnetRequest>) => {
    onRequestsChange(requests.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const resetAllCustomMasks = () => {
    onRequestsChange(requests.map((r) => ({ ...r, customPrefix: null })));
  };

  const removeSubnet = (id: string) => {
    if (requests.length <= 1) return;
    onRequestsChange(requests.filter((r) => r.id !== id));
  };

  const handleExportCsv = () => {
    const csv = exportVlsmToCsv(summary);
    triggerFileDownload(
      csv,
      `plan_adressage_vlsm_${summary.baseNetwork.replace(/\./g, "-")}.csv`,
      "text/csv;charset=utf-8"
    );
  };

  return (
    <div className="space-y-6">
      {/* Base Block & Actions */}
      <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="flex flex-wrap items-end gap-3 flex-1 min-w-[260px]">
            <div className="space-y-1.5 flex-1 min-w-[200px] max-w-xs">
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

            <div className="space-y-1.5 min-w-[180px]">
              <label
                htmlFor="base-mask-select"
                className="block text-xs font-medium text-slate-300"
              >
                Masque parent
              </label>
              <select
                id="base-mask-select"
                value={parsedBase ? parsedBase.prefix : summary.basePrefix}
                onChange={(e) => handleParentPrefixChange(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-slate-100 font-mono text-xs h-[38px] focus:outline-none focus:border-cyan-500 cursor-pointer"
              >
                {MASK_PREFIX_OPTIONS.map((p) => (
                  <option key={p} value={p} className="bg-[#0F172A] text-slate-100">
                    /{p} · {prefixToMask(p)}
                  </option>
                ))}
              </select>
            </div>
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

        {/* Optional IPv6 Dual-Stack Bar */}
        {onIpv6EnabledChange && (
          <div className="mt-4 pt-4 border-t border-slate-800/80 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  role="switch"
                  aria-checked={ipv6Enabled}
                  onClick={() => onIpv6EnabledChange(!ipv6Enabled)}
                  className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                    ipv6Enabled
                      ? "bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border-cyan-500/40"
                      : "bg-slate-800/80 hover:bg-slate-800 text-slate-300 border-slate-700"
                  }`}
                >
                  <span>IPv6 Dual-Stack :</span>
                  <span className="font-mono">{ipv6Enabled ? "ON" : "OFF"}</span>
                </button>
                <span className="text-xs text-slate-400">
                  {ipv6Enabled
                    ? "Attribution automatique d'un préfixe /64 et d'une passerelle IPv6 par VLAN"
                    : "Mode IPv4 uniquement (activez pour planifier aussi IPv6 /64)"}
                </span>
              </div>

              {ipv6Enabled && onBaseIpv6CidrChange && (
                <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                  <span className="text-slate-400 mr-1">Modèles :</span>
                  {["fd10:20::/48", "2001:db8:20::/48", "fd10:20::/56"].map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => onBaseIpv6CidrChange(preset)}
                      className={`px-2 py-1 rounded border font-mono transition-colors cursor-pointer ${
                        baseIpv6Cidr.trim() === preset
                          ? "bg-cyan-500/20 text-cyan-200 border-cyan-500/40"
                          : "bg-[#080D1A] text-slate-300 border-slate-700 hover:border-slate-500"
                      }`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {ipv6Enabled && onBaseIpv6CidrChange && (
              <div className="flex flex-wrap items-end gap-3">
                <div className="space-y-1 flex-1 min-w-[240px] max-w-sm">
                  <label
                    htmlFor="base-ipv6-cidr-input"
                    className="block text-xs font-medium text-slate-300"
                  >
                    Préfixe IPv6 parent (CIDR /32 à /64)
                  </label>
                  <input
                    id="base-ipv6-cidr-input"
                    type="text"
                    value={baseIpv6Cidr}
                    onChange={(e) => onBaseIpv6CidrChange(e.target.value)}
                    placeholder="ex: fd10:20::/48 ou 2001:db8:20::/48"
                    className="w-full px-3.5 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-slate-100 font-mono text-sm focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>
            )}

            {ipv6Enabled && !summary.validBaseIpv6 && summary.baseIpv6Error && (
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 text-xs text-rose-300">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{summary.baseIpv6Error}</span>
              </div>
            )}

            {ipv6Enabled && summary.validBaseIpv6 && summary.hasIpv6Overflow && (
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-300">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>
                  Capacité IPv6 dépassée : le préfixe parent ne peut pas allouer un /64 distinct pour chaque VLAN. Utilisez un /48 ou /56.
                </span>
              </div>
            )}
          </div>
        )}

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
              Dépassement d'espace : les besoins en hôtes ou masques dépassent la capacité du bloc parent{" "}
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
        <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-slate-100">
            Besoins par service &amp; masques (triés automatiquement par taille décroissante lors du calcul)
          </h3>
          <div className="flex items-center gap-3">
            {hasAnyCustomMask && (
              <button
                type="button"
                onClick={resetAllCustomMasks}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Repasser tous en Auto</span>
              </button>
            )}
            <span className="text-xs text-slate-400 font-mono tabular-nums">
              {requests.length} sous-réseaux
            </span>
          </div>
        </div>

        <div className="divide-y divide-slate-800/70">
          {requests.map((req) => {
            const autoPrefix = requiredPrefixForHosts(Math.max(1, Number(req.requiredHosts) || 1));
            const hasCustom =
              typeof req.customPrefix === "number" &&
              req.customPrefix >= 8 &&
              req.customPrefix <= 30;
            const activePrefix = hasCustom ? req.customPrefix! : autoPrefix;
            const usableForActiveMask = usableHostsForPrefix(activePrefix);
            const maskTooSmall = hasCustom && req.requiredHosts > usableForActiveMask;

            return (
              <div
                key={req.id}
                className="px-5 py-3 space-y-2 hover:bg-slate-900/40 transition-colors"
              >
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-[minmax(0,2fr)_minmax(76px,0.8fr)_minmax(96px,1fr)_minmax(0,2.5fr)_minmax(115px,1.2fr)_auto] gap-3 items-center">
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Nom du service</label>
                    <input
                      type="text"
                      value={req.name}
                      onChange={(e) => updateSubnet(req.id, { name: e.target.value })}
                      className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">ID VLAN</label>
                    <input
                      type="number"
                      min={1}
                      max={4094}
                      value={req.vlanId}
                      onChange={(e) =>
                        updateSubnet(req.id, {
                          vlanId: Math.min(4094, Math.max(1, Number(e.target.value) || 1)),
                        })
                      }
                      className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Hôtes requis</label>
                    <input
                      type="number"
                      min={1}
                      max={16777214}
                      value={req.requiredHosts}
                      onChange={(e) =>
                        updateSubnet(req.id, {
                          requiredHosts: Math.max(1, Number(e.target.value) || 1),
                        })
                      }
                      className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-sm font-mono tabular-nums text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">
                      Masque du sous-réseau
                    </label>
                    <select
                      aria-label={`Masque du sous-réseau ${req.name}`}
                      value={hasCustom ? String(req.customPrefix) : "auto"}
                      onChange={(e) => {
                        const val = e.target.value;
                        updateSubnet(req.id, {
                          customPrefix: val === "auto" ? null : Number(val),
                        });
                      }}
                      className={`w-full px-2.5 py-1.5 rounded-lg bg-[#080D1A] border text-xs font-mono focus:outline-none cursor-pointer ${
                        maskTooSmall
                          ? "border-rose-500/60 text-rose-200 focus:border-rose-400"
                          : hasCustom
                            ? "border-cyan-500/60 text-cyan-200 focus:border-cyan-400"
                            : "border-slate-700 text-slate-200 focus:border-cyan-500"
                      }`}
                    >
                      <option value="auto" className="bg-[#0F172A] text-slate-100">
                        Auto (/{autoPrefix} · {prefixToMask(autoPrefix)})
                      </option>
                      {MASK_PREFIX_OPTIONS.map((p) => (
                        <option key={p} value={String(p)} className="bg-[#0F172A] text-slate-100">
                          /{p} · {prefixToMask(p)} ({usableHostsForPrefix(p).toLocaleString("fr-FR")} hôtes)
                        </option>
                      ))}
                    </select>
                  </div>

                  <div>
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

                  <div className="flex justify-end pt-4 sm:pt-4">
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

                {maskTooSmall && (
                  <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 rounded-lg bg-rose-500/10 border border-rose-500/30 text-[11px] text-rose-200">
                    <span>
                      Attention : le masque /{activePrefix} n&apos;offre que{" "}
                      <span className="font-mono">{usableForActiveMask.toLocaleString("fr-FR")}</span> hôtes utilisables pour{" "}
                      <span className="font-mono">{req.requiredHosts.toLocaleString("fr-FR")}</span> requis.
                    </span>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => updateSubnet(req.id, { requiredHosts: usableForActiveMask })}
                        className="px-2 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-100 border border-rose-500/40 font-medium cursor-pointer"
                      >
                        Adapter à {usableForActiveMask} hôtes
                      </button>
                      <button
                        type="button"
                        onClick={() => updateSubnet(req.id, { customPrefix: null })}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 font-medium cursor-pointer"
                      >
                        Repasser en Auto (/{autoPrefix})
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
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
                {summary.ipv6Enabled && (
                  <th className="py-2.5 px-4 font-medium">IPv6 (/64) &amp; Passerelle</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
              {summary.subnets.map((sub) => (
                <tr
                  key={sub.id}
                  className={`hover:bg-slate-900/50 transition-colors ${
                    sub.overflow || sub.insufficientMask || sub.ipv6Overflow ? "bg-rose-500/10" : ""
                  }`}
                >
                  <td className="py-2.5 px-4 text-cyan-300 font-semibold">{sub.vlanId}</td>
                  <td className="py-2.5 px-4 font-sans text-slate-200 font-medium">
                    {sub.name}
                    {sub.overflow && (
                      <span className="ml-2 text-rose-400 text-[11px]">(Hors bloc)</span>
                    )}
                    {!sub.overflow && sub.insufficientMask && (
                      <span className="ml-2 text-amber-300 text-[11px]">(Masque trop petit)</span>
                    )}
                  </td>
                  <td
                    className={`py-2.5 px-4 text-right ${
                      sub.insufficientMask ? "text-rose-300 font-semibold" : "text-slate-300"
                    }`}
                  >
                    {sub.requiredHosts} / {sub.usableHosts}
                  </td>
                  <td className="py-2.5 px-4 text-right">
                    <span
                      className={
                        sub.insufficientMask
                          ? "text-rose-400 font-semibold"
                          : sub.utilizationPct > 85
                            ? "text-amber-300"
                            : "text-emerald-400"
                      }
                    >
                      {sub.utilizationPct}%
                    </span>
                  </td>
                  <td className="py-2.5 px-4 text-slate-100 font-semibold">
                    {sub.networkAddress}/{sub.prefix}
                    {sub.isCustomMask && (
                      <span className="ml-1.5 font-sans text-[10px] text-cyan-300">
                        (Manuel)
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-4 text-slate-400">{sub.subnetMask}</td>
                  <td className="py-2.5 px-4 text-slate-300">
                    {sub.firstUsableIp} – {sub.lastUsableIp}
                  </td>
                  <td className="py-2.5 px-4 text-slate-400">{sub.broadcastAddress}</td>
                  {summary.ipv6Enabled && (
                    <td className="py-2.5 px-4 text-cyan-200">
                      {sub.ipv6Cidr ? (
                        <div className="space-y-0.5">
                          <div className="font-semibold">
                            {sub.ipv6Cidr}
                            {sub.ipv6Overflow && (
                              <span className="ml-1.5 font-sans text-[10px] text-rose-400">
                                (Hors bloc v6)
                              </span>
                            )}
                          </div>
                          {sub.ipv6Gateway && (
                            <div className="text-[11px] text-slate-400">GW {sub.ipv6Gateway}</div>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                  )}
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

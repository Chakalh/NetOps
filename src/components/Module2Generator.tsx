import { useState } from "react";
import { DownloadCloud, Plus, Server, Shield, Network, Trash2 } from "lucide-react";
import {
  FirewallConfigState,
  FirewallVendor,
  PortAssignment,
  ServerConfigState,
  ServerPlatform,
  SwitchingConfigState,
  SwitchVendor,
  VlsmSummary,
} from "../types/netops";
import {
  generateFirewallConfig,
  generateServerConfig,
  generateSwitchingConfig,
} from "../utils/configGenerators";
import { CodeOutputCard } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

interface Module2GeneratorProps {
  vlsmSummary: VlsmSummary;
  switching: SwitchingConfigState;
  onSwitchingChange: (next: SwitchingConfigState) => void;
  firewall: FirewallConfigState;
  onFirewallChange: (next: FirewallConfigState) => void;
  server: ServerConfigState;
  onServerChange: (next: ServerConfigState) => void;
}

type GeneratorTab = "switching" | "firewall" | "server";

export function Module2Generator({
  vlsmSummary,
  switching,
  onSwitchingChange,
  firewall,
  onFirewallChange,
  server,
  onServerChange,
}: Module2GeneratorProps) {
  const [activeTab, setActiveTab] = useState<GeneratorTab>("switching");

  const importVlansFromModule1 = () => {
    if (!vlsmSummary.validBase || vlsmSummary.subnets.length === 0) return;
    const imported = vlsmSummary.subnets.map((s) => ({
      id: `imp-${s.id}`,
      vlanId: s.vlanId,
      name: s.name,
      gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
      ipv6Cidr: s.ipv6Gateway ? `${s.ipv6Gateway}/64` : undefined,
    }));
    const mgmt = imported.find((v) => v.vlanId === 99) || imported[imported.length - 1];
    onSwitchingChange({
      ...switching,
      enableIpv6: Boolean(vlsmSummary.ipv6Enabled),
      vlans: imported,
      managementVlan: mgmt.vlanId,
      managementIpCidr: mgmt.gatewayCidr,
    });
  };

  const addPortRow = () => {
    const firstVlan = switching.vlans[0]?.vlanId || 10;
    const newPort: PortAssignment = {
      id: `port-${Date.now()}`,
      interfaceRange:
        switching.vendor === "mikrotik-ros"
          ? "ether4"
          : switching.vendor === "aruba-cx"
            ? "1/1/10"
            : "GigabitEthernet0/10",
      mode: "access",
      vlanId: firstVlan,
      allowedVlans: switching.vlans.map((v) => v.vlanId).join(","),
      nativeVlan: 99,
      description: "NOUVEAU_PORT",
      portSecurity: true,
      maxMac: 2,
    };
    onSwitchingChange({ ...switching, ports: [...switching.ports, newPort] });
  };

  const updatePortRow = (id: string, patch: Partial<PortAssignment>) => {
    onSwitchingChange({
      ...switching,
      ports: switching.ports.map((p) => (p.id === id ? { ...p, ...patch } : p)),
    });
  };

  const removePortRow = (id: string) => {
    onSwitchingChange({
      ...switching,
      ports: switching.ports.filter((p) => p.id !== id),
    });
  };

  const switchingOutput = generateSwitchingConfig(switching);
  const firewallOutput = generateFirewallConfig(firewall);
  const serverOutput = generateServerConfig(server, switching.vlans);

  return (
    <div className="space-y-6">
      {/* Category Segmented Tabs */}
      <div className="flex flex-wrap items-center gap-2 p-1.5 rounded-xl bg-[#0F172A] border border-slate-800 w-fit">
        <button
          type="button"
          onClick={() => setActiveTab("switching")}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            activeTab === "switching"
              ? "bg-cyan-500 text-slate-950"
              : "text-slate-300 hover:text-white hover:bg-slate-800"
          }`}
        >
          <Network className="w-4 h-4" />
          <span>Switching & Routing</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("firewall")}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            activeTab === "firewall"
              ? "bg-cyan-500 text-slate-950"
              : "text-slate-300 hover:text-white hover:bg-slate-800"
          }`}
        >
          <Shield className="w-4 h-4" />
          <span>Pare-feu & Sécurité</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab("server")}
          className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            activeTab === "server"
              ? "bg-cyan-500 text-slate-950"
              : "text-slate-300 hover:text-white hover:bg-slate-800"
          }`}
        >
          <Server className="w-4 h-4" />
          <span>Serveurs & Infrastructure</span>
        </button>
      </div>

      {/* SWITCHING & ROUTING */}
      {activeTab === "switching" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-6 space-y-5">
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-sm font-semibold text-slate-100">
                  Constructeur & Paramètres généraux
                </h3>
                <button
                  type="button"
                  onClick={importVlansFromModule1}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <DownloadCloud className="w-3.5 h-3.5" />
                  <span>Importer VLANs du Module 1</span>
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Constructeur / OS</label>
                  <select
                    value={switching.vendor}
                    onChange={(e) =>
                      onSwitchingChange({ ...switching, vendor: e.target.value as SwitchVendor })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="cisco-ios">Cisco IOS</option>
                    <option value="aruba-cx">HPE ArubaOS-CX</option>
                    <option value="mikrotik-ros">MikroTik RouterOS v7</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Hostname</label>
                  <input
                    type="text"
                    value={switching.hostname}
                    onChange={(e) => onSwitchingChange({ ...switching, hostname: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">VLAN Management</label>
                  <input
                    type="number"
                    value={switching.managementVlan}
                    onChange={(e) =>
                      onSwitchingChange({ ...switching, managementVlan: Number(e.target.value) || 99 })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">IP Management (CIDR)</label>
                  <input
                    type="text"
                    value={switching.managementIpCidr}
                    onChange={(e) =>
                      onSwitchingChange({ ...switching, managementIpCidr: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Mode Inter-VLAN</label>
                  <select
                    value={switching.routingMode}
                    onChange={(e) =>
                      onSwitchingChange({
                        ...switching,
                        routingMode: e.target.value as "roas" | "svi",
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="svi">SVI Niveau 3 (Switch Cœur)</option>
                    <option value="roas">Router-on-a-Stick (Sous-interfaces)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Protocole de routage</label>
                  <select
                    value={switching.routingProtocol}
                    onChange={(e) =>
                      onSwitchingChange({
                        ...switching,
                        routingProtocol: e.target.value as "static" | "ospf",
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="ospf">OSPF Aire 0 (0.0.0.0)</option>
                    <option value="static">Route par défaut statique</option>
                  </select>
                </div>
              </div>

              <div className="pt-2 border-t border-slate-800 grid grid-cols-2 gap-2.5 text-xs">
                {[
                  { key: "sshOnly", label: "SSHv2 uniquement (sans Telnet)" },
                  { key: "disableHttp", label: "Désactiver serveur HTTP" },
                  { key: "dhcpSnooping", label: "Activer DHCP Snooping" },
                  { key: "bpduGuard", label: "Spanning-Tree BPDU Guard" },
                  { key: "enableIpv6", label: "Activer IPv6 (Dual-Stack)" },
                ].map((opt) => (
                  <label key={opt.key} className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(switching[opt.key as keyof SwitchingConfigState])}
                      onChange={(e) =>
                        onSwitchingChange({
                          ...switching,
                          [opt.key]: e.target.checked,
                        })
                      }
                      className="rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
                    />
                    <span>{opt.label}</span>
                  </label>
                ))}
              </div>
            </div>

            {/* Ports */}
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100">Attribution des Ports</h3>
                <button
                  type="button"
                  onClick={addPortRow}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Ajouter plage</span>
                </button>
              </div>

              <div className="space-y-3">
                {switching.ports.map((p) => (
                  <div
                    key={p.id}
                    className="p-3 rounded-lg bg-[#080D1A] border border-slate-800 space-y-2.5"
                  >
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                      <input
                        type="text"
                        value={p.interfaceRange}
                        onChange={(e) => updatePortRow(p.id, { interfaceRange: e.target.value })}
                        placeholder="Gi0/1-12"
                        className="px-2.5 py-1.5 rounded bg-[#0F172A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                      <select
                        value={p.mode}
                        onChange={(e) =>
                          updatePortRow(p.id, { mode: e.target.value as "access" | "trunk" })
                        }
                        className="px-2.5 py-1.5 rounded bg-[#0F172A] border border-slate-700 text-xs text-slate-100"
                      >
                        <option value="access">Access</option>
                        <option value="trunk">Trunk 802.1Q</option>
                      </select>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          value={p.description}
                          onChange={(e) => updatePortRow(p.id, { description: e.target.value })}
                          placeholder="Description"
                          className="w-full px-2.5 py-1.5 rounded bg-[#0F172A] border border-slate-700 text-xs text-slate-100"
                        />
                        <button
                          type="button"
                          onClick={() => removePortRow(p.id)}
                          className="p-1.5 text-slate-500 hover:text-rose-400 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </div>

                    {p.mode === "access" ? (
                      <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
                        <label className="inline-flex items-center gap-1.5">
                          <span className="text-slate-400">VLAN :</span>
                          <input
                            type="number"
                            value={p.vlanId}
                            onChange={(e) =>
                              updatePortRow(p.id, { vlanId: Number(e.target.value) || 10 })
                            }
                            className="w-16 px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                          />
                        </label>
                        <label className="inline-flex items-center gap-1.5 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={p.portSecurity}
                            onChange={(e) =>
                              updatePortRow(p.id, { portSecurity: e.target.checked })
                            }
                          />
                          <span>Port-Security</span>
                        </label>
                        {p.portSecurity && (
                          <label className="inline-flex items-center gap-1.5">
                            <span className="text-slate-400">Max MAC :</span>
                            <input
                              type="number"
                              min={1}
                              max={20}
                              value={p.maxMac}
                              onChange={(e) =>
                                updatePortRow(p.id, { maxMac: Number(e.target.value) || 2 })
                              }
                              className="w-14 px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                            />
                          </label>
                        )}
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
                        <label className="inline-flex items-center gap-1.5">
                          <span className="text-slate-400">VLANs autorisés :</span>
                          <input
                            type="text"
                            value={p.allowedVlans}
                            onChange={(e) =>
                              updatePortRow(p.id, { allowedVlans: e.target.value })
                            }
                            className="w-36 px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                          />
                        </label>
                        <label className="inline-flex items-center gap-1.5">
                          <span className="text-slate-400">VLAN natif :</span>
                          <input
                            type="number"
                            value={p.nativeVlan}
                            onChange={(e) =>
                              updatePortRow(p.id, { nativeVlan: Number(e.target.value) || 99 })
                            }
                            className="w-16 px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                          />
                        </label>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-6">
            <CodeOutputCard
              title={`Configuration ${switching.vendor.toUpperCase()}`}
              subtitle={`${switching.hostname} · ${switching.vlans.length} VLANs · ${switching.routingProtocol.toUpperCase()}`}
              code={switchingOutput.code}
              filename={switchingOutput.filename}
              checklist={switchingOutput.checklist}
            />
          </div>
        </div>
      )}

      {/* FIREWALL & SECURITY */}
      {activeTab === "firewall" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-6 space-y-5">
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">
                Interfaces & Paramètres Pare-feu
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Plateforme</label>
                  <select
                    value={firewall.vendor}
                    onChange={(e) =>
                      onFirewallChange({ ...firewall, vendor: e.target.value as FirewallVendor })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="fortigate">FortiGate FortiOS</option>
                    <option value="pfsense">pfSense / OPNsense</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Hostname</label>
                  <input
                    type="text"
                    value={firewall.hostname}
                    onChange={(e) => onFirewallChange({ ...firewall, hostname: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">WAN IP (CIDR)</label>
                  <input
                    type="text"
                    value={firewall.wanIpCidr}
                    onChange={(e) => onFirewallChange({ ...firewall, wanIpCidr: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Passerelle WAN</label>
                  <input
                    type="text"
                    value={firewall.wanGateway}
                    onChange={(e) => onFirewallChange({ ...firewall, wanGateway: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">LAN IP (CIDR)</label>
                  <input
                    type="text"
                    value={firewall.lanIpCidr}
                    onChange={(e) => onFirewallChange({ ...firewall, lanIpCidr: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">DMZ IP (CIDR)</label>
                  <input
                    type="text"
                    value={firewall.dmzIpCidr}
                    onChange={(e) => onFirewallChange({ ...firewall, dmzIpCidr: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
              </div>

              {/* Dual-Stack IPv6 */}
              <div className="pt-3 border-t border-slate-800 space-y-3">
                <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(firewall.enableIpv6)}
                    onChange={(e) =>
                      onFirewallChange({
                        ...firewall,
                        enableIpv6: e.target.checked,
                        wanIpv6Cidr: firewall.wanIpv6Cidr || "2001:db8:100::2/64",
                        lanIpv6Cidr: firewall.lanIpv6Cidr || "fd10:20:10::1/64",
                        dmzIpv6Cidr: firewall.dmzIpv6Cidr || "fd10:20:50::1/64",
                      })
                    }
                  />
                  <span>Activer IPv6 (Dual-Stack interfaces, routes &amp; règles)</span>
                </label>

                {firewall.enableIpv6 && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">WAN IPv6 (CIDR)</label>
                      <input
                        type="text"
                        value={firewall.wanIpv6Cidr || "2001:db8:100::2/64"}
                        onChange={(e) =>
                          onFirewallChange({ ...firewall, wanIpv6Cidr: e.target.value })
                        }
                        className="w-full px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">LAN IPv6 (CIDR)</label>
                      <input
                        type="text"
                        value={firewall.lanIpv6Cidr || "fd10:20:10::1/64"}
                        onChange={(e) =>
                          onFirewallChange({ ...firewall, lanIpv6Cidr: e.target.value })
                        }
                        className="w-full px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">DMZ IPv6 (CIDR)</label>
                      <input
                        type="text"
                        value={firewall.dmzIpv6Cidr || "fd10:20:50::1/64"}
                        onChange={(e) =>
                          onFirewallChange({ ...firewall, dmzIpv6Cidr: e.target.value })
                        }
                        className="w-full px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* VPN IPsec */}
              <div className="pt-3 border-t border-slate-800 space-y-3">
                <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={firewall.enableIpsec}
                    onChange={(e) =>
                      onFirewallChange({ ...firewall, enableIpsec: e.target.checked })
                    }
                  />
                  <span>Activer Tunnel VPN IPsec Site-à-Site (IKEv2 AES256/SHA256)</span>
                </label>

                {firewall.enableIpsec && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <input
                      type="text"
                      value={firewall.ipsecName}
                      onChange={(e) =>
                        onFirewallChange({ ...firewall, ipsecName: e.target.value })
                      }
                      placeholder="Nom tunnel"
                      className="px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                    />
                    <input
                      type="text"
                      value={firewall.ipsecRemotePeer}
                      onChange={(e) =>
                        onFirewallChange({ ...firewall, ipsecRemotePeer: e.target.value })
                      }
                      placeholder="IP Pair distant"
                      className="px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                    />
                    <input
                      type="text"
                      value={firewall.ipsecLocalSubnet}
                      onChange={(e) =>
                        onFirewallChange({ ...firewall, ipsecLocalSubnet: e.target.value })
                      }
                      placeholder="Sous-réseau local"
                      className="px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                    />
                    <input
                      type="text"
                      value={firewall.ipsecRemoteSubnet}
                      onChange={(e) =>
                        onFirewallChange({ ...firewall, ipsecRemoteSubnet: e.target.value })
                      }
                      placeholder="Sous-réseau distant"
                      className="px-2.5 py-1.5 rounded bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                    />
                  </div>
                )}
              </div>
            </div>

            {/* Firewall Rules & DNAT */}
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100">Règles de filtrage & NAT</h3>
                <button
                  type="button"
                  onClick={() =>
                    onFirewallChange({
                      ...firewall,
                      rules: [
                        ...firewall.rules,
                        {
                          id: `fr-${Date.now()}`,
                          name: `RULE_${firewall.rules.length + 1}`,
                          srcIntf: firewall.lanInterface,
                          dstIntf: firewall.wanInterface,
                          srcAddr: "NET_LAN",
                          dstAddr: "all",
                          service: "HTTPS",
                          action: "ACCEPT",
                          nat: true,
                          log: true,
                        },
                      ],
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Ajouter règle</span>
                </button>
              </div>

              <div className="space-y-2.5">
                {firewall.rules.map((r) => (
                  <div
                    key={r.id}
                    className="p-3 rounded-lg bg-[#080D1A] border border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-2 items-center text-xs"
                  >
                    <input
                      type="text"
                      value={r.name}
                      onChange={(e) =>
                        onFirewallChange({
                          ...firewall,
                          rules: firewall.rules.map((x) =>
                            x.id === r.id ? { ...x, name: e.target.value } : x
                          ),
                        })
                      }
                      className="px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                    />
                    <input
                      type="text"
                      value={r.service}
                      onChange={(e) =>
                        onFirewallChange({
                          ...firewall,
                          rules: firewall.rules.map((x) =>
                            x.id === r.id ? { ...x, service: e.target.value } : x
                          ),
                        })
                      }
                      className="px-2 py-1 rounded bg-[#0F172A] border border-slate-700 font-mono text-slate-100"
                    />
                    <select
                      value={r.action}
                      onChange={(e) =>
                        onFirewallChange({
                          ...firewall,
                          rules: firewall.rules.map((x) =>
                            x.id === r.id
                              ? { ...x, action: e.target.value as "ACCEPT" | "DENY" }
                              : x
                          ),
                        })
                      }
                      className="px-2 py-1 rounded bg-[#0F172A] border border-slate-700 text-slate-100"
                    >
                      <option value="ACCEPT">ACCEPT</option>
                      <option value="DENY">DENY</option>
                    </select>
                    <div className="flex items-center justify-between gap-2">
                      <label className="inline-flex items-center gap-1 text-slate-300">
                        <input
                          type="checkbox"
                          checked={r.nat}
                          onChange={(e) =>
                            onFirewallChange({
                              ...firewall,
                              rules: firewall.rules.map((x) =>
                                x.id === r.id ? { ...x, nat: e.target.checked } : x
                              ),
                            })
                          }
                        />
                        <span>NAT</span>
                      </label>
                      <button
                        type="button"
                        onClick={() =>
                          onFirewallChange({
                            ...firewall,
                            rules: firewall.rules.filter((x) => x.id !== r.id),
                          })
                        }
                        className="text-slate-500 hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-6">
            <CodeOutputCard
              title={`Configuration Pare-feu (${firewall.vendor === "fortigate" ? "FortiOS" : "pfSense / OPNsense"})`}
              subtitle={`${firewall.hostname} · ${firewall.rules.length} règles · ${firewall.enableIpsec ? "IPsec actif" : "Sans VPN"}`}
              code={firewallOutput.code}
              filename={firewallOutput.filename}
              checklist={firewallOutput.checklist}
            />
          </div>
        </div>
      )}

      {/* SERVERS & INFRASTRUCTURE */}
      {activeTab === "server" && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-6 space-y-5">
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-100">
                Système & Paramètres Réseau Serveur
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Plateforme</label>
                  <select
                    value={server.platform}
                    onChange={(e) =>
                      onServerChange({ ...server, platform: e.target.value as ServerPlatform })
                    }
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="windows-ps">Windows Server (PowerShell AD/DHCP/DNS)</option>
                    <option value="linux-bash">Linux Debian/Ubuntu (Bash Netplan/SSH/UFW)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Hostname</label>
                  <input
                    type="text"
                    value={server.hostname}
                    onChange={(e) => onServerChange({ ...server, hostname: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Interface réseau</label>
                  <input
                    type="text"
                    value={server.interfaceName}
                    onChange={(e) => onServerChange({ ...server, interfaceName: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">IP Statique (CIDR)</label>
                  <input
                    type="text"
                    value={server.ipCidr}
                    onChange={(e) => onServerChange({ ...server, ipCidr: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Passerelle</label>
                  <input
                    type="text"
                    value={server.gateway}
                    onChange={(e) => onServerChange({ ...server, gateway: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Domaine FQDN</label>
                  <input
                    type="text"
                    value={server.domainFqdn}
                    onChange={(e) => onServerChange({ ...server, domainFqdn: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                  />
                </div>
              </div>

              <div className="pt-3 border-t border-slate-800 space-y-3">
                <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(server.enableIpv6)}
                    onChange={(e) =>
                      onServerChange({
                        ...server,
                        enableIpv6: e.target.checked,
                        ipv6Cidr: server.ipv6Cidr || "fd10:20:10::10/64",
                        ipv6Gateway: server.ipv6Gateway || "fd10:20:10::1",
                      })
                    }
                  />
                  <span>Activer IPv6 (Dual-Stack sur l&apos;interface serveur)</span>
                </label>

                {server.enableIpv6 && (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">IPv6 Statique (CIDR)</label>
                      <input
                        type="text"
                        value={server.ipv6Cidr || "fd10:20:10::10/64"}
                        onChange={(e) => onServerChange({ ...server, ipv6Cidr: e.target.value })}
                        className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Passerelle IPv6</label>
                      <input
                        type="text"
                        value={server.ipv6Gateway || "fd10:20:10::1"}
                        onChange={(e) =>
                          onServerChange({ ...server, ipv6Gateway: e.target.value })
                        }
                        className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                  </div>
                )}
              </div>

              {server.platform === "windows-ps" ? (
                <div className="pt-3 border-t border-slate-800 space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">NetBIOS Domaine</label>
                      <input
                        type="text"
                        value={server.netbiosName}
                        onChange={(e) =>
                          onServerChange({ ...server, netbiosName: e.target.value })
                        }
                        className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">OU (séparées par virgule)</label>
                      <input
                        type="text"
                        value={server.ous.join(", ")}
                        onChange={(e) =>
                          onServerChange({
                            ...server,
                            ous: e.target.value
                              .split(",")
                              .map((x) => x.trim())
                              .filter(Boolean),
                          })
                        }
                        className="w-full px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-4 text-xs text-slate-300">
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={server.enableDhcpScope}
                        onChange={(e) =>
                          onServerChange({ ...server, enableDhcpScope: e.target.checked })
                        }
                      />
                      <span>Générer étendues DHCP depuis les VLANs</span>
                    </label>
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={server.enableDnsZone}
                        onChange={(e) =>
                          onServerChange({ ...server, enableDnsZone: e.target.checked })
                        }
                      />
                      <span>Créer zone DNS inversée</span>
                    </label>
                  </div>
                </div>
              ) : (
                <div className="pt-3 border-t border-slate-800 space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Config réseau</label>
                      <select
                        value={server.linuxNetMode}
                        onChange={(e) =>
                          onServerChange({
                            ...server,
                            linuxNetMode: e.target.value as "netplan" | "interfaces",
                          })
                        }
                        className="w-full px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                      >
                        <option value="netplan">Netplan YAML</option>
                        <option value="interfaces">/etc/network/interfaces</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Port SSH durci</label>
                      <input
                        type="number"
                        value={server.sshPort}
                        onChange={(e) =>
                          onServerChange({ ...server, sshPort: Number(e.target.value) || 22 })
                        }
                        className="w-full px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Pare-feu</label>
                      <select
                        value={server.linuxFirewall}
                        onChange={(e) =>
                          onServerChange({
                            ...server,
                            linuxFirewall: e.target.value as "ufw" | "nftables",
                          })
                        }
                        className="w-full px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                      >
                        <option value="ufw">UFW</option>
                        <option value="nftables">nftables</option>
                      </select>
                    </div>
                  </div>
                  <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={server.enableLinuxDhcpDns}
                      onChange={(e) =>
                        onServerChange({ ...server, enableLinuxDhcpDns: e.target.checked })
                      }
                    />
                    <span>Inclure configuration isc-dhcp-server & Bind9</span>
                  </label>
                </div>
              )}
            </div>
          </div>

          <div className="xl:col-span-6">
            <CodeOutputCard
              title={
                server.platform === "windows-ps"
                  ? "Script PowerShell Windows Server"
                  : "Script Bash Linux Debian / Ubuntu"
              }
              subtitle={`${server.hostname} · ${server.ipCidr}`}
              code={serverOutput.code}
              filename={serverOutput.filename}
              checklist={serverOutput.checklist}
            />
          </div>
        </div>
      )}

      <LearningSection moduleId="generator" />
    </div>
  );
}

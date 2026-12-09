import { useMemo, useRef, useState } from "react";
import { Download, Info, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";
import {
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  VlsmSummary,
} from "../types/netops";
import { triggerFileDownload } from "./CodeOutputCard";

interface Module3TopologyProps {
  vlsmSummary: VlsmSummary;
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
}

interface TopoNode {
  id: string;
  label: string;
  sublabel: string;
  tier: "wan" | "firewall" | "core" | "access" | "vlan";
  x: number;
  y: number;
  details: Array<{ key: string; value: string }>;
}

interface TopoLink {
  id: string;
  from: string;
  to: string;
  linkType: "WAN" | "Trunk 802.1Q" | "Access" | "IPsec IKEv2" | "L3 Routed";
  label: string;
  details: Array<{ key: string; value: string }>;
}

export function Module3Topology({
  vlsmSummary,
  switching,
  firewall,
  server,
}: Module3TopologyProps) {
  const [zoom, setZoom] = useState(1);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [showLinkLabels, setShowLinkLabels] = useState(true);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const { nodes, links, width, height } = useMemo(() => {
    const subnets = vlsmSummary.validBase ? vlsmSummary.subnets : [];
    const vlanCount = Math.max(subnets.length, 1);
    const canvasWidth = Math.max(960, vlanCount * 175 + 140);
    const centerX = canvasWidth / 2;
    const canvasHeight = 640;

    const builtNodes: TopoNode[] = [
      {
        id: "wan",
        label: "WAN / Internet",
        sublabel: `GW ${firewall.wanGateway}`,
        tier: "wan",
        x: centerX,
        y: 62,
        details: [
          { key: "Passerelle FAI", value: firewall.wanGateway },
          { key: "Interface WAN", value: `${firewall.wanInterface} (${firewall.wanIpCidr})` },
        ],
      },
      {
        id: "fw",
        label: firewall.hostname,
        sublabel: firewall.vendor === "fortigate" ? "FortiGate FortiOS" : "pfSense / OPNsense",
        tier: "firewall",
        x: centerX,
        y: 168,
        details: [
          { key: "WAN", value: firewall.wanIpCidr },
          { key: "LAN", value: firewall.lanIpCidr },
          { key: "DMZ", value: firewall.dmzIpCidr },
          { key: "Règles actives", value: `${firewall.rules.length} politiques` },
        ],
      },
      {
        id: "core",
        label: switching.hostname,
        sublabel: `${switching.vendor.toUpperCase()} · ${switching.routingMode.toUpperCase()} (${switching.routingProtocol.toUpperCase()})`,
        tier: "core",
        x: centerX,
        y: 290,
        details: [
          { key: "Management", value: `VLAN ${switching.managementVlan} (${switching.managementIpCidr})` },
          { key: "Mode Inter-VLAN", value: switching.routingMode === "svi" ? "SVI Niveau 3" : "Router-on-a-Stick" },
          { key: "Sécurité L2", value: `${switching.dhcpSnooping ? "DHCP Snooping" : "Standard"} · ${switching.sshOnly ? "SSHv2" : "SSH"}` },
        ],
      },
    ];

    const builtLinks: TopoLink[] = [
      {
        id: "link-wan-fw",
        from: "wan",
        to: "fw",
        linkType: "WAN",
        label: firewall.wanIpCidr,
        details: [
          { key: "Type de lien", value: "Liaison WAN Routée" },
          { key: "IP Publique", value: firewall.wanIpCidr },
          { key: "NAT", value: "SNAT / Masquerade + DNAT VIP" },
        ],
      },
      {
        id: "link-fw-core",
        from: "fw",
        to: "core",
        linkType: switching.routingMode === "roas" ? "Trunk 802.1Q" : "L3 Routed",
        label: switching.routingMode === "roas" ? "Trunk 802.1Q" : "Uplink L3",
        details: [
          { key: "Type", value: switching.routingMode === "roas" ? "Trunk 802.1Q (Router-on-a-Stick)" : "Interconnexion L3" },
          { key: "Interface Core", value: switching.uplinkInterface },
          { key: "Passerelle LAN", value: firewall.lanIpCidr },
        ],
      },
    ];

    if (firewall.enableIpsec) {
      builtNodes.push({
        id: "vpn-remote",
        label: firewall.ipsecName,
        sublabel: firewall.ipsecRemotePeer,
        tier: "wan",
        x: Math.min(canvasWidth - 130, centerX + 270),
        y: 168,
        details: [
          { key: "Pair distant", value: firewall.ipsecRemotePeer },
          { key: "Sous-réseau local", value: firewall.ipsecLocalSubnet },
          { key: "Sous-réseau distant", value: firewall.ipsecRemoteSubnet },
          { key: "Chiffrement", value: "IKEv2 AES256-SHA256 DH14" },
        ],
      });
      builtLinks.push({
        id: "link-ipsec",
        from: "fw",
        to: "vpn-remote",
        linkType: "IPsec IKEv2",
        label: "IPsec Site-à-Site",
        details: [
          { key: "Tunnel", value: firewall.ipsecName },
          { key: "Selectors", value: `${firewall.ipsecLocalSubnet} ↔ ${firewall.ipsecRemoteSubnet}` },
        ],
      });
    }

    // Add Server Infrastructure node
    builtNodes.push({
      id: "srv-infra",
      label: server.hostname,
      sublabel: server.platform === "windows-ps" ? `AD/DNS/DHCP (${server.ipCidr})` : `Linux Infra (${server.ipCidr})`,
      tier: "access",
      x: Math.max(130, centerX - 270),
      y: 290,
      details: [
        { key: "IP Statique", value: server.ipCidr },
        { key: "Domaine", value: server.domainFqdn },
        { key: "Passerelle", value: server.gateway },
      ],
    });
    builtLinks.push({
      id: "link-core-srv",
      from: "core",
      to: "srv-infra",
      linkType: "Access",
      label: "Access Serveurs",
      details: [
        { key: "Type de lien", value: "Port Access / Agrégat Serveur" },
        { key: "IP Serveur", value: server.ipCidr },
      ],
    });

    // Access Switch layer + VLAN leaves
    const spacing = (canvasWidth - 160) / Math.max(subnets.length, 1);
    const accessGroups = [
      { id: "sw-acc-1", label: "SW-ACCES-01", x: canvasWidth * 0.3, y: 410 },
      { id: "sw-acc-2", label: "SW-ACCES-02", x: canvasWidth * 0.7, y: 410 },
    ];

    accessGroups.forEach((acc) => {
      builtNodes.push({
        id: acc.id,
        label: acc.label,
        sublabel: "Switch Accès L2",
        tier: "access",
        x: acc.x,
        y: acc.y,
        details: [
          { key: "Uplink", value: "Trunk 802.1Q vers Cœur" },
          { key: "VLAN Natif", value: `VLAN ${switching.managementVlan}` },
          { key: "Sécurité", value: switching.bpduGuard ? "BPDU Guard + Port-Security" : "Standard" },
        ],
      });
      builtLinks.push({
        id: `link-core-${acc.id}`,
        from: "core",
        to: acc.id,
        linkType: "Trunk 802.1Q",
        label: `Trunk · Natif ${switching.managementVlan}`,
        details: [
          { key: "Type de lien", value: "Trunk 802.1Q" },
          { key: "VLAN Natif", value: String(switching.managementVlan) },
          { key: "VLANs transportés", value: subnets.map((s) => s.vlanId).join(", ") || "Tous" },
        ],
      });
    });

    subnets.forEach((sub, idx) => {
      const x = 80 + spacing * idx + spacing / 2;
      const parentAcc = idx < Math.ceil(subnets.length / 2) ? "sw-acc-1" : "sw-acc-2";
      const nodeId = `vlan-node-${sub.id}`;

      builtNodes.push({
        id: nodeId,
        label: `VLAN ${sub.vlanId}`,
        sublabel: `${sub.name}`,
        tier: "vlan",
        x,
        y: 545,
        details: [
          { key: "Service", value: sub.name },
          { key: "Sous-réseau", value: `${sub.networkAddress}/${sub.prefix}` },
          { key: "Passerelle", value: sub.gatewayIp },
          { key: "Plage IP", value: `${sub.firstUsableIp} – ${sub.lastUsableIp}` },
          { key: "Capacité", value: `${sub.requiredHosts} requis / ${sub.usableHosts} dispo` },
        ],
      });

      builtLinks.push({
        id: `link-${parentAcc}-${nodeId}`,
        from: parentAcc,
        to: nodeId,
        linkType: "Access",
        label: `GW ${sub.gatewayIp}`,
        details: [
          { key: "Type de lien", value: "Ports Access" },
          { key: "VLAN ID", value: String(sub.vlanId) },
          { key: "Passerelle", value: `${sub.gatewayIp}/${sub.prefix}` },
        ],
      });
    });

    return { nodes: builtNodes, links: builtLinks, width: canvasWidth, height: canvasHeight };
  }, [vlsmSummary, switching, firewall, server]);

  const activeId = hoveredId || selectedId;
  const activeNode = nodes.find((n) => n.id === activeId);
  const activeLink = links.find((l) => l.id === activeId);

  const exportSvg = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const source = serializer.serializeToString(svgRef.current);
    triggerFileDownload(source, "topologie-netops-tssr.svg", "image/svg+xml;charset=utf-8");
  };

  const tierColors: Record<TopoNode["tier"], { fill: string; stroke: string; badge: string }> = {
    wan: { fill: "#131C31", stroke: "#38BDF8", badge: "#38BDF8" },
    firewall: { fill: "#1A1625", stroke: "#F59E0B", badge: "#F59E0B" },
    core: { fill: "#0D2430", stroke: "#06B6D4", badge: "#22D3EE" },
    access: { fill: "#0F2420", stroke: "#10B981", badge: "#34D399" },
    vlan: { fill: "#0F172A", stroke: "#475569", badge: "#94A3B8" },
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#0F172A] px-4 py-3">
        <div className="flex items-center gap-4 text-xs text-slate-300">
          <span className="font-semibold text-slate-100">
            Schéma dynamique généré depuis Modules 1 & 2
          </span>
          <span className="text-slate-500 hidden sm:inline">·</span>
          <span className="text-slate-400 hidden sm:inline">
            Survolez ou cliquez sur un équipement ou lien pour inspecter ses IP et VLANs
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowLinkLabels((v) => !v)}
            className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showLinkLabels
                ? "bg-cyan-500/15 border-cyan-500/30 text-cyan-300"
                : "bg-slate-800 border-slate-700 text-slate-300"
            }`}
          >
            Libellés liens
          </button>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.1).toFixed(2)))}
            aria-label="Dézoomer"
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <span className="text-xs font-mono tabular-nums text-slate-300 w-12 text-center">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(1.5, +(z + 0.1).toFixed(2)))}
            aria-label="Zoomer"
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={() => {
              setZoom(1);
              setSelectedId(null);
            }}
            aria-label="Réinitialiser la vue"
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={exportSvg}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Exporter SVG</span>
          </button>
        </div>
      </div>

      {/* Main Topology + Inspector Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-9 rounded-xl border border-slate-800 bg-[#080D1A] overflow-auto max-h-[680px]">
          <div
            style={{
              width: `${width * zoom}px`,
              height: `${height * zoom}px`,
            }}
          >
            <svg
              ref={svgRef}
              viewBox={`0 0 ${width} ${height}`}
              width={width * zoom}
              height={height * zoom}
              className="select-none"
            >
              <defs>
                <pattern id="noc-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path
                    d="M 32 0 L 0 0 0 32"
                    fill="none"
                    stroke="#111C33"
                    strokeWidth="1"
                  />
                </pattern>
              </defs>
              <rect width={width} height={height} fill="#080D1A" />
              <rect width={width} height={height} fill="url(#noc-grid)" />

              {/* Links */}
              {links.map((link) => {
                const src = nodes.find((n) => n.id === link.from);
                const dst = nodes.find((n) => n.id === link.to);
                if (!src || !dst) return null;
                const isSelected = activeId === link.id;
                const midX = (src.x + dst.x) / 2;
                const midY = (src.y + dst.y) / 2;

                const strokeColor = isSelected
                  ? "#22D3EE"
                  : link.linkType === "Trunk 802.1Q"
                    ? "#06B6D4"
                    : link.linkType === "IPsec IKEv2"
                      ? "#F59E0B"
                      : link.linkType === "WAN"
                        ? "#38BDF8"
                        : "#334155";

                return (
                  <g
                    key={link.id}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredId(link.id)}
                    onMouseLeave={() => setHoveredId(null)}
                    onClick={() => setSelectedId(link.id)}
                  >
                    <line
                      x1={src.x}
                      y1={src.y}
                      x2={dst.x}
                      y2={dst.y}
                      stroke="transparent"
                      strokeWidth={14}
                    />
                    <line
                      x1={src.x}
                      y1={src.y}
                      x2={dst.x}
                      y2={dst.y}
                      stroke={strokeColor}
                      strokeWidth={isSelected ? 3 : link.linkType === "Trunk 802.1Q" ? 2.5 : 1.75}
                      strokeDasharray={link.linkType === "IPsec IKEv2" ? "6 4" : undefined}
                    />
                    {showLinkLabels && (
                      <g transform={`translate(${midX}, ${midY})`}>
                        <rect
                          x={-54}
                          y={-10}
                          width={108}
                          height={20}
                          rx={4}
                          fill="#0B1120"
                          stroke={isSelected ? "#22D3EE" : "#1E293B"}
                          strokeWidth={1}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={isSelected ? "#67E8F9" : "#94A3B8"}
                          fontSize="10"
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {link.label.length > 16 ? link.label.slice(0, 15) + "…" : link.label}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Nodes */}
              {nodes.map((node) => {
                const palette = tierColors[node.tier];
                const isSelected = activeId === node.id;
                const boxW = node.tier === "vlan" ? 142 : 176;
                const boxH = node.tier === "vlan" ? 56 : 60;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x - boxW / 2}, ${node.y - boxH / 2})`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredId(node.id)}
                    onMouseLeave={() => setHoveredId(null)}
                    onClick={() => setSelectedId(node.id)}
                  >
                    <rect
                      width={boxW}
                      height={boxH}
                      rx={8}
                      fill={palette.fill}
                      stroke={isSelected ? "#22D3EE" : palette.stroke}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                    />
                    <text
                      x={boxW / 2}
                      y={22}
                      textAnchor="middle"
                      fill="#F1F5F9"
                      fontSize="12"
                      fontWeight="600"
                      fontFamily="Outfit, sans-serif"
                    >
                      {node.label.length > 20 ? node.label.slice(0, 19) + "…" : node.label}
                    </text>
                    <text
                      x={boxW / 2}
                      y={41}
                      textAnchor="middle"
                      fill={palette.badge}
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.sublabel.length > 22
                        ? node.sublabel.slice(0, 21) + "…"
                        : node.sublabel}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Inspector Panel */}
        <div className="xl:col-span-3 rounded-xl border border-slate-800 bg-[#0F172A] p-4 space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
            <Info className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-slate-100">Inspecteur Réseau</h3>
          </div>

          {activeNode ? (
            <div className="space-y-3">
              <div>
                <div className="text-xs text-cyan-400 font-mono uppercase tracking-wider">
                  Nœud · {activeNode.tier}
                </div>
                <div className="text-base font-semibold text-slate-100 mt-0.5">
                  {activeNode.label}
                </div>
                <div className="text-xs text-slate-400">{activeNode.sublabel}</div>
              </div>
              <div className="divide-y divide-slate-800/80 border-t border-slate-800">
                {activeNode.details.map((d) => (
                  <div key={d.key} className="py-2 flex flex-col gap-0.5">
                    <span className="text-[11px] text-slate-400">{d.key}</span>
                    <span className="text-xs font-mono text-slate-100 break-all">{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : activeLink ? (
            <div className="space-y-3">
              <div>
                <div className="text-xs text-emerald-400 font-mono">Liaison</div>
                <div className="text-base font-semibold text-slate-100 mt-0.5">
                  {activeLink.linkType}
                </div>
                <div className="text-xs text-slate-400 font-mono">{activeLink.label}</div>
              </div>
              <div className="divide-y divide-slate-800/80 border-t border-slate-800">
                {activeLink.details.map((d) => (
                  <div key={d.key} className="py-2 flex flex-col gap-0.5">
                    <span className="text-[11px] text-slate-400">{d.key}</span>
                    <span className="text-xs font-mono text-slate-100 break-all">{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-400 leading-relaxed space-y-3">
              <p>
                Cliquez ou survolez n'importe quel équipement, VLAN ou lien du schéma pour consulter les passerelles, plages CIDR et types d'encapsulation.
              </p>
              <div className="pt-2 border-t border-slate-800 space-y-2">
                <div className="text-[11px] font-semibold text-slate-300">Légende des liens</div>
                <div className="flex items-center gap-2">
                  <span className="w-5 h-0.5 bg-cyan-500 inline-block" />
                  <span>Trunk 802.1Q</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-5 h-0.5 bg-slate-600 inline-block" />
                  <span>Access / Serveur</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-5 h-0.5 border-t-2 border-dashed border-amber-500 inline-block" />
                  <span>Tunnel IPsec IKEv2</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

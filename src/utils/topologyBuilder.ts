import {
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  VlsmSummary,
} from "../types/netops";

export type TopologyStyleMode = "noc" | "packet-tracer";

export interface TopoNode {
  id: string;
  label: string;
  sublabel: string;
  tier: "wan" | "firewall" | "core" | "access" | "vlan";
  kind: "cloud" | "vpn" | "firewall" | "l3-switch" | "l2-switch" | "server" | "vlan-pc";
  x: number;
  y: number;
  details: Array<{ key: string; value: string }>;
}

export interface TopoLink {
  id: string;
  from: string;
  to: string;
  linkType: "WAN" | "Trunk 802.1Q" | "Access" | "IPsec IKEv2" | "L3 Routed";
  label: string;
  srcPort: string;
  dstPort: string;
  labelT: number;
  details: Array<{ key: string; value: string }>;
}

export type NodeOffsetMap = Record<string, { dx: number; dy: number }>;

export interface TopologyGraph {
  nodes: TopoNode[];
  links: TopoLink[];
  width: number;
  height: number;
}

export function buildTopologyGraph(
  vlsmSummary: VlsmSummary,
  switching: SwitchingConfigState,
  firewall: FirewallConfigState,
  server: ServerConfigState,
  nodeOffsets: NodeOffsetMap = {}
): TopologyGraph {
  const subnets = vlsmSummary.validBase ? vlsmSummary.subnets : [];
  const vlanCount = Math.max(subnets.length, 1);
  const canvasWidth = Math.max(1220, vlanCount * 240 + 180);
  const centerX = canvasWidth / 2;
  const canvasHeight = 860;

  const applyOffset = (id: string, x: number, y: number) => {
    const off = nodeOffsets[id];
    return {
      x: Math.round(x + (off?.dx || 0)),
      y: Math.round(y + (off?.dy || 0)),
    };
  };

  const wanPos = applyOffset("wan", centerX, 74);
  const fwPos = applyOffset("fw", centerX, 214);
  const corePos = applyOffset("core", centerX, 385);
  const srvPos = applyOffset("srv-infra", Math.max(165, centerX - 370), 385);

  const builtNodes: TopoNode[] = [
    {
      id: "wan",
      label: "WAN / Internet",
      sublabel: `GW ${firewall.wanGateway}`,
      tier: "wan",
      kind: "cloud",
      ...wanPos,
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
      kind: "firewall",
      ...fwPos,
      details: [
        { key: "WAN", value: firewall.wanIpCidr },
        { key: "LAN", value: firewall.lanIpCidr },
        { key: "DMZ", value: firewall.dmzIpCidr },
        { key: "Règles actives", value: `${firewall.rules.length} politiques · ${firewall.dnatRules.length} VIP DNAT` },
      ],
    },
    {
      id: "core",
      label: switching.hostname,
      sublabel: `${switching.vendor.toUpperCase()} · ${switching.routingMode.toUpperCase()} (${switching.routingProtocol.toUpperCase()})`,
      tier: "core",
      kind: "l3-switch",
      ...corePos,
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
      srcPort: "ISP",
      dstPort: firewall.wanInterface,
      labelT: 0.5,
      details: [
        { key: "Type de lien", value: "Liaison WAN Routée" },
        { key: "IP Publique", value: firewall.wanIpCidr },
        { key: "Interface FW", value: firewall.wanInterface },
        { key: "NAT", value: "SNAT / Masquerade + DNAT VIP" },
      ],
    },
    {
      id: "link-fw-core",
      from: "fw",
      to: "core",
      linkType: switching.routingMode === "roas" ? "Trunk 802.1Q" : "L3 Routed",
      label: switching.routingMode === "roas" ? "Trunk 802.1Q" : "Uplink L3",
      srcPort: firewall.lanInterface,
      dstPort: switching.uplinkInterface,
      labelT: 0.5,
      details: [
        { key: "Type", value: switching.routingMode === "roas" ? "Trunk 802.1Q (Router-on-a-Stick)" : "Interconnexion L3" },
        { key: "Interface FW", value: firewall.lanInterface },
        { key: "Interface Core", value: switching.uplinkInterface },
        { key: "Passerelle LAN", value: firewall.lanIpCidr },
      ],
    },
  ];

  if (firewall.enableIpsec) {
    const vpnPos = applyOffset("vpn-remote", Math.min(canvasWidth - 165, centerX + 370), 214);
    builtNodes.push({
      id: "vpn-remote",
      label: firewall.ipsecName,
      sublabel: firewall.ipsecRemotePeer,
      tier: "wan",
      kind: "vpn",
      ...vpnPos,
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
      srcPort: firewall.wanInterface,
      dstPort: "tun0",
      labelT: 0.5,
      details: [
        { key: "Tunnel", value: firewall.ipsecName },
        { key: "Selectors", value: `${firewall.ipsecLocalSubnet} ↔ ${firewall.ipsecRemoteSubnet}` },
      ],
    });
  }

  builtNodes.push({
    id: "srv-infra",
    label: server.hostname,
    sublabel: server.platform === "windows-ps" ? `AD/DNS/DHCP (${server.ipCidr})` : `Linux Infra (${server.ipCidr})`,
    tier: "access",
    kind: "server",
    ...srvPos,
    details: [
      { key: "IP Statique", value: server.ipCidr },
      { key: "Domaine", value: server.domainFqdn },
      { key: "Passerelle", value: server.gateway },
      { key: "Interface", value: server.interfaceName },
    ],
  });
  builtLinks.push({
    id: "link-core-srv",
    from: "core",
    to: "srv-infra",
    linkType: "Access",
    label: "Access Serveurs",
    srcPort: "Gi0/24",
    dstPort: server.interfaceName,
    labelT: 0.5,
    details: [
      { key: "Type de lien", value: "Port Access / Agrégat Serveur" },
      { key: "IP Serveur", value: server.ipCidr },
      { key: "Port serveur", value: server.interfaceName },
    ],
  });

  const accessGroups =
    subnets.length <= 1
      ? [{ id: "sw-acc-1", label: "SW-ACCES-01", baseX: centerX, baseY: 560, port: "Gi0/10" }]
      : [
          { id: "sw-acc-1", label: "SW-ACCES-01", baseX: canvasWidth * 0.27, baseY: 560, port: "Gi0/10" },
          { id: "sw-acc-2", label: "SW-ACCES-02", baseX: canvasWidth * 0.73, baseY: 560, port: "Gi0/11" },
        ];

  accessGroups.forEach((acc, idx) => {
    const pos = applyOffset(acc.id, acc.baseX, acc.baseY);
    builtNodes.push({
      id: acc.id,
      label: acc.label,
      sublabel: "Switch Accès L2",
      tier: "access",
      kind: "l2-switch",
      ...pos,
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
      srcPort: acc.port,
      dstPort: "Gi0/1",
      labelT: idx === 0 ? 0.52 : 0.52,
      details: [
        { key: "Type de lien", value: "Trunk 802.1Q" },
        { key: "VLAN Natif", value: String(switching.managementVlan) },
        { key: "Ports", value: `${acc.port} ↔ Gi0/1` },
        { key: "VLANs transportés", value: subnets.map((s) => s.vlanId).join(", ") || "Tous" },
      ],
    });
  });

  const spacing = (canvasWidth - 180) / Math.max(subnets.length, 1);
  subnets.forEach((sub, idx) => {
    const baseX = 90 + spacing * idx + spacing / 2;
    const parentAcc =
      accessGroups.length === 1 || idx < Math.ceil(subnets.length / 2)
        ? "sw-acc-1"
        : "sw-acc-2";
    const nodeId = `vlan-node-${sub.id}`;
    const pos = applyOffset(nodeId, baseX, 755);

    builtNodes.push({
      id: nodeId,
      label: `VLAN ${sub.vlanId}`,
      sublabel: sub.name,
      tier: "vlan",
      kind: "vlan-pc",
      ...pos,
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
      srcPort: `Fa0/${idx + 2}`,
      dstPort: `V${sub.vlanId}`,
      // Alternate label positions along the wire so neighboring VLAN bubbles never collide
      labelT: idx % 2 === 0 ? 0.41 : 0.66,
      details: [
        { key: "Type de lien", value: "Ports Access" },
        { key: "VLAN ID", value: String(sub.vlanId) },
        { key: "Passerelle", value: `${sub.gatewayIp}/${sub.prefix}` },
        { key: "Interface Switch", value: `Fa0/${idx + 2}` },
      ],
    });
  });

  return { nodes: builtNodes, links: builtLinks, width: canvasWidth, height: canvasHeight };
}

export function findTopologyPath(
  links: TopoLink[],
  sourceId: string,
  targetId: string
): { nodeIds: string[]; linkIds: string[] } | null {
  if (!sourceId || !targetId) return null;
  if (sourceId === targetId) return { nodeIds: [sourceId], linkIds: [] };

  const adj = new Map<string, Array<{ neighbor: string; linkId: string }>>();
  for (const l of links) {
    if (!adj.has(l.from)) adj.set(l.from, []);
    if (!adj.has(l.to)) adj.set(l.to, []);
    adj.get(l.from)!.push({ neighbor: l.to, linkId: l.id });
    adj.get(l.to)!.push({ neighbor: l.from, linkId: l.id });
  }

  const queue: Array<{ id: string; nodes: string[]; links: string[] }> = [
    { id: sourceId, nodes: [sourceId], links: [] },
  ];
  const visited = new Set<string>([sourceId]);

  while (queue.length > 0) {
    const curr = queue.shift()!;
    const neighbors = adj.get(curr.id) || [];
    for (const edge of neighbors) {
      if (visited.has(edge.neighbor)) continue;
      const nextNodes = [...curr.nodes, edge.neighbor];
      const nextLinks = [...curr.links, edge.linkId];
      if (edge.neighbor === targetId) {
        return { nodeIds: nextNodes, linkIds: nextLinks };
      }
      visited.add(edge.neighbor);
      queue.push({ id: edge.neighbor, nodes: nextNodes, links: nextLinks });
    }
  }

  return null;
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function computeSerialZigzagPath(x1: number, y1: number, x2: number, y2: number): string {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len = Math.hypot(dx, dy) || 1;
  const mx = (x1 + x2) / 2;
  const my = (y1 + y2) / 2;
  const ux = dx / len;
  const uy = dy / len;
  const nx = -uy;
  const ny = ux;
  const z = 12;
  const p1x = mx - ux * 14;
  const p1y = my - uy * 14;
  const p2x = mx + nx * z;
  const p2y = my + ny * z;
  const p3x = mx - nx * z;
  const p3y = my - ny * z;
  const p4x = mx + ux * 14;
  const p4y = my + uy * 14;
  return `M ${x1} ${y1} L ${p1x} ${p1y} L ${p2x} ${p2y} L ${p3x} ${p3y} L ${p4x} ${p4y} L ${x2} ${y2}`;
}

export function getPtIconSvgMarkup(kind: TopoNode["kind"]): string {
  switch (kind) {
    case "cloud":
    case "vpn": {
      const stroke = kind === "vpn" ? "#D97706" : "#0284C7";
      const fill = kind === "vpn" ? "#FEF3C7" : "#FFFFFF";
      return `
        <path d="M -38 8 C -48 8 -54 -2 -44 -10 C -46 -22 -30 -30 -18 -24 C -10 -36 14 -36 22 -22 C 36 -26 50 -14 44 -2 C 52 6 44 18 32 18 L -32 18 C -42 18 -46 12 -38 8 Z"
          fill="${fill}" stroke="${stroke}" stroke-width="2.4" />
      `;
    }
    case "firewall":
      return `
        <rect x="-32" y="-20" width="64" height="40" rx="5" fill="#DC2626" stroke="#7F1D1D" stroke-width="2" />
        <line x1="-32" y1="-7" x2="32" y2="-7" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="-32" y1="7" x2="32" y2="7" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="-10" y1="-20" x2="-10" y2="-7" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="12" y1="-20" x2="12" y2="-7" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="0" y1="-7" x2="0" y2="7" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="-16" y1="7" x2="-16" y2="20" stroke="#FCA5A5" stroke-width="1.4" />
        <line x1="16" y1="7" x2="16" y2="20" stroke="#FCA5A5" stroke-width="1.4" />
      `;
    case "l3-switch":
      return `
        <rect x="-28" y="-22" width="56" height="44" rx="4" fill="#0284C7" stroke="#0C4A6E" stroke-width="2" />
        <circle cx="0" cy="0" r="7" fill="#E0F2FE" />
        <path d="M 0 -18 L 0 -9 M -4 -14 L 0 -19 L 4 -14" stroke="#FFFFFF" stroke-width="2" fill="none" />
        <path d="M 0 18 L 0 9 M -4 14 L 0 19 L 4 14" stroke="#FFFFFF" stroke-width="2" fill="none" />
        <path d="M -20 0 L -9 0 M -15 -4 L -21 0 L -15 4" stroke="#FFFFFF" stroke-width="2" fill="none" />
        <path d="M 20 0 L 9 0 M 15 -4 L 21 0 L 15 4" stroke="#FFFFFF" stroke-width="2" fill="none" />
      `;
    case "l2-switch":
      return `
        <rect x="-34" y="-14" width="68" height="28" rx="4" fill="#0369A1" stroke="#082F49" stroke-width="2" />
        <path d="M -22 -5 L 18 -5 M 13 -9 L 20 -5 L 13 -1" stroke="#E0F2FE" stroke-width="2" fill="none" />
        <path d="M 22 5 L -18 5 M -13 1 L -20 5 L -13 9" stroke="#E0F2FE" stroke-width="2" fill="none" />
      `;
    case "server":
      return `
        <rect x="-18" y="-24" width="36" height="48" rx="4" fill="#334155" stroke="#0F172A" stroke-width="2" />
        <rect x="-12" y="-17" width="24" height="5" rx="1" fill="#94A3B8" />
        <rect x="-12" y="-8" width="24" height="5" rx="1" fill="#94A3B8" />
        <circle cx="8" cy="14" r="3" fill="#22C55E" />
        <line x1="-11" y1="14" x2="1" y2="14" stroke="#64748B" stroke-width="2" />
      `;
    case "vlan-pc":
      return `
        <rect x="-22" y="-20" width="44" height="28" rx="3" fill="#1E293B" stroke="#0F172A" stroke-width="2" />
        <rect x="-17" y="-15" width="34" height="18" rx="1.5" fill="#BAE6FD" />
        <path d="M -8 8 L 8 8 L 12 16 L -12 16 Z" fill="#475569" />
        <rect x="-20" y="16" width="40" height="4" rx="1.5" fill="#334155" />
      `;
  }
}

export function renderTopologySvgString(
  graph: TopologyGraph,
  styleMode: TopologyStyleMode,
  showLinkLabels = true
): string {
  const { nodes, links, width, height } = graph;
  const isPt = styleMode === "packet-tracer";

  const bgFill = isPt ? "#F8FAFC" : "#080D1A";
  const gridStroke = isPt ? "#E2E8F0" : "#111C33";

  const linksMarkup = links
    .map((link) => {
      const src = nodes.find((n) => n.id === link.from);
      const dst = nodes.find((n) => n.id === link.to);
      if (!src || !dst) return "";

      const lx = src.x + (dst.x - src.x) * link.labelT;
      const ly = src.y + (dst.y - src.y) * link.labelT;
      const pillW = Math.max(108, link.label.length * 6.8 + 20);

      let stroke = "#334155";
      let dash = "";
      let sw = 2;

      if (isPt) {
        if (link.linkType === "WAN") {
          stroke = "#DC2626";
          sw = 2.2;
        } else if (link.linkType === "IPsec IKEv2") {
          stroke = "#D97706";
          dash = `stroke-dasharray="7 4"`;
          sw = 2;
        } else if (link.linkType === "Trunk 802.1Q") {
          stroke = "#0369A1";
          sw = 2.4;
        } else {
          stroke = "#1E293B";
          sw = 1.9;
        }
      } else {
        stroke =
          link.linkType === "Trunk 802.1Q"
            ? "#06B6D4"
            : link.linkType === "IPsec IKEv2"
              ? "#F59E0B"
              : link.linkType === "WAN"
                ? "#38BDF8"
                : "#475569";
        sw = link.linkType === "Trunk 802.1Q" ? 2.4 : 1.8;
        if (link.linkType === "IPsec IKEv2") dash = `stroke-dasharray="6 4"`;
      }

      const lineSvg =
        isPt && link.linkType === "WAN"
          ? `<path d="${computeSerialZigzagPath(src.x, src.y, dst.x, dst.y)}" fill="none" stroke="${stroke}" stroke-width="${sw}" />`
          : `<line x1="${src.x}" y1="${src.y}" x2="${dst.x}" y2="${dst.y}" stroke="${stroke}" stroke-width="${sw}" ${dash} />`;

      const ptPortIndicators = isPt
        ? (() => {
            const p1x = src.x + (dst.x - src.x) * 0.22;
            const p1y = src.y + (dst.y - src.y) * 0.22;
            const p2x = src.x + (dst.x - src.x) * 0.78;
            const p2y = src.y + (dst.y - src.y) * 0.78;
            return `
              <circle cx="${p1x}" cy="${p1y}" r="4.5" fill="#16A34A" stroke="#FFFFFF" stroke-width="1" />
              <circle cx="${p2x}" cy="${p2y}" r="4.5" fill="#16A34A" stroke="#FFFFFF" stroke-width="1" />
            `;
          })()
        : "";

      const labelSvg = showLinkLabels
        ? `
          <g transform="translate(${lx}, ${ly})">
            <rect x="${-pillW / 2}" y="-12" width="${pillW}" height="24" rx="5"
              fill="${isPt ? "#FFFFFF" : "#0B1120"}"
              stroke="${isPt ? "#CBD5E1" : "#1E293B"}" stroke-width="1" />
            <text text-anchor="middle" dominant-baseline="central"
              fill="${isPt ? "#0F172A" : "#CBD5E1"}" font-size="10.5" font-family="JetBrains Mono, monospace">
              ${escapeXml(link.label)}
            </text>
          </g>
        `
        : "";

      return `<g>${lineSvg}${ptPortIndicators}${labelSvg}</g>`;
    })
    .join("");

  const nocTierColors: Record<TopoNode["tier"], { fill: string; stroke: string; badge: string }> = {
    wan: { fill: "#131C31", stroke: "#38BDF8", badge: "#38BDF8" },
    firewall: { fill: "#1A1625", stroke: "#F59E0B", badge: "#F59E0B" },
    core: { fill: "#0D2430", stroke: "#06B6D4", badge: "#22D3EE" },
    access: { fill: "#0F2420", stroke: "#10B981", badge: "#34D399" },
    vlan: { fill: "#0F172A", stroke: "#475569", badge: "#94A3B8" },
  };

  const nodesMarkup = nodes
    .map((node) => {
      if (isPt) {
        const displayLabel = node.label.length > 22 ? node.label.slice(0, 21) + "…" : node.label;
        const displaySub = node.sublabel.length > 24 ? node.sublabel.slice(0, 23) + "…" : node.sublabel;
        return `
          <g transform="translate(${node.x}, ${node.y})">
            ${getPtIconSvgMarkup(node.kind)}
            <rect x="-78" y="24" width="156" height="32" rx="4" fill="#FFFFFF" fill-opacity="0.92" stroke="#CBD5E1" stroke-width="0.8" />
            <text x="0" y="36" text-anchor="middle" fill="#0F172A" font-size="11.5" font-weight="700" font-family="Plus Jakarta Sans, sans-serif">${escapeXml(displayLabel)}</text>
            <text x="0" y="50" text-anchor="middle" fill="#475569" font-size="9.5" font-family="JetBrains Mono, monospace">${escapeXml(displaySub)}</text>
          </g>
        `;
      }

      const pal = nocTierColors[node.tier];
      const boxW = node.tier === "vlan" ? 156 : 184;
      const boxH = node.tier === "vlan" ? 58 : 62;
      const displayLabel = node.label.length > 20 ? node.label.slice(0, 19) + "…" : node.label;
      const displaySub = node.sublabel.length > 22 ? node.sublabel.slice(0, 21) + "…" : node.sublabel;

      return `
        <g transform="translate(${node.x - boxW / 2}, ${node.y - boxH / 2})">
          <rect width="${boxW}" height="${boxH}" rx="8" fill="${pal.fill}" stroke="${pal.stroke}" stroke-width="1.6" />
          <text x="${boxW / 2}" y="23" text-anchor="middle" fill="#F1F5F9" font-size="12" font-weight="600" font-family="Outfit, sans-serif">${escapeXml(displayLabel)}</text>
          <text x="${boxW / 2}" y="42" text-anchor="middle" fill="${pal.badge}" font-size="10" font-family="JetBrains Mono, monospace">${escapeXml(displaySub)}</text>
        </g>
      `;
    })
    .join("");

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">
    <defs>
      <pattern id="topo-grid" width="32" height="32" patternUnits="userSpaceOnUse">
        <path d="M 32 0 L 0 0 0 32" fill="none" stroke="${gridStroke}" stroke-width="1" />
      </pattern>
    </defs>
    <rect width="${width}" height="${height}" fill="${bgFill}" />
    <rect width="${width}" height="${height}" fill="url(#topo-grid)" />
    ${linksMarkup}
    ${nodesMarkup}
  </svg>`;
}

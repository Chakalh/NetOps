import {
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  VlsmSubnetRequest,
  VlsmSummary,
} from "../types/netops";
import { calculateVlsm, ipToUint32, parseCidr } from "./vlsm";

export interface HealthCheckItem {
  id: string;
  module: "Module 1 (VLSM)" | "Module 2 (Switching)" | "Module 2 (Pare-feu)" | "Module 2 (Serveur)";
  title: string;
  ok: boolean;
  detail: string;
  fixActionHint: string;
}

function parseAllowedVlansList(allowedStr: string): Set<number> {
  const result = new Set<number>();
  const parts = allowedStr.split(",").map((p) => p.trim()).filter(Boolean);
  for (const part of parts) {
    if (part.includes("-")) {
      const [aRaw, bRaw] = part.split("-").map((x) => Number(x.trim()));
      if (Number.isInteger(aRaw) && Number.isInteger(bRaw) && aRaw <= bRaw && bRaw - aRaw <= 4094) {
        for (let v = aRaw; v <= bRaw; v++) result.add(v);
      }
    } else {
      const n = Number(part);
      if (Number.isInteger(n) && n >= 1 && n <= 4094) result.add(n);
    }
  }
  return result;
}

export function evaluateScenarioHealth(
  vlsmSummary: VlsmSummary,
  switching: SwitchingConfigState,
  firewall: FirewallConfigState,
  server: ServerConfigState
): HealthCheckItem[] {
  const checks: HealthCheckItem[] = [];

  // 1. VLSM capacity check
  const vlsmOk = vlsmSummary.validBase && !vlsmSummary.hasOverflow && vlsmSummary.subnets.length > 0;
  checks.push({
    id: "vlsm-capacity",
    module: "Module 1 (VLSM)",
    title: "Capacité et découpage VLSM",
    ok: vlsmOk,
    detail: !vlsmSummary.validBase
      ? vlsmSummary.baseError || "Bloc CIDR parent invalide."
      : vlsmSummary.hasOverflow
        ? `Débordement : ${vlsmSummary.totalAllocatedAddresses} adresses allouées dépassent les ${vlsmSummary.totalParentAddresses} disponibles.`
        : `Découpage valide (${vlsmSummary.subnets.length} VLANs, ${vlsmSummary.usedPct}% utilisés).`,
    fixActionHint: "Élargissez le préfixe parent dans le Module 1 (ex: /24 vers /21 ou /16) ou réduisez le nombre d'hôtes.",
  });

  // 2. Trunk allowed VLANs check
  const trunks = switching.ports.filter((p) => p.mode === "trunk");
  let missingVlans: number[] = [];
  if (trunks.length > 0 && switching.vlans.length > 0) {
    const unionAllowed = new Set<number>();
    trunks.forEach((t) => {
      parseAllowedVlansList(t.allowedVlans).forEach((v) => unionAllowed.add(v));
    });
    missingVlans = switching.vlans
      .map((v) => v.vlanId)
      .filter((id) => !unionAllowed.has(id));
  }
  checks.push({
    id: "trunk-allowed-vlans",
    module: "Module 2 (Switching)",
    title: "VLANs autorisés sur le Trunk 802.1Q",
    ok: missingVlans.length === 0,
    detail:
      missingVlans.length === 0
        ? "Tous les VLANs configurés sont bien transportés sur le trunk uplink."
        : `VLAN(s) absent(s) du trunk : ${missingVlans.join(", ")} (trafic inter-VLAN coupé).`,
    fixActionHint: "Module 2 > Switching : ajoutez les ID VLAN manquants dans le champ « VLANs autorisés » du port trunk.",
  });

  // 3. Native VLAN check on trunk
  const nativeOnVlan1 = trunks.some((t) => t.nativeVlan === 1);
  checks.push({
    id: "trunk-native-vlan",
    module: "Module 2 (Switching)",
    title: "Sécurité VLAN Natif (anti VLAN-Hopping)",
    ok: !nativeOnVlan1,
    detail: nativeOnVlan1
      ? "Un port trunk utilise encore le VLAN natif par défaut (VLAN 1)."
      : "Aucun trunk n'utilise le VLAN 1 comme VLAN natif.",
    fixActionHint: `Module 2 > Switching : passez le VLAN Natif du trunk sur ${switching.managementVlan || 99} (ou un VLAN dédié).`,
  });

  // 4. Switch L2 & Management hardening
  const missingHardening: string[] = [];
  if (!switching.sshOnly) missingHardening.push("SSHv2");
  if (!switching.disableHttp) missingHardening.push("Désactivation HTTP");
  if (!switching.dhcpSnooping) missingHardening.push("DHCP Snooping");
  if (!switching.bpduGuard) missingHardening.push("BPDU Guard");
  checks.push({
    id: "switch-hardening",
    module: "Module 2 (Switching)",
    title: "Durcissement L2 & Administration Switch",
    ok: missingHardening.length === 0,
    detail:
      missingHardening.length === 0
        ? "SSHv2, HTTP désactivé, DHCP Snooping et BPDU Guard actifs."
        : `Protections désactivées : ${missingHardening.join(", ")}.`,
    fixActionHint: "Module 2 > Switching : cochez toutes les options de durcissement SSHv2, HTTP, DHCP Snooping et BPDU Guard.",
  });

  // 5. Server IP / Gateway alignment
  const srvNet = parseCidr(server.ipCidr);
  const srvIpUint = ipToUint32(server.ipCidr.split("/")[0]?.trim() || "");
  const srvGwUint = ipToUint32(server.gateway.trim());
  let gwOk = false;
  let gwDetail = "IP CIDR ou passerelle serveur invalide.";
  if (srvNet && srvIpUint !== null && srvGwUint !== null) {
    const blockSize = srvNet.prefix === 32 ? 1 : Math.pow(2, 32 - srvNet.prefix);
    const broadcastUint = (srvNet.networkUint + blockSize - 1) >>> 0;
    const inSubnet =
      srvGwUint > srvNet.networkUint &&
      srvGwUint < broadcastUint &&
      srvGwUint !== srvIpUint;
    // Also verify against matching switch SVI if same subnet
    const matchingSvi = switching.vlans.find((v) => {
      const parsedV = parseCidr(v.gatewayCidr);
      return parsedV && parsedV.networkUint === srvNet.networkUint && parsedV.prefix === srvNet.prefix;
    });
    const sviIp = matchingSvi ? matchingSvi.gatewayCidr.split("/")[0]?.trim() : null;
    if (!inSubnet) {
      gwDetail = `La passerelle ${server.gateway} n'appartient pas au sous-réseau ${srvNet.networkAddress}/${srvNet.prefix} du serveur.`;
    } else if (sviIp && sviIp !== server.gateway.trim()) {
      gwDetail = `La passerelle serveur (${server.gateway}) diffère de la SVI du switch (${sviIp}).`;
    } else {
      gwOk = true;
      gwDetail = `Passerelle ${server.gateway} cohérente avec le sous-réseau ${srvNet.networkAddress}/${srvNet.prefix}.`;
    }
  }
  checks.push({
    id: "server-gateway",
    module: "Module 2 (Serveur)",
    title: "Cohérence IP / Passerelle Serveur",
    ok: gwOk,
    detail: gwDetail,
    fixActionHint: "Module 2 > Serveur : alignez la passerelle du serveur sur la passerelle SVI du même sous-réseau.",
  });

  // 6. Server security (DNS & Linux SSH/firewall)
  const hasValidDns =
    server.dnsServers.trim().length > 0 && !server.dnsServers.includes("0.0.0.0");
  const linuxSshOk = server.platform !== "linux-bash" || server.sshPort !== 22;
  checks.push({
    id: "server-hardening",
    module: "Module 2 (Serveur)",
    title: "Résolution DNS & Durcissement Serveur",
    ok: hasValidDns && linuxSshOk,
    detail: !hasValidDns
      ? "Serveur DNS invalide ou manquant (0.0.0.0)."
      : !linuxSshOk
        ? "Le serveur Linux écoute encore sur le port SSH standard 22."
        : "DNS configuré et paramètres d'accès serveur durcis.",
    fixActionHint: "Module 2 > Serveur : renseignez un DNS valide et utilisez un port SSH durci (ex: 2222) sous Linux.",
  });

  // 7. Firewall NAT & DMZ isolation
  const hasWanNat = firewall.rules.some(
    (r) =>
      r.dstIntf === firewall.wanInterface &&
      r.action === "ACCEPT" &&
      r.nat
  );
  const hasBlockingLanDeny = firewall.rules.some(
    (r) =>
      r.srcIntf === firewall.lanInterface &&
      r.dstIntf === firewall.wanInterface &&
      (r.srcAddr === "NET_LAN" || r.srcAddr === "all") &&
      r.action === "DENY" &&
      r.service.toUpperCase() === "ALL"
  );
  const dmzAllowToLan = firewall.rules.some(
    (r) =>
      r.srcIntf === firewall.dmzInterface &&
      r.dstIntf === firewall.lanInterface &&
      r.action === "ACCEPT"
  );
  const fwOk = hasWanNat && !hasBlockingLanDeny && !dmzAllowToLan;
  checks.push({
    id: "firewall-policy",
    module: "Module 2 (Pare-feu)",
    title: "Politique NAT WAN & Isolation DMZ",
    ok: fwOk,
    detail: !hasWanNat
      ? "Aucune règle ACCEPT avec NAT actif vers le WAN (pas de sortie Internet RFC1918)."
      : hasBlockingLanDeny
        ? "Une règle DENY ALL bloque le trafic sortant LAN vers WAN."
        : dmzAllowToLan
          ? "Faille critique : la DMZ est autorisée à initier des flux vers le LAN interne."
          : "NAT sortant actif et cloisonnement DMZ vers LAN respecté.",
    fixActionHint: "Module 2 > Pare-feu : activez le NAT sur la règle LAN->WAN, supprimez tout DENY ALL bloquant et bloquez DMZ->LAN.",
  });

  // 8. IPsec overlap check
  const ipsecOverlap =
    firewall.enableIpsec &&
    firewall.ipsecLocalSubnet.trim() === firewall.ipsecRemoteSubnet.trim();
  checks.push({
    id: "ipsec-subnets",
    module: "Module 2 (Pare-feu)",
    title: "Sous-réseaux VPN IPsec distincts",
    ok: !ipsecOverlap,
    detail: ipsecOverlap
      ? `Conflit IPsec : le sous-réseau local (${firewall.ipsecLocalSubnet}) est identique au sous-réseau distant.`
      : firewall.enableIpsec
        ? `Tunnel ${firewall.ipsecName} sans chevauchement (${firewall.ipsecLocalSubnet} <-> ${firewall.ipsecRemoteSubnet}).`
        : "Tunnel IPsec désactivé (aucun conflit).",
    fixActionHint: "Module 2 > Pare-feu : différenciez le sous-réseau distant IPsec du sous-réseau local.",
  });

  return checks;
}

export function buildCorrectedConfiguration(
  baseCidr: string,
  vlsmRequests: VlsmSubnetRequest[],
  switching: SwitchingConfigState,
  firewall: FirewallConfigState,
  server: ServerConfigState
): {
  baseCidr: string;
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
} {
  // 1. Ensure parent CIDR accommodates all subnets
  let nextBaseCidr = baseCidr;
  let summary = calculateVlsm(nextBaseCidr, vlsmRequests);
  if (!summary.validBase || summary.hasOverflow) {
    const firstOctet = nextBaseCidr.split(".")[0] || "10";
    const secondOctet = nextBaseCidr.split(".")[1] || "20";
    if (firstOctet === "10" || firstOctet === "172") {
      nextBaseCidr = `${firstOctet}.${secondOctet}.0.0/16`;
    } else {
      nextBaseCidr = "192.168.0.0/20";
      summary = calculateVlsm(nextBaseCidr, vlsmRequests);
      if (summary.hasOverflow) {
        nextBaseCidr = "10.20.0.0/16";
      }
    }
    summary = calculateVlsm(nextBaseCidr, vlsmRequests);
  }

  // 2. Fix switching VLANs / trunk / hardening
  const nextVlans =
    summary.validBase && summary.subnets.length > 0 && switching.vlans.length === 0
      ? summary.subnets.map((s) => ({
          id: `fix-sv-${s.id}`,
          vlanId: s.vlanId,
          name: s.name,
          gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
        }))
      : switching.vlans;

  const allVlanIdsStr = nextVlans.map((v) => v.vlanId).join(",");
  const safeNative = switching.managementVlan && switching.managementVlan !== 1 ? switching.managementVlan : 99;
  const nextPorts = switching.ports.map((p) =>
    p.mode === "trunk"
      ? {
          ...p,
          allowedVlans: allVlanIdsStr || p.allowedVlans,
          nativeVlan: p.nativeVlan === 1 ? safeNative : p.nativeVlan,
        }
      : p
  );

  const nextSwitching: SwitchingConfigState = {
    ...switching,
    vlans: nextVlans,
    ports: nextPorts,
    sshOnly: true,
    disableHttp: true,
    dhcpSnooping: true,
    bpduGuard: true,
  };

  // 3. Fix server gateway & hardening
  const srvNet = parseCidr(server.ipCidr);
  let nextGateway = server.gateway;
  if (srvNet) {
    const matchingSvi = nextVlans.find((v) => {
      const pv = parseCidr(v.gatewayCidr);
      return pv && pv.networkUint === srvNet.networkUint && pv.prefix === srvNet.prefix;
    });
    if (matchingSvi) {
      nextGateway = matchingSvi.gatewayCidr.split("/")[0];
    } else {
      const parts = srvNet.networkAddress.split(".").map(Number);
      const candidateGw = `${parts[0]}.${parts[1]}.${parts[2]}.${Math.min(254, parts[3] + 1)}`;
      if (candidateGw !== server.ipCidr.split("/")[0]) {
        nextGateway = candidateGw;
      }
    }
  }
  const nextDns =
    !server.dnsServers.trim() || server.dnsServers.includes("0.0.0.0")
      ? `${server.ipCidr.split("/")[0]}, 1.1.1.1`
      : server.dnsServers;

  const nextServer: ServerConfigState = {
    ...server,
    gateway: nextGateway,
    dnsServers: nextDns,
    sshPort: server.platform === "linux-bash" && server.sshPort === 22 ? 2222 : server.sshPort,
  };

  // 4. Fix firewall NAT, DMZ isolation & IPsec
  const cleanedRules = firewall.rules
    .filter(
      (r) =>
        !(
          r.srcIntf === firewall.lanInterface &&
          r.dstIntf === firewall.wanInterface &&
          r.action === "DENY" &&
          r.service.toUpperCase() === "ALL"
        )
    )
    .map((r) => {
      if (r.dstIntf === firewall.wanInterface && r.action === "ACCEPT") {
        return { ...r, nat: true, log: true };
      }
      if (r.srcIntf === firewall.dmzInterface && r.dstIntf === firewall.lanInterface) {
        return { ...r, action: "DENY" as const, log: true };
      }
      return r;
    });

  if (!cleanedRules.some((r) => r.dstIntf === firewall.wanInterface && r.action === "ACCEPT" && r.nat)) {
    cleanedRules.unshift({
      id: `fix-wan-${Date.now()}`,
      name: "LAN_TO_WAN_INTERNET",
      srcIntf: firewall.lanInterface,
      dstIntf: firewall.wanInterface,
      srcAddr: "NET_LAN",
      dstAddr: "all",
      service: "HTTP,HTTPS,DNS",
      action: "ACCEPT",
      nat: true,
      log: true,
    });
  }

  let nextRemoteSubnet = firewall.ipsecRemoteSubnet;
  if (firewall.enableIpsec && firewall.ipsecLocalSubnet.trim() === firewall.ipsecRemoteSubnet.trim()) {
    nextRemoteSubnet = firewall.ipsecLocalSubnet.startsWith("10.250.")
      ? "10.251.0.0/16"
      : "10.250.0.0/16";
  }

  const nextFirewall: FirewallConfigState = {
    ...firewall,
    rules: cleanedRules,
    ipsecRemoteSubnet: nextRemoteSubnet,
  };

  return {
    baseCidr: nextBaseCidr,
    switching: nextSwitching,
    firewall: nextFirewall,
    server: nextServer,
  };
}

import {
  FirewallConfigState,
  ServerConfigState,
  SwitchVlanEntry,
  SwitchingConfigState,
} from "../types/netops";
import {
  formatIpv6,
  ipToUint32,
  parseCidr,
  parseIpv6,
  parseIpv6Cidr,
  prefixToMask,
  prefixToWildcard,
  uint32ToIp,
} from "./vlsm";

export interface GeneratedOutput {
  code: string;
  extension: string;
  filename: string;
  checklist: string[];
}

function sanitizeIdent(val: string, fallback = "netops"): string {
  const cleaned = (val || "").replace(/[^a-zA-Z0-9._:/-]/g, "").slice(0, 64);
  return cleaned || fallback;
}

function sanitizeHostnameToken(val: string, fallback = "netops"): string {
  const cleaned = (val || "")
    .replace(/[^a-zA-Z0-9._-]/g, "")
    .replace(/\.{2,}/g, ".")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, 64);
  return cleaned || fallback;
}

function sanitizeLinuxInterfaceName(val: string, fallback = "eth0"): string {
  const cleaned = (val || "")
    .replace(/[^a-zA-Z0-9._-]/g, "")
    .replace(/\.{2,}/g, ".")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, 32);
  return cleaned || fallback;
}

function sanitizeFilenameBase(val: string, fallback = "netops"): string {
  const cleaned = (val || "")
    .replace(/[^a-zA-Z0-9_-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48)
    .toLowerCase();
  return cleaned || fallback.toLowerCase();
}

function sanitizeInterfaceRange(val: string, fallback = "Gi0/1"): string {
  const cleaned = (val || "")
    .replace(/[\r\n\0`$"';|&<>()\\]/g, "")
    .replace(/[^a-zA-Z0-9._:/,\s-]/g, "")
    .trim()
    .slice(0, 64);
  return cleaned || fallback;
}

function sanitizeIpOrCidrToken(val: string, fallback = "192.168.1.1"): string {
  const cleaned = (val || "").replace(/[^0-9a-fA-F.:/]/g, "").slice(0, 48);
  return cleaned || fallback;
}

function sanitizeIpOnly(val: string, fallback = "192.168.1.1"): string {
  const withoutPrefix = (val || "").split("/")[0] || "";
  const cleaned = withoutPrefix.replace(/[^0-9a-fA-F.:]/g, "").slice(0, 45);
  return cleaned || fallback;
}

function sanitizeCliText(val: string, fallback = ""): string {
  const cleaned = (val || "")
    .replace(/[\r\n\0`$"';|&<>()\\^]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 96);
  return cleaned || fallback;
}

function sanitizePsLiteral(val: string, fallback = ""): string {
  const cleaned = (val || "")
    .replace(/[\r\n\0`$"';|&<>()\\]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 96);
  return cleaned || fallback;
}

function sanitizeInt(val: unknown, min: number, max: number, fallback: number): number {
  const n = Math.trunc(Number(val));
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return n;
}

function splitCidrHelper(cidr: string): { ip: string; prefix: number; mask: string; network: string; wildcard: string } {
  const trimmed = sanitizeIpOrCidrToken(cidr.trim(), "192.168.1.1/24");
  const [ipPart, prefixPart] = trimmed.split("/");
  const prefix = Math.min(32, Math.max(1, Number(prefixPart) || 24));
  const parsed = parseCidr(trimmed);
  return {
    ip: sanitizeIpOrCidrToken(ipPart || "192.168.1.1", "192.168.1.1"),
    prefix,
    mask: prefixToMask(prefix),
    network: parsed ? parsed.networkAddress : sanitizeIpOrCidrToken(ipPart || "192.168.1.0", "192.168.1.0"),
    wildcard: prefixToWildcard(prefix),
  };
}

function sanitizeIpv6OrCidrToken(val: string, fallback = "fd10:20:10::1/64"): string {
  const cleaned = (val || "").replace(/[^0-9a-fA-F:/]/g, "").slice(0, 52);
  return cleaned || fallback;
}

function buildDefaultVlanIpv6(vlanId: number): string {
  const hex = Math.max(1, Math.min(4094, Math.trunc(vlanId))).toString(16);
  return `fd10:20:${hex}::1/64`;
}

function splitIpv6CidrHelper(
  cidr: string,
  fallback = "fd10:20:10::1/64"
): { ip: string; prefix: number; fullCidr: string; networkCidr: string } {
  const cleaned = sanitizeIpv6OrCidrToken(cidr.trim(), fallback);
  const slashIdx = cleaned.indexOf("/");
  const fallbackIp = fallback.split("/")[0] || "fd10:20:10::1";
  const ip = slashIdx === -1 ? cleaned : cleaned.slice(0, slashIdx) || fallbackIp;
  const rawPrefix = slashIdx === -1 ? 64 : Number(cleaned.slice(slashIdx + 1));
  const prefix = Number.isInteger(rawPrefix) && rawPrefix >= 1 && rawPrefix <= 128 ? rawPrefix : 64;
  const fullCidr = `${ip}/${prefix}`;
  const parsed = prefix >= 32 && prefix <= 64 ? parseIpv6Cidr(fullCidr) : null;
  return {
    ip,
    prefix,
    fullCidr,
    networkCidr: parsed ? `${parsed.networkAddress}/${parsed.prefix}` : fullCidr,
  };
}

function deriveIpv6GwFromCidr(cidr: string, fallback = "2001:db8:100::1"): string {
  const parsed = parseIpv6Cidr(cidr);
  if (!parsed) return fallback;
  const addr = parseIpv6(cidr.split("/")[0] || "");
  const gw = parsed.networkBigInt + 1n;
  if (addr !== null && addr === gw) {
    return formatIpv6(parsed.networkBigInt + 0xfffen);
  }
  return formatIpv6(gw);
}

export function generateSwitchingConfig(state: SwitchingConfigState): GeneratedOutput {
  const safeHostname = sanitizeHostnameToken(state.hostname, "SW-CORE");
  const safeDomain = sanitizeHostnameToken(state.domainName, "corp.local");
  const safeMgmtVlan = sanitizeInt(state.managementVlan, 1, 4094, 99);
  const safeMgmtCidr = sanitizeIpOrCidrToken(state.managementIpCidr, "10.20.99.1/24");
  const safeUplink = sanitizeInterfaceRange(state.uplinkInterface, "Gi0/24");
  const safeDefaultGw = sanitizeIpOnly(state.defaultGateway, "10.20.99.254");
  const mgmt = splitCidrHelper(safeMgmtCidr);

  const enableIpv6 = Boolean(state.enableIpv6);
  const mgmtVlanEntry = state.vlans.find((v) => sanitizeInt(v.vlanId, 1, 4094, 10) === safeMgmtVlan);
  const mgmtV6 = splitIpv6CidrHelper(
    mgmtVlanEntry?.ipv6Cidr || "",
    buildDefaultVlanIpv6(safeMgmtVlan)
  );
  const firstLanV6 = splitIpv6CidrHelper(
    state.vlans[0]?.ipv6Cidr || "",
    buildDefaultVlanIpv6(state.vlans[0]?.vlanId || 10)
  );
  const defaultIpv6Gw = deriveIpv6GwFromCidr(firstLanV6.fullCidr, "fd10:20:10::fe");

  if (state.vendor === "cisco-ios") {
    const lines: string[] = [
      `! Configuration Cisco IOS générée par NetOps TSSR Studio`,
      `configure terminal`,
      `hostname ${safeHostname}`,
      `ip domain-name ${safeDomain}`,
      `service password-encryption`,
      `no ip domain-lookup`,
      ...(enableIpv6 ? [`ipv6 unicast-routing`] : []),
      `!`,
      `! Durcissement comptes & accès SSHv2`,
      `enable secret <MOT_DE_PASSE_ENABLE_FORT>`,
      `username netadmin privilege 15 secret <MOT_DE_PASSE_ADMIN>`,
      state.sshOnly ? `crypto key generate rsa modulus 2048` : `! RSA non généré`,
      state.sshOnly ? `ip ssh version 2` : `! SSHv2 recommandé`,
      `ip ssh time-out 60`,
      `ip ssh authentication-retries 3`,
      state.disableHttp ? `no ip http server\nno ip http secure-server` : `ip http secure-server`,
      `banner motd ^C ACCES RESTREINT - MAINTENANCE RESEAU UNIQUEMENT ^C`,
      `!`,
    ];

    if (state.dhcpSnooping && state.vlans.length > 0) {
      const vlanIds = state.vlans.map((v) => sanitizeInt(v.vlanId, 1, 4094, 1)).join(",");
      lines.push(`! Protection DHCP Snooping & Spanning-Tree`);
      lines.push(`ip dhcp snooping`);
      lines.push(`ip dhcp snooping vlan ${vlanIds}`);
      lines.push(`no ip dhcp snooping information option`);
    }
    if (state.bpduGuard) {
      lines.push(`spanning-tree mode rapid-pvst`);
      lines.push(`spanning-tree portfast bpduguard default`);
    }

    lines.push(`!`);
    lines.push(`! Création des VLANs`);
    for (const v of state.vlans) {
      const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
      const vname = sanitizeIdent(v.name.replace(/\s+/g, "_").toUpperCase(), `VLAN_${vid}`);
      lines.push(`vlan ${vid}`);
      lines.push(` name ${vname}`);
    }

    lines.push(`!`);
    lines.push(`! Interface de Management`);
    lines.push(`interface Vlan${safeMgmtVlan}`);
    lines.push(` description MANAGEMENT_SWITCH`);
    lines.push(` ip address ${mgmt.ip} ${mgmt.mask}`);
    if (enableIpv6) {
      lines.push(` ipv6 address ${mgmtV6.fullCidr}`);
      lines.push(` ipv6 enable`);
    }
    lines.push(` no shutdown`);

    if (state.routingMode === "svi") {
      lines.push(`!`);
      lines.push(`! Routage Inter-VLAN (SVI Niveau 3)`);
      lines.push(`ip routing`);
      for (const v of state.vlans) {
        const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
        if (vid === safeMgmtVlan) continue;
        const g = splitCidrHelper(v.gatewayCidr);
        const vdesc = sanitizeIdent(v.name.replace(/\s+/g, "_"), `VLAN_${vid}`);
        lines.push(`interface Vlan${vid}`);
        lines.push(` description GW_${vdesc}`);
        lines.push(` ip address ${g.ip} ${g.mask}`);
        if (enableIpv6) {
          const v6 = splitIpv6CidrHelper(v.ipv6Cidr || "", buildDefaultVlanIpv6(vid));
          lines.push(` ipv6 address ${v6.fullCidr}`);
          lines.push(` ipv6 enable`);
          if (state.routingProtocol === "ospf") {
            lines.push(` ipv6 ospf 1 area 0`);
          }
        }
        lines.push(` no shutdown`);
      }
    } else {
      lines.push(`!`);
      lines.push(`! Sous-interfaces Router-on-a-Stick (${safeUplink})`);
      lines.push(`interface ${safeUplink}`);
      lines.push(` no shutdown`);
      for (const v of state.vlans) {
        const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
        const g = splitCidrHelper(v.gatewayCidr);
        const vdesc = sanitizeIdent(v.name.replace(/\s+/g, "_"), `VLAN_${vid}`);
        lines.push(`interface ${safeUplink}.${vid}`);
        lines.push(` description ROAS_${vdesc}`);
        lines.push(` encapsulation dot1Q ${vid}`);
        lines.push(` ip address ${g.ip} ${g.mask}`);
        if (enableIpv6) {
          const v6 = splitIpv6CidrHelper(v.ipv6Cidr || "", buildDefaultVlanIpv6(vid));
          lines.push(` ipv6 address ${v6.fullCidr}`);
          lines.push(` ipv6 enable`);
        }
      }
    }

    lines.push(`!`);
    lines.push(`! Attribution des Ports`);
    for (const p of state.ports) {
      const safeRange = sanitizeInterfaceRange(p.interfaceRange, "Gi0/1");
      const safeDesc = sanitizeCliText(p.description || "");
      const isRange = safeRange.includes("-") || safeRange.includes(",");
      lines.push(isRange ? `interface range ${safeRange}` : `interface ${safeRange}`);
      if (safeDesc) lines.push(` description ${safeDesc}`);
      if (p.mode === "access") {
        const pvid = sanitizeInt(p.vlanId, 1, 4094, 10);
        const pmax = sanitizeInt(p.maxMac, 1, 1024, 2);
        lines.push(` switchport mode access`);
        lines.push(` switchport access vlan ${pvid}`);
        lines.push(` spanning-tree portfast`);
        if (p.portSecurity) {
          lines.push(` switchport port-security`);
          lines.push(` switchport port-security maximum ${pmax}`);
          lines.push(` switchport port-security violation restrict`);
          lines.push(` switchport port-security mac-address sticky`);
        }
      } else {
        const natVlan = sanitizeInt(p.nativeVlan, 1, 4094, 1);
        const allowed = sanitizeInterfaceRange(p.allowedVlans, "10,20,99");
        lines.push(` switchport trunk encapsulation dot1q`);
        lines.push(` switchport mode trunk`);
        lines.push(` switchport trunk native vlan ${natVlan}`);
        lines.push(` switchport trunk allowed vlan ${allowed}`);
        if (state.dhcpSnooping) {
          lines.push(` ip dhcp snooping trust`);
        }
      }
      lines.push(` no shutdown`);
    }

    lines.push(`!`);
    lines.push(`! Routage`);
    if (state.routingProtocol === "static") {
      lines.push(`ip route 0.0.0.0 0.0.0.0 ${safeDefaultGw}`);
      if (enableIpv6) {
        lines.push(`ipv6 route ::/0 ${defaultIpv6Gw}`);
      }
    } else {
      lines.push(`router ospf 1`);
      lines.push(` router-id ${mgmt.ip}`);
      for (const v of state.vlans) {
        const g = splitCidrHelper(v.gatewayCidr);
        lines.push(` network ${g.network} ${g.wildcard} area 0`);
      }
      lines.push(` default-information originate`);
      if (enableIpv6) {
        lines.push(`ipv6 router ospf 1`);
        lines.push(` router-id ${mgmt.ip}`);
        lines.push(` default-information originate`);
      }
    }

    lines.push(`!`);
    lines.push(`! Sécurisation Console & VTY`);
    lines.push(`line con 0`);
    lines.push(` login local`);
    lines.push(` logging synchronous`);
    lines.push(` exec-timeout 5 0`);
    lines.push(`line vty 0 15`);
    lines.push(` login local`);
    lines.push(state.sshOnly ? ` transport input ssh` : ` transport input ssh`);
    lines.push(` exec-timeout 10 0`);
    lines.push(`end`);
    lines.push(`write memory`);

    return {
      code: lines.join("\n"),
      extension: "cfg",
      filename: `${sanitizeFilenameBase(safeHostname, "sw-core")}-cisco-ios.cfg`,
      checklist: [
        "Vérifier la table des VLANs : show vlan brief",
        "Contrôler l'état des trunks et VLAN natif : show interfaces trunk",
        "Valider les accès SSHv2 et l'absence de Telnet : show ip ssh",
        "Vérifier les baux protégés DHCP Snooping : show ip dhcp snooping",
        "Tester le routage et les routes OSPF/statiques : show ip route",
        ...(enableIpv6 ? ["Contrôler les interfaces et routes IPv6 : show ipv6 interface brief && show ipv6 route"] : []),
      ],
    };
  }

  if (state.vendor === "aruba-cx") {
    const lines: string[] = [
      `! Configuration HPE ArubaOS-CX générée par NetOps TSSR Studio`,
      `configure`,
      `hostname ${safeHostname}`,
      `domain-name ${safeDomain}`,
      `user admin group administrators password plaintext <MOT_DE_PASSE_ADMIN>`,
      state.sshOnly ? `ssh server vrf default` : `! SSH recommandé`,
      state.disableHttp ? `no https-server vrf default` : `https-server vrf default`,
      state.dhcpSnooping ? `dhcpv4-snooping` : `! DHCP snooping désactivé`,
      state.bpduGuard ? `spanning-tree` : `! Spanning-Tree`,
      `!`,
    ];

    for (const v of state.vlans) {
      const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
      const vname = sanitizeIdent(v.name.replace(/\s+/g, "_"), `VLAN_${vid}`);
      lines.push(`vlan ${vid}`);
      lines.push(`    name ${vname}`);
    }

    lines.push(`!`);
    lines.push(`interface vlan ${safeMgmtVlan}`);
    lines.push(`    description MANAGEMENT`);
    lines.push(`    ip address ${safeMgmtCidr}`);
    if (enableIpv6) {
      lines.push(`    ipv6 address ${mgmtV6.fullCidr}`);
    }
    lines.push(`    no shutdown`);

    if (state.routingMode === "svi") {
      for (const v of state.vlans) {
        const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
        if (vid === safeMgmtVlan) continue;
        const vdesc = sanitizeIdent(v.name.replace(/\s+/g, "_"), `VLAN_${vid}`);
        lines.push(`interface vlan ${vid}`);
        lines.push(`    description GW_${vdesc}`);
        lines.push(`    ip address ${sanitizeIpOrCidrToken(v.gatewayCidr, "10.0.0.1/24")}`);
        if (enableIpv6) {
          const v6 = splitIpv6CidrHelper(v.ipv6Cidr || "", buildDefaultVlanIpv6(vid));
          lines.push(`    ipv6 address ${v6.fullCidr}`);
        }
        lines.push(`    no shutdown`);
      }
    }

    lines.push(`!`);
    for (const p of state.ports) {
      const safeRange = sanitizeInterfaceRange(p.interfaceRange, "1/1/1");
      const safeDesc = sanitizeCliText(p.description || "");
      lines.push(`interface ${safeRange}`);
      if (safeDesc) lines.push(`    description ${safeDesc}`);
      lines.push(`    no routing`);
      if (p.mode === "access") {
        const pvid = sanitizeInt(p.vlanId, 1, 4094, 10);
        const pmax = sanitizeInt(p.maxMac, 1, 1024, 2);
        lines.push(`    vlan access ${pvid}`);
        if (state.bpduGuard) {
          lines.push(`    spanning-tree bpdu-guard`);
          lines.push(`    spanning-tree port-type admin-edge`);
        }
        if (p.portSecurity) {
          lines.push(`    port-access port-security`);
          lines.push(`    port-access port-security client-limit ${pmax}`);
        }
      } else {
        lines.push(`    vlan trunk native ${sanitizeInt(p.nativeVlan, 1, 4094, 1)}`);
        lines.push(`    vlan trunk allowed ${sanitizeInterfaceRange(p.allowedVlans, "10,20")}`);
        if (state.dhcpSnooping) lines.push(`    dhcpv4-snooping trust`);
      }
      lines.push(`    no shutdown`);
    }

    lines.push(`!`);
    if (state.routingProtocol === "static") {
      lines.push(`ip route 0.0.0.0/0 ${safeDefaultGw}`);
      if (enableIpv6) {
        lines.push(`ipv6 route ::/0 ${defaultIpv6Gw}`);
      }
    } else {
      lines.push(`router ospf 1`);
      lines.push(`    router-id ${mgmt.ip}`);
      lines.push(`    area 0.0.0.0`);
      for (const v of state.vlans) {
        lines.push(`interface vlan ${sanitizeInt(v.vlanId, 1, 4094, 10)}`);
        lines.push(`    ip ospf 1 area 0.0.0.0`);
      }
      if (enableIpv6) {
        lines.push(`router ospfv3 1`);
        lines.push(`    router-id ${mgmt.ip}`);
        lines.push(`    area 0.0.0.0`);
        for (const v of state.vlans) {
          lines.push(`interface vlan ${sanitizeInt(v.vlanId, 1, 4094, 10)}`);
          lines.push(`    ipv6 ospfv3 1 area 0.0.0.0`);
        }
      }
    }
    lines.push(`end`);
    lines.push(`write memory`);

    return {
      code: lines.join("\n"),
      extension: "cfg",
      filename: `${sanitizeFilenameBase(safeHostname, "sw-core")}-aruba-cx.cfg`,
      checklist: [
        "Contrôler les VLANs et ports associés : show vlan",
        "Vérifier les interfaces L3 / SVI : show ip interface brief",
        "Valider Spanning-Tree et BPDU Guard : show spanning-tree",
        "Vérifier le routage et les voisins OSPF : show ip route / show ip ospf neighbors",
        ...(enableIpv6 ? ["Vérifier les adresses et routes IPv6 : show ipv6 interface brief"] : []),
      ],
    };
  }

  // MikroTik RouterOS
  const lines: string[] = [
    `# Configuration MikroTik RouterOS v7 générée par NetOps TSSR Studio`,
    `/system identity set name=${safeHostname}`,
    `/interface bridge add name=bridge-lan vlan-filtering=no`,
    ``,
    `# Durcissement services (SSH uniquement)`,
    `/ip service disable telnet,ftp,www,api,api-ssl`,
    `/ip service set ssh disabled=no port=22`,
    `/ip ssh set strong-crypto=yes`,
    ``,
    `# Interfaces VLAN & Adressage SVI`,
  ];

  for (const v of state.vlans) {
    const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
    const vName = `vlan${vid}-${v.name.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 24) || "net"}`;
    lines.push(`/interface vlan add interface=bridge-lan name=${vName} vlan-id=${vid}`);
    lines.push(`/ip address add address=${sanitizeIpOrCidrToken(v.gatewayCidr, "10.0.0.1/24")} interface=${vName}`);
    if (enableIpv6) {
      const v6 = splitIpv6CidrHelper(v.ipv6Cidr || "", buildDefaultVlanIpv6(vid));
      lines.push(`/ipv6 address add address=${v6.fullCidr} interface=${vName} advertise=yes`);
    }
  }

  lines.push(``);
  lines.push(`# Ports Bridge & Tagging VLAN`);
  for (const p of state.ports) {
    const safeRange = sanitizeIdent(p.interfaceRange, "ether1");
    if (p.mode === "access") {
      const pvid = sanitizeInt(p.vlanId, 1, 4094, 10);
      lines.push(`/interface bridge port add bridge=bridge-lan interface=${safeRange} pvid=${pvid} frame-types=admit-only-untagged-and-priority-tagged`);
      lines.push(`/interface bridge vlan add bridge=bridge-lan tagged=bridge-lan untagged=${safeRange} vlan-ids=${pvid}`);
    } else {
      const natVlan = sanitizeInt(p.nativeVlan, 1, 4094, 1);
      const allowed = sanitizeInterfaceRange(p.allowedVlans, "10,20");
      lines.push(`/interface bridge port add bridge=bridge-lan interface=${safeRange} pvid=${natVlan}`);
      lines.push(`/interface bridge vlan add bridge=bridge-lan tagged=bridge-lan,${safeRange} vlan-ids=${allowed}`);
    }
  }

  lines.push(`/interface bridge set bridge-lan vlan-filtering=yes`);
  lines.push(``);
  lines.push(`# Routage`);
  if (state.routingProtocol === "static") {
    lines.push(`/ip route add dst-address=0.0.0.0/0 gateway=${safeDefaultGw}`);
    if (enableIpv6) {
      lines.push(`/ipv6 route add dst-address=::/0 gateway=${defaultIpv6Gw}`);
    }
  } else {
    lines.push(`/routing ospf instance add name=ospf-core router-id=${mgmt.ip}`);
    lines.push(`/routing ospf area add instance=ospf-core name=backbone area-id=0.0.0.0`);
    for (const v of state.vlans) {
      const g = splitCidrHelper(v.gatewayCidr);
      lines.push(`/routing ospf interface-template add area=backbone networks=${g.network}/${g.prefix}`);
    }
    if (enableIpv6) {
      lines.push(`/routing ospf instance add name=ospf-v3 version=3 router-id=${mgmt.ip}`);
      lines.push(`/routing ospf area add instance=ospf-v3 name=backbone-v3 area-id=0.0.0.0`);
    }
  }

  return {
    code: lines.join("\n"),
    extension: "rsc",
    filename: `${sanitizeFilenameBase(safeHostname, "sw-core")}-mikrotik.rsc`,
    checklist: [
      "Vérifier le filtrage VLAN sur le bridge : /interface bridge vlan print",
      "Contrôler les adresses IP et interfaces VLAN : /ip address print",
      "Valider la désactivation des services non chiffrés : /ip service print",
      "Vérifier la table de routage : /ip route print",
      ...(enableIpv6 ? ["Contrôler les préfixes IPv6 annoncés : /ipv6 address print && /ipv6 nd print"] : []),
    ],
  };
}

export function generateFirewallConfig(state: FirewallConfigState): GeneratedOutput {
  const safeHostname = sanitizeHostnameToken(state.hostname, "FW-EDGE");
  const safeWanIntf = sanitizeIdent(state.wanInterface, "wan1");
  const safeLanIntf = sanitizeIdent(state.lanInterface, "lan");
  const safeDmzIntf = sanitizeIdent(state.dmzInterface, "dmz");
  const safeWanGw = sanitizeIpOnly(state.wanGateway, "198.51.100.254");
  const safeIpsecName = sanitizeHostnameToken(state.ipsecName, "VPN-SITE2");
  const safeIpsecPeer = sanitizeIpOnly(state.ipsecRemotePeer, "203.0.113.10");
  const safeIpsecPsk = sanitizeCliText(state.ipsecPskPlaceholder || "<PSK_FORTE>", "<PSK_FORTE>");
  const safeIpsecLocal = sanitizeIpOrCidrToken(state.ipsecLocalSubnet, "10.20.0.0/16");
  const safeIpsecRemote = sanitizeIpOrCidrToken(state.ipsecRemoteSubnet, "10.30.0.0/16");

  const wan = splitCidrHelper(state.wanIpCidr);
  const lan = splitCidrHelper(state.lanIpCidr);
  const dmz = splitCidrHelper(state.dmzIpCidr);
  const enableIpv6 = Boolean(state.enableIpv6);
  const wanV6 = splitIpv6CidrHelper(state.wanIpv6Cidr || "", "2001:db8:100::2/64");
  const lanV6 = splitIpv6CidrHelper(state.lanIpv6Cidr || "", "fd10:20:10::1/64");
  const dmzV6 = splitIpv6CidrHelper(state.dmzIpv6Cidr || "", "fd10:20:50::1/64");
  const wanV6Gw = deriveIpv6GwFromCidr(wanV6.fullCidr, "2001:db8:100::1");

  if (state.vendor === "fortigate") {
    const lines: string[] = [
      `# Configuration FortiGate FortiOS générée par NetOps TSSR Studio`,
      `config system global`,
      `    set hostname "${safeHostname}"`,
      `    set admintimeout 10`,
      `end`,
      ``,
      `config system interface`,
      `    edit "${safeWanIntf}"`,
      `        set alias "WAN"`,
      `        set mode static`,
      `        set ip ${wan.ip} ${wan.mask}`,
      `        set allowaccess ping`,
      ...(enableIpv6
        ? [
            `        config ipv6`,
            `            set ip6-address ${wanV6.fullCidr}`,
            `            set ip6-allowaccess ping`,
            `        end`,
          ]
        : []),
      `    next`,
      `    edit "${safeLanIntf}"`,
      `        set alias "LAN"`,
      `        set mode static`,
      `        set ip ${lan.ip} ${lan.mask}`,
      `        set allowaccess ping https ssh`,
      ...(enableIpv6
        ? [
            `        config ipv6`,
            `            set ip6-address ${lanV6.fullCidr}`,
            `            set ip6-allowaccess ping https ssh`,
            `        end`,
          ]
        : []),
      `    next`,
      `    edit "${safeDmzIntf}"`,
      `        set alias "DMZ"`,
      `        set mode static`,
      `        set ip ${dmz.ip} ${dmz.mask}`,
      `        set allowaccess ping`,
      ...(enableIpv6
        ? [
            `        config ipv6`,
            `            set ip6-address ${dmzV6.fullCidr}`,
            `            set ip6-allowaccess ping`,
            `        end`,
          ]
        : []),
      `    next`,
      `end`,
      ``,
      `config router static`,
      `    edit 1`,
      `        set gateway ${safeWanGw}`,
      `        set device "${safeWanIntf}"`,
      `    next`,
      `end`,
      ``,
      ...(enableIpv6
        ? [
            `config router static6`,
            `    edit 1`,
            `        set gateway ${wanV6Gw}`,
            `        set device "${safeWanIntf}"`,
            `    next`,
            `end`,
            ``,
          ]
        : []),
      `config firewall address`,
      `    edit "NET_LAN"`,
      `        set subnet ${lan.network} ${lan.mask}`,
      `    next`,
      `    edit "NET_DMZ"`,
      `        set subnet ${dmz.network} ${dmz.mask}`,
      `    next`,
      `end`,
      ``,
      ...(enableIpv6
        ? [
            `config firewall address6`,
            `    edit "NET_LAN_V6"`,
            `        set ip6 ${lanV6.networkCidr}`,
            `    next`,
            `    edit "NET_DMZ_V6"`,
            `        set ip6 ${dmzV6.networkCidr}`,
            `    next`,
            `end`,
            ``,
          ]
        : []),
    ];

    if (state.dnatRules.length > 0) {
      lines.push(`config firewall vip`);
      for (const vip of state.dnatRules) {
        const vipProto = vip.protocol?.toLowerCase() === "udp" ? "udp" : "tcp";
        lines.push(`    edit "${sanitizeCliText(vip.name, "VIP")}"`);
        lines.push(`        set extip ${sanitizeIpOrCidrToken(vip.externalIp, wan.ip)}`);
        lines.push(`        set mappedip "${sanitizeIpOrCidrToken(vip.internalIp, "10.20.2.10")}"`);
        lines.push(`        set extintf "${safeWanIntf}"`);
        lines.push(`        set portforward enable`);
        lines.push(`        set protocol ${vipProto}`);
        lines.push(`        set extport ${sanitizeInt(vip.externalPort, 1, 65535, 443)}`);
        lines.push(`        set mappedport ${sanitizeInt(vip.internalPort, 1, 65535, 443)}`);
        lines.push(`    next`);
      }
      lines.push(`end\n`);
    }

    lines.push(`config firewall policy`);
    state.rules.forEach((r, idx) => {
      lines.push(`    edit ${idx + 1}`);
      lines.push(`        set name "${sanitizeCliText(r.name, `Rule_${idx + 1}`)}"`);
      lines.push(`        set srcintf "${sanitizeIdent(r.srcIntf, "any")}"`);
      lines.push(`        set dstintf "${sanitizeIdent(r.dstIntf, "any")}"`);
      lines.push(`        set srcaddr "${sanitizeIdent(r.srcAddr, "all")}"`);
      lines.push(`        set dstaddr "${sanitizeIdent(r.dstAddr, "all")}"`);
      lines.push(`        set action ${r.action === "ACCEPT" ? "accept" : "deny"}`);
      lines.push(`        set schedule "always"`);
      lines.push(`        set service "${sanitizeIdent(r.service, "ALL")}"`);
      if (r.nat) lines.push(`        set nat enable`);
      if (r.log) lines.push(`        set logtraffic all`);
      lines.push(`    next`);
    });
    lines.push(`end`);

    if (enableIpv6) {
      lines.push(``);
      lines.push(`config firewall policy6`);
      state.rules.forEach((r, idx) => {
        const srcAddr6 =
          r.srcAddr === "NET_LAN"
            ? "NET_LAN_V6"
            : r.srcAddr === "NET_DMZ"
              ? "NET_DMZ_V6"
              : r.srcAddr === "all"
                ? "all"
                : sanitizeIdent(r.srcAddr, "all");
        const dstAddr6 =
          r.dstAddr === "NET_LAN"
            ? "NET_LAN_V6"
            : r.dstAddr === "NET_DMZ"
              ? "NET_DMZ_V6"
              : r.dstAddr === "all"
                ? "all"
                : sanitizeIdent(r.dstAddr, "all");
        lines.push(`    edit ${idx + 1}`);
        lines.push(`        set name "${sanitizeCliText(r.name, `Rule_${idx + 1}`)}_V6"`);
        lines.push(`        set srcintf "${sanitizeIdent(r.srcIntf, "any")}"`);
        lines.push(`        set dstintf "${sanitizeIdent(r.dstIntf, "any")}"`);
        lines.push(`        set srcaddr "${srcAddr6}"`);
        lines.push(`        set dstaddr "${dstAddr6}"`);
        lines.push(`        set action ${r.action === "ACCEPT" ? "accept" : "deny"}`);
        lines.push(`        set schedule "always"`);
        lines.push(`        set service "${sanitizeIdent(r.service, "ALL")}"`);
        if (r.log) lines.push(`        set logtraffic all`);
        lines.push(`    next`);
      });
      lines.push(`end`);
    }

    if (state.enableIpsec) {
      const localSub = splitCidrHelper(safeIpsecLocal);
      const remoteSub = splitCidrHelper(safeIpsecRemote);
      lines.push(``);
      lines.push(`# Tunnel VPN IPsec Site-à-Site (${safeIpsecName})`);
      lines.push(`config vpn ipsec phase1-interface`);
      lines.push(`    edit "${safeIpsecName}"`);
      lines.push(`        set interface "${safeWanIntf}"`);
      lines.push(`        set ike-version 2`);
      lines.push(`        set peertype any`);
      lines.push(`        set net-device disable`);
      lines.push(`        set proposal aes256-sha256`);
      lines.push(`        set dhgrp 14`);
      lines.push(`        set remote-gw ${safeIpsecPeer}`);
      lines.push(`        set psksecret "${safeIpsecPsk}"`);
      lines.push(`    next`);
      lines.push(`end`);
      lines.push(`config vpn ipsec phase2-interface`);
      lines.push(`    edit "${safeIpsecName}-p2"`);
      lines.push(`        set phase1name "${safeIpsecName}"`);
      lines.push(`        set proposal aes256-sha256`);
      lines.push(`        set dhgrp 14`);
      lines.push(`        set src-subnet ${localSub.network} ${localSub.mask}`);
      lines.push(`        set dst-subnet ${remoteSub.network} ${remoteSub.mask}`);
      lines.push(`    next`);
      lines.push(`end`);
    }

    return {
      code: lines.join("\n"),
      extension: "cfg",
      filename: `${sanitizeFilenameBase(safeHostname, "fw-edge")}-fortios.cfg`,
      checklist: [
        "Vérifier l'état des interfaces et IP : get system interface physical",
        "Contrôler la table de routage et passerelle WAN : get router info routing-table all",
        "Inspecter les sessions actives et le NAT : diagnose sys session list",
        state.enableIpsec
          ? "Valider la montée Phase 1 & Phase 2 IPsec : get vpn ipsec tunnel summary"
          : "Tester le filtrage et la journalisation sur FortiAnalyzer/Syslog",
        ...(enableIpv6 ? ["Contrôler la table de routage et politiques IPv6 : get router info6 routing-table"] : []),
      ],
    };
  }

  // pfSense / OPNsense CLI / XML-like pfctl & configuration blueprint
  const lines: string[] = [
    `# Configuration pfSense / OPNsense (Plan d'application & règles pfctl)`,
    `# Hostname : ${safeHostname}`,
    `# Interfaces :`,
    `#   WAN (${safeWanIntf}) : ${sanitizeIpOrCidrToken(state.wanIpCidr)} | Gateway : ${safeWanGw}`,
    `#   LAN (${safeLanIntf}) : ${sanitizeIpOrCidrToken(state.lanIpCidr)}`,
    `#   DMZ (${safeDmzIntf}) : ${sanitizeIpOrCidrToken(state.dmzIpCidr)}`,
    ...(enableIpv6
      ? [
          `# Interfaces IPv6 (Dual-Stack) :`,
          `#   WAN6 (${safeWanIntf}) : ${wanV6.fullCidr} | Gateway6 : ${wanV6Gw}`,
          `#   LAN6 (${safeLanIntf}) : ${lanV6.fullCidr}`,
          `#   DMZ6 (${safeDmzIntf}) : ${dmzV6.fullCidr}`,
        ]
      : []),
    ``,
    `# Règles de filtrage pf (à importer dans Firewall > Rules)`,
  ];

  state.rules.forEach((r) => {
    const pfAction = r.action === "ACCEPT" ? "pass in quick" : "block in quick";
    const logFlag = r.log ? "log" : "";
    const srcIntf = sanitizeIdent(r.srcIntf, "lan");
    const srcAddr = r.srcAddr === "all" ? "any" : sanitizeIdent(r.srcAddr, "any");
    const dstAddr = r.dstAddr === "all" ? "any" : sanitizeIdent(r.dstAddr, "any");
    lines.push(
      `${pfAction} ${logFlag} on ${srcIntf} inet from ${srcAddr} to ${dstAddr} label "${sanitizeCliText(r.name, "rule")}" # Service: ${sanitizeCliText(r.service, "ALL")}`
    );
    if (enableIpv6) {
      const srcAddr6 =
        r.srcAddr === "NET_LAN" ? lanV6.networkCidr : r.srcAddr === "NET_DMZ" ? dmzV6.networkCidr : srcAddr;
      const dstAddr6 =
        r.dstAddr === "NET_LAN" ? lanV6.networkCidr : r.dstAddr === "NET_DMZ" ? dmzV6.networkCidr : dstAddr;
      lines.push(
        `${pfAction} ${logFlag} on ${srcIntf} inet6 from ${srcAddr6} to ${dstAddr6} label "${sanitizeCliText(r.name, "rule")}_V6" # Service: ${sanitizeCliText(r.service, "ALL")}`
      );
    }
  });

  if (state.dnatRules.length > 0) {
    lines.push(``);
    lines.push(`# Règles NAT Port Forward (DNAT)`);
    state.dnatRules.forEach((vip) => {
      const vipProto = vip.protocol?.toLowerCase() === "udp" ? "udp" : "tcp";
      lines.push(
        `rdr on ${safeWanIntf} proto ${vipProto} from any to ${sanitizeIpOrCidrToken(vip.externalIp, wan.ip)} port ${sanitizeInt(vip.externalPort, 1, 65535, 443)} -> ${sanitizeIpOrCidrToken(vip.internalIp, "10.20.2.10")} port ${sanitizeInt(vip.internalPort, 1, 65535, 443)} # ${sanitizeCliText(vip.name, "VIP")}`
      );
    });
  }

  if (state.enableIpsec) {
    lines.push(``);
    lines.push(`# Paramètres IPsec StrongSwan (/usr/local/etc/swanctl/swanctl.conf)`);
    lines.push(`connections {`);
    lines.push(`  ${safeIpsecName} {`);
    lines.push(`    version = 2`);
    lines.push(`    local_addrs = ${wan.ip}`);
    lines.push(`    remote_addrs = ${safeIpsecPeer}`);
    lines.push(`    proposals = aes256-sha256-modp2048`);
    lines.push(`    local { auth = psk; id = ${wan.ip} }`);
    lines.push(`    remote { auth = psk; id = ${safeIpsecPeer} }`);
    lines.push(`    children {`);
    lines.push(`      net_tunnel {`);
    lines.push(`        local_ts = ${safeIpsecLocal}`);
    lines.push(`        remote_ts = ${safeIpsecRemote}`);
    lines.push(`        esp_proposals = aes256-sha256-modp2048`);
    lines.push(`      }`);
    lines.push(`    }`);
    lines.push(`  }`);
    lines.push(`}`);
  }

  return {
    code: lines.join("\n"),
    extension: "conf",
    filename: `${sanitizeFilenameBase(safeHostname, "fw-edge")}-pfsense.conf`,
    checklist: [
      "Vérifier l'état des interfaces et passerelles : Status > Gateways",
      "Contrôler l'ordre des règles de pare-feu (top-down match) : pfctl -sr",
      "Vérifier les états NAT actifs : pfctl -sn / pfctl -ss",
      "Valider le tunnel IPsec si activé : swanctl --list-sas",
    ],
  };
}

export function generateServerConfig(
  state: ServerConfigState,
  vlansFromModule1: SwitchVlanEntry[]
): GeneratedOutput {
  const safeHostname = sanitizeHostnameToken(state.hostname, "SRV-DC01");
  const safeInterface = sanitizePsLiteral(state.interfaceName, "eth0");
  const safeBashIntf = sanitizeLinuxInterfaceName(state.interfaceName, "eth0");
  const safeGateway = sanitizeIpOnly(state.gateway, "10.20.1.254");
  const safeDomainFqdn = sanitizeHostnameToken(state.domainFqdn, "corp.local");
  const safeNetbios = sanitizeHostnameToken(state.netbiosName, "CORP");
  const safeSshPort = sanitizeInt(state.sshPort, 1, 65535, 22);
  const safeIpCidr = sanitizeIpOrCidrToken(state.ipCidr, "10.20.1.10/24");

  const ipInfo = splitCidrHelper(safeIpCidr);
  const enableIpv6 = Boolean(state.enableIpv6);
  const srvV6 = splitIpv6CidrHelper(state.ipv6Cidr || "", "fd10:20:10::10/64");
  const safeIpv6Gateway = sanitizeIpOnly(
    state.ipv6Gateway || "",
    deriveIpv6GwFromCidr(srvV6.fullCidr, "fd10:20:10::1")
  );
  const dnsList = state.dnsServers
    .split(",")
    .map((d) => sanitizeIpOnly(d.trim(), ""))
    .filter(Boolean);

  if (state.platform === "windows-ps") {
    const dnsQuoted = dnsList.map((d) => `"${d}"`).join(", ");
    const lines: string[] = [
      `<#`,
      `  Script de déploiement Windows Server (PowerShell)`,
      `  Généré par NetOps TSSR Studio`,
      `#>`,
      `$ErrorActionPreference = "Stop"`,
      ``,
      `# 1. Configuration IP statique & DNS`,
      `$Adapter = Get-NetAdapter -Name "${safeInterface}"`,
      `New-NetIPAddress -InterfaceIndex $Adapter.ifIndex -IPAddress "${ipInfo.ip}" -PrefixLength ${ipInfo.prefix} -DefaultGateway "${safeGateway}"`,
      ...(enableIpv6
        ? [
            `New-NetIPAddress -InterfaceIndex $Adapter.ifIndex -AddressFamily IPv6 -IPAddress "${srvV6.ip}" -PrefixLength ${srvV6.prefix} -DefaultGateway "${safeIpv6Gateway}"`,
          ]
        : []),
      `Set-DnsClientServerAddress -InterfaceIndex $Adapter.ifIndex -ServerAddresses @(${dnsQuoted || `"${ipInfo.ip}"`})`,
      ``,
      `# 2. Renommage du serveur (redémarrage requis avant AD DS)`,
      `if ($env:COMPUTERNAME -ne "${safeHostname}") {`,
      `    Rename-Computer -NewName "${safeHostname}" -Force`,
      `    Write-Host "Serveur renommé en ${safeHostname}. Redémarrez avant la promotion AD DS." -ForegroundColor Yellow`,
      `}`,
      ``,
      `# 3. Installation et Promotion Active Directory (AD DS)`,
      `Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools`,
      `Install-ADDSForest \``,
      `    -DomainName "${safeDomainFqdn}" \``,
      `    -DomainNetbiosName "${safeNetbios}" \``,
      `    -InstallDns:$true \``,
      `    -SafeModeAdministratorPassword (ConvertTo-SecureString "<MOT_DE_PASSE_DSRM>" -AsPlainText -Force) \``,
      `    -Force:$true`,
      ``,
      `# 4. Création des Unités d'Organisation (OU)`,
      `$DomainDN = (Get-ADDomain).DistinguishedName`,
    ];

    for (const ou of state.ous) {
      const safeOu = sanitizePsLiteral(ou, "Users");
      lines.push(
        `if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '${safeOu}'" -ErrorAction SilentlyContinue)) {`
      );
      lines.push(`    New-ADOrganizationalUnit -Name "${safeOu}" -Path $DomainDN`);
      lines.push(`}`);
    }

    lines.push(``);
    lines.push(`# 5. Création en masse des comptes utilisateurs AD`);
    for (const u of state.adUsers) {
      const safeFullName = sanitizePsLiteral(u.fullName, "Utilisateur");
      const safeSam = sanitizeIdent(u.username, "user");
      const safeUserOu = sanitizePsLiteral(u.ou, "Users");
      lines.push(
        `New-ADUser -Name "${safeFullName}" -SamAccountName "${safeSam}" -UserPrincipalName "${safeSam}@${safeDomainFqdn}" -Path "OU=${safeUserOu},$DomainDN" -AccountPassword (ConvertTo-SecureString "<MDP_INITIAL_TEMPORAIRE>" -AsPlainText -Force) -ChangePasswordAtLogon $true -Enabled $true`
      );
    }

    if (state.enableDhcpScope) {
      lines.push(``);
      lines.push(`# 6. Rôle DHCP & Étendues synchronisées avec les VLANs`);
      lines.push(`Install-WindowsFeature -Name DHCP -IncludeManagementTools`);
      lines.push(`Add-DhcpServerInDC -DnsName "${safeHostname}.${safeDomainFqdn}" -IPAddress "${ipInfo.ip}"`);
      for (const v of vlansFromModule1) {
        const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
        const vname = sanitizeIdent(v.name.replace(/\s+/g, "_"), `VLAN_${vid}`);
        const g = splitCidrHelper(v.gatewayCidr);
        const netUint = ipToUint32(g.network);
        if (netUint !== null) {
          const blockSize = Math.pow(2, 32 - g.prefix);
          const startIp = uint32ToIp(netUint + 20);
          const endIp = uint32ToIp(netUint + Math.max(21, blockSize - 10));
          lines.push(
            `Add-DhcpServerv4Scope -Name "VLAN${vid}_${vname}" -StartRange "${startIp}" -EndRange "${endIp}" -SubnetMask "${g.mask}" -State Active`
          );
          lines.push(
            `Set-DhcpServerv4OptionValue -ScopeId "${g.network}" -Router "${g.ip}" -DnsServer "${ipInfo.ip}" -DnsDomain "${safeDomainFqdn}"`
          );
        }
      }
    }

    if (state.enableDnsZone) {
      const octets = ipInfo.network.split(".");
      const reverseZone = `${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`;
      lines.push(``);
      lines.push(`# 7. Zone DNS de recherche inversée`);
      lines.push(`Add-DnsServerPrimaryZone -NetworkId "${ipInfo.network}/${ipInfo.prefix}" -ReplicationScope "Forest"`);
      lines.push(
        `Add-DnsServerResourceRecordPtr -Name "${ipInfo.ip.split(".")[3]}" -ZoneName "${reverseZone}" -PtrDomainName "${safeHostname}.${safeDomainFqdn}"`
      );
    }

    return {
      code: lines.join("\n"),
      extension: "ps1",
      filename: `deploy-${sanitizeFilenameBase(safeHostname, "srv-dc01")}.ps1`,
      checklist: [
        "Vérifier l'adressage IP et le nom d'hôte : ipconfig /all && hostname",
        "Contrôler la réplication et la santé AD DS : dcdiag /v",
        "Tester la résolution DNS directe et inversée : Resolve-DnsName",
        "Vérifier l'autorisation du serveur DHCP dans AD : Get-DhcpServerInDC",
        ...(enableIpv6 ? ["Valider l'adressage IPv6 : Get-NetIPAddress -AddressFamily IPv6"] : []),
      ],
    };
  }

  // Linux Debian/Ubuntu Bash
  const lines: string[] = [
    `#!/usr/bin/env bash`,
    `# Script de configuration & durcissement Linux Debian/Ubuntu`,
    `# Généré par NetOps TSSR Studio`,
    `set -euo pipefail`,
    ``,
    `hostnamectl set-hostname "${safeHostname}"`,
    ``,
  ];

  if (state.linuxNetMode === "netplan") {
    lines.push(`# 1. Configuration réseau Netplan`);
    lines.push(`cat << 'EOF' > /etc/netplan/01-netops.yaml`);
    lines.push(`network:`);
    lines.push(`  version: 2`);
    lines.push(`  ethernets:`);
    lines.push(`    ${safeBashIntf}:`);
    lines.push(`      addresses:`);
    lines.push(`        - ${safeIpCidr}`);
    if (enableIpv6) {
      lines.push(`        - ${srvV6.fullCidr}`);
    }
    lines.push(`      routes:`);
    lines.push(`        - to: default`);
    lines.push(`          via: ${safeGateway}`);
    if (enableIpv6) {
      lines.push(`        - to: "::/0"`);
      lines.push(`          via: ${safeIpv6Gateway}`);
    }
    lines.push(`      nameservers:`);
    lines.push(`        addresses: [${dnsList.join(", ") || "1.1.1.1"}]`);
    lines.push(`EOF`);
    lines.push(`chmod 600 /etc/netplan/01-netops.yaml`);
    lines.push(`netplan apply`);
  } else {
    lines.push(`# 1. Configuration /etc/network/interfaces`);
    lines.push(`cat << 'EOF' > /etc/network/interfaces.d/50-${safeBashIntf}`);
    lines.push(`auto ${safeBashIntf}`);
    lines.push(`iface ${safeBashIntf} inet static`);
    lines.push(`    address ${ipInfo.ip}/${ipInfo.prefix}`);
    lines.push(`    gateway ${safeGateway}`);
    lines.push(`    dns-nameservers ${dnsList.join(" ") || "1.1.1.1"}`);
    if (enableIpv6) {
      lines.push(`iface ${safeBashIntf} inet6 static`);
      lines.push(`    address ${srvV6.ip}/${srvV6.prefix}`);
      lines.push(`    gateway ${safeIpv6Gateway}`);
    }
    lines.push(`EOF`);
    lines.push(`systemctl restart networking`);
  }

  lines.push(``);
  lines.push(`# 2. Durcissement SSH (/etc/ssh/sshd_config.d/99-hardening.conf)`);
  lines.push(`cat << 'EOF' > /etc/ssh/sshd_config.d/99-hardening.conf`);
  lines.push(`Port ${safeSshPort}`);
  lines.push(`PermitRootLogin no`);
  lines.push(`PasswordAuthentication no`);
  lines.push(`PubkeyAuthentication yes`);
  lines.push(`X11Forwarding no`);
  lines.push(`MaxAuthTries 3`);
  lines.push(`EOF`);
  lines.push(`sshd -t && systemctl reload ssh`);

  lines.push(``);
  if (state.linuxFirewall === "ufw") {
    lines.push(`# 3. Pare-feu UFW`);
    lines.push(`ufw default deny incoming`);
    lines.push(`ufw default allow outgoing`);
    lines.push(`ufw allow ${safeSshPort}/tcp comment 'SSH Admin'`);
    if (state.enableLinuxDhcpDns) {
      lines.push(`ufw allow 53/udp comment 'DNS'`);
      lines.push(`ufw allow 53/tcp comment 'DNS'`);
      lines.push(`ufw allow 67/udp comment 'DHCP'`);
    }
    lines.push(`ufw --force enable`);
  } else {
    lines.push(`# 3. Pare-feu nftables (/etc/nftables.conf)`);
    lines.push(`cat << 'EOF' > /etc/nftables.conf`);
    lines.push(`#!/usr/sbin/nft -f`);
    lines.push(`flush ruleset`);
    lines.push(`table inet filter {`);
    lines.push(`  chain input {`);
    lines.push(`    type filter hook input priority 0; policy drop;`);
    lines.push(`    ct state established,related accept`);
    lines.push(`    iif lo accept`);
    lines.push(`    tcp dport ${safeSshPort} accept`);
    if (state.enableLinuxDhcpDns) {
      lines.push(`    udp dport { 53, 67 } accept`);
      lines.push(`    tcp dport 53 accept`);
    }
    lines.push(`    icmp type echo-request limit rate 5/second accept`);
    if (enableIpv6) {
      lines.push(`    icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept`);
    }
    lines.push(`  }`);
    lines.push(`}`);
    lines.push(`EOF`);
    lines.push(`systemctl enable --now nftables`);
  }

  if (state.enableLinuxDhcpDns) {
    lines.push(``);
    lines.push(`# 4. Serveur DHCP (isc-dhcp-server) & DNS (Bind9)`);
    lines.push(`apt-get update && apt-get install -y isc-dhcp-server bind9 bind9utils`);
    lines.push(`cat << 'EOF' > /etc/dhcp/dhcpd.conf`);
    lines.push(`option domain-name "${safeDomainFqdn}";`);
    lines.push(`option domain-name-servers ${ipInfo.ip};`);
    lines.push(`default-lease-time 3600;`);
    lines.push(`max-lease-time 86400;`);
    lines.push(`authoritative;`);
    for (const v of vlansFromModule1) {
      const vid = sanitizeInt(v.vlanId, 1, 4094, 10);
      const vname = sanitizeCliText(v.name, `VLAN_${vid}`);
      const g = splitCidrHelper(v.gatewayCidr);
      const netUint = ipToUint32(g.network);
      if (netUint !== null) {
        const blockSize = Math.pow(2, 32 - g.prefix);
        const startIp = uint32ToIp(netUint + 20);
        const endIp = uint32ToIp(netUint + Math.max(21, blockSize - 10));
        lines.push(`# VLAN ${vid} - ${vname}`);
        lines.push(`subnet ${g.network} netmask ${g.mask} {`);
        lines.push(`  range ${startIp} ${endIp};`);
        lines.push(`  option routers ${g.ip};`);
        lines.push(`}`);
      }
    }
    lines.push(`EOF`);
    lines.push(`dhcpd -t && systemctl enable --now isc-dhcp-server`);
  }

  return {
    code: lines.join("\n"),
    extension: "sh",
    filename: `setup-${sanitizeFilenameBase(safeHostname, "srv-dc01")}.sh`,
    checklist: [
      "Vérifier l'adresse IP et la route par défaut : ip a && ip route",
      `Tester la connexion SSH sur le port ${safeSshPort} avant de fermer la session courante`,
      "Contrôler les règles pare-feu actives : ufw status verbose (ou nft list ruleset)",
      "Vérifier les services réseau : ss -tulnp && systemctl status ssh",
      ...(enableIpv6 ? ["Valider la connectivité et routes IPv6 : ip -6 a && ip -6 route"] : []),
    ],
  };
}

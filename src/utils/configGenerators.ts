import {
  FirewallConfigState,
  ServerConfigState,
  SwitchVlanEntry,
  SwitchingConfigState,
} from "../types/netops";
import { ipToUint32, parseCidr, prefixToMask, prefixToWildcard, uint32ToIp } from "./vlsm";

export interface GeneratedOutput {
  code: string;
  extension: string;
  filename: string;
  checklist: string[];
}

function splitCidrHelper(cidr: string): { ip: string; prefix: number; mask: string; network: string; wildcard: string } {
  const trimmed = cidr.trim();
  const [ipPart, prefixPart] = trimmed.split("/");
  const prefix = Number(prefixPart) || 24;
  const parsed = parseCidr(trimmed);
  return {
    ip: ipPart || "192.168.1.1",
    prefix,
    mask: prefixToMask(prefix),
    network: parsed ? parsed.networkAddress : ipPart || "192.168.1.0",
    wildcard: prefixToWildcard(prefix),
  };
}

export function generateSwitchingConfig(state: SwitchingConfigState): GeneratedOutput {
  const mgmt = splitCidrHelper(state.managementIpCidr);

  if (state.vendor === "cisco-ios") {
    const lines: string[] = [
      `! Configuration Cisco IOS générée par NetOps TSSR Studio`,
      `configure terminal`,
      `hostname ${state.hostname}`,
      `ip domain-name ${state.domainName}`,
      `service password-encryption`,
      `no ip domain-lookup`,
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
      const vlanIds = state.vlans.map((v) => v.vlanId).join(",");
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
      lines.push(`vlan ${v.vlanId}`);
      lines.push(` name ${v.name.replace(/\s+/g, "_").toUpperCase()}`);
    }

    lines.push(`!`);
    lines.push(`! Interface de Management`);
    lines.push(`interface Vlan${state.managementVlan}`);
    lines.push(` description MANAGEMENT_SWITCH`);
    lines.push(` ip address ${mgmt.ip} ${mgmt.mask}`);
    lines.push(` no shutdown`);

    if (state.routingMode === "svi") {
      lines.push(`!`);
      lines.push(`! Routage Inter-VLAN (SVI Niveau 3)`);
      lines.push(`ip routing`);
      for (const v of state.vlans) {
        if (v.vlanId === state.managementVlan) continue;
        const g = splitCidrHelper(v.gatewayCidr);
        lines.push(`interface Vlan${v.vlanId}`);
        lines.push(` description GW_${v.name.replace(/\s+/g, "_")}`);
        lines.push(` ip address ${g.ip} ${g.mask}`);
        lines.push(` no shutdown`);
      }
    } else {
      lines.push(`!`);
      lines.push(`! Sous-interfaces Router-on-a-Stick (${state.uplinkInterface})`);
      lines.push(`interface ${state.uplinkInterface}`);
      lines.push(` no shutdown`);
      for (const v of state.vlans) {
        const g = splitCidrHelper(v.gatewayCidr);
        lines.push(`interface ${state.uplinkInterface}.${v.vlanId}`);
        lines.push(` description ROAS_${v.name.replace(/\s+/g, "_")}`);
        lines.push(` encapsulation dot1Q ${v.vlanId}`);
        lines.push(` ip address ${g.ip} ${g.mask}`);
      }
    }

    lines.push(`!`);
    lines.push(`! Attribution des Ports`);
    for (const p of state.ports) {
      const isRange = p.interfaceRange.includes("-") || p.interfaceRange.includes(",");
      lines.push(isRange ? `interface range ${p.interfaceRange}` : `interface ${p.interfaceRange}`);
      if (p.description) lines.push(` description ${p.description}`);
      if (p.mode === "access") {
        lines.push(` switchport mode access`);
        lines.push(` switchport access vlan ${p.vlanId}`);
        lines.push(` spanning-tree portfast`);
        if (p.portSecurity) {
          lines.push(` switchport port-security`);
          lines.push(` switchport port-security maximum ${p.maxMac}`);
          lines.push(` switchport port-security violation restrict`);
          lines.push(` switchport port-security mac-address sticky`);
        }
      } else {
        lines.push(` switchport trunk encapsulation dot1q`);
        lines.push(` switchport mode trunk`);
        lines.push(` switchport trunk native vlan ${p.nativeVlan}`);
        lines.push(` switchport trunk allowed vlan ${p.allowedVlans}`);
        if (state.dhcpSnooping) {
          lines.push(` ip dhcp snooping trust`);
        }
      }
      lines.push(` no shutdown`);
    }

    lines.push(`!`);
    lines.push(`! Routage`);
    if (state.routingProtocol === "static") {
      lines.push(`ip route 0.0.0.0 0.0.0.0 ${state.defaultGateway}`);
    } else {
      lines.push(`router ospf 1`);
      lines.push(` router-id ${mgmt.ip}`);
      for (const v of state.vlans) {
        const g = splitCidrHelper(v.gatewayCidr);
        lines.push(` network ${g.network} ${g.wildcard} area 0`);
      }
      lines.push(` default-information originate`);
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
      filename: `${state.hostname.toLowerCase()}-cisco-ios.cfg`,
      checklist: [
        "Vérifier la table des VLANs : show vlan brief",
        "Contrôler l'état des trunks et VLAN natif : show interfaces trunk",
        "Valider les accès SSHv2 et l'absence de Telnet : show ip ssh",
        "Vérifier les baux protégés DHCP Snooping : show ip dhcp snooping",
        "Tester le routage et les routes OSPF/statiques : show ip route",
      ],
    };
  }

  if (state.vendor === "aruba-cx") {
    const lines: string[] = [
      `! Configuration HPE ArubaOS-CX générée par NetOps TSSR Studio`,
      `configure`,
      `hostname ${state.hostname}`,
      `domain-name ${state.domainName}`,
      `user admin group administrators password plaintext <MOT_DE_PASSE_ADMIN>`,
      state.sshOnly ? `ssh server vrf default` : `! SSH recommandé`,
      state.disableHttp ? `no https-server vrf default` : `https-server vrf default`,
      state.dhcpSnooping ? `dhcpv4-snooping` : `! DHCP snooping désactivé`,
      state.bpduGuard ? `spanning-tree` : `! Spanning-Tree`,
      `!`,
    ];

    for (const v of state.vlans) {
      lines.push(`vlan ${v.vlanId}`);
      lines.push(`    name ${v.name.replace(/\s+/g, "_")}`);
    }

    lines.push(`!`);
    lines.push(`interface vlan ${state.managementVlan}`);
    lines.push(`    description MANAGEMENT`);
    lines.push(`    ip address ${state.managementIpCidr}`);
    lines.push(`    no shutdown`);

    if (state.routingMode === "svi") {
      for (const v of state.vlans) {
        if (v.vlanId === state.managementVlan) continue;
        lines.push(`interface vlan ${v.vlanId}`);
        lines.push(`    description GW_${v.name.replace(/\s+/g, "_")}`);
        lines.push(`    ip address ${v.gatewayCidr}`);
        lines.push(`    no shutdown`);
      }
    }

    lines.push(`!`);
    for (const p of state.ports) {
      lines.push(`interface ${p.interfaceRange}`);
      if (p.description) lines.push(`    description ${p.description}`);
      lines.push(`    no routing`);
      if (p.mode === "access") {
        lines.push(`    vlan access ${p.vlanId}`);
        if (state.bpduGuard) {
          lines.push(`    spanning-tree bpdu-guard`);
          lines.push(`    spanning-tree port-type admin-edge`);
        }
        if (p.portSecurity) {
          lines.push(`    port-access port-security`);
          lines.push(`    port-access port-security client-limit ${p.maxMac}`);
        }
      } else {
        lines.push(`    vlan trunk native ${p.nativeVlan}`);
        lines.push(`    vlan trunk allowed ${p.allowedVlans}`);
        if (state.dhcpSnooping) lines.push(`    dhcpv4-snooping trust`);
      }
      lines.push(`    no shutdown`);
    }

    lines.push(`!`);
    if (state.routingProtocol === "static") {
      lines.push(`ip route 0.0.0.0/0 ${state.defaultGateway}`);
    } else {
      lines.push(`router ospf 1`);
      lines.push(`    router-id ${mgmt.ip}`);
      lines.push(`    area 0.0.0.0`);
      for (const v of state.vlans) {
        lines.push(`interface vlan ${v.vlanId}`);
        lines.push(`    ip ospf 1 area 0.0.0.0`);
      }
    }
    lines.push(`end`);
    lines.push(`write memory`);

    return {
      code: lines.join("\n"),
      extension: "cfg",
      filename: `${state.hostname.toLowerCase()}-aruba-cx.cfg`,
      checklist: [
        "Contrôler les VLANs et ports associés : show vlan",
        "Vérifier les interfaces L3 / SVI : show ip interface brief",
        "Valider Spanning-Tree et BPDU Guard : show spanning-tree",
        "Vérifier le routage et les voisins OSPF : show ip route / show ip ospf neighbors",
      ],
    };
  }

  // MikroTik RouterOS
  const lines: string[] = [
    `# Configuration MikroTik RouterOS v7 générée par NetOps TSSR Studio`,
    `/system identity set name=${state.hostname}`,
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
    const vName = `vlan${v.vlanId}-${v.name.toLowerCase().replace(/[^a-z0-9]/g, "")}`;
    lines.push(`/interface vlan add interface=bridge-lan name=${vName} vlan-id=${v.vlanId}`);
    lines.push(`/ip address add address=${v.gatewayCidr} interface=${vName}`);
  }

  lines.push(``);
  lines.push(`# Ports Bridge & Tagging VLAN`);
  for (const p of state.ports) {
    if (p.mode === "access") {
      lines.push(`/interface bridge port add bridge=bridge-lan interface=${p.interfaceRange} pvid=${p.vlanId} frame-types=admit-only-untagged-and-priority-tagged`);
      lines.push(`/interface bridge vlan add bridge=bridge-lan tagged=bridge-lan untagged=${p.interfaceRange} vlan-ids=${p.vlanId}`);
    } else {
      lines.push(`/interface bridge port add bridge=bridge-lan interface=${p.interfaceRange} pvid=${p.nativeVlan}`);
      lines.push(`/interface bridge vlan add bridge=bridge-lan tagged=bridge-lan,${p.interfaceRange} vlan-ids=${p.allowedVlans}`);
    }
  }

  lines.push(`/interface bridge set bridge-lan vlan-filtering=yes`);
  lines.push(``);
  lines.push(`# Routage`);
  if (state.routingProtocol === "static") {
    lines.push(`/ip route add dst-address=0.0.0.0/0 gateway=${state.defaultGateway}`);
  } else {
    lines.push(`/routing ospf instance add name=ospf-core router-id=${mgmt.ip}`);
    lines.push(`/routing ospf area add instance=ospf-core name=backbone area-id=0.0.0.0`);
    for (const v of state.vlans) {
      const g = splitCidrHelper(v.gatewayCidr);
      lines.push(`/routing ospf interface-template add area=backbone networks=${g.network}/${g.prefix}`);
    }
  }

  return {
    code: lines.join("\n"),
    extension: "rsc",
    filename: `${state.hostname.toLowerCase()}-mikrotik.rsc`,
    checklist: [
      "Vérifier le filtrage VLAN sur le bridge : /interface bridge vlan print",
      "Contrôler les adresses IP et interfaces VLAN : /ip address print",
      "Valider la désactivation des services non chiffrés : /ip service print",
      "Vérifier la table de routage : /ip route print",
    ],
  };
}

export function generateFirewallConfig(state: FirewallConfigState): GeneratedOutput {
  const wan = splitCidrHelper(state.wanIpCidr);
  const lan = splitCidrHelper(state.lanIpCidr);
  const dmz = splitCidrHelper(state.dmzIpCidr);

  if (state.vendor === "fortigate") {
    const lines: string[] = [
      `# Configuration FortiGate FortiOS générée par NetOps TSSR Studio`,
      `config system global`,
      `    set hostname "${state.hostname}"`,
      `    set admintimeout 10`,
      `end`,
      ``,
      `config system interface`,
      `    edit "${state.wanInterface}"`,
      `        set alias "WAN"`,
      `        set mode static`,
      `        set ip ${wan.ip} ${wan.mask}`,
      `        set allowaccess ping`,
      `    next`,
      `    edit "${state.lanInterface}"`,
      `        set alias "LAN"`,
      `        set mode static`,
      `        set ip ${lan.ip} ${lan.mask}`,
      `        set allowaccess ping https ssh`,
      `    next`,
      `    edit "${state.dmzInterface}"`,
      `        set alias "DMZ"`,
      `        set mode static`,
      `        set ip ${dmz.ip} ${dmz.mask}`,
      `        set allowaccess ping`,
      `    next`,
      `end`,
      ``,
      `config router static`,
      `    edit 1`,
      `        set gateway ${state.wanGateway}`,
      `        set device "${state.wanInterface}"`,
      `    next`,
      `end`,
      ``,
      `config firewall address`,
      `    edit "NET_LAN"`,
      `        set subnet ${lan.network} ${lan.mask}`,
      `    next`,
      `    edit "NET_DMZ"`,
      `        set subnet ${dmz.network} ${dmz.mask}`,
      `    next`,
      `end`,
      ``,
    ];

    if (state.dnatRules.length > 0) {
      lines.push(`config firewall vip`);
      for (const vip of state.dnatRules) {
        lines.push(`    edit "${vip.name}"`);
        lines.push(`        set extip ${vip.externalIp}`);
        lines.push(`        set mappedip "${vip.internalIp}"`);
        lines.push(`        set extintf "${state.wanInterface}"`);
        lines.push(`        set portforward enable`);
        lines.push(`        set protocol ${vip.protocol.toLowerCase()}`);
        lines.push(`        set extport ${vip.externalPort}`);
        lines.push(`        set mappedport ${vip.internalPort}`);
        lines.push(`    next`);
      }
      lines.push(`end\n`);
    }

    lines.push(`config firewall policy`);
    state.rules.forEach((r, idx) => {
      lines.push(`    edit ${idx + 1}`);
      lines.push(`        set name "${r.name}"`);
      lines.push(`        set srcintf "${r.srcIntf}"`);
      lines.push(`        set dstintf "${r.dstIntf}"`);
      lines.push(`        set srcaddr "${r.srcAddr}"`);
      lines.push(`        set dstaddr "${r.dstAddr}"`);
      lines.push(`        set action ${r.action === "ACCEPT" ? "accept" : "deny"}`);
      lines.push(`        set schedule "always"`);
      lines.push(`        set service "${r.service}"`);
      if (r.nat) lines.push(`        set nat enable`);
      if (r.log) lines.push(`        set logtraffic all`);
      lines.push(`    next`);
    });
    lines.push(`end`);

    if (state.enableIpsec) {
      const localSub = splitCidrHelper(state.ipsecLocalSubnet);
      const remoteSub = splitCidrHelper(state.ipsecRemoteSubnet);
      lines.push(``);
      lines.push(`# Tunnel VPN IPsec Site-à-Site (${state.ipsecName})`);
      lines.push(`config vpn ipsec phase1-interface`);
      lines.push(`    edit "${state.ipsecName}"`);
      lines.push(`        set interface "${state.wanInterface}"`);
      lines.push(`        set ike-version 2`);
      lines.push(`        set peertype any`);
      lines.push(`        set net-device disable`);
      lines.push(`        set proposal aes256-sha256`);
      lines.push(`        set dhgrp 14`);
      lines.push(`        set remote-gw ${state.ipsecRemotePeer}`);
      lines.push(`        set psksecret "${state.ipsecPskPlaceholder}"`);
      lines.push(`    next`);
      lines.push(`end`);
      lines.push(`config vpn ipsec phase2-interface`);
      lines.push(`    edit "${state.ipsecName}-p2"`);
      lines.push(`        set phase1name "${state.ipsecName}"`);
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
      filename: `${state.hostname.toLowerCase()}-fortios.cfg`,
      checklist: [
        "Vérifier l'état des interfaces et IP : get system interface physical",
        "Contrôler la table de routage et passerelle WAN : get router info routing-table all",
        "Inspecter les sessions actives et le NAT : diagnose sys session list",
        state.enableIpsec
          ? "Valider la montée Phase 1 & Phase 2 IPsec : get vpn ipsec tunnel summary"
          : "Tester le filtrage et la journalisation sur FortiAnalyzer/Syslog",
      ],
    };
  }

  // pfSense / OPNsense CLI / XML-like pfctl & configuration blueprint
  const lines: string[] = [
    `# Configuration pfSense / OPNsense (Plan d'application & règles pfctl)`,
    `# Hostname : ${state.hostname}`,
    `# Interfaces :`,
    `#   WAN (${state.wanInterface}) : ${state.wanIpCidr} | Gateway : ${state.wanGateway}`,
    `#   LAN (${state.lanInterface}) : ${state.lanIpCidr}`,
    `#   DMZ (${state.dmzInterface}) : ${state.dmzIpCidr}`,
    ``,
    `# Règles de filtrage pf (à importer dans Firewall > Rules)`,
  ];

  state.rules.forEach((r) => {
    const pfAction = r.action === "ACCEPT" ? "pass in quick" : "block in quick";
    const logFlag = r.log ? "log" : "";
    lines.push(
      `${pfAction} ${logFlag} on ${r.srcIntf} inet from ${r.srcAddr === "all" ? "any" : r.srcAddr} to ${r.dstAddr === "all" ? "any" : r.dstAddr} label "${r.name}" # Service: ${r.service}`
    );
  });

  if (state.dnatRules.length > 0) {
    lines.push(``);
    lines.push(`# Règles NAT Port Forward (DNAT)`);
    state.dnatRules.forEach((vip) => {
      lines.push(
        `rdr on ${state.wanInterface} proto ${vip.protocol.toLowerCase()} from any to ${vip.externalIp} port ${vip.externalPort} -> ${vip.internalIp} port ${vip.internalPort} # ${vip.name}`
      );
    });
  }

  if (state.enableIpsec) {
    lines.push(``);
    lines.push(`# Paramètres IPsec StrongSwan (/usr/local/etc/swanctl/swanctl.conf)`);
    lines.push(`connections {`);
    lines.push(`  ${state.ipsecName} {`);
    lines.push(`    version = 2`);
    lines.push(`    local_addrs = ${wan.ip}`);
    lines.push(`    remote_addrs = ${state.ipsecRemotePeer}`);
    lines.push(`    proposals = aes256-sha256-modp2048`);
    lines.push(`    local { auth = psk; id = ${wan.ip} }`);
    lines.push(`    remote { auth = psk; id = ${state.ipsecRemotePeer} }`);
    lines.push(`    children {`);
    lines.push(`      net_tunnel {`);
    lines.push(`        local_ts = ${state.ipsecLocalSubnet}`);
    lines.push(`        remote_ts = ${state.ipsecRemoteSubnet}`);
    lines.push(`        esp_proposals = aes256-sha256-modp2048`);
    lines.push(`      }`);
    lines.push(`    }`);
    lines.push(`  }`);
    lines.push(`}`);
  }

  return {
    code: lines.join("\n"),
    extension: "conf",
    filename: `${state.hostname.toLowerCase()}-pfsense.conf`,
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
  const ipInfo = splitCidrHelper(state.ipCidr);
  const dnsList = state.dnsServers
    .split(",")
    .map((d) => d.trim())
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
      `$Adapter = Get-NetAdapter -Name "${state.interfaceName}"`,
      `New-NetIPAddress -InterfaceIndex $Adapter.ifIndex -IPAddress "${ipInfo.ip}" -PrefixLength ${ipInfo.prefix} -DefaultGateway "${state.gateway}"`,
      `Set-DnsClientServerAddress -InterfaceIndex $Adapter.ifIndex -ServerAddresses @(${dnsQuoted || `"${ipInfo.ip}"`})`,
      ``,
      `# 2. Renommage du serveur (redémarrage requis avant AD DS)`,
      `if ($env:COMPUTERNAME -ne "${state.hostname}") {`,
      `    Rename-Computer -NewName "${state.hostname}" -Force`,
      `    Write-Host "Serveur renommé en ${state.hostname}. Redémarrez avant la promotion AD DS." -ForegroundColor Yellow`,
      `}`,
      ``,
      `# 3. Installation et Promotion Active Directory (AD DS)`,
      `Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools`,
      `Install-ADDSForest \``,
      `    -DomainName "${state.domainFqdn}" \``,
      `    -DomainNetbiosName "${state.netbiosName}" \``,
      `    -InstallDns:$true \``,
      `    -SafeModeAdministratorPassword (ConvertTo-SecureString "<MOT_DE_PASSE_DSRM>" -AsPlainText -Force) \``,
      `    -Force:$true`,
      ``,
      `# 4. Création des Unités d'Organisation (OU)`,
      `$DomainDN = (Get-ADDomain).DistinguishedName`,
    ];

    for (const ou of state.ous) {
      lines.push(
        `if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '${ou}'" -ErrorAction SilentlyContinue)) {`
      );
      lines.push(`    New-ADOrganizationalUnit -Name "${ou}" -Path $DomainDN`);
      lines.push(`}`);
    }

    lines.push(``);
    lines.push(`# 5. Création en masse des comptes utilisateurs AD`);
    for (const u of state.adUsers) {
      lines.push(
        `New-ADUser -Name "${u.fullName}" -SamAccountName "${u.username}" -UserPrincipalName "${u.username}@${state.domainFqdn}" -Path "OU=${u.ou},$DomainDN" -AccountPassword (ConvertTo-SecureString "<MDP_INITIAL_TEMPORAIRE>" -AsPlainText -Force) -ChangePasswordAtLogon $true -Enabled $true`
      );
    }

    if (state.enableDhcpScope) {
      lines.push(``);
      lines.push(`# 6. Rôle DHCP & Étendues synchronisées avec les VLANs`);
      lines.push(`Install-WindowsFeature -Name DHCP -IncludeManagementTools`);
      lines.push(`Add-DhcpServerInDC -DnsName "${state.hostname}.${state.domainFqdn}" -IPAddress "${ipInfo.ip}"`);
      for (const v of vlansFromModule1) {
        const g = splitCidrHelper(v.gatewayCidr);
        const netUint = ipToUint32(g.network);
        if (netUint !== null) {
          const blockSize = Math.pow(2, 32 - g.prefix);
          const startIp = uint32ToIp(netUint + 20);
          const endIp = uint32ToIp(netUint + Math.max(21, blockSize - 10));
          lines.push(
            `Add-DhcpServerv4Scope -Name "VLAN${v.vlanId}_${v.name}" -StartRange "${startIp}" -EndRange "${endIp}" -SubnetMask "${g.mask}" -State Active`
          );
          lines.push(
            `Set-DhcpServerv4OptionValue -ScopeId "${g.network}" -Router "${g.ip}" -DnsServer "${ipInfo.ip}" -DnsDomain "${state.domainFqdn}"`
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
        `Add-DnsServerResourceRecordPtr -Name "${ipInfo.ip.split(".")[3]}" -ZoneName "${reverseZone}" -PtrDomainName "${state.hostname}.${state.domainFqdn}"`
      );
    }

    return {
      code: lines.join("\n"),
      extension: "ps1",
      filename: `deploy-${state.hostname.toLowerCase()}.ps1`,
      checklist: [
        "Vérifier l'adressage IP et le nom d'hôte : ipconfig /all && hostname",
        "Contrôler la réplication et la santé AD DS : dcdiag /v",
        "Tester la résolution DNS directe et inversée : Resolve-DnsName",
        "Vérifier l'autorisation du serveur DHCP dans AD : Get-DhcpServerInDC",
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
    `hostnamectl set-hostname "${state.hostname}"`,
    ``,
  ];

  if (state.linuxNetMode === "netplan") {
    lines.push(`# 1. Configuration réseau Netplan`);
    lines.push(`cat << 'EOF' > /etc/netplan/01-netops.yaml`);
    lines.push(`network:`);
    lines.push(`  version: 2`);
    lines.push(`  ethernets:`);
    lines.push(`    ${state.interfaceName}:`);
    lines.push(`      addresses:`);
    lines.push(`        - ${state.ipCidr}`);
    lines.push(`      routes:`);
    lines.push(`        - to: default`);
    lines.push(`          via: ${state.gateway}`);
    lines.push(`      nameservers:`);
    lines.push(`        addresses: [${dnsList.join(", ") || "1.1.1.1"}]`);
    lines.push(`EOF`);
    lines.push(`chmod 600 /etc/netplan/01-netops.yaml`);
    lines.push(`netplan apply`);
  } else {
    lines.push(`# 1. Configuration /etc/network/interfaces`);
    lines.push(`cat << 'EOF' > /etc/network/interfaces.d/50-${state.interfaceName}`);
    lines.push(`auto ${state.interfaceName}`);
    lines.push(`iface ${state.interfaceName} inet static`);
    lines.push(`    address ${ipInfo.ip}/${ipInfo.prefix}`);
    lines.push(`    gateway ${state.gateway}`);
    lines.push(`    dns-nameservers ${dnsList.join(" ") || "1.1.1.1"}`);
    lines.push(`EOF`);
    lines.push(`systemctl restart networking`);
  }

  lines.push(``);
  lines.push(`# 2. Durcissement SSH (/etc/ssh/sshd_config.d/99-hardening.conf)`);
  lines.push(`cat << 'EOF' > /etc/ssh/sshd_config.d/99-hardening.conf`);
  lines.push(`Port ${state.sshPort}`);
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
    lines.push(`ufw allow ${state.sshPort}/tcp comment 'SSH Admin'`);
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
    lines.push(`    tcp dport ${state.sshPort} accept`);
    if (state.enableLinuxDhcpDns) {
      lines.push(`    udp dport { 53, 67 } accept`);
      lines.push(`    tcp dport 53 accept`);
    }
    lines.push(`    icmp type echo-request limit rate 5/second accept`);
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
    lines.push(`option domain-name "${state.domainFqdn}";`);
    lines.push(`option domain-name-servers ${ipInfo.ip};`);
    lines.push(`default-lease-time 3600;`);
    lines.push(`max-lease-time 86400;`);
    lines.push(`authoritative;`);
    for (const v of vlansFromModule1) {
      const g = splitCidrHelper(v.gatewayCidr);
      const netUint = ipToUint32(g.network);
      if (netUint !== null) {
        const blockSize = Math.pow(2, 32 - g.prefix);
        const startIp = uint32ToIp(netUint + 20);
        const endIp = uint32ToIp(netUint + Math.max(21, blockSize - 10));
        lines.push(`# VLAN ${v.vlanId} - ${v.name}`);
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
    filename: `setup-${state.hostname.toLowerCase()}.sh`,
    checklist: [
      "Vérifier l'adresse IP et la route par défaut : ip a && ip route",
      `Tester la connexion SSH sur le port ${state.sshPort} avant de fermer la session courante`,
      "Contrôler les règles pare-feu actives : ufw status verbose (ou nft list ruleset)",
      "Vérifier les services réseau : ss -tulnp && systemctl status ssh",
    ],
  };
}

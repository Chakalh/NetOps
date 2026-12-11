import {
  DiagnosticDevice,
  FirewallConfigState,
  NetOpsScenario,
  ServerConfigState,
  SwitchingConfigState,
  SymptomId,
  TcpReport,
  TcpTarget,
  VlsmSubnetRequest,
} from "../types/netops";
import { generateCatalogScenarios } from "./scenarioCatalog";

export type { NetOpsScenario };

export const DEFAULT_BASE_CIDR = "10.20.0.0/16";

export const DEFAULT_VLSM_SUBNETS: VlsmSubnetRequest[] = [
  { id: "v1", name: "Production & Postes", vlanId: 10, requiredHosts: 110, gatewayPosition: "first" },
  { id: "v2", name: "Serveurs AD / Infra", vlanId: 20, requiredHosts: 25, gatewayPosition: "first" },
  { id: "v3", name: "VoIP & Téléphonie", vlanId: 30, requiredHosts: 50, gatewayPosition: "first" },
  { id: "v4", name: "Wi-Fi Invités", vlanId: 40, requiredHosts: 60, gatewayPosition: "first" },
  { id: "v5", name: "DMZ Services Web", vlanId: 50, requiredHosts: 12, gatewayPosition: "first" },
  { id: "v6", name: "Administration NOC", vlanId: 99, requiredHosts: 10, gatewayPosition: "first" },
];

export const SME_SCENARIO_BASE_CIDR = "10.20.0.0/16";

export const SME_SCENARIO_SUBNETS: VlsmSubnetRequest[] = [
  { id: "sme-1", name: "Siège Bureautique", vlanId: 10, requiredHosts: 180, gatewayPosition: "first" },
  { id: "sme-2", name: "Atelier & Logistique", vlanId: 15, requiredHosts: 85, gatewayPosition: "first" },
  { id: "sme-3", name: "Serveurs & Hyperviseurs", vlanId: 20, requiredHosts: 28, gatewayPosition: "first" },
  { id: "sme-4", name: "Téléphonie IP (VoIP)", vlanId: 30, requiredHosts: 90, gatewayPosition: "first" },
  { id: "sme-5", name: "Wi-Fi Visiteurs Isolé", vlanId: 40, requiredHosts: 120, gatewayPosition: "first" },
  { id: "sme-6", name: "DMZ Reverse-Proxy & Mail", vlanId: 50, requiredHosts: 10, gatewayPosition: "first" },
  { id: "sme-7", name: "Management Équipements", vlanId: 99, requiredHosts: 14, gatewayPosition: "first" },
];

export const INITIAL_SWITCHING_STATE: SwitchingConfigState = {
  vendor: "cisco-ios",
  hostname: "SW-CORE-PAR01",
  domainName: "corp.local",
  managementVlan: 99,
  managementIpCidr: "10.20.3.130/28",
  defaultGateway: "10.20.0.1",
  sshOnly: true,
  disableHttp: true,
  dhcpSnooping: true,
  bpduGuard: true,
  routingMode: "svi",
  routingProtocol: "ospf",
  uplinkInterface: "GigabitEthernet0/1",
  vlans: [
    { id: "sv1", vlanId: 10, name: "Production", gatewayCidr: "10.20.0.1/25" },
    { id: "sv2", vlanId: 20, name: "Serveurs", gatewayCidr: "10.20.1.1/27" },
    { id: "sv3", vlanId: 99, name: "Management", gatewayCidr: "10.20.3.129/28" },
  ],
  ports: [
    {
      id: "p1",
      interfaceRange: "GigabitEthernet0/1-2",
      mode: "trunk",
      vlanId: 10,
      allowedVlans: "10,20,30,40,50,99",
      nativeVlan: 99,
      description: "UPLINK_VERS_PAR_FEU_ET_ACCES",
      portSecurity: false,
      maxMac: 2,
    },
    {
      id: "p2",
      interfaceRange: "GigabitEthernet0/3-20",
      mode: "access",
      vlanId: 10,
      allowedVlans: "10",
      nativeVlan: 1,
      description: "POSTES_TRAVAIL_PROD",
      portSecurity: true,
      maxMac: 2,
    },
    {
      id: "p3",
      interfaceRange: "GigabitEthernet0/21-24",
      mode: "access",
      vlanId: 20,
      allowedVlans: "20",
      nativeVlan: 1,
      description: "SERVEURS_HYPERVISEURS",
      portSecurity: false,
      maxMac: 4,
    },
  ],
};

export const INITIAL_FIREWALL_STATE: FirewallConfigState = {
  vendor: "fortigate",
  hostname: "FW-EDGE-PAR01",
  wanInterface: "wan1",
  wanIpCidr: "198.51.100.2/29",
  wanGateway: "198.51.100.1",
  lanInterface: "port1",
  lanIpCidr: "10.20.0.254/24",
  dmzInterface: "dmz",
  dmzIpCidr: "10.20.3.1/28",
  enableIpsec: true,
  ipsecName: "VPN-SITE-LYON",
  ipsecRemotePeer: "203.0.113.10",
  ipsecLocalSubnet: "10.20.0.0/16",
  ipsecRemoteSubnet: "10.21.0.0/16",
  ipsecPskPlaceholder: "<CLE_PSK_IPSEC_FORTE>",
  rules: [
    {
      id: "fr1",
      name: "LAN_TO_WAN_INTERNET",
      srcIntf: "port1",
      dstIntf: "wan1",
      srcAddr: "NET_LAN",
      dstAddr: "all",
      service: "HTTP,HTTPS,DNS",
      action: "ACCEPT",
      nat: true,
      log: true,
    },
    {
      id: "fr2",
      name: "LAN_TO_DMZ_ADMIN",
      srcIntf: "port1",
      dstIntf: "dmz",
      srcAddr: "NET_LAN",
      dstAddr: "NET_DMZ",
      service: "HTTPS,SSH",
      action: "ACCEPT",
      nat: false,
      log: true,
    },
    {
      id: "fr3",
      name: "BLOCK_DMZ_TO_LAN",
      srcIntf: "dmz",
      dstIntf: "port1",
      srcAddr: "NET_DMZ",
      dstAddr: "NET_LAN",
      service: "ALL",
      action: "DENY",
      nat: false,
      log: true,
    },
  ],
  dnatRules: [
    {
      id: "vip1",
      name: "VIP_WEB_RPX",
      externalIp: "198.51.100.2",
      externalPort: 443,
      internalIp: "10.20.3.10",
      internalPort: 443,
      protocol: "TCP",
    },
  ],
};

export const INITIAL_SERVER_STATE: ServerConfigState = {
  platform: "windows-ps",
  hostname: "SRV-DC01",
  interfaceName: "Ethernet0",
  ipCidr: "10.20.1.10/27",
  gateway: "10.20.1.1",
  dnsServers: "10.20.1.10, 1.1.1.1",
  domainFqdn: "corp.local",
  netbiosName: "CORP",
  ous: ["Direction", "Comptabilite", "Production", "Serveurs"],
  adUsers: [
    { id: "u1", username: "m.dubois", fullName: "Marc Dubois", ou: "Direction" },
    { id: "u2", username: "s.martin", fullName: "Sophie Martin", ou: "Comptabilite" },
    { id: "u3", username: "l.bernard", fullName: "Luc Bernard", ou: "Production" },
  ],
  enableDhcpScope: true,
  enableDnsZone: true,
  linuxNetMode: "netplan",
  sshPort: 2222,
  linuxFirewall: "ufw",
  enableLinuxDhcpDns: true,
};

export const SAMPLE_TCP_TARGETS: TcpTarget[] = [
  { id: "t1", host: "10.20.1.10", port: 53, description: "DC01 DNS Interne (VLAN 20)" },
  { id: "t2", host: "10.20.1.10", port: 389, description: "DC01 LDAP / Active Directory" },
  { id: "t3", host: "10.20.3.10", port: 443, description: "Reverse Proxy DMZ HTTPS" },
  { id: "t4", host: "10.20.3.130", port: 22, description: "Switch Cœur Management SSH" },
  { id: "t5", host: "10.21.0.10", port: 443, description: "Site Lyon - ERP Inter-VLAN VPN" },
  { id: "t6", host: "10.21.0.15", port: 22, description: "Site Lyon - Serveur Sauvegarde SSH" },
  { id: "t7", host: "10.20.0.254", port: 23, description: "Test Telnet (doit être fermé)" },
];

export function buildScenarioTcpReports(): { before: TcpReport; after: TcpReport } {
  const now = Date.now();
  const beforeTime = new Date(now - 3600 * 1000).toISOString();
  const afterTime = new Date(now - 300 * 1000).toISOString();

  const before: TcpReport = {
    id: "rep-sme-before",
    label: "Avant migration pare-feu (Baseline)",
    timestamp: beforeTime,
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts: [22, 53, 443],
    results: [
      { id: "t1", host: "10.20.1.10", port: 53, description: "DC01 DNS Interne (VLAN 20)", status: "OPEN", latencyMs: 4, detail: "TCP OK" },
      { id: "t2", host: "10.20.1.10", port: 389, description: "DC01 LDAP / Active Directory", status: "OPEN", latencyMs: 5, detail: "TCP OK" },
      { id: "t3", host: "10.20.3.10", port: 443, description: "Reverse Proxy DMZ HTTPS", status: "OPEN", latencyMs: 7, detail: "TCP OK" },
      { id: "t4", host: "10.20.3.130", port: 22, description: "Switch Cœur Management SSH", status: "OPEN", latencyMs: 3, detail: "TCP OK" },
      { id: "t5", host: "10.21.0.10", port: 443, description: "Site Lyon - ERP Inter-VLAN VPN", status: "OPEN", latencyMs: 18, detail: "TCP OK" },
      { id: "t6", host: "10.21.0.15", port: 22, description: "Site Lyon - Serveur Sauvegarde SSH", status: "CLOSED", latencyMs: null, detail: "Filtré par ancienne ACL" },
      { id: "t7", host: "10.20.0.254", port: 23, description: "Test Telnet (doit être fermé)", status: "OPEN", latencyMs: 2, detail: "Telnet encore exposé" },
    ],
  };

  const after: TcpReport = {
    id: "rep-sme-after",
    label: "Après changement ACL pare-feu (Vérification)",
    timestamp: afterTime,
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts: [22, 53, 443],
    results: [
      { id: "t1", host: "10.20.1.10", port: 53, description: "DC01 DNS Interne (VLAN 20)", status: "OPEN", latencyMs: 4, detail: "TCP OK" },
      { id: "t2", host: "10.20.1.10", port: 389, description: "DC01 LDAP / Active Directory", status: "OPEN", latencyMs: 5, detail: "TCP OK" },
      { id: "t3", host: "10.20.3.10", port: 443, description: "Reverse Proxy DMZ HTTPS", status: "CLOSED", latencyMs: null, detail: "Timeout - VIP cassée après changement" },
      { id: "t4", host: "10.20.3.130", port: 22, description: "Switch Cœur Management SSH", status: "OPEN", latencyMs: 3, detail: "TCP OK" },
      { id: "t5", host: "10.21.0.10", port: 443, description: "Site Lyon - ERP Inter-VLAN VPN", status: "OPEN", latencyMs: 17, detail: "TCP OK" },
      { id: "t6", host: "10.21.0.15", port: 22, description: "Site Lyon - Serveur Sauvegarde SSH", status: "OPEN", latencyMs: 19, detail: "Flux SSH ouvert suite ticket" },
      { id: "t7", host: "10.20.0.254", port: 23, description: "Test Telnet (doit être fermé)", status: "CLOSED", latencyMs: null, detail: "Telnet bloqué (conforme)" },
    ],
  };

  return { before, after };
}

function makeScenarioReports(
  prefix: string,
  beforeLabel: string,
  afterLabel: string,
  targets: TcpTarget[],
  criticalPorts: number[],
  closedBeforeIds: string[],
  closedAfterIds: string[]
): TcpReport[] {
  const now = Date.now();
  const before: TcpReport = {
    id: `${prefix}-before`,
    label: beforeLabel,
    timestamp: new Date(now - 3600 * 1000).toISOString(),
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts,
    results: targets.map((t, i) => {
      const closed = closedBeforeIds.includes(t.id);
      return {
        ...t,
        status: closed ? "CLOSED" : "OPEN",
        latencyMs: closed ? null : 3 + i * 3,
        detail: closed ? "Port filtré avant intervention" : "TCP OK",
      };
    }),
  };

  const after: TcpReport = {
    id: `${prefix}-after`,
    label: afterLabel,
    timestamp: new Date(now - 240 * 1000).toISOString(),
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts,
    results: targets.map((t, i) => {
      const closed = closedAfterIds.includes(t.id);
      return {
        ...t,
        status: closed ? "CLOSED" : "OPEN",
        latencyMs: closed ? null : 2 + i * 2,
        detail: closed ? "Timeout / bloqué par règle" : "TCP OK",
      };
    }),
  };

  return [after, before];
}

export const BASE_SCENARIOS: NetOpsScenario[] = [
  {
    id: "sme-multisite",
    title: "PME Multi-Sites (Siège + Tunnel Lyon)",
    tag: "Cisco IOS · FortiGate · AD",
    category: "Entreprise & PME",
    difficulty: "Intermédiaire",
    isFaulty: false,
    description:
      "Architecture complète 7 VLANs en SVI/OSPF avec tunnel IPsec IKEv2 vers Lyon, contrôleur AD Windows et régression TCP 443 à diagnostiquer.",
    baseCidr: SME_SCENARIO_BASE_CIDR,
    subnets: SME_SCENARIO_SUBNETS,
    switching: {
      ...INITIAL_SWITCHING_STATE,
      hostname: "SW-CORE-SIEGE01",
    },
    firewall: {
      ...INITIAL_FIREWALL_STATE,
      hostname: "FW-PAR-SIEGE01",
      ipsecName: "VPN-SIEGE-LYON",
    },
    server: {
      ...INITIAL_SERVER_STATE,
      hostname: "SRV-DC01-PAR",
    },
    tcpTargets: SAMPLE_TCP_TARGETS,
    criticalPortsStr: "22, 53, 443",
    diagSymptom: "ipsec-down",
    diagDevice: "fortigate",
    buildReports: () => {
      const { before, after } = buildScenarioTcpReports();
      return [after, before];
    },
  },
  {
    id: "campus-wifi-aruba",
    title: "Campus & Wi-Fi Isolé (Aruba-CX + pfSense)",
    tag: "ArubaOS-CX · pfSense · Linux",
    category: "Campus & Éducation",
    difficulty: "Intermédiaire",
    isFaulty: false,
    description:
      "Campus multi-bâtiments avec VLAN Wi-Fi Invités isolé, bornes managées, vidéosurveillance IP dédiée et serveur Ubuntu Netplan/UFW.",
    baseCidr: "172.16.0.0/16",
    subnets: [
      { id: "camp-1", name: "Bureaux & Administration", vlanId: 10, requiredHosts: 220, gatewayPosition: "first" },
      { id: "camp-2", name: "Bornes Wi-Fi Management", vlanId: 25, requiredHosts: 45, gatewayPosition: "first" },
      { id: "camp-3", name: "Wi-Fi Invités Captif", vlanId: 40, requiredHosts: 450, gatewayPosition: "first" },
      { id: "camp-4", name: "Vidéosurveillance & NVR", vlanId: 60, requiredHosts: 60, gatewayPosition: "first" },
      { id: "camp-5", name: "Serveurs Campus Linux", vlanId: 20, requiredHosts: 28, gatewayPosition: "first" },
      { id: "camp-6", name: "Management NOC", vlanId: 99, requiredHosts: 14, gatewayPosition: "first" },
    ],
    switching: {
      vendor: "aruba-cx",
      hostname: "SW-CORE-CAMPUS01",
      domainName: "campus.local",
      managementVlan: 99,
      managementIpCidr: "172.16.4.18/28",
      defaultGateway: "172.16.0.1",
      sshOnly: true,
      disableHttp: true,
      dhcpSnooping: true,
      bpduGuard: true,
      routingMode: "svi",
      routingProtocol: "ospf",
      uplinkInterface: "1/1/48",
      vlans: [
        { id: "cv1", vlanId: 10, name: "Bureaux", gatewayCidr: "172.16.2.1/24" },
        { id: "cv2", vlanId: 20, name: "Serveurs", gatewayCidr: "172.16.4.33/27" },
        { id: "cv3", vlanId: 40, name: "WiFi_Invites", gatewayCidr: "172.16.0.1/23" },
        { id: "cv4", vlanId: 60, name: "Videosurveillance", gatewayCidr: "172.16.3.1/26" },
        { id: "cv5", vlanId: 99, name: "Management", gatewayCidr: "172.16.4.17/28" },
      ],
      ports: [
        {
          id: "cp1",
          interfaceRange: "1/1/47-1/1/48",
          mode: "trunk",
          vlanId: 10,
          allowedVlans: "10,20,25,40,60,99",
          nativeVlan: 99,
          description: "UPLINK_PFSENSE_ET_DISTRIBUTION",
          portSecurity: false,
          maxMac: 4,
        },
        {
          id: "cp2",
          interfaceRange: "1/1/1-1/1/24",
          mode: "access",
          vlanId: 10,
          allowedVlans: "10",
          nativeVlan: 1,
          description: "POSTES_ET_SALLES_COURS",
          portSecurity: true,
          maxMac: 2,
        },
        {
          id: "cp3",
          interfaceRange: "1/1/25-1/1/36",
          mode: "trunk",
          vlanId: 25,
          allowedVlans: "25,40",
          nativeVlan: 25,
          description: "BORNES_WIFI_ARUBA_AP",
          portSecurity: false,
          maxMac: 8,
        },
      ],
    },
    firewall: {
      vendor: "pfsense",
      hostname: "FW-CAMPUS-PFS01",
      wanInterface: "igb0",
      wanIpCidr: "203.0.113.42/29",
      wanGateway: "203.0.113.41",
      lanInterface: "igb1",
      lanIpCidr: "172.16.0.254/23",
      dmzInterface: "igb2",
      dmzIpCidr: "172.16.4.1/28",
      enableIpsec: false,
      ipsecName: "VPN-RECTORAT",
      ipsecRemotePeer: "198.51.100.80",
      ipsecLocalSubnet: "172.16.0.0/16",
      ipsecRemoteSubnet: "172.20.0.0/16",
      ipsecPskPlaceholder: "<CLE_PSK_CAMPUS>",
      rules: [
        {
          id: "cr1",
          name: "GUEST_WIFI_TO_WAN_ONLY",
          srcIntf: "igb1",
          dstIntf: "igb0",
          srcAddr: "VLAN_40_GUEST",
          dstAddr: "all",
          service: "HTTP,HTTPS,DNS",
          action: "ACCEPT",
          nat: true,
          log: true,
        },
        {
          id: "cr2",
          name: "ISOLATE_GUEST_FROM_LAN",
          srcIntf: "igb1",
          dstIntf: "igb1",
          srcAddr: "VLAN_40_GUEST",
          dstAddr: "RFC1918_INTERNE",
          service: "ALL",
          action: "DENY",
          nat: false,
          log: true,
        },
        {
          id: "cr3",
          name: "ADMIN_TO_NVR_HTTPS",
          srcIntf: "igb1",
          dstIntf: "igb2",
          srcAddr: "VLAN_10_BUREAUX",
          dstAddr: "VLAN_60_NVR",
          service: "HTTPS,RTSP",
          action: "ACCEPT",
          nat: false,
          log: true,
        },
      ],
      dnatRules: [
        {
          id: "cvip1",
          name: "VIP_PORTAIL_CAPTIF",
          externalIp: "203.0.113.42",
          externalPort: 443,
          internalIp: "172.16.4.40",
          internalPort: 443,
          protocol: "TCP",
        },
      ],
    },
    server: {
      ...INITIAL_SERVER_STATE,
      platform: "linux-bash",
      hostname: "SRV-RADIUS-01",
      interfaceName: "ens18",
      ipCidr: "172.16.4.40/27",
      gateway: "172.16.4.33",
      dnsServers: "172.16.4.40, 9.9.9.9",
      domainFqdn: "campus.local",
      linuxNetMode: "netplan",
      sshPort: 2222,
      linuxFirewall: "ufw",
      enableLinuxDhcpDns: true,
    },
    tcpTargets: [
      { id: "ct1", host: "172.16.4.40", port: 53, description: "DNS Campus Linux (VLAN 20)" },
      { id: "ct2", host: "172.16.4.40", port: 2222, description: "SSH Durci Serveur Campus" },
      { id: "ct3", host: "172.16.4.40", port: 443, description: "Portail Captif / Radius HTTPS" },
      { id: "ct4", host: "172.16.3.10", port: 554, description: "Flux Vidéo NVR RTSP" },
      { id: "ct5", host: "172.16.4.18", port: 22, description: "Switch Cœur Aruba-CX SSH" },
    ],
    criticalPortsStr: "22, 53, 443, 554",
    diagSymptom: "no-internet-vlan",
    diagDevice: "aruba-cx",
    buildReports: () =>
      makeScenarioReports(
        "campus",
        "Avant durcissement Wi-Fi Invités",
        "Après isolation VLAN 40 & règles pfSense",
        [
          { id: "ct1", host: "172.16.4.40", port: 53, description: "DNS Campus Linux (VLAN 20)", status: "OPEN" } as unknown as TcpTarget,
          { id: "ct2", host: "172.16.4.40", port: 2222, description: "SSH Durci Serveur Campus" } as TcpTarget,
          { id: "ct3", host: "172.16.4.40", port: 443, description: "Portail Captif / Radius HTTPS" } as TcpTarget,
          { id: "ct4", host: "172.16.3.10", port: 554, description: "Flux Vidéo NVR RTSP" } as TcpTarget,
          { id: "ct5", host: "172.16.4.18", port: 22, description: "Switch Cœur Aruba-CX SSH" } as TcpTarget,
        ].map((t) => ({ id: t.id, host: t.host, port: t.port, description: t.description })),
        [22, 53, 443, 554],
        ["ct3"],
        []
      ),
  },
  {
    id: "clinique-sante",
    title: "Clinique & Imagerie PACS (Zero-Trust Santé)",
    tag: "Cisco IOS · FortiGate · Windows AD",
    category: "Santé & Critique",
    difficulty: "Avancé",
    isFaulty: false,
    description:
      "Réseau médical segmenté : isolement strict du biomédical/PACS, Port-Security max 1 MAC par prise, VLAN Téléconsultation en DMZ.",
    baseCidr: "10.50.0.0/16",
    subnets: [
      { id: "med-1", name: "Postes Soins & Secrétariat", vlanId: 10, requiredHosts: 120, gatewayPosition: "first" },
      { id: "med-2", name: "Imagerie PACS / DICOM", vlanId: 20, requiredHosts: 40, gatewayPosition: "first" },
      { id: "med-3", name: "Capteurs Biomédicaux Isolés", vlanId: 35, requiredHosts: 55, gatewayPosition: "first" },
      { id: "med-4", name: "Serveurs DPI / HDS", vlanId: 22, requiredHosts: 24, gatewayPosition: "first" },
      { id: "med-5", name: "DMZ Téléconsultation", vlanId: 50, requiredHosts: 12, gatewayPosition: "first" },
      { id: "med-6", name: "Administration NOC", vlanId: 99, requiredHosts: 10, gatewayPosition: "first" },
    ],
    switching: {
      ...INITIAL_SWITCHING_STATE,
      vendor: "cisco-ios",
      hostname: "SW-CORE-CLINIQUE01",
      domainName: "clinique.local",
      managementVlan: 99,
      managementIpCidr: "10.50.2.34/28",
      defaultGateway: "10.50.0.1",
      sshOnly: true,
      disableHttp: true,
      dhcpSnooping: true,
      bpduGuard: true,
      routingMode: "svi",
      routingProtocol: "static",
      uplinkInterface: "GigabitEthernet0/1",
      vlans: [
        { id: "mv1", vlanId: 10, name: "Soins", gatewayCidr: "10.50.0.1/25" },
        { id: "mv2", vlanId: 20, name: "Imagerie_PACS", gatewayCidr: "10.50.1.1/26" },
        { id: "mv3", vlanId: 22, name: "Serveurs_DPI", gatewayCidr: "10.50.1.129/27" },
        { id: "mv4", vlanId: 35, name: "Biomedical", gatewayCidr: "10.50.0.129/26" },
        { id: "mv5", vlanId: 99, name: "Management", gatewayCidr: "10.50.2.33/28" },
      ],
      ports: [
        {
          id: "mp1",
          interfaceRange: "GigabitEthernet0/1-2",
          mode: "trunk",
          vlanId: 10,
          allowedVlans: "10,20,22,35,50,99",
          nativeVlan: 99,
          description: "UPLINK_FORTIGATE_SANTE",
          portSecurity: false,
          maxMac: 2,
        },
        {
          id: "mp2",
          interfaceRange: "GigabitEthernet0/3-20",
          mode: "access",
          vlanId: 10,
          allowedVlans: "10",
          nativeVlan: 1,
          description: "POSTES_SOINS_PORTSEC_STRICT",
          portSecurity: true,
          maxMac: 1,
        },
        {
          id: "mp3",
          interfaceRange: "GigabitEthernet0/21-24",
          mode: "access",
          vlanId: 35,
          allowedVlans: "35",
          nativeVlan: 1,
          description: "EQUIPEMENTS_BIOMEDICAUX",
          portSecurity: true,
          maxMac: 1,
        },
      ],
    },
    firewall: {
      ...INITIAL_FIREWALL_STATE,
      vendor: "fortigate",
      hostname: "FW-CLINIQUE-01",
      wanIpCidr: "198.51.100.18/29",
      wanGateway: "198.51.100.17",
      lanIpCidr: "10.50.0.254/24",
      dmzIpCidr: "10.50.2.17/28",
      enableIpsec: true,
      ipsecName: "VPN-CENTRE-HDS",
      ipsecRemotePeer: "203.0.113.99",
      ipsecLocalSubnet: "10.50.0.0/16",
      ipsecRemoteSubnet: "10.60.0.0/16",
      rules: [
        {
          id: "mr1",
          name: "SOINS_TO_PACS_DICOM",
          srcIntf: "port1",
          dstIntf: "port1",
          srcAddr: "VLAN_10_SOINS",
          dstAddr: "VLAN_20_PACS",
          service: "DICOM_104,HTTPS",
          action: "ACCEPT",
          nat: false,
          log: true,
        },
        {
          id: "mr2",
          name: "BLOCK_BIOMED_TO_WAN",
          srcIntf: "port1",
          dstIntf: "wan1",
          srcAddr: "VLAN_35_BIOMED",
          dstAddr: "all",
          service: "ALL",
          action: "DENY",
          nat: false,
          log: true,
        },
        {
          id: "mr3",
          name: "SOINS_TO_WAN_FILTERED",
          srcIntf: "port1",
          dstIntf: "wan1",
          srcAddr: "VLAN_10_SOINS",
          dstAddr: "all",
          service: "HTTPS,DNS",
          action: "ACCEPT",
          nat: true,
          log: true,
        },
      ],
      dnatRules: [
        {
          id: "mvip1",
          name: "VIP_TELECONSULT_HDS",
          externalIp: "198.51.100.18",
          externalPort: 443,
          internalIp: "10.50.2.20",
          internalPort: 443,
          protocol: "TCP",
        },
      ],
    },
    server: {
      ...INITIAL_SERVER_STATE,
      platform: "windows-ps",
      hostname: "SRV-DPI-DC01",
      ipCidr: "10.50.1.140/27",
      gateway: "10.50.1.129",
      dnsServers: "10.50.1.140, 1.1.1.1",
      domainFqdn: "clinique.local",
      netbiosName: "CLINIQUE",
      ous: ["Medecins", "Soins", "Imagerie", "Biomedical"],
      adUsers: [
        { id: "mu1", username: "dr.moreau", fullName: "Dr Claire Moreau", ou: "Medecins" },
        { id: "mu2", username: "i.lefevre", fullName: "Inès Lefèvre", ou: "Soins" },
      ],
    },
    tcpTargets: [
      { id: "mt1", host: "10.50.1.140", port: 53, description: "DNS Interne Clinique" },
      { id: "mt2", host: "10.50.1.140", port: 389, description: "AD Santé LDAP" },
      { id: "mt3", host: "10.50.1.10", port: 104, description: "Serveur Imagerie DICOM" },
      { id: "mt4", host: "10.50.2.20", port: 443, description: "Portail Téléconsultation DMZ" },
      { id: "mt5", host: "10.60.0.10", port: 443, description: "Réplication HDS via IPsec" },
    ],
    criticalPortsStr: "53, 104, 389, 443",
    diagSymptom: "dns-failure",
    diagDevice: "windows-server",
    buildReports: () =>
      makeScenarioReports(
        "clinique",
        "Contrôle initial réseau médical",
        "Validation DICOM & HDS après segmentation",
        [
          { id: "mt1", host: "10.50.1.140", port: 53, description: "DNS Interne Clinique" },
          { id: "mt2", host: "10.50.1.140", port: 389, description: "AD Santé LDAP" },
          { id: "mt3", host: "10.50.1.10", port: 104, description: "Serveur Imagerie DICOM" },
          { id: "mt4", host: "10.50.2.20", port: 443, description: "Portail Téléconsultation DMZ" },
          { id: "mt5", host: "10.60.0.10", port: 443, description: "Réplication HDS via IPsec" },
        ],
        [53, 104, 389, 443],
        ["mt3", "mt5"],
        []
      ),
  },
  {
    id: "agence-roas-mikrotik",
    title: "Succursale Compacte (MikroTik ROAS + IPsec)",
    tag: "MikroTik RouterOS · pfSense · Debian",
    category: "Entreprise & PME",
    difficulty: "Essentiel",
    isFaulty: false,
    description:
      "Agence de 40 collaborateurs sur plage 192.168.40.0/22 en Router-on-a-Stick (ROAS) MikroTik reliée au siège par IPsec et serveur Debian nftables.",
    baseCidr: "192.168.40.0/22",
    subnets: [
      { id: "ag-1", name: "Postes Agence", vlanId: 10, requiredHosts: 50, gatewayPosition: "first" },
      { id: "ag-2", name: "Téléphonie SIP", vlanId: 30, requiredHosts: 28, gatewayPosition: "first" },
      { id: "ag-3", name: "Imprimantes & TPE", vlanId: 45, requiredHosts: 14, gatewayPosition: "first" },
      { id: "ag-4", name: "Management Agence", vlanId: 99, requiredHosts: 6, gatewayPosition: "first" },
    ],
    switching: {
      vendor: "mikrotik-ros",
      hostname: "SW-AGENCE-LYON02",
      domainName: "lyon.corp.local",
      managementVlan: 99,
      managementIpCidr: "192.168.40.114/29",
      defaultGateway: "192.168.40.1",
      sshOnly: true,
      disableHttp: true,
      dhcpSnooping: true,
      bpduGuard: true,
      routingMode: "roas",
      routingProtocol: "static",
      uplinkInterface: "ether1",
      vlans: [
        { id: "av1", vlanId: 10, name: "Postes_Agence", gatewayCidr: "192.168.40.1/26" },
        { id: "av2", vlanId: 30, name: "VoIP_SIP", gatewayCidr: "192.168.40.65/27" },
        { id: "av3", vlanId: 45, name: "Imprimantes_TPE", gatewayCidr: "192.168.40.97/28" },
        { id: "av4", vlanId: 99, name: "Management", gatewayCidr: "192.168.40.113/29" },
      ],
      ports: [
        {
          id: "ap1",
          interfaceRange: "ether1",
          mode: "trunk",
          vlanId: 10,
          allowedVlans: "10,30,45,99",
          nativeVlan: 99,
          description: "TRUNK_ROAS_PFSENSE",
          portSecurity: false,
          maxMac: 2,
        },
        {
          id: "ap2",
          interfaceRange: "ether2-ether16",
          mode: "access",
          vlanId: 10,
          allowedVlans: "10",
          nativeVlan: 1,
          description: "POSTES_AGENCE",
          portSecurity: true,
          maxMac: 2,
        },
      ],
    },
    firewall: {
      ...INITIAL_FIREWALL_STATE,
      vendor: "pfsense",
      hostname: "FW-LYON-ROAS01",
      wanInterface: "igb0",
      wanIpCidr: "203.0.113.10/30",
      wanGateway: "203.0.113.9",
      lanInterface: "igb1",
      lanIpCidr: "192.168.40.1/26",
      dmzInterface: "igb2",
      dmzIpCidr: "192.168.40.97/28",
      enableIpsec: true,
      ipsecName: "VPN-VERS-SIEGE-PAR",
      ipsecRemotePeer: "198.51.100.2",
      ipsecLocalSubnet: "192.168.40.0/22",
      ipsecRemoteSubnet: "10.20.0.0/16",
      rules: [
        {
          id: "ar1",
          name: "LAN_TO_WAN_INTERNET",
          srcIntf: "igb1",
          dstIntf: "igb0",
          srcAddr: "NET_LAN",
          dstAddr: "all",
          service: "HTTP,HTTPS,DNS",
          action: "ACCEPT",
          nat: true,
          log: true,
        },
        {
          id: "ar2",
          name: "BLOCK_DMZ_TO_LAN",
          srcIntf: "igb2",
          dstIntf: "igb1",
          srcAddr: "NET_DMZ",
          dstAddr: "NET_LAN",
          service: "ALL",
          action: "DENY",
          nat: false,
          log: true,
        },
      ],
    },
    server: {
      ...INITIAL_SERVER_STATE,
      platform: "linux-bash",
      hostname: "SRV-RELAY-LYON",
      interfaceName: "eth0",
      ipCidr: "192.168.40.10/26",
      gateway: "192.168.40.1",
      dnsServers: "10.20.1.10, 1.1.1.1",
      domainFqdn: "lyon.corp.local",
      linuxNetMode: "interfaces",
      sshPort: 2222,
      linuxFirewall: "nftables",
      enableLinuxDhcpDns: true,
    },
    tcpTargets: [
      { id: "at1", host: "192.168.40.10", port: 2222, description: "Relais Debian Agence SSH" },
      { id: "at2", host: "192.168.40.66", port: 5060, description: "IPBX VoIP SIP" },
      { id: "at3", host: "10.20.1.10", port: 53, description: "DNS Siège via IPsec" },
      { id: "at4", host: "192.168.40.114", port: 22, description: "Switch MikroTik SSH" },
    ],
    criticalPortsStr: "22, 53, 5060",
    diagSymptom: "stp-loop",
    diagDevice: "mikrotik-ros",
    buildReports: () =>
      makeScenarioReports(
        "agence",
        "Mise en service ROAS Agence",
        "Validation post-correctif Trunk 802.1Q",
        [
          { id: "at1", host: "192.168.40.10", port: 2222, description: "Relais Debian Agence SSH" },
          { id: "at2", host: "192.168.40.66", port: 5060, description: "IPBX VoIP SIP" },
          { id: "at3", host: "10.20.1.10", port: 53, description: "DNS Siège via IPsec" },
          { id: "at4", host: "192.168.40.114", port: 22, description: "Switch MikroTik SSH" },
        ],
        [22, 53, 5060],
        ["at2", "at3"],
        []
      ),
  },
  {
    id: "datacenter-dmz-web",
    title: "Lab Datacenter & DMZ Web Multi-Tiers",
    tag: "Cisco OSPF · FortiGate VIP · Bastion",
    category: "Datacenter & Cloud",
    difficulty: "Avancé",
    isFaulty: false,
    description:
      "Architecture 3-tiers avec DMZ Frontend HTTPS, VLAN Applications, VLAN Bases de données isolées, Stockage iSCSI et Bastion SSH.",
    baseCidr: "10.100.0.0/16",
    subnets: [
      { id: "dc-1", name: "DMZ Web / Reverse-Proxy", vlanId: 50, requiredHosts: 28, gatewayPosition: "first" },
      { id: "dc-2", name: "Cluster Applications", vlanId: 60, requiredHosts: 60, gatewayPosition: "first" },
      { id: "dc-3", name: "Bases de Données SQL", vlanId: 70, requiredHosts: 25, gatewayPosition: "first" },
      { id: "dc-4", name: "Stockage iSCSI / NFS", vlanId: 80, requiredHosts: 20, gatewayPosition: "first" },
      { id: "dc-5", name: "Out-of-Band & Bastion", vlanId: 99, requiredHosts: 14, gatewayPosition: "first" },
    ],
    switching: {
      ...INITIAL_SWITCHING_STATE,
      vendor: "cisco-ios",
      hostname: "SW-DC-SPINE01",
      domainName: "dc.prod.local",
      managementVlan: 99,
      managementIpCidr: "10.100.0.146/28",
      defaultGateway: "10.100.0.1",
      routingMode: "svi",
      routingProtocol: "ospf",
      vlans: [
        { id: "dv1", vlanId: 50, name: "DMZ_Web", gatewayCidr: "10.100.0.65/27" },
        { id: "dv2", vlanId: 60, name: "App_Tier", gatewayCidr: "10.100.0.1/26" },
        { id: "dv3", vlanId: 70, name: "Database_SQL", gatewayCidr: "10.100.0.97/27" },
        { id: "dv4", vlanId: 80, name: "Storage_SAN", gatewayCidr: "10.100.0.129/27" },
        { id: "dv5", vlanId: 99, name: "OOB_Bastion", gatewayCidr: "10.100.0.145/28" },
      ],
      ports: [
        {
          id: "dp1",
          interfaceRange: "GigabitEthernet0/1-2",
          mode: "trunk",
          vlanId: 60,
          allowedVlans: "50,60,70,80,99",
          nativeVlan: 99,
          description: "UPLINK_DC_FIREWALL",
          portSecurity: false,
          maxMac: 4,
        },
      ],
    },
    firewall: {
      ...INITIAL_FIREWALL_STATE,
      vendor: "fortigate",
      hostname: "FW-DC-PERIM01",
      wanIpCidr: "198.51.100.100/29",
      wanGateway: "198.51.100.97",
      lanIpCidr: "10.100.0.254/24",
      dmzIpCidr: "10.100.0.65/27",
      enableIpsec: true,
      ipsecName: "VPN-PRA-SECOURS",
      ipsecRemotePeer: "203.0.113.200",
      ipsecLocalSubnet: "10.100.0.0/16",
      ipsecRemoteSubnet: "10.101.0.0/16",
      dnatRules: [
        {
          id: "dvip1",
          name: "VIP_RPX_PUBLIC_443",
          externalIp: "198.51.100.100",
          externalPort: 443,
          internalIp: "10.100.0.70",
          internalPort: 443,
          protocol: "TCP",
        },
        {
          id: "dvip2",
          name: "VIP_BASTION_SSH",
          externalIp: "198.51.100.100",
          externalPort: 2222,
          internalIp: "10.100.0.150",
          internalPort: 2222,
          protocol: "TCP",
        },
      ],
    },
    server: {
      ...INITIAL_SERVER_STATE,
      platform: "linux-bash",
      hostname: "SRV-BASTION-01",
      interfaceName: "ens192",
      ipCidr: "10.100.0.150/28",
      gateway: "10.100.0.145",
      dnsServers: "10.100.0.150, 1.1.1.1",
      domainFqdn: "dc.prod.local",
      linuxNetMode: "netplan",
      sshPort: 2222,
      linuxFirewall: "nftables",
      enableLinuxDhcpDns: false,
    },
    tcpTargets: [
      { id: "dt1", host: "10.100.0.70", port: 443, description: "Reverse Proxy DMZ HTTPS" },
      { id: "dt2", host: "10.100.0.10", port: 8080, description: "API App Tier Backend" },
      { id: "dt3", host: "10.100.0.100", port: 5432, description: "PostgreSQL Tier (isolé)" },
      { id: "dt4", host: "10.100.0.135", port: 3260, description: "Baie Stockage iSCSI" },
      { id: "dt5", host: "10.100.0.150", port: 2222, description: "Bastion Administration SSH" },
    ],
    criticalPortsStr: "443, 2222, 5432",
    diagSymptom: "ip-conflict-dhcp",
    diagDevice: "linux",
    buildReports: () =>
      makeScenarioReports(
        "dc",
        "Recette Datacenter Phase 1",
        "Recette Datacenter Finale",
        [
          { id: "dt1", host: "10.100.0.70", port: 443, description: "Reverse Proxy DMZ HTTPS" },
          { id: "dt2", host: "10.100.0.10", port: 8080, description: "API App Tier Backend" },
          { id: "dt3", host: "10.100.0.100", port: 5432, description: "PostgreSQL Tier (isolé)" },
          { id: "dt4", host: "10.100.0.135", port: 3260, description: "Baie Stockage iSCSI" },
          { id: "dt5", host: "10.100.0.150", port: 2222, description: "Bastion Administration SSH" },
        ],
        [443, 2222, 5432],
        ["dt4"],
        []
      ),
  },
];

export const EXAMPLE_SCENARIOS: NetOpsScenario[] = [
  ...BASE_SCENARIOS,
  ...generateCatalogScenarios(),
];

export const VULNERABLE_CISCO_CONFIG = `version 15.2
no service password-encryption
hostname SW-ACCES-TEST01
!
enable password cisco123
username admin password 0 Admin2024!
!
ip http server
no ip ssh version 2
!
snmp-server community public RW
!
vlan 10
 name PRODUCTION
vlan 20
 name SERVEURS
!
interface GigabitEthernet0/1
 description UPLINK_COEUR
 switchport mode trunk
!
interface GigabitEthernet0/2
 description PC_COMPTA
 switchport mode access
 switchport access vlan 10
!
interface GigabitEthernet0/3
 description PORT_NON_ASSIGNE
!
interface Vlan1
 ip address 10.20.0.50 255.255.255.0
 no shutdown
!
line con 0
 password cisco
 login
line vty 0 4
 password telnetpass
 login
 transport input telnet http
!
end`;

export const VULNERABLE_FORTIGATE_CONFIG = `config system global
    set hostname "FW-AGENCE-LEGACY"
    set admin-sport 80
end
config system interface
    edit "wan1"
        set mode static
        set ip 198.51.100.5 255.255.255.248
        set allowaccess ping https http telnet
    next
end
config firewall policy
    edit 1
        set name "ALLOW_ALL_ANY_ANY"
        set srcintf "port1"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end`;

export const VULNERABLE_LINUX_CONFIG = `# /etc/ssh/sshd_config (non durci)
Port 22
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
X11Forwarding yes
# UFW non actif / aucune règle DROP par défaut`;

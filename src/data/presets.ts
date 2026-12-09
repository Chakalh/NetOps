import {
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  TcpReport,
  TcpTarget,
  VlsmSubnetRequest,
} from "../types/netops";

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

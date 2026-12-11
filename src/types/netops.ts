export type ModuleId = "vlsm" | "generator" | "topology" | "diagnostics" | "auditor";

export interface VlsmSubnetRequest {
  id: string;
  name: string;
  vlanId: number;
  requiredHosts: number;
  customPrefix?: number | null;
  gatewayPosition: "first" | "last";
}

export interface VlsmCalculatedSubnet {
  id: string;
  name: string;
  vlanId: number;
  requiredHosts: number;
  prefix: number;
  subnetMask: string;
  networkAddress: string;
  firstUsableIp: string;
  lastUsableIp: string;
  broadcastAddress: string;
  gatewayIp: string;
  usableHosts: number;
  allocatedSize: number;
  utilizationPct: number;
  startUint: number;
  endUint: number;
  overflow: boolean;
  isCustomMask?: boolean;
  insufficientMask?: boolean;
  ipv6Cidr?: string;
  ipv6Gateway?: string;
  ipv6Overflow?: boolean;
}

export interface VlsmSummary {
  validBase: boolean;
  baseError?: string;
  baseNetwork: string;
  basePrefix: number;
  totalParentAddresses: number;
  totalAllocatedAddresses: number;
  remainingAddresses: number;
  usedPct: number;
  hasOverflow: boolean;
  subnets: VlsmCalculatedSubnet[];
  ipv6Enabled?: boolean;
  baseIpv6Cidr?: string;
  validBaseIpv6?: boolean;
  baseIpv6Error?: string;
  hasIpv6Overflow?: boolean;
}

export type SwitchVendor = "cisco-ios" | "aruba-cx" | "mikrotik-ros";
export type RoutingMode = "roas" | "svi";
export type DynamicRoutingProtocol = "static" | "ospf";

export interface PortAssignment {
  id: string;
  interfaceRange: string;
  mode: "access" | "trunk";
  vlanId: number;
  allowedVlans: string;
  nativeVlan: number;
  description: string;
  portSecurity: boolean;
  maxMac: number;
}

export interface SwitchVlanEntry {
  id: string;
  vlanId: number;
  name: string;
  gatewayCidr: string;
  ipv6Cidr?: string;
}

export interface SwitchingConfigState {
  vendor: SwitchVendor;
  hostname: string;
  domainName: string;
  managementVlan: number;
  managementIpCidr: string;
  defaultGateway: string;
  sshOnly: boolean;
  disableHttp: boolean;
  dhcpSnooping: boolean;
  bpduGuard: boolean;
  enableIpv6?: boolean;
  routingMode: RoutingMode;
  routingProtocol: DynamicRoutingProtocol;
  uplinkInterface: string;
  vlans: SwitchVlanEntry[];
  ports: PortAssignment[];
}

export type FirewallVendor = "fortigate" | "pfsense";

export interface FirewallRule {
  id: string;
  name: string;
  srcIntf: string;
  dstIntf: string;
  srcAddr: string;
  dstAddr: string;
  service: string;
  action: "ACCEPT" | "DENY";
  nat: boolean;
  log: boolean;
}

export interface DnatRule {
  id: string;
  name: string;
  externalIp: string;
  externalPort: number;
  internalIp: string;
  internalPort: number;
  protocol: "TCP" | "UDP";
}

export interface FirewallConfigState {
  vendor: FirewallVendor;
  hostname: string;
  wanInterface: string;
  wanIpCidr: string;
  wanGateway: string;
  lanInterface: string;
  lanIpCidr: string;
  dmzInterface: string;
  dmzIpCidr: string;
  enableIpv6?: boolean;
  wanIpv6Cidr?: string;
  lanIpv6Cidr?: string;
  dmzIpv6Cidr?: string;
  enableIpsec: boolean;
  ipsecName: string;
  ipsecRemotePeer: string;
  ipsecLocalSubnet: string;
  ipsecRemoteSubnet: string;
  ipsecPskPlaceholder: string;
  rules: FirewallRule[];
  dnatRules: DnatRule[];
}

export type ServerPlatform = "windows-ps" | "linux-bash";

export interface AdUserEntry {
  id: string;
  username: string;
  fullName: string;
  ou: string;
}

export interface ServerConfigState {
  platform: ServerPlatform;
  hostname: string;
  interfaceName: string;
  ipCidr: string;
  gateway: string;
  dnsServers: string;
  enableIpv6?: boolean;
  ipv6Cidr?: string;
  ipv6Gateway?: string;
  // Windows
  domainFqdn: string;
  netbiosName: string;
  ous: string[];
  adUsers: AdUserEntry[];
  enableDhcpScope: boolean;
  enableDnsZone: boolean;
  // Linux
  linuxNetMode: "netplan" | "interfaces";
  sshPort: number;
  linuxFirewall: "ufw" | "nftables";
  enableLinuxDhcpDns: boolean;
}

export type SymptomId =
  | "no-internet-vlan"
  | "ip-conflict-dhcp"
  | "ipsec-down"
  | "dns-failure"
  | "stp-loop";

export type DiagnosticDevice =
  | "cisco-ios"
  | "aruba-cx"
  | "mikrotik-ros"
  | "fortigate"
  | "pfsense"
  | "windows-server"
  | "linux";

export interface TcpTarget {
  id: string;
  host: string;
  port: number;
  description: string;
}

export interface TcpTestResultRow {
  id: string;
  host: string;
  port: number;
  description: string;
  status: "OPEN" | "CLOSED";
  latencyMs: number | null;
  detail: string;
}

export interface TcpReport {
  id: string;
  label: string;
  timestamp: string;
  mode: "server" | "simulation";
  timeoutMs: number;
  criticalPorts: number[];
  results: TcpTestResultRow[];
}

export interface TcpComparisonLog {
  id: string;
  timestamp: string;
  beforeReportId: string;
  afterReportId: string;
  beforeLabel: string;
  afterLabel: string;
  newlyOpened: number;
  newlyClosed: number;
  criticalRegressions: number;
  content: string;
}

export type AuditSeverity = "Critique" | "Élevé" | "Moyen" | "Info";

export interface AuditFinding {
  id: string;
  severity: AuditSeverity;
  title: string;
  lineHint: string;
  snippet: string;
  risk: string;
  patch: string;
}

export interface AuditReport {
  score: number;
  detectedPlatform: string;
  summary: string;
  findings: AuditFinding[];
  correctedConfig: string;
}

export type ScenarioCategory =
  | "Entreprise & PME"
  | "Campus & Éducation"
  | "Santé & Critique"
  | "Industrie & IoT"
  | "Datacenter & Cloud"
  | "Collectivité & Commerce"
  | "Dépannage & Pannes TSSR";

export type ScenarioFaultKind =
  | "vlsm-overflow"
  | "missing-trunk-vlan"
  | "server-gateway-mismatch"
  | "weak-switch-security"
  | "firewall-no-nat"
  | "firewall-dmz-exposed"
  | "native-vlan-one"
  | "ipsec-overlap"
  | "multi-fault";

export interface NetOpsScenario {
  id: string;
  title: string;
  tag: string;
  category: ScenarioCategory;
  difficulty: "Essentiel" | "Intermédiaire" | "Avancé";
  description: string;
  isFaulty: boolean;
  faultKind?: ScenarioFaultKind;
  faultSummary?: string;
  faultHint?: string;
  faultyAuditConfig?: string;
  baseCidr: string;
  subnets: VlsmSubnetRequest[];
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
  tcpTargets: TcpTarget[];
  criticalPortsStr: string;
  diagSymptom: SymptomId;
  diagDevice: DiagnosticDevice;
  buildReports: () => TcpReport[];
}


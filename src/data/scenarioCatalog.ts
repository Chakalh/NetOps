import {
  DiagnosticDevice,
  FirewallVendor,
  NetOpsScenario,
  ScenarioCategory,
  ScenarioFaultKind,
  ServerPlatform,
  SwitchVendor,
  SymptomId,
  TcpReport,
  TcpTarget,
  VlsmSubnetRequest,
} from "../types/netops";
import { calculateVlsm, ipToUint32, uint32ToIp } from "../utils/vlsm";

interface SectorTemplate {
  category: Exclude<ScenarioCategory, "Dépannage & Pannes TSSR">;
  orgs: string[];
  domainSuffix: string;
  vlanBlueprints: Array<{ name: string; vlanId: number; hosts: number }>;
  ous: string[];
  services: Array<{ port: number; desc: string }>;
}

const SECTOR_TEMPLATES: SectorTemplate[] = [
  {
    category: "Entreprise & PME",
    orgs: [
      "Cabinet Conseil Horizon",
      "Groupe Finexis",
      "Bureau d'Études Vecteur",
      "Assurances Atlantique",
      "Expertise Comptable Valois",
      "Agence Digitale Nord",
      "Société Bâtiment Mercure",
      "Holding Méridien",
      "Cabinet Notarial Saint-Marc",
      "PME Négoce Sud",
      "Ingénierie Aéro",
      "Groupe Services Éclair",
      "PME Édition Lumière",
      "Transport Express Loire",
      "Audit & Stratégie Rhône",
      "Cabinet Architecture Prisme",
    ],
    domainSuffix: "corp.local",
    vlanBlueprints: [
      { name: "Bureautique & ERP", vlanId: 10, hosts: 95 },
      { name: "Serveurs AD & Fichiers", vlanId: 20, hosts: 24 },
      { name: "Téléphonie IP (VoIP)", vlanId: 30, hosts: 50 },
      { name: "Wi-Fi Collaborateurs", vlanId: 40, hosts: 60 },
      { name: "DMZ Portail Client", vlanId: 50, hosts: 10 },
      { name: "Administration NOC", vlanId: 99, hosts: 12 },
    ],
    ous: ["Direction", "Compta", "Commercial", "IT"],
    services: [
      { port: 53, desc: "DNS Interne AD" },
      { port: 389, desc: "Annuaire LDAP / AD" },
      { port: 443, desc: "Portail Intranet HTTPS" },
      { port: 5060, desc: "IPBX VoIP SIP" },
    ],
  },
  {
    category: "Campus & Éducation",
    orgs: [
      "Lycée Polyvalent Jean-Jaurès",
      "Campus Sciences & Tech",
      "Université Droit & Éco",
      "CFA Métiers du Numérique",
      "École Supérieure Design",
      "IUT Réseaux & Télécoms",
      "Collège Victor-Hugo",
      "Institut Formation Santé",
      "Campus Agronomie Ouest",
      "École Ingénieurs Polytech",
      "Centre Formation Pro Est",
      "Pôle Universitaire Alsace",
      "Académie Arts Appliqués",
      "Lycée Technique Eiffel",
      "Campus Innovation Méditerranée",
      "École de Commerce Europe",
    ],
    domainSuffix: "edu.local",
    vlanBlueprints: [
      { name: "Salles Pédagogiques", vlanId: 10, hosts: 200 },
      { name: "Administration & Vie Scolaire", vlanId: 15, hosts: 45 },
      { name: "Serveurs ENT & Pédago", vlanId: 20, hosts: 28 },
      { name: "Wi-Fi Étudiants Isolé", vlanId: 40, hosts: 320 },
      { name: "Bornes Wi-Fi Management", vlanId: 25, hosts: 36 },
      { name: "Management Infrastructure", vlanId: 99, hosts: 14 },
    ],
    ous: ["Administration", "Enseignants", "Etudiants", "Laboratoires"],
    services: [
      { port: 53, desc: "DNS Campus" },
      { port: 443, desc: "ENT / Portail Captif HTTPS" },
      { port: 1812, desc: "Serveur RADIUS Wi-Fi" },
      { port: 2222, desc: "Administration SSH Durcie" },
    ],
  },
  {
    category: "Santé & Critique",
    orgs: [
      "Clinique Saint-Luc",
      "Centre Imagerie RadMed",
      "Hôpital Privé Pasteur",
      "Polyclinique Val d'Or",
      "Laboratoire BioAnalyse",
      "EHPAD Les Oliviers",
      "Centre Rééducation Parc",
      "Clinique Ophtalmo Vision",
      "Pôle Santé Mutualiste",
      "Institut Cardiologie Sud",
      "Maison Médicale Bel-Air",
      "Centre Dentaire Étoile",
      "Clinique Maternité Soleil",
      "Laboratoire Génétique Nova",
      "Centre Dialyse Atlantique",
      "Hôpital Jour Ambroise",
    ],
    domainSuffix: "sante.local",
    vlanBlueprints: [
      { name: "Postes Soins & Accueil", vlanId: 10, hosts: 110 },
      { name: "Imagerie PACS / DICOM", vlanId: 20, hosts: 38 },
      { name: "Serveurs DPI HDS", vlanId: 22, hosts: 26 },
      { name: "Capteurs Biomédicaux", vlanId: 35, hosts: 52 },
      { name: "DMZ Téléconsultation", vlanId: 50, hosts: 12 },
      { name: "Administration NOC", vlanId: 99, hosts: 10 },
    ],
    ous: ["Medecins", "Infirmiers", "Secretariat", "Biomedical"],
    services: [
      { port: 53, desc: "DNS Médical Interne" },
      { port: 104, desc: "Flux Imagerie DICOM" },
      { port: 389, desc: "Annuaire HDS LDAP" },
      { port: 443, desc: "Portail DPI / Téléconsultation" },
    ],
  },
  {
    category: "Industrie & IoT",
    orgs: [
      "Usine Agro-Tech Bretagne",
      "Site Métallurgie Lorraine",
      "Entrepôt Logistique Nord",
      "Atelier Robotique Rhône",
      "Plateforme ColdChain Sud",
      "Usine Automobile Est",
      "Site Chimie Fine Lyon",
      "Manufacture Précision Jura",
      "Centrale Énergie Solaire",
      "Fonderie Moderne Loire",
      "Atelier Aéronautique Midi",
      "Centre Tri Automatisé",
      "Usine Packaging Alsace",
      "Hub Fret International",
      "Site Maintenance Ferroviaire",
      "Usine Composants Optiques",
    ],
    domainSuffix: "usine.local",
    vlanBlueprints: [
      { name: "Bureaux & GPAO", vlanId: 10, hosts: 70 },
      { name: "Automates PLC / SCADA (OT)", vlanId: 30, hosts: 90 },
      { name: "Caméras & Contrôle Accès", vlanId: 60, hosts: 55 },
      { name: "Serveurs Supervision MES", vlanId: 20, hosts: 22 },
      { name: "Terminaux Scanners Wi-Fi", vlanId: 40, hosts: 80 },
      { name: "Bastion & Management OT", vlanId: 99, hosts: 12 },
    ],
    ous: ["Production", "Maintenance", "Qualite", "Logistique"],
    services: [
      { port: 502, desc: "Passerelle Modbus TCP OT" },
      { port: 554, desc: "Flux NVR Vidéosurveillance" },
      { port: 443, desc: "Interface MES Supervision" },
      { port: 2222, desc: "Bastion Maintenance SSH" },
    ],
  },
  {
    category: "Datacenter & Cloud",
    orgs: [
      "Baie Production SaaS",
      "Cluster Hébergement Ouest",
      "Noeud PRA Multi-Zones",
      "Lab Kubernetes Bare-Metal",
      "Datacenter Edge Marseille",
      "Infrastructure DevOps CI/CD",
      "Ferme Virtualisation Proxmox",
      "Plateforme E-Commerce Haute-Dispo",
      "Cluster Bases SQL Critiques",
      "Passerelle API B2B",
      "Zone DMZ Micro-Services",
      "Pod Stockage Ceph / iSCSI",
      "Environnement Pré-Production",
      "Infrastructure Backup VEEAM",
      "Cluster VDI Télétravail",
      "Pop Opérateur Régional",
    ],
    domainSuffix: "dc.local",
    vlanBlueprints: [
      { name: "DMZ Reverse-Proxy & WAF", vlanId: 50, hosts: 28 },
      { name: "Noeuds Applicatifs", vlanId: 60, hosts: 60 },
      { name: "Bases de Données Isolées", vlanId: 70, hosts: 26 },
      { name: "Réseau Stockage iSCSI", vlanId: 80, hosts: 22 },
      { name: "Réplication & Sauvegarde", vlanId: 85, hosts: 18 },
      { name: "OOB / IPMI & Bastion", vlanId: 99, hosts: 14 },
    ],
    ous: ["SRE", "DBA", "SecOps", "Automation"],
    services: [
      { port: 443, desc: "Ingress HTTPS Frontend" },
      { port: 5432, desc: "Cluster PostgreSQL" },
      { port: 3260, desc: "Stockage SAN iSCSI" },
      { port: 2222, desc: "Bastion Administration" },
    ],
  },
  {
    category: "Collectivité & Commerce",
    orgs: [
      "Mairie & Services Techniques",
      "Hôtel 4* Côte d'Azur",
      "Centre Commercial Confluence",
      "Médiathèque Municipale",
      "Chaîne Retail Optique",
      "Communauté de Communes",
      "Complexe Sportif Aquatique",
      "Musée Art Contemporain",
      "Office de Tourisme Alpin",
      "Magasin Distribution Bio",
      "Théâtre & Scène Nationale",
      "Gare Routière Régionale",
      "Résidence Services Seniors",
      "Base de Loisirs Nautique",
      "Palais des Congrès",
      "Hôtel Mercure Centre",
    ],
    domainSuffix: "public.local",
    vlanBlueprints: [
      { name: "Guichets & Bureaux", vlanId: 10, hosts: 80 },
      { name: "Caisses TPE & Monétique", vlanId: 35, hosts: 35 },
      { name: "Wi-Fi Public Visiteurs", vlanId: 40, hosts: 210 },
      { name: "Serveurs Locaux & Billetterie", vlanId: 20, hosts: 20 },
      { name: "Affichage Dynamique & Caméras", vlanId: 60, hosts: 45 },
      { name: "Administration NOC", vlanId: 99, hosts: 10 },
    ],
    ous: ["Accueil", "Administration", "Technique", "Regie"],
    services: [
      { port: 53, desc: "DNS Local" },
      { port: 443, desc: "Portail Captif / Billetterie" },
      { port: 8443, desc: "Contrôleur TPE / Caisses" },
      { port: 2222, desc: "Administration SSH" },
    ],
  },
];

const CITIES = [
  "Paris",
  "Lyon",
  "Marseille",
  "Toulouse",
  "Nantes",
  "Lille",
  "Bordeaux",
  "Strasbourg",
  "Rennes",
  "Nice",
  "Grenoble",
  "Montpellier",
  "Tours",
  "Dijon",
  "Angers",
  "Reims",
];

const SWITCH_VENDORS: SwitchVendor[] = ["cisco-ios", "aruba-cx", "mikrotik-ros"];
const FW_VENDORS: FirewallVendor[] = ["fortigate", "pfsense"];
const SERVER_PLATFORMS: ServerPlatform[] = ["windows-ps", "linux-bash"];
const FAULT_KINDS: ScenarioFaultKind[] = [
  "vlsm-overflow",
  "missing-trunk-vlan",
  "server-gateway-mismatch",
  "weak-switch-security",
  "firewall-no-nat",
  "firewall-dmz-exposed",
  "native-vlan-one",
  "ipsec-overlap",
  "multi-fault",
];

function slugTag(city: string, idx: number): string {
  const clean = city
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^A-Za-z]/g, "")
    .slice(0, 3)
    .toUpperCase();
  return `${clean}${String(idx).padStart(2, "0")}`;
}

function getUplinkName(vendor: SwitchVendor): string {
  if (vendor === "aruba-cx") return "1/1/48";
  if (vendor === "mikrotik-ros") return "ether1";
  return "GigabitEthernet0/1";
}

function getAccessPortRange(vendor: SwitchVendor): string {
  if (vendor === "aruba-cx") return "1/1/1-1/1/24";
  if (vendor === "mikrotik-ros") return "ether2-ether16";
  return "GigabitEthernet0/2-20";
}

function getServerPortRange(vendor: SwitchVendor): string {
  if (vendor === "aruba-cx") return "1/1/25-1/1/32";
  if (vendor === "mikrotik-ros") return "ether17-ether24";
  return "GigabitEthernet0/21-24";
}

function faultDescriptions(kind: ScenarioFaultKind, missingVlanId: number): {
  titleSuffix: string;
  summary: string;
  hint: string;
  symptom: SymptomId;
} {
  switch (kind) {
    case "vlsm-overflow":
      return {
        titleSuffix: "Anomalie : Débordement plage VLSM",
        summary:
          "Le bloc IPv4 parent (/24) est trop petit pour accueillir l'ensemble des sous-réseaux demandés.",
        hint: "Module 1 (VLSM) : passez le bloc parent en /16 ou /20, ou ajustez la taille des sous-réseaux pour éliminer le débordement.",
        symptom: "ip-conflict-dhcp",
      };
    case "missing-trunk-vlan":
      return {
        titleSuffix: `Anomalie : VLAN ${missingVlanId} absent du Trunk`,
        summary: `Le VLAN ${missingVlanId} est configuré sur le switch mais oublié dans « allowedVlans » du trunk uplink vers le pare-feu.`,
        hint: `Module 2 (Switching > Attribution des Ports) : ajoutez le VLAN ${missingVlanId} dans la liste des VLANs autorisés du port trunk.`,
        symptom: "no-internet-vlan",
      };
    case "server-gateway-mismatch":
      return {
        titleSuffix: "Anomalie : Passerelle serveur erronée",
        summary:
          "La passerelle par défaut du serveur ne correspond pas à la SVI du sous-réseau dans lequel il se trouve.",
        hint: "Module 2 (Serveur) : vérifiez l'adresse de passerelle et alignez-la avec l'IP de la SVI du VLAN serveur.",
        symptom: "no-internet-vlan",
      };
    case "weak-switch-security":
      return {
        titleSuffix: "Anomalie : Durcissement Switch L2 manquant",
        summary:
          "Telnet/HTTP restent actifs sur le switch, et DHCP Snooping ainsi que BPDU Guard sont désactivés.",
        hint: "Module 2 (Switching) : activez SSHv2 uniquement, désactivez HTTP, et cochez DHCP Snooping + BPDU Guard.",
        symptom: "stp-loop",
      };
    case "firewall-no-nat":
      return {
        titleSuffix: "Anomalie : Sortie Internet sans NAT",
        summary:
          "La règle pare-feu LAN vers WAN autorise le flux mais le NAT source (Masquerade) est désactivé (et une règle DENY bloque).",
        hint: "Module 2 (Pare-feu) : activez le NAT sur la règle LAN->WAN et supprimez la règle DENY ALL bloquante.",
        symptom: "no-internet-vlan",
      };
    case "firewall-dmz-exposed":
      return {
        titleSuffix: "Anomalie : DMZ autorisée vers LAN",
        summary:
          "Une règle pare-feu autorise la DMZ à initier des connexions libres vers le LAN interne (violation de cloisonnement).",
        hint: "Module 2 (Pare-feu) : passez la règle DMZ vers LAN en action DENY et conservez la journalisation.",
        symptom: "dns-failure",
      };
    case "native-vlan-one":
      return {
        titleSuffix: "Anomalie : VLAN natif laissé sur VLAN 1",
        summary:
          "Le port trunk uplink conserve le VLAN natif 1 par défaut, exposant l'infrastructure au VLAN Hopping.",
        hint: "Module 2 (Switching > Attribution des Ports) : définissez le VLAN natif du trunk sur le VLAN de Management (ex: 99).",
        symptom: "stp-loop",
      };
    case "ipsec-overlap":
      return {
        titleSuffix: "Anomalie : Chevauchement sous-réseaux IPsec",
        summary:
          "Le tunnel IPsec IKEv2 déclare un sous-réseau distant identique au sous-réseau local, empêchant le routage VPN.",
        hint: "Module 2 (Pare-feu > Tunnel IPsec) : corrigez le sous-réseau distant pour qu'il soit distinct du LAN local.",
        symptom: "ipsec-down",
      };
    case "multi-fault":
    default:
      return {
        titleSuffix: "Anomalie Multiple : Trunk + Durcissement + Passerelle",
        summary:
          "Panne combinée typique d'examen TSSR : VLAN omis du trunk, protections L2 désactivées et passerelle serveur incohérente.",
        hint: "Vérifiez successivement le trunk 802.1Q et les options L2 dans Switching, puis la passerelle IP dans Serveur.",
        symptom: "no-internet-vlan",
      };
  }
}

function buildFaultyAuditSample(
  swVendor: SwitchVendor,
  fwVendor: FirewallVendor,
  srvPlatform: ServerPlatform,
  hostname: string
): string {
  if (swVendor === "cisco-ios" && srvPlatform === "windows-ps") {
    return `! Configuration erronée ${hostname} à auditer (Module 5)
no service password-encryption
hostname ${hostname}
enable password cisco123
username admin password 0 Tssr2026!
ip http server
no ip ssh version 2
snmp-server community public RW
line vty 0 4
 password telnet
 transport input telnet http`;
  }
  if (fwVendor === "fortigate") {
    return `# Extrait pare-feu ${hostname} vulnérable (Module 5)
config system global
    set hostname "${hostname}"
    set admin-sport 80
end
config system interface
    edit "wan1"
        set allowaccess ping http https telnet
    next
end
config firewall policy
    edit 1
        set name "ANY_ANY_PERMIT"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
end`;
  }
  return `# /etc/ssh/sshd_config (${hostname}) à durcir (Module 5)
Port 22
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
X11Forwarding yes`;
}

function buildScenarioTcpReportsHelper(
  prefix: string,
  targets: TcpTarget[],
  criticalPorts: number[],
  faultKind?: ScenarioFaultKind
): TcpReport[] {
  const now = Date.now();
  const before: TcpReport = {
    id: `${prefix}-before`,
    label: faultKind ? "Baseline avant incident" : "Contrôle initial avant recette",
    timestamp: new Date(now - 3600 * 1000).toISOString(),
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts,
    results: targets.map((t, idx) => ({
      ...t,
      status: idx === targets.length - 1 && !faultKind ? "CLOSED" : "OPEN",
      latencyMs: idx === targets.length - 1 && !faultKind ? null : 3 + idx * 2,
      detail:
        idx === targets.length - 1 && !faultKind
          ? "Service en attente de mise en route"
          : "TCP SYN/ACK OK",
    })),
  };

  const after: TcpReport = {
    id: `${prefix}-after`,
    label: faultKind ? "État dégradé observé (incident actif)" : "Validation finale post-déploiement",
    timestamp: new Date(now - 180 * 1000).toISOString(),
    mode: "simulation",
    timeoutMs: 1200,
    criticalPorts,
    results: targets.map((t, idx) => {
      const broken = Boolean(faultKind) && (idx === 0 || idx === 2);
      return {
        ...t,
        status: broken ? "CLOSED" : "OPEN",
        latencyMs: broken ? null : 2 + idx * 2,
        detail: broken ? "Timeout — Anomalie réseau à corriger" : "TCP SYN/ACK OK",
      };
    }),
  };

  return [after, before];
}

export function generateCatalogScenarios(): NetOpsScenario[] {
  const scenarios: NetOpsScenario[] = [];
  const TOTAL_TO_GENERATE = 95; // + 5 base scenarios in presets.ts = 100 total

  for (let i = 0; i < TOTAL_TO_GENERATE; i++) {
    const num = i + 6; // sc-006 .. sc-100
    const id = `sc-${String(num).padStart(3, "0")}`;
    const sector = SECTOR_TEMPLATES[i % SECTOR_TEMPLATES.length];
    const orgName = sector.orgs[Math.floor(i / SECTOR_TEMPLATES.length) % sector.orgs.length];
    const city = CITIES[(i * 3 + Math.floor(i / 6)) % CITIES.length];
    const siteTag = slugTag(city, num);

    const swVendor = SWITCH_VENDORS[i % SWITCH_VENDORS.length];
    const fwVendor = FW_VENDORS[(i + Math.floor(i / 3)) % FW_VENDORS.length];
    const srvPlatform = SERVER_PLATFORMS[(i + Math.floor(i / 2)) % SERVER_PLATFORMS.length];
    const routingMode = swVendor === "mikrotik-ros" || i % 5 === 4 ? "roas" : "svi";
    const routingProtocol = routingMode === "svi" && i % 2 === 0 ? "ospf" : "static";

    // Decide whether this scenario has an intentional fixable fault (~40% = 39 faulty scenarios)
    const isFaulty = i % 5 === 1 || i % 5 === 3;
    const faultKind: ScenarioFaultKind | undefined = isFaulty
      ? FAULT_KINDS[(Math.floor(i / 5) * 2 + (i % 5 === 3 ? 1 : 0)) % FAULT_KINDS.length]
      : undefined;

    // Distinct private addressing blocks
    const addressingScheme = i % 3;
    let validParentCidr: string;
    if (addressingScheme === 0) {
      const oct2 = 22 + (i % 90);
      validParentCidr = `10.${oct2}.0.0/16`;
    } else if (addressingScheme === 1) {
      const oct2 = 16 + (i % 15);
      const oct3 = (i * 8) % 240;
      validParentCidr = `172.${oct2}.${oct3}.0/20`;
    } else {
      const oct3 = 10 + (i % 220);
      validParentCidr = `192.168.${oct3}.0/21`;
    }

    // For vlsm-overflow fault, assign an intentionally too-small /25 parent block
    const baseCidr =
      faultKind === "vlsm-overflow"
        ? validParentCidr.replace(/\/\d+$/, "/25")
        : validParentCidr;

    // Slight host variations per scenario so each subnet table is unique
    const hostOffset = (i % 4) * 4;
    const vlanCount = 4 + (i % 3); // 4, 5, or 6 VLANs
    const selectedBlueprints = [
      ...sector.vlanBlueprints.slice(0, vlanCount - 1),
      sector.vlanBlueprints[sector.vlanBlueprints.length - 1], // always keep Management VLAN 99
    ];

    const subnets: VlsmSubnetRequest[] = selectedBlueprints.map((bp, bIdx) => ({
      id: `${id}-sub-${bIdx + 1}`,
      name: bp.name,
      vlanId: bp.vlanId,
      requiredHosts: Math.max(6, bp.hosts + (bIdx === 0 ? hostOffset : 0)),
      gatewayPosition: i % 7 === 0 && bIdx === 0 ? "last" : "first",
    }));

    // Calculate valid subnets using validParentCidr so switch/server baseline IPs are sound
    const validCalc = calculateVlsm(validParentCidr, subnets);
    const switchVlans = validCalc.subnets.map((s, sIdx) => ({
      id: `${id}-sv-${sIdx + 1}`,
      vlanId: s.vlanId,
      name: s.name,
      gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
    }));

    const mgmtSubnet =
      validCalc.subnets.find((s) => s.vlanId === 99) ||
      validCalc.subnets[validCalc.subnets.length - 1];
    const srvSubnet =
      validCalc.subnets.find((s) => s.vlanId === 20 || s.vlanId === 22 || s.vlanId === 60) ||
      validCalc.subnets[0];
    const dmzSubnet =
      validCalc.subnets.find((s) => s.vlanId === 50) ||
      validCalc.subnets[Math.min(1, validCalc.subnets.length - 1)];
    const userSubnet = validCalc.subnets[0];

    const srvFirstUint = ipToUint32(srvSubnet.firstUsableIp) || 0;
    const srvGwUint = ipToUint32(srvSubnet.gatewayIp) || 0;
    const srvIpUint =
      srvGwUint === srvFirstUint ? srvFirstUint + 9 : srvFirstUint + 5;
    const srvHostIp = uint32ToIp(srvIpUint);
    const mgmtHostUint =
      (ipToUint32(mgmtSubnet.firstUsableIp) || 0) === (ipToUint32(mgmtSubnet.gatewayIp) || 0)
        ? (ipToUint32(mgmtSubnet.firstUsableIp) || 0) + 1
        : ipToUint32(mgmtSubnet.firstUsableIp) || 0;
    const mgmtIp = uint32ToIp(mgmtHostUint);

    // Fault injections
    const missingVlanId =
      switchVlans.find((v) => v.vlanId !== 10 && v.vlanId !== 99)?.vlanId ||
      switchVlans[switchVlans.length - 1]?.vlanId ||
      20;
    const allVlanIds = switchVlans.map((v) => v.vlanId);
    const trunkAllowedVlans =
      faultKind === "missing-trunk-vlan" || faultKind === "multi-fault"
        ? allVlanIds.filter((v) => v !== missingVlanId).join(",")
        : allVlanIds.join(",");

    const nativeVlan =
      faultKind === "native-vlan-one" ? 1 : mgmtSubnet.vlanId || 99;

    const weakSwitch =
      faultKind === "weak-switch-security" || faultKind === "multi-fault";

    const swHostname = `SW-CORE-${siteTag}`;
    const fwHostname = `FW-EDGE-${siteTag}`;
    const srvHostname = `SRV-APP-${siteTag}`;
    const domainFqdn = `${siteTag.toLowerCase()}.${sector.domainSuffix}`;

    const wanSubnetThirdOctet = 100 + (i % 150);
    const wanIp = `198.51.${wanSubnetThirdOctet}.2/29`;
    const wanGw = `198.51.${wanSubnetThirdOctet}.1`;
    const wanIntf = fwVendor === "fortigate" ? "wan1" : "igb0";
    const lanIntf = fwVendor === "fortigate" ? "port1" : "igb1";
    const dmzIntf = fwVendor === "fortigate" ? "dmz" : "igb2";

    const enableIpsec = faultKind === "ipsec-overlap" || i % 2 === 0;
    const ipsecRemoteSubnet =
      faultKind === "ipsec-overlap"
        ? validParentCidr
        : `10.${210 + (i % 40)}.0.0/16`;

    const wrongServerGateway = `192.168.254.254`;
    const serverGateway =
      faultKind === "server-gateway-mismatch" || faultKind === "multi-fault"
        ? wrongServerGateway
        : srvSubnet.gatewayIp;

    const fwRules = [
      {
        id: `${id}-r1`,
        name: "LAN_TO_WAN_INTERNET",
        srcIntf: lanIntf,
        dstIntf: wanIntf,
        srcAddr: "NET_LAN",
        dstAddr: "all",
        service: "HTTP,HTTPS,DNS",
        action: "ACCEPT" as const,
        nat: faultKind === "firewall-no-nat" ? false : true,
        log: true,
      },
      ...(faultKind === "firewall-no-nat"
        ? [
            {
              id: `${id}-r-deny`,
              name: "LEGACY_BLOCK_ALL_OUT",
              srcIntf: lanIntf,
              dstIntf: wanIntf,
              srcAddr: "NET_LAN",
              dstAddr: "all",
              service: "ALL",
              action: "DENY" as const,
              nat: false,
              log: true,
            },
          ]
        : []),
      {
        id: `${id}-r2`,
        name: "LAN_TO_DMZ_ADMIN",
        srcIntf: lanIntf,
        dstIntf: dmzIntf,
        srcAddr: "NET_LAN",
        dstAddr: "NET_DMZ",
        service: "HTTPS,SSH",
        action: "ACCEPT" as const,
        nat: false,
        log: true,
      },
      {
        id: `${id}-r3`,
        name:
          faultKind === "firewall-dmz-exposed"
            ? "TEMP_ALLOW_DMZ_TO_LAN"
            : "BLOCK_DMZ_TO_LAN",
        srcIntf: dmzIntf,
        dstIntf: lanIntf,
        srcAddr: "NET_DMZ",
        dstAddr: "NET_LAN",
        service: "ALL",
        action:
          faultKind === "firewall-dmz-exposed"
            ? ("ACCEPT" as const)
            : ("DENY" as const),
        nat: false,
        log: true,
      },
    ];

    const tcpTargets: TcpTarget[] = sector.services.map((svc, sIdx) => ({
      id: `${id}-t${sIdx + 1}`,
      host: sIdx % 2 === 0 ? srvHostIp : mgmtIp,
      port: svc.port,
      description: `${svc.desc} (${city})`,
    }));
    const criticalPorts = sector.services.slice(0, 3).map((s) => s.port);

    const faultInfo = faultKind ? faultDescriptions(faultKind, missingVlanId) : null;

    const vendorTag = `${
      swVendor === "cisco-ios"
        ? "Cisco IOS"
        : swVendor === "aruba-cx"
          ? "ArubaOS-CX"
          : "MikroTik ROS"
    } · ${fwVendor === "fortigate" ? "FortiGate" : "pfSense"} · ${
      srvPlatform === "windows-ps" ? "Windows AD" : "Linux"
    }`;

    const diagDevice: DiagnosticDevice =
      faultKind === "ipsec-overlap" || faultKind === "firewall-no-nat" || faultKind === "firewall-dmz-exposed"
        ? fwVendor === "fortigate"
          ? "fortigate"
          : "pfsense"
        : faultKind === "server-gateway-mismatch"
          ? srvPlatform === "windows-ps"
            ? "windows-server"
            : "linux"
          : swVendor;

    const diagSymptom: SymptomId = faultInfo
      ? faultInfo.symptom
      : (["no-internet-vlan", "dns-failure", "ipsec-down", "ip-conflict-dhcp", "stp-loop"][
          i % 5
        ] as SymptomId);

    const difficulty: NetOpsScenario["difficulty"] =
      faultKind === "multi-fault" || vlanCount >= 6
        ? "Avancé"
        : isFaulty || enableIpsec
          ? "Intermédiaire"
          : "Essentiel";

    scenarios.push({
      id,
      title: faultInfo
        ? `${orgName} (${city}) — ${faultInfo.titleSuffix}`
        : `${orgName} (${city}) — Architecture ${routingMode.toUpperCase()}`,
      tag: vendorTag,
      category: isFaulty ? "Dépannage & Pannes TSSR" : sector.category,
      difficulty,
      description: faultInfo
        ? faultInfo.summary
        : `Architecture réseau complète pour ${orgName} à ${city} (${vlanCount} VLANs sur ${baseCidr}, routage ${routingMode.toUpperCase()} / ${routingProtocol.toUpperCase()}).`,
      isFaulty,
      faultKind,
      faultSummary: faultInfo?.summary,
      faultHint: faultInfo?.hint,
      faultyAuditConfig: isFaulty
        ? buildFaultyAuditSample(swVendor, fwVendor, srvPlatform, swHostname)
        : undefined,
      baseCidr,
      subnets,
      switching: {
        vendor: swVendor,
        hostname: swHostname,
        domainName: domainFqdn,
        managementVlan: mgmtSubnet.vlanId,
        managementIpCidr: `${mgmtIp}/${mgmtSubnet.prefix}`,
        defaultGateway: userSubnet.gatewayIp,
        sshOnly: !weakSwitch,
        disableHttp: !weakSwitch,
        dhcpSnooping: !weakSwitch,
        bpduGuard: !weakSwitch,
        routingMode,
        routingProtocol,
        uplinkInterface: getUplinkName(swVendor),
        vlans: switchVlans,
        ports: [
          {
            id: `${id}-p1`,
            interfaceRange: getUplinkName(swVendor),
            mode: "trunk",
            vlanId: userSubnet.vlanId,
            allowedVlans: trunkAllowedVlans,
            nativeVlan,
            description: `TRUNK_UPLINK_${fwHostname}`,
            portSecurity: false,
            maxMac: 4,
          },
          {
            id: `${id}-p2`,
            interfaceRange: getAccessPortRange(swVendor),
            mode: "access",
            vlanId: userSubnet.vlanId,
            allowedVlans: String(userSubnet.vlanId),
            nativeVlan: 1,
            description: "POSTES_UTILISATEURS",
            portSecurity: !weakSwitch,
            maxMac: 2,
          },
          {
            id: `${id}-p3`,
            interfaceRange: getServerPortRange(swVendor),
            mode: "access",
            vlanId: srvSubnet.vlanId,
            allowedVlans: String(srvSubnet.vlanId),
            nativeVlan: 1,
            description: "SERVEURS_INFRASTRUCTURE",
            portSecurity: false,
            maxMac: 4,
          },
        ],
      },
      firewall: {
        vendor: fwVendor,
        hostname: fwHostname,
        wanInterface: wanIntf,
        wanIpCidr: wanIp,
        wanGateway: wanGw,
        lanInterface: lanIntf,
        lanIpCidr: `${userSubnet.gatewayIp}/${userSubnet.prefix}`,
        dmzInterface: dmzIntf,
        dmzIpCidr: `${dmzSubnet.gatewayIp}/${dmzSubnet.prefix}`,
        enableIpsec,
        ipsecName: `VPN-${siteTag}-SIEGE`,
        ipsecRemotePeer: `203.0.113.${20 + (i % 180)}`,
        ipsecLocalSubnet: validParentCidr,
        ipsecRemoteSubnet,
        ipsecPskPlaceholder: "<CLE_PSK_IPSEC_FORTE>",
        rules: fwRules,
        dnatRules: [
          {
            id: `${id}-vip1`,
            name: `VIP_HTTPS_${siteTag}`,
            externalIp: wanIp.split("/")[0],
            externalPort: 443,
            internalIp: srvHostIp,
            internalPort: 443,
            protocol: "TCP",
          },
        ],
      },
      server: {
        platform: srvPlatform,
        hostname: srvHostname,
        interfaceName: srvPlatform === "windows-ps" ? "Ethernet0" : "ens18",
        ipCidr: `${srvHostIp}/${srvSubnet.prefix}`,
        gateway: serverGateway,
        dnsServers: `${srvHostIp}, 1.1.1.1`,
        domainFqdn,
        netbiosName: siteTag,
        ous: sector.ous,
        adUsers: [
          { id: `${id}-u1`, username: "admin.reseau", fullName: "Admin Réseau", ou: sector.ous[0] },
          { id: `${id}-u2`, username: "tech.tssr", fullName: "Apprenti TSSR", ou: sector.ous[1] || sector.ous[0] },
        ],
        enableDhcpScope: true,
        enableDnsZone: true,
        linuxNetMode: i % 2 === 0 ? "netplan" : "interfaces",
        sshPort: 2222,
        linuxFirewall: i % 2 === 0 ? "ufw" : "nftables",
        enableLinuxDhcpDns: true,
      },
      tcpTargets,
      criticalPortsStr: criticalPorts.join(", "),
      diagSymptom,
      diagDevice,
      buildReports: () =>
        buildScenarioTcpReportsHelper(id, tcpTargets, criticalPorts, faultKind),
    });
  }

  return scenarios;
}

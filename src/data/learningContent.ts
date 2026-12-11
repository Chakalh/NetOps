import { ModuleId } from "../types/netops";

export interface LearningConcept {
  title: string;
  summary: string;
  formulaOrCli: string;
  fieldTip: string;
}

export interface LearningPitfall {
  mistake: string;
  consequence: string;
  fix: string;
}

export interface LearningQuizQuestion {
  id: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface ModuleLearningGuide {
  moduleId: ModuleId;
  title: string;
  objective: string;
  level: string;
  concepts: LearningConcept[];
  pitfalls: LearningPitfall[];
  quiz: LearningQuizQuestion[];
}

export const MODULE_LEARNING_GUIDES: Record<ModuleId, ModuleLearningGuide> = {
  vlsm: {
    moduleId: "vlsm",
    title: "Apprentissage TSSR — Adressage IPv4 & Découpage VLSM",
    objective:
      "Maîtriser le calcul de sous-réseaux à taille variable sans chevauchement pour économiser les adresses IP.",
    level: "Fondamentaux IP · Référentiel TSSR",
    concepts: [
      {
        title: "1. Formule du nombre d'hôtes",
        summary:
          "Sur un sous-réseau IPv4, 2 adresses sont toujours réservées : l'adresse réseau (tous les bits hôtes à 0) et le broadcast (tous à 1).",
        formulaOrCli: "Hôtes utilisables = 2^h - 2  (où h = 32 - préfixe CIDR)",
        fieldTip:
          "Exemple : pour 50 postes, 2^5 - 2 = 30 (insuffisant) -> il faut h = 6 bits -> 2^6 - 2 = 62 hôtes -> /26 (255.255.255.192).",
      },
      {
        title: "2. Règle d'or du tri décroissant",
        summary:
          "En VLSM, il faut impérativement attribuer d'abord les sous-réseaux demandant le plus grand nombre d'hôtes, puis les plus petits.",
        formulaOrCli: "Tri : /23 (510 hôtes) -> /25 (126) -> /26 (62) -> /28 (14) -> /30 (2)",
        fieldTip:
          "Allouer du plus grand au plus petit garantit l'alignement sur les multiples exacts de puissances de 2 et évite toute fragmentation.",
      },
      {
        title: "3. Masque décimal & Magic Number",
        summary:
          "Le pas d'incrémentation (Magic Number) d'un octet vaut 256 moins la valeur décimale du masque dans cet octet.",
        formulaOrCli: "/26 = 255.255.255.192 -> Pas = 256 - 192 = 64 (.0, .64, .128, .192)",
        fieldTip:
          "Astuce examen : retenez /24 = 256 adresses, /25 = 128, /26 = 64, /27 = 32, /28 = 16, /29 = 8, /30 = 4.",
      },
      {
        title: "4. Passerelle par défaut & VLAN ID",
        summary:
          "Chaque VLAN correspond à un domaine de broadcast L2 et à un sous-réseau IPv4 L3 unique avec une passerelle (SVI ou sous-interface).",
        formulaOrCli: "VLAN 10 = 10.20.0.0/25 | Passerelle = .1 (ou dernière IP .126)",
        fieldTip:
          "Par convention entreprise, la passerelle occupe la 1ère IP utilisable (.1) ou la dernière (.254).",
      },
    ],
    pitfalls: [
      {
        mistake: "Oublier les 2 adresses réservées (Réseau & Broadcast)",
        consequence:
          "Prévoir un /26 (64 adresses totales) pour 64 postes laisse 2 postes sans IP disponible.",
        fix: "Toujours vérifier que 2^h - 2 >= hôtes requis (pour 64 postes, prendre un /25 = 126 hôtes).",
      },
      {
        mistake: "Allouer les petits VLANs avant les gros",
        consequence:
          "Un /25 ne peut démarrer qu'à .0 ou .128. S'il est placé après un /28 (.0-.15), il gaspille 112 adresses ou crée un chevauchement.",
        fix: "Toujours trier les besoins du plus grand nombre d'hôtes au plus petit.",
      },
      {
        mistake: "Sous-dimensionner le bloc parent",
        consequence:
          "La somme des tailles allouées (2^h) dépasse le bloc parent (/24 = 256), rendant certains VLANs hors plage.",
        fix: "Additionner les tailles allouées (et non les hôtes bruts) avant de choisir /24, /22 ou /16.",
      },
    ],
    quiz: [
      {
        id: "vlsm-q1",
        question:
          "Quel masque CIDR minimum faut-il choisir pour un VLAN contenant 110 postes de travail ?",
        options: ["/26 (255.255.255.192)", "/25 (255.255.255.128)", "/24 (255.255.255.0)", "/27 (255.255.255.224)"],
        correctIndex: 1,
        explanation:
          "Un /25 offre 7 bits hôtes soit 2^7 - 2 = 126 adresses utilisables, ce qui suffit pour 110 postes (un /26 n'en offre que 62).",
      },
      {
        id: "vlsm-q2",
        question:
          "Quelle est l'adresse de broadcast du sous-réseau 192.168.10.64/27 ?",
        options: ["192.168.10.95", "192.168.10.96", "192.168.10.127", "192.168.10.94"],
        correctIndex: 0,
        explanation:
          "Un /27 a une taille de bloc de 32 adresses (256 - 224 = 32). Le réseau va de .64 à .95 inclus ; le sous-réseau suivant commence à .96.",
      },
      {
        id: "vlsm-q3",
        question:
          "Dans quel ordre doit-on découper les sous-réseaux en VLSM ?",
        options: [
          "Par numéro de VLAN croissant",
          "Du plus grand besoin d'hôtes au plus petit",
          "En commençant par les serveurs puis les utilisateurs",
        ],
        correctIndex: 1,
        explanation:
          "Le tri décroissant par taille de bloc garantit que chaque sous-réseau reste aligné sur une frontière binaire valide sans chevauchement.",
      },
    ],
  },
  generator: {
    moduleId: "generator",
    title: "Apprentissage TSSR — Commutation L2/L3, Pare-feu & Serveurs",
    objective:
      "Comprendre l'architecture Trunk 802.1Q, le routage inter-VLAN (SVI vs ROAS), le NAT pare-feu et les services AD/DHCP/DNS.",
    level: "Déploiement Infrastructure · Cisco / Aruba / FortiGate / AD / Linux",
    concepts: [
      {
        title: "1. Access vs Trunk 802.1Q",
        summary:
          "Un port Access appartient à un seul VLAN (trames non taguées pour PC/imprimante). Un port Trunk transporte plusieurs VLANs tagués (4 octets 802.1Q) entre switchs ou vers le pare-feu.",
        formulaOrCli: "switchport mode trunk | switchport trunk allowed vlan 10,20,99",
        fieldTip:
          "Si un VLAN créé sur le switch n'est pas listé dans « allowed vlan » du trunk, le trafic de ce VLAN ne passe jamais !",
      },
      {
        title: "2. SVI (Switch L3) vs Router-on-a-Stick (ROAS)",
        summary:
          "En SVI, le switch cœur route localement entre VLANs via des interfaces virtuelles (interface Vlan10). En ROAS, un routeur/pare-feu crée des sous-interfaces (eth0.10) au bout d'un trunk.",
        formulaOrCli: "SVI : ip routing + interface Vlan10 | ROAS : encapsulation dot1Q 10",
        fieldTip:
          "Le mode SVI offre le débit filaire (ASIC) pour le trafic inter-VLAN interne ; le ROAS centralise le filtrage sur le pare-feu.",
      },
      {
        title: "3. Pare-feu : Zones, NAT/PAT & Cloisonnement DMZ",
        summary:
          "Les IP privées RFC1918 (10.x, 172.16.x, 192.168.x) doivent subir un NAT source (SNAT/Masquerade) pour sortir vers Internet, et le DNAT (VIP) publie un service DMZ.",
        formulaOrCli: "LAN -> WAN : ACCEPT + NAT | DMZ -> LAN : DENY + LOG",
        fieldTip:
          "Ne jamais autoriser la DMZ à initier des connexions vers le LAN interne : en cas de compromission web, le LAN reste isolé.",
      },
      {
        title: "4. Durcissement Switch & Serveur (ANSSI)",
        summary:
          "Désactiver Telnet/HTTP non chiffrés, activer DHCP Snooping (bloque faux serveurs DHCP) et BPDU Guard (coupe un port accès si un switch pirate est branché).",
        formulaOrCli: "ip ssh version 2 | no ip http server | ip dhcp snooping",
        fieldTip:
          "Toujours changer le VLAN natif du trunk (éviter le VLAN 1 par défaut) pour prévenir les attaques VLAN Hopping.",
      },
    ],
    pitfalls: [
      {
        mistake: "Oublier un VLAN dans le Trunk ou laisser le VLAN Natif sur 1",
        consequence:
          "Les postes du VLAN obtiennent parfois une IP mais n'atteignent ni le pare-feu ni les serveurs d'un autre VLAN.",
        fix: "Vérifier « show interfaces trunk » (Cisco) et aligner le Native VLAN + Allowed VLANs des deux côtés.",
      },
      {
        mistake: "Passerelle serveur incohérente avec sa SVI ou IP hors masque",
        consequence:
          "Le serveur communique dans son propre VLAN mais est injoignable depuis les autres VLANs ou le VPN.",
        fix: "La passerelle d'un serveur doit toujours appartenir au même sous-réseau CIDR et pointer vers la SVI/interface du VLAN.",
      },
      {
        mistake: "Oublier le NAT sortant sur la règle LAN -> WAN ou inverser un DENY",
        consequence:
          "Les paquets sortent avec une IP privée RFC1918 et le FAI les détruit sans réponse.",
        fix: "Activer NAT sur la règle de sortie WAN et placer les règles spécifiques avant toute règle DENY générale.",
      },
    ],
    quiz: [
      {
        id: "gen-q1",
        question:
          "Quelle protection L2 empêche un poste utilisateur de répondre en tant que faux serveur DHCP sur le réseau ?",
        options: ["BPDU Guard", "DHCP Snooping", "PortFast", "LLDP"],
        correctIndex: 1,
        explanation:
          "DHCP Snooping n'autorise les réponses DHCP (DHCPOFFER/ACK) que sur les ports marqués « trusted » (uplink vers le vrai serveur DHCP).",
      },
      {
        id: "gen-q2",
        question:
          "Que faut-il configurer sur un pare-feu pour permettre à un serveur Web en DMZ (10.20.3.10) d'être joignable en HTTPS depuis Internet ?",
        options: [
          "Une règle DHCP Snooping",
          "Un NAT destination (DNAT / VIP) 443 -> 10.20.3.10:443 + règle ACCEPT WAN->DMZ",
          "Passer le port du serveur en mode Trunk",
        ],
        correctIndex: 1,
        explanation:
          "Le DNAT (ou Virtual IP sur FortiGate) traduit l'IP publique WAN vers l'IP privée du serveur en DMZ, associé à une règle de filtrage ACCEPT.",
      },
      {
        id: "gen-q3",
        question:
          "Pourquoi évite-t-on le VLAN 1 comme VLAN Natif sur un lien Trunk ?",
        options: [
          "Parce que le VLAN 1 ne supporte pas le protocole TCP",
          "Pour éviter les attaques par VLAN Hopping et le mélange avec le trafic de contrôle par défaut",
          "Parce que les switchs Cisco interdisent le VLAN 1 sur les ports Gigabit",
        ],
        correctIndex: 1,
        explanation:
          "Le VLAN 1 est utilisé par défaut sur la plupart des équipements ; déplacer le VLAN Natif vers un VLAN dédié inutilisé renforce la sécurité L2.",
      },
    ],
  },
  topology: {
    moduleId: "topology",
    title: "Apprentissage TSSR — Architecture & Lecture de Topologie",
    objective:
      "Savoir lire un schéma logique hiérarchique (WAN, Périmètre, Cœur, Accès, VLANs) et tracer le chemin d'un paquet L2/L3.",
    level: "Architecture Réseau · Schéma Logique & Packet Tracer",
    concepts: [
      {
        title: "1. Modèle hiérarchique en 3 couches",
        summary:
          "L'architecture réseau sépare le Périmètre WAN/Pare-feu, le Cœur de commutation L3 (Core), la Distribution/Accès L2 et les zones finales (VLANs / DMZ).",
        formulaOrCli: "Cloud WAN --(Série/WAN)--> Pare-feu --(Trunk/L3)--> Switch Cœur --> VLANs",
        fieldTip:
          "En mode Packet Tracer, la liaison rouge en éclair symbolise le lien WAN/Série opérateur, les lignes pleines l'Ethernet.",
      },
      {
        title: "2. Chemin d'un flux inter-VLAN vs Internet",
        summary:
          "Un flux entre deux VLANs internes s'arrête au routeur inter-VLAN (Switch L3 SVI ou Pare-feu ROAS). Un flux Internet monte jusqu'au Pare-feu (NAT) puis au WAN.",
        formulaOrCli: "VLAN 10 -> Core SVI -> VLAN 20 (interne) | VLAN 10 -> Core -> FW (NAT) -> WAN",
        fieldTip:
          "Utilisez le bouton « Simuler un flux » ci-dessus pour visualiser chaque saut exact entre deux équipements.",
      },
      {
        title: "3. Codes couleurs & Port-Up",
        summary:
          "Les pastilles vertes aux extrémités des câbles (mode Packet Tracer) indiquent l'état UP/UP de la couche 1/2 ; l'orange en pointillés représente un tunnel chiffré IPsec IKEv2.",
        formulaOrCli: "Vert = Up/Up (L1/L2) | Cyan = Trunk 802.1Q | Pointillé ambre = Tunnel IPsec",
        fieldTip:
          "Un lien Trunk mal tagué reste vert en L1/L2 mais bloque les trames L3 : vérifiez toujours la liste des VLANs sur le câble.",
      },
    ],
    pitfalls: [
      {
        mistake: "Confondre topologie physique (câblage) et topologie logique (VLANs/L3)",
        consequence:
          "Un seul câble physique Trunk transporte plusieurs réseaux IP logiques ; oublier ce point fausse le diagnostic.",
        fix: "Toujours noter les numéros de VLAN et sous-réseaux CIDR sur chaque lien logique du schéma.",
      },
      {
        mistake: "Placer un serveur en DMZ sur le même switch/VLAN non isolé que les postes",
        consequence:
          "Les flux vers la DMZ ne passent plus par le pare-feu, annulant le filtrage L3/L4.",
        fix: "Isoler la DMZ sur une interface dédiée du pare-feu ou un VLAN strictement filtré sans routage SVI direct.",
      },
      {
        mistake: "Schémas non documentés sans noms d'interfaces",
        consequence:
          "En intervention d'urgence, le technicien ne sait pas quel port physique (Gi0/1, wan1, igb0) correspond au câble.",
        fix: "Documenter systématiquement le couple Interface + IP/VLAN (ex: Gi0/1 <-> port1) sur le schéma.",
      },
    ],
    quiz: [
      {
        id: "topo-q1",
        question:
          "Dans une architecture SVI (Switch Cœur L3), par quel équipement passe le trafic entre le VLAN 10 (Postes) et le VLAN 20 (Serveurs) ?",
        options: [
          "Il remonte obligatoirement jusqu'au routeur FAI WAN",
          "Il est routé directement par le Switch Cœur L3 via les interfaces SVI",
          "Il passe par le tunnel IPsec",
        ],
        correctIndex: 1,
        explanation:
          "En mode SVI, le switch L3 possède une passerelle pour chaque VLAN interne et route les paquets à vitesse matérielle sans remonter au pare-feu.",
      },
      {
        id: "topo-q2",
        question:
          "Que représentent les triangles verts aux extrémités d'un câble dans Cisco Packet Tracer ?",
        options: [
          "Que le pare-feu bloque le trafic",
          "Que le protocole de couche 1/2 (lien physique et liaison) est actif (UP)",
          "Que le chiffrement IPsec est activé sur le câble",
        ],
        correctIndex: 1,
        explanation:
          "Les voyants verts signalent un lien physique et L2 opérationnel (UP/UP), alors que l'orange indique un port en blocage Spanning-Tree ou en négociation.",
      },
      {
        id: "topo-q3",
        question:
          "Quel type de lien relie généralement un Switch d'accès à un Switch Cœur portant 5 VLANs différents ?",
        options: ["Un lien Access sur VLAN 1", "Un lien Trunk 802.1Q", "Un câble croisé série WAN"],
        correctIndex: 1,
        explanation:
          "Le lien Trunk IEEE 802.1Q insère une étiquette de 4 octets (VLAN ID) permettant de multiplexer les 5 VLANs sur un même câble.",
      },
    ],
  },
  diagnostics: {
    moduleId: "diagnostics",
    title: "Apprentissage TSSR — Méthode OSI 1–7 & Validation TCP",
    objective:
      "Diagnostiquer toute panne réseau méthodiquement de la couche Physique à l'Application et prouver la remise en service par tests TCP Avant/Après.",
    level: "Dépannage Terrain · Modèle OSI & Scripts",
    concepts: [
      {
        title: "1. Approche Bottom-Up (Couches 1 -> 7)",
        summary:
          "Ne jamais commencer par accuser l'application ou le DNS sans avoir vérifié le câble (L1), le VLAN/MAC/ARP (L2), l'IP/Route/Ping passerelle (L3) puis le port TCP (L4).",
        formulaOrCli: "L1 (link up) -> L2 (ARP/MAC/VLAN) -> L3 (IP/GW/Route) -> L4 (TCP SYN) -> L7 (DNS/HTTP)",
        fieldTip:
          "Si le ping vers 8.8.8.8 réussit mais pas « ping google.fr », les couches 1 à 3 fonctionnent : le problème est DNS (L7) ou UDP/53.",
      },
      {
        title: "2. Différence ICMP (Ping) vs Sonde TCP (Port)",
        summary:
          "Un serveur peut répondre au Ping (ICMP) tout en ayant son service HTTPS (TCP/443) ou SSH (TCP/22) fermé ou bloqué par un pare-feu.",
        formulaOrCli: "PowerShell : Test-NetConnection 10.20.1.10 -Port 443 | Bash : /dev/tcp/IP/443",
        fieldTip:
          "Le test TCP valide réellement la poignée de main à 3 voies (SYN -> SYN/ACK -> ACK) jusqu'au processus applicatif.",
      },
      {
        title: "3. Contrôle de non-régression Avant / Après",
        summary:
          "Avant de modifier une ACL ou un routeur, capturez une baseline des ports critiques ouverts. Après changement, re-testez et comparez pour détecter toute coupure imprévue.",
        formulaOrCli: "Baseline AVANT -> Intervention ACL -> Audit APRES -> Diff (+/-)",
        fieldTip:
          "Un seul port critique (53 DNS, 389 LDAP, 443 HTTPS) passé de OPEN à CLOSED doit déclencher un rollback immédiat.",
      },
    ],
    pitfalls: [
      {
        mistake: "Tester uniquement avec « ping » pour valider un changement pare-feu",
        consequence:
          "Le ping passe mais une règle mal placée a cassé le port TCP 443 ou 389 (Active Directory).",
        fix: "Exécuter un lot de sondes TCP ciblant tous les ports critiques métier avant et après l'intervention.",
      },
      {
        mistake: "Oublier la règle de pare-feu locale de l'OS (Windows Defender / UFW / nftables)",
        consequence:
          "Le routage et le pare-feu périmétrique sont bons, mais le serveur refuse lui-même le port TCP.",
        fix: "Vérifier localement avec « ss -tulpn » (Linux) ou « Get-NetFirewallRule » (Windows).",
      },
      {
        mistake: "Ne pas vérifier la table ARP / les deux sens de routage (asymétrique)",
        consequence:
          "Les paquets arrivent au serveur mais le retour emprunte un autre chemin et est bloqué par le pare-feu stateful.",
        fix: "Contrôler les tables de routage sur l'émetteur ET le récepteur (« ip route » / « show ip route »).",
      },
    ],
    quiz: [
      {
        id: "diag-q1",
        question:
          "Un poste pingue 1.1.1.1 sans perte, mais aucun site web ne s'ouvre par son nom de domaine. Quelle couche OSI est prioritairement en cause ?",
        options: [
          "Couche 1 (Câble RJ45 débranché)",
          "Couche 2 (Boucle Spanning-Tree)",
          "Couche 7 / Résolution DNS (port 53)",
        ],
        correctIndex: 2,
        explanation:
          "Puisque l'IP publique 1.1.1.1 répond, le L1, le L2, la passerelle, le routage et le NAT fonctionnent. Seule la résolution de noms DNS échoue.",
      },
      {
        id: "diag-q2",
        question:
          "Quel état dans un test TCP par lot signale une régression critique lors d'une mise à jour de pare-feu ?",
        options: [
          "Un port critique (ex: 443 ou 53) passé de OPEN à CLOSED",
          "Une latence passée de 4 ms à 5 ms",
          "Un port Telnet (23) passé de OPEN à CLOSED",
        ],
        correctIndex: 0,
        explanation:
          "Fermer Telnet (23) est une amélioration sécurité, mais fermer un port critique métier (443, 53, 389) indique une coupure de service.",
      },
      {
        id: "diag-q3",
        question:
          "Dans un tunnel IPsec qui refuse de monter (Phase 1 ou Phase 2 down), que faut-il vérifier en priorité ?",
        options: [
          "Que les sous-réseaux locaux/distants sont symétriques et sans chevauchement, et que UDP 500/4500 passe",
          "Que le port 80 HTTP est ouvert sur le switch",
          "Que DHCP Snooping est activé sur le lien WAN",
        ],
        correctIndex: 0,
        explanation:
          "IKEv2 utilise UDP 500/4500 (NAT-T) pour la Phase 1, puis négocie des sélecteurs de trafic (Phase 2) qui doivent correspondre exactement des deux côtés.",
      },
    ],
  },
  auditor: {
    moduleId: "auditor",
    title: "Apprentissage TSSR — Audit de Sécurité & Durcissement (ANSSI / CIS)",
    objective:
      "Repérer les failles critiques dans une configuration existante (mots de passe en clair, Telnet, HTTP, SNMP public, règles ANY-ANY) et appliquer des correctifs propres.",
    level: "Cybersécurité & Conformité · ANSSI / CIS Benchmarks",
    concepts: [
      {
        title: "1. Chiffrement des secrets & protocoles d'admin",
        summary:
          "Telnet (23), HTTP (80) et SNMP v1/v2c avec communauté « public/private » transmettent identifiants et configs en clair sur le réseau.",
        formulaOrCli: "enable secret ... | transport input ssh | ip ssh version 2 | SNMPv3 authPriv",
        fieldTip:
          "Sous Cisco IOS, préférez toujours « secret » (hash fort) à « password » même avec service password-encryption (Type 7 réversible).",
      },
      {
        title: "2. Principe du moindre privilège sur pare-feu",
        summary:
          "Une règle « src: all, dst: all, service: ALL, action: ACCEPT » annule la fonction même du pare-feu et permet la propagation latérale d'un ransomware.",
        formulaOrCli: "Limiter chaque règle par Zone source -> Zone destination -> IP précises -> Ports stricts",
        fieldTip:
          "Toujours activer la journalisation (« log enable ») sur les règles critiques et de refus pour l'analyse d'incident.",
      },
      {
        title: "3. Durcissement SSH sous Linux",
        summary:
          "Un serveur Linux exposé ne doit jamais autoriser « PermitRootLogin yes » ni les mots de passe vides. Privilégiez les clés SSH et un pare-feu UFW/nftables actif.",
        formulaOrCli: "PermitRootLogin no | PasswordAuthentication no | Port 2222 | ufw default deny incoming",
        fieldTip:
          "Toujours masquer les vraies clés PSK, mots de passe et IP publiques sensibles avant d'analyser une config sur un outil externe.",
      },
    ],
    pitfalls: [
      {
        mistake: "Utiliser « enable password » avec « service password-encryption »",
        consequence:
          "Le chiffrement Cisco Type 7 est un algorithme Vigenère trivialement déchiffrable en 1 seconde.",
        fix: "Remplacer par « enable secret » et « username ... secret » (PBKDF2/scrypt/SHA-256).",
      },
      {
        mistake: "Laisser l'interface de gestion WAN ouverte en HTTP/Telnet/Ping",
        consequence:
          "L'interface d'administration du pare-feu est exposée aux attaques par force brute depuis tout Internet.",
        fix: "Retirer HTTP/HTTPS/Telnet/SSH de « allowaccess » sur le port WAN et administrer uniquement via VPN ou VLAN Management.",
      },
      {
        mistake: "Oublier de désactiver les ports inutilisés d'un switch",
        consequence:
          "N'importe quel visiteur peut brancher un PC sur une prise murale active et accéder au VLAN 1 par défaut.",
        fix: "Placer les ports libres en « shutdown » dans un VLAN parking inutilisé (ex: VLAN 999).",
      },
    ],
    quiz: [
      {
        id: "aud-q1",
        question:
          "Quelle faille majeure présente la ligne « snmp-server community public RW » sur un switch Cisco ?",
        options: [
          "Elle bloque le trafic IPv6",
          "Elle permet à quiconque connaissant le mot de passe par défaut « public » de modifier la configuration en écriture (Read-Write)",
          "Elle désactive le Spanning-Tree",
        ],
        correctIndex: 1,
        explanation:
          "Une communauté SNMP « public » en mode RW (Read-Write) permet de lire mais surtout de modifier la configuration à distance sans chiffrement. Il faut passer à SNMPv3.",
      },
      {
        id: "aud-q2",
        question:
          "Dans un fichier /etc/ssh/sshd_config Linux, quelle directive empêche la connexion directe avec le super-utilisateur root ?",
        options: ["PermitRootLogin no", "AllowUsers root", "X11Forwarding yes"],
        correctIndex: 0,
        explanation:
          "« PermitRootLogin no » oblige l'administrateur à se connecter avec un compte standard puis à élever ses privilèges via sudo.",
      },
      {
        id: "aud-q3",
        question:
          "Pourquoi l'option de masquage local avant audit est-elle indispensable en entreprise ?",
        options: [
          "Pour accélérer la vitesse du processeur du switch",
          "Pour éviter de divulguer des secrets réels (mots de passe, clés PSK IPsec, IP publiques) hors du périmètre sécurisé",
          "Pour compresser le fichier en format ZIP",
        ],
        correctIndex: 1,
        explanation:
          "L'anonymisation locale protège la confidentialité des identifiants et clés cryptographiques de production avant toute analyse.",
      },
    ],
  },
};

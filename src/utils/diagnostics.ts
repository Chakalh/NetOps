import {
  DiagnosticDevice,
  SymptomId,
  TcpReport,
  TcpTarget,
} from "../types/netops";

export interface OsiStep {
  layer: string;
  title: string;
  command: string;
  expected: string;
  probableCause: string;
  remediation: string;
}

export interface DiagnosticGuide {
  symptomTitle: string;
  summary: string;
  steps: OsiStep[];
}

export function buildOsiDiagnostic(
  symptom: SymptomId,
  device: DiagnosticDevice
): DiagnosticGuide {
  const isCisco = device === "cisco-ios";
  const isAruba = device === "aruba-cx";
  const isMikrotik = device === "mikrotik-ros";
  const isForti = device === "fortigate";
  const isPfsense = device === "pfsense";
  const isWin = device === "windows-server";

  const showIntf = isCisco
    ? "show ip interface brief"
    : isAruba
      ? "show interface brief"
      : isMikrotik
        ? "/interface print stats"
        : isForti
          ? "get system interface physical"
          : isPfsense
            ? "ifconfig -a"
            : isWin
              ? "Get-NetAdapter | Select Name, Status, LinkSpeed"
              : "ip -br link show";

  const showRoute = isCisco
    ? "show ip route"
    : isAruba
      ? "show ip route"
      : isMikrotik
        ? "/ip route print"
        : isForti
          ? "get router info routing-table all"
          : isPfsense
            ? "netstat -rn"
            : isWin
              ? "Get-NetRoute -AddressFamily IPv4"
              : "ip route show";

  if (symptom === "no-internet-vlan") {
    return {
      symptomTitle: "Pas d'accès Internet sur un VLAN",
      summary:
        "Isolement progressif de la couche physique jusqu'au NAT/filtrage pare-feu et à la résolution DNS.",
      steps: [
        {
          layer: "Couche 1-2 (Physique / Liaison)",
          title: "Vérification lien physique, Trunk 802.1Q et VLAN",
          command: isCisco
            ? "show interfaces trunk && show vlan brief"
            : isAruba
              ? "show vlan && show interface trunk"
              : isMikrotik
                ? "/interface bridge vlan print"
                : showIntf,
          expected: "Port UP/UP, VLAN présent et autorisé sur le trunk uplink.",
          probableCause: "VLAN manquant dans la liste allowed du trunk ou VLAN natif discordant.",
          remediation: "Ajouter le VLAN concerné sur tous les trunks jusqu'au routeur/pare-feu.",
        },
        {
          layer: "Couche 3 (Passerelle & Routage)",
          title: "Test passerelle VLAN et route par défaut",
          command: showRoute,
          expected: "Présence de la route 0.0.0.0/0 vers le pare-feu et route de retour vers le sous-réseau VLAN.",
          probableCause: "Route de retour manquante sur le pare-feu ou SVI en état down.",
          remediation: "Configurer une route statique (ou OSPF) vers le cœur L3 pour le préfixe du VLAN.",
        },
        {
          layer: "Couche 4 (Pare-feu & NAT)",
          title: "Inspection NAT sortant et règles de filtrage",
          command: isForti
            ? "diagnose sniffer packet any 'icmp' 4 && diagnose sys session list"
            : isPfsense
              ? "pfctl -sn && pfctl -ss | head -n 30"
              : isWin
                ? "Test-NetConnection 1.1.1.1 -Port 443"
                : "tcpdump -ni any icmp or port 53 -c 10",
          expected: "Traduction NAT source (SNAT) active et règle ACCEPT LAN -> WAN.",
          probableCause: "Sous-réseau du nouveau VLAN oublié dans les objets NAT ou bloqué par la règle cleanup.",
          remediation: "Ajouter l'objet réseau du VLAN dans la politique LAN->WAN avec NAT activé.",
        },
        {
          layer: "Couche 7 (DNS)",
          title: "Validation résolution DNS client",
          command: isWin
            ? "Resolve-DnsName www.example.com -Server <IP_DNS>"
            : "dig @<IP_DNS> www.example.com +time=2",
          expected: "Réponse DNS NOERROR avec adresse IP résolue.",
          probableCause: "Flux UDP/TCP 53 bloqué entre le VLAN et le serveur DNS.",
          remediation: "Autoriser le port 53 UDP/TCP vers le contrôleur de domaine ou le résolveur.",
        },
      ],
    };
  }

  if (symptom === "ip-conflict-dhcp") {
    return {
      symptomTitle: "Conflit IP / Échec de bail DHCP",
      summary:
        "Diagnostic des requêtes DORA (Discover/Offer/Request/Ack), relais DHCP (ip helper) et DHCP Snooping.",
      steps: [
        {
          layer: "Couche 2 (Sécurité Switch)",
          title: "Contrôle DHCP Snooping & ports Trusted",
          command: isCisco
            ? "show ip dhcp snooping && show ip dhcp snooping binding"
            : isAruba
              ? "show dhcpv4-snooping"
              : showIntf,
          expected: "Port uplink vers le serveur DHCP marqué comme Trusted.",
          probableCause: "DHCP Snooping activé sans port Trust vers le serveur DHCP ou le relais.",
          remediation: "Appliquer `ip dhcp snooping trust` sur l'uplink menant au serveur DHCP.",
        },
        {
          layer: "Couche 3 (Relais / IP Helper)",
          title: "Vérification du relais DHCP inter-VLAN",
          command: isCisco
            ? "show running-config | section interface Vlan"
            : isForti
              ? "show system dhcp server"
              : isWin
                ? "Get-DhcpServerv4Scope | Select ScopeId, Name, State"
                : "systemctl status isc-dhcp-server && journalctl -u isc-dhcp-server -n 25",
          expected: "Présence de `ip helper-address <IP_SERVEUR_DHCP>` sur la SVI du VLAN.",
          probableCause: "Serveur DHCP dans un autre VLAN sans relais configuré ou étendue saturée/inactive.",
          remediation: "Configurer l'agent de relais DHCP sur la passerelle L3 et vérifier le pool libre.",
        },
        {
          layer: "Couche 2-3 (Conflits ARP)",
          title: "Détection d'IP statique sauvage ou serveur DHCP pirate",
          command: isCisco
            ? "show ip arp | include <IP_CONFLIT>"
            : isWin
              ? "Get-NetNeighbor -AddressFamily IPv4 | Where State -eq Reachable"
              : "tcpdump -ni any port 67 or port 68 -e -vv",
          expected: "Une seule adresse MAC associée à l'IP et un seul serveur DHCP répondant aux Offers.",
          probableCause: "Équipement configuré en IP fixe dans la plage DHCP ou routeur personnel branché.",
          remediation: "Exclure la plage statique du scope DHCP et activer Port-Security.",
        },
      ],
    };
  }

  if (symptom === "ipsec-down") {
    return {
      symptomTitle: "Tunnel VPN IPsec Site-à-Site ne monte pas",
      summary:
        "Vérification de la joignabilité IKE (UDP 500/4500), concordance Phase 1 / Phase 2 et routage.",
      steps: [
        {
          layer: "Couche 3-4 (Transport IKE)",
          title: "Joignabilité du pair distant (UDP 500 / 4500)",
          command: isForti
            ? "execute ping <IP_PAIR_DISTANT>"
            : isWin
              ? "Test-NetConnection <IP_PAIR_DISTANT> -Port 500"
              : "nc -zuv <IP_PAIR_DISTANT> 500 4500",
          expected: "Paquets IKE UDP 500 / NAT-T 4500 non bloqués par le FAI ou le pare-feu WAN.",
          probableCause: "ACL WAN bloquant UDP 500/4500 ou protocole ESP (IP 50).",
          remediation: "Autoriser UDP 500, UDP 4500 et ESP sur l'interface WAN.",
        },
        {
          layer: "Phase 1 (IKEv1/IKEv2)",
          title: "Concordance chiffrement, groupe DH et PSK",
          command: isForti
            ? "diagnose debug application ike -1 && diagnose debug enable"
            : isPfsense
              ? "swanctl --list-sas && tail -n 50 /var/log/ipsec.log"
              : isCisco
                ? "show crypto isakmp sa"
                : "/ip ipsec active-peers print",
          expected: "État Phase 1 `ESTABLISHED` / `QM_IDLE`.",
          probableCause: "Mismatch PSK, version IKE (v1 vs v2) ou algorithme AES/SHA/DH différent entre les deux sites.",
          remediation: "Aligner strictement AES256-SHA256-DH14 et la PSK des deux côtés.",
        },
        {
          layer: "Phase 2 (Selectors & Routes)",
          title: "Vérification des Quick Mode Selectors et routes",
          command: isForti
            ? "get vpn ipsec tunnel summary && get router info routing-table all"
            : isPfsense
              ? "swanctl --list-conns"
              : isCisco
                ? "show crypto ipsec sa"
                : "/ip ipsec installed-sa print",
          expected: "Sous-réseaux locaux/distants strictement symétriques et route vers le tunnel présente.",
          probableCause: "Erreur de masque dans le Proxy ID (Phase 2) ou oubli de route/règle pare-feu VPN.",
          remediation: "Corriger les sélecteurs src/dst subnet et ajouter la politique pare-feu LAN <-> Tunnel.",
        },
      ],
    };
  }

  if (symptom === "dns-failure") {
    return {
      symptomTitle: "Résolution DNS défaillante (interne ou externe)",
      summary:
        "Test des requêtes directes, redirecteurs DNS (forwarders), suffixe AD et flux UDP/TCP 53.",
      steps: [
        {
          layer: "Couche 4 (Connectivité port 53)",
          title: "Test de connectivité TCP/UDP 53 vers le serveur DNS",
          command: isWin
            ? "Test-NetConnection <IP_SERVEUR_DNS> -Port 53"
            : "nc -zv <IP_SERVEUR_DNS> 53",
          expected: "Port 53 joignable sans blocage pare-feu intermédiaire.",
          probableCause: "Pare-feu local ou inter-VLAN bloquant le port 53.",
          remediation: "Ouvrir UDP/TCP 53 des VLANs clients vers le(s) serveur(s) DNS.",
        },
        {
          layer: "Couche 7 (Service DNS & Forwarders)",
          title: "Test résolution locale vs résolution externe",
          command: isWin
            ? "Resolve-DnsName <DC_FQDN> -Server 127.0.0.1 && Get-DnsServerForwarder"
            : "dig @127.0.0.1 <DOMAINE_INTERNE> && named-checkconf",
          expected: "Zones internes résolues localement et redirecteurs (1.1.1.1 / 9.9.9.9) joignables par le serveur.",
          probableCause: "Redirecteurs DNS injoignables (bloqués en sortie WAN) ou service DNS arrêté.",
          remediation: "Redémarrer le service DNS et autoriser le serveur DNS à interroger les forwarders sur le port 53.",
        },
        {
          layer: "Client (Cache & Suffixe)",
          title: "Purge du cache et contrôle des serveurs distribués par DHCP",
          command: isWin
            ? "Clear-DnsClientCache && ipconfig /all | findstr DNS"
            : "resolvectl status || cat /etc/resolv.conf",
          expected: "Le client utilise uniquement le DNS interne (AD) et non une box FAI en parallèle.",
          probableCause: "Second DNS public configuré sur les postes créant des échecs aléatoires de résolution AD.",
          remediation: "Ne distribuer que les IP des serveurs DNS internes via DHCP (Option 006).",
        },
      ],
    };
  }

  // stp-loop
  return {
    symptomTitle: "Boucle réseau / Instabilité Spanning-Tree",
    summary:
      "Identification des tempêtes de broadcast, changements de topologie TCN et élection du Root Bridge.",
    steps: [
      {
        layer: "Couche 2 (Topologie STP)",
        title: "Vérification du Root Bridge et des compteurs TCN",
        command: isCisco
          ? "show spanning-tree detail | include ieee|from|changes"
          : isAruba
            ? "show spanning-tree summary"
            : isMikrotik
              ? "/interface bridge monitor bridge-lan once"
              : showIntf,
        expected: "Le commutateur cœur est bien Root Bridge (priorité 4096/8192) et les changements TCN sont stables.",
        probableCause: "Un switch d'accès avec une MAC plus basse est devenu Root Bridge ou boucle sur un port access.",
        remediation: "Fixer `spanning-tree vlan X priority 4096` sur le cœur de réseau.",
      },
      {
        layer: "Couche 2 (Tempête Broadcast / Erreur port)",
        title: "Recherche de ports err-disabled ou fort taux de broadcast",
        command: isCisco
          ? "show interfaces status err-disabled && show interfaces counters storm-control"
          : isAruba
            ? "show interface utilization"
            : showIntf,
        expected: "Utilisation broadcast normale (< 5%) et ports utilisateurs isolés en cas de boucle.",
        probableCause: "Câble relié entre deux prises murales ou mini-switch non administré formant une boucle.",
        remediation: "Activer `spanning-tree portfast bpduguard default` et `storm-control broadcast`.",
      },
    ],
  };
}

function sanitizeTcpScriptHost(rawHost: string): string {
  const cleaned = rawHost.trim().replace(/[^a-zA-Z0-9._:-]/g, "");
  return cleaned.slice(0, 253) || "127.0.0.1";
}

function sanitizeTcpScriptPort(rawPort: number): number {
  const n = Math.trunc(Number(rawPort));
  if (!Number.isFinite(n) || n < 1 || n > 65535) return 80;
  return n;
}

function sanitizeBashField(rawText: string): string {
  return rawText.replace(/[\r\n\0`$"\\|;&<>()']/g, " ").trim().slice(0, 120);
}

function sanitizePowerShellSingleQuoted(rawText: string): string {
  return rawText.replace(/[\r\n\0]/g, " ").replace(/'/g, "''").trim().slice(0, 120);
}

export function generateBashTcpScript(
  targets: TcpTarget[],
  timeoutMs: number,
  criticalPorts: number[],
  retentionDays: number
): string {
  const timeoutSec = Math.max(1, Math.min(30, Math.ceil((Number(timeoutMs) || 1200) / 1000)));
  const critList = criticalPorts
    .map((p) => Math.trunc(Number(p)))
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
    .join(" ");
  const targetLines = targets
    .map((t) => {
      const safeHost = sanitizeTcpScriptHost(t.host);
      const safePort = sanitizeTcpScriptPort(t.port);
      const safeDesc = sanitizeBashField(t.description || "");
      return `  "${safeHost}|${safePort}|${safeDesc}"`;
    })
    .join("\n");

  return `#!/usr/bin/env bash
# Script de test TCP par lot avec rotation des archives et contrôle des ports critiques
# Généré par NetOps TSSR Studio
set -u

LOG_DIR="./netops_tcp_logs"
RETENTION_DAYS=${Math.max(1, Math.min(3650, Math.trunc(Number(retentionDays) || 30)))}
TIMEOUT_SEC=${timeoutSec}
CRITICAL_PORTS=(${critList})
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
LOG_FILE="$LOG_DIR/rapport_tcp_\${TIMESTAMP}.log"

mkdir -p "$LOG_DIR"

# Rotation automatique des logs plus vieux que \${RETENTION_DAYS} jours
find "$LOG_DIR" -type f \\( -name "rapport_tcp_*.log" -o -name "comparaison_tcp_*.log" \\) -mtime +\${RETENTION_DAYS} -delete 2>/dev/null || true

TARGETS=(
${targetLines}
)

CRITICAL_FAILED=0
OPEN_COUNT=0
CLOSED_COUNT=0

echo "=== NetOps TCP Batch Check (\${TIMESTAMP}) | Timeout: \${TIMEOUT_SEC}s ===" | tee -a "$LOG_FILE"

for entry in "\${TARGETS[@]}"; do
  IFS="|" read -r HOST PORT DESC <<< "$entry"
  if [[ ! "$HOST" =~ ^[a-zA-Z0-9._:-]+$ ]] || [[ ! "$PORT" =~ ^[0-9]+$ ]]; then
    echo "[SKIP] Entrée invalide ignorée" | tee -a "$LOG_FILE"
    continue
  fi

  IS_CRIT=0
  for cp in "\${CRITICAL_PORTS[@]}"; do
    if [[ "$PORT" == "$cp" ]]; then IS_CRIT=1; fi
  done

  if timeout "\${TIMEOUT_SEC}" bash -c 'exec 3<>/dev/tcp/"$1"/"$2"' _ "\${HOST}" "\${PORT}" 2>/dev/null; then
    exec 3>&- 2>/dev/null || true
    ((OPEN_COUNT++))
    printf '[OPEN]   %s:%s (%s)\n' "\${HOST}" "\${PORT}" "\${DESC}" | tee -a "$LOG_FILE"
  else
    ((CLOSED_COUNT++))
    if [[ "$IS_CRIT" -eq 1 ]]; then
      CRITICAL_FAILED=1
      printf '[CRITIQUE-FERME] %s:%s (%s)\n' "\${HOST}" "\${PORT}" "\${DESC}" | tee -a "$LOG_FILE"
    else
      printf '[CLOSED] %s:%s (%s)\n' "\${HOST}" "\${PORT}" "\${DESC}" | tee -a "$LOG_FILE"
    fi
  fi
done

echo "Résumé : \${OPEN_COUNT} ouvert(s), \${CLOSED_COUNT} fermé(s)" | tee -a "$LOG_FILE"

if [[ "$CRITICAL_FAILED" -eq 1 ]]; then
  echo "ALERTE CRITIQUE : Au moins un port critique (\${CRITICAL_PORTS[*]}) est injoignable !" | tee -a "$LOG_FILE"
  exit 1
fi
exit 0
`;
}

export function generatePowerShellTcpScript(
  targets: TcpTarget[],
  timeoutMs: number,
  criticalPorts: number[],
  retentionDays: number
): string {
  const critList = criticalPorts
    .map((p) => Math.trunc(Number(p)))
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
    .join(", ");
  const targetObjects = targets
    .map((t) => {
      const safeHost = sanitizePowerShellSingleQuoted(sanitizeTcpScriptHost(t.host));
      const safePort = sanitizeTcpScriptPort(t.port);
      const safeDesc = sanitizePowerShellSingleQuoted(t.description || "");
      return `    @{ Host = '${safeHost}'; Port = ${safePort}; Description = '${safeDesc}' }`;
    })
    .join(",\n");

  return `<#
  Script de test TCP par lot Windows Server (Test-NetConnection)
  Inclut la gestion des ports critiques (exit 1) et la rotation des logs (LastWriteTime)
  Généré par NetOps TSSR Studio
#>

$LogDir = ".\\netops_tcp_logs"
$RetentionDays = ${Math.max(1, Math.min(3650, Math.trunc(Number(retentionDays) || 30)))}
$TimeoutMs = ${Math.max(200, Math.min(30000, Math.trunc(Number(timeoutMs) || 1200)))}
$CriticalPorts = @(${critList})
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogFile = Join-Path $LogDir "rapport_tcp_$Timestamp.log"

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir | Out-Null }

# Rotation automatique des anciens rapports et logs
Get-ChildItem -Path $LogDir -File | Where-Object {
    $_.LastWriteTime -lt (Get-Date).AddDays(-$RetentionDays)
} | Remove-Item -Force -ErrorAction SilentlyContinue

$Targets = @(
${targetObjects}
)

$CriticalFailed = $false
$OpenCount = 0
$ClosedCount = 0

"=== NetOps TCP Batch Check ($Timestamp) | Timeout: $TimeoutMs ms ===" | Tee-Object -FilePath $LogFile -Append

foreach ($t in $Targets) {
    $client = New-Object System.Net.Sockets.TcpClient
    $iar = $client.BeginConnect($t.Host, $t.Port, $null, $null)
    $wait = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
    $isOpen = $false
    if ($wait) {
        try {
            $client.EndConnect($iar)
            $isOpen = $true
        } catch {
            $isOpen = $false
        }
    }
    $client.Close()

    if ($isOpen) {
        $OpenCount++
        "[OPEN]   $($t.Host):$($t.Port) ($($t.Description))" | Tee-Object -FilePath $LogFile -Append
    } else {
        $ClosedCount++
        if ($CriticalPorts -contains $t.Port) {
            $CriticalFailed = $true
            "[CRITIQUE-FERME] $($t.Host):$($t.Port) ($($t.Description))" | Tee-Object -FilePath $LogFile -Append
        } else {
            "[CLOSED] $($t.Host):$($t.Port) ($($t.Description))" | Tee-Object -FilePath $LogFile -Append
        }
    }
}

"Résumé : $OpenCount ouvert(s), $ClosedCount fermé(s)" | Tee-Object -FilePath $LogFile -Append

if ($CriticalFailed) {
    Write-Error "ALERTE CRITIQUE : Au moins un port critique ($($CriticalPorts -join ', ')) est fermé !"
    exit 1
}
exit 0
`;
}

export interface ComparisonEntry {
  key: string;
  host: string;
  port: number;
  description: string;
  beforeStatus: "OPEN" | "CLOSED" | "ABSENT";
  afterStatus: "OPEN" | "CLOSED" | "ABSENT";
  change: "NEWLY_OPEN" | "NEWLY_CLOSED" | "UNCHANGED_OPEN" | "UNCHANGED_CLOSED" | "ADDED" | "REMOVED";
  isCritical: boolean;
  isCriticalRegression: boolean;
}

export interface ComparisonSummary {
  entries: ComparisonEntry[];
  newlyOpened: number;
  newlyClosed: number;
  criticalRegressions: number;
  logContent: string;
}

export function compareTcpReports(
  before: TcpReport,
  after: TcpReport,
  criticalPorts: number[]
): ComparisonSummary {
  const beforeMap = new Map<string, { status: "OPEN" | "CLOSED"; description: string; host: string; port: number }>();
  const afterMap = new Map<string, { status: "OPEN" | "CLOSED"; description: string; host: string; port: number }>();

  for (const r of before.results) {
    const key = `${r.host}:${r.port}`;
    beforeMap.set(key, { status: r.status, description: r.description, host: r.host, port: r.port });
  }
  for (const r of after.results) {
    const key = `${r.host}:${r.port}`;
    afterMap.set(key, { status: r.status, description: r.description, host: r.host, port: r.port });
  }

  const allKeys = new Set<string>([...beforeMap.keys(), ...afterMap.keys()]);
  const critSet = new Set(criticalPorts);

  const entries: ComparisonEntry[] = [];
  let newlyOpened = 0;
  let newlyClosed = 0;
  let criticalRegressions = 0;

  for (const key of allKeys) {
    const b = beforeMap.get(key);
    const a = afterMap.get(key);
    const host = a?.host || b?.host || "";
    const port = a?.port || b?.port || 0;
    const description = a?.description || b?.description || "";
    const beforeStatus = b ? b.status : "ABSENT";
    const afterStatus = a ? a.status : "ABSENT";
    const isCritical = critSet.has(port);

    let change: ComparisonEntry["change"] = "UNCHANGED_OPEN";
    let isCriticalRegression = false;

    if (beforeStatus === "CLOSED" && afterStatus === "OPEN") {
      change = "NEWLY_OPEN";
      newlyOpened++;
    } else if (beforeStatus === "OPEN" && afterStatus === "CLOSED") {
      change = "NEWLY_CLOSED";
      newlyClosed++;
      if (isCritical) {
        isCriticalRegression = true;
        criticalRegressions++;
      }
    } else if (beforeStatus === "OPEN" && afterStatus === "OPEN") {
      change = "UNCHANGED_OPEN";
    } else if (beforeStatus === "CLOSED" && afterStatus === "CLOSED") {
      change = "UNCHANGED_CLOSED";
    } else if (beforeStatus === "ABSENT") {
      change = "ADDED";
    } else {
      change = "REMOVED";
    }

    entries.push({
      key,
      host,
      port,
      description,
      beforeStatus,
      afterStatus,
      change,
      isCritical,
      isCriticalRegression,
    });
  }

  // Sort critical regressions first, then newly closed, then newly opened
  const orderWeight = (e: ComparisonEntry) => {
    if (e.isCriticalRegression) return 0;
    if (e.change === "NEWLY_CLOSED") return 1;
    if (e.change === "NEWLY_OPEN") return 2;
    return 3;
  };
  entries.sort((x, y) => orderWeight(x) - orderWeight(y));

  const logLines: string[] = [
    `====================================================================`,
    `NETOPS TSSR STUDIO - LOG DE COMPARAISON TCP AVANT / APRES`,
    `Horodatage       : ${new Date().toISOString()}`,
    `Rapport AVANT    : ${before.label} (${before.timestamp})`,
    `Rapport APRES    : ${after.label} (${after.timestamp})`,
    `Ports critiques  : ${criticalPorts.join(", ")}`,
    `--------------------------------------------------------------------`,
    `Nouvellement ouverts (+) : ${newlyOpened}`,
    `Nouvellement fermés  (-) : ${newlyClosed}`,
    `Régressions critiques    : ${criticalRegressions}`,
    `====================================================================`,
    ``,
  ];

  for (const e of entries) {
    const prefix =
      e.change === "NEWLY_OPEN"
        ? "[+ OUVERT]"
        : e.change === "NEWLY_CLOSED"
          ? e.isCriticalRegression
            ? "[- CRITIQUE FERME]"
            : "[- FERME]"
          : "[= INCHANGE]";
    logLines.push(
      `${prefix.padEnd(20)} ${e.host}:${e.port} | Avant: ${e.beforeStatus} -> Après: ${e.afterStatus} | ${e.description}`
    );
  }

  return {
    entries,
    newlyOpened,
    newlyClosed,
    criticalRegressions,
    logContent: logLines.join("\n"),
  };
}

export function formatTimestampFile(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}_${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

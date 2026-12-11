import { AuditFinding, AuditReport } from "../types/netops";

function detectPlatform(configText: string, declared: string): string {
  if (declared && declared !== "Auto-détection") return declared;
  const lower = configText.toLowerCase();
  if (/line vty|service password-encryption|switchport mode|ip http server/.test(lower)) {
    return "Cisco IOS";
  }
  if (/telnet-server|http-server|vlan trunk allowed/.test(lower)) {
    return "HPE ArubaOS-CX";
  }
  if (/config firewall policy|config system interface|set allowaccess|config vpn ipsec/.test(lower)) {
    return "FortiGate FortiOS";
  }
  if (/\/ip service|\/interface bridge|\/ip firewall/.test(lower)) {
    return "MikroTik RouterOS";
  }
  if (/<webgui>|pass in quick on|pfctl/.test(lower)) {
    return "pfSense / OPNsense";
  }
  if (/permitrootlogin|passwordauthentication|sshd_config|ufw|nftables|netplan/.test(lower)) {
    return "Linux Bash / SSH / Netplan";
  }
  if (/new-netipaddress|install-windowsfeature|add-dhcpserverv4scope|set-netfirewallprofile|smb1protocol/.test(lower)) {
    return "Windows Server PowerShell";
  }
  return "Configuration Réseau / Système";
}

export function runLocalStaticAudit(
  configText: string,
  equipmentType: string,
  auditStandard: string
): AuditReport {
  const lines = configText.split(/\r?\n/);
  const platform = detectPlatform(configText, equipmentType);
  const findings: AuditFinding[] = [];
  const correctedLines = [...lines];
  let penalty = 0;

  const pushFinding = (
    finding: Omit<AuditFinding, "id">,
    deduction: number
  ) => {
    findings.push({ id: `local-${findings.length + 1}`, ...finding });
    penalty += deduction;
  };

  // 1. Telnet / transport input all / MikroTik telnet / Aruba telnet-server
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (
      /transport input.*\b(telnet|all)\b/.test(low) ||
      /\bset allowaccess.*\btelnet\b/.test(low) ||
      /^telnet-server\b/.test(low) ||
      /\/ip service set telnet disabled=no/.test(low) ||
      /apt-get install.*\btelnetd\b/.test(low)
    ) {
      pushFinding(
        {
          severity: "Critique",
          title: "Protocole Telnet / accès non chiffré actif",
          lineHint: `Ligne ${idx + 1}: ${t.slice(0, 60)}`,
          snippet: t,
          risk: "Telnet transmet les identifiants et commandes d'administration en clair sur le réseau.",
          patch: "Désactiver Telnet et imposer SSHv2 uniquement (transport input ssh / telnet disabled=yes).",
        },
        22
      );
      if (low.includes("transport input")) {
        correctedLines[idx] = line.replace(/\b(telnet|all)\b/gi, "ssh").replace(/ssh\s+ssh/gi, "ssh");
      } else if (low.includes("set allowaccess")) {
        correctedLines[idx] = line.replace(/\btelnet\b/gi, "").replace(/\bhttp\b/gi, "").replace(/\s{2,}/g, " ");
      } else if (/^telnet-server\b/.test(low)) {
        correctedLines[idx] = `no ${t}`;
      } else if (low.includes("/ip service set telnet")) {
        correctedLines[idx] = `/ip service set telnet disabled=yes`;
      } else {
        correctedLines[idx] = line.replace(/\btelnetd\b/gi, "");
      }
    }
  });

  // 2. HTTP clear-text management (Cisco, Aruba, MikroTik, pfSense)
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (
      (/^ip http server\b/.test(low) && !/^no ip http server\b/.test(low)) ||
      /^http-server\b/.test(low) ||
      /\/ip service set www disabled=no/.test(low) ||
      /<protocol>http<\/protocol>/.test(low)
    ) {
      pushFinding(
        {
          severity: "Élevé",
          title: "Interface Web HTTP non chiffrée activée",
          lineHint: `Ligne ${idx + 1}: ${t}`,
          snippet: t,
          risk: "L'administration HTTP expose la session et les mots de passe d'administration en clair.",
          patch: "Couper HTTP et utiliser HTTPS chiffré ou uniquement CLI SSH.",
        },
        15
      );
      if (/^ip http server\b/i.test(t)) {
        correctedLines[idx] = line.replace(/ip http server/i, "no ip http server");
      } else if (/^http-server\b/i.test(t)) {
        correctedLines[idx] = `no ${t}`;
      } else if (low.includes("/ip service set www")) {
        correctedLines[idx] = `/ip service set www disabled=yes`;
      } else {
        correctedLines[idx] = line.replace(/<protocol>http<\/protocol>/i, "<protocol>https</protocol>");
      }
    }
  });

  // 3. Unencrypted passwords / enable password / SNMP public/private / weak PSK
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (/^enable password\b/.test(low)) {
      pushFinding(
        {
          severity: "Critique",
          title: "Mot de passe privilégié faible (enable password)",
          lineHint: `Ligne ${idx + 1}`,
          snippet: t,
          risk: "« enable password » utilise un chiffrement Cisco type 7 réversible ou en clair.",
          patch: "Utiliser « enable secret <mot_de_passe_robuste> » (hachage fort).",
        },
        20
      );
      correctedLines[idx] = line.replace(/enable password/i, "enable secret");
    }
    if (/snmp-server community\s+(public|private)\b/i.test(low)) {
      pushFinding(
        {
          severity: "Critique",
          title: "Communauté SNMPv1/v2c par défaut exposée",
          lineHint: `Ligne ${idx + 1}`,
          snippet: t,
          risk: "Les communautés « public »/« private » permettent l'énumération voire la modification d'équipements.",
          patch: "Migrer vers SNMPv3 (authPriv SHA/AES) et supprimer les communautés v1/v2c par défaut.",
        },
        18
      );
      correctedLines[idx] = `! SUPPRIME (ANSSI) : ${t}`;
    }
    if (/set psksecret\s+(123456|admin|password|test)/i.test(low) || /set proposal des-md5/i.test(low)) {
      pushFinding(
        {
          severity: "Critique",
          title: "Chiffrement IPsec ou clé PSK obsolète / triviale",
          lineHint: `Ligne ${idx + 1}: ${t}`,
          snippet: t,
          risk: "DES/MD5 et les clés PSK courtes sont cassables rapidement sur un tunnel VPN.",
          patch: "Passer en AES256-SHA256 (DH14+) et définir une clé PSK aléatoire > 20 caractères.",
        },
        20
      );
      correctedLines[idx] = low.includes("des-md5")
        ? line.replace(/des-md5/i, "aes256-sha256")
        : line.replace(/set psksecret .*/i, "set psksecret <CLE_PSK_IPSEC_FORTE_24_CAR>");
    }
  });

  // 4. Cisco missing service password-encryption
  if (platform === "Cisco IOS" && !/service password-encryption/i.test(configText)) {
    pushFinding(
      {
        severity: "Moyen",
        title: "Chiffrement local des mots de passe absent (service password-encryption)",
        lineHint: "Configuration globale",
        snippet: "service password-encryption absent",
        risk: "Les mots de passe de lignes ou comptes locaux non hachés restent lisibles dans running-config.",
        patch: "service password-encryption",
      },
      10
    );
    correctedLines.unshift("service password-encryption");
  }

  // 5. Permissive ACL any any / WAN exposed / MikroTik forward all
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (
      /\bpermit\s+ip\s+any\s+any\b/.test(low) ||
      /\bset srcaddr "all"/.test(low) ||
      /in-interface=ether1.*action=accept|action=accept.*in-interface=ether1/.test(low) ||
      /pass in quick on igb0.*from any to any/.test(low) ||
      /dst-address=0\.0\.0\.0\/0/.test(low)
    ) {
      pushFinding(
        {
          severity: "Élevé",
          title: "Règle de filtrage trop permissive (any/any ou WAN exposé)",
          lineHint: `Ligne ${idx + 1}: ${t.slice(0, 60)}`,
          snippet: t,
          risk: "Autoriser tout le trafic sans restriction d'adresse ou de port contourne la segmentation pare-feu.",
          patch: "Restreindre la source, la destination et les ports TCP/UDP au strict besoin métier.",
        },
        14
      );
    }
  });

  // 6. Access ports left on default VLAN 1
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (/switchport access vlan\s+1\b/i.test(t) || /vlan access 1\b/i.test(t) || /vlan trunk native 1\b/i.test(t)) {
      pushFinding(
        {
          severity: "Moyen",
          title: "Port d'accès ou VLAN natif laissé sur le VLAN 1 par défaut",
          lineHint: `Ligne ${idx + 1}: ${t}`,
          snippet: t,
          risk: "Le VLAN 1 par défaut facilite les mouvements latéraux et attaques de saut de VLAN.",
          patch: "Affecter un VLAN dédié (ex: VLAN 10/20/99) et isoler les ports inutilisés.",
        },
        8
      );
    }
  });

  // 7. Linux SSH & Firewall hardening checks
  if (/permitrootlogin\s+yes/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /permitrootlogin\s+yes/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Connexion SSH directe en root autorisée",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "sshd_config",
        snippet: "PermitRootLogin yes",
        risk: "Expose le compte privilégié root aux attaques par force brute sur le port SSH.",
        patch: "PermitRootLogin no",
      },
      20
    );
    if (idx >= 0) {
      correctedLines[idx] = correctedLines[idx].replace(/PermitRootLogin\s+yes/i, "PermitRootLogin no");
    }
  }

  if (/passwordauthentication\s+yes/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /passwordauthentication\s+yes/i.test(l));
    pushFinding(
      {
        severity: "Élevé",
        title: "Authentification SSH par mot de passe activée",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "sshd_config",
        snippet: "PasswordAuthentication yes",
        risk: "Vulnérable au bourrage d'identifiants; l'authentification par clé Ed25519/RSA est recommandée.",
        patch: "PasswordAuthentication no",
      },
      12
    );
    if (idx >= 0) {
      correctedLines[idx] = correctedLines[idx].replace(
        /PasswordAuthentication\s+yes/i,
        "PasswordAuthentication no"
      );
    }
  }

  if (/permitemptypasswords\s+yes/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /permitemptypasswords\s+yes/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Mots de passe vides autorisés en SSH",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "sshd_config",
        snippet: "PermitEmptyPasswords yes",
        risk: "Permet la connexion sans mot de passe pour les comptes sans secret configuré.",
        patch: "PermitEmptyPasswords no",
      },
      22
    );
    if (idx >= 0) {
      correctedLines[idx] = correctedLines[idx].replace(
        /PermitEmptyPasswords\s+yes/i,
        "PermitEmptyPasswords no"
      );
    }
  }

  if (/ufw disable/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /ufw disable/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Pare-feu hôte Linux désactivé (ufw disable)",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "Script Bash",
        snippet: "ufw disable",
        risk: "Tous les services en écoute sur l'hôte deviennent accessibles sans filtrage local.",
        patch: "ufw default deny incoming && ufw allow 2222/tcp && ufw --force enable",
      },
      20
    );
    if (idx >= 0) {
      correctedLines[idx] = "ufw default deny incoming && ufw allow 2222/tcp && ufw --force enable";
    }
  }

  // 8. Windows Server Firewall disabled / SMBv1
  if (/set-netfirewallprofile.*-enabled\s+false/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /set-netfirewallprofile.*-enabled\s+false/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Pare-feu Windows Server désactivé",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "PowerShell",
        snippet: "Set-NetFirewallProfile ... -Enabled False",
        risk: "Désactive la protection réseau locale sur les profils Domaine, Privé et Public.",
        patch: "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
      },
      22
    );
    if (idx >= 0) {
      correctedLines[idx] = correctedLines[idx].replace(/-Enabled\s+False/i, "-Enabled True");
    }
  }

  if (/smb1protocol/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /smb1protocol/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Protocole obsolète SMBv1 activé (vulnérable EternalBlue / WannaCry)",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "PowerShell",
        snippet: "FeatureName SMB1Protocol",
        risk: "SMBv1 est exposé à des vulnérabilités critiques d'exécution de code à distance.",
        patch: "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
      },
      25
    );
    if (idx >= 0) {
      correctedLines[idx] = correctedLines[idx].replace(
        /Enable-WindowsOptionalFeature/i,
        "Disable-WindowsOptionalFeature"
      );
    }
  }

  if (findings.length === 0) {
    findings.push({
      id: "local-ok-1",
      severity: "Info",
      title: "Aucune vulnérabilité statique critique détectée hors-ligne",
      lineHint: "Analyse globale",
      snippet: `${lines.length} ligne(s) analysée(s)`,
      risk: "Les contrôles statiques ANSSI/CIS de base (Telnet, HTTP, SNMPv1/2c, root SSH, pare-feu, any/any) sont conformes.",
      patch: "Effectuez une revue architecturale complémentaire (ACL, routage et flux inter-VLAN) si nécessaire.",
    });
  }

  const score = Math.max(15, Math.min(100, 100 - penalty));
  return {
    score,
    detectedPlatform: `${platform} (Audit statique local)`,
    summary: `Audit statique hors-ligne exécuté selon le profil « ${auditStandard} » : ${findings.length} constat(s) détecté(s) sans appel réseau ni clé API externe.`,
    findings,
    correctedConfig: correctedLines.join("\n"),
  };
}

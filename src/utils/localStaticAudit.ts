import { AuditFinding, AuditReport } from "../types/netops";

function detectPlatform(configText: string, declared: string): string {
  if (declared && declared !== "Auto-détection") return declared;
  const lower = configText.toLowerCase();
  if (/line vty|service password-encryption|switchport mode|ip http server/.test(lower)) {
    return "Cisco IOS";
  }
  if (/config firewall policy|config system interface|set allowaccess/.test(lower)) {
    return "FortiGate FortiOS";
  }
  if (/\/ip service|\/interface bridge|\/ip firewall/.test(lower)) {
    return "MikroTik RouterOS";
  }
  if (/permitrootlogin|passwordauthentication|sshd_config|ufw|nftables|netplan/.test(lower)) {
    return "Linux Bash / SSH / Netplan";
  }
  if (/new-netipaddress|install-windowsfeature|add-dhcpserverv4scope/.test(lower)) {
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

  // 1. Telnet / unencrypted remote management
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (/transport input.*\btelnet\b/.test(low) || /\bset allowaccess.*\btelnet\b/.test(low)) {
      pushFinding(
        {
          severity: "Critique",
          title: "Protocole Telnet non chiffré actif",
          lineHint: `Ligne ${idx + 1}: ${t.slice(0, 60)}`,
          snippet: t,
          risk: "Telnet transmet les identifiants et commandes d'administration en clair sur le réseau.",
          patch: "Remplacer Telnet par SSHv2 uniquement (transport input ssh / set allowaccess ping https ssh).",
        },
        22
      );
      if (low.includes("transport input")) {
        correctedLines[idx] = line.replace(/\btelnet\b/gi, "ssh").replace(/ssh\s+ssh/gi, "ssh");
      } else if (low.includes("set allowaccess")) {
        correctedLines[idx] = line.replace(/\btelnet\b/gi, "").replace(/\bhttp\b/gi, "").replace(/\s{2,}/g, " ");
      }
    }
  });

  // 2. HTTP clear-text management
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (/^ip http server\b/.test(low) && !/^no ip http server\b/.test(low)) {
      pushFinding(
        {
          severity: "Élevé",
          title: "Interface Web HTTP non chiffrée activée",
          lineHint: `Ligne ${idx + 1}: ${t}`,
          snippet: t,
          risk: "L'administration HTTP expose la session et les mots de passe d'administration en clair.",
          patch: "no ip http server\nip http secure-server",
        },
        15
      );
      correctedLines[idx] = line.replace(/ip http server/i, "no ip http server");
    }
  });

  // 3. Unencrypted passwords / enable password / SNMP public/private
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
          patch: "Utiliser « enable secret <mot_de_passe_robuste> » (hachage MD5/SCRYPT).",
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
  });

  // 4. Cisco missing service password-encryption
  if (
    platform === "Cisco IOS" &&
    !/service password-encryption/i.test(configText)
  ) {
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

  // 5. Permissive ACL any any
  lines.forEach((line, idx) => {
    const t = line.trim();
    const low = t.toLowerCase();
    if (/\bpermit\s+ip\s+any\s+any\b/.test(low) || /\bset srcaddr "all"/.test(low)) {
      pushFinding(
        {
          severity: "Élevé",
          title: "Règle de filtrage trop permissive (any/any ou all)",
          lineHint: `Ligne ${idx + 1}: ${t.slice(0, 60)}`,
          snippet: t,
          risk: "Autoriser tout le trafic sans restriction d'adresse ou de port contourne la segmentation VLAN/pare-feu.",
          patch: "Restreindre la source, la destination et les ports TCP/UDP au strict besoin métier.",
        },
        12
      );
    }
  });

  // 6. Access ports left on default VLAN 1
  lines.forEach((line, idx) => {
    const t = line.trim();
    if (/switchport access vlan\s+1\b/i.test(t)) {
      pushFinding(
        {
          severity: "Moyen",
          title: "Port d'accès laissé sur le VLAN 1 par défaut",
          lineHint: `Ligne ${idx + 1}: ${t}`,
          snippet: t,
          risk: "Le VLAN 1 par défaut facilite les mouvements latéraux et attaques de saut de VLAN.",
          patch: "Affecter un VLAN dédié (ex: VLAN 10/20/99) et isoler les ports inutilisés.",
        },
        8
      );
    }
  });

  // 7. Linux SSH hardening checks
  if (/permitrootlogin\s+yes/i.test(configText)) {
    const idx = correctedLines.findIndex((l) => /permitrootlogin\s+yes/i.test(l));
    pushFinding(
      {
        severity: "Critique",
        title: "Connexion SSH directe en root autorisée",
        lineHint: idx >= 0 ? `Ligne ${idx + 1}` : "sshd_config",
        snippet: "PermitRootLogin yes",
        risk: "Expose le compte privilégié root aux attaques par force brute sur le port 22.",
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

  if (findings.length === 0) {
    findings.push({
      id: "local-ok-1",
      severity: "Info",
      title: "Aucune vulnérabilité statique critique détectée hors-ligne",
      lineHint: "Analyse globale",
      snippet: `${lines.length} ligne(s) analysée(s)`,
      risk: "Les contrôles statiques ANSSI/CIS de base (Telnet, HTTP, SNMPv1/2c, root SSH, any/any) sont conformes.",
      patch: "Complétez avec un audit IA Gemini si une analyse contextuelle approfondie est requise.",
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

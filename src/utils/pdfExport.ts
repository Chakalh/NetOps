import { jsPDF } from "jspdf";
import {
  AuditReport,
  DiagnosticDevice,
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  SymptomId,
  TcpReport,
  TcpTarget,
  VlsmSummary,
} from "../types/netops";
import {
  generateFirewallConfig,
  generateServerConfig,
  generateSwitchingConfig,
} from "./configGenerators";
import { buildOsiDiagnostic, compareTcpReports, formatTimestampFile } from "./diagnostics";
import {
  buildTopologyGraph,
  NodeOffsetMap,
  renderTopologySvgString,
  TopologyGraph,
  TopologyStyleMode,
} from "./topologyBuilder";

export interface CompletePdfPayload {
  scenarioTitle: string | null;
  vlsmSummary: VlsmSummary;
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
  topologyStyle: TopologyStyleMode;
  nodeOffsets: NodeOffsetMap;
  tcpTargets: TcpTarget[];
  tcpReports: TcpReport[];
  criticalPortsStr: string;
  diagSymptom: SymptomId;
  diagDevice: DiagnosticDevice;
  auditReport: AuditReport | null;
}

/**
 * jsPDF built-in Helvetica / Courier use WinAnsi encoding.
 * Normalize unsupported Unicode punctuation/arrows/symbols while keeping French accents intact.
 */
function toPdfSafeText(input: string): string {
  return String(input ?? "")
    .replace(/\u2192/g, "->")
    .replace(/\u2190/g, "<-")
    .replace(/\u2194/g, "<->")
    .replace(/\u2014|\u2013/g, "-")
    .replace(/\u2026/g, "...")
    .replace(/\u00B7/g, " - ")
    .replace(/\u2713|\u2714/g, "[OK]")
    .replace(/\u2715|\u2716/g, "[X]")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u00A0/g, " ")
    .replace(/[^\x09\x0A\x0D\x20-\x7E\xA0-\xFF]/g, " ");
}

async function rasterizeSvgToPng(
  svgString: string,
  width: number,
  height: number,
  backgroundHex: string
): Promise<{ dataUrl: string; width: number; height: number } | null> {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return null;
  }

  return new Promise((resolve) => {
    const blob = new Blob([svgString], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const img = new Image();

    img.onload = () => {
      try {
        const scale = Math.min(2, Math.max(1.2, 2200 / Math.max(width, 1)));
        const canvas = document.createElement("canvas");
        canvas.width = Math.round(width * scale);
        canvas.height = Math.round(height * scale);
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          URL.revokeObjectURL(url);
          resolve(null);
          return;
        }
        ctx.fillStyle = backgroundHex;
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const dataUrl = canvas.toDataURL("image/png");
        URL.revokeObjectURL(url);
        resolve({ dataUrl, width: canvas.width, height: canvas.height });
      } catch {
        URL.revokeObjectURL(url);
        resolve(null);
      }
    };

    img.onerror = () => {
      URL.revokeObjectURL(url);
      resolve(null);
    };

    img.src = url;
  });
}

class PdfCursor {
  doc: jsPDF;
  y: number;
  readonly pageWidth = 210;
  readonly pageHeight = 297;
  readonly margin = 14;
  readonly contentWidth = 210 - 28;
  readonly bottomLimit = 280;

  constructor() {
    this.doc = new jsPDF({
      orientation: "portrait",
      unit: "mm",
      format: "a4",
      compress: true,
    });
    this.y = 14;
  }

  ensureSpace(heightNeeded: number) {
    if (this.y + heightNeeded > this.bottomLimit) {
      this.doc.addPage();
      this.y = this.margin;
    }
  }

  addSectionHeader(badge: string, title: string, subtitle?: string) {
    this.ensureSpace(18);
    this.y += 2;
    this.doc.setFillColor(15, 23, 42);
    this.doc.roundedRect(this.margin, this.y, this.contentWidth, subtitle ? 13 : 9.5, 1.8, 1.8, "F");

    this.doc.setFillColor(6, 182, 212);
    this.doc.rect(this.margin, this.y, 2.2, subtitle ? 13 : 9.5, "F");

    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(10.5);
    this.doc.setTextColor(241, 245, 249);
    this.doc.text(toPdfSafeText(`${badge}  ${title}`), this.margin + 5, this.y + 6);

    if (subtitle) {
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(8);
      this.doc.setTextColor(148, 163, 184);
      this.doc.text(toPdfSafeText(subtitle), this.margin + 5, this.y + 10.6);
      this.y += 16;
    } else {
      this.y += 12.5;
    }
  }

  addSubHeading(text: string) {
    this.ensureSpace(8);
    this.doc.setFont("helvetica", "bold");
    this.doc.setFontSize(9.5);
    this.doc.setTextColor(15, 23, 42);
    this.doc.text(toPdfSafeText(text), this.margin, this.y + 3.5);
    this.y += 6;
  }

  addParagraph(text: string, fontSize = 8.5, color: [number, number, number] = [51, 65, 85]) {
    const safe = toPdfSafeText(text);
    this.doc.setFont("helvetica", "normal");
    this.doc.setFontSize(fontSize);
    this.doc.setTextColor(...color);
    const lines: string[] = this.doc.splitTextToSize(safe, this.contentWidth);
    const lineH = fontSize * 0.45 + 0.6;
    for (const line of lines) {
      this.ensureSpace(lineH + 1);
      this.doc.text(line, this.margin, this.y);
      this.y += lineH;
    }
    this.y += 1.5;
  }

  addCodeBlock(title: string, code: string, maxLines = 180) {
    this.addSubHeading(title);
    const rawLines = toPdfSafeText(code).split(/\r?\n/);
    const truncated = rawLines.length > maxLines;
    const linesToPrint = truncated
      ? [...rawLines.slice(0, maxLines), `... (${rawLines.length - maxLines} lignes supplementaires tronquees pour lisibilite) ...`]
      : rawLines;

    this.doc.setFont("courier", "normal");
    this.doc.setFontSize(7.2);

    const wrappedLines: string[] = [];
    for (const l of linesToPrint) {
      const split = this.doc.splitTextToSize(l || " ", this.contentWidth - 6);
      wrappedLines.push(...split);
    }

    const lineH = 3.5;
    let idx = 0;
    while (idx < wrappedLines.length) {
      const availH = this.bottomLimit - this.y - 4;
      const canFit = Math.max(1, Math.floor(availH / lineH));
      if (canFit < 4) {
        this.doc.addPage();
        this.y = this.margin;
        continue;
      }
      const chunk = wrappedLines.slice(idx, idx + canFit);
      const boxH = chunk.length * lineH + 4;
      this.doc.setFillColor(248, 250, 252);
      this.doc.setDrawColor(203, 213, 225);
      this.doc.roundedRect(this.margin, this.y, this.contentWidth, boxH, 1.2, 1.2, "FD");
      this.doc.setTextColor(30, 41, 59);
      let cy = this.y + 4;
      for (const wl of chunk) {
        this.doc.text(wl, this.margin + 3, cy);
        cy += lineH;
      }
      this.y += boxH + 2.5;
      idx += canFit;
    }
  }

  addTable(
    headers: string[],
    colWidths: number[],
    rows: string[][],
    fontSize = 7.5
  ) {
    const headerH = 6.5;
    const rowH = 5.6;

    const drawHeader = () => {
      this.ensureSpace(headerH + rowH);
      this.doc.setFillColor(226, 232, 240);
      this.doc.rect(this.margin, this.y, this.contentWidth, headerH, "F");
      this.doc.setFont("helvetica", "bold");
      this.doc.setFontSize(fontSize);
      this.doc.setTextColor(15, 23, 42);
      let x = this.margin + 2;
      headers.forEach((h, i) => {
        const txt = this.doc.splitTextToSize(toPdfSafeText(h), colWidths[i] - 3)[0] || "";
        this.doc.text(txt, x, this.y + 4.4);
        x += colWidths[i];
      });
      this.y += headerH;
    };

    drawHeader();

    rows.forEach((row, rIdx) => {
      if (this.y + rowH > this.bottomLimit) {
        this.doc.addPage();
        this.y = this.margin;
        drawHeader();
      }
      if (rIdx % 2 === 1) {
        this.doc.setFillColor(248, 250, 252);
        this.doc.rect(this.margin, this.y, this.contentWidth, rowH, "F");
      }
      this.doc.setDrawColor(226, 232, 240);
      this.doc.line(this.margin, this.y + rowH, this.margin + this.contentWidth, this.y + rowH);

      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(fontSize);
      this.doc.setTextColor(30, 41, 59);
      let x = this.margin + 2;
      row.forEach((cell, i) => {
        const clipped = this.doc.splitTextToSize(toPdfSafeText(cell), colWidths[i] - 3)[0] || "";
        this.doc.text(clipped, x, this.y + 4);
        x += colWidths[i];
      });
      this.y += rowH;
    });

    this.y += 3;
  }

  addFooterAllPages(stampStr: string) {
    const total = this.doc.getNumberOfPages();
    for (let p = 1; p <= total; p++) {
      this.doc.setPage(p);
      this.doc.setDrawColor(203, 213, 225);
      this.doc.line(this.margin, 286, this.pageWidth - this.margin, 286);
      this.doc.setFont("helvetica", "normal");
      this.doc.setFontSize(7.5);
      this.doc.setTextColor(100, 116, 139);
      this.doc.text(
        toPdfSafeText(`NetOps TSSR Studio - Fiche Technique Infrastructure (${stampStr})`),
        this.margin,
        290.5
      );
      this.doc.text(
        `Page ${p} / ${total}`,
        this.pageWidth - this.margin,
        290.5,
        { align: "right" }
      );
    }
  }
}

export async function exportCompletePdf(payload: CompletePdfPayload): Promise<string> {
  const {
    scenarioTitle,
    vlsmSummary,
    switching,
    firewall,
    server,
    topologyStyle,
    nodeOffsets,
    tcpTargets,
    tcpReports,
    criticalPortsStr,
    diagSymptom,
    diagDevice,
    auditReport,
  } = payload;

  const pdf = new PdfCursor();
  const now = new Date();
  const dateDisplay = now.toLocaleString("fr-FR");
  const stamp = formatTimestampFile(now);

  // ================= COVER / SUMMARY HEADER =================
  pdf.doc.setFillColor(11, 17, 32);
  pdf.doc.roundedRect(pdf.margin, pdf.y, pdf.contentWidth, 30, 2.5, 2.5, "F");
  pdf.doc.setFillColor(6, 182, 212);
  pdf.doc.rect(pdf.margin, pdf.y, 3.5, 30, "F");

  pdf.doc.setFont("helvetica", "bold");
  pdf.doc.setFontSize(15);
  pdf.doc.setTextColor(248, 250, 252);
  pdf.doc.text("NetOps TSSR Studio - Dossier Technique Complet", pdf.margin + 7, pdf.y + 10);

  pdf.doc.setFont("helvetica", "normal");
  pdf.doc.setFontSize(9);
  pdf.doc.setTextColor(148, 163, 184);
  pdf.doc.text(
    toPdfSafeText(
      scenarioTitle
        ? `Scenario actif : ${scenarioTitle} | Genere le ${dateDisplay}`
        : `Export complet de l'infrastructure | Genere le ${dateDisplay}`
    ),
    pdf.margin + 7,
    pdf.y + 17
  );
  pdf.doc.setTextColor(34, 211, 238);
  const v6Label = vlsmSummary.ipv6Enabled && vlsmSummary.baseIpv6Cidr ? ` + ${vlsmSummary.baseIpv6Cidr}` : "";
  pdf.doc.text(
    toPdfSafeText(
      `Plage IP : ${vlsmSummary.baseNetwork}/${vlsmSummary.basePrefix}${v6Label} | Core : ${switching.hostname} (${switching.vendor}) | FW : ${firewall.hostname} (${firewall.vendor}) | SRV : ${server.hostname}`
    ),
    pdf.margin + 7,
    pdf.y + 24
  );
  pdf.y += 35;

  // KPI strip
  const kpiW = (pdf.contentWidth - 9) / 4;
  const kpis = [
    { label: "Sous-reseaux VLSM", val: `${vlsmSummary.subnets.length} VLAN(s)` },
    { label: "Interfaces Switch", val: `${switching.ports.length} groupe(s)` },
    { label: "Regles Pare-feu", val: `${firewall.rules.length} ACL / ${firewall.dnatRules.length} VIP` },
    {
      label: "Audit & Diagnostics",
      val: auditReport ? `Score ${auditReport.score}/100` : `${tcpReports.length} rapport(s) TCP`,
    },
  ];
  kpis.forEach((k, idx) => {
    const kx = pdf.margin + idx * (kpiW + 3);
    pdf.doc.setFillColor(241, 245, 249);
    pdf.doc.setDrawColor(203, 213, 225);
    pdf.doc.roundedRect(kx, pdf.y, kpiW, 14, 1.5, 1.5, "FD");
    pdf.doc.setFont("helvetica", "normal");
    pdf.doc.setFontSize(7);
    pdf.doc.setTextColor(100, 116, 139);
    pdf.doc.text(toPdfSafeText(k.label), kx + 3, pdf.y + 5);
    pdf.doc.setFont("helvetica", "bold");
    pdf.doc.setFontSize(9);
    pdf.doc.setTextColor(15, 23, 42);
    pdf.doc.text(toPdfSafeText(k.val), kx + 3, pdf.y + 10.5);
  });
  pdf.y += 19;

  // ================= MODULE 1 : VLSM =================
  pdf.addSectionHeader(
    "MODULE 1",
    vlsmSummary.ipv6Enabled
      ? "Plan d'adressage Dual-Stack IPv4/IPv6 & Decoupage VLSM"
      : "Plan d'adressage IPv4 & Decoupage VLSM",
    `Bloc parent : ${vlsmSummary.baseNetwork}/${vlsmSummary.basePrefix}${
      vlsmSummary.ipv6Enabled && vlsmSummary.baseIpv6Cidr ? ` | IPv6 : ${vlsmSummary.baseIpv6Cidr}` : ""
    } | Adresses allouees : ${vlsmSummary.totalAllocatedAddresses} / ${vlsmSummary.totalParentAddresses} (${vlsmSummary.usedPct}%)`
  );

  if (vlsmSummary.validBase && vlsmSummary.subnets.length > 0) {
    if (vlsmSummary.ipv6Enabled) {
      pdf.addTable(
        ["VLAN", "Service", "Reseau IPv4", "Masque", "Passerelle", "Plage utilisable", "IPv6 (/64) & GW", "Hotes"],
        [11, 24, 24, 23, 21, 29, 38, 12],
        vlsmSummary.subnets.map((s) => [
          String(s.vlanId),
          s.name,
          `${s.networkAddress}/${s.prefix}`,
          s.subnetMask,
          s.gatewayIp,
          `${s.firstUsableIp} - ${s.lastUsableIp}`,
          s.ipv6Cidr ? `${s.ipv6Cidr} (${s.ipv6Gateway || "-"})` : "-",
          `${s.requiredHosts}/${s.usableHosts}`,
        ])
      );
    } else {
      pdf.addTable(
        ["VLAN", "Service", "Reseau CIDR", "Masque", "Passerelle", "Plage utilisable", "Hotes"],
        [14, 34, 30, 28, 25, 37, 14],
        vlsmSummary.subnets.map((s) => [
          String(s.vlanId),
          s.name,
          `${s.networkAddress}/${s.prefix}`,
          s.subnetMask,
          s.gatewayIp,
          `${s.firstUsableIp} - ${s.lastUsableIp}`,
          `${s.requiredHosts}/${s.usableHosts}`,
        ])
      );
    }
  } else {
    pdf.addParagraph(
      `Plan VLSM invalide ou vide : ${vlsmSummary.baseError || "aucun sous-reseau configure."}`
    );
  }

  // ================= MODULE 3 : TOPOLOGY DIAGRAM =================
  const graph: TopologyGraph = buildTopologyGraph(
    vlsmSummary,
    switching,
    firewall,
    server,
    nodeOffsets
  );
  const svgStr = renderTopologySvgString(graph, topologyStyle, true);
  const bgHex = topologyStyle === "packet-tracer" ? "#F8FAFC" : "#080D1A";
  const raster = await rasterizeSvgToPng(svgStr, graph.width, graph.height, bgHex);

  const imgRatio = graph.height / Math.max(graph.width, 1);
  const renderW = pdf.contentWidth;
  const renderH = Math.min(130, renderW * imgRatio);

  pdf.ensureSpace(22 + renderH);
  pdf.addSectionHeader(
    "MODULE 3",
    "Schema de Topologie Reseau",
    `Rendu actif : ${
      topologyStyle === "packet-tracer" ? "Cisco Packet Tracer" : "NOC Sombre"
    } | ${graph.nodes.length} equipements | ${graph.links.length} liens`
  );

  if (raster) {
    pdf.doc.setDrawColor(203, 213, 225);
    pdf.doc.rect(pdf.margin, pdf.y, renderW, renderH);
    pdf.doc.addImage(raster.dataUrl, "PNG", pdf.margin, pdf.y, renderW, renderH);
    pdf.y += renderH + 4;
  } else {
    pdf.addParagraph("Rendu graphique indisponible dans ce navigateur ; inventaire tabulaire ci-dessous.");
  }

  pdf.addTable(
    ["Equipement / Noeud", "Role / OS", "Interface / Lien principal"],
    [52, 58, 72],
    graph.nodes.map((n) => [
      n.label,
      n.sublabel,
      n.details.map((d) => `${d.key}: ${d.value}`).slice(0, 2).join(" | "),
    ])
  );

  // ================= MODULE 2 : CONFIGURATIONS =================
  const swOut = generateSwitchingConfig(switching);
  const fwOut = generateFirewallConfig(firewall);
  const srvOut = generateServerConfig(server, switching.vlans);

  pdf.addSectionHeader(
    "MODULE 2",
    "Configurations Generées (Switching, Pare-feu, Serveur)",
    "Scripts CLI et checklists de mise en production terrain"
  );

  pdf.addCodeBlock(`2.1 Commutation & Routage (${switching.vendor} - ${swOut.filename})`, swOut.code, 120);
  if (swOut.checklist.length > 0) {
    pdf.addParagraph(`Checklist Switch : ${swOut.checklist.join(" | ")}`, 8);
  }

  pdf.addCodeBlock(`2.2 Pare-feu & VPN (${firewall.vendor} - ${fwOut.filename})`, fwOut.code, 120);
  if (fwOut.checklist.length > 0) {
    pdf.addParagraph(`Checklist Pare-feu : ${fwOut.checklist.join(" | ")}`, 8);
  }

  pdf.addCodeBlock(`2.3 Systeme & Services AD/DHCP/DNS (${server.platform} - ${srvOut.filename})`, srvOut.code, 120);
  if (srvOut.checklist.length > 0) {
    pdf.addParagraph(`Checklist Serveur : ${srvOut.checklist.join(" | ")}`, 8);
  }

  // ================= MODULE 4 : DIAGNOSTIC OSI & TCP =================
  const osiGuide = buildOsiDiagnostic(diagSymptom, diagDevice);
  pdf.addSectionHeader(
    "MODULE 4",
    "Diagnostic OSI 1-7 & Tests TCP par Lot",
    `Symptome selectionne : ${osiGuide.symptomTitle} | Contexte : ${diagDevice} | Ports critiques : ${criticalPortsStr}`
  );

  pdf.addParagraph(osiGuide.summary);
  pdf.addTable(
    ["Couche OSI", "Etape & Commande CLI", "Cause probable & Correctif"],
    [36, 74, 72],
    osiGuide.steps.map((s) => [
      s.layer,
      `${s.title} -> ${s.command}`,
      `${s.probableCause} / ${s.remediation}`,
    ])
  );

  if (tcpTargets.length > 0) {
    pdf.addSubHeading(`Cibles TCP surveillees (${tcpTargets.length})`);
    pdf.addTable(
      ["Cible IP / FQDN", "Port TCP", "Service / Description"],
      [52, 22, 108],
      tcpTargets.map((t) => [t.host, String(t.port), t.description])
    );
  }

  if (tcpReports.length >= 2) {
    const criticalPorts = criticalPortsStr
      .split(",")
      .map((x) => Number(x.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
    const diff = compareTcpReports(tcpReports[1], tcpReports[0], criticalPorts);
    pdf.addSubHeading(
      `Comparaison Avant/Apres : +${diff.newlyOpened} ouvert(s), -${diff.newlyClosed} ferme(s), ${diff.criticalRegressions} regression(s) critique(s)`
    );
    pdf.addTable(
      ["Delta", "Cible:Port", "Service", "Avant", "Apres"],
      [34, 42, 62, 22, 22],
      diff.entries.map((e) => [
        e.isCriticalRegression ? "REGRESSION CRITIQUE" : e.change,
        `${e.host}:${e.port}`,
        e.description,
        e.beforeStatus,
        e.afterStatus,
      ])
    );
  } else if (tcpReports.length === 1) {
    const latest = tcpReports[0];
    pdf.addSubHeading(`Dernier rapport TCP (${latest.label})`);
    pdf.addTable(
      ["Cible:Port", "Service", "Statut", "Latence"],
      [44, 82, 28, 28],
      latest.results.map((r) => [
        `${r.host}:${r.port}`,
        r.description,
        r.status,
        r.latencyMs !== null ? `${r.latencyMs} ms` : "-",
      ])
    );
  }

  // ================= MODULE 5 : AUDIT SECURITE =================
  pdf.addSectionHeader(
    "MODULE 5",
    "Audit de Securite & Durcissement (ANSSI / CIS)",
    auditReport
      ? `Plateforme : ${auditReport.detectedPlatform} | Score : ${auditReport.score}/100 | ${auditReport.findings.length} constat(s)`
      : "Referentiel de controle actif (aucun audit specifique execute durant cette session)"
  );

  if (auditReport) {
    pdf.addParagraph(auditReport.summary);
    if (auditReport.findings.length > 0) {
      pdf.addTable(
        ["Severite", "Constat", "Risque & Correctif"],
        [24, 58, 100],
        auditReport.findings.map((f) => [
          f.severity,
          `${f.title} (${f.lineHint})`,
          `${f.risk} | Patch : ${f.patch}`,
        ])
      );
    }
    if (auditReport.correctedConfig.trim()) {
      pdf.addCodeBlock("Configuration durcie / corrigee", auditReport.correctedConfig, 90);
    }
  } else {
    pdf.addParagraph(
      "Aucun rapport d'audit personnalise n'a ete genere dans le Module 5 pour cette session. Checklist ANSSI/CIS recommandee avant mise en production :"
    );
    pdf.addTable(
      ["Domaine", "Exigence ANSSI / CIS", "Statut de configuration"],
      [38, 92, 52],
      [
        ["Commutation L2", "SSHv2 uniquement, HTTP desactive, DHCP Snooping & BPDU Guard", switching.sshOnly && switching.dhcpSnooping ? "Active" : "A verifier"],
        ["Pare-feu", "Regles explicites par zone, journalisation active, blocage DMZ->LAN", firewall.rules.every((r) => r.log) ? "Journalise" : "Partiel"],
        ["Serveur", "Pare-feu hote actif, DNS interne resolvable, compte non-root durci", server.platform === "linux-bash" ? server.linuxFirewall.toUpperCase() : "AD / PowerShell"],
      ]
    );
  }

  pdf.addFooterAllPages(dateDisplay);

  const filename = `netops_fiche_complete_${stamp}.pdf`;
  pdf.doc.save(filename);
  return filename;
}

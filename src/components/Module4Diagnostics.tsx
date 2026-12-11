import { ChangeEvent, useMemo, useState } from "react";
import {
  AlertOctagon,
  Check,
  Copy,
  Download,
  GitCompare,
  Play,
  Plus,
  Stethoscope,
  Terminal,
  Trash2,
  Upload,
} from "lucide-react";
import {
  DiagnosticDevice,
  SymptomId,
  TcpReport,
  TcpTarget,
  TcpTestResultRow,
} from "../types/netops";
import {
  buildOsiDiagnostic,
  compareTcpReports,
  formatTimestampFile,
  generateBashTcpScript,
  generatePowerShellTcpScript,
} from "../utils/diagnostics";
import { isLocalSessionToken } from "../utils/authClient";
import { SAMPLE_TCP_TARGETS } from "../data/presets";
import { CodeOutputCard, triggerFileDownload } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

interface Module4DiagnosticsProps {
  authToken: string;
  onAuthExpired: () => void;
  targets: TcpTarget[];
  onTargetsChange: (next: TcpTarget[]) => void;
  reports: TcpReport[];
  onSaveReport: (report: TcpReport) => void;
  retentionDays: number;
  onRetentionDaysChange: (days: number) => void;
  onPurgeExpired: () => number;
  criticalPortsStr: string;
  onCriticalPortsStrChange: (val: string) => void;
  symptom?: SymptomId;
  onSymptomChange?: (val: SymptomId) => void;
  device?: DiagnosticDevice;
  onDeviceChange?: (val: DiagnosticDevice) => void;
}

type DiagTab = "osi" | "tcp-batch" | "compare";

const MAX_TARGETS_IMPORT_BYTES = 512 * 1024;
const MAX_TARGETS_COUNT = 64;
const SAFE_HOST_REGEX = /^[a-zA-Z0-9._:-]{1,253}$/;

function sanitizeCsvCell(value: string): string {
  const singleLine = value.replace(/[\r\n\0]+/g, " ");
  const escaped = singleLine.replace(/"/g, '""');
  return /^[=+\-@\t]/.test(singleLine.trimStart()) ? `"'${escaped}"` : `"${escaped}"`;
}

export function Module4Diagnostics({
  authToken,
  onAuthExpired,
  targets,
  onTargetsChange,
  reports,
  onSaveReport,
  retentionDays,
  onRetentionDaysChange,
  onPurgeExpired,
  criticalPortsStr,
  onCriticalPortsStrChange,
  symptom: controlledSymptom,
  onSymptomChange,
  device: controlledDevice,
  onDeviceChange,
}: Module4DiagnosticsProps) {
  const [subTab, setSubTab] = useState<DiagTab>("osi");

  // OSI Guided Diagnostic State
  const [internalSymptom, setInternalSymptom] = useState<SymptomId>("no-internet-vlan");
  const [internalDevice, setInternalDevice] = useState<DiagnosticDevice>("cisco-ios");
  const symptom = controlledSymptom ?? internalSymptom;
  const device = controlledDevice ?? internalDevice;
  const setSymptom = (val: SymptomId) => {
    setInternalSymptom(val);
    onSymptomChange?.(val);
  };
  const setDevice = (val: DiagnosticDevice) => {
    setInternalDevice(val);
    onDeviceChange?.(val);
  };
  const [copiedCmdIdx, setCopiedCmdIdx] = useState<number | null>(null);

  // TCP Batch Tester State
  const [timeoutMs, setTimeoutMs] = useState(1200);
  const [probeMode, setProbeMode] = useState<"simulation" | "server">("simulation");
  const [scriptTab, setScriptTab] = useState<"bash" | "powershell">("bash");
  const [isRunning, setIsRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [latestResultsState, setLatestResultsState] = useState<TcpReport | null>(
    reports[0] || null
  );
  const latestResults =
    latestResultsState && reports.some((r) => r.id === latestResultsState.id)
      ? latestResultsState
      : reports[0] || null;

  // Before / After Comparison State
  const [beforeId, setBeforeId] = useState<string>(reports[1]?.id || reports[0]?.id || "");
  const [afterId, setAfterId] = useState<string>(reports[0]?.id || "");
  const [purgeFeedback, setPurgeFeedback] = useState<string | null>(null);

  // Quick Add Target
  const [newHost, setNewHost] = useState("");
  const [newPort, setNewPort] = useState("443");
  const [newDesc, setNewDesc] = useState("");

  const criticalPorts = useMemo(
    () =>
      criticalPortsStr
        .split(",")
        .map((x) => Number(x.trim()))
        .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535),
    [criticalPortsStr]
  );

  const osiGuide = useMemo(
    () => buildOsiDiagnostic(symptom, device),
    [symptom, device]
  );

  const bashScript = useMemo(
    () => generateBashTcpScript(targets, timeoutMs, criticalPorts, retentionDays),
    [targets, timeoutMs, criticalPorts, retentionDays]
  );

  const psScript = useMemo(
    () => generatePowerShellTcpScript(targets, timeoutMs, criticalPorts, retentionDays),
    [targets, timeoutMs, criticalPorts, retentionDays]
  );

  const copyCommand = async (cmd: string, idx: number) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmdIdx(idx);
      setTimeout(() => setCopiedCmdIdx(null), 1500);
    } catch {
      // ignore
    }
  };

  const addTarget = () => {
    const trimmedHost = newHost.trim();
    const portNum = Number(newPort);
    if (!SAFE_HOST_REGEX.test(trimmedHost) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setRunError("Cible invalide : vérifiez le nom d'hôte/IP (caractères autorisés : a-z, 0-9, ., _, :, -) et le port (1–65535).");
      return;
    }
    if (targets.length >= MAX_TARGETS_COUNT) {
      setRunError(`Limite atteinte : ${MAX_TARGETS_COUNT} cibles maximum.`);
      return;
    }
    setRunError(null);
    onTargetsChange([
      ...targets,
      {
        id: `t-${Date.now()}`,
        host: trimmedHost,
        port: portNum,
        description: newDesc.replace(/[\r\n\0]+/g, " ").trim().slice(0, 120) || "Service cible",
      },
    ]);
    setNewHost("");
    setNewDesc("");
  };

  const handleImportTargetsFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_TARGETS_IMPORT_BYTES) {
      setRunError("Fichier d'import trop volumineux (limite : 512 Ko maximum).");
      e.target.value = "";
      return;
    }
    const text = await file.text();
    try {
      if (file.name.endsWith(".json")) {
        const parsed = JSON.parse(text);
        const list = Array.isArray(parsed) ? parsed : parsed.results || parsed.targets || [];
        const imported: TcpTarget[] = list
          .filter((x: { host?: unknown; port?: unknown }) => {
            const h = typeof x.host === "string" ? x.host.trim() : "";
            const p = Number(x.port);
            return SAFE_HOST_REGEX.test(h) && Number.isInteger(p) && p >= 1 && p <= 65535;
          })
          .slice(0, MAX_TARGETS_COUNT)
          .map((x: { host: string; port: number; description?: string }, i: number) => ({
            id: `imp-${Date.now()}-${i}`,
            host: String(x.host).trim(),
            port: Number(x.port),
            description: String(x.description || "").replace(/[\r\n\0]+/g, " ").trim().slice(0, 120),
          }));
        if (imported.length > 0) {
          setRunError(null);
          onTargetsChange(imported);
        } else {
          setRunError("Aucune cible valide trouvée dans le fichier JSON.");
        }
      } else {
        // CSV: host,port,description (or ;)
        const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
        const imported: TcpTarget[] = [];
        lines.forEach((line, i) => {
          if (imported.length >= MAX_TARGETS_COUNT) return;
          const cols = line.split(/[;,]/).map((c) => c.trim().replace(/^"|"$/g, ""));
          const hostVal = cols[0] || "";
          const portNum = Number(cols[1]);
          if (
            SAFE_HOST_REGEX.test(hostVal) &&
            Number.isInteger(portNum) &&
            portNum >= 1 &&
            portNum <= 65535
          ) {
            imported.push({
              id: `csv-${Date.now()}-${i}`,
              host: hostVal,
              port: portNum,
              description: (cols[2] || "").replace(/[\r\n\0]+/g, " ").trim().slice(0, 120),
            });
          }
        });
        if (imported.length > 0) {
          setRunError(null);
          onTargetsChange(imported);
        } else {
          setRunError("Aucune cible valide trouvée dans le fichier CSV.");
        }
      }
    } catch {
      setRunError("Format de fichier cibles invalide (attendu CSV host,port,description ou JSON).");
    }
    e.target.value = "";
  };

  const executeTcpBatch = async () => {
    if (targets.length === 0) return;
    setIsRunning(true);
    setRunError(null);

    try {
      let rows: TcpTestResultRow[] = [];

      if (probeMode === "server" && !isLocalSessionToken(authToken)) {
        const resp = await fetch("/api/tcp-check", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({ targets, timeoutMs }),
        });
        if (resp.status === 401) {
          onAuthExpired();
          return;
        }
        const ct = resp.headers.get("content-type") || "";
        if (!ct.toLowerCase().includes("application/json")) {
          throw new Error("Sonde serveur indisponible hors-ligne : basculez sur « Simulation terrain » ou utilisez le script PowerShell/Bash.");
        }
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || "Erreur lors de la sonde TCP serveur.");
        }
        rows = data.results;
      } else {
        // Controlled deterministic terrain simulation for RFC1918 lab ranges unreachable from cloud sandbox
        await new Promise((r) => setTimeout(r, 420));
        rows = targets.map((t) => {
          const isTelnetOrDeprecated = t.port === 23 || t.port === 21;
          const isOpen = !isTelnetOrDeprecated;
          return {
            id: t.id,
            host: t.host,
            port: t.port,
            description: t.description,
            status: isOpen ? "OPEN" : "CLOSED",
            latencyMs: isOpen ? Math.max(2, (t.port % 17) + 2) : null,
            detail: isOpen
              ? "Simulation terrain : TCP SYN/ACK reçu"
              : "Simulation terrain : Port filtré / fermé",
          };
        });
      }

      const now = new Date();
      const report: TcpReport = {
        id: `rep-${now.getTime()}`,
        label: `Audit TCP (${probeMode === "server" ? "Sonde réelle" : "Simulation"}) · ${now.toLocaleTimeString("fr-FR")}`,
        timestamp: now.toISOString(),
        mode: probeMode,
        timeoutMs,
        criticalPorts,
        results: rows,
      };

      setLatestResultsState(report);
      onSaveReport(report);
      if (!beforeId && reports[0]) {
        setBeforeId(reports[0].id);
      }
      setAfterId(report.id);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : "Erreur exécution test TCP.");
    } finally {
      setIsRunning(false);
    }
  };

  const exportTcpReport = (report: TcpReport, fmt: "json" | "csv") => {
    const stamp = formatTimestampFile(new Date(report.timestamp));
    if (fmt === "json") {
      triggerFileDownload(
        JSON.stringify(report, null, 2),
        `rapport_tcp_${stamp}.json`,
        "application/json;charset=utf-8"
      );
    } else {
      const header = "Host;Port;Description;Statut;Latence_ms;Detail";
      const lines = report.results.map(
        (r) =>
          `${sanitizeCsvCell(r.host)};${r.port};${sanitizeCsvCell(r.description)};${sanitizeCsvCell(r.status)};${r.latencyMs ?? ""};${sanitizeCsvCell(r.detail)}`
      );
      triggerFileDownload(
        [header, ...lines].join("\n"),
        `rapport_tcp_${stamp}.csv`,
        "text/csv;charset=utf-8"
      );
    }
  };

  const beforeReport = reports.find((r) => r.id === beforeId) || reports[1] || null;
  const afterReport = reports.find((r) => r.id === afterId) || reports[0] || null;

  const comparison = useMemo(() => {
    if (!beforeReport || !afterReport) return null;
    return compareTcpReports(beforeReport, afterReport, criticalPorts);
  }, [beforeReport, afterReport, criticalPorts]);

  const openCount = latestResults?.results.filter((r) => r.status === "OPEN").length || 0;
  const closedCount = latestResults?.results.filter((r) => r.status === "CLOSED").length || 0;
  const criticalDownNow =
    latestResults?.results.filter(
      (r) => r.status === "CLOSED" && criticalPorts.includes(r.port)
    ) || [];

  return (
    <div className="space-y-6">
      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 p-1.5 rounded-xl bg-[#0F172A] border border-slate-800">
          <button
            type="button"
            onClick={() => setSubTab("osi")}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === "osi"
                ? "bg-cyan-500 text-slate-950"
                : "text-slate-300 hover:text-white hover:bg-slate-800"
            }`}
          >
            <Stethoscope className="w-4 h-4" />
            <span>Diagnostic OSI 1–7</span>
          </button>

          <button
            type="button"
            onClick={() => setSubTab("tcp-batch")}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === "tcp-batch"
                ? "bg-cyan-500 text-slate-950"
                : "text-slate-300 hover:text-white hover:bg-slate-800"
            }`}
          >
            <Terminal className="w-4 h-4" />
            <span>Test TCP par Lot & Scripts</span>
          </button>

          <button
            type="button"
            onClick={() => setSubTab("compare")}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              subTab === "compare"
                ? "bg-cyan-500 text-slate-950"
                : "text-slate-300 hover:text-white hover:bg-slate-800"
            }`}
          >
            <GitCompare className="w-4 h-4" />
            <span>Comparaison Avant/Après ({reports.length})</span>
          </button>
        </div>
      </div>

      {/* SUBTAB 1: OSI 1-7 TROUBLESHOOTER */}
      {subTab === "osi" && (
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Symptôme observé sur le terrain
                </label>
                <select
                  value={symptom}
                  onChange={(e) => setSymptom(e.target.value as SymptomId)}
                  className="w-full px-3.5 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="no-internet-vlan">Pas d'accès Internet sur un VLAN</option>
                  <option value="ip-conflict-dhcp">Conflit IP / Échec bail DHCP</option>
                  <option value="ipsec-down">Tunnel VPN IPsec ne monte pas</option>
                  <option value="dns-failure">Résolution DNS défaillante</option>
                  <option value="stp-loop">Boucle réseau / Spanning-Tree</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Contexte matériel / OS
                </label>
                <select
                  value={device}
                  onChange={(e) => setDevice(e.target.value as DiagnosticDevice)}
                  className="w-full px-3.5 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="cisco-ios">Cisco IOS (Switch / Routeur)</option>
                  <option value="aruba-cx">HPE ArubaOS-CX</option>
                  <option value="mikrotik-ros">MikroTik RouterOS</option>
                  <option value="fortigate">FortiGate FortiOS</option>
                  <option value="pfsense">pfSense / OPNsense</option>
                  <option value="windows-server">Windows Server</option>
                  <option value="linux">Linux Debian / Ubuntu</option>
                </select>
              </div>
            </div>

            <p className="mt-4 text-xs text-slate-400">{osiGuide.summary}</p>
          </div>

          <div className="space-y-3">
            {osiGuide.steps.map((step, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="text-xs font-mono text-cyan-400">{step.layer}</span>
                    <h4 className="text-sm font-semibold text-slate-100 mt-0.5">
                      {idx + 1}. {step.title}
                    </h4>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-3 rounded-lg bg-[#080D1A] border border-slate-800 px-3.5 py-2.5">
                  <code className="text-xs font-mono text-emerald-300 break-all">
                    {step.command}
                  </code>
                  <button
                    type="button"
                    onClick={() => copyCommand(step.command, idx)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 shrink-0 cursor-pointer"
                  >
                    {copiedCmdIdx === idx ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Copié</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Copier</span>
                      </>
                    )}
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs pt-1">
                  <div>
                    <div className="text-slate-400 font-medium mb-0.5">Résultat attendu</div>
                    <div className="text-slate-200">{step.expected}</div>
                  </div>
                  <div>
                    <div className="text-slate-400 font-medium mb-0.5">Cause probable</div>
                    <div className="text-amber-300/90">{step.probableCause}</div>
                  </div>
                  <div>
                    <div className="text-slate-400 font-medium mb-0.5">Correctif terrain</div>
                    <div className="text-emerald-300/90">{step.remediation}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* SUBTAB 2: TCP BATCH TESTER */}
      {subTab === "tcp-batch" && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Cibles & Paramètres de Sonde TCP
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Les ports RFC1918 privés non routés depuis le cloud peuvent être testés via la simulation terrain ou en exécutant les scripts Bash/PowerShell localement.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => onTargetsChange(SAMPLE_TCP_TARGETS)}
                  className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Charger jeu d'exemple inter-VLAN
                </button>
                <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer">
                  <Upload className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Importer CSV / JSON</span>
                  <input
                    type="file"
                    accept=".csv,.json"
                    onChange={handleImportTargetsFile}
                    className="hidden"
                  />
                </label>
              </div>
            </div>

            {/* Settings Row */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 pt-2 border-t border-slate-800">
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Mode d'exécution</label>
                <select
                  value={probeMode}
                  onChange={(e) => setProbeMode(e.target.value as "simulation" | "server")}
                  className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                >
                  <option value="simulation">Simulation terrain (labo RFC1918)</option>
                  <option value="server">Sonde socket réelle (serveur)</option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Timeout (ms)</label>
                <input
                  type="number"
                  min={200}
                  max={5000}
                  step={100}
                  value={timeoutMs}
                  onChange={(e) => setTimeoutMs(Number(e.target.value) || 1200)}
                  className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono tabular-nums text-slate-100"
                />
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Ports critiques (séparés par virgule)
                </label>
                <input
                  type="text"
                  value={criticalPortsStr}
                  onChange={(e) => onCriticalPortsStrChange(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
                />
              </div>

              <div className="flex items-end">
                <button
                  type="button"
                  onClick={executeTcpBatch}
                  disabled={isRunning || targets.length === 0}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{isRunning ? "Test en cours…" : "Lancer les tests TCP"}</span>
                </button>
              </div>
            </div>

            {/* Quick add target */}
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 pt-2">
              <input
                type="text"
                placeholder="IP ou FQDN (ex: 10.20.1.10)"
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
                className="sm:col-span-4 px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
              />
              <input
                type="number"
                placeholder="Port TCP"
                value={newPort}
                onChange={(e) => setNewPort(e.target.value)}
                className="sm:col-span-2 px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono text-slate-100"
              />
              <input
                type="text"
                placeholder="Description (ex: Serveur LDAP)"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                className="sm:col-span-4 px-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              />
              <button
                type="button"
                onClick={addTarget}
                className="sm:col-span-2 inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5 text-cyan-400" />
                <span>Ajouter</span>
              </button>
            </div>

            {/* Target list */}
            <div className="max-h-52 overflow-auto rounded-lg border border-slate-800 bg-[#080D1A] divide-y divide-slate-800/70">
              {targets.map((t) => (
                <div
                  key={t.id}
                  className="flex items-center justify-between gap-3 px-3.5 py-2 text-xs"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="font-mono text-cyan-300 shrink-0">
                      {t.host}:{t.port}
                    </span>
                    {criticalPorts.includes(t.port) && (
                      <span className="text-[11px] font-medium text-amber-300 shrink-0">
                        Port critique
                      </span>
                    )}
                    <span className="text-slate-400 truncate">{t.description}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => onTargetsChange(targets.filter((x) => x.id !== t.id))}
                    className="text-slate-500 hover:text-rose-400 cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {runError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
              {runError}
            </div>
          )}

          {/* Latest TCP Report Results */}
          {latestResults && (
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3 text-xs">
                  <span className="text-sm font-semibold text-slate-100">
                    Résultats du test ({latestResults.mode === "server" ? "Sonde réelle" : "Simulation"})
                  </span>
                  <span className="text-slate-500">·</span>
                  <span className="font-mono tabular-nums text-emerald-400">
                    {openCount} ouvert(s)
                  </span>
                  <span className="text-slate-500">·</span>
                  <span className="font-mono tabular-nums text-rose-400">
                    {closedCount} fermé(s)
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => exportTcpReport(latestResults, "json")}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Exporter JSON</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => exportTcpReport(latestResults, "csv")}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Exporter CSV</span>
                  </button>
                </div>
              </div>

              {criticalDownNow.length > 0 && (
                <div className="px-5 py-3 bg-rose-500/15 border-b border-rose-500/30 flex items-center gap-2.5 text-xs text-rose-200">
                  <AlertOctagon className="w-4 h-4 text-rose-400 shrink-0" />
                  <span>
                    Alerte critique : {criticalDownNow.length} service(s) sur port critique (
                    {criticalDownNow.map((c) => `${c.host}:${c.port}`).join(", ")}) sont fermés / injoignables.
                  </span>
                </div>
              )}

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-[#0B1222] text-slate-400">
                      <th className="py-2.5 px-4 font-medium">Cible</th>
                      <th className="py-2.5 px-4 font-medium">Port</th>
                      <th className="py-2.5 px-4 font-medium">Description</th>
                      <th className="py-2.5 px-4 font-medium">Statut</th>
                      <th className="py-2.5 px-4 font-medium text-right">Latence</th>
                      <th className="py-2.5 px-4 font-medium">Détail</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                    {latestResults.results.map((r) => (
                      <tr key={`${r.host}-${r.port}`} className="hover:bg-slate-900/50">
                        <td className="py-2.5 px-4 text-slate-100">{r.host}</td>
                        <td className="py-2.5 px-4 text-cyan-300">{r.port}</td>
                        <td className="py-2.5 px-4 font-sans text-slate-300">{r.description}</td>
                        <td className="py-2.5 px-4">
                          <span
                            className={
                              r.status === "OPEN"
                                ? "text-emerald-400 font-semibold"
                                : "text-rose-400 font-semibold"
                            }
                          >
                            {r.status === "OPEN" ? "OUVERT" : "FERME"}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right text-slate-300">
                          {r.latencyMs !== null ? `${r.latencyMs} ms` : "—"}
                        </td>
                        <td className="py-2.5 px-4 font-sans text-slate-400">{r.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Exportable Bash /dev/tcp and PowerShell Scripts */}
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setScriptTab("bash")}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
                  scriptTab === "bash"
                    ? "bg-cyan-500 text-slate-950"
                    : "bg-slate-800 text-slate-300 hover:text-white"
                }`}
              >
                Script Linux Bash (/dev/tcp)
              </button>
              <button
                type="button"
                onClick={() => setScriptTab("powershell")}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
                  scriptTab === "powershell"
                    ? "bg-cyan-500 text-slate-950"
                    : "bg-slate-800 text-slate-300 hover:text-white"
                }`}
              >
                Script Windows Server (PowerShell)
              </button>
            </div>

            <CodeOutputCard
              title={
                scriptTab === "bash"
                  ? "Script Bash /dev/tcp prêt à exécuter"
                  : "Script PowerShell TcpClient prêt à exécuter"
              }
              subtitle={`Inclut exit 1 sur échec port critique (${criticalPorts.join(", ")}) et rotation à ${retentionDays} jours`}
              code={scriptTab === "bash" ? bashScript : psScript}
              filename={
                scriptTab === "bash" ? "netops_tcp_batch.sh" : "netops_tcp_batch.ps1"
              }
            />
          </div>
        </div>
      )}

      {/* SUBTAB 3: BEFORE / AFTER COMPARISON & RETENTION */}
      {subTab === "compare" && (
        <div className="space-y-6">
          {/* Retention & Selectors */}
          <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-5 space-y-4">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 flex-1">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Rapport AVANT (Baseline)
                  </label>
                  <select
                    value={beforeReport?.id || ""}
                    onChange={(e) => setBeforeId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                  >
                    {reports.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.label} ({new Date(r.timestamp).toLocaleString("fr-FR")})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Rapport APRES (Post-intervention)
                  </label>
                  <select
                    value={afterReport?.id || ""}
                    onChange={(e) => setAfterId(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
                  >
                    {reports.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.label} ({new Date(r.timestamp).toLocaleString("fr-FR")})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Rétention des archives (en jours)
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min={1}
                      max={365}
                      value={retentionDays}
                      onChange={(e) =>
                        onRetentionDaysChange(Math.max(1, Number(e.target.value) || 30))
                      }
                      className="w-24 px-3 py-2 rounded-lg bg-[#080D1A] border border-slate-700 text-xs font-mono tabular-nums text-slate-100"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        const purged = onPurgeExpired();
                        setPurgeFeedback(
                          purged > 0
                            ? `${purged} archive(s) expirée(s) supprimée(s).`
                            : "Aucune archive expirée à purger."
                        );
                        setTimeout(() => setPurgeFeedback(null), 3000);
                      }}
                      className="px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Purger
                    </button>
                  </div>
                </div>
              </div>

              {comparison && (
                <button
                  type="button"
                  onClick={() =>
                    triggerFileDownload(
                      comparison.logContent,
                      `comparaison_tcp_${formatTimestampFile()}.log`
                    )
                  }
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  <span>Exporter log (.log)</span>
                </button>
              )}
            </div>

            {purgeFeedback && (
              <div className="text-xs text-cyan-300">{purgeFeedback}</div>
            )}
          </div>

          {!comparison ? (
            <div className="rounded-xl border border-slate-800 bg-[#0F172A] p-8 text-center text-xs text-slate-400">
              Exécutez au moins deux tests TCP (ou chargez le scénario PME Multi-Sites) pour comparer l'état Avant et Après modification.
            </div>
          ) : (
            <div className="space-y-4">
              {comparison.criticalRegressions > 0 && (
                <div className="rounded-xl border border-rose-500/50 bg-rose-500/15 px-5 py-4 flex items-start gap-3">
                  <AlertOctagon className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <div className="text-sm font-semibold text-rose-200">
                      ALERTE CRITIQUE : {comparison.criticalRegressions} régression(s) sur port critique ({criticalPorts.join(", ")})
                    </div>
                    <p className="text-xs text-rose-300/90">
                      Un ou plusieurs services critiques sont passés de OUVERT à FERME après l'intervention. Vérifiez les règles pare-feu ou VIP NAT avant de clôturer le changement.
                    </p>
                  </div>
                </div>
              )}

              <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
                <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3 text-xs">
                  <span className="text-sm font-semibold text-slate-100">
                    Différentiel Avant / Après
                  </span>
                  <div className="flex items-center gap-4 font-mono tabular-nums">
                    <span className="text-emerald-400">
                      + {comparison.newlyOpened} nouvellement ouvert(s)
                    </span>
                    <span className="text-rose-400">
                      - {comparison.newlyClosed} nouvellement fermé(s)
                    </span>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 bg-[#0B1222] text-slate-400">
                        <th className="py-2.5 px-4 font-medium">Delta</th>
                        <th className="py-2.5 px-4 font-medium">Cible</th>
                        <th className="py-2.5 px-4 font-medium">Port</th>
                        <th className="py-2.5 px-4 font-medium">Service</th>
                        <th className="py-2.5 px-4 font-medium">Avant</th>
                        <th className="py-2.5 px-4 font-medium">Après</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                      {comparison.entries.map((e) => {
                        const rowBg = e.isCriticalRegression
                          ? "bg-rose-500/15"
                          : e.change === "NEWLY_OPEN"
                            ? "bg-emerald-500/10"
                            : e.change === "NEWLY_CLOSED"
                              ? "bg-amber-500/10"
                              : "";
                        return (
                          <tr key={e.key} className={rowBg}>
                            <td className="py-2.5 px-4 font-semibold">
                              {e.change === "NEWLY_OPEN" ? (
                                <span className="text-emerald-400">+ OUVERT</span>
                              ) : e.change === "NEWLY_CLOSED" ? (
                                <span className="text-rose-400">
                                  - FERME {e.isCriticalRegression ? "(CRITIQUE)" : ""}
                                </span>
                              ) : (
                                <span className="text-slate-500">= INCHANGE</span>
                              )}
                            </td>
                            <td className="py-2.5 px-4 text-slate-100">{e.host}</td>
                            <td className="py-2.5 px-4 text-cyan-300">{e.port}</td>
                            <td className="py-2.5 px-4 font-sans text-slate-300">
                              {e.description}
                            </td>
                            <td className="py-2.5 px-4 text-slate-400">{e.beforeStatus}</td>
                            <td className="py-2.5 px-4 text-slate-200">{e.afterStatus}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      <LearningSection moduleId="diagnostics" />
    </div>
  );
}

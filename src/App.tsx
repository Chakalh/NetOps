import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Calculator,
  FileDown,
  GraduationCap,
  Layers,
  Loader2,
  Lock,
  Menu,
  Network,
  Share2,
  Shield,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import {
  AuditReport,
  DiagnosticDevice,
  FirewallConfigState,
  ModuleId,
  ServerConfigState,
  SwitchingConfigState,
  SymptomId,
  TcpReport,
  TcpTarget,
  VlsmSubnetRequest,
} from "./types/netops";
import {
  DEFAULT_BASE_CIDR,
  DEFAULT_VLSM_SUBNETS,
  EXAMPLE_SCENARIOS,
  INITIAL_FIREWALL_STATE,
  INITIAL_SERVER_STATE,
  INITIAL_SWITCHING_STATE,
  NetOpsScenario,
  SAMPLE_TCP_TARGETS,
} from "./data/presets";
import { calculateVlsm } from "./utils/vlsm";
import { Module1Vlsm } from "./components/Module1Vlsm";
import { Module2Generator } from "./components/Module2Generator";
import { Module3Topology } from "./components/Module3Topology";
import { Module4Diagnostics } from "./components/Module4Diagnostics";
import { Module5Auditor } from "./components/Module5Auditor";
import { LockScreen, PreferredAuthMethod } from "./components/LockScreen";
import { SecurityModal } from "./components/SecurityModal";
import { ScenarioBrowserModal } from "./components/ScenarioBrowserModal";
import { ScenarioLabPanel } from "./components/ScenarioLabPanel";
import { OfflineIndicator, PWAInstallButton } from "./components/PWAInstallButton";
import { BiometricCredentialSummary } from "./utils/webauthn";
import { AuthBackendMode, fetchAuthStatus } from "./utils/authClient";
import { NodeOffsetMap, TopologyStyleMode } from "./utils/topologyBuilder";
import { exportCompletePdf } from "./utils/pdfExport";
import { buildCorrectedConfiguration, evaluateScenarioHealth } from "./utils/scenarioValidator";
import { LearningModeProvider, useLearningMode } from "./contexts/LearningModeContext";

const STORAGE_KEY = "netops_tssr_studio_v1";
const AUTOLOCK_PREF_KEY = "netops_autolock_minutes";
const AUTH_METHOD_PREF_KEY = "netops_auth_method_pref";

interface PersistedState {
  baseCidr: string;
  ipv6Enabled?: boolean;
  baseIpv6Cidr?: string;
  vlsmRequests: VlsmSubnetRequest[];
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
  tcpTargets: TcpTarget[];
  tcpReports: TcpReport[];
  retentionDays: number;
  criticalPortsStr: string;
}

function purgeExpiredReports(reports: TcpReport[], retentionDays: number): TcpReport[] {
  const cutoff = Date.now() - Math.max(1, retentionDays) * 24 * 60 * 60 * 1000;
  return reports.filter((r) => {
    const ts = Date.parse(r.timestamp);
    return Number.isNaN(ts) || ts >= cutoff;
  });
}

function loadInitialState(): PersistedState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<PersistedState>;
      const retentionDays = parsed.retentionDays ?? 30;
      const reports = purgeExpiredReports(parsed.tcpReports || [], retentionDays);
      return {
        baseCidr: parsed.baseCidr || DEFAULT_BASE_CIDR,
        ipv6Enabled: Boolean(parsed.ipv6Enabled),
        baseIpv6Cidr: parsed.baseIpv6Cidr || "fd10:20::/48",
        vlsmRequests: parsed.vlsmRequests?.length ? parsed.vlsmRequests : DEFAULT_VLSM_SUBNETS,
        switching: parsed.switching || INITIAL_SWITCHING_STATE,
        firewall: parsed.firewall || INITIAL_FIREWALL_STATE,
        server: parsed.server || INITIAL_SERVER_STATE,
        tcpTargets: parsed.tcpTargets?.length ? parsed.tcpTargets : SAMPLE_TCP_TARGETS,
        tcpReports: reports,
        retentionDays,
        criticalPortsStr: parsed.criticalPortsStr || "22, 53, 443",
      };
    }
  } catch {
    // fallback to defaults
  }

  return {
    baseCidr: DEFAULT_BASE_CIDR,
    ipv6Enabled: false,
    baseIpv6Cidr: "fd10:20::/48",
    vlsmRequests: DEFAULT_VLSM_SUBNETS,
    switching: INITIAL_SWITCHING_STATE,
    firewall: INITIAL_FIREWALL_STATE,
    server: INITIAL_SERVER_STATE,
    tcpTargets: SAMPLE_TCP_TARGETS,
    tcpReports: [],
    retentionDays: 30,
    criticalPortsStr: "22, 53, 443",
  };
}

const NAV_ITEMS: Array<{
  id: ModuleId;
  label: string;
  shortLabel: string;
  sublabel: string;
  icon: typeof Calculator;
}> = [
  {
    id: "vlsm",
    label: "Calculateur VLSM",
    shortLabel: "VLSM",
    sublabel: "Plan d'adressage IPv4 / IPv6",
    icon: Calculator,
  },
  {
    id: "generator",
    label: "Générateur Configs",
    shortLabel: "Configs",
    sublabel: "Switch · Pare-feu · Serveur",
    icon: Layers,
  },
  {
    id: "topology",
    label: "Topologie Interactive",
    shortLabel: "Topologie",
    sublabel: "Schéma hiérarchique SVG",
    icon: Share2,
  },
  {
    id: "diagnostics",
    label: "Diagnostic & Test TCP",
    shortLabel: "Diag/TCP",
    sublabel: "OSI 1–7 · Avant/Après",
    icon: Activity,
  },
  {
    id: "auditor",
    label: "Auditeur Local & Diff",
    shortLabel: "Audit",
    sublabel: "Analyse & Patch ANSSI/CIS",
    icon: ShieldCheck,
  },
];

function NetOpsApp() {
  const initial = useMemo(() => loadInitialState(), []);
  const { learningModeEnabled, toggleLearningMode } = useLearningMode();

  // In-memory auth session state (never stored in localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authMode, setAuthMode] = useState<AuthBackendMode>("server");
  const [authChecking, setAuthChecking] = useState<boolean>(true);
  const [requiresSetup, setRequiresSetup] = useState<boolean>(false);
  const [envManagedPin, setEnvManagedPin] = useState<boolean>(false);
  const [hasBiometrics, setHasBiometrics] = useState<boolean>(false);
  const [biometricCreds, setBiometricCreds] = useState<BiometricCredentialSummary[]>([]);
  const [securityModalOpen, setSecurityModalOpen] = useState<boolean>(false);
  const [autoLockMinutes, setAutoLockMinutes] = useState<number>(() => {
    try {
      const saved = localStorage.getItem(AUTOLOCK_PREF_KEY);
      if (saved !== null) {
        const parsed = Number(saved);
        if (!Number.isNaN(parsed) && parsed >= 0) return parsed;
      }
    } catch {
      // ignore
    }
    return 15;
  });
  const [preferredAuthMethod, setPreferredAuthMethod] = useState<PreferredAuthMethod>(() => {
    try {
      const saved = localStorage.getItem(AUTH_METHOD_PREF_KEY);
      if (saved === "biometric" || saved === "pin") return saved;
    } catch {
      // ignore
    }
    return "pin";
  });

  const [activeModule, setActiveModule] = useState<ModuleId>(() => {
    try {
      const mod = new URLSearchParams(window.location.search).get("module");
      if (
        mod === "vlsm" ||
        mod === "generator" ||
        mod === "topology" ||
        mod === "diagnostics" ||
        mod === "auditor"
      ) {
        return mod;
      }
    } catch {
      // ignore
    }
    return "vlsm";
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [scenarioNotice, setScenarioNotice] = useState<string | null>(null);
  const [scenarioModalOpen, setScenarioModalOpen] = useState<boolean>(false);
  const [activeScenario, setActiveScenario] = useState<NetOpsScenario | null>(null);
  const [exportingPdf, setExportingPdf] = useState<boolean>(false);
  const [auditorSeed, setAuditorSeed] = useState<{ id: number; text: string } | null>(null);

  const [topologyStyle, setTopologyStyle] = useState<TopologyStyleMode>(() => {
    try {
      const saved = localStorage.getItem("netops_topology_style");
      if (saved === "packet-tracer" || saved === "noc") return saved;
    } catch {
      // ignore
    }
    return "noc";
  });
  const [topologyOffsets, setTopologyOffsets] = useState<NodeOffsetMap>({});
  const [diagSymptom, setDiagSymptom] = useState<SymptomId>("no-internet-vlan");
  const [diagDevice, setDiagDevice] = useState<DiagnosticDevice>("cisco-ios");
  const [latestAuditReport, setLatestAuditReport] = useState<AuditReport | null>(null);

  const [baseCidr, setBaseCidr] = useState<string>(initial.baseCidr);
  const [ipv6Enabled, setIpv6Enabled] = useState<boolean>(Boolean(initial.ipv6Enabled));
  const [baseIpv6Cidr, setBaseIpv6Cidr] = useState<string>(initial.baseIpv6Cidr || "fd10:20::/48");
  const [vlsmRequests, setVlsmRequests] = useState<VlsmSubnetRequest[]>(initial.vlsmRequests);
  const [switching, setSwitching] = useState<SwitchingConfigState>(initial.switching);
  const [firewall, setFirewall] = useState<FirewallConfigState>(initial.firewall);
  const [server, setServer] = useState<ServerConfigState>(initial.server);
  const [tcpTargets, setTcpTargets] = useState<TcpTarget[]>(initial.tcpTargets);
  const [tcpReports, setTcpReports] = useState<TcpReport[]>(initial.tcpReports);
  const [retentionDays, setRetentionDays] = useState<number>(initial.retentionDays);
  const [criticalPortsStr, setCriticalPortsStr] = useState<string>(initial.criticalPortsStr);

  const vlsmSummary = useMemo(
    () => calculateVlsm(baseCidr, vlsmRequests, { enabled: ipv6Enabled, baseIpv6Cidr }),
    [baseCidr, vlsmRequests, ipv6Enabled, baseIpv6Cidr]
  );

  const liveHealthChecks = useMemo(
    () => evaluateScenarioHealth(vlsmSummary, switching, firewall, server),
    [vlsmSummary, switching, firewall, server]
  );

  const handleTopologyStyleChange = (mode: TopologyStyleMode) => {
    setTopologyStyle(mode);
    try {
      localStorage.setItem("netops_topology_style", mode);
    } catch {
      // ignore
    }
  };

  const refreshAuthStatus = useCallback(async (token: string | null) => {
    try {
      const status = await fetchAuthStatus(token);
      setAuthMode(status.mode);
      setRequiresSetup(status.requiresSetup);
      setEnvManagedPin(status.envManaged);
      setHasBiometrics(status.hasBiometrics);
      setBiometricCreds(status.credentials);
    } finally {
      setAuthChecking(false);
    }
  }, []);

  useEffect(() => {
    void refreshAuthStatus(authToken);
  }, [authToken, refreshAuthStatus]);

  const lockSession = useCallback(() => {
    setAuthToken(null);
    setSecurityModalOpen(false);
  }, []);

  const handleAutoLockChange = (mins: number) => {
    setAutoLockMinutes(mins);
    try {
      localStorage.setItem(AUTOLOCK_PREF_KEY, String(mins));
    } catch {
      // ignore
    }
  };

  const handlePreferredAuthMethodChange = (method: PreferredAuthMethod) => {
    setPreferredAuthMethod(method);
    try {
      localStorage.setItem(AUTH_METHOD_PREF_KEY, method);
    } catch {
      // ignore
    }
  };

  // Auto-lock after inactivity when unlocked
  useEffect(() => {
    if (!authToken || autoLockMinutes <= 0) return;
    let timer: ReturnType<typeof setTimeout>;
    const resetTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        lockSession();
      }, autoLockMinutes * 60 * 1000);
    };

    const events = ["pointerdown", "keydown", "mousemove", "scroll"];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    resetTimer();

    return () => {
      clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [authToken, autoLockMinutes, lockSession]);

  // Desktop keyboard shortcuts when unlocked: Alt+1..5 (modules) & Alt+L (lock)
  useEffect(() => {
    if (!authToken) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (!e.altKey || e.ctrlKey || e.metaKey) return;
      const idx = Number(e.key) - 1;
      if (idx >= 0 && idx < NAV_ITEMS.length) {
        e.preventDefault();
        setActiveModule(NAV_ITEMS[idx].id);
        return;
      }
      if (e.key.toLowerCase() === "l") {
        e.preventDefault();
        lockSession();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authToken, lockSession]);

  // Persist state in localStorage with automatic retention enforcement
  useEffect(() => {
    const cleanReports = purgeExpiredReports(tcpReports, retentionDays);
    const payload: PersistedState = {
      baseCidr,
      ipv6Enabled,
      baseIpv6Cidr,
      vlsmRequests,
      switching,
      firewall,
      server,
      tcpTargets,
      tcpReports: cleanReports,
      retentionDays,
      criticalPortsStr,
    };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // ignore storage quota error
    }
  }, [
    baseCidr,
    ipv6Enabled,
    baseIpv6Cidr,
    vlsmRequests,
    switching,
    firewall,
    server,
    tcpTargets,
    tcpReports,
    retentionDays,
    criticalPortsStr,
  ]);

  const handleSyncToGenerator = () => {
    if (!vlsmSummary.validBase || vlsmSummary.subnets.length === 0) return;
    const importedVlans = vlsmSummary.subnets.map((s) => ({
      id: `sync-${s.id}`,
      vlanId: s.vlanId,
      name: s.name,
      gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
      ipv6Cidr: s.ipv6Gateway ? `${s.ipv6Gateway}/64` : undefined,
    }));
    const mgmt = importedVlans.find((v) => v.vlanId === 99) || importedVlans[importedVlans.length - 1];
    const primaryVlan = importedVlans[0];
    const dmzVlan =
      importedVlans.find((v) => v.name.toLowerCase().includes("dmz")) ||
      importedVlans[1] ||
      primaryVlan;
    setSwitching((prev) => ({
      ...prev,
      enableIpv6: ipv6Enabled,
      vlans: importedVlans,
      managementVlan: mgmt.vlanId,
      managementIpCidr: mgmt.gatewayCidr,
    }));
    setFirewall((prev) => ({
      ...prev,
      enableIpv6: ipv6Enabled,
      lanIpv6Cidr: primaryVlan?.ipv6Cidr || prev.lanIpv6Cidr,
      dmzIpv6Cidr: dmzVlan?.ipv6Cidr || prev.dmzIpv6Cidr,
    }));
    setServer((prev) => ({
      ...prev,
      enableIpv6: ipv6Enabled,
      ipv6Gateway: primaryVlan?.ipv6Cidr?.split("/")[0] || prev.ipv6Gateway,
      ipv6Cidr:
        primaryVlan?.ipv6Cidr
          ? `${primaryVlan.ipv6Cidr.split("/")[0].replace(/:1$/, ":10")}/64`
          : prev.ipv6Cidr,
    }));
    setActiveModule("generator");
  };

  const handleSaveTcpReport = (report: TcpReport) => {
    setTcpReports((prev) => purgeExpiredReports([report, ...prev], retentionDays));
  };

  const handlePurgeExpired = (): number => {
    const beforeLen = tcpReports.length;
    const cleaned = purgeExpiredReports(tcpReports, retentionDays);
    setTcpReports(cleaned);
    return beforeLen - cleaned.length;
  };

  const loadScenario = (scenario: NetOpsScenario) => {
    const calculated = calculateVlsm(scenario.baseCidr, scenario.subnets);
    const importedVlans = calculated.subnets.map((s) => ({
      id: `${scenario.id}-sv-${s.id}`,
      vlanId: s.vlanId,
      name: s.name,
      gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
    }));
    const mgmt = importedVlans.find((v) => v.vlanId === 99) || importedVlans[importedVlans.length - 1];

    setBaseCidr(scenario.baseCidr);
    setIpv6Enabled(
      Boolean(
        scenario.switching.enableIpv6 ||
          scenario.firewall.enableIpv6 ||
          scenario.server.enableIpv6
      )
    );
    setVlsmRequests(scenario.subnets);
    setSwitching({
      ...scenario.switching,
      vlans: scenario.switching.vlans.length > 0 ? scenario.switching.vlans : importedVlans,
      managementVlan: scenario.switching.managementVlan || mgmt?.vlanId || 99,
      managementIpCidr: scenario.switching.managementIpCidr || mgmt?.gatewayCidr || "10.20.0.1/28",
      defaultGateway: scenario.switching.defaultGateway || calculated.subnets[0]?.gatewayIp || "10.20.0.1",
    });
    setFirewall(scenario.firewall);
    setServer(scenario.server);
    setTcpTargets(scenario.tcpTargets);
    setCriticalPortsStr(scenario.criticalPortsStr);
    setTcpReports(scenario.buildReports());
    setDiagSymptom(scenario.diagSymptom);
    setDiagDevice(scenario.diagDevice);
    setTopologyOffsets({});
    setActiveScenario(scenario);
    setScenarioModalOpen(false);
    setScenarioNotice(
      scenario.isFaulty
        ? `Scénario erroné « ${scenario.title} » chargé : identifiez et corrigez les anomalies dans les modules 1 à 5.`
        : `Scénario « ${scenario.title} » chargé dans les modules 1 à 4 (${calculated.subnets.length} VLANs, topologie & rapports TCP prêts).`
    );
    setTimeout(() => setScenarioNotice(null), 6000);
  };

  const handleApplyAutoFix = () => {
    const fixed = buildCorrectedConfiguration(
      baseCidr,
      vlsmRequests,
      switching,
      firewall,
      server
    );
    setBaseCidr(fixed.baseCidr);
    setSwitching(fixed.switching);
    setFirewall(fixed.firewall);
    setServer(fixed.server);
    setScenarioNotice("Correctifs appliqués : toutes les vérifications d'architecture sont désormais conformes.");
    setTimeout(() => setScenarioNotice(null), 5000);
  };

  const handleSendFaultyToAuditor = (configText: string) => {
    setAuditorSeed({ id: Date.now(), text: configText });
    setActiveModule("auditor");
  };

  const handleExportCompletePdf = async () => {
    if (exportingPdf) return;
    setExportingPdf(true);
    try {
      const filename = await exportCompletePdf({
        scenarioTitle: activeScenario?.title || null,
        vlsmSummary,
        switching,
        firewall,
        server,
        topologyStyle,
        nodeOffsets: topologyOffsets,
        tcpTargets,
        tcpReports,
        criticalPortsStr,
        diagSymptom,
        diagDevice,
        auditReport: latestAuditReport,
      });
      setScenarioNotice(`Fiche complète PDF téléchargée : ${filename}`);
      setTimeout(() => setScenarioNotice(null), 5000);
    } catch {
      setScenarioNotice("Impossible de générer le PDF complet pour le moment.");
      setTimeout(() => setScenarioNotice(null), 4000);
    } finally {
      setExportingPdf(false);
    }
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeModule) || NAV_ITEMS[0];

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#0B1120] text-slate-300 flex items-center justify-center text-xs font-mono">
        Initialisation de la session sécurisée…
      </div>
    );
  }

  if (!authToken) {
    return (
      <>
        <LockScreen
          authMode={authMode}
          requiresSetup={requiresSetup}
          hasBiometrics={hasBiometrics}
          envManaged={envManagedPin}
          preferredAuthMethod={preferredAuthMethod}
          onPreferredAuthMethodChange={handlePreferredAuthMethodChange}
          onUnlocked={(token, _expiresAt, resolvedMode) => {
            if (resolvedMode) setAuthMode(resolvedMode);
            setAuthToken(token);
            setRequiresSetup(false);
            void refreshAuthStatus(token);
          }}
        />
        <OfflineIndicator />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-[#0B1120] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
        />
      )}

      {/* Fixed Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0D1426] border-r border-slate-800/90 flex flex-col transition-transform duration-200 lg:translate-x-0 ${
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="px-5 py-4 border-b border-slate-800/90 flex items-center justify-between">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
              <Network className="w-4 h-4 text-cyan-400" />
            </div>
            <div className="min-w-0">
              <div className="font-display font-bold text-sm text-slate-100 truncate">
                NetOps TSSR Studio
              </div>
              <div className="text-[11px] text-slate-400 truncate">
                Suite Terrain Systèmes & Réseaux
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1 text-slate-400 hover:text-white"
            aria-label="Fermer le menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item, idx) => {
            const Icon = item.icon;
            const active = activeModule === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveModule(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-left transition-colors cursor-pointer ${
                  active
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                    : "text-slate-300 hover:bg-slate-800/70 hover:text-white border border-transparent"
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    active ? "text-cyan-400" : "text-slate-400"
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold truncate">
                    {idx + 1}. {item.label}
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">
                    {item.sublabel}
                  </div>
                </div>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 text-[11px] text-slate-400 space-y-3">
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span>VLANs calculés</span>
              <span className="font-mono tabular-nums text-slate-200">
                {vlsmSummary.subnets.length}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>Archives TCP ({retentionDays}j)</span>
              <span className="font-mono tabular-nums text-slate-200">
                {tcpReports.length}
              </span>
            </div>
            <div className="hidden lg:flex items-center justify-between text-slate-500 pt-0.5">
              <span>Raccourcis Bureau</span>
              <span className="font-mono">Alt+1..5 · Alt+L</span>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={learningModeEnabled}
            onClick={toggleLearningMode}
            className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
              learningModeEnabled
                ? "bg-emerald-500/15 hover:bg-emerald-500/20 text-emerald-300 border-emerald-500/35"
                : "bg-slate-800/80 hover:bg-slate-800 text-slate-400 border-slate-700"
            }`}
          >
            <span className="inline-flex items-center gap-2 min-w-0">
              <GraduationCap className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate">Mode apprentissage</span>
            </span>
            <span className="text-[11px] font-mono shrink-0">
              {learningModeEnabled ? "ON" : "OFF"}
            </span>
          </button>

          <button
            type="button"
            onClick={handleExportCompletePdf}
            disabled={exportingPdf}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-50 text-cyan-300 border border-cyan-500/35 transition-colors whitespace-nowrap cursor-pointer"
          >
            {exportingPdf ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <FileDown className="w-3.5 h-3.5" />
            )}
            <span>{exportingPdf ? "Génération PDF…" : "Fiche complète (PDF)"}</span>
          </button>

          <PWAInstallButton />

          <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/80">
            <button
              type="button"
              onClick={() => setSecurityModalOpen(true)}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-[36px] rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Shield className="w-3.5 h-3.5 text-cyan-400" />
              <span>Sécurité</span>
            </button>
            <button
              type="button"
              onClick={lockSession}
              className="inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-[36px] rounded-lg text-xs font-medium bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Verrouiller</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Viewport */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        {/* Top Header */}
        <header className="sticky top-0 z-20 bg-[#0B1120]/95 backdrop-blur border-b border-slate-800/90 px-3 sm:px-6 py-2.5 sm:py-3.5 pt-safe flex items-center justify-between gap-2 sm:gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden min-w-[40px] min-h-[40px] flex items-center justify-center rounded-lg bg-slate-800 text-slate-200 shrink-0"
              aria-label="Ouvrir le menu"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="min-w-0">
              <h1 className="font-display text-sm sm:text-lg font-semibold text-slate-100 truncate">
                {currentNav.label}
              </h1>
              <p className="text-xs text-slate-400 truncate hidden sm:block">
                {currentNav.sublabel}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="lg:hidden">
              <PWAInstallButton compact />
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={learningModeEnabled}
              onClick={toggleLearningMode}
              title={
                learningModeEnabled
                  ? "Désactiver le mode apprentissage"
                  : "Activer le mode apprentissage"
              }
              className={`inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-2 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                learningModeEnabled
                  ? "bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/35"
                  : "bg-slate-800/80 hover:bg-slate-700 text-slate-400 border-slate-700"
              }`}
            >
              <GraduationCap className="w-3.5 h-3.5" />
              <span className="hidden md:inline">
                Apprentissage : {learningModeEnabled ? "ON" : "OFF"}
              </span>
            </button>
            <button
              type="button"
              onClick={handleExportCompletePdf}
              disabled={exportingPdf}
              className="inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-50 text-cyan-300 border border-cyan-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              title="Télécharger la fiche complète de tous les modules avec schéma en PDF"
            >
              {exportingPdf ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <FileDown className="w-3.5 h-3.5" />
              )}
              <span className="hidden sm:inline">
                {exportingPdf ? "PDF…" : "Export PDF complet"}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setScenarioModalOpen(true)}
              className="inline-flex items-center gap-1.5 sm:gap-2 px-3 sm:px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span className="sm:hidden">Scénarios ({EXAMPLE_SCENARIOS.length})</span>
              <span className="hidden sm:inline">
                Scénarios d&apos;exemple ({EXAMPLE_SCENARIOS.length})
              </span>
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-6 py-5 pb-20 lg:pb-6 max-w-[1440px] w-full mx-auto space-y-5">
          {scenarioNotice && (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
              {scenarioNotice}
            </div>
          )}

          <ScenarioLabPanel
            activeScenario={activeScenario}
            checks={liveHealthChecks}
            onNavigateModule={setActiveModule}
            onApplyAutoFix={handleApplyAutoFix}
            onSendFaultyConfigToAuditor={handleSendFaultyToAuditor}
          />

          {activeModule === "vlsm" && (
            <Module1Vlsm
              baseCidr={baseCidr}
              onBaseCidrChange={setBaseCidr}
              requests={vlsmRequests}
              onRequestsChange={setVlsmRequests}
              summary={vlsmSummary}
              onSyncToGenerator={handleSyncToGenerator}
              ipv6Enabled={ipv6Enabled}
              onIpv6EnabledChange={setIpv6Enabled}
              baseIpv6Cidr={baseIpv6Cidr}
              onBaseIpv6CidrChange={setBaseIpv6Cidr}
            />
          )}

          {activeModule === "generator" && (
            <Module2Generator
              vlsmSummary={vlsmSummary}
              switching={switching}
              onSwitchingChange={setSwitching}
              firewall={firewall}
              onFirewallChange={setFirewall}
              server={server}
              onServerChange={setServer}
            />
          )}

          {activeModule === "topology" && (
            <Module3Topology
              vlsmSummary={vlsmSummary}
              switching={switching}
              firewall={firewall}
              server={server}
              styleMode={topologyStyle}
              onStyleModeChange={handleTopologyStyleChange}
              nodeOffsets={topologyOffsets}
              onNodeOffsetsChange={setTopologyOffsets}
            />
          )}

          {activeModule === "diagnostics" && (
            <Module4Diagnostics
              authToken={authToken}
              onAuthExpired={lockSession}
              targets={tcpTargets}
              onTargetsChange={setTcpTargets}
              reports={tcpReports}
              onSaveReport={handleSaveTcpReport}
              retentionDays={retentionDays}
              onRetentionDaysChange={setRetentionDays}
              onPurgeExpired={handlePurgeExpired}
              criticalPortsStr={criticalPortsStr}
              onCriticalPortsStrChange={setCriticalPortsStr}
              symptom={diagSymptom}
              onSymptomChange={setDiagSymptom}
              device={diagDevice}
              onDeviceChange={setDiagDevice}
            />
          )}

          {activeModule === "auditor" && (
            <Module5Auditor
              authToken={authToken}
              onAuthExpired={lockSession}
              onReportChange={setLatestAuditReport}
              externalConfigSeed={auditorSeed}
            />
          )}
        </main>
      </div>

      <ScenarioBrowserModal
        open={scenarioModalOpen}
        onClose={() => setScenarioModalOpen(false)}
        scenarios={EXAMPLE_SCENARIOS}
        activeScenarioId={activeScenario?.id || null}
        onSelectScenario={loadScenario}
      />

      <SecurityModal
        open={securityModalOpen}
        onClose={() => setSecurityModalOpen(false)}
        authToken={authToken}
        authMode={authMode}
        envManaged={envManagedPin}
        credentials={biometricCreds}
        onCredentialsChange={(next) => {
          setBiometricCreds(next);
          setHasBiometrics(next.length > 0);
        }}
        preferredAuthMethod={preferredAuthMethod}
        onPreferredAuthMethodChange={handlePreferredAuthMethodChange}
        autoLockMinutes={autoLockMinutes}
        onAutoLockMinutesChange={handleAutoLockChange}
        onLockNow={lockSession}
        onTokenRefreshed={(nextToken) => setAuthToken(nextToken)}
        onResetUnlock={() => {
          setAuthToken(null);
          setBiometricCreds([]);
          setHasBiometrics(false);
          setPreferredAuthMethod("pin");
          setRequiresSetup(true);
          setSecurityModalOpen(false);
          void refreshAuthStatus(null);
        }}
      />

      {/* Mobile Bottom Tab Bar (Android & iOS thumb navigation) */}
      <nav
        aria-label="Navigation mobile"
        className="lg:hidden fixed bottom-0 left-0 right-0 z-30 bg-[#0D1426]/95 backdrop-blur-md border-t border-slate-800 pb-safe"
      >
        <div className="grid grid-cols-5 h-14">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeModule === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveModule(item.id)}
                className={`flex flex-col items-center justify-center gap-0.5 min-h-[44px] transition-colors cursor-pointer ${
                  active ? "text-cyan-300" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? "text-cyan-400" : "text-slate-400"}`} />
                <span className="text-[10px] font-medium tracking-tight truncate max-w-full px-1">
                  {item.shortLabel}
                </span>
              </button>
            );
          })}
        </div>
      </nav>

      <OfflineIndicator />
    </div>
  );
}

export default function App() {
  return (
    <LearningModeProvider>
      <NetOpsApp />
    </LearningModeProvider>
  );
}

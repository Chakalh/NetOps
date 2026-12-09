import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Calculator,
  Layers,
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
  FirewallConfigState,
  ModuleId,
  ServerConfigState,
  SwitchingConfigState,
  TcpReport,
  TcpTarget,
  VlsmSubnetRequest,
} from "./types/netops";
import {
  buildScenarioTcpReports,
  DEFAULT_BASE_CIDR,
  DEFAULT_VLSM_SUBNETS,
  INITIAL_FIREWALL_STATE,
  INITIAL_SERVER_STATE,
  INITIAL_SWITCHING_STATE,
  SAMPLE_TCP_TARGETS,
  SME_SCENARIO_BASE_CIDR,
  SME_SCENARIO_SUBNETS,
} from "./data/presets";
import { calculateVlsm } from "./utils/vlsm";
import { Module1Vlsm } from "./components/Module1Vlsm";
import { Module2Generator } from "./components/Module2Generator";
import { Module3Topology } from "./components/Module3Topology";
import { Module4Diagnostics } from "./components/Module4Diagnostics";
import { Module5Auditor } from "./components/Module5Auditor";
import { LockScreen, PreferredAuthMethod } from "./components/LockScreen";
import { SecurityModal } from "./components/SecurityModal";
import { OfflineIndicator, PWAInstallButton } from "./components/PWAInstallButton";
import { BiometricCredentialSummary } from "./utils/webauthn";
import { getInstallationId } from "./utils/deviceId";

const STORAGE_KEY = "netops_tssr_studio_v1";
const AUTOLOCK_PREF_KEY = "netops_autolock_minutes";
const AUTH_METHOD_PREF_KEY = "netops_auth_method_pref";

interface PersistedState {
  baseCidr: string;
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
    sublabel: "Plan d'adressage IPv4",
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
    label: "Auditeur IA & Diff",
    shortLabel: "Audit IA",
    sublabel: "Analyse & Patch Gemini",
    icon: ShieldCheck,
  },
];

export default function App() {
  const initial = useMemo(() => loadInitialState(), []);

  // In-memory auth session state (never stored in localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authChecking, setAuthChecking] = useState<boolean>(true);
  const [authStatusError, setAuthStatusError] = useState<boolean>(false);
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

  const [baseCidr, setBaseCidr] = useState<string>(initial.baseCidr);
  const [vlsmRequests, setVlsmRequests] = useState<VlsmSubnetRequest[]>(initial.vlsmRequests);
  const [switching, setSwitching] = useState<SwitchingConfigState>(initial.switching);
  const [firewall, setFirewall] = useState<FirewallConfigState>(initial.firewall);
  const [server, setServer] = useState<ServerConfigState>(initial.server);
  const [tcpTargets, setTcpTargets] = useState<TcpTarget[]>(initial.tcpTargets);
  const [tcpReports, setTcpReports] = useState<TcpReport[]>(initial.tcpReports);
  const [retentionDays, setRetentionDays] = useState<number>(initial.retentionDays);
  const [criticalPortsStr, setCriticalPortsStr] = useState<string>(initial.criticalPortsStr);

  const vlsmSummary = useMemo(
    () => calculateVlsm(baseCidr, vlsmRequests),
    [baseCidr, vlsmRequests]
  );

  const refreshAuthStatus = useCallback(async (token: string | null) => {
    setAuthStatusError(false);
    try {
      const headers: Record<string, string> = {
        "X-Device-Id": getInstallationId(),
      };
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
      const resp = await fetch("/api/auth/status", { headers });
      if (!resp.ok) {
        setAuthStatusError(true);
        return;
      }
      const data = await resp.json();
      setRequiresSetup(Boolean(data.requiresSetup));
      setEnvManagedPin(Boolean(data.envManaged));
      setHasBiometrics(Boolean(data.hasBiometrics));
      if (Array.isArray(data.credentials)) {
        setBiometricCreds(data.credentials);
      }
    } catch {
      setAuthStatusError(true);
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
    }));
    const mgmt = importedVlans.find((v) => v.vlanId === 99) || importedVlans[importedVlans.length - 1];
    setSwitching((prev) => ({
      ...prev,
      vlans: importedVlans,
      managementVlan: mgmt.vlanId,
      managementIpCidr: mgmt.gatewayCidr,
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

  const loadSmeMultiSiteScenario = () => {
    const calculated = calculateVlsm(SME_SCENARIO_BASE_CIDR, SME_SCENARIO_SUBNETS);
    const importedVlans = calculated.subnets.map((s) => ({
      id: `sme-sv-${s.id}`,
      vlanId: s.vlanId,
      name: s.name,
      gatewayCidr: `${s.gatewayIp}/${s.prefix}`,
    }));
    const mgmt = importedVlans.find((v) => v.vlanId === 99) || importedVlans[importedVlans.length - 1];
    const srvVlan = importedVlans.find((v) => v.vlanId === 20) || importedVlans[0];
    const { before, after } = buildScenarioTcpReports();

    setBaseCidr(SME_SCENARIO_BASE_CIDR);
    setVlsmRequests(SME_SCENARIO_SUBNETS);
    setSwitching({
      ...INITIAL_SWITCHING_STATE,
      hostname: "SW-CORE-SIEGE01",
      vlans: importedVlans,
      managementVlan: mgmt.vlanId,
      managementIpCidr: mgmt.gatewayCidr,
      defaultGateway: calculated.subnets[0]?.gatewayIp || "10.20.0.1",
    });
    setFirewall({
      ...INITIAL_FIREWALL_STATE,
      hostname: "FW-PAR-SIEGE01",
      enableIpsec: true,
      ipsecName: "VPN-SIEGE-LYON",
      ipsecLocalSubnet: "10.20.0.0/16",
      ipsecRemoteSubnet: "10.21.0.0/16",
    });
    setServer({
      ...INITIAL_SERVER_STATE,
      hostname: "SRV-DC01-PAR",
      ipCidr: srvVlan ? srvVlan.gatewayCidr.replace(/\.1\//, ".10/") : "10.20.2.10/27",
      gateway: srvVlan ? srvVlan.gatewayCidr.split("/")[0] : "10.20.2.1",
    });
    setTcpTargets(SAMPLE_TCP_TARGETS);
    setCriticalPortsStr("22, 53, 443");
    setTcpReports([after, before]);
    setScenarioNotice(
      "Scénario PME Multi-Sites chargé dans les modules 1 à 4 (avec régression TCP critique sur le port 443 prête à comparer)."
    );
    setTimeout(() => setScenarioNotice(null), 5000);
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeModule) || NAV_ITEMS[0];

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#0B1120] text-slate-300 flex items-center justify-center text-xs font-mono">
        Initialisation de la session sécurisée…
      </div>
    );
  }

  if (!authToken && authStatusError) {
    return (
      <div className="min-h-screen bg-[#0B1120] text-slate-100 flex items-center justify-center p-4">
        <div className="w-full max-w-sm rounded-2xl border border-slate-800 bg-[#0F172A] p-6 text-center space-y-4">
          <div className="text-sm font-semibold text-slate-100">
            Connexion au serveur requise
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Impossible de vérifier l'état de cette installation. Vérifiez votre connexion réseau puis réessayez.
          </p>
          <button
            type="button"
            onClick={() => {
              setAuthChecking(true);
              void refreshAuthStatus(null);
            }}
            className="w-full h-10 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-xs font-semibold text-slate-950 cursor-pointer"
          >
            Réessayer
          </button>
        </div>
      </div>
    );
  }

  if (!authToken) {
    return (
      <>
        <LockScreen
          requiresSetup={requiresSetup}
          hasBiometrics={hasBiometrics}
          envManaged={envManagedPin}
          preferredAuthMethod={preferredAuthMethod}
          onPreferredAuthMethodChange={handlePreferredAuthMethodChange}
          onUnlocked={(token) => {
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
              onClick={loadSmeMultiSiteScenario}
              className="inline-flex items-center gap-1.5 sm:gap-2 px-3 sm:px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span className="sm:hidden">Scénario PME</span>
              <span className="hidden sm:inline">Charger un scénario d'exemple (PME Multi-Sites)</span>
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-6 py-5 pb-20 lg:pb-6 max-w-[1440px] w-full mx-auto space-y-5">
          {scenarioNotice && (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
              {scenarioNotice}
            </div>
          )}

          {activeModule === "vlsm" && (
            <Module1Vlsm
              baseCidr={baseCidr}
              onBaseCidrChange={setBaseCidr}
              requests={vlsmRequests}
              onRequestsChange={setVlsmRequests}
              summary={vlsmSummary}
              onSyncToGenerator={handleSyncToGenerator}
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
            />
          )}

          {activeModule === "auditor" && (
            <Module5Auditor authToken={authToken} onAuthExpired={lockSession} />
          )}
        </main>
      </div>

      <SecurityModal
        open={securityModalOpen}
        onClose={() => setSecurityModalOpen(false)}
        authToken={authToken}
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

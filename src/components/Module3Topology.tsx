import { MouseEvent as ReactMouseEvent, PointerEvent as ReactPointerEvent, useMemo, useRef, useState } from "react";
import {
  Activity,
  Check,
  Copy,
  Download,
  Info,
  Layers,
  Move,
  RotateCcw,
  Search,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  FirewallConfigState,
  ServerConfigState,
  SwitchingConfigState,
  VlsmSummary,
} from "../types/netops";
import {
  buildTopologyGraph,
  computeSerialZigzagPath,
  findTopologyPath,
  NodeOffsetMap,
  renderTopologySvgString,
  TopoNode,
  TopologyStyleMode,
} from "../utils/topologyBuilder";
import { triggerFileDownload } from "./CodeOutputCard";
import { LearningSection } from "./LearningSection";

interface Module3TopologyProps {
  vlsmSummary: VlsmSummary;
  switching: SwitchingConfigState;
  firewall: FirewallConfigState;
  server: ServerConfigState;
  styleMode: TopologyStyleMode;
  onStyleModeChange: (mode: TopologyStyleMode) => void;
  nodeOffsets: NodeOffsetMap;
  onNodeOffsetsChange: (next: NodeOffsetMap) => void;
}

function PtNodeIcon({ kind }: { kind: TopoNode["kind"] }) {
  switch (kind) {
    case "cloud":
    case "vpn": {
      const stroke = kind === "vpn" ? "#D97706" : "#0284C7";
      const fill = kind === "vpn" ? "#FEF3C7" : "#FFFFFF";
      return (
        <path
          d="M -38 8 C -48 8 -54 -2 -44 -10 C -46 -22 -30 -30 -18 -24 C -10 -36 14 -36 22 -22 C 36 -26 50 -14 44 -2 C 52 6 44 18 32 18 L -32 18 C -42 18 -46 12 -38 8 Z"
          fill={fill}
          stroke={stroke}
          strokeWidth={2.4}
        />
      );
    }
    case "firewall":
      return (
        <g>
          <rect x={-32} y={-20} width={64} height={40} rx={5} fill="#DC2626" stroke="#7F1D1D" strokeWidth={2} />
          <line x1={-32} y1={-7} x2={32} y2={-7} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={-32} y1={7} x2={32} y2={7} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={-10} y1={-20} x2={-10} y2={-7} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={12} y1={-20} x2={12} y2={-7} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={0} y1={-7} x2={0} y2={7} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={-16} y1={7} x2={-16} y2={20} stroke="#FCA5A5" strokeWidth={1.4} />
          <line x1={16} y1={7} x2={16} y2={20} stroke="#FCA5A5" strokeWidth={1.4} />
        </g>
      );
    case "l3-switch":
      return (
        <g>
          <rect x={-28} y={-22} width={56} height={44} rx={4} fill="#0284C7" stroke="#0C4A6E" strokeWidth={2} />
          <circle cx={0} cy={0} r={7} fill="#E0F2FE" />
          <path d="M 0 -18 L 0 -9 M -4 -14 L 0 -19 L 4 -14" stroke="#FFFFFF" strokeWidth={2} fill="none" />
          <path d="M 0 18 L 0 9 M -4 14 L 0 19 L 4 14" stroke="#FFFFFF" strokeWidth={2} fill="none" />
          <path d="M -20 0 L -9 0 M -15 -4 L -21 0 L -15 4" stroke="#FFFFFF" strokeWidth={2} fill="none" />
          <path d="M 20 0 L 9 0 M 15 -4 L 21 0 L 15 4" stroke="#FFFFFF" strokeWidth={2} fill="none" />
        </g>
      );
    case "l2-switch":
      return (
        <g>
          <rect x={-34} y={-14} width={68} height={28} rx={4} fill="#0369A1" stroke="#082F49" strokeWidth={2} />
          <path d="M -22 -5 L 18 -5 M 13 -9 L 20 -5 L 13 -1" stroke="#E0F2FE" strokeWidth={2} fill="none" />
          <path d="M 22 5 L -18 5 M -13 1 L -20 5 L -13 9" stroke="#E0F2FE" strokeWidth={2} fill="none" />
        </g>
      );
    case "server":
      return (
        <g>
          <rect x={-18} y={-24} width={36} height={48} rx={4} fill="#334155" stroke="#0F172A" strokeWidth={2} />
          <rect x={-12} y={-17} width={24} height={5} rx={1} fill="#94A3B8" />
          <rect x={-12} y={-8} width={24} height={5} rx={1} fill="#94A3B8" />
          <circle cx={8} cy={14} r={3} fill="#22C55E" />
          <line x1={-11} y1={14} x2={1} y2={14} stroke="#64748B" strokeWidth={2} />
        </g>
      );
    case "vlan-pc":
      return (
        <g>
          <rect x={-22} y={-20} width={44} height={28} rx={3} fill="#1E293B" stroke="#0F172A" strokeWidth={2} />
          <rect x={-17} y={-15} width={34} height={18} rx={1.5} fill="#BAE6FD" />
          <path d="M -8 8 L 8 8 L 12 16 L -12 16 Z" fill="#475569" />
          <rect x={-20} y={16} width={40} height={4} rx={1.5} fill="#334155" />
        </g>
      );
  }
}

export function Module3Topology({
  vlsmSummary,
  switching,
  firewall,
  server,
  styleMode,
  onStyleModeChange,
  nodeOffsets,
  onNodeOffsetsChange,
}: Module3TopologyProps) {
  const [zoom, setZoom] = useState(0.85);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [showLinkLabels, setShowLinkLabels] = useState(true);
  const [showPortTags, setShowPortTags] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Interactive Traffic Flow Tracer
  const [traceActive, setTraceActive] = useState(false);
  const [traceSource, setTraceSource] = useState<string>("");
  const [traceDest, setTraceDest] = useState<string>("wan");

  // Dragging state
  const [draggingNodeId, setDraggingNodeId] = useState<string | null>(null);
  const dragStartRef = useRef<{
    nodeId: string;
    startClientX: number;
    startClientY: number;
    origDx: number;
    origDy: number;
    moved: boolean;
  } | null>(null);

  const svgRef = useRef<SVGSVGElement | null>(null);

  const { nodes, links, width, height } = useMemo(
    () => buildTopologyGraph(vlsmSummary, switching, firewall, server, nodeOffsets),
    [vlsmSummary, switching, firewall, server, nodeOffsets]
  );

  // Ensure default trace source points to first VLAN or server
  const effectiveTraceSource = useMemo(() => {
    if (traceSource && nodes.some((n) => n.id === traceSource)) return traceSource;
    const firstVlan = nodes.find((n) => n.tier === "vlan");
    return firstVlan?.id || nodes[0]?.id || "";
  }, [traceSource, nodes]);

  const effectiveTraceDest = useMemo(() => {
    if (traceDest && nodes.some((n) => n.id === traceDest)) return traceDest;
    return nodes[0]?.id || "";
  }, [traceDest, nodes]);

  const tracedPath = useMemo(() => {
    if (!traceActive || !effectiveTraceSource || !effectiveTraceDest) return null;
    return findTopologyPath(links, effectiveTraceSource, effectiveTraceDest);
  }, [traceActive, effectiveTraceSource, effectiveTraceDest, links]);

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const matchedNodeIds = useMemo(() => {
    if (!normalizedQuery) return new Set<string>();
    const set = new Set<string>();
    for (const n of nodes) {
      const hay = [n.label, n.sublabel, ...n.details.map((d) => `${d.key} ${d.value}`)]
        .join(" ")
        .toLowerCase();
      if (hay.includes(normalizedQuery)) set.add(n.id);
    }
    return set;
  }, [nodes, normalizedQuery]);

  const matchedLinkIds = useMemo(() => {
    if (!normalizedQuery) return new Set<string>();
    const set = new Set<string>();
    for (const l of links) {
      const hay = [l.label, l.linkType, l.srcPort, l.dstPort, ...l.details.map((d) => `${d.key} ${d.value}`)]
        .join(" ")
        .toLowerCase();
      if (hay.includes(normalizedQuery)) set.add(l.id);
    }
    return set;
  }, [links, normalizedQuery]);

  const activeId = hoveredId || selectedId;
  const activeNode = nodes.find((n) => n.id === activeId);
  const activeLink = links.find((l) => l.id === activeId);

  const hasCustomOffsets = Object.keys(nodeOffsets).length > 0;
  const isPt = styleMode === "packet-tracer";

  const exportSvg = () => {
    const graph = { nodes, links, width, height };
    const source = renderTopologySvgString(graph, styleMode, showLinkLabels);
    const suffix = isPt ? "packet-tracer" : "noc";
    triggerFileDownload(
      source,
      `topologie-${suffix}-${switching.hostname.toLowerCase()}.svg`,
      "image/svg+xml;charset=utf-8"
    );
  };

  const handleCopyDetail = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleNodePointerDown = (e: ReactPointerEvent<SVGGElement>, nodeId: string) => {
    e.stopPropagation();
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    const currentOff = nodeOffsets[nodeId] || { dx: 0, dy: 0 };
    setDraggingNodeId(nodeId);
    dragStartRef.current = {
      nodeId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origDx: currentOff.dx,
      origDy: currentOff.dy,
      moved: false,
    };
  };

  const handleSvgPointerMove = (e: ReactPointerEvent<SVGSVGElement>) => {
    const drag = dragStartRef.current;
    if (!drag) return;
    const dxScreen = e.clientX - drag.startClientX;
    const dyScreen = e.clientY - drag.startClientY;
    if (Math.abs(dxScreen) > 3 || Math.abs(dyScreen) > 3) {
      drag.moved = true;
    }
    const dxSvg = Math.round(dxScreen / zoom);
    const dySvg = Math.round(dyScreen / zoom);
    onNodeOffsetsChange({
      ...nodeOffsets,
      [drag.nodeId]: {
        dx: drag.origDx + dxSvg,
        dy: drag.origDy + dySvg,
      },
    });
  };

  const handleSvgPointerUp = () => {
    const drag = dragStartRef.current;
    if (drag && !drag.moved) {
      setSelectedId(drag.nodeId);
    }
    dragStartRef.current = null;
    setDraggingNodeId(null);
  };

  const handleLinkClick = (e: ReactMouseEvent<SVGGElement>, linkId: string) => {
    e.stopPropagation();
    setSelectedId(linkId);
  };

  const tierColors: Record<TopoNode["tier"], { fill: string; stroke: string; badge: string }> = {
    wan: { fill: "#131C31", stroke: "#38BDF8", badge: "#38BDF8" },
    firewall: { fill: "#1A1625", stroke: "#F59E0B", badge: "#F59E0B" },
    core: { fill: "#0D2430", stroke: "#06B6D4", badge: "#22D3EE" },
    access: { fill: "#0F2420", stroke: "#10B981", badge: "#34D399" },
    vlan: { fill: "#0F172A", stroke: "#475569", badge: "#94A3B8" },
  };

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="rounded-xl border border-slate-800 bg-[#0F172A] px-4 py-3 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Style Switcher (NOC Dark vs Cisco Packet Tracer) */}
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label="Style du schéma"
              className="inline-flex items-center gap-1 p-1 rounded-lg bg-[#080D1A] border border-slate-800"
            >
              <button
                type="button"
                onClick={() => onStyleModeChange("noc")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  !isPt
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <Layers className="w-3.5 h-3.5" />
                <span>Mode NOC Sombre</span>
              </button>
              <button
                type="button"
                onClick={() => onStyleModeChange("packet-tracer")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isPt
                    ? "bg-sky-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <Activity className="w-3.5 h-3.5" />
                <span>Cisco Packet Tracer</span>
              </button>
            </div>

            <span className="text-xs text-slate-400 hidden xl:inline-flex items-center gap-1.5">
              <Move className="w-3.5 h-3.5 text-cyan-400" />
              <span>Glissez-déposez les équipements pour réorganiser le schéma</span>
            </span>
          </div>

          {/* Display & Zoom Controls */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setShowLinkLabels((v) => !v)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                showLinkLabels
                  ? "bg-cyan-500/15 border-cyan-500/30 text-cyan-300"
                  : "bg-slate-800 border-slate-700 text-slate-300"
              }`}
            >
              Libellés liens
            </button>

            {isPt && (
              <button
                type="button"
                onClick={() => setShowPortTags((v) => !v)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  showPortTags
                    ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-300"
                    : "bg-slate-800 border-slate-700 text-slate-300"
                }`}
              >
                Ports interfaces
              </button>
            )}

            <button
              type="button"
              onClick={() => setTraceActive((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                traceActive
                  ? "bg-emerald-500 text-slate-950 border-emerald-400"
                  : "bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700"
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Simuler un flux</span>
            </button>

            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.1).toFixed(2)))}
                aria-label="Dézoomer"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
              >
                <ZoomOut className="w-4 h-4" />
              </button>
              <span className="text-xs font-mono tabular-nums text-slate-300 w-12 text-center">
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                onClick={() => setZoom((z) => Math.min(1.6, +(z + 0.1).toFixed(2)))}
                aria-label="Zoomer"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
              >
                <ZoomIn className="w-4 h-4" />
              </button>
            </div>

            <button
              type="button"
              onClick={() => {
                setZoom(0.85);
                setSelectedId(null);
                setSearchQuery("");
                onNodeOffsetsChange({});
              }}
              title="Réinitialiser zoom et positions"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              {hasCustomOffsets && <span className="hidden sm:inline">Réinitialiser</span>}
            </button>

            <button
              type="button"
              onClick={exportSvg}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Exporter SVG</span>
            </button>
          </div>
        </div>

        {/* Search & Interactive Flow Bar */}
        <div className="pt-2.5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
          <div className="relative flex-1 min-w-[220px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filtrer par IP, VLAN, hostname ou port…"
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {traceActive && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-emerald-300 font-semibold">Trajet du flux :</span>
              <select
                value={effectiveTraceSource}
                onChange={(e) => setTraceSource(e.target.value)}
                aria-label="Source du flux"
                className="px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.label}
                  </option>
                ))}
              </select>
              <span className="text-slate-400">→</span>
              <select
                value={effectiveTraceDest}
                onChange={(e) => setTraceDest(e.target.value)}
                aria-label="Destination du flux"
                className="px-2.5 py-1.5 rounded-lg bg-[#080D1A] border border-slate-700 text-xs text-slate-100"
              >
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.label}
                  </option>
                ))}
              </select>
              {tracedPath && (
                <span className="font-mono text-[11px] text-emerald-300 tabular-nums">
                  {tracedPath.linkIds.length} saut(s)
                </span>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Main Topology + Inspector Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div
          className={`xl:col-span-9 rounded-xl border overflow-auto max-h-[720px] ${
            isPt
              ? "border-slate-300 bg-[#F8FAFC]"
              : "border-slate-800 bg-[#080D1A]"
          }`}
        >
          <div
            style={{
              width: `${width * zoom}px`,
              height: `${height * zoom}px`,
            }}
          >
            <svg
              ref={svgRef}
              viewBox={`0 0 ${width} ${height}`}
              width={width * zoom}
              height={height * zoom}
              className="select-none touch-none"
              onPointerMove={handleSvgPointerMove}
              onPointerUp={handleSvgPointerUp}
              onPointerCancel={handleSvgPointerUp}
              onClick={() => setSelectedId(null)}
            >
              <defs>
                <pattern id="noc-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path
                    d="M 32 0 L 0 0 0 32"
                    fill="none"
                    stroke={isPt ? "#E2E8F0" : "#111C33"}
                    strokeWidth="1"
                  />
                </pattern>
              </defs>
              <rect width={width} height={height} fill={isPt ? "#F8FAFC" : "#080D1A"} />
              <rect width={width} height={height} fill="url(#noc-grid)" />

              {/* Links */}
              {links.map((link) => {
                const src = nodes.find((n) => n.id === link.from);
                const dst = nodes.find((n) => n.id === link.to);
                if (!src || !dst) return null;

                const isSelected = activeId === link.id;
                const isConnectedToActiveNode =
                  activeNode && (link.from === activeNode.id || link.to === activeNode.id);
                const isOnTracedPath = tracedPath ? tracedPath.linkIds.includes(link.id) : false;
                const isSearchMatch =
                  normalizedQuery.length > 0 && matchedLinkIds.has(link.id);

                const dimmed =
                  (traceActive && tracedPath && !isOnTracedPath) ||
                  (normalizedQuery.length > 0 && !isSearchMatch && matchedNodeIds.size > 0);

                // Staggered label position along the wire so neighboring link bubbles never collide
                const lx = src.x + (dst.x - src.x) * link.labelT;
                const ly = src.y + (dst.y - src.y) * link.labelT;
                const pillW = Math.max(108, link.label.length * 6.8 + 20);

                const p1x = src.x + (dst.x - src.x) * 0.22;
                const p1y = src.y + (dst.y - src.y) * 0.22;
                const p2x = src.x + (dst.x - src.x) * 0.78;
                const p2y = src.y + (dst.y - src.y) * 0.78;

                let strokeColor = isPt ? "#1E293B" : "#475569";
                if (isOnTracedPath) {
                  strokeColor = "#10B981";
                } else if (isSelected || isConnectedToActiveNode) {
                  strokeColor = isPt ? "#0284C7" : "#22D3EE";
                } else if (isPt) {
                  strokeColor =
                    link.linkType === "WAN"
                      ? "#DC2626"
                      : link.linkType === "IPsec IKEv2"
                        ? "#D97706"
                        : link.linkType === "Trunk 802.1Q"
                          ? "#0369A1"
                          : "#1E293B";
                } else {
                  strokeColor =
                    link.linkType === "Trunk 802.1Q"
                      ? "#06B6D4"
                      : link.linkType === "IPsec IKEv2"
                        ? "#F59E0B"
                        : link.linkType === "WAN"
                          ? "#38BDF8"
                          : "#475569";
                }

                const strokeWidth =
                  isOnTracedPath || isSelected
                    ? 3.2
                    : isConnectedToActiveNode
                      ? 2.6
                      : link.linkType === "Trunk 802.1Q"
                        ? 2.4
                        : 1.85;

                return (
                  <g
                    key={link.id}
                    className="cursor-pointer"
                    opacity={dimmed ? 0.22 : 1}
                    onMouseEnter={() => setHoveredId(link.id)}
                    onMouseLeave={() => setHoveredId(null)}
                    onClick={(e) => handleLinkClick(e, link.id)}
                  >
                    <line
                      x1={src.x}
                      y1={src.y}
                      x2={dst.x}
                      y2={dst.y}
                      stroke="transparent"
                      strokeWidth={16}
                    />
                    {isPt && link.linkType === "WAN" ? (
                      <path
                        d={computeSerialZigzagPath(src.x, src.y, dst.x, dst.y)}
                        fill="none"
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                      />
                    ) : (
                      <line
                        x1={src.x}
                        y1={src.y}
                        x2={dst.x}
                        y2={dst.y}
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                        strokeDasharray={link.linkType === "IPsec IKEv2" ? "7 4" : undefined}
                      />
                    )}

                    {/* Animated Packet Dot during Flow Simulation */}
                    {isOnTracedPath && (
                      <circle r={5} fill="#10B981" stroke="#FFFFFF" strokeWidth={1.5}>
                        <animateMotion
                          dur="1.6s"
                          repeatCount="indefinite"
                          path={`M ${src.x} ${src.y} L ${dst.x} ${dst.y}`}
                        />
                      </circle>
                    )}

                    {/* Cisco Packet Tracer Green Link-Up Indicators & Interface Port Labels */}
                    {isPt && (
                      <>
                        <circle cx={p1x} cy={p1y} r={4.5} fill="#16A34A" stroke="#FFFFFF" strokeWidth={1} />
                        <circle cx={p2x} cy={p2y} r={4.5} fill="#16A34A" stroke="#FFFFFF" strokeWidth={1} />
                        {showPortTags && (
                          <>
                            <text
                              x={p1x + 9}
                              y={p1y + 3}
                              fontSize="9.5"
                              fontFamily="JetBrains Mono, monospace"
                              fill="#334155"
                              fontWeight="600"
                            >
                              {link.srcPort}
                            </text>
                            <text
                              x={p2x + 9}
                              y={p2y + 3}
                              fontSize="9.5"
                              fontFamily="JetBrains Mono, monospace"
                              fill="#334155"
                              fontWeight="600"
                            >
                              {link.dstPort}
                            </text>
                          </>
                        )}
                      </>
                    )}

                    {/* Spaced Link Label Bubble */}
                    {showLinkLabels && (
                      <g transform={`translate(${lx}, ${ly})`}>
                        <rect
                          x={-pillW / 2}
                          y={-12}
                          width={pillW}
                          height={24}
                          rx={5}
                          fill={isPt ? "#FFFFFF" : "#0B1120"}
                          stroke={
                            isOnTracedPath
                              ? "#10B981"
                              : isSelected
                                ? isPt
                                  ? "#0284C7"
                                  : "#22D3EE"
                                : isPt
                                  ? "#CBD5E1"
                                  : "#1E293B"
                          }
                          strokeWidth={isSelected || isOnTracedPath ? 1.5 : 1}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={
                            isOnTracedPath
                              ? "#10B981"
                              : isSelected
                                ? isPt
                                  ? "#0369A1"
                                  : "#67E8F9"
                                : isPt
                                  ? "#0F172A"
                                  : "#CBD5E1"
                          }
                          fontSize="10.5"
                          fontFamily="JetBrains Mono, monospace"
                        >
                          {link.label}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Nodes */}
              {nodes.map((node) => {
                const palette = tierColors[node.tier];
                const isSelected = activeId === node.id;
                const isOnTracedPath = tracedPath ? tracedPath.nodeIds.includes(node.id) : false;
                const isSearchMatch =
                  normalizedQuery.length > 0 && matchedNodeIds.has(node.id);
                const dimmed =
                  (traceActive && tracedPath && !isOnTracedPath) ||
                  (normalizedQuery.length > 0 && !isSearchMatch);
                const isDragging = draggingNodeId === node.id;

                if (isPt) {
                  return (
                    <g
                      key={node.id}
                      transform={`translate(${node.x}, ${node.y})`}
                      className={isDragging ? "cursor-grabbing" : "cursor-grab"}
                      opacity={dimmed ? 0.25 : 1}
                      onPointerDown={(e) => handleNodePointerDown(e, node.id)}
                      onMouseEnter={() => setHoveredId(node.id)}
                      onMouseLeave={() => setHoveredId(null)}
                    >
                      {(isSelected || isOnTracedPath || isSearchMatch) && (
                        <circle
                          r={40}
                          fill="none"
                          stroke={isOnTracedPath ? "#10B981" : "#0284C7"}
                          strokeWidth={2.5}
                          strokeDasharray="4 3"
                        />
                      )}
                      <PtNodeIcon kind={node.kind} />
                      <rect
                        x={-80}
                        y={24}
                        width={160}
                        height={34}
                        rx={4}
                        fill="#FFFFFF"
                        fillOpacity={0.94}
                        stroke={
                          isOnTracedPath
                            ? "#10B981"
                            : isSelected
                              ? "#0284C7"
                              : "#CBD5E1"
                        }
                        strokeWidth={isSelected || isOnTracedPath ? 1.5 : 0.9}
                      />
                      <text
                        x={0}
                        y={37}
                        textAnchor="middle"
                        fill="#0F172A"
                        fontSize="11.5"
                        fontWeight="700"
                        fontFamily="Plus Jakarta Sans, sans-serif"
                      >
                        {node.label.length > 22 ? node.label.slice(0, 21) + "…" : node.label}
                      </text>
                      <text
                        x={0}
                        y={51}
                        textAnchor="middle"
                        fill="#475569"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {node.sublabel.length > 24 ? node.sublabel.slice(0, 23) + "…" : node.sublabel}
                      </text>
                    </g>
                  );
                }

                const boxW = node.tier === "vlan" ? 156 : 184;
                const boxH = node.tier === "vlan" ? 58 : 62;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x - boxW / 2}, ${node.y - boxH / 2})`}
                    className={isDragging ? "cursor-grabbing" : "cursor-grab"}
                    opacity={dimmed ? 0.25 : 1}
                    onPointerDown={(e) => handleNodePointerDown(e, node.id)}
                    onMouseEnter={() => setHoveredId(node.id)}
                    onMouseLeave={() => setHoveredId(null)}
                  >
                    <rect
                      width={boxW}
                      height={boxH}
                      rx={8}
                      fill={palette.fill}
                      stroke={
                        isOnTracedPath
                          ? "#10B981"
                          : isSelected || isSearchMatch
                            ? "#22D3EE"
                            : palette.stroke
                      }
                      strokeWidth={isSelected || isOnTracedPath || isSearchMatch ? 2.5 : 1.5}
                    />
                    <text
                      x={boxW / 2}
                      y={23}
                      textAnchor="middle"
                      fill="#F1F5F9"
                      fontSize="12"
                      fontWeight="600"
                      fontFamily="Outfit, sans-serif"
                    >
                      {node.label.length > 20 ? node.label.slice(0, 19) + "…" : node.label}
                    </text>
                    <text
                      x={boxW / 2}
                      y={42}
                      textAnchor="middle"
                      fill={palette.badge}
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {node.sublabel.length > 22 ? node.sublabel.slice(0, 21) + "…" : node.sublabel}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Inspector Panel */}
        <div className="xl:col-span-3 rounded-xl border border-slate-800 bg-[#0F172A] p-4 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Info className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">Inspecteur Réseau</h3>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              {isPt ? "Packet Tracer" : "NOC"}
            </span>
          </div>

          {traceActive && tracedPath && (
            <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 space-y-2">
              <div className="text-xs font-semibold text-emerald-300">
                Chemin L2 / L3 simulé ({tracedPath.nodeIds.length} équipements)
              </div>
              <ol className="space-y-1 text-[11px] font-mono text-emerald-100">
                {tracedPath.nodeIds.map((nid, i) => {
                  const n = nodes.find((x) => x.id === nid);
                  return (
                    <li key={nid} className="flex items-center gap-1.5">
                      <span className="text-emerald-400">{i + 1}.</span>
                      <span className="truncate">{n?.label || nid}</span>
                    </li>
                  );
                })}
              </ol>
            </div>
          )}

          {activeNode ? (
            <div className="space-y-3">
              <div>
                <div className="text-xs text-cyan-400 font-mono uppercase tracking-wider">
                  Nœud · {activeNode.tier}
                </div>
                <div className="text-base font-semibold text-slate-100 mt-0.5">
                  {activeNode.label}
                </div>
                <div className="text-xs text-slate-400">{activeNode.sublabel}</div>
              </div>

              <div className="divide-y divide-slate-800/80 border-t border-slate-800">
                {activeNode.details.map((d) => (
                  <div key={d.key} className="py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="block text-[11px] text-slate-400">{d.key}</span>
                      <span className="block text-xs font-mono text-slate-100 break-all">
                        {d.value}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleCopyDetail(d.key, d.value)}
                      title="Copier"
                      className="p-1.5 rounded-md text-slate-400 hover:text-cyan-300 hover:bg-slate-800 shrink-0 cursor-pointer"
                    >
                      {copiedKey === d.key ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                ))}
              </div>

              <button
                type="button"
                onClick={() => {
                  setTraceActive(true);
                  setTraceSource(activeNode.id);
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/35 cursor-pointer"
              >
                <Activity className="w-3.5 h-3.5" />
                <span>Tracer un flux depuis ce nœud</span>
              </button>
            </div>
          ) : activeLink ? (
            <div className="space-y-3">
              <div>
                <div className="text-xs text-emerald-400 font-mono">Liaison</div>
                <div className="text-base font-semibold text-slate-100 mt-0.5">
                  {activeLink.linkType}
                </div>
                <div className="text-xs text-slate-400 font-mono">{activeLink.label}</div>
              </div>
              <div className="divide-y divide-slate-800/80 border-t border-slate-800">
                {activeLink.details.map((d) => (
                  <div key={d.key} className="py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="block text-[11px] text-slate-400">{d.key}</span>
                      <span className="block text-xs font-mono text-slate-100 break-all">
                        {d.value}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleCopyDetail(d.key, d.value)}
                      title="Copier"
                      className="p-1.5 rounded-md text-slate-400 hover:text-cyan-300 hover:bg-slate-800 shrink-0 cursor-pointer"
                    >
                      {copiedKey === d.key ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-400 leading-relaxed space-y-3">
              <p>
                Cliquez ou survolez un équipement, un VLAN ou un câble pour inspecter ses IP et interfaces. Glissez un nœud pour personnaliser la disposition.
              </p>
              <div className="pt-2 border-t border-slate-800 space-y-2">
                <div className="text-[11px] font-semibold text-slate-300">Légende des liens</div>
                <div className="flex items-center gap-2">
                  <span className={`w-5 h-0.5 inline-block ${isPt ? "bg-sky-700" : "bg-cyan-500"}`} />
                  <span>Trunk 802.1Q</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`w-5 h-0.5 inline-block ${isPt ? "bg-slate-800" : "bg-slate-600"}`} />
                  <span>Câble droit Access / Serveur</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`w-5 h-0.5 inline-block ${isPt ? "bg-red-600" : "bg-sky-400"}`} />
                  <span>{isPt ? "Liaison WAN Série (éclair rouge)" : "Liaison WAN Routée"}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-5 h-0.5 border-t-2 border-dashed border-amber-500 inline-block" />
                  <span>Tunnel IPsec IKEv2</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      <LearningSection moduleId="topology" />
    </div>
  );
}

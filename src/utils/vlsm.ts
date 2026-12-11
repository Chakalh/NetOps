import { VlsmCalculatedSubnet, VlsmSubnetRequest, VlsmSummary } from "../types/netops";

export function ipToUint32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

export function uint32ToIp(value: number): string {
  const n = value >>> 0;
  return [
    (n >>> 24) & 255,
    (n >>> 16) & 255,
    (n >>> 8) & 255,
    n & 255,
  ].join(".");
}

export function prefixToMask(prefix: number): string {
  if (prefix <= 0) return "0.0.0.0";
  if (prefix >= 32) return "255.255.255.255";
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return uint32ToIp(mask);
}

export function prefixToWildcard(prefix: number): string {
  if (prefix <= 0) return "255.255.255.255";
  if (prefix >= 32) return "0.0.0.0";
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return uint32ToIp(~mask >>> 0);
}

export function parseCidr(cidr: string): {
  networkUint: number;
  prefix: number;
  networkAddress: string;
} | null {
  const trimmed = cidr.trim();
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) return null;
  const ipStr = trimmed.slice(0, slashIdx);
  const prefixStr = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (prefix < 8 || prefix > 30) return null;
  const ipUint = ipToUint32(ipStr);
  if (ipUint === null) return null;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const networkUint = (ipUint & mask) >>> 0;
  return {
    networkUint,
    prefix,
    networkAddress: uint32ToIp(networkUint),
  };
}

export function usableHostsForPrefix(prefix: number): number {
  const safe = Math.min(30, Math.max(8, Math.floor(prefix)));
  return Math.pow(2, 32 - safe) - 2;
}

export function requiredPrefixForHosts(requiredHosts: number): number {
  const safeHosts = Math.max(1, Math.floor(requiredHosts));
  for (let hostBits = 2; hostBits <= 24; hostBits++) {
    const usable = Math.pow(2, hostBits) - 2;
    if (usable >= safeHosts) {
      return 32 - hostBits;
    }
  }
  return 8;
}

export function parseIpv6(ip: string): bigint | null {
  const clean = ip.trim().toLowerCase();
  if (!clean || clean.includes("%") || clean.includes(".")) return null;
  const halves = clean.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const groups: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
      groups.push(parseInt(part, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;
  let full: number[];
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    full = left;
  } else {
    const right = parseSide(halves[1]);
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    full = [...left, ...Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of full) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

export function formatIpv6(addr: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((addr >> BigInt(i * 16)) & 0xffffn));
  }

  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    bestStart = -1;
    bestLen = 0;
  }

  const out: string[] = [];
  for (let i = 0; i < 8; i++) {
    if (i === bestStart) {
      out.push("");
      if (i === 0) out.push("");
      i += bestLen - 1;
      if (i === 7) out.push("");
    } else {
      out.push(groups[i].toString(16));
    }
  }
  return out.join(":");
}

export function parseIpv6Cidr(cidr: string): {
  networkBigInt: bigint;
  prefix: number;
  networkAddress: string;
} | null {
  const trimmed = cidr.trim();
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx === -1) return null;
  const ipStr = trimmed.slice(0, slashIdx);
  const prefixStr = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (prefix < 32 || prefix > 64) return null;
  const addr = parseIpv6(ipStr);
  if (addr === null) return null;
  const hostBits = BigInt(128 - prefix);
  const mask = ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n);
  const networkBigInt = addr & mask;
  return {
    networkBigInt,
    prefix,
    networkAddress: formatIpv6(networkBigInt),
  };
}

export interface VlsmIpv6Options {
  enabled: boolean;
  baseIpv6Cidr: string;
}

export function calculateVlsm(
  baseCidr: string,
  requests: VlsmSubnetRequest[],
  ipv6Options?: VlsmIpv6Options
): VlsmSummary {
  const ipv6Enabled = Boolean(ipv6Options?.enabled);
  const rawBaseIpv6 = (ipv6Options?.baseIpv6Cidr || "fd10:20::/48").trim();
  const parsedV6 = ipv6Enabled ? parseIpv6Cidr(rawBaseIpv6) : null;

  const parsed = parseCidr(baseCidr);
  if (!parsed) {
    return {
      validBase: false,
      baseError:
        "Notation CIDR invalide. Exemple attendu : 10.20.0.0/16 ou 192.168.0.0/16 (préfixe /8 à /30).",
      baseNetwork: baseCidr,
      basePrefix: 24,
      totalParentAddresses: 0,
      totalAllocatedAddresses: 0,
      remainingAddresses: 0,
      usedPct: 0,
      hasOverflow: false,
      subnets: [],
      ipv6Enabled,
      baseIpv6Cidr: rawBaseIpv6,
      validBaseIpv6: ipv6Enabled ? Boolean(parsedV6) : undefined,
      baseIpv6Error:
        ipv6Enabled && !parsedV6
          ? "Préfixe IPv6 parent invalide. Exemple : fd10:20::/48 ou 2001:db8:20::/48 (préfixe /32 à /64)."
          : undefined,
    };
  }

  const totalParentAddresses = Math.pow(2, 32 - parsed.prefix);
  const parentEndUint = parsed.networkUint + totalParentAddresses - 1;

  // Resolve effective prefix first and sort descending by allocated block size (smallest prefix first)
  const resolved = requests.map((req) => {
    const reqHosts = Math.max(1, Number(req.requiredHosts) || 1);
    const hasCustomPrefix =
      typeof req.customPrefix === "number" &&
      Number.isInteger(req.customPrefix) &&
      req.customPrefix >= 8 &&
      req.customPrefix <= 30;
    const effectivePrefix = hasCustomPrefix
      ? req.customPrefix!
      : requiredPrefixForHosts(reqHosts);
    return { req, reqHosts, hasCustomPrefix, effectivePrefix };
  });

  const sorted = [...resolved].sort((a, b) => {
    if (a.effectivePrefix !== b.effectivePrefix) {
      return a.effectivePrefix - b.effectivePrefix;
    }
    if (b.reqHosts !== a.reqHosts) {
      return b.reqHosts - a.reqHosts;
    }
    return a.req.vlanId - b.req.vlanId;
  });

  let cursorUint = parsed.networkUint;
  let totalAllocated = 0;
  let hasOverflow = false;
  let hasIpv6Overflow = false;
  const maxIpv6Subnets = parsedV6 ? 1n << BigInt(64 - parsedV6.prefix) : 0n;
  const usedIpv6Slots = new Set<bigint>();
  let nextSeqIpv6Slot = 0n;
  const subnets: VlsmCalculatedSubnet[] = [];

  for (const item of sorted) {
    const { req, reqHosts, hasCustomPrefix, effectivePrefix } = item;
    const prefix = effectivePrefix;
    const blockSize = Math.pow(2, 32 - prefix);
    const usableHosts = blockSize - 2;

    // Align cursor to block boundary (VLSM power-of-2 alignment)
    const remainder = cursorUint % blockSize;
    if (remainder !== 0) {
      cursorUint += blockSize - remainder;
    }

    const startUint = cursorUint;
    const endUint = startUint + blockSize - 1;
    const overflow =
      blockSize > totalParentAddresses ||
      startUint < parsed.networkUint ||
      endUint > parentEndUint;
    if (overflow) {
      hasOverflow = true;
    } else {
      totalAllocated += blockSize;
    }

    const firstUsableIp = uint32ToIp(startUint + 1);
    const lastUsableIp = uint32ToIp(endUint - 1);
    const gatewayIp = req.gatewayPosition === "last" ? lastUsableIp : firstUsableIp;
    const insufficientMask = reqHosts > usableHosts;

    let ipv6Cidr: string | undefined;
    let ipv6Gateway: string | undefined;
    let ipv6Overflow = false;

    if (ipv6Enabled && parsedV6) {
      let slot: bigint;
      const vlanCandidate = BigInt(Math.max(0, req.vlanId));
      if (parsedV6.prefix <= 52 && vlanCandidate < maxIpv6Subnets && !usedIpv6Slots.has(vlanCandidate)) {
        slot = vlanCandidate;
      } else {
        while (usedIpv6Slots.has(nextSeqIpv6Slot)) {
          nextSeqIpv6Slot++;
        }
        slot = nextSeqIpv6Slot;
        nextSeqIpv6Slot++;
      }
      usedIpv6Slots.add(slot);

      if (slot >= maxIpv6Subnets) {
        ipv6Overflow = true;
        hasIpv6Overflow = true;
      }
      const net6 = parsedV6.networkBigInt + (slot << 64n);
      const gw6 = req.gatewayPosition === "last" ? net6 + 0xfffen : net6 + 1n;
      ipv6Cidr = `${formatIpv6(net6)}/64`;
      ipv6Gateway = formatIpv6(gw6);
    }

    subnets.push({
      id: req.id,
      name: req.name || `VLAN ${req.vlanId}`,
      vlanId: req.vlanId,
      requiredHosts: reqHosts,
      prefix,
      subnetMask: prefixToMask(prefix),
      networkAddress: uint32ToIp(startUint),
      firstUsableIp,
      lastUsableIp,
      broadcastAddress: uint32ToIp(endUint),
      gatewayIp,
      usableHosts,
      allocatedSize: blockSize,
      utilizationPct: Math.min(100, Math.round((reqHosts / usableHosts) * 1000) / 10),
      startUint,
      endUint,
      overflow,
      isCustomMask: hasCustomPrefix,
      insufficientMask,
      ipv6Cidr,
      ipv6Gateway,
      ipv6Overflow,
    });

    cursorUint = endUint + 1;
  }

  const remainingAddresses = Math.max(0, totalParentAddresses - totalAllocated);
  const usedPct = Math.min(
    100,
    Math.round((totalAllocated / totalParentAddresses) * 1000) / 10
  );

  return {
    validBase: true,
    baseNetwork: parsed.networkAddress,
    basePrefix: parsed.prefix,
    totalParentAddresses,
    totalAllocatedAddresses: totalAllocated,
    remainingAddresses,
    usedPct,
    hasOverflow,
    subnets,
    ipv6Enabled,
    baseIpv6Cidr: parsedV6 ? `${parsedV6.networkAddress}/${parsedV6.prefix}` : rawBaseIpv6,
    validBaseIpv6: ipv6Enabled ? Boolean(parsedV6) : undefined,
    baseIpv6Error:
      ipv6Enabled && !parsedV6
        ? "Préfixe IPv6 parent invalide. Exemple : fd10:20::/48 ou 2001:db8:20::/48 (préfixe /32 à /64)."
        : undefined,
    hasIpv6Overflow,
  };
}

function sanitizeCsvCell(val: string | number): string {
  const str = String(val ?? "").replace(/[\r\n\0]+/g, " ");
  const trimmed = str.trimStart();
  const safe = trimmed !== "-" && /^[=+\-@\t]/.test(trimmed) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function exportVlsmToCsv(summary: VlsmSummary): string {
  const headers = [
    "VLAN ID",
    "Service",
    "Hôtes Requis",
    "Hôtes Utilisables",
    "Utilisation (%)",
    "Réseau",
    "CIDR",
    "Masque Décimal",
    "Passerelle",
    "Première IP",
    "Dernière IP",
    "Broadcast",
    ...(summary.ipv6Enabled ? ["Préfixe IPv6 (/64)", "Passerelle IPv6"] : []),
    "Statut",
  ];

  const rows = summary.subnets.map((s) => [
    s.vlanId,
    sanitizeCsvCell(s.name),
    s.requiredHosts,
    s.usableHosts,
    `${s.utilizationPct}%`,
    s.networkAddress,
    `/${s.prefix}`,
    s.subnetMask,
    s.gatewayIp,
    s.firstUsableIp,
    s.lastUsableIp,
    s.broadcastAddress,
    ...(summary.ipv6Enabled
      ? [sanitizeCsvCell(s.ipv6Cidr || "-"), sanitizeCsvCell(s.ipv6Gateway || "-")]
      : []),
    s.overflow || s.ipv6Overflow ? "Dépassement bloc parent" : "OK",
  ]);

  return [headers.join(";"), ...rows.map((r) => r.join(";"))].join("\n");
}

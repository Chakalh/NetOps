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

export function calculateVlsm(
  baseCidr: string,
  requests: VlsmSubnetRequest[]
): VlsmSummary {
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
    };
  }

  const totalParentAddresses = Math.pow(2, 32 - parsed.prefix);
  const parentEndUint = parsed.networkUint + totalParentAddresses - 1;

  // Sort descending by requiredHosts, deterministic tie-breaker by vlanId
  const sorted = [...requests].sort((a, b) => {
    if (b.requiredHosts !== a.requiredHosts) {
      return b.requiredHosts - a.requiredHosts;
    }
    return a.vlanId - b.vlanId;
  });

  let cursorUint = parsed.networkUint;
  let totalAllocated = 0;
  let hasOverflow = false;
  const subnets: VlsmCalculatedSubnet[] = [];

  for (const req of sorted) {
    const reqHosts = Math.max(1, Number(req.requiredHosts) || 1);
    const prefix = requiredPrefixForHosts(reqHosts);
    const blockSize = Math.pow(2, 32 - prefix);
    const usableHosts = blockSize - 2;

    // Align cursor to block boundary (VLSM power-of-2 alignment)
    const remainder = cursorUint % blockSize;
    if (remainder !== 0) {
      cursorUint += blockSize - remainder;
    }

    const startUint = cursorUint;
    const endUint = startUint + blockSize - 1;
    const overflow = endUint > parentEndUint;
    if (overflow) {
      hasOverflow = true;
    } else {
      totalAllocated += blockSize;
    }

    const firstUsableIp = uint32ToIp(startUint + 1);
    const lastUsableIp = uint32ToIp(endUint - 1);
    const gatewayIp = req.gatewayPosition === "last" ? lastUsableIp : firstUsableIp;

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
  };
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
    "Statut",
  ];

  const rows = summary.subnets.map((s) => [
    s.vlanId,
    `"${s.name.replace(/"/g, '""')}"`,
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
    s.overflow ? "Dépassement bloc parent" : "OK",
  ]);

  return [headers.join(";"), ...rows.map((r) => r.join(";"))].join("\n");
}

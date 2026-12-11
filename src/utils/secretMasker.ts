export interface MaskResult {
  maskedText: string;
  maskedCount: number;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  // 10.0.0.0/8
  if (parts[0] === 10) return true;
  // 172.16.0.0/12
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  // 192.168.0.0/16
  if (parts[0] === 192 && parts[1] === 168) return true;
  // 127.0.0.0/8 loopback
  if (parts[0] === 127) return true;
  // Subnet masks (255.x.x.x or 0.x.x.x wildcard)
  if (parts[0] === 255 || parts[0] === 0) return true;
  return false;
}

export function maskSensitiveData(
  input: string,
  maskPublicIps = true
): MaskResult {
  let maskedCount = 0;
  let text = input;

  const patterns: Array<{ regex: RegExp; replacer: (...args: string[]) => string }> = [
    // Cisco enable secret/password or username secret/password
    {
      regex: /(enable\s+(?:secret|password)(?:\s+\d+)?\s+)(\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<SECRET_MASQUE>`;
      },
    },
    {
      regex: /(username\s+\S+(?:\s+privilege\s+\d+)?\s+(?:secret|password)(?:\s+\d+)?\s+)(\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<MOT_DE_PASSE_MASQUE>`;
      },
    },
    {
      regex: /(^\s*password(?:\s+\d+)?\s+)(\S+)/gim,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<MOT_DE_PASSE_MASQUE>`;
      },
    },
    // SNMP community
    {
      regex: /(snmp-server\s+community\s+)(\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<COMMUNAUTE_SNMP_MASQUEE>`;
      },
    },
    // Crypto / IPsec PSK / FortiGate psksecret / ENC
    {
      regex: /(crypto\s+isakmp\s+key\s+)(\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<PSK_MASQUEE>`;
      },
    },
    {
      regex: /(set\s+(?:psksecret|password|passwd|auth-passwd)\s+)(?:ENC\s+)?("[^"]*"|\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}"<SECRET_FORTIGATE_MASQUE>"`;
      },
    },
    // PEM Private Keys
    {
      regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      replacer: () => {
        maskedCount++;
        return "<CLE_PRIVEE_PEM_MASQUEE>";
      },
    },
    // HTTP Bearer / Authorization headers
    {
      regex: /(Authorization\s*:\s*Bearer\s+)(?!<)([^\s"']+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}<JETON_BEARER_MASQUE>`;
      },
    },
    // PowerShell / Bash passwords / tokens / generic secrets
    {
      regex: /((?:SafeModeAdministratorPassword|AccountPassword|ConvertTo-SecureString|PSK|API_KEY|CLIENT_SECRET|AUTH_SECRET|SECRET_KEY|PASSWORD|PASSWD|TOKEN)\s*(?:=|:|\s)\s*)(?!<)(["'][^"']+["']|\S+)/gi,
      replacer: (_m, prefix) => {
        maskedCount++;
        return `${prefix}"<SECRET_MASQUE>"`;
      },
    },
  ];

  for (const { regex, replacer } of patterns) {
    text = text.replace(regex, replacer);
  }

  if (maskPublicIps) {
    let pubIdx = 1;
    const ipMap = new Map<string, string>();
    text = text.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g, (match) => {
      if (isPrivateIpv4(match)) {
        return match;
      }
      if (!ipMap.has(match)) {
        ipMap.set(match, `<IP_PUBLIQUE_${pubIdx++}>`);
        maskedCount++;
      }
      return ipMap.get(match) || match;
    });
  }

  return {
    maskedText: text,
    maskedCount,
  };
}

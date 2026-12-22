import { connection } from '@kit.NetworkKit';

export interface SdwanPeerConfig {
  Address?: string;
  Routes?: string[];
}

export interface SdwanConfigJson {
  Address?: string;
  LocalRoutes?: string[];
  Peers?: SdwanPeerConfig[];
  DNS?: string | string[];
  IgnoreDNS?: boolean;
}

export interface RouteEntry {
  address: string;
  prefixLength: number;
}

export class SdwanPlan {
  readonly address: string;
  readonly dns: string;
  readonly dnsRouted: boolean;
  readonly exportingSubnet: boolean;
  readonly routes: string[] = [];

  constructor(config: SdwanConfigJson) {
    if (!config.Address) {
      throw new Error('IPv4 地址无效');
    }
    this.address = SdwanPlan.ipv4(config.Address);
    const selfIp = SdwanPlan.ipv4Bits(this.address);

    const localIps: number[] = [];
    const localLanPrefixes = SdwanPlan.localPhysicalPrefixes(localIps);

    const localRoutes: string[] = [];
    if (Array.isArray(config.LocalRoutes)) {
      for (const r of config.LocalRoutes) {
        localRoutes.push(SdwanPlan.normalizeCidr(SdwanPlan.prefixOrIp(r)));
      }
    }
    this.exportingSubnet = localRoutes.length > 0;

    const skippedRoutes: string[] = [];
    const seenRoutes = new Set<string>();
    const peers = config.Peers;
    if (!Array.isArray(peers) || peers.length === 0 || peers.length > 64) {
      throw new Error('对端节点数量无效');
    }

    for (const peer of peers) {
      if (!peer.Address) {
        throw new Error('IPv4 地址无效');
      }
      const hostRoute = `${SdwanPlan.ipv4(peer.Address)}/32`;
      if (!seenRoutes.has(hostRoute)) {
        seenRoutes.add(hostRoute);
        this.routes.push(hostRoute);
      }
      if (Array.isArray(peer.Routes)) {
        for (const net of peer.Routes) {
          const cidr = SdwanPlan.normalizeCidr(SdwanPlan.prefixOrIp(net));
          if (localLanPrefixes.includes(cidr) || SdwanPlan.isLocalHostRoute(cidr, localIps)) {
            skippedRoutes.push(cidr);
            continue;
          }
          if (!seenRoutes.has(cidr)) {
            seenRoutes.add(cidr);
            this.routes.push(cidr);
          }
        }
      }
    }
    if (this.routes.length > 255) {
      throw new Error('路由数量过多');
    }

    let parsedDns = '';
    let routed = false;
    if (config.IgnoreDNS !== true && config.DNS !== undefined && config.DNS !== null) {
      let rawDns = '';
      if (typeof config.DNS === 'string') {
        rawDns = config.DNS.trim();
      } else if (Array.isArray(config.DNS)) {
        if (config.DNS.length > 1) {
          throw new Error('组网 DNS 仅支持单个 IPv4');
        }
        if (config.DNS.length === 1) {
          rawDns = config.DNS[0].trim();
        }
      } else {
        throw new Error('组网 DNS 格式无效');
      }
      if (rawDns.length > 0) {
        const checked = SdwanPlan.ipv4(rawDns);
        const dnsIp = SdwanPlan.ipv4Bits(checked);
        const ownedLocally = (dnsIp === selfIp) || localIps.includes(dnsIp) ||
          SdwanPlan.bestBits(localRoutes, dnsIp) >= 0;
        const routeBits = SdwanPlan.bestBits(this.routes, dnsIp);
        const skippedBits = SdwanPlan.bestBits(skippedRoutes, dnsIp);
        if (!ownedLocally && (skippedBits < 0 || routeBits > skippedBits)) {
          parsedDns = checked;
          routed = routeBits >= 0;
        }
      }
    }
    this.dns = parsedDns;
    this.dnsRouted = routed;
  }

  getRouteEntries(): RouteEntry[] {
    const out: RouteEntry[] = [];
    for (const cidr of this.routes) {
      const slash = cidr.indexOf('/');
      const bits = Number(cidr.substring(slash + 1));
      const masked = SdwanPlan.bitsToIpv4((SdwanPlan.ipv4Bits(cidr.substring(0, slash)) & SdwanPlan.prefixMask(bits)) >>> 0);
      out.push({
        address: masked,
        prefixLength: bits
      });
    }
    return out;
  }

  static ipv4(text: string): string {
    if (!/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(text)) {
      throw new Error('IPv4 地址无效');
    }
    const parts = text.split('.');
    for (const word of parts) {
      if (Number(word) > 255) {
        throw new Error('IPv4 地址无效');
      }
    }
    return text;
  }

  static isValidIpv4(text: string): boolean {
    try {
      SdwanPlan.ipv4(text);
      return true;
    } catch (_) {
      return false;
    }
  }

  static prefix(text: string): string {
    const slash = text.indexOf('/');
    if (slash < 1 || !/^([1-9]|[12][0-9]|3[0-2])$/.test(text.substring(slash + 1))) {
      throw new Error('IPv4 子网前缀无效');
    }
    SdwanPlan.ipv4(text.substring(0, slash));
    return text;
  }

  static prefixOrIp(text: string): string {
    return text.indexOf('/') < 0 ? `${SdwanPlan.ipv4(text)}/32` : SdwanPlan.prefix(text);
  }

  static normalizeCidr(cidr: string): string {
    const slash = cidr.indexOf('/');
    const bits = Number(cidr.substring(slash + 1));
    const net = (SdwanPlan.ipv4Bits(cidr.substring(0, slash)) & SdwanPlan.prefixMask(bits)) >>> 0;
    return `${SdwanPlan.bitsToIpv4(net)}/${bits}`;
  }

  static ipv4Bits(text: string): number {
    const parts = SdwanPlan.ipv4(text).split('.');
    return (((Number(parts[0]) << 24) >>> 0) |
      ((Number(parts[1]) << 16) >>> 0) |
      ((Number(parts[2]) << 8) >>> 0) |
      (Number(parts[3]) >>> 0)) >>> 0;
  }

  static bitsToIpv4(bits: number): string {
    return `${(bits >>> 24) & 255}.${(bits >>> 16) & 255}.${(bits >>> 8) & 255}.${bits & 255}`;
  }

  static prefixMask(bits: number): number {
    return bits <= 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  }

  static prefixCovers(cidr: string, ip: number): boolean {
    const slash = cidr.indexOf('/');
    const net = SdwanPlan.ipv4Bits(cidr.substring(0, slash));
    const bits = Number(cidr.substring(slash + 1));
    const mask = SdwanPlan.prefixMask(bits);
    return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
  }

  private static isLocalHostRoute(cidr: string, localIps: number[]): boolean {
    if (!cidr.endsWith('/32')) {
      return false;
    }
    const ip = SdwanPlan.ipv4Bits(cidr.substring(0, cidr.length - 3));
    return localIps.includes(ip);
  }

  private static localPhysicalPrefixes(localIpsOut: number[]): string[] {
    const prefixes: string[] = [];
    try {
      const nets = connection.getAllNetsSync();
      for (const net of nets) {
        const props = connection.getConnectionPropertiesSync(net);
        const ifName = (props.interfaceName ?? '').toLowerCase();
        if (ifName === 'lo' || ifName.startsWith('tun') || ifName.startsWith('vpn') ||
          ifName.startsWith('ppp') || ifName === 'fastp2p0') {
          continue;
        }
        const linkAddresses = props.linkAddresses ?? [];
        for (const la of linkAddresses) {
          const host = la.address?.address ?? '';
          if (!SdwanPlan.isValidIpv4(host) || host.startsWith('127.')) {
            continue;
          }
          const ip = SdwanPlan.ipv4Bits(host);
          if (!localIpsOut.includes(ip)) {
            localIpsOut.push(ip);
          }
          const plen = la.prefixLength;
          if (plen >= 1 && plen <= 32) {
            const netBits = (ip & SdwanPlan.prefixMask(plen)) >>> 0;
            const cidr = `${SdwanPlan.bitsToIpv4(netBits)}/${plen}`;
            if (!prefixes.includes(cidr)) {
              prefixes.push(cidr);
            }
          }
        }
      }
    } catch (_) {
    }
    return prefixes;
  }

  private static bestBits(prefixes: string[], ip: number): number {
    let best = -1;
    for (const cidr of prefixes) {
      if (SdwanPlan.prefixCovers(cidr, ip)) {
        const bits = Number(cidr.substring(cidr.indexOf('/') + 1));
        if (bits > best) {
          best = bits;
        }
      }
    }
    return best;
  }
}

import common from '@ohos.app.ability.common';
import { deviceInfo } from '@kit.BasicServicesKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import native from 'libentry.so';
import { SecretStore } from './SecretStore';

const SYSTEM_CA_PATHS: string[] = [
  '/etc/ssl/certs/cacert.pem',
  '/etc/ssl/certs/ca-certificates.crt'
];

interface BootstrapGateway {
  host?: string;
  port?: number;
  ca?: string;
}

export interface NetworkConfigJson {
  AutoNode: boolean;
  DeviceID: string;
  NodeHint?: string;
  ServerHost: string;
  ServerPort: number;
  Token: number;
  PublicIPPort?: number;
}

export interface EnrollmentConfigJson {
  product: string;
  network: NetworkConfigJson;
  CACertBuiltin?: string;
  apps?: Object;
  socks5?: Object;
  sdwan?: Object;
}

export class Bootstrap {
  readonly config: string;
  readonly token: string;
  readonly ca: string;
  readonly fingerprint: string;

  private constructor(config: string, token: string, ca: string, fingerprint: string) {
    this.config = config;
    this.token = token;
    this.ca = ca;
    this.fingerprint = fingerprint;
  }

  static isValidToken(value: string): boolean {
    return /^[1-9][0-9]{15}$/.test(value);
  }

  static async digest(value: string): Promise<string> {
    const md = cryptoFramework.createMd('SHA256');
    const encoder = new util.TextEncoder();
    const bytes = encoder.encodeInto(value);
    await md.update({ data: bytes });
    const out = await md.digest();
    let hex = '';
    for (let i = 0; i < out.data.length; i++) {
      hex += out.data[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  static sanitizeNodeHint(raw: string): string {
    let out = '';
    let prevDash = false;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw.charAt(i);
      const isAlnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch === '_';
      if (isAlnum) {
        out += ch;
        prevDash = false;
      } else if ((ch === '-' || ch === ' ' || ch === '.') && !prevDash && out.length > 0) {
        out += '-';
        prevDash = true;
      }
    }
    while (out.endsWith('-')) {
      out = out.substring(0, out.length - 1);
    }
    return out;
  }

  static resolveDeviceNodeHint(deviceId: string): string {
    const candidates: string[] = [];
    try {
      const localName = native.getLocalDeviceName().trim();
      if (localName.length > 0) {
        candidates.push(localName);
      }
    } catch (_) {
    }
    if (deviceInfo.marketName && deviceInfo.marketName.trim().length > 0) {
      candidates.push(deviceInfo.marketName.trim());
    }
    if (deviceInfo.productModel && deviceInfo.productModel.trim().length > 0) {
      candidates.push(deviceInfo.productModel.trim());
    }
    candidates.push('HarmonyOS-device');

    let chosen = '';
    for (const raw of candidates) {
      const lower = raw.toLowerCase();
      if (lower === 'default' || lower === 'localhost') {
        continue;
      }
      const clean = Bootstrap.sanitizeNodeHint(raw);
      const cleanLower = clean.toLowerCase();
      if (clean.length >= 3 && cleanLower !== 'default' && cleanLower !== 'localhost') {
        chosen = clean;
        break;
      }
    }
    if (chosen.length === 0) {
      chosen = 'HarmonyOS-device';
    }
    if (chosen.length > 31) {
      chosen = chosen.substring(0, 31);
      while (chosen.endsWith('-')) {
        chosen = chosen.substring(0, chosen.length - 1);
      }
    }
    if (chosen.length < 8) {
      const suffix = deviceId.length > 0 ? deviceId : '00000000';
      chosen = `${chosen}-${suffix}`.substring(0, Math.min(31, Math.max(8, chosen.length + 5)));
    }
    return chosen;
  }

  static resolveSystemCa(customCa: string): string {
    if (customCa.length > 0) {
      return customCa;
    }
    for (const candidate of SYSTEM_CA_PATHS) {
      try {
        if (fileIo.accessSync(candidate)) {
          return candidate;
        }
      } catch (_) {
      }
    }
    return '';
  }

  static async decode(context: common.Context, encoded: string, migrate: boolean = false): Promise<Bootstrap> {
    if (!Bootstrap.isValidToken(encoded)) {
      throw new Error('安装 Token 无效');
    }
    const rawBootstrap = native.bootstrap();
    if (rawBootstrap.length === 0) {
      const err = native.lastLoadError();
      throw new Error(err.length > 0 ? err : '无法加载内置网关配置');
    }
    const payload = JSON.parse(rawBootstrap) as BootstrapGateway;
    const host = typeof payload.host === 'string' ? payload.host : '';
    const port = typeof payload.port === 'number' ? Math.floor(payload.port) : 0;
    const pem = typeof payload.ca === 'string' ? payload.ca : '';

    if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}$/.test(host) ||
      port < 1 || port > 65535 ||
      pem.length > 16384 || pem.includes('PRIVATE KEY')) {
      throw new Error('安装 Token 无效');
    }

    const fingerprint = await Bootstrap.digest(`${host}\n${port}\n${pem}`);
    const saved = await SecretStore.readAll(context);
    if (((saved.gatewayIdentity.length > 0 && saved.gatewayIdentity !== fingerprint) ||
      (saved.token.length > 0 && saved.token !== encoded)) && !migrate) {
      throw new Error('已配置其他接入凭据，请先在系统设置中清除本应用数据');
    }

    const identity = SecretStore.getDeviceId(context);
    const ca = pem.length === 0 ? Bootstrap.resolveSystemCa('') : '';

    let previousPort: number | undefined = undefined;
    if (saved.gatewayIdentity.length > 0 && saved.config.length > 2) {
      try {
        const prevRoot = JSON.parse(saved.config) as Partial<EnrollmentConfigJson>;
        if (prevRoot.network !== undefined && typeof prevRoot.network.PublicIPPort === 'number') {
          previousPort = prevRoot.network.PublicIPPort;
        }
      } catch (_) {
      }
    }

    const network: NetworkConfigJson = {
      AutoNode: true,
      DeviceID: identity,
      NodeHint: Bootstrap.resolveDeviceNodeHint(identity),
      ServerHost: host,
      ServerPort: port,
      Token: 0
    };
    if (previousPort !== undefined && previousPort > 0) {
      network.PublicIPPort = previousPort;
    }

    const root: EnrollmentConfigJson = {
      product: 'fastp2p',
      network
    };
    if (pem.length > 0) {
      root.CACertBuiltin = await Bootstrap.digest(pem);
    }

    return new Bootstrap(JSON.stringify(root), encoded, ca, fingerprint);
  }

  async commit(context: common.Context, verifiedConfig: string): Promise<void> {
    await SecretStore.saveEnrollment(context, this.token, verifiedConfig, this.ca, this.fingerprint);
    SecretStore.setEnabled(context, true);
  }
}

import common from '@ohos.app.ability.common';
import { fileIo } from '@kit.CoreFileKit';
import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { huks } from '@kit.UniversalKeystoreKit';
import { util } from '@kit.ArkTS';

const KEY_ALIAS = 'fastp2p-client-token-v1';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const CONFIG_DIR = 'fastp2p';
const CONFIG_FILE = 'config.conf';
const PENDING_LAUNCH_FILE = 'pending_launch.conf';
const PREFS_FILE = 'fp_prefs.json';

export interface PendingLaunch {
  token: string;
  migrate: boolean;
  userInitiated: boolean;
  requestId: number;
}

export interface SecretPayload {
  token: string;
  config: string;
  ca: string;
  gatewayIdentity: string;
  managed: string;
  sdwan: string;
}

interface LocalPrefs {
  deviceID: string;
  enabled: boolean;
}

export class SecretStore {
  private static encoder: util.TextEncoder = new util.TextEncoder();
  private static decoder: util.TextDecoder = new util.TextDecoder();
  private static ioQueue: Promise<void> = Promise.resolve();

  private static runSerialized<T>(task: () => Promise<T>): Promise<T> {
    const next = SecretStore.ioQueue.then(task, task);
    SecretStore.ioQueue = next.then((): void => {}, (): void => {});
    return next;
  }

  private static configPath(filesDir: string): string {
    return `${filesDir}/${CONFIG_DIR}/${CONFIG_FILE}`;
  }

  private static pendingLaunchPath(filesDir: string): string {
    return `${filesDir}/${CONFIG_DIR}/${PENDING_LAUNCH_FILE}`;
  }

  private static prefsPath(filesDir: string): string {
    return `${filesDir}/${PREFS_FILE}`;
  }

  static enrolled(context: common.Context): boolean {
    try {
      return fileIo.accessSync(SecretStore.configPath(context.filesDir));
    } catch (_) {
      return false;
    }
  }

  static getDeviceId(context: common.Context): string {
    const prefs = SecretStore.readPrefs(context.filesDir);
    if (prefs.deviceID.length === 32) {
      return prefs.deviceID;
    }
    const id = util.generateRandomUUID(true).replace(/-/g, '').toLowerCase();
    prefs.deviceID = id;
    SecretStore.writePrefs(context.filesDir, prefs);
    return id;
  }

  static isEnabled(context: common.Context): boolean {
    return SecretStore.readPrefs(context.filesDir).enabled;
  }

  static setEnabled(context: common.Context, enabled: boolean): void {
    const prefs = SecretStore.readPrefs(context.filesDir);
    prefs.enabled = enabled;
    SecretStore.writePrefs(context.filesDir, prefs);
  }

  private static readPrefs(filesDir: string): LocalPrefs {
    try {
      const p = SecretStore.prefsPath(filesDir);
      if (!fileIo.accessSync(p)) {
        return { deviceID: '', enabled: false };
      }
      const parsed = JSON.parse(fileIo.readTextSync(p)) as Partial<LocalPrefs>;
      return {
        deviceID: typeof parsed.deviceID === 'string' ? parsed.deviceID : '',
        enabled: parsed.enabled === true
      };
    } catch (_) {
      return { deviceID: '', enabled: false };
    }
  }

  private static writePrefs(filesDir: string, prefs: LocalPrefs): void {
    const p = SecretStore.prefsPath(filesDir);
    const tmp = `${p}.tmp`;
    const file = fileIo.openSync(tmp,
      fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
    try {
      fileIo.writeSync(file.fd, JSON.stringify(prefs));
    } finally {
      fileIo.closeSync(file.fd);
    }
    fileIo.renameSync(tmp, p);
  }

  private static async ensureKey(): Promise<void> {
    const checkOpts: huks.HuksOptions = { properties: [] };
    try {
      const exists = await huks.isKeyItemExist(KEY_ALIAS, checkOpts);
      if (exists) {
        return;
      }
    } catch (_) {
    }
    const genProperties: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      {
        tag: huks.HuksTag.HUKS_TAG_PURPOSE,
        value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT | huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT
      },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE }
    ];
    await huks.generateKeyItem(KEY_ALIAS, { properties: genProperties });
  }

  private static async randomBytes(length: number): Promise<Uint8Array> {
    const rand = cryptoFramework.createRandom();
    const blob = await rand.generateRandom(length);
    return blob.data;
  }

  private static async encryptBytes(plaintext: Uint8Array): Promise<Uint8Array> {
    await SecretStore.ensureKey();
    const iv = await SecretStore.randomBytes(IV_BYTES);
    const props: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      { tag: huks.HuksTag.HUKS_TAG_NONCE, value: iv }
    ];
    const initRes = await huks.initSession(KEY_ALIAS, { properties: props });
    const handle = initRes.handle;
    let finishRes: huks.HuksReturnResult;
    try {
      finishRes = await huks.finishSession(handle, {
        properties: props,
        inData: plaintext
      });
    } catch (error) {
      try {
        await huks.abortSession(handle, { properties: props });
      } catch (_) {
      }
      throw new Error(`HUKS encrypt failed: ${String(error)}`);
    }
    const cipher = finishRes.outData ?? new Uint8Array(0);
    const out = new Uint8Array(1 + IV_BYTES + cipher.length);
    out[0] = 1;
    out.set(iv, 1);
    out.set(cipher, 1 + IV_BYTES);
    return out;
  }

  private static async decryptBytes(encrypted: Uint8Array): Promise<Uint8Array> {
    if (encrypted.length < 1 + IV_BYTES + TAG_BYTES || encrypted[0] !== 1) {
      throw new Error('配置文件格式无效');
    }
    await SecretStore.ensureKey();
    const iv = encrypted.slice(1, 1 + IV_BYTES);
    const body = encrypted.slice(1 + IV_BYTES);
    const cipherLen = body.length - TAG_BYTES;
    const cipherText = body.slice(0, cipherLen);
    const aeadTag = body.slice(cipherLen);

    const props: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      { tag: huks.HuksTag.HUKS_TAG_NONCE, value: iv },
      { tag: huks.HuksTag.HUKS_TAG_AE_TAG, value: aeadTag }
    ];
    const initRes = await huks.initSession(KEY_ALIAS, { properties: props });
    const handle = initRes.handle;
    let finishRes: huks.HuksReturnResult;
    try {
      finishRes = await huks.finishSession(handle, {
        properties: props,
        inData: cipherText
      });
    } catch (error) {
      try {
        await huks.abortSession(handle, { properties: props });
      } catch (_) {
      }
      throw new Error(`HUKS decrypt failed: ${String(error)}`);
    }
    return finishRes.outData ?? new Uint8Array(0);
  }

  private static emptyPayload(): SecretPayload {
    return {
      token: '',
      config: '{}',
      ca: '',
      gatewayIdentity: '',
      managed: '{}',
      sdwan: '{}'
    };
  }

  private static async readAllUnsafe(context: common.Context): Promise<SecretPayload> {
    const path = SecretStore.configPath(context.filesDir);
    if (!fileIo.accessSync(path)) {
      return SecretStore.emptyPayload();
    }
    const stat = fileIo.statSync(path);
    const buf = new ArrayBuffer(stat.size);
    const file = fileIo.openSync(path, fileIo.OpenMode.READ_ONLY);
    try {
      fileIo.readSync(file.fd, buf);
    } finally {
      fileIo.closeSync(file.fd);
    }
    const plain = await SecretStore.decryptBytes(new Uint8Array(buf));
    const text = SecretStore.decoder.decodeToString(plain);
    plain.fill(0);
    const parsed = JSON.parse(text) as Partial<SecretPayload>;
    return {
      token: typeof parsed.token === 'string' ? parsed.token : '',
      config: typeof parsed.config === 'string' ? parsed.config : '{}',
      ca: typeof parsed.ca === 'string' ? parsed.ca : '',
      gatewayIdentity: typeof parsed.gatewayIdentity === 'string' ? parsed.gatewayIdentity : '',
      managed: typeof parsed.managed === 'string' ? parsed.managed : '{}',
      sdwan: typeof parsed.sdwan === 'string' ? parsed.sdwan : '{}'
    };
  }

  private static async writeAllUnsafe(context: common.Context, payload: SecretPayload): Promise<void> {
    const dir = `${context.filesDir}/${CONFIG_DIR}`;
    if (!fileIo.accessSync(dir)) {
      fileIo.mkdirSync(dir);
    }
    const plain = SecretStore.encoder.encodeInto(JSON.stringify(payload));
    let encrypted: Uint8Array;
    try {
      encrypted = await SecretStore.encryptBytes(plain);
    } finally {
      plain.fill(0);
    }
    const path = SecretStore.configPath(context.filesDir);
    const tmp = `${path}.tmp`;
    const file = fileIo.openSync(tmp,
      fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
    try {
      fileIo.writeSync(file.fd, encrypted.buffer);
    } finally {
      fileIo.closeSync(file.fd);
    }
    fileIo.renameSync(tmp, path);
  }

  static readAll(context: common.Context): Promise<SecretPayload> {
    return SecretStore.runSerialized<SecretPayload>((): Promise<SecretPayload> =>
      SecretStore.readAllUnsafe(context));
  }

  static writeAll(context: common.Context, payload: SecretPayload): Promise<void> {
    return SecretStore.runSerialized<void>((): Promise<void> =>
      SecretStore.writeAllUnsafe(context, payload));
  }

  static saveEnrollment(
    context: common.Context,
    token: string,
    config: string,
    ca: string,
    identity: string
  ): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const current = await SecretStore.readAllUnsafe(context);
      current.token = token;
      current.config = config;
      current.ca = ca;
      current.gatewayIdentity = identity;
      await SecretStore.writeAllUnsafe(context, current);
    });
  }

  static saveConfig(context: common.Context, config: string): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const current = await SecretStore.readAllUnsafe(context);
      current.config = config;
      await SecretStore.writeAllUnsafe(context, current);
    });
  }

  static saveManaged(context: common.Context, managed: string): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const current = await SecretStore.readAllUnsafe(context);
      current.managed = managed;
      await SecretStore.writeAllUnsafe(context, current);
    });
  }

  static saveSdwan(context: common.Context, sdwan: string): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const current = await SecretStore.readAllUnsafe(context);
      current.sdwan = sdwan;
      await SecretStore.writeAllUnsafe(context, current);
    });
  }

  static savePendingLaunch(context: common.Context, launch: PendingLaunch): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const dir = `${context.filesDir}/${CONFIG_DIR}`;
      if (!fileIo.accessSync(dir)) {
        fileIo.mkdirSync(dir);
      }
      const plain = SecretStore.encoder.encodeInto(JSON.stringify(launch));
      let encrypted: Uint8Array;
      try {
        encrypted = await SecretStore.encryptBytes(plain);
      } finally {
        plain.fill(0);
      }
      const path = SecretStore.pendingLaunchPath(context.filesDir);
      const tmp = `${path}.tmp`;
      const file = fileIo.openSync(tmp,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, encrypted.buffer);
      } finally {
        fileIo.closeSync(file.fd);
      }
      fileIo.renameSync(tmp, path);
    });
  }

  static consumePendingLaunch(context: common.Context): Promise<PendingLaunch | undefined> {
    return SecretStore.runSerialized<PendingLaunch | undefined>(async (): Promise<PendingLaunch | undefined> => {
      const path = SecretStore.pendingLaunchPath(context.filesDir);
      if (!fileIo.accessSync(path)) {
        return undefined;
      }
      try {
        const stat = fileIo.statSync(path);
        const buf = new ArrayBuffer(stat.size);
        const file = fileIo.openSync(path, fileIo.OpenMode.READ_ONLY);
        try {
          fileIo.readSync(file.fd, buf);
        } finally {
          fileIo.closeSync(file.fd);
        }
        const plain = await SecretStore.decryptBytes(new Uint8Array(buf));
        const text = SecretStore.decoder.decodeToString(plain);
        plain.fill(0);
        const parsed = JSON.parse(text) as Partial<PendingLaunch>;
        return {
          token: typeof parsed.token === 'string' ? parsed.token : '',
          migrate: parsed.migrate === true,
          userInitiated: parsed.userInitiated === true,
          requestId: typeof parsed.requestId === 'number' ? parsed.requestId : 0
        };
      } catch (_) {
        return undefined;
      } finally {
        try {
          if (fileIo.accessSync(path)) {
            fileIo.unlinkSync(path);
          }
        } catch (_) {
        }
      }
    });
  }

  static clearPendingLaunch(context: common.Context): Promise<void> {
    return SecretStore.runSerialized<void>(async (): Promise<void> => {
      const path = SecretStore.pendingLaunchPath(context.filesDir);
      try {
        if (fileIo.accessSync(path)) {
          fileIo.unlinkSync(path);
        }
      } catch (_) {
      }
    });
  }
}

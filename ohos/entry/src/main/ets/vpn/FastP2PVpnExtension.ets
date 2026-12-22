import VpnExtensionAbility from '@ohos.app.ability.VpnExtensionAbility';
import vpnExtension from '@ohos.net.vpnExtension';
import { Want } from '@kit.AbilityKit';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { MessageEvents, worker } from '@kit.ArkTS';
import { AppLog } from '../service/AppLog';
import { Bootstrap, EnrollmentConfigJson } from '../service/Bootstrap';
import { CoreStatus, CoreStatusStore, createEmptyCoreStatus } from '../service/CoreStatusStore';
import { SdwanConfigJson, SdwanPlan } from '../service/SdwanPlan';
import { SecretStore } from '../service/SecretStore';

const DOMAIN = 0x0;
const TAG = 'FastP2P-VPN';
const LOCK_FILE = 'vpn_ipc.lock';
const CORE_CHECK_REQUEST_FILE = 'fp_core_check_request';
const RECONFIGURE_REQUEST_FILE = 'fp_reconfigure_request';
const CORE_CHECK_POLL_MS = 250;
const WATCHDOG_INTERVAL_MS = 10 * 1000;
const RECOVERY_WINDOW_MS = 10 * 60 * 1000;
const MAX_RECOVERIES_PER_WINDOW = 5;
const RECOVERY_DELAYS_MS: number[] = [2000, 5000, 15000, 60000];
const ENROLLMENT_VERIFY_TIMEOUT_MS = 30 * 1000;

interface ManagedSavedRecord {
  source?: string;
  revision?: number;
  fields?: Record<string, Object | null>;
  fallback?: Record<string, Object | null>;
  rejected?: boolean;
}

interface WorkerMessage {
  type: string;
  eventType?: number;
  state?: number;
  code?: number;
  id?: string;
  message?: string;
  nodeName?: string;
  publicPort?: number;
  sdwanDnsReady?: boolean;
  managedJson?: string;
  reason?: string;
  ok?: boolean;
}

export default class FastP2PVpnExtension extends VpnExtensionAbility {
  private connection?: vpnExtension.VpnConnection;
  private tunFd: number = -1;
  private coreWorker?: worker.ThreadWorker;
  private stopping: boolean = false;
  private requestId: number = 0;

  private pendingBootstrap?: Bootstrap;
  private userInitiated: boolean = false;
  private enrollmentConfig?: EnrollmentConfigJson;
  private portToSave: number = 0;
  private enrollmentDeadline: number = 0;

  private currentPlan?: SdwanPlan;
  private dnsMounted: boolean = false;
  private dnsTransitionSince: number = 0;
  private dnsRetryAfter: number = 0;
  private dnsSwitching: boolean = false;

  private savedManagedRecord: ManagedSavedRecord = {};
  private managedRevision: number = 0;
  private managedRejected: boolean = false;

  private statusSnapshot: CoreStatus = createEmptyCoreStatus();
  private checkPollTimer: number = 0;
  private watchdogTimer: number = 0;
  private restartTimer: number = 0;
  private recoveryTimestamps: number[] = [];
  private vpnRecoveryTimestamps: number[] = [];
  private vpnRecoveryInProgress: boolean = false;
  private workerStopResolver?: () => void;
  private replaceTunResolver?: (ok: boolean) => void;
  private pendingManagedSave: Promise<void> = Promise.resolve();

  onCreate(want: Want): void {
    this.stopping = false;
    this.requestId = this.readRequestId(want);
    this.userInitiated = this.readBooleanParam(want, 'userInitiated');
    this.statusSnapshot = createEmptyCoreStatus();
    this.statusSnapshot.running = true;
    this.statusSnapshot.state = 1;
    this.statusSnapshot.status = '正在连接网关';
    this.statusSnapshot.requestId = this.requestId;
    this.statusSnapshot.lifecycleState = 'starting';
    this.flushStatus();

    AppLog.info(this.context, `VPN extension entered (requestId=${this.requestId})`);
    this.startIpcPollers();

    this.bootSession(want).catch((error: Object): void => {
      const detail = error instanceof Error ? error.message : String(error);
      this.handleFatalFailure(detail);
    });
  }

  onDestroy(): void {
    this.stopping = true;
    this.stopIpcPollers();
    this.stopWorkerImmediate();
    this.destroyVpn();
    this.removeFile(LOCK_FILE);
    this.removeFile(CORE_CHECK_REQUEST_FILE);
    this.removeFile(RECONFIGURE_REQUEST_FILE);

    const latest = CoreStatusStore.read(this.context);
    if (latest.requestId === 0 || latest.requestId === this.requestId) {
      this.statusSnapshot.running = false;
      this.statusSnapshot.state = 0;
      this.statusSnapshot.status = '已停止';
      this.statusSnapshot.connectedAtMs = 0;
      this.statusSnapshot.nodeName = '';
      this.statusSnapshot.sdwanIp = '';
      this.statusSnapshot.publicPort = 0;
      this.statusSnapshot.dnsMountedLive = false;
      this.statusSnapshot.tunMode = '';
      this.statusSnapshot.vpnPermissionPending = false;
      this.statusSnapshot.lifecycleState = 'stopped';
      this.flushStatus();
    }
    AppLog.info(this.context, `VPN extension destroyed (requestId=${this.requestId})`);
  }

  private async bootSession(want?: Want): Promise<void> {
    if (this.stopping) {
      return;
    }

    let tokenParam = want !== undefined ? this.readStringParam(want, 'token') : '';
    let migrateParam = want !== undefined ? this.readBooleanParam(want, 'migrate') : false;
    const pendingLaunch = await SecretStore.consumePendingLaunch(this.context);
    if (pendingLaunch !== undefined) {
      if (tokenParam.length === 0 && pendingLaunch.token.length > 0) {
        tokenParam = pendingLaunch.token;
        migrateParam = pendingLaunch.migrate;
        this.userInitiated = pendingLaunch.userInitiated;
      }
      if (this.readRawRequestId(want) === 0 && pendingLaunch.requestId > 0) {
        this.requestId = pendingLaunch.requestId;
        this.statusSnapshot.requestId = this.requestId;
        this.flushStatus();
      }
    }

    this.pendingBootstrap = undefined;
    if (tokenParam.length > 0) {
      this.pendingBootstrap = await Bootstrap.decode(this.context, tokenParam, migrateParam);
    } else if (!SecretStore.enrolled(this.context)) {
      throw new Error('请先输入 16 位安装 Token');
    }

    await this.startNativeSession();
  }

  private async startNativeSession(): Promise<void> {
    if (this.stopping) {
      return;
    }
    await this.stopWorkerGracefully();
    await this.destroyVpn();
    await this.pendingManagedSave;
    this.currentPlan = undefined;
    this.dnsMounted = false;
    this.dnsTransitionSince = 0;
    this.dnsRetryAfter = 0;
    this.dnsSwitching = false;

    const secret = await SecretStore.readAll(this.context);
    const activeToken = this.pendingBootstrap !== undefined ? this.pendingBootstrap.token : secret.token;
    const rawConfigStr = this.pendingBootstrap !== undefined ? this.pendingBootstrap.config : secret.config;
    const rawCa = this.pendingBootstrap !== undefined ? this.pendingBootstrap.ca : secret.ca;
    const gwIdentity = this.pendingBootstrap !== undefined ? this.pendingBootstrap.fingerprint : secret.gatewayIdentity;

    const enrollment = JSON.parse(rawConfigStr) as EnrollmentConfigJson;
    if (!enrollment.network.NodeHint || enrollment.network.NodeHint.toLowerCase() === 'localhost') {
      enrollment.network.NodeHint = Bootstrap.resolveDeviceNodeHint(enrollment.network.DeviceID);
    }
    this.enrollmentConfig = enrollment;
    const caPath = enrollment.CACertBuiltin !== undefined && enrollment.CACertBuiltin.length > 0
      ? ''
      : Bootstrap.resolveSystemCa(rawCa);

    const configSource = await Bootstrap.digest(`${gwIdentity}\n${activeToken}`);
    let savedManaged: ManagedSavedRecord = {};
    try {
      savedManaged = JSON.parse(secret.managed) as ManagedSavedRecord;
    } catch (_) {
      savedManaged = {};
    }
    if (savedManaged.source !== configSource) {
      savedManaged = {};
    }
    this.savedManagedRecord = savedManaged;
    this.managedRevision = typeof savedManaged.revision === 'number' ? savedManaged.revision : 0;
    this.managedRejected = savedManaged.rejected === true;

    const managedFields: Record<string, Object | null> = savedManaged.fields ?? {};
    const effectiveManaged: Record<string, Object | null> =
      this.managedRejected && savedManaged.fallback !== undefined ? savedManaged.fallback : managedFields;

    const baseConfigObj = JSON.parse(JSON.stringify(enrollment)) as Record<string, Object | null>;
    let localSdwan: Record<string, Object | null> | null = null;
    try {
      const parsedSdwan = JSON.parse(secret.sdwan) as Record<string, Object | null>;
      if (Object.keys(parsedSdwan).length > 0) {
        localSdwan = parsedSdwan;
      }
    } catch (_) {
      localSdwan = null;
    }
    if (localSdwan !== null) {
      baseConfigObj['sdwan'] = localSdwan;
    }

    const nativeConfigObj = JSON.parse(JSON.stringify(baseConfigObj)) as Record<string, Object | null>;
    const managedKeys: string[] = ['apps', 'socks5', 'sdwan'];
    for (const k of managedKeys) {
      if (effectiveManaged[k] === undefined) {
        continue;
      }
      if (k === 'sdwan' && effectiveManaged[k] === null) {
        nativeConfigObj[k] = null;
      } else {
        nativeConfigObj[k] = effectiveManaged[k];
      }
    }

    const sdwanObj = nativeConfigObj['sdwan'] as SdwanConfigJson | null | undefined;
    let tunFd = -1;
    let exportingSubnet = false;

    if (sdwanObj !== null && sdwanObj !== undefined && Object.keys(sdwanObj as Object).length > 0) {
      const plan = new SdwanPlan(sdwanObj);
      this.currentPlan = plan;
      exportingSubnet = plan.exportingSubnet;
      try {
        tunFd = await this.createVpnInterface(plan, false);
      } catch (error) {
        AppLog.warning(this.context, 'HarmonyOS VPN interface unavailable', error);
        tunFd = -1;
      }

      if (tunFd < 0) {
        nativeConfigObj['sdwan'] = null;
      } else if (exportingSubnet) {
        const sanitized = JSON.parse(JSON.stringify(sdwanObj)) as SdwanConfigJson;
        sanitized.LocalRoutes = undefined;
        if (plan.dns.length === 0) {
          sanitized.DNS = undefined;
        }
        nativeConfigObj['sdwan'] = sanitized as Object;
      }

      this.statusSnapshot.sdwanIp = tunFd >= 0 ? plan.address : '';
      this.statusSnapshot.tunMode = tunFd >= 0
        ? (exportingSubnet ? '系统 VPN · 不支持子网发布' : '系统 VPN')
        : 'SD-WAN 网卡不可用';
      this.statusSnapshot.vpnPermissionPending = tunFd < 0;
    } else {
      this.statusSnapshot.sdwanIp = '';
      this.statusSnapshot.tunMode = '';
      this.statusSnapshot.vpnPermissionPending = false;
    }

    const managedReady = effectiveManaged['sdwan'] === undefined ||
      sdwanObj === null || sdwanObj === undefined || (tunFd >= 0 && !exportingSubnet);

    const cleanNativeObj: Record<string, Object> = {};
    for (const key of Object.keys(nativeConfigObj)) {
      const val = nativeConfigObj[key];
      if (val !== null && val !== undefined) {
        cleanNativeObj[key] = val;
      }
    }

    this.portToSave = (enrollment.network.PublicIPPort ?? 0) === 0 ? 1 : 0;
    this.enrollmentDeadline = this.pendingBootstrap !== undefined
      ? Date.now() + ENROLLMENT_VERIFY_TIMEOUT_MS
      : 0;

    const w = new worker.ThreadWorker('entry/ets/workers/CoreWorker.ets');
    this.coreWorker = w;
    w.onmessage = (ev: MessageEvents): void => {
      this.handleWorkerMessage(ev.data as WorkerMessage);
    };
    w.onerror = (err): void => {
      AppLog.warning(this.context, `CoreWorker error: ${err.message}`);
      this.scheduleRecovery('worker-error');
    };

    this.writeLock(this.requestId);
    this.statusSnapshot.running = true;
    this.statusSnapshot.lifecycleState = tunFd >= 0 ? 'vpn_ready' : 'core_started';
    this.flushStatus();

    w.postMessage({
      cmd: 'start',
      filesDir: this.context.filesDir,
      configJson: JSON.stringify(cleanNativeObj),
      baseConfigJson: JSON.stringify(baseConfigObj),
      effectiveManagedJson: JSON.stringify(effectiveManaged),
      managedFieldsJson: JSON.stringify(managedFields),
      managedRevision: this.managedRevision,
      managedReady,
      managedRejected: this.managedRejected,
      configSource,
      token: activeToken,
      caPath,
      tunFd
    });
  }

  private handleWorkerMessage(msg: WorkerMessage): void {
    if (this.stopping || !msg) {
      return;
    }

    if (msg.type === 'started') {
      const port = msg.publicPort ?? 0;
      if (port > 0) {
        this.statusSnapshot.publicPort = port;
        if (this.portToSave !== 0) {
          this.portToSave = port;
        }
      }
      if (msg.nodeName && msg.nodeName.length > 0) {
        this.statusSnapshot.nodeName = msg.nodeName;
      }
      this.flushStatus();
    } else if (msg.type === 'event') {
      const eventType = msg.eventType ?? 0;
      const newState = msg.state ?? 0;
      const code = msg.code ?? 0;
      const id = msg.id ?? '0';
      const message = msg.message ?? '';
      AppLog.info(this.context, `event type=${eventType} state=${newState} code=${code} id=${id} ${message}`);

      this.statusSnapshot.state = newState;
      if (newState === 2) {
        if (this.statusSnapshot.connectedAtMs === 0) {
          this.statusSnapshot.connectedAtMs = Date.now();
        }
        this.statusSnapshot.lastError = '';
        this.commitPendingEnrollmentIfReady();
      } else {
        this.statusSnapshot.connectedAtMs = 0;
      }
      this.statusSnapshot.status = newState === 2 ? '已连接'
        : newState === 3 ? '正在重连网关'
        : newState === 1 ? '正在连接网关' : '未连接';
      if (eventType === 1 && message.length > 0) {
        this.statusSnapshot.lastError = message;
        if (message.includes('SD-WAN TUN read failed') && this.currentPlan !== undefined) {
          this.recoverVpnInterface().catch((error: Object): void => {
            AppLog.warning(this.context, 'VPN interface recovery failed', error);
          });
        }
      }
      this.flushStatus();
    } else if (msg.type === 'metrics') {
      if (msg.nodeName && msg.nodeName.length > 0) {
        this.statusSnapshot.nodeName = msg.nodeName;
      }
      if ((msg.publicPort ?? 0) > 0) {
        this.statusSnapshot.publicPort = msg.publicPort ?? 0;
        if (this.portToSave === 1) {
          this.portToSave = this.statusSnapshot.publicPort;
        }
      }
      if (this.statusSnapshot.state === 2) {
        this.commitPendingEnrollmentIfReady();
      } else if (this.pendingBootstrap !== undefined && this.enrollmentDeadline > 0 &&
        Date.now() > this.enrollmentDeadline) {
        if (!this.userInitiated && SecretStore.enrolled(this.context)) {
          AppLog.warning(this.context, 'new enrollment verification timed out, keeping saved credentials');
          this.pendingBootstrap = undefined;
          this.startNativeSession().catch((e: Object) => this.handleFatalFailure(String(e)));
        } else {
          this.handleFatalFailure('无法校验网关证书或安装 Token');
        }
        return;
      }
      this.handleDnsStateTransition(msg.sdwanDnsReady === true);
      this.flushStatus();
    } else if (msg.type === 'saveManaged' && msg.managedJson !== undefined) {
      const payload = msg.managedJson;
      this.pendingManagedSave = this.pendingManagedSave.then(async (): Promise<void> => {
        try {
          await SecretStore.saveManaged(this.context, payload);
        } catch (error) {
          AppLog.warning(this.context, 'Failed to persist managed config', error);
        }
      });
    } else if (msg.type === 'replaceTunResult') {
      if (this.replaceTunResolver !== undefined) {
        const resolve = this.replaceTunResolver;
        this.replaceTunResolver = undefined;
        resolve(msg.ok === true);
      }
    } else if (msg.type === 'restartRequested') {
      AppLog.info(this.context, `client restart triggered: ${msg.reason ?? 'restart'}`);
      this.startNativeSession().catch((error: Object): void => {
        this.handleFatalFailure(error instanceof Error ? error.message : String(error));
      });
    } else if (msg.type === 'startFailed') {
      this.handleStartFailure().catch((error: Object): void => {
        this.handleFatalFailure(error instanceof Error ? error.message : String(error));
      });
    } else if (msg.type === 'stopped') {
      if (this.workerStopResolver !== undefined) {
        const resolve = this.workerStopResolver;
        this.workerStopResolver = undefined;
        resolve();
      }
    } else if (msg.type === 'error') {
      const errMsg = msg.message ?? '核心连接异常';
      AppLog.warning(this.context, `CoreWorker reported error: ${errMsg}`);
      this.statusSnapshot.lastError = errMsg;
      this.flushStatus();
      this.scheduleRecovery('worker-step-error');
    }
  }

  private async handleStartFailure(): Promise<void> {
    if (!this.managedRejected && this.managedRevision > 0 && this.savedManagedRecord.fallback !== undefined) {
      this.savedManagedRecord.rejected = true;
      await SecretStore.saveManaged(this.context, JSON.stringify(this.savedManagedRecord));
      await this.startNativeSession();
      return;
    }
    if (this.pendingBootstrap !== undefined && !this.userInitiated && SecretStore.enrolled(this.context)) {
      this.pendingBootstrap = undefined;
      await this.startNativeSession();
      return;
    }
    this.handleFatalFailure('连接启动失败，请检查网络或 Token');
  }

  private commitPendingEnrollmentIfReady(): void {
    if (this.enrollmentConfig === undefined) {
      return;
    }
    const needPort = this.portToSave > 1;
    const pending = this.pendingBootstrap;
    if (pending === undefined && !needPort) {
      return;
    }
    if (needPort) {
      this.enrollmentConfig.network.PublicIPPort = this.portToSave;
    }
    const serialized = JSON.stringify(this.enrollmentConfig);
    this.pendingBootstrap = undefined;
    this.portToSave = 0;
    this.enrollmentDeadline = 0;

    if (pending !== undefined) {
      pending.commit(this.context, serialized).catch((error: Object): void => {
        AppLog.warning(this.context, 'Failed to commit enrollment', error);
      });
    } else {
      SecretStore.saveConfig(this.context, serialized).catch((error: Object): void => {
        AppLog.warning(this.context, 'Failed to save public port', error);
      });
    }
  }

  private handleDnsStateTransition(wantDns: boolean): void {
    if (this.dnsSwitching || this.tunFd < 0 || this.currentPlan === undefined) {
      return;
    }
    const plan = this.currentPlan;
    if (plan.dns.length === 0 || !plan.dnsRouted) {
      return;
    }
    const now = Date.now();
    if (wantDns === this.dnsMounted) {
      this.dnsTransitionSince = 0;
      return;
    }
    if (this.dnsTransitionSince === 0) {
      this.dnsTransitionSince = now;
      return;
    }
    const debounceMs = wantDns ? 1000 : 4000;
    if (now - this.dnsTransitionSince < debounceMs || now < this.dnsRetryAfter) {
      return;
    }
    this.dnsTransitionSince = 0;
    this.dnsSwitching = true;
    this.switchVpnDns(plan, wantDns).finally((): void => {
      this.dnsSwitching = false;
    });
  }

  private async switchVpnDns(plan: SdwanPlan, wantDns: boolean): Promise<void> {
    try {
      await this.destroyVpn();
      const newFd = await this.createVpnInterface(plan, wantDns);
      if (newFd >= 0 && this.coreWorker !== undefined) {
        const replaced = await this.sendReplaceTun(newFd);
        if (replaced) {
          this.dnsMounted = wantDns;
          this.statusSnapshot.dnsMountedLive = wantDns;
          AppLog.info(this.context, wantDns ? `SD-WAN DNS mounted (${plan.dns})` : 'SD-WAN DNS withdrawn');
          this.flushStatus();
        } else {
          this.dnsRetryAfter = Date.now() + 10000;
          AppLog.warning(this.context, 'replaceSdwanTun rejected new TUN fd');
        }
      } else {
        this.dnsRetryAfter = Date.now() + 10000;
      }
    } catch (error) {
      this.dnsRetryAfter = Date.now() + 10000;
      AppLog.warning(this.context, 'could not update VPN DNS state', error);
    }
  }

  private sendReplaceTun(newFd: number): Promise<boolean> {
    const w = this.coreWorker;
    if (w === undefined) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve: (ok: boolean) => void): void => {
      let settled = false;
      const done = (ok: boolean): void => {
        if (settled) {
          return;
        }
        settled = true;
        this.replaceTunResolver = undefined;
        resolve(ok);
      };
      this.replaceTunResolver = done;
      const timer = setTimeout((): void => {
        done(false);
      }, 2000);
      try {
        w.postMessage({ cmd: 'replaceTun', tunFd: newFd });
      } catch (_) {
        clearTimeout(timer);
        done(false);
      }
    });
  }

  private async createVpnInterface(plan: SdwanPlan, withDns: boolean): Promise<number> {
    const conn = vpnExtension.createVpnConnection(this.context);
    const routes: vpnExtension.RouteInfo[] = [];
    for (const r of plan.getRouteEntries()) {
      routes.push({
        interface: 'vpn-tun',
        destination: {
          address: { address: r.address, family: 1 },
          prefixLength: r.prefixLength
        },
        gateway: { address: '0.0.0.0', family: 1 },
        hasGateway: false,
        isDefaultRoute: false
      });
    }
    const config: vpnExtension.VpnConfig = {
      addresses: [{
        address: { address: plan.address, family: 1 },
        prefixLength: 32
      }],
      routes,
      mtu: 1280,
      isIPv4Accepted: true,
      isIPv6Accepted: false,
      isBlocking: false,
      blockedApplications: [this.context.extensionAbilityInfo.bundleName]
    };
    if (withDns && plan.dns.length > 0 && plan.dnsRouted) {
      config.dnsAddresses = [plan.dns];
    }
    try {
      await conn.protectProcessNet();
    } catch (error) {
      AppLog.warning(this.context, 'protectProcessNet unavailable', error);
    }
    const fd = await conn.create(config);
    if (fd < 0) {
      await conn.destroy();
      return -1;
    }
    this.connection = conn;
    this.tunFd = fd;
    return fd;
  }

  private async destroyVpn(): Promise<void> {
    const conn = this.connection;
    this.connection = undefined;
    this.tunFd = -1;
    if (conn !== undefined) {
      try {
        await conn.destroy();
      } catch (error) {
        hilog.warn(DOMAIN, TAG, 'Failed to destroy VPN connection: %{public}s', String(error));
      }
    }
  }

  private stopWorkerImmediate(): void {
    const w = this.coreWorker;
    this.coreWorker = undefined;
    if (this.workerStopResolver !== undefined) {
      const resolve = this.workerStopResolver;
      this.workerStopResolver = undefined;
      resolve();
    }
    if (w !== undefined) {
      try {
        w.postMessage({ cmd: 'stop' });
        w.terminate();
      } catch (_) {
      }
    }
  }

  private async stopWorkerGracefully(): Promise<void> {
    const w = this.coreWorker;
    this.coreWorker = undefined;
    if (w === undefined) {
      return;
    }
    await new Promise<void>((resolve: () => void): void => {
      let settled = false;
      const done = (): void => {
        if (settled) {
          return;
        }
        settled = true;
        this.workerStopResolver = undefined;
        resolve();
      };
      this.workerStopResolver = done;
      const timer = setTimeout((): void => {
        done();
      }, 600);
      try {
        w.postMessage({ cmd: 'stop' });
      } catch (_) {
        clearTimeout(timer);
        done();
      }
    });
    try {
      w.terminate();
    } catch (_) {
    }
  }

  private async recoverVpnInterface(): Promise<void> {
    if (this.stopping || this.vpnRecoveryInProgress || this.currentPlan === undefined) {
      return;
    }
    this.vpnRecoveryInProgress = true;
    const plan = this.currentPlan;
    try {
      const now = Date.now();
      this.vpnRecoveryTimestamps = this.vpnRecoveryTimestamps.filter((ts: number): boolean =>
        now - ts < RECOVERY_WINDOW_MS);
      if (this.vpnRecoveryTimestamps.length >= MAX_RECOVERIES_PER_WINDOW) {
        AppLog.warning(this.context, 'VPN TUN recovery attempts exhausted; restarting native session');
        this.vpnRecoveryTimestamps = [];
        await this.startNativeSession();
        return;
      }
      const idx = Math.min(this.vpnRecoveryTimestamps.length, RECOVERY_DELAYS_MS.length - 1);
      const delay = RECOVERY_DELAYS_MS[idx];
      this.vpnRecoveryTimestamps.push(now);
      AppLog.warning(this.context, `SD-WAN TUN lost; rebuilding VPN interface in ${delay}ms`);
      await this.destroyVpn();
      await new Promise<void>((resolve: () => void): void => {
        setTimeout(resolve, delay);
      });
      if (this.stopping) {
        return;
      }
      const newFd = await this.createVpnInterface(plan, this.dnsMounted);
      if (newFd >= 0 && this.coreWorker !== undefined) {
        const ok = await this.sendReplaceTun(newFd);
        if (ok) {
          AppLog.info(this.context, 'SD-WAN VPN interface rebuilt and reattached');
          this.statusSnapshot.lastError = '';
          this.statusSnapshot.vpnPermissionPending = false;
          this.flushStatus();
          return;
        }
      }
      await this.startNativeSession();
    } finally {
      this.vpnRecoveryInProgress = false;
    }
  }

  private scheduleRecovery(reason: string): void {
    if (this.stopping || this.restartTimer !== 0) {
      return;
    }
    const now = Date.now();
    this.recoveryTimestamps = this.recoveryTimestamps.filter((ts: number): boolean => now - ts < RECOVERY_WINDOW_MS);
    if (this.recoveryTimestamps.length >= MAX_RECOVERIES_PER_WINDOW) {
      this.statusSnapshot.lifecycleState = 'recovery_exhausted';
      this.handleFatalFailure('核心多次异常重启，已暂停自动恢复');
      return;
    }
    const idx = Math.min(this.recoveryTimestamps.length, RECOVERY_DELAYS_MS.length - 1);
    const delay = RECOVERY_DELAYS_MS[idx];
    this.recoveryTimestamps.push(now);
    AppLog.warning(this.context, `Scheduling core recovery in ${delay}ms (${reason})`);
    this.restartTimer = setTimeout((): void => {
      this.restartTimer = 0;
      if (!this.stopping) {
        this.startNativeSession().catch((e: Object) => this.handleFatalFailure(String(e)));
      }
    }, delay);
  }

  private handleFatalFailure(detail: string): void {
    AppLog.warning(this.context, `client stopped: ${detail}`);
    this.stopping = true;
    this.stopIpcPollers();
    this.stopWorkerImmediate();
    this.destroyVpn();
    this.removeFile(LOCK_FILE);
    this.statusSnapshot.running = false;
    this.statusSnapshot.state = 0;
    this.statusSnapshot.status = detail;
    this.statusSnapshot.lastError = detail;
    this.statusSnapshot.connectedAtMs = 0;
    this.statusSnapshot.lifecycleState = 'failed';
    this.flushStatus();
    vpnExtension.stopVpnExtensionAbility({
      deviceId: '',
      bundleName: this.context.extensionAbilityInfo.bundleName,
      abilityName: this.context.extensionAbilityInfo.name
    }).catch((error: Object): void => {
      hilog.warn(DOMAIN, TAG, 'Failed to stop VPN extension after fatal failure: %{public}s', String(error));
    });
  }

  private startIpcPollers(): void {
    if (this.checkPollTimer === 0) {
      this.checkPollTimer = setInterval((): void => {
        if (this.stopping) {
          return;
        }
        const checkPath = `${this.context.filesDir}/${CORE_CHECK_REQUEST_FILE}`;
        try {
          if (fileIo.accessSync(checkPath)) {
            fileIo.unlinkSync(checkPath);
            this.flushStatus();
          }
        } catch (_) {
        }
        const reconfPath = `${this.context.filesDir}/${RECONFIGURE_REQUEST_FILE}`;
        try {
          if (fileIo.accessSync(reconfPath)) {
            fileIo.unlinkSync(reconfPath);
            AppLog.info(this.context, 'reconfigure requested by UI');
            this.startNativeSession().catch((e: Object) => this.handleFatalFailure(String(e)));
          }
        } catch (_) {
        }
      }, CORE_CHECK_POLL_MS);
    }
    if (this.watchdogTimer === 0) {
      this.watchdogTimer = setInterval((): void => {
        if (!this.stopping && this.statusSnapshot.running) {
          this.flushStatus();
        }
      }, WATCHDOG_INTERVAL_MS);
    }
  }

  private stopIpcPollers(): void {
    if (this.checkPollTimer !== 0) {
      clearInterval(this.checkPollTimer);
      this.checkPollTimer = 0;
    }
    if (this.watchdogTimer !== 0) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = 0;
    }
    if (this.restartTimer !== 0) {
      clearTimeout(this.restartTimer);
      this.restartTimer = 0;
    }
  }

  private flushStatus(): void {
    this.statusSnapshot.timestamp = Date.now();
    try {
      CoreStatusStore.write(this.context, this.statusSnapshot);
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'Unable to write core status: %{public}s', String(error));
    }
  }

  private writeLock(reqId: number): void {
    const path = `${this.context.filesDir}/${LOCK_FILE}`;
    try {
      const file = fileIo.openSync(path,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, String(reqId));
      } finally {
        fileIo.closeSync(file.fd);
      }
    } catch (_) {
    }
  }

  private removeFile(name: string): void {
    const path = `${this.context.filesDir}/${name}`;
    try {
      if (fileIo.accessSync(path)) {
        fileIo.unlinkSync(path);
      }
    } catch (_) {
    }
  }

  private readRawRequestId(want?: Want): number {
    const raw = want?.parameters?.['requestId'];
    return typeof raw === 'number' && raw > 0 ? raw : 0;
  }

  private readRequestId(want: Want): number {
    const raw = this.readRawRequestId(want);
    return raw > 0 ? raw : Date.now();
  }

  private readStringParam(want: Want, key: string): string {
    const raw = want.parameters?.[key];
    return typeof raw === 'string' ? raw : '';
  }

  private readBooleanParam(want: Want, key: string): boolean {
    const raw = want.parameters?.[key];
    return raw === true;
  }
}

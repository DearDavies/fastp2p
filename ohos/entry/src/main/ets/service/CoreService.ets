import common from '@ohos.app.ability.common';
import vpnExtension from '@ohos.net.vpnExtension';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { BackgroundKeepAliveOptions, BackgroundKeepAliveService } from './BackgroundKeepAliveService';
import { BackgroundLocationService } from './BackgroundLocationService';
import { CoreStatus, CoreStatusStore, createEmptyCoreStatus } from './CoreStatusStore';
import { PictureInPictureKeepAliveService } from './PictureInPictureKeepAliveService';
import { RuntimeStateStore } from './RuntimeStateStore';
import { SecretStore } from './SecretStore';

const DOMAIN = 0x0;
const TAG = 'FastP2P-Service';
const VPN_ABILITY = 'FastP2PVpnExtension';
const LOCK_FILE = 'vpn_ipc.lock';
const CORE_CHECK_REQUEST_FILE = 'fp_core_check_request';
const RECONFIGURE_REQUEST_FILE = 'fp_reconfigure_request';
const HEARTBEAT_STALE_MS = 35 * 1000;
const RECOVERY_COOLDOWN_MS = 10 * 60 * 1000;

export class CoreService {
  private context: common.UIAbilityContext;
  private runtimeStateStore: RuntimeStateStore;
  private backgroundKeepAlive: BackgroundKeepAliveService;
  private backgroundLocation: BackgroundLocationService;
  private pictureInPicture: PictureInPictureKeepAliveService = PictureInPictureKeepAliveService.getInstance();
  private operationInFlight: boolean = false;

  constructor(context: common.UIAbilityContext) {
    this.context = context;
    this.runtimeStateStore = new RuntimeStateStore(context);
    this.backgroundKeepAlive = new BackgroundKeepAliveService(context);
    this.backgroundLocation = new BackgroundLocationService(context);
  }

  readStatus(): CoreStatus {
    return CoreStatusStore.read(this.context);
  }

  isBackgroundKeepAliveEnabled(): boolean {
    return this.runtimeStateStore.isBackgroundKeepAliveEnabled();
  }

  isSimulatedLocationEnabled(): boolean {
    return this.runtimeStateStore.isSimulatedLocationEnabled();
  }

  isPictureInPictureEnabled(): boolean {
    return this.runtimeStateStore.isPictureInPictureEnabled();
  }

  async setBackgroundKeepAliveEnabled(enabled: boolean): Promise<boolean> {
    this.runtimeStateStore.setBackgroundKeepAliveEnabled(enabled);
    const available = !enabled || await this.backgroundKeepAlive.requestNotificationPermission();
    if (!this.isCoreActive()) {
      return available;
    }
    return available && await this.applyBackgroundStrategies();
  }

  async setSimulatedLocationEnabled(enabled: boolean): Promise<boolean> {
    this.runtimeStateStore.setSimulatedLocationEnabled(enabled);
    const available = !enabled || await this.backgroundLocation.requestPermission();
    if (!enabled) {
      this.backgroundLocation.stop();
    }
    if (this.isCoreActive()) {
      await this.applyBackgroundStrategies();
    }
    return available;
  }

  async initializePictureInPicture(uiContext: UIContext): Promise<boolean> {
    const available = await this.pictureInPicture.initialize(uiContext, this.context);
    this.pictureInPicture.setEnabled(
      available && this.runtimeStateStore.isPictureInPictureEnabled() && this.isCoreActive()
    );
    return available;
  }

  async setPictureInPictureEnabled(enabled: boolean, uiContext: UIContext): Promise<boolean> {
    this.runtimeStateStore.setPictureInPictureEnabled(enabled);
    const available = !enabled || await this.pictureInPicture.initialize(uiContext, this.context);
    this.pictureInPicture.setEnabled(enabled && available && this.isCoreActive());
    return available;
  }

  async start(token: string, migrate: boolean = false, userInitiated: boolean = true): Promise<void> {
    if (this.operationInFlight) {
      return;
    }
    this.operationInFlight = true;
    try {
      // Request notification permission before setting desiredRunning so any
      // system permission dialog does not trigger foreground/background recovery.
      if (this.runtimeStateStore.isBackgroundKeepAliveEnabled()) {
        await this.backgroundKeepAlive.requestNotificationPermission();
      }

      // Always stop any lingering or failed VPN extension instance first so
      // startVpnExtensionAbility is guaranteed to invoke onCreate(want).
      try {
        await vpnExtension.stopVpnExtensionAbility({
          deviceId: '',
          bundleName: this.context.abilityInfo.bundleName,
          abilityName: VPN_ABILITY
        });
        await this.sleep(200);
      } catch (_) {
      }

      this.runtimeStateStore.setDesiredRunning(true);
      SecretStore.setEnabled(this.context, true);

      const requestId = Date.now();
      this.removeFile(LOCK_FILE);
      this.removeFile(CORE_CHECK_REQUEST_FILE);
      this.removeFile(RECONFIGURE_REQUEST_FILE);
      await SecretStore.clearPendingLaunch(this.context);

      const pendingStatus = createEmptyCoreStatus();
      pendingStatus.running = true;
      pendingStatus.state = 1;
      pendingStatus.status = '正在连接网关';
      pendingStatus.timestamp = Date.now();
      pendingStatus.requestId = requestId;
      pendingStatus.lifecycleState = 'requested';
      CoreStatusStore.write(this.context, pendingStatus);

      // Persist launch parameters encrypted via HUKS because HarmonyOS can strip
      // want.parameters on the first startVpnExtensionAbility() consent flow.
      await SecretStore.savePendingLaunch(this.context, {
        token,
        migrate,
        userInitiated,
        requestId
      });

      await vpnExtension.startVpnExtensionAbility({
        deviceId: '',
        bundleName: this.context.abilityInfo.bundleName,
        abilityName: VPN_ABILITY,
        parameters: {
          token,
          migrate,
          userInitiated,
          requestId
        }
      });

      await this.waitForExtensionReady(requestId);
      await this.applyBackgroundStrategies();
    } finally {
      this.operationInFlight = false;
    }
  }

  async stop(): Promise<void> {
    if (this.operationInFlight) {
      return;
    }
    this.operationInFlight = true;
    try {
      this.runtimeStateStore.setDesiredRunning(false);
      SecretStore.setEnabled(this.context, false);
      try {
        await vpnExtension.stopVpnExtensionAbility({
          deviceId: '',
          bundleName: this.context.abilityInfo.bundleName,
          abilityName: VPN_ABILITY
        });
      } catch (error) {
        hilog.warn(DOMAIN, TAG, 'VPN extension already stopped: %{public}s', String(error));
      }
      this.removeFile(LOCK_FILE);
      this.removeFile(CORE_CHECK_REQUEST_FILE);
      this.removeFile(RECONFIGURE_REQUEST_FILE);
      await SecretStore.clearPendingLaunch(this.context);

      const stopped = createEmptyCoreStatus();
      stopped.status = '已停止';
      stopped.timestamp = Date.now();
      stopped.lifecycleState = 'stopped';
      CoreStatusStore.write(this.context, stopped);

      this.backgroundLocation.stop();
      this.pictureInPicture.setEnabled(false);
      await this.backgroundKeepAlive.stop();
    } finally {
      this.operationInFlight = false;
    }
  }

  requestReconfigure(): void {
    this.writeText(RECONFIGURE_REQUEST_FILE, String(Date.now()));
  }

  async onAppForeground(): Promise<void> {
    await this.pictureInPicture.stopForForeground();
    if (this.operationInFlight) {
      return;
    }
    if (!this.runtimeStateStore.isDesiredRunning()) {
      this.backgroundLocation.stop();
      await this.backgroundKeepAlive.stop();
      this.removeFile(CORE_CHECK_REQUEST_FILE);
      return;
    }
    const status = this.readStatus();
    this.writeText(CORE_CHECK_REQUEST_FILE, String(Date.now()));
    await this.sleep(750);
    if (this.fileExists(CORE_CHECK_REQUEST_FILE) && status.running) {
      hilog.warn(DOMAIN, TAG, 'Foreground core check was not consumed; restarting VPN extension');
      this.removeFile(CORE_CHECK_REQUEST_FILE);
      await this.recoverIfNeeded(true);
      return;
    }
    await this.recoverIfNeeded();
  }

  async onAppBackground(): Promise<void> {
    if (this.isCoreActive()) {
      await this.applyBackgroundStrategies();
    }
    if (this.isCoreActive() && this.runtimeStateStore.isPictureInPictureEnabled()) {
      await this.pictureInPicture.startForBackground();
    }
  }

  async recoverIfNeeded(force: boolean = false): Promise<boolean> {
    if (this.operationInFlight || !this.runtimeStateStore.isDesiredRunning()) {
      return false;
    }
    const status = this.readStatus();
    const age = status.timestamp > 0 ? Date.now() - status.timestamp : Number.MAX_SAFE_INTEGER;
    if (!force && status.running && age <= HEARTBEAT_STALE_MS) {
      await this.applyBackgroundStrategies();
      return false;
    }
    if (status.lifecycleState === 'recovery_exhausted' && age < RECOVERY_COOLDOWN_MS) {
      return false;
    }
    if (!SecretStore.enrolled(this.context)) {
      return false;
    }
    hilog.info(DOMAIN, TAG, 'Recovering desired FastP2P session; age=%{public}d', age);
    await this.start('', false, false);
    return true;
  }

  private isCoreActive(): boolean {
    const status = this.readStatus();
    return status.running || status.lifecycleState === 'requested' || status.lifecycleState === 'starting';
  }

  private async applyBackgroundStrategies(): Promise<boolean> {
    if (!this.runtimeStateStore.isDesiredRunning() || !this.isCoreActive()) {
      return true;
    }
    const locationEnabled = this.runtimeStateStore.isSimulatedLocationEnabled();
    this.pictureInPicture.setEnabled(this.runtimeStateStore.isPictureInPictureEnabled());
    const options: BackgroundKeepAliveOptions = {
      continuousTask: this.runtimeStateStore.isBackgroundKeepAliveEnabled(),
      simulatedLocation: locationEnabled
    };
    const continuousTaskAvailable = await this.backgroundKeepAlive.configure(options);
    if (!this.runtimeStateStore.isDesiredRunning() || !this.isCoreActive()) {
      await this.backgroundKeepAlive.stop();
      this.backgroundLocation.stop();
      return false;
    }
    const locationAvailable = locationEnabled
      ? (continuousTaskAvailable && this.backgroundLocation.start())
      : true;
    if (!locationEnabled) {
      this.backgroundLocation.stop();
    }
    return continuousTaskAvailable && locationAvailable;
  }

  private async waitForExtensionReady(requestId: number): Promise<boolean> {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      if (this.hasHandshake(requestId)) {
        return true;
      }
      const status = this.readStatus();
      if (status.requestId === requestId &&
        (status.lifecycleState === 'failed' || status.lifecycleState === 'stopped')) {
        return false;
      }
      await this.sleep(150);
    }
    return false;
  }

  private hasHandshake(requestId: number): boolean {
    try {
      const path = `${this.context.filesDir}/${LOCK_FILE}`;
      if (!fileIo.accessSync(path)) {
        return false;
      }
      const value = fileIo.readTextSync(path).trim();
      return value.length > 0 && value === String(requestId);
    } catch (_) {
      return false;
    }
  }

  private fileExists(name: string): boolean {
    try {
      return fileIo.accessSync(`${this.context.filesDir}/${name}`);
    } catch (_) {
      return false;
    }
  }

  private writeText(name: string, value: string): void {
    const path = `${this.context.filesDir}/${name}`;
    try {
      const file = fileIo.openSync(path,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      try {
        fileIo.writeSync(file.fd, value);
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

  private sleep(ms: number): Promise<void> {
    return new Promise<void>((resolve: () => void): void => {
      setTimeout(resolve, ms);
    });
  }
}

import { AbilityConstant, ConfigurationConstant, UIAbility, Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { CoreService } from '../service/CoreService';
import { AppColorMode, RuntimeStateStore } from '../service/RuntimeStateStore';

const DOMAIN = 0x0;
const TAG = 'FastP2P-Ability';
const BACKGROUND_RECOVERY_INTERVAL_MS = 10 * 1000;

export default class EntryAbility extends UIAbility {
  private coreService?: CoreService;
  private backgroundRecoveryTimer: number = 0;
  private recovering: boolean = false;

  onCreate(_want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    this.coreService = new CoreService(this.context);
    AppStorage.setOrCreate<CoreService>('coreService', this.coreService);
    hilog.info(DOMAIN, TAG, 'EntryAbility onCreate');
  }

  onDestroy(): void {
    this.stopBackgroundRecovery();
    hilog.info(DOMAIN, TAG, 'EntryAbility onDestroy');
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onWindowStageCreate');
    windowStage.loadContent('pages/Index', (err): void => {
      if (err.code) {
        hilog.error(DOMAIN, TAG, 'Failed to load content: %{public}s', JSON.stringify(err));
        return;
      }
      this.applyStoredColorMode();
      const uiContext = windowStage.getMainWindowSync().getUIContext();
      AppStorage.setOrCreate<UIContext>('mainUIContext', uiContext);
      this.coreService?.initializePictureInPicture(uiContext).catch((error: Object): void => {
        hilog.warn(DOMAIN, TAG, 'PiP initialization unavailable: %{public}s', String(error));
      });
    });
  }

  onForeground(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onForeground');
    this.stopBackgroundRecovery();
    this.coreService?.onAppForeground().catch((error: Object): void => {
      hilog.warn(DOMAIN, TAG, 'Foreground core check failed: %{public}s', String(error));
    });
  }

  onBackground(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onBackground');
    this.startBackgroundRecovery();
    this.coreService?.onAppBackground().catch((error: Object): void => {
      hilog.warn(DOMAIN, TAG, 'Unable to start background strategies: %{public}s', String(error));
    });
  }

  private applyStoredColorMode(): void {
    const mode = new RuntimeStateStore(this.context).getColorMode();
    let systemMode = ConfigurationConstant.ColorMode.COLOR_MODE_NOT_SET;
    if (mode === AppColorMode.DARK) {
      systemMode = ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    } else if (mode === AppColorMode.LIGHT) {
      systemMode = ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    }
    try {
      this.context.getApplicationContext().setColorMode(systemMode);
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'Failed to restore colorMode: %{public}s', String(error));
    }
  }

  private startBackgroundRecovery(): void {
    if (this.backgroundRecoveryTimer !== 0) {
      return;
    }
    this.backgroundRecoveryTimer = setInterval((): void => {
      if (this.recovering) {
        return;
      }
      this.recovering = true;
      this.coreService?.recoverIfNeeded()
        .catch((error: Object): void => {
          hilog.warn(DOMAIN, TAG, 'Background recovery failed: %{public}s', String(error));
        })
        .finally((): void => {
          this.recovering = false;
        });
    }, BACKGROUND_RECOVERY_INTERVAL_MS);
  }

  private stopBackgroundRecovery(): void {
    if (this.backgroundRecoveryTimer !== 0) {
      clearInterval(this.backgroundRecoveryTimer);
      this.backgroundRecoveryTimer = 0;
    }
  }
}

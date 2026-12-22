import common from '@ohos.app.ability.common';
import { fileIo } from '@kit.CoreFileKit';

const STATE_FILE = 'fp_runtime_state.json';

export enum AppColorMode {
  SYSTEM = 'system',
  DARK = 'dark',
  LIGHT = 'light'
}

interface RuntimeState {
  desiredRunning: boolean;
  backgroundKeepAliveEnabled: boolean;
  simulatedLocationEnabled: boolean;
  pictureInPictureEnabled: boolean;
  colorMode: AppColorMode;
}

export class RuntimeStateStore {
  private context: common.Context;

  constructor(context: common.Context) {
    this.context = context;
  }

  isDesiredRunning(): boolean {
    return this.readState().desiredRunning;
  }

  isBackgroundKeepAliveEnabled(): boolean {
    return this.readState().backgroundKeepAliveEnabled;
  }

  isSimulatedLocationEnabled(): boolean {
    return this.readState().simulatedLocationEnabled;
  }

  isPictureInPictureEnabled(): boolean {
    return this.readState().pictureInPictureEnabled;
  }

  getColorMode(): AppColorMode {
    return this.readState().colorMode;
  }

  setDesiredRunning(desiredRunning: boolean): void {
    const state = this.readState();
    state.desiredRunning = desiredRunning;
    this.writeState(state);
  }

  setBackgroundKeepAliveEnabled(enabled: boolean): void {
    const state = this.readState();
    state.backgroundKeepAliveEnabled = enabled;
    this.writeState(state);
  }

  setSimulatedLocationEnabled(enabled: boolean): void {
    const state = this.readState();
    state.simulatedLocationEnabled = enabled;
    this.writeState(state);
  }

  setPictureInPictureEnabled(enabled: boolean): void {
    const state = this.readState();
    state.pictureInPictureEnabled = enabled;
    this.writeState(state);
  }

  setColorMode(colorMode: AppColorMode): void {
    const state = this.readState();
    state.colorMode = colorMode;
    this.writeState(state);
  }

  private defaultState(): RuntimeState {
    return {
      desiredRunning: false,
      backgroundKeepAliveEnabled: true,
      simulatedLocationEnabled: false,
      pictureInPictureEnabled: false,
      colorMode: AppColorMode.SYSTEM
    };
  }

  private readState(): RuntimeState {
    try {
      const path = `${this.context.filesDir}/${STATE_FILE}`;
      if (!fileIo.accessSync(path)) {
        return this.defaultState();
      }
      const parsed = JSON.parse(fileIo.readTextSync(path)) as Partial<RuntimeState>;
      const mode = parsed.colorMode === AppColorMode.DARK || parsed.colorMode === AppColorMode.LIGHT
        ? parsed.colorMode
        : AppColorMode.SYSTEM;
      return {
        desiredRunning: parsed.desiredRunning === true,
        backgroundKeepAliveEnabled: parsed.backgroundKeepAliveEnabled !== false,
        simulatedLocationEnabled: parsed.simulatedLocationEnabled === true,
        pictureInPictureEnabled: parsed.pictureInPictureEnabled === true,
        colorMode: mode
      };
    } catch (_) {
      return this.defaultState();
    }
  }

  private writeState(state: RuntimeState): void {
    const path = `${this.context.filesDir}/${STATE_FILE}`;
    const tmp = `${path}.tmp`;
    const file = fileIo.openSync(tmp,
      fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
    try {
      fileIo.writeSync(file.fd, JSON.stringify(state));
    } finally {
      fileIo.closeSync(file.fd);
    }
    fileIo.renameSync(tmp, path);
  }
}

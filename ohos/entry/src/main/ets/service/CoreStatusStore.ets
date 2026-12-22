import common from '@ohos.app.ability.common';
import { preferences } from '@kit.ArkData';

export interface CoreStatus {
  running: boolean;
  state: number;
  status: string;
  nodeName: string;
  sdwanIp: string;
  publicPort: number;
  dnsMountedLive: boolean;
  tunMode: string;
  vpnPermissionPending: boolean;
  lastError: string;
  connectedAtMs: number;
  timestamp: number;
  requestId: number;
  lifecycleState: string;
}

export function createEmptyCoreStatus(): CoreStatus {
  return {
    running: false,
    state: 0,
    status: '未连接',
    nodeName: '',
    sdwanIp: '',
    publicPort: 0,
    dnsMountedLive: false,
    tunMode: '',
    vpnPermissionPending: false,
    lastError: '',
    connectedAtMs: 0,
    timestamp: 0,
    requestId: 0,
    lifecycleState: 'not_started'
  };
}

export class CoreStatusStore {
  private static store?: preferences.Preferences;

  private static getStore(context: common.Context): preferences.Preferences {
    if (CoreStatusStore.store === undefined) {
      if (!preferences.isStorageTypeSupported(preferences.StorageType.GSKV)) {
        throw new Error('GSKV shared core status storage is unavailable');
      }
      CoreStatusStore.store = preferences.getPreferencesSync(context, {
        name: 'fastp2p_core_status_v1',
        storageType: preferences.StorageType.GSKV
      });
    }
    return CoreStatusStore.store;
  }

  static read(context: common.Context): CoreStatus {
    try {
      const value = CoreStatusStore.getStore(context).getSync('snapshot', []) as string[];
      if (value.length !== 14) {
        return createEmptyCoreStatus();
      }
      return {
        running: value[0] === '1',
        state: Number(value[1]),
        status: value[2],
        nodeName: value[3],
        sdwanIp: value[4],
        publicPort: Number(value[5]),
        dnsMountedLive: value[6] === '1',
        tunMode: value[7],
        vpnPermissionPending: value[8] === '1',
        lastError: value[9],
        connectedAtMs: Number(value[10]),
        timestamp: Number(value[11]),
        requestId: Number(value[12]),
        lifecycleState: value[13]
      };
    } catch (_) {
      return createEmptyCoreStatus();
    }
  }

  static write(context: common.Context, status: CoreStatus): void {
    const value: string[] = [
      status.running ? '1' : '0',
      String(status.state),
      status.status,
      status.nodeName,
      status.sdwanIp,
      String(status.publicPort),
      status.dnsMountedLive ? '1' : '0',
      status.tunMode,
      status.vpnPermissionPending ? '1' : '0',
      status.lastError,
      String(status.connectedAtMs),
      String(status.timestamp),
      String(status.requestId),
      status.lifecycleState
    ];
    CoreStatusStore.getStore(context).putSync('snapshot', value);
  }

  static clearLastError(context: common.Context): void {
    try {
      const current = CoreStatusStore.read(context);
      if (!current.running && current.lastError.length > 0) {
        current.lastError = '';
        CoreStatusStore.write(context, current);
      }
    } catch (_) {
    }
  }
}

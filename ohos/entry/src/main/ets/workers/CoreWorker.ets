import { MessageEvents, ThreadWorkerGlobalScope, worker } from '@kit.ArkTS';
import native from 'libentry.so';
import { AppLog } from '../service/AppLog';

const workerPort: ThreadWorkerGlobalScope = worker.workerPort;
const STEP_RESTART_REQUESTED = 1;

interface WorkerCommand {
  cmd: string;
  filesDir?: string;
  configJson?: string;
  baseConfigJson?: string;
  effectiveManagedJson?: string;
  managedFieldsJson?: string;
  managedRevision?: number;
  managedReady?: boolean;
  managedRejected?: boolean;
  configSource?: string;
  token?: string;
  caPath?: string;
  tunFd?: number;
}

interface ManagedRecord {
  source: string;
  revision: number;
  fields: Record<string, Object | null>;
  fallback?: Record<string, Object | null>;
  rejected?: boolean;
}

let currentHandle: number = 0;
let stopping: boolean = false;
let stepTimer: number = 0;
let filesDir: string = '';

let baseConfigObj: Record<string, Object | null> | null = null;
let effectiveManagedObj: Record<string, Object | null> = {};
let managedFieldsObj: Record<string, Object | null> = {};
let managedRevision: number = 0;
let managedReady: boolean = false;
let managedRejected: boolean = false;
let managedReloadAt: number = 0;
let configSource: string = '';
let configToken: string = '';
let configCa: string = '';

let lastState: number = 0;
let lastSyncAt: number = 0;

function sameJsonValue(a: Object | null | undefined, b: Object | null | undefined): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
}

function cloneRecord(src: Record<string, Object | null>): Record<string, Object | null> {
  return JSON.parse(JSON.stringify(src)) as Record<string, Object | null>;
}

function applyManaged(
  base: Record<string, Object | null>,
  managed: Record<string, Object | null>
): Record<string, Object | null> {
  const out = cloneRecord(base);
  const keys: string[] = ['apps', 'socks5', 'sdwan'];
  for (const k of keys) {
    if (managed[k] === undefined) {
      continue;
    }
    if (k === 'sdwan' && managed[k] === null) {
      out[k] = null;
    } else {
      out[k] = managed[k];
    }
  }
  return out;
}

function serializeConfig(obj: Record<string, Object | null>): string {
  const keys = Object.keys(obj);
  const clean: Record<string, Object> = {};
  for (const k of keys) {
    const val = obj[k];
    if (val !== null && val !== undefined) {
      clean[k] = val;
    }
  }
  return JSON.stringify(clean);
}

function handleGatewayConfig(handle: number, fieldsJson: string, revision: number): number {
  if (revision <= 0 || baseConfigObj === null) {
    return -1;
  }
  if (managedReloadAt !== 0) {
    return 1;
  }
  try {
    const patch = JSON.parse(fieldsJson) as Record<string, Object | null>;
    const desired = cloneRecord(effectiveManagedObj);
    const managedKeys: string[] = ['apps', 'socks5', 'sdwan'];
    for (const k of managedKeys) {
      if (patch[k] !== undefined) {
        desired[k] = patch[k];
      }
    }
    if (sameJsonValue(desired, managedFieldsObj) && revision === managedRevision) {
      return managedRejected ? -1 : (managedReady ? 0 : 1);
    }

    if (filesDir.length > 0) {
      AppLog.infoByDir(filesDir,
        `gateway config push rev=${revision} keys=${Object.keys(patch).join(',')} managedReady=${managedReady}`);
    }

    const candidateObj = applyManaged(baseConfigObj, desired);
    const candidateJson = serializeConfig(candidateObj);
    const currentApplied = applyManaged(baseConfigObj, effectiveManagedObj);

    const record: ManagedRecord = {
      source: configSource,
      revision,
      fields: desired
    };

    if (managedReady && sameJsonValue(candidateObj['sdwan'], currentApplied['sdwan'])) {
      const rc = native.prepareGatewayRules(handle, candidateJson);
      if (rc !== 0) {
        return rc;
      }
      managedFieldsObj = desired;
      effectiveManagedObj = desired;
      managedRevision = revision;
      managedRejected = false;
      workerPort.postMessage({
        type: 'saveManaged',
        managedJson: JSON.stringify(record)
      });
      return 0;
    }

    const noopEvent = (_t: number, _s: number, _c: number, _i: string, _m: string): void => {};
    const testHandle = native.create(candidateJson, configToken, configCa, noopEvent);
    if (testHandle === 0) {
      if (filesDir.length > 0) {
        AppLog.warningByDir(filesDir, `gateway config rev=${revision} failed native validation`);
      }
      return -1;
    }
    native.destroy(testHandle);

    record.fallback = effectiveManagedObj;
    workerPort.postMessage({
      type: 'saveManaged',
      managedJson: JSON.stringify(record)
    });
    if (filesDir.length > 0) {
      AppLog.infoByDir(filesDir, `gateway config rev=${revision} saved; scheduling SD-WAN reload`);
    }
    managedReloadAt = Date.now() + 200;
    return 1;
  } catch (error) {
    if (filesDir.length > 0) {
      AppLog.warningByDir(filesDir, `could not save gateway configuration: ${String(error)}`);
    }
    return -1;
  }
}

function handleNativeEvent(type: number, newState: number, code: number, id: string, message: string): void {
  if (stopping) {
    return;
  }
  lastState = newState;
  workerPort.postMessage({
    type: 'event',
    eventType: type,
    state: newState,
    code,
    id,
    message
  });
}

function stopLoopAndDestroy(): void {
  stopping = true;
  if (stepTimer !== 0) {
    clearTimeout(stepTimer);
    stepTimer = 0;
  }
  if (currentHandle !== 0) {
    native.destroy(currentHandle);
    currentHandle = 0;
  }
}

function scheduleNextStep(): void {
  if (stopping || currentHandle === 0) {
    return;
  }
  stepTimer = setTimeout((): void => {
    stepTimer = 0;
    runStepOnce();
  }, 0);
}

function runStepOnce(): void {
  if (stopping || currentHandle === 0) {
    return;
  }
  const now = Date.now();
  if (managedReloadAt !== 0 && now >= managedReloadAt) {
    managedReloadAt = 0;
    stopLoopAndDestroy();
    workerPort.postMessage({ type: 'restartRequested', reason: 'managed-config-reload' });
    return;
  }

  const rv = native.step(currentHandle);
  if (rv === STEP_RESTART_REQUESTED) {
    stopLoopAndDestroy();
    workerPort.postMessage({ type: 'restartRequested', reason: 'native-restart' });
    return;
  }
  if (rv !== 0) {
    stopLoopAndDestroy();
    workerPort.postMessage({ type: 'error', message: `核心运行异常退出 (code=${rv})` });
    return;
  }

  const syncNow = Date.now();
  if (syncNow - lastSyncAt >= 1000) {
    lastSyncAt = syncNow;
    workerPort.postMessage({
      type: 'metrics',
      state: lastState,
      nodeName: native.nodeName(currentHandle),
      publicPort: native.publicPort(currentHandle),
      sdwanDnsReady: native.sdwanDnsReady(currentHandle) === 1
    });
  }

  scheduleNextStep();
}

workerPort.onmessage = (event: MessageEvents): void => {
  const msg = event.data as WorkerCommand;
  if (!msg || typeof msg.cmd !== 'string') {
    return;
  }

  if (msg.cmd === 'start') {
    stopLoopAndDestroy();
    stopping = false;
    managedReloadAt = 0;
    lastState = 0;
    lastSyncAt = 0;

    filesDir = msg.filesDir ?? '';
    configToken = msg.token ?? '';
    configCa = msg.caPath ?? '';
    configSource = msg.configSource ?? '';
    managedRevision = msg.managedRevision ?? 0;
    managedReady = msg.managedReady === true;
    managedRejected = msg.managedRejected === true;

    try {
      baseConfigObj = msg.baseConfigJson
        ? JSON.parse(msg.baseConfigJson) as Record<string, Object | null>
        : null;
      effectiveManagedObj = msg.effectiveManagedJson
        ? JSON.parse(msg.effectiveManagedJson) as Record<string, Object | null>
        : {};
      managedFieldsObj = msg.managedFieldsJson
        ? JSON.parse(msg.managedFieldsJson) as Record<string, Object | null>
        : {};
    } catch (_) {
      baseConfigObj = null;
      effectiveManagedObj = {};
      managedFieldsObj = {};
    }

    const configJson = msg.configJson ?? '{}';
    const handle = native.create(configJson, configToken, configCa, handleNativeEvent, handleGatewayConfig);
    if (handle === 0) {
      const err = native.lastLoadError();
      workerPort.postMessage({
        type: 'error',
        message: err.length > 0 ? err : '接入配置无效'
      });
      return;
    }

    currentHandle = handle;
    if (native.enableConfigPush(handle) !== 0) {
      stopLoopAndDestroy();
      workerPort.postMessage({ type: 'error', message: '无法启用网关配置推送' });
      return;
    }

    const tunFd = msg.tunFd ?? -1;
    if (tunFd >= 0 && native.attachSdwanTun(handle, tunFd) !== 0) {
      stopLoopAndDestroy();
      workerPort.postMessage({ type: 'error', message: '无法绑定 SD-WAN 虚拟网卡' });
      return;
    }

    const startRc = native.start(handle);
    if (startRc !== 0) {
      stopLoopAndDestroy();
      workerPort.postMessage({ type: 'startFailed', code: startRc });
      return;
    }

    workerPort.postMessage({
      type: 'started',
      publicPort: native.publicPort(handle),
      nodeName: native.nodeName(handle)
    });
    scheduleNextStep();
  } else if (msg.cmd === 'replaceTun') {
    const fd = msg.tunFd ?? -1;
    const rc = (currentHandle !== 0 && fd >= 0) ? native.replaceSdwanTun(currentHandle, fd) : -1;
    workerPort.postMessage({ type: 'replaceTunResult', ok: rc === 0 });
  } else if (msg.cmd === 'stop') {
    stopLoopAndDestroy();
    workerPort.postMessage({ type: 'stopped' });
  }
};

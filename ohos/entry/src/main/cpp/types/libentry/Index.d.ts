export type NativeEventCallback = (
  type: number,
  state: number,
  code: number,
  id: string,
  message: string
) => void;

export type GatewayConfigCallback = (
  handle: number,
  fieldsJson: string,
  revision: number
) => number;

export const create: (
  jsonUtf8: string,
  decimalToken: string,
  caPath: string,
  onEvent: NativeEventCallback,
  onConfig?: GatewayConfigCallback
) => number;

export const start: (handle: number) => number;
export const attachSdwanTun: (handle: number, fd: number) => number;
export const replaceSdwanTun: (handle: number, fd: number) => number;
export const sdwanDnsReady: (handle: number) => number;
export const enableConfigPush: (handle: number) => number;
export const prepareGatewayRules: (handle: number, jsonUtf8: string) => number;
export const step: (handle: number) => number;
export const publicPort: (handle: number) => number;
export const nodeName: (handle: number) => string;
export const destroy: (handle: number) => void;
export const version: () => string;
export const bootstrap: () => string;
export const lastLoadError: () => string;
export const getLocalDeviceName: () => string;

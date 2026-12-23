import common from '@ohos.app.ability.common';
import { ConfigurationConstant } from '@kit.AbilityKit';
import { pasteboard } from '@kit.BasicServicesKit';
import { promptAction } from '@kit.ArkUI';
import { AppLog } from '../service/AppLog';
import { Bootstrap } from '../service/Bootstrap';
import { CoreService } from '../service/CoreService';
import { CoreStatus, CoreStatusStore, createEmptyCoreStatus } from '../service/CoreStatusStore';
import { LogExportService } from '../service/LogExportService';
import { SecretStore } from '../service/SecretStore';

interface Palette {
  bg: string;
  card: string;
  card2: string;
  field: string;
  text: string;
  sub: string;
  brand: string;
  brandSoft: string;
  orange: string;
  orangeSoft: string;
  red: string;
  redSoft: string;
  divider: string;
}

function getPalette(dark: boolean): Palette {
  return {
    bg: dark ? '#000000' : '#F2F2F7',
    card: dark ? '#1C1C1E' : '#FFFFFF',
    card2: dark ? '#262629' : '#F5F6FA',
    field: dark ? '#2C2C2E' : '#EFEFF4',
    text: dark ? '#F5F5F7' : '#111113',
    sub: dark ? '#98989F' : '#6E6E73',
    brand: dark ? '#14C7B4' : '#10B6A4',
    brandSoft: dark ? '#2E14C7B4' : '#2210B6A4',
    orange: dark ? '#FF9F0A' : '#FF9500',
    orangeSoft: dark ? '#2EFF9F0A' : '#24FF9500',
    red: dark ? '#FF453A' : '#FF3B30',
    redSoft: dark ? '#2EFF453A' : '#1EFF3B30',
    divider: dark ? '#1EFFFFFF' : '#1A3C3C43'
  };
}

function digitsOnly(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length && out.length < 16; i++) {
    const ch = raw.charAt(i);
    if (ch >= '0' && ch <= '9') {
      out += ch;
    }
  }
  return out;
}

function formatDuration(totalSeconds: number): string {
  const sec = Math.max(0, Math.floor(totalSeconds));
  const h = String(Math.floor(sec / 3600)).padStart(2, '0');
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, '0');
  const s = String(sec % 60).padStart(2, '0');
  return `${h}:${m}:${s}`;
}

@Entry
@Component
struct Index {
  @State private status: CoreStatus = createEmptyCoreStatus();
  @State private tokenInput: string = '';
  @State private latestLog: string = '暂无日志';
  @State private exportNotice: string = '';
  @State private nowMs: number = Date.now();
  @State private dark: boolean = false;
  @State private p: Palette = getPalette(false);

  @State private showLogModal: boolean = false;
  @State private logLinesText: string = '暂无运行日志';

  @State private showKeepAliveModal: boolean = false;
  @State private keepAliveContinuous: boolean = true;
  @State private keepAliveLocation: boolean = false;
  @State private keepAlivePiP: boolean = false;
  @State private busy: boolean = false;

  private pollTimer: number = 0;
  private noticeTimer: number = 0;
  private coreService?: CoreService;
  private uiAbilityContext?: common.UIAbilityContext;

  aboutToAppear(): void {
    this.uiAbilityContext = getContext(this) as common.UIAbilityContext;
    const storedService = AppStorage.get<CoreService>('coreService');
    this.coreService = storedService ?? new CoreService(this.uiAbilityContext);
    this.dark = this.uiAbilityContext.config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    this.p = getPalette(this.dark);

    this.keepAliveContinuous = this.coreService.isBackgroundKeepAliveEnabled();
    this.keepAliveLocation = this.coreService.isSimulatedLocationEnabled();
    this.keepAlivePiP = this.coreService.isPictureInPictureEnabled();

    this.loadSavedToken();
    this.refreshState();
    this.startPolling();
  }

  aboutToDisappear(): void {
    if (this.pollTimer !== 0) {
      clearInterval(this.pollTimer);
      this.pollTimer = 0;
    }
    if (this.noticeTimer !== 0) {
      clearTimeout(this.noticeTimer);
      this.noticeTimer = 0;
    }
  }

  private startPolling(): void {
    if (this.pollTimer !== 0) {
      return;
    }
    this.pollTimer = setInterval((): void => {
      this.refreshState();
    }, 1000);
  }

  private refreshState(): void {
    if (this.uiAbilityContext === undefined || this.coreService === undefined) {
      return;
    }
    const nextDark = this.uiAbilityContext.config.colorMode === ConfigurationConstant.ColorMode.COLOR_MODE_DARK;
    if (nextDark !== this.dark) {
      this.dark = nextDark;
      this.p = getPalette(nextDark);
    }
    this.status = this.coreService.readStatus();
    this.nowMs = Date.now();
    const latest = AppLog.latestLine(this.uiAbilityContext);
    this.latestLog = latest.length > 0 ? latest : '暂无日志';
  }

  private loadSavedToken(): void {
    if (this.uiAbilityContext === undefined || !SecretStore.enrolled(this.uiAbilityContext)) {
      return;
    }
    SecretStore.readAll(this.uiAbilityContext).then((payload): void => {
      if (Bootstrap.isValidToken(payload.token)) {
        this.tokenInput = payload.token;
      }
    }).catch((): void => {});
  }

  private showNotice(message: string): void {
    this.exportNotice = message;
    if (this.noticeTimer !== 0) {
      clearTimeout(this.noticeTimer);
    }
    this.noticeTimer = setTimeout((): void => {
      this.exportNotice = '';
      this.noticeTimer = 0;
    }, 3500);
  }

  private clearIdleError(): void {
    if (!this.status.running && this.status.lastError.length > 0 && this.uiAbilityContext !== undefined) {
      CoreStatusStore.clearLastError(this.uiAbilityContext);
      this.status.lastError = '';
    }
  }

  private async readClipboardIntoToken(): Promise<void> {
    if (this.status.running) {
      return;
    }
    try {
      const board = pasteboard.getSystemPasteboard();
      const data = await board.getData();
      const raw = data.getPrimaryText();
      const cleaned = digitsOnly(raw);
      if (cleaned.length === 0) {
        promptAction.showToast({ message: '剪贴板中没有有效数字' });
        return;
      }
      this.tokenInput = cleaned;
      this.clearIdleError();
    } catch (_) {
      promptAction.showToast({ message: '无法读取剪贴板' });
    }
  }

  private async reauthorizeVpn(): Promise<void> {
    if (this.busy || this.coreService === undefined) {
      return;
    }
    this.busy = true;
    try {
      await this.coreService.start('', false, true);
      this.refreshState();
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      promptAction.showToast({ message: `重新授权失败：${msg}` });
    } finally {
      this.busy = false;
    }
  }

  private async handleConnectToggle(): Promise<void> {
    if (this.busy || this.coreService === undefined || this.uiAbilityContext === undefined) {
      return;
    }
    this.busy = true;
    try {
      if (this.status.running) {
        await this.coreService.stop();
        this.refreshState();
        return;
      }
      const token = this.tokenInput.trim();
      if (!Bootstrap.isValidToken(token)) {
        promptAction.showToast({ message: '请输入 16 位非零开头的数字 Token' });
        return;
      }
      const enrolled = SecretStore.enrolled(this.uiAbilityContext);
      let existing = '';
      if (enrolled) {
        try {
          existing = (await SecretStore.readAll(this.uiAbilityContext)).token;
        } catch (_) {
        }
      }
      const changingToken = enrolled && token !== existing;
      const launchToken = (!enrolled || changingToken) ? token : '';
      await this.coreService.start(launchToken, changingToken, true);
      this.refreshState();
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      promptAction.showToast({ message: `启动失败：${msg}` });
    } finally {
      this.busy = false;
    }
  }

  private async triggerLogExport(): Promise<void> {
    if (this.uiAbilityContext === undefined) {
      return;
    }
    try {
      const exported = await new LogExportService(this.uiAbilityContext).export();
      if (exported) {
        this.showNotice('已导出 fastp2p.log');
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      this.showNotice(`导出日志失败：${msg}`);
    }
  }

  private openLogViewer(): void {
    if (this.uiAbilityContext === undefined) {
      return;
    }
    const lines = AppLog.readLines(this.uiAbilityContext, 200);
    this.logLinesText = lines.length === 0 ? '暂无运行日志' : lines.join('\n');
    this.showKeepAliveModal = false;
    this.showLogModal = true;
  }

  private isGwOnline(): boolean {
    return this.status.running && this.status.state === 2;
  }

  private isGwReconnecting(): boolean {
    return this.status.running && this.status.state === 3;
  }

  private isGwConnecting(): boolean {
    return this.status.running && !this.isGwOnline() && !this.isGwReconnecting();
  }

  private headerSubtitle(): string {
    if (this.status.tunMode.length > 0) {
      return this.status.tunMode;
    }
    if (this.isGwOnline()) {
      return '直连模式 · 端口转发 / SOCKS5';
    }
    return '端口转发 / SOCKS5 · 按需系统 VPN';
  }

  private keepAliveActiveCount(): number {
    let n = 0;
    if (this.keepAliveContinuous) n++;
    if (this.keepAliveLocation) n++;
    if (this.keepAlivePiP) n++;
    return n;
  }

  private uptimeText(): string {
    if (this.status.connectedAtMs <= 0) {
      return '00:00:00';
    }
    return formatDuration((this.nowMs - this.status.connectedAtMs) / 1000);
  }

  private sdwanMetricText(): string {
    if (this.status.sdwanIp.length === 0) {
      return '未下发';
    }
    return this.status.dnsMountedLive ? `${this.status.sdwanIp} · DNS` : this.status.sdwanIp;
  }

  @Builder
  private KeepAliveSheet() {
    Column({ space: 14 }) {
      Text('后台保活策略')
        .fontSize(18)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.p.text)
        .width('100%')

      Text('鸿蒙系统对后台网络进程管控较严格，建议开启长时任务保活；锁屏或无 VPN 转发场景可按需叠加以下增强项。')
        .fontSize(12)
        .fontColor(this.p.sub)
        .width('100%')

      Row() {
        Column({ space: 2 }) {
          Text('长时任务 + 实况窗保活')
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.p.text)
          Text('申请 dataTransfer 长时任务并每 10 秒刷新实况窗')
            .fontSize(12)
            .fontColor(this.p.sub)
        }.layoutWeight(1).alignItems(HorizontalAlign.Start)

        Toggle({ type: ToggleType.Switch, isOn: this.keepAliveContinuous })
          .selectedColor(this.p.brand)
          .onChange((isOn: boolean): void => {
            this.keepAliveContinuous = isOn;
            this.coreService?.setBackgroundKeepAliveEnabled(isOn);
          })
      }.width('100%').padding(12).backgroundColor(this.p.card2).borderRadius(12)

      Row() {
        Column({ space: 2 }) {
          Text('低功耗后台定位保活')
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.p.text)
          Text('每 2 小时超低功耗位置心跳，需授予「始终允许」')
            .fontSize(12)
            .fontColor(this.p.sub)
        }.layoutWeight(1).alignItems(HorizontalAlign.Start)

        Toggle({ type: ToggleType.Switch, isOn: this.keepAliveLocation })
          .selectedColor(this.p.brand)
          .onChange((isOn: boolean): void => {
            this.keepAliveLocation = isOn;
            this.coreService?.setSimulatedLocationEnabled(isOn);
          })
      }.width('100%').padding(12).backgroundColor(this.p.card2).borderRadius(12)

      Row() {
        Column({ space: 2 }) {
          Text('退后台画中画（PiP）小窗')
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.p.text)
          Text('退回桌面时自动弹出轻量状态小窗，防止被系统冻结')
            .fontSize(12)
            .fontColor(this.p.sub)
        }.layoutWeight(1).alignItems(HorizontalAlign.Start)

        Toggle({ type: ToggleType.Switch, isOn: this.keepAlivePiP })
          .selectedColor(this.p.brand)
          .onChange((isOn: boolean): void => {
            this.keepAlivePiP = isOn;
            const uiCtx = AppStorage.get<UIContext>('mainUIContext');
            if (uiCtx !== undefined) {
              this.coreService?.setPictureInPictureEnabled(isOn, uiCtx);
            }
          })
      }.width('100%').padding(12).backgroundColor(this.p.card2).borderRadius(12)

      Button('完成')
        .width('100%')
        .height(44)
        .fontSize(15)
        .fontWeight(FontWeight.Bold)
        .fontColor(Color.White)
        .backgroundColor(this.p.brand)
        .borderRadius(12)
        .onClick((): void => {
          this.showKeepAliveModal = false;
        })
    }
    .width('100%')
    .padding(20)
    .backgroundColor(this.p.card)
  }

  @Builder
  private LogViewerSheet() {
    Column({ space: 12 }) {
      Row() {
        Text('运行日志')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.p.text)
          .layoutWeight(1)
        Text('清空')
          .fontSize(13)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.p.red)
          .padding({ left: 10, right: 10, top: 6, bottom: 6 })
          .onClick((): void => {
            if (this.uiAbilityContext !== undefined) {
              AppLog.clear(this.uiAbilityContext);
              this.logLinesText = '暂无运行日志';
              this.latestLog = '暂无日志';
            }
          })
        Text('导出')
          .fontSize(13)
          .fontWeight(FontWeight.Bold)
          .fontColor(this.p.brand)
          .padding({ left: 10, right: 10, top: 6, bottom: 6 })
          .onClick((): void => {
            this.showLogModal = false;
            this.triggerLogExport();
          })
      }.width('100%')

      Scroll() {
        Text(this.logLinesText)
          .fontSize(12)
          .fontColor(this.p.text)
          .fontFamily('monospace')
          .copyOption(CopyOptions.LocalDevice)
          .width('100%')
      }
      .layoutWeight(1)
      .width('100%')
      .backgroundColor(this.p.card2)
      .borderRadius(12)
      .padding(12)
      .align(Alignment.TopStart)

      Button('关闭')
        .width('100%')
        .height(42)
        .fontSize(14)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.p.text)
        .backgroundColor(this.p.field)
        .borderRadius(12)
        .onClick((): void => {
          this.showLogModal = false;
        })
    }
    .width('100%')
    .height('75%')
    .padding(20)
    .backgroundColor(this.p.card)
  }

  build() {
    Scroll() {
      Column({ space: 14 }) {
        // 1. Header
        Row() {
          Image($r('app.media.fastp2p_logo'))
            .width(42)
            .height(42)
            .objectFit(ImageFit.Contain)
            .margin({ right: 12 })

          Column({ space: 2 }) {
            Text('FastP2P')
              .fontSize(21)
              .fontWeight(FontWeight.Bold)
              .fontColor(this.p.text)
            Text(this.headerSubtitle())
              .fontSize(12)
              .fontColor(this.p.sub)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          .layoutWeight(1)
          .alignItems(HorizontalAlign.Start)

          Text(this.keepAliveActiveCount() > 0 ? `保活 · ${this.keepAliveActiveCount()}` : '保活设置')
            .fontSize(12)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.keepAliveActiveCount() > 0 ? this.p.brand : this.p.sub)
            .backgroundColor(this.keepAliveActiveCount() > 0 ? this.p.brandSoft : this.p.card)
            .borderRadius(12)
            .padding({ left: 11, right: 11, top: 6, bottom: 6 })
            .onClick((): void => {
              this.showLogModal = false;
              this.showKeepAliveModal = true;
            })
            .bindSheet($$this.showKeepAliveModal, this.KeepAliveSheet(), {
              height: SheetSize.FIT_CONTENT,
              dragBar: true,
              showClose: false,
              backgroundColor: this.p.card
            })
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)

        // 2. Status Card
        Column({ space: 12 }) {
          Row() {
            Stack() {
              if (this.isGwConnecting() || this.isGwReconnecting()) {
                LoadingProgress()
                  .width(26)
                  .height(26)
                  .color(this.p.orange)
              } else if (this.isGwOnline()) {
                Text('✓')
                  .fontSize(20)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.p.brand)
              } else if (this.status.lastError.length > 0) {
                Text('!')
                  .fontSize(20)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.p.red)
              } else {
                Text('○')
                  .fontSize(20)
                  .fontWeight(FontWeight.Bold)
                  .fontColor(this.p.sub)
              }
            }
            .width(52)
            .height(52)
            .borderRadius(26)
            .backgroundColor(
              this.isGwOnline() ? this.p.brandSoft
                : (this.isGwConnecting() || this.isGwReconnecting()) ? this.p.orangeSoft
                : this.status.lastError.length > 0 ? this.p.redSoft : this.p.field
            )
            .margin({ right: 14 })

            Column({ space: 3 }) {
              Text(
                this.isGwOnline() ? '已连接'
                  : this.isGwReconnecting() ? '未连接（重连中）'
                  : this.isGwConnecting() ? '正在连接…' : '未连接'
              )
                .fontSize(20)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.p.text)

              Text(
                this.isGwOnline()
                  ? (this.status.tunMode.length > 0 ? `已连接网关 · ${this.status.tunMode}` : '已连接网关 · 端口转发 / SOCKS5')
                  : this.isGwReconnecting() ? '与网关连接中断，正在自动重连…'
                  : this.isGwConnecting() ? '正在拨号并等待网关鉴权上线…'
                  : this.status.lastError.length > 0 ? '网关连接失败，请检查 Token 后重试'
                  : Bootstrap.isValidToken(this.tokenInput) ? '尚未连接网关，点击下方按钮开始连接' : '输入 16 位 Token 后点击连接'
              )
                .fontSize(12)
                .fontColor(this.p.sub)
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)

          if (this.status.lastError.length > 0 && !this.isGwOnline()) {
            Text(this.status.lastError)
              .width('100%')
              .fontSize(12)
              .fontColor(this.p.red)
              .backgroundColor(this.p.redSoft)
              .borderRadius(12)
              .padding({ left: 12, right: 12, top: 10, bottom: 10 })
          }

          if (this.status.running && this.status.vpnPermissionPending) {
            Button('授权系统 VPN（启用异地组网）')
              .width('100%')
              .height(42)
              .fontSize(14)
              .fontWeight(FontWeight.Bold)
              .fontColor(Color.White)
              .backgroundColor(this.p.orange)
              .borderRadius(12)
              .onClick((): void => {
                this.reauthorizeVpn();
              })
          }

          if (this.isGwOnline()) {
            Divider().color(this.p.divider).strokeWidth(1)

            Column({ space: 10 }) {
              Row({ space: 10 }) {
                Column({ space: 3 }) {
                  Text('节点名称').fontSize(12).fontColor(this.p.sub).width('100%')
                  Text(this.status.nodeName.length > 0 ? this.status.nodeName : '-')
                    .fontSize(14)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(this.p.text)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                .layoutWeight(1)
                .backgroundColor(this.p.card2)
                .borderRadius(12)
                .padding({ left: 12, right: 12, top: 10, bottom: 10 })
                .alignItems(HorizontalAlign.Start)

                Column({ space: 3 }) {
                  Text('在线时长').fontSize(12).fontColor(this.p.sub).width('100%')
                  Text(this.uptimeText())
                    .fontSize(14)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(this.p.text)
                    .fontFamily('monospace')
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                .layoutWeight(1)
                .backgroundColor(this.p.card2)
                .borderRadius(12)
                .padding({ left: 12, right: 12, top: 10, bottom: 10 })
                .alignItems(HorizontalAlign.Start)
              }.width('100%')

              Row({ space: 10 }) {
                Column({ space: 3 }) {
                  Text('SD-WAN 地址').fontSize(12).fontColor(this.p.sub).width('100%')
                  Text(this.sdwanMetricText())
                    .fontSize(14)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(this.p.text)
                    .fontFamily('monospace')
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                .layoutWeight(1)
                .backgroundColor(this.p.card2)
                .borderRadius(12)
                .padding({ left: 12, right: 12, top: 10, bottom: 10 })
                .alignItems(HorizontalAlign.Start)

                Column({ space: 3 }) {
                  Text('业务端口').fontSize(12).fontColor(this.p.sub).width('100%')
                  Text(this.status.publicPort > 0 ? String(this.status.publicPort) : '-')
                    .fontSize(14)
                    .fontWeight(FontWeight.Bold)
                    .fontColor(this.p.text)
                    .fontFamily('monospace')
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                    .width('100%')
                }
                .layoutWeight(1)
                .backgroundColor(this.p.card2)
                .borderRadius(12)
                .padding({ left: 12, right: 12, top: 10, bottom: 10 })
                .alignItems(HorizontalAlign.Start)
              }.width('100%')
            }.width('100%')
          }
        }
        .width('100%')
        .backgroundColor(this.p.card)
        .borderRadius(18)
        .padding(18)

        // 3. Token Card
        Column({ space: 10 }) {
          Row() {
            Text('安装 Token')
              .fontSize(12)
              .fontWeight(FontWeight.Bold)
              .fontColor(this.p.sub)
              .layoutWeight(1)
            Text(`${this.tokenInput.length} / 16`)
              .fontSize(12)
              .fontFamily('monospace')
              .fontColor(Bootstrap.isValidToken(this.tokenInput) ? this.p.brand : this.p.sub)
          }.width('100%')

          Row() {
            TextInput({ text: this.tokenInput, placeholder: '请输入 16 位数字 Token' })
              .layoutWeight(1)
              .type(InputType.Number)
              .maxLength(16)
              .fontSize(15)
              .fontFamily('monospace')
              .fontColor(this.p.text)
              .placeholderColor(this.p.sub)
              .backgroundColor(Color.Transparent)
              .enabled(!this.status.running)
              .opacity(this.status.running ? 0.65 : 1.0)
              .onChange((val: string): void => {
                const cleaned = digitsOnly(val);
                if (cleaned !== this.tokenInput) {
                  this.tokenInput = cleaned;
                  this.clearIdleError();
                }
              })

            if (this.status.running) {
              Text('已锁定')
                .fontSize(12)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.p.sub)
                .padding({ left: 10, right: 10, top: 7, bottom: 7 })
            } else if (this.tokenInput.length > 0) {
              Text('清空')
                .fontSize(12)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.p.red)
                .backgroundColor(this.p.redSoft)
                .borderRadius(8)
                .padding({ left: 10, right: 10, top: 7, bottom: 7 })
                .onClick((): void => {
                  this.tokenInput = '';
                })
            } else {
              PasteButton({ text: PasteDescription.PASTE, buttonType: ButtonType.Normal })
                .fontSize(12)
                .fontColor(this.p.brand)
                .backgroundColor(this.p.brandSoft)
                .borderRadius(8)
                .padding({ left: 10, right: 10, top: 7, bottom: 7 })
                .onClick((_event: ClickEvent, result: PasteButtonOnClickResult): void => {
                  if (result === PasteButtonOnClickResult.SUCCESS) {
                    this.readClipboardIntoToken();
                  } else {
                    promptAction.showToast({ message: '剪贴板访问未授权' });
                  }
                })
            }
          }
          .width('100%')
          .backgroundColor(this.p.field)
          .borderRadius(12)
          .padding({ left: 10, right: 8, top: 4, bottom: 4 })

          Text(
            this.status.running ? '连接期间已锁定 Token，断开后可修改。'
              : this.tokenInput.length === 0 ? '请输入网关控制台分配的 16 位数字 Token。'
              : Bootstrap.isValidToken(this.tokenInput) ? 'Token 格式有效，点击下方「连接」接入网关。'
              : 'Token 必须为 16 位非零开头的数字。'
          )
            .fontSize(12)
            .fontColor(
              this.status.running || this.tokenInput.length === 0 ? this.p.sub
                : Bootstrap.isValidToken(this.tokenInput) ? this.p.brand : this.p.orange
            )
            .width('100%')
        }
        .width('100%')
        .backgroundColor(this.p.card)
        .borderRadius(18)
        .padding(16)

        // 4. Connect Button
        Button(this.busy ? (this.status.running ? '正在断开…' : '正在启动…') : (this.status.running ? '断开连接' : '连接'))
          .width('100%')
          .height(52)
          .fontSize(16)
          .fontWeight(FontWeight.Bold)
          .fontColor(Color.White)
          .backgroundColor(
            this.status.running
              ? (this.isGwOnline() ? this.p.red : this.p.orange)
              : this.p.brand
          )
          .opacity(!this.busy && (this.status.running || Bootstrap.isValidToken(this.tokenInput)) ? 1.0 : 0.45)
          .enabled(!this.busy && (this.status.running || Bootstrap.isValidToken(this.tokenInput)))
          .borderRadius(16)
          .onClick((): void => {
            this.handleConnectToggle();
          })

        // 5. Log Card
        Row() {
          Row() {
            Text('>_')
              .width(32)
              .height(32)
              .textAlign(TextAlign.Center)
              .fontSize(12)
              .fontWeight(FontWeight.Bold)
              .fontFamily('monospace')
              .fontColor(this.p.sub)
              .backgroundColor(this.p.field)
              .borderRadius(8)
              .margin({ right: 10 })

            Column({ space: 2 }) {
              Text('运行日志')
                .fontSize(14)
                .fontWeight(FontWeight.Bold)
                .fontColor(this.p.text)
              Text(this.latestLog)
                .fontSize(12)
                .fontColor(this.p.sub)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
          }
          .layoutWeight(1)
          .onClick((): void => {
            this.openLogViewer();
          })

          Text('导出')
            .fontSize(12)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.p.brand)
            .backgroundColor(this.p.brandSoft)
            .borderRadius(8)
            .padding({ left: 12, right: 12, top: 7, bottom: 7 })
            .margin({ left: 10 })
            .onClick((): void => {
              this.triggerLogExport();
            })
        }
        .width('100%')
        .backgroundColor(this.p.card)
        .borderRadius(18)
        .padding({ left: 16, right: 16, top: 14, bottom: 14 })
        .alignItems(VerticalAlign.Center)
        .bindSheet($$this.showLogModal, this.LogViewerSheet(), {
          height: SheetSize.LARGE,
          dragBar: true,
          showClose: false,
          backgroundColor: this.p.card
        })

        // 6. Export Notice
        if (this.exportNotice.length > 0) {
          Text(this.exportNotice)
            .width('100%')
            .textAlign(TextAlign.Center)
            .fontSize(12)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.p.brand)
            .backgroundColor(this.p.brandSoft)
            .borderRadius(12)
            .padding({ left: 14, right: 14, top: 10, bottom: 10 })
        }
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 18, bottom: 28 })
    }
    .width('100%')
    .height('100%')
    .backgroundColor(this.p.bg)
    .align(Alignment.Top)
  }
}

import common from '@ohos.app.ability.common';
import { fileIo, picker } from '@kit.CoreFileKit';
import { AppLog } from './AppLog';

const LOG_FILES: string[] = ['fastp2p.log', 'fastp2p.log.0'];

export class LogExportService {
  private context: common.UIAbilityContext;

  constructor(context: common.UIAbilityContext) {
    this.context = context;
  }

  async export(): Promise<boolean> {
    const availableFiles = LOG_FILES.filter((relativePath: string): boolean => {
      try {
        return fileIo.accessSync(`${this.context.filesDir}/${relativePath}`);
      } catch (_) {
        return false;
      }
    });
    if (availableFiles.length === 0) {
      throw new Error('暂无可导出的日志文件');
    }

    const options = new picker.DocumentSaveOptions();
    options.newFileNames = [AppLog.EXPORT_FILENAME];
    options.fileSuffixChoices = ['日志文件|.log'];

    const documentPicker = new picker.DocumentViewPicker(this.context);
    const result = await documentPicker.save(options);
    if (result.length === 0) {
      return false;
    }

    let diagnostics = `FastP2P HarmonyOS diagnostics\nGenerated: ${new Date().toISOString()}\n`;
    for (const relativePath of availableFiles) {
      const sourcePath = `${this.context.filesDir}/${relativePath}`;
      diagnostics += `\n===== ${relativePath} =====\n${this.maskSensitive(fileIo.readTextSync(sourcePath))}`;
    }

    let destinationFile: fileIo.File | undefined = undefined;
    try {
      destinationFile = fileIo.openSync(result[0], fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.TRUNC);
      fileIo.writeSync(destinationFile.fd, diagnostics);
    } catch (error) {
      throw new Error(`写入日志文件失败: ${String(error)}`);
    } finally {
      if (destinationFile !== undefined) {
        try {
          fileIo.closeSync(destinationFile.fd);
        } catch (_) {
        }
      }
    }
    return true;
  }

  private maskSensitive(value: string): string {
    return value.replace(/(token|password|authorization)(\s*[:=]\s*)[^\s,;}]+/gi, '$1$2*******');
  }
}

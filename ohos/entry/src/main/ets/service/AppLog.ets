import common from '@ohos.app.ability.common';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';

const DOMAIN = 0x0;
const TAG = 'FastP2P-Log';
const LOG_FILE = 'fastp2p.log';
const OLD_LOG_FILE = 'fastp2p.log.0';
const MAX_LOG_BYTES = 512 * 1024;

export class AppLog {
  static readonly EXPORT_FILENAME: string = 'fastp2p.log';

  private static formatTime(): string {
    const d = new Date();
    const pad = (n: number): string => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
      `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  private static appendLine(filesDir: string, level: string, message: string): void {
    const line = `${AppLog.formatTime()} [${level}] ${message}\n`;
    const logPath = `${filesDir}/${LOG_FILE}`;
    const oldPath = `${filesDir}/${OLD_LOG_FILE}`;
    try {
      if (fileIo.accessSync(logPath)) {
        const stat = fileIo.statSync(logPath);
        if (stat.size >= MAX_LOG_BYTES) {
          if (fileIo.accessSync(oldPath)) {
            fileIo.unlinkSync(oldPath);
          }
          fileIo.renameSync(logPath, oldPath);
        }
      }
      const file = fileIo.openSync(logPath,
        fileIo.OpenMode.CREATE | fileIo.OpenMode.READ_WRITE | fileIo.OpenMode.APPEND);
      try {
        fileIo.writeSync(file.fd, line);
      } finally {
        fileIo.closeSync(file.fd);
      }
    } catch (error) {
      hilog.warn(DOMAIN, TAG, 'Failed to append log: %{public}s', String(error));
    }
  }

  static info(context: common.Context, message: string): void {
    hilog.info(DOMAIN, TAG, '%{public}s', message);
    AppLog.appendLine(context.filesDir, 'INFO', message);
  }

  static warning(context: common.Context, message: string, error?: Object): void {
    const full = error !== undefined ? `${message}: ${String(error)}` : message;
    hilog.warn(DOMAIN, TAG, '%{public}s', full);
    AppLog.appendLine(context.filesDir, 'WARN', full);
  }

  static infoByDir(filesDir: string, message: string): void {
    hilog.info(DOMAIN, TAG, '%{public}s', message);
    AppLog.appendLine(filesDir, 'INFO', message);
  }

  static warningByDir(filesDir: string, message: string): void {
    hilog.warn(DOMAIN, TAG, '%{public}s', message);
    AppLog.appendLine(filesDir, 'WARN', message);
  }

  static readLines(context: common.Context, maxLines: number = 200): string[] {
    const logPath = `${context.filesDir}/${LOG_FILE}`;
    try {
      if (!fileIo.accessSync(logPath)) {
        return [];
      }
      const content = fileIo.readTextSync(logPath);
      if (content.length === 0) {
        return [];
      }
      const lines = content.split('\n').filter((line: string): boolean => line.trim().length > 0);
      if (lines.length <= maxLines) {
        return lines;
      }
      return lines.slice(lines.length - maxLines);
    } catch (_) {
      return [];
    }
  }

  static latestLine(context: common.Context): string {
    const lines = AppLog.readLines(context, 1);
    return lines.length > 0 ? lines[0] : '';
  }

  static clear(context: common.Context): void {
    const paths: string[] = [
      `${context.filesDir}/${LOG_FILE}`,
      `${context.filesDir}/${OLD_LOG_FILE}`
    ];
    for (const p of paths) {
      try {
        if (fileIo.accessSync(p)) {
          fileIo.unlinkSync(p);
        }
      } catch (_) {
      }
    }
  }
}

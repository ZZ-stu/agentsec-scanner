import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { app, BrowserWindow, dialog, ipcMain, nativeTheme, shell, type IpcMainInvokeEvent } from 'electron';

import type {
  BatchRemediationPreview,
  ClearCacheOutcome,
  EngineDiagnostics,
  FindingPreview,
  McpDisablePreview,
  OllamaProbeResult,
  PruneTrustOutcome,
  QuarantineItem,
  RemediationPlan,
  RemediationPreview,
  RemediationTransaction,
  RemoveTrustOutcome,
  ReportExportPayload,
  ResolvedFindingPath,
  RuleCatalogItem,
  SarifExportOutcome,
  SarifExportPayload,
  ScanResult,
  TargetSummary,
  TrustEntry,
  TrustFindingOutcome,
} from '../shared/contracts';
import {
  findingIdSchema,
  findingIdsSchema,
  ollamaBaseUrlSchema,
  planIdSchema,
  reportExportOptionsSchema,
  scanIdSchema,
  scanOptionsSchema,
  targetIdSchema,
  transactionIdSchema,
  trustEntryIdSchema,
  trustScopeSchema,
  windowThemePreferenceSchema,
} from '../shared/schemas';
import { WorkerClient } from './worker-client';

const CHANNELS = {
  discover: 'agentsec:discover',
  choose: 'agentsec:choose-target',
  scan: 'agentsec:scan',
  exportSarif: 'agentsec:export-sarif',
  exportReport: 'agentsec:export-report',
  listRules: 'agentsec:list-rules',
  chooseExclusionDir: 'agentsec:choose-exclusion-dir',
  cancel: 'agentsec:cancel-scan',
  plan: 'agentsec:plan-fixes',
  planMcpDisable: 'agentsec:plan-mcp-disable',
  previewRemediation: 'agentsec:preview-remediation',
  previewBatchRemediation: 'agentsec:preview-batch-remediation',
  planSelectedFixes: 'agentsec:plan-selected-fixes',
  previewFinding: 'agentsec:preview-finding',
  revealFinding: 'agentsec:reveal-finding',
  apply: 'agentsec:apply-fixes',
  rollback: 'agentsec:rollback',
  listQuarantine: 'agentsec:list-quarantine',
  restoreQuarantine: 'agentsec:restore-quarantine',
  purgeQuarantine: 'agentsec:purge-quarantine',
  listTrust: 'agentsec:list-trust',
  trustFinding: 'agentsec:trust-finding',
  removeTrust: 'agentsec:remove-trust',
  pruneTrust: 'agentsec:prune-trust',
  confirmBaselineDrift: 'agentsec:confirm-baseline-drift',
  history: 'agentsec:history',
  scanHistory: 'agentsec:scan-history',
  setWindowTheme: 'agentsec:set-window-theme',
  getDiagnostics: 'agentsec:get-diagnostics',
  clearScanCache: 'agentsec:clear-scan-cache',
  probeOllama: 'agentsec:probe-ollama',
  openDataDir: 'agentsec:open-data-dir',
  event: 'agentsec:event',
} as const;

let mainWindow: BrowserWindow | undefined;
let workerClient: WorkerClient | undefined;
let currentThemePreference: 'light' | 'dark' | 'system' = 'light';

const TITLE_BAR_HEIGHT = 44;

const applyNativeWindowChrome = (preference: 'light' | 'dark' | 'system'): void => {
  currentThemePreference = preference;
  nativeTheme.themeSource = preference;
  const effectiveDark = preference === 'system' ? nativeTheme.shouldUseDarkColors : preference === 'dark';
  if (!mainWindow || mainWindow.isDestroyed()) return;
  mainWindow.setBackgroundColor(effectiveDark ? '#080e1a' : '#f2f6fb');
  if (process.platform === 'win32') {
    mainWindow.setTitleBarOverlay({
      color: '#00000000',
      symbolColor: effectiveDark ? '#cbd5e1' : '#334155',
      height: TITLE_BAR_HEIGHT,
    });
  }
};

const packagedRendererUrl = (): string =>
  pathToFileURL(path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`)).href;

const preferredDevServerUrl = (): string | undefined => {
  if (!MAIN_WINDOW_VITE_DEV_SERVER_URL) return undefined;
  return MAIN_WINDOW_VITE_DEV_SERVER_URL.replace('://localhost:', '://127.0.0.1:');
};

const isTrustedDevUrl = (url: string): boolean => {
  if (!MAIN_WINDOW_VITE_DEV_SERVER_URL) return false;
  const loopbackUrl = preferredDevServerUrl()!;
  return url.startsWith(MAIN_WINDOW_VITE_DEV_SERVER_URL) || url.startsWith(loopbackUrl);
};

const isTrustedSender = (event: IpcMainInvokeEvent): boolean => {
  const senderUrl = event.senderFrame?.url;
  if (!senderUrl) return false;
  if (MAIN_WINDOW_VITE_DEV_SERVER_URL) return isTrustedDevUrl(senderUrl);
  const expected = packagedRendererUrl();
  return senderUrl === expected || senderUrl.startsWith(`${expected}#`);
};

const assertTrusted = (event: IpcMainInvokeEvent): void => {
  if (!isTrustedSender(event)) throw new Error('已拒绝来自非受信任界面的请求。');
};

const worker = (): WorkerClient => {
  if (!workerClient) throw new Error('扫描服务尚未就绪。');
  return workerClient;
};

const registerIpc = (): void => {
  ipcMain.handle(CHANNELS.discover, async (event): Promise<TargetSummary[]> => {
    assertTrusted(event);
    return worker().request<TargetSummary[]>({ operation: 'discover' });
  });
  ipcMain.handle(CHANNELS.choose, async (event): Promise<TargetSummary[] | null> => {
    assertTrusted(event);
    const options: Electron.OpenDialogOptions = {
      title: '选择智能体或包含多个智能体的目录',
      properties: ['openDirectory'],
      buttonLabel: '添加并识别目录',
    };
    const result = mainWindow
      ? await dialog.showOpenDialog(mainWindow, options)
      : await dialog.showOpenDialog(options);
    const rootPath = result.filePaths[0];
    if (result.canceled || !rootPath) return null;
    return worker().request<TargetSummary[]>({ operation: 'register-directory', rootPath });
  });
  ipcMain.handle(CHANNELS.scan, async (event, rawTargetId: unknown, rawOptions?: unknown): Promise<ScanResult> => {
    assertTrusted(event);
    const targetId = targetIdSchema.parse(rawTargetId);
    const options = rawOptions === undefined ? undefined : scanOptionsSchema.parse(rawOptions);
    return worker().request<ScanResult>({ operation: 'scan', targetId, ...(options ? { options } : {}) });
  });
  ipcMain.handle(CHANNELS.exportSarif, async (event, rawScanId: unknown): Promise<SarifExportOutcome> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const payload = await worker().request<SarifExportPayload>({ operation: 'export-sarif', scanId });
    const saveOptions: Electron.SaveDialogOptions = {
      title: '导出 SARIF 2.1.0 安全扫描报告',
      defaultPath: payload.suggestedFileName,
      buttonLabel: '导出报告',
      filters: [
        { name: 'SARIF 报告', extensions: ['sarif', 'json'] },
      ],
    };
    const dialogResult = mainWindow
      ? await dialog.showSaveDialog(mainWindow, saveOptions)
      : await dialog.showSaveDialog(saveOptions);
    if (dialogResult.canceled || !dialogResult.filePath) {
      return { exported: false };
    }
    await writeFile(dialogResult.filePath, payload.sarifJson, 'utf8');
    return { exported: true };
  });
  ipcMain.handle(CHANNELS.exportReport, async (event, rawScanId: unknown, rawOptions: unknown): Promise<SarifExportOutcome> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const options = reportExportOptionsSchema.parse(rawOptions);
    const payload = await worker().request<ReportExportPayload>({
      operation: 'export-report',
      scanId,
      format: options.format,
      redactPaths: options.redactPaths,
    });
    const filterMap: Record<ReportExportPayload['format'], Electron.FileFilter[]> = {
      html: [{ name: 'HTML 可视化报告', extensions: ['html'] }],
      markdown: [{ name: 'Markdown 审计摘要', extensions: ['md'] }],
      sarif: [{ name: 'SARIF 2.1.0 报告', extensions: ['sarif', 'json'] }],
      json: [{ name: 'JSON 结构化报告', extensions: ['json'] }],
    };
    const saveOptions: Electron.SaveDialogOptions = {
      title: '导出安全扫描报告',
      defaultPath: payload.suggestedFileName,
      buttonLabel: '导出报告',
      filters: filterMap[payload.format],
    };
    const dialogResult = mainWindow
      ? await dialog.showSaveDialog(mainWindow, saveOptions)
      : await dialog.showSaveDialog(saveOptions);
    if (dialogResult.canceled || !dialogResult.filePath) {
      return { exported: false };
    }
    await writeFile(dialogResult.filePath, payload.content, 'utf8');
    return { exported: true };
  });
  ipcMain.handle(CHANNELS.listRules, async (event): Promise<RuleCatalogItem[]> => {
    assertTrusted(event);
    return worker().request<RuleCatalogItem[]>({ operation: 'list-rules' });
  });
  ipcMain.handle(CHANNELS.chooseExclusionDir, async (event): Promise<string | null> => {
    assertTrusted(event);
    const options: Electron.OpenDialogOptions = {
      title: '选择要排除扫描的目录',
      properties: ['openDirectory'],
      buttonLabel: '加入排除列表',
    };
    const result = mainWindow
      ? await dialog.showOpenDialog(mainWindow, options)
      : await dialog.showOpenDialog(options);
    const chosen = result.filePaths[0];
    if (result.canceled || !chosen) return null;
    return chosen;
  });
  ipcMain.handle(CHANNELS.cancel, async (event): Promise<void> => {
    assertTrusted(event);
    worker().stop('扫描已取消。');
  });
  ipcMain.handle(CHANNELS.plan, async (event, rawScanId: unknown): Promise<RemediationPlan> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    return worker().request<RemediationPlan>({ operation: 'plan-fixes', scanId });
  });
  ipcMain.handle(CHANNELS.planMcpDisable, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<McpDisablePreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<McpDisablePreview>({ operation: 'plan-mcp-disable', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.previewRemediation, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<RemediationPreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<RemediationPreview>({ operation: 'preview-remediation', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.previewBatchRemediation, async (event, rawScanId: unknown): Promise<BatchRemediationPreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    return worker().request<BatchRemediationPreview>({ operation: 'preview-batch-remediation', scanId });
  });
  ipcMain.handle(CHANNELS.planSelectedFixes, async (event, rawScanId: unknown, rawFindingIds: unknown): Promise<RemediationPlan> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingIds = findingIdsSchema.parse(rawFindingIds);
    return worker().request<RemediationPlan>({ operation: 'plan-selected-fixes', scanId, findingIds });
  });
  ipcMain.handle(CHANNELS.previewFinding, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<FindingPreview> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<FindingPreview>({ operation: 'preview-finding', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.revealFinding, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<void> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    const resolved = await worker().request<ResolvedFindingPath>({ operation: 'resolve-finding-path', scanId, findingId });
    shell.showItemInFolder(resolved.absolutePath);
  });
  ipcMain.handle(CHANNELS.apply, async (event, rawPlanId: unknown): Promise<RemediationTransaction> => {
    assertTrusted(event);
    const planId = planIdSchema.parse(rawPlanId);
    return worker().request<RemediationTransaction>({ operation: 'apply-fixes', planId });
  });
  ipcMain.handle(CHANNELS.rollback, async (event, rawTransactionId: unknown): Promise<RemediationTransaction> => {
    assertTrusted(event);
    const transactionId = transactionIdSchema.parse(rawTransactionId);
    return worker().request<RemediationTransaction>({ operation: 'rollback', transactionId });
  });
  ipcMain.handle(CHANNELS.listQuarantine, async (event): Promise<QuarantineItem[]> => {
    assertTrusted(event);
    return worker().request<QuarantineItem[]>({ operation: 'list-quarantine' });
  });
  ipcMain.handle(
    CHANNELS.restoreQuarantine,
    async (event, rawTransactionId: unknown, rawAlsoTrust?: unknown, rawSourcePath?: unknown): Promise<RemediationTransaction> => {
      assertTrusted(event);
      const transactionId = transactionIdSchema.parse(rawTransactionId);
      const alsoTrust = rawAlsoTrust === true;
      const sourceRelativePath = typeof rawSourcePath === 'string' && rawSourcePath.trim()
        ? rawSourcePath.trim().slice(0, 2048)
        : undefined;
      return worker().request<RemediationTransaction>({
        operation: 'restore-quarantine',
        transactionId,
        alsoTrust,
        ...(sourceRelativePath ? { sourceRelativePath } : {}),
      });
    },
  );
  ipcMain.handle(
    CHANNELS.purgeQuarantine,
    async (event, rawTransactionId: unknown, rawSourcePath?: unknown): Promise<void> => {
      assertTrusted(event);
      const transactionId = transactionIdSchema.parse(rawTransactionId);
      const sourceRelativePath = typeof rawSourcePath === 'string' && rawSourcePath.trim()
        ? rawSourcePath.trim().slice(0, 2048)
        : undefined;
      await worker().request<{ ok: true }>({
        operation: 'purge-quarantine',
        transactionId,
        ...(sourceRelativePath ? { sourceRelativePath } : {}),
      });
    },
  );
  ipcMain.handle(CHANNELS.listTrust, async (event): Promise<TrustEntry[]> => {
    assertTrusted(event);
    return worker().request<TrustEntry[]>({ operation: 'list-trust' });
  });
  ipcMain.handle(CHANNELS.trustFinding, async (event, rawScanId: unknown, rawFindingId: unknown, rawScope: unknown): Promise<TrustFindingOutcome> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    const scope = trustScopeSchema.parse(rawScope);
    return worker().request<TrustFindingOutcome>({ operation: 'trust-finding', scanId, findingId, scope });
  });
  ipcMain.handle(CHANNELS.removeTrust, async (event, rawEntryId: unknown): Promise<RemoveTrustOutcome> => {
    assertTrusted(event);
    const entryId = trustEntryIdSchema.parse(rawEntryId);
    return worker().request<RemoveTrustOutcome>({ operation: 'remove-trust', entryId });
  });
  ipcMain.handle(CHANNELS.pruneTrust, async (event): Promise<PruneTrustOutcome> => {
    assertTrusted(event);
    return worker().request<PruneTrustOutcome>({ operation: 'prune-trust' });
  });
  ipcMain.handle(CHANNELS.confirmBaselineDrift, async (event, rawScanId: unknown, rawFindingId: unknown): Promise<ScanResult> => {
    assertTrusted(event);
    const scanId = scanIdSchema.parse(rawScanId);
    const findingId = findingIdSchema.parse(rawFindingId);
    return worker().request<ScanResult>({ operation: 'confirm-baseline-drift', scanId, findingId });
  });
  ipcMain.handle(CHANNELS.history, async (event): Promise<RemediationTransaction[]> => {
    assertTrusted(event);
    return worker().request<RemediationTransaction[]>({ operation: 'history' });
  });
  ipcMain.handle(CHANNELS.scanHistory, async (event, rawTargetId?: unknown): Promise<ScanResult[]> => {
    assertTrusted(event);
    const targetId = rawTargetId === undefined ? undefined : targetIdSchema.parse(rawTargetId);
    return worker().request<ScanResult[]>({ operation: 'scan-history', ...(targetId ? { targetId } : {}) });
  });
  ipcMain.handle(CHANNELS.setWindowTheme, async (event, rawTheme: unknown): Promise<void> => {
    assertTrusted(event);
    const preference = windowThemePreferenceSchema.parse(rawTheme);
    applyNativeWindowChrome(preference);
  });
  ipcMain.handle(CHANNELS.getDiagnostics, async (event): Promise<EngineDiagnostics> => {
    assertTrusted(event);
    return worker().request<EngineDiagnostics>({ operation: 'get-diagnostics' });
  });
  ipcMain.handle(CHANNELS.clearScanCache, async (event): Promise<ClearCacheOutcome> => {
    assertTrusted(event);
    return worker().request<ClearCacheOutcome>({ operation: 'clear-scan-cache' });
  });
  ipcMain.handle(CHANNELS.probeOllama, async (event, rawBaseUrl?: unknown): Promise<OllamaProbeResult> => {
    assertTrusted(event);
    const baseUrl = rawBaseUrl === undefined || rawBaseUrl === '' ? undefined : ollamaBaseUrlSchema.parse(rawBaseUrl);
    return worker().request<OllamaProbeResult>({
      operation: 'probe-ollama',
      ...(baseUrl ? { baseUrl } : {}),
    });
  });
  ipcMain.handle(CHANNELS.openDataDir, async (event): Promise<void> => {
    assertTrusted(event);
    const dataDir = path.join(app.getPath('userData'), 'scanner-data');
    await mkdir(dataDir, { recursive: true });
    await shell.openPath(dataDir);
  });
};

const createWindow = async (): Promise<void> => {
  nativeTheme.themeSource = currentThemePreference;
  const initialDark = currentThemePreference === 'system'
    ? nativeTheme.shouldUseDarkColors
    : currentThemePreference === 'dark';

  mainWindow = new BrowserWindow({
    width: 1260,
    height: 820,
    minWidth: 980,
    minHeight: 650,
    backgroundColor: initialDark ? '#080e1a' : '#f2f6fb',
    show: false,
    autoHideMenuBar: true,
    title: 'AgentSec Scanner',
    ...(process.platform === 'darwin' ? {
      titleBarStyle: 'hiddenInset' as const,
      trafficLightPosition: { x: 16, y: 15 },
    } : process.platform === 'win32' ? {
      titleBarStyle: 'hidden' as const,
      titleBarOverlay: {
        color: '#00000000',
        symbolColor: initialDark ? '#cbd5e1' : '#334155',
        height: TITLE_BAR_HEIGHT,
      },
    } : {}),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });
  if (process.platform === 'win32') {
    mainWindow.setMenuBarVisibility(false);
  }

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('https://agentsec.example/')) void shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    const trusted = MAIN_WINDOW_VITE_DEV_SERVER_URL
      ? isTrustedDevUrl(url)
      : url === packagedRendererUrl() || url.startsWith(`${packagedRendererUrl()}#`);
    if (!trusted) event.preventDefault();
  });
  const revealWindow = (): void => {
    if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.isVisible()) {
      mainWindow.show();
    }
  };
  mainWindow.once('ready-to-show', revealWindow);
  mainWindow.webContents.on('did-finish-load', revealWindow);

  const devServerUrl = preferredDevServerUrl();
  if (devServerUrl) {
    try {
      await mainWindow.loadURL(devServerUrl);
    } catch (error: unknown) {
      const code = (error as { code?: string } | null)?.code;
      const errno = (error as { errno?: number } | null)?.errno;
      if (code !== 'ERR_ABORTED' && errno !== -3) {
        throw error;
      }
    }
  } else {
    await mainWindow.loadFile(path.join(__dirname, `../renderer/${MAIN_WINDOW_VITE_NAME}/index.html`));
  }
};

app.whenReady().then(async () => {
  const distWorkerRoot = app.isPackaged
    ? path.join(process.resourcesPath, 'dist-worker')
    : path.join(app.getAppPath(), 'dist-worker');
  const workerPath = path.join(distWorkerRoot, 'worker.cjs');
  const deepPluginManifestPath = path.join(distWorkerRoot, 'deep-plugin', 'manifest.json');
  workerClient = new WorkerClient(
    workerPath,
    path.join(app.getPath('userData'), 'scanner-data'),
    (event) => mainWindow?.webContents.send(CHANNELS.event, event),
    deepPluginManifestPath,
  );
  registerIpc();
  nativeTheme.on('updated', () => {
    if (currentThemePreference === 'system') {
      applyNativeWindowChrome('system');
    }
  });
  await createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) void createWindow();
  });
}).catch((error: unknown) => {
  console.error(error);
  app.quit();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => workerClient?.stop());

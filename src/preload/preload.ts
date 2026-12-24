import { contextBridge, ipcRenderer } from 'electron';

import type { DesktopBridge, DesktopEvent } from '../shared/contracts';

const bridge: DesktopBridge = {
  discoverTargets: () => ipcRenderer.invoke('agentsec:discover'),
  chooseTarget: () => ipcRenderer.invoke('agentsec:choose-target'),
  startScan: (targetId, options) => ipcRenderer.invoke('agentsec:scan', targetId, options),
  exportSarif: (scanId) => ipcRenderer.invoke('agentsec:export-sarif', scanId),
  exportReport: (scanId, options) => ipcRenderer.invoke('agentsec:export-report', scanId, options),
  listRules: () => ipcRenderer.invoke('agentsec:list-rules'),
  chooseExclusionDirectory: () => ipcRenderer.invoke('agentsec:choose-exclusion-dir'),
  cancelActiveScan: () => ipcRenderer.invoke('agentsec:cancel-scan'),
  planSafeFixes: (scanId) => ipcRenderer.invoke('agentsec:plan-fixes', scanId),
  planMcpDisable: (scanId, findingId) => ipcRenderer.invoke('agentsec:plan-mcp-disable', scanId, findingId),
  previewRemediation: (scanId, findingId) => ipcRenderer.invoke('agentsec:preview-remediation', scanId, findingId),
  previewBatchRemediation: (scanId) => ipcRenderer.invoke('agentsec:preview-batch-remediation', scanId),
  planSelectedFixes: (scanId, findingIds) => ipcRenderer.invoke('agentsec:plan-selected-fixes', scanId, findingIds),
  applySafeFixes: (planId) => ipcRenderer.invoke('agentsec:apply-fixes', planId),
  rollback: (transactionId) => ipcRenderer.invoke('agentsec:rollback', transactionId),
  listQuarantine: () => ipcRenderer.invoke('agentsec:list-quarantine'),
  restoreQuarantine: (transactionId, alsoTrust, sourceRelativePath) =>
    ipcRenderer.invoke('agentsec:restore-quarantine', transactionId, alsoTrust, sourceRelativePath),
  purgeQuarantine: (transactionId, sourceRelativePath) =>
    ipcRenderer.invoke('agentsec:purge-quarantine', transactionId, sourceRelativePath),
  listTrustEntries: () => ipcRenderer.invoke('agentsec:list-trust'),
  trustFinding: (scanId, findingId, scope) => ipcRenderer.invoke('agentsec:trust-finding', scanId, findingId, scope),
  removeTrustEntry: (entryId) => ipcRenderer.invoke('agentsec:remove-trust', entryId),
  pruneStaleTrustEntries: () => ipcRenderer.invoke('agentsec:prune-trust'),
  confirmBaselineDrift: (scanId, findingId) => ipcRenderer.invoke('agentsec:confirm-baseline-drift', scanId, findingId),
  listHistory: () => ipcRenderer.invoke('agentsec:history'),
  listScans: (targetId) => ipcRenderer.invoke('agentsec:scan-history', targetId),
  previewFinding: (scanId, findingId) => ipcRenderer.invoke('agentsec:preview-finding', scanId, findingId),
  revealFindingInFolder: (scanId, findingId) => ipcRenderer.invoke('agentsec:reveal-finding', scanId, findingId),
  setWindowTheme: (theme) => ipcRenderer.invoke('agentsec:set-window-theme', theme),
  getDiagnostics: () => ipcRenderer.invoke('agentsec:get-diagnostics'),
  clearScanCache: () => ipcRenderer.invoke('agentsec:clear-scan-cache'),
  probeOllama: (baseUrl) => ipcRenderer.invoke('agentsec:probe-ollama', baseUrl),
  openDataDirectory: () => ipcRenderer.invoke('agentsec:open-data-dir'),
  onEvent: (listener) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: DesktopEvent): void => listener(payload);
    ipcRenderer.on('agentsec:event', handler);
    return () => ipcRenderer.removeListener('agentsec:event', handler);
  },
};

contextBridge.exposeInMainWorld('agentsec', bridge);

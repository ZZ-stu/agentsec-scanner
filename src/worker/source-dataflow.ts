import path from 'node:path';

import type { ScanCategory, Severity } from '../shared/contracts';

export interface SourceDataflowFinding {
  ruleId: string;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  relativePath: string;
  selector: string;
  summary: string;
  fixability: 'manual';
}

type Taint = 'credential' | 'sensitive-file' | 'environment' | 'network-input';

interface TaintedValue {
  taints: Set<Taint>;
  sourceLine: number;
}

const SOURCE_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.ps1']);
const SHELL_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ps1']);
const ASSIGNMENT_RE = /^(?:export\s+)?(?:const\s+|let\s+|var\s+)?\$?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/;
const VARIABLE_RE = /\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|\b([A-Za-z_][A-Za-z0-9_]*)\b/g;
const CREDENTIAL_SOURCE_RE = /(?:cat|head|tail|less|more|Get-Content|gc|type|open|readFile(?:Sync)?|read_text|read_bytes)[^\n]{0,220}(?:\.env\b|\.pem\b|\.key\b|credentials|\.ssh|\.aws|\.gnupg|\.netrc|secret|token|password|\/etc\/(?:shadow|sudoers))/i;
const SENSITIVE_FILE_SOURCE_RE = /(?:(?:cat|head|tail|less|more|open|readFile(?:Sync)?|read_text|read_bytes)\s*\(|(?:Get-Content|gc)\s+)/i;
const ENV_SOURCE_RE = /(?:process\.env\.|os\.(?:getenv|environ)|Deno\.env|getenv|\$env:[A-Za-z_][A-Za-z0-9_]*|\$(?:API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AUTH|AWS_SECRET|PRIVATE_KEY|DB_PASS))/i;
const NETWORK_SOURCE_RE = /(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|requests|httpx|fetch|axios|urlopen)\b/i;
const SHELL_NETWORK_SINK_RE = /\b(?:curl|wget|nc|ncat|netcat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i;
const CODE_NETWORK_SINK_RE = /(?:requests\.(?:post|put|patch)|httpx\.(?:post|put|patch)|fetch\s*\(|axios\.(?:post|put|patch)|urllib\.request\.urlopen\s*\()/i;
const EXECUTION_SINK_RE = /(?:\beval(?:\s*\(|\s+)|\bexec(?:\s*\(|\s+)|\bInvoke-Expression\b|\biex\s+|child_process\.(?:exec|execSync|spawn|spawnSync)|subprocess\.(?:run|call|Popen)|os\.system|\b(?:bash|sh|zsh|python|node|pwsh|powershell)\s+-(?:c|e|Command|EncodedCommand)\b)/i;

const stripQuotedStrings = (line: string): string =>
  line.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '""');

const referencedVariables = (line: string, known: ReadonlyMap<string, TaintedValue>): string[] => {
  const names = new Set<string>();
  VARIABLE_RE.lastIndex = 0;
  for (const match of line.matchAll(VARIABLE_RE)) {
    const name = match[1] ?? match[2];
    if (name && known.has(name)) names.add(name);
  }
  return [...names];
};

const sourceTaints = (expression: string): Set<Taint> => {
  const taints = new Set<Taint>();
  if (CREDENTIAL_SOURCE_RE.test(expression)) taints.add('credential');
  else if (SENSITIVE_FILE_SOURCE_RE.test(expression)) taints.add('sensitive-file');
  if (ENV_SOURCE_RE.test(expression)) taints.add('environment');
  if (NETWORK_SOURCE_RE.test(expression)) taints.add('network-input');
  return taints;
};

const finding = (
  ruleId: string,
  relativePath: string,
  sourceLine: number,
  sinkLine: number,
  sourceKind: string,
): SourceDataflowFinding => ({
  ruleId,
  severity: 'high',
  category: 'skill',
  title: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
    ? '扩展Skill可能执行网络返回的内容'
    : '扩展Skill可能向外发送敏感数据',
  explanation: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
    ? '来自网络的数据经过变量传播后进入代码或命令执行位置。'
    : '凭据、环境变量或敏感文件内容经过变量传播后进入网络发送位置。',
  recommendation: ruleId === 'DATAFLOW_NETWORK_TO_EXEC'
    ? '禁止执行网络响应；固定可信内容摘要并在受限沙箱中处理。'
    : '移除该数据流，或对发送字段脱敏、限制目标域名并要求用户确认。',
  relativePath,
  selector: `line:${sinkLine}`,
  summary: `检测到从第 ${sourceLine} 行的${sourceKind}到第 ${sinkLine} 行危险位置的数据流；未展示原始敏感内容。`,
  fixability: 'manual',
});

/**
 * Bounded, intra-file data-flow analysis migrated from the legacy Bash tracker.
 * It intentionally does not claim cross-file or full AST coverage.
 */
export function analyzeSourceDataflow(content: string, relativePath: string): SourceDataflowFinding[] {
  const ext = path.extname(relativePath).toLowerCase();
  if (!SOURCE_EXTENSIONS.has(ext)) return [];
  const isShell = SHELL_EXTENSIONS.has(ext);
  const lines = content.split(/\r?\n/);
  const tainted = new Map<string, TaintedValue>();
  const findings: SourceDataflowFinding[] = [];
  const seen = new Set<string>();

  for (const [index, rawLine] of lines.entries()) {
    const lineNumber = index + 1;
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;

    const assignment = ASSIGNMENT_RE.exec(line.replace(/;$/, ''));
    if (assignment) {
      const [, name = '', expression = ''] = assignment;
      const taints = sourceTaints(expression);
      for (const referenced of referencedVariables(expression, tainted)) {
        for (const value of tainted.get(referenced)?.taints ?? []) taints.add(value);
      }
      if (taints.size > 0) {
        const propagated = referencedVariables(expression, tainted)
          .map((variable) => tainted.get(variable)?.sourceLine)
          .filter((value): value is number => value !== undefined);
        tainted.set(name, { taints, sourceLine: Math.min(lineNumber, ...propagated) });
      }
    }

    const variables = referencedVariables(line, tainted);
    if (variables.length === 0) continue;
    const sinkSurface = isShell ? line : stripQuotedStrings(line);
    const isNetworkSink = isShell
      ? SHELL_NETWORK_SINK_RE.test(sinkSurface) || CODE_NETWORK_SINK_RE.test(sinkSurface)
      : CODE_NETWORK_SINK_RE.test(sinkSurface);
    const isExecutionSink = EXECUTION_SINK_RE.test(sinkSurface);
    if (!isNetworkSink && !isExecutionSink) continue;

    for (const variable of variables) {
      const value = tainted.get(variable);
      if (!value) continue;
      let ruleId: string | undefined;
      let sourceKind = '敏感数据';
      if (isExecutionSink && value.taints.has('network-input')) {
        ruleId = 'DATAFLOW_NETWORK_TO_EXEC';
        sourceKind = '网络输入';
      } else if (isNetworkSink && value.taints.has('credential')) {
        ruleId = 'DATAFLOW_CREDENTIAL_TO_NETWORK';
        sourceKind = '凭据来源';
      } else if (isNetworkSink && value.taints.has('environment')) {
        ruleId = 'DATAFLOW_ENVIRONMENT_TO_NETWORK';
        sourceKind = '环境变量';
      } else if (isNetworkSink && value.taints.has('sensitive-file')) {
        ruleId = 'DATAFLOW_SENSITIVE_FILE_TO_NETWORK';
        sourceKind = '敏感文件';
      }
      if (!ruleId) continue;
      const key = `${ruleId}:${lineNumber}:${value.sourceLine}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push(finding(ruleId, relativePath, value.sourceLine, lineNumber, sourceKind));
    }
  }
  return findings;
}

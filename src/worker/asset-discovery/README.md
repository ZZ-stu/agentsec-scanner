# Asset discovery and identification

This module provides user-selected directory traversal and offline candidate identification. It complements the existing Scanner discovery adapters and \`asset-inventory\` security analysis; it does not replace or overwrite either.

## Test

From the repository root:

\`\`\`powershell
npm run --silent test:traversal
\`\`\`

The CLI asks for a path, limits, optional exclusions, and whether to export a JSONL report. It does not use a fixed test path. Reports are created under the repository's \`traversal-reports/\` directory.

## Boundaries

- Traversal includes hidden, cache, and dependency directories unless explicitly excluded. It skips symbolic links and Windows junctions, records inaccessible entries, and reports early stops separately from a completed walk with skipped coverage.
- Recognition v1 reads only bounded configuration and instruction feature files. It does not execute programs, scripts, hooks, skills, contact MCP servers, or use the network.
- Recognition records are candidates and evidence, not proof of installation, authenticity, enablement, or safety.
- This standalone recognizer currently has specific rules for OpenClaw, Claude Code, Claude Desktop, Cursor, Codex, and Gemini CLI. The repository's existing discovery adapter supports additional products; a future integration should connect their discovered targets to this directory inventory rather than replacing that adapter.
- The repository's existing \`asset-inventory\` and scanner remain responsible for security findings, extension auditing, MCP analysis, and dependency CVE checks.
- Identification output may contain local paths. It stays local; users choose whether to export it.
- Installer, cache, project, dependency, sample, and user-configuration assets remain separately classified. An asset count is not an installed-agent count.

## Existing scanner integration boundary

- \`src/worker/discovery.ts\`: current multi-Agent system discovery and target registration.
- \`src/worker/asset-inventory.ts\`: security scanner's MCP, Skill, extension, and sub-agent inventory.
- \`src/worker/asset-discovery/\`: opt-in selected-directory traversal, bounded feature recognition, grouping and local test report.

The new module is not yet wired into Electron IPC, the renderer, or the installable application. Do not copy this directory over the existing discovery adapter or asset inventory.
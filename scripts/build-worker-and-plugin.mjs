import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { existsSync } from 'node:fs';
import { copyFile, cp, mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(projectRoot, '..');
const packageJson = JSON.parse(await readFile(path.join(repoRoot, 'package.json'), 'utf8'));
const appVersion = String(packageJson.version || '0.0.0');

// Generate an ephemeral in-memory Ed25519 signing keypair for this build.
// The private key never touches disk or git; its public key is compiled into worker.cjs,
// binding worker.cjs and deep-plugin/manifest.json + deep-analyzer.cjs cryptographically.
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

process.env.AGENTSEC_EPHEMERAL_ANALYZER_PUBKEY = publicKeyPem;

await build({
  root: repoRoot,
  configFile: path.join(repoRoot, 'vite.worker.config.mts'),
});

await build({
  root: repoRoot,
  configFile: path.join(repoRoot, 'vite.cli.config.mts'),
});

await build({
  root: repoRoot,
  configFile: path.join(repoRoot, 'vite.deep-plugin.config.mts'),
});

const pluginDir = path.join(repoRoot, 'dist-worker', 'deep-plugin');
const entrypointFile = path.join(pluginDir, 'deep-analyzer.cjs');
const entrypointSha256 = createHash('sha256').update(await readFile(entrypointFile)).digest('hex');

const unsignedManifest = {
  schemaVersion: 'agentsec.analyzer.v1',
  id: 'agentsec.builtin.deep-yara-ast',
  version: appVersion,
  runtime: 'node',
  entrypoint: 'deep-analyzer.cjs',
  entrypointSha256,
  capabilities: [
    'skill-yara',
    'skill-ast',
    'skill-dataflow',
    'skill-archive',
    'mcp-yara',
    'mcp-behavioral',
  ],
  timeoutMs: 60_000,
};

const canonicalBytes = Buffer.from(JSON.stringify(unsignedManifest), 'utf8');
const signature = sign(null, canonicalBytes, privateKey).toString('base64');

await writeFile(
  path.join(pluginDir, 'manifest.json'),
  JSON.stringify({ ...unsignedManifest, signature }, null, 2),
  'utf8',
);

// Bundle Tree-sitter WASM runtime & grammars into dist-worker/wasm/
const wasmOutDir = path.join(repoRoot, 'dist-worker', 'wasm');
await mkdir(wasmOutDir, { recursive: true });
const runtimeWasmSrc = path.join(repoRoot, 'node_modules', 'web-tree-sitter', 'tree-sitter.wasm');
if (existsSync(runtimeWasmSrc)) {
  await copyFile(runtimeWasmSrc, path.join(wasmOutDir, 'tree-sitter.wasm'));
}
for (const lang of ['python', 'javascript', 'typescript', 'tsx', 'bash']) {
  const vscodeSrc = path.join(repoRoot, 'node_modules', '@vscode', 'tree-sitter-wasm', 'wasm', `tree-sitter-${lang}.wasm`);
  const fallbackSrc = path.join(repoRoot, 'node_modules', 'tree-sitter-wasms', 'out', `tree-sitter-${lang}.wasm`);
  const grammarSrc = existsSync(vscodeSrc) ? vscodeSrc : fallbackSrc;
  if (existsSync(grammarSrc)) {
    await copyFile(grammarSrc, path.join(wasmOutDir, `tree-sitter-${lang}.wasm`));
  }
}

// Bundle & verify local offline ONNX prompt-injection model assets into dist-worker/models/prompt-injection-onnx/
const modelSrcDir = path.join(repoRoot, 'models', 'prompt-injection-onnx');
const manifestPath = path.join(modelSrcDir, 'manifest.json');
if (!existsSync(modelSrcDir) || !existsSync(manifestPath)) {
  throw new Error(`Missing ONNX model directory or manifest.json at ${modelSrcDir}.`);
}
const modelManifest = JSON.parse(await readFile(manifestPath, 'utf8'));
const acceptedModelHashes = new Set((modelManifest.acceptedModelSha256 ?? []).map((h) => String(h).toLowerCase()));
const requiredModelFiles = Object.keys(modelManifest.files ?? {});
if (!requiredModelFiles.includes('model.onnx')) {
  requiredModelFiles.unshift('model.onnx');
}
const modelOutDir = path.join(repoRoot, 'dist-worker', 'models', 'prompt-injection-onnx');
await mkdir(modelOutDir, { recursive: true });
for (const filename of requiredModelFiles) {
  const srcFile = path.join(modelSrcDir, filename);
  if (!existsSync(srcFile)) {
    throw new Error(`Missing required ONNX model asset: ${srcFile}. Restore via git checkout or run "npm run download:model".`);
  }
  const actualHash = createHash('sha256').update(await readFile(srcFile)).digest('hex');
  if (filename === 'model.onnx' && acceptedModelHashes.size > 0) {
    if (!acceptedModelHashes.has(actualHash)) {
      throw new Error(`ONNX model.onnx SHA-256 mismatch (got ${actualHash}). Refusing to bundle unverified weights.`);
    }
  } else {
    const expectedHash = modelManifest.files?.[filename]?.sha256?.toLowerCase();
    if (expectedHash && actualHash !== expectedHash) {
      throw new Error(`ONNX asset ${filename} SHA-256 mismatch (expected ${expectedHash}, got ${actualHash}).`);
    }
  }
}
for (const entry of await readdir(modelSrcDir)) {
  if (entry.endsWith('.tmp')) continue;
  await copyFile(path.join(modelSrcDir, entry), path.join(modelOutDir, entry));
}
console.log(`Verified & bundled offline ONNX model (${modelManifest.variant || 'default'}) into dist-worker/models.`);

// Bundle target-platform onnxruntime-node + onnxruntime-common into dist-worker/node_modules/
// so packaged Electron apps (which ship dist-worker as extraResource outside app.asar) can load
// native ONNX inference completely offline on clean machines without a system Node/dev tree.
const ortTargetPlatform = process.env.AGENTSEC_TARGET_PLATFORM || process.platform;
const ortTargetArch = process.env.AGENTSEC_TARGET_ARCH || process.arch;
const ortNodeSrc = path.join(repoRoot, 'node_modules', 'onnxruntime-node');
const ortCommonSrc = path.join(repoRoot, 'node_modules', 'onnxruntime-common');
const ortBinSrc = path.join(ortNodeSrc, 'bin', 'napi-v6', ortTargetPlatform, ortTargetArch);
if (existsSync(ortBinSrc) && existsSync(ortCommonSrc)) {
  const ortNodeDst = path.join(repoRoot, 'dist-worker', 'node_modules', 'onnxruntime-node');
  const ortCommonDst = path.join(repoRoot, 'dist-worker', 'node_modules', 'onnxruntime-common');
  await mkdir(path.join(ortNodeDst, 'bin', 'napi-v6', ortTargetPlatform), { recursive: true });
  await mkdir(ortCommonDst, { recursive: true });
  await copyFile(path.join(ortNodeSrc, 'package.json'), path.join(ortNodeDst, 'package.json'));
  await cp(path.join(ortNodeSrc, 'dist'), path.join(ortNodeDst, 'dist'), { recursive: true });
  await cp(ortBinSrc, path.join(ortNodeDst, 'bin', 'napi-v6', ortTargetPlatform, ortTargetArch), { recursive: true });
  await copyFile(path.join(ortCommonSrc, 'package.json'), path.join(ortCommonDst, 'package.json'));
  await cp(path.join(ortCommonSrc, 'dist'), path.join(ortCommonDst, 'dist'), { recursive: true });
  console.log(`Bundled onnxruntime-node (${ortTargetPlatform}/${ortTargetArch}) into dist-worker/node_modules.`);
}

console.log(`Signed built-in deep analyzer plugin (${entrypointSha256.slice(0, 16)}…).`);

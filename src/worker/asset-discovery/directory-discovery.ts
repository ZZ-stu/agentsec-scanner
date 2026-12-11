import { AssetRecognizer } from './identification';
import { traverseDirectory } from './traversal';
import type { DirectoryDiscoveryOptions, DirectoryDiscoveryResult } from './identification-types';

/** Stream visited entries through recognition; never probes unvisited siblings or excluded paths. */
export async function discoverDirectoryAssets(root: string, options: DirectoryDiscoveryOptions = {}): Promise<DirectoryDiscoveryResult> {
  let recognizer: AssetRecognizer | undefined;
  const traversal = await traverseDirectory(root, {
    ...options,
    onRoot: async (entry) => {
      recognizer = new AssetRecognizer(entry.path, options);
      await recognizer.observe(entry);
      await options.onRoot?.(entry);
    },
    onEntry: async (entry) => {
      await recognizer?.observe(entry);
      await options.onEntry?.(entry);
    },
  });
  const identification = (recognizer ?? new AssetRecognizer(traversal.rootPath, options)).result();
  if (traversal.status !== 'completed') identification.status = 'partial';
  return { traversal, identification };
}

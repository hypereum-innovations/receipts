#!/usr/bin/env node
/**
 * Writes the receipt format 2 conformance vectors,
 * `vectors.json` and `codec.json`, from the deterministic generator in
 * `cli/src/core/conformance-format2.ts`. The writer creates the output directory if needed.
 * Run `hvr vectors format2` at the repository root: git then shows no difference in either file. The test
 * that compares the generator with the committed bytes runs where the verifier is developed and is not published.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { format2VectorFiles } from '../core/conformance-format2.js';

export const FORMAT2_VECTORS_DIR = 'spec/conformance/format2';

export async function writeFormat2Vectors(root: string = process.cwd()): Promise<string[]> {
  const dir = path.resolve(root, FORMAT2_VECTORS_DIR);
  await mkdir(dir, { recursive: true });
  const files = await format2VectorFiles();
  const written: string[] = [];
  for (const [name, text] of Object.entries(files)) {
    const dest = path.join(dir, name);
    await writeFile(dest, text);
    written.push(dest);
  }
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeFormat2Vectors().then(
    (written) => {
      for (const w of written) console.log(`wrote ${w}`);
    },
    (e: unknown) => {
      console.error(e);
      process.exit(1);
    },
  );
}

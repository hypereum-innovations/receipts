#!/usr/bin/env node
/**
 * Writes the checkpoint comparison vectors, `checkpoint-comparison.json`, from the deterministic generator in
 * `cli/src/core/conformance-comparison.ts`. The output directory must already exist.
 * Run `hvr vectors comparison` at the repository root: git then shows no difference in the file. The Rust
 * verifier runs the same file (`verifier-rs/tests/comparison.rs`).
 */
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { comparisonVectorFiles } from '../core/conformance-comparison.js';

export const COMPARISON_VECTORS_DIR = 'spec/conformance';

export async function writeComparisonVectors(root: string = process.cwd()): Promise<string[]> {
  const dir = path.resolve(root, COMPARISON_VECTORS_DIR);
  const written: string[] = [];
  for (const [name, text] of Object.entries(await comparisonVectorFiles())) {
    const dest = path.join(dir, name);
    await writeFile(dest, text);
    written.push(dest);
  }
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeComparisonVectors().then(
    (written) => {
      for (const w of written) console.log(`wrote ${w}`);
    },
    (e: unknown) => {
      console.error(e);
      process.exit(1);
    },
  );
}

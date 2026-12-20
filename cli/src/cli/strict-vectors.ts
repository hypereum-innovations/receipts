#!/usr/bin/env node
/**
 * Writes the strict decoding vectors, `strict-decoding.json`, from the deterministic generator
 * in `cli/src/core/conformance-strict.ts`. The output directory must already exist.
 * Run `hvr vectors strict` at the repository root: git then shows no difference in the file. The test that
 * compares the generator with the committed bytes runs where the verifier is developed and is not published.
 * The Rust verifier runs the same file (`verifier-rs/tests/strict.rs`).
 */
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { strictVectorFiles } from '../core/conformance-strict.js';

export const STRICT_VECTORS_DIR = 'spec/conformance';

export async function writeStrictVectors(root: string = process.cwd()): Promise<string[]> {
  const dir = path.resolve(root, STRICT_VECTORS_DIR);
  const written: string[] = [];
  for (const [name, text] of Object.entries(await strictVectorFiles())) {
    const dest = path.join(dir, name);
    await writeFile(dest, text);
    written.push(dest);
  }
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeStrictVectors().then(
    (written) => {
      for (const w of written) console.log(`wrote ${w}`);
    },
    (e: unknown) => {
      console.error(e);
      process.exit(1);
    },
  );
}

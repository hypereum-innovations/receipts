#!/usr/bin/env node
/**
 * Writes the action line cases, `action-lines.json`, from the deterministic generator in
 * `cli/src/core/conformance-action-line.ts`. The output directory must already exist.
 * Run `hvr vectors action-line` at the repository root: git then shows no difference in the file. The test that
 * compares the generator with the committed bytes runs where the verifier is developed and is not published.
 * The Rust verifier (`verifier-rs/tests/action_line.rs`) and its WebAssembly build use the same cases.
 */
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { actionLineVectorFiles } from '../core/conformance-action-line.js';

export const ACTION_LINE_VECTORS_DIR = 'spec/conformance';

export async function writeActionLineVectors(root: string = process.cwd()): Promise<string[]> {
  const dir = path.resolve(root, ACTION_LINE_VECTORS_DIR);
  const written: string[] = [];
  for (const [name, text] of Object.entries(actionLineVectorFiles())) {
    const dest = path.join(dir, name);
    await writeFile(dest, text);
    written.push(dest);
  }
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeActionLineVectors().then(
    (written) => {
      for (const w of written) console.log(`wrote ${w}`);
    },
    (e: unknown) => {
      console.error(e);
      process.exit(1);
    },
  );
}

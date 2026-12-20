#!/usr/bin/env node
/**
 * Build the browser verifier in wasm/ from the pinned inputs. Run these commands in the crate directory.
 * Compare outputs from separate directories and CARGO_HOME locations with --check.
 *
 *   node build-wasm.mjs --check [--offline]       rebuild, compare with the committed files, exit 1 on any difference
 *   node build-wasm.mjs --write [--offline]       rebuild and write the committed files
 *   node build-wasm.mjs --out <dir> [--offline]   rebuild into <dir>
 *   node build-wasm.mjs --digest                  print the digest of the build inputs
 *
 * Pinned: rustc 1.93.1 with the wasm32-unknown-unknown target (rust-toolchain.toml, read because cargo runs in
 * the crate directory) and wasm-bindgen 0.2.130 (the crate in Cargo.lock and the command line). Each is checked
 * by version before the build. A missing tool stops the build by name. The build remaps the crate directory
 * to a fixed path under /build and CARGO_HOME to /cargo to keep those machine-specific paths out of the module.
 *
 * The module carries no record of the tools that produced it (wasm-bindgen --remove-producers-section). The
 * wasm-bindgen from the release archive writes its git commit into that record and one built with cargo install
 * does not, so without the flag the same pinned tools give two modules that differ in that one section.
 *
 * wasm-bindgen's JavaScript is then edited (GLUE_EDITS) so the page binds the verifier build id to the bytes it
 * loaded. Each edit is anchored on text that must occur exactly once, so a wasm-bindgen whose output moved stops
 * the build instead of shipping unedited glue.
 *
 * The module carries the digest of its build inputs (hv_source_digest). The --digest option prints the digest
 * of the tree; a module whose value differs is stale, and no Rust toolchain is needed to see it.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const CRATE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const RUSTC_VERSION = '1.93.1';
export const WASM_BINDGEN_VERSION = '0.2.130';
export const WASM_DIR = 'wasm';
export const OUTPUTS = ['hv_verify_bg.wasm', 'hv_verify.js', 'hv_verify.d.ts', 'hv_verify_bg.wasm.d.ts'];
/** The build inputs: the manifest, the lock file, the toolchain pin, this script and every file under src. */
const INPUT_FILES = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'build-wasm.mjs'];
const INPUT_DIRS = ['src'];

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

function filesUnder(crateDir, rel) {
  const out = [];
  for (const entry of readdirSync(path.join(crateDir, rel), { withFileTypes: true })) {
    const child = `${rel}/${entry.name}`;
    if (entry.isDirectory()) out.push(...filesUnder(crateDir, child));
    else if (entry.isFile()) out.push(child);
    else throw new Error(`${child} is neither a file nor a directory`);
  }
  return out;
}

/** The build inputs, relative to the crate directory, '/'-separated, in code unit order. */
export function sourceFiles(crateDir = CRATE_DIR) {
  return [...INPUT_FILES, ...INPUT_DIRS.flatMap((d) => filesUnder(crateDir, d))].sort();
}

/** The digest the module carries: SHA-256 over one line "<sha256 of the file>  <path>\n" per build input. */
export function sourceDigest(crateDir = CRATE_DIR) {
  const lines = sourceFiles(crateDir).map((f) => `${sha256(readFileSync(path.join(crateDir, f)))}  ${f}\n`);
  return sha256(Buffer.from(lines.join(''), 'utf8'));
}

const lines = (...l) => l.join('\n');

/**
 * The edits to wasm-bindgen 0.2.130's glue: keep the bytes the page compiles, so hv_init_build_id binds the
 * verifier build id to them once the module has started. Streaming compilation is removed because it never shows
 * the bytes.
 */
export const GLUE_EDITS = [
  {
    find: lines('let wasmModule, wasmInstance, wasm;', ''),
    replace: lines(
      'let wasmModule, wasmInstance, wasm, lastWasmBytes = null;',
      'function __captureWasmBytes(src) {',
      '    if (!src) return;',
      '    if (src instanceof Uint8Array) {',
      '        lastWasmBytes = src;',
      '    } else if (src instanceof ArrayBuffer) {',
      '        lastWasmBytes = new Uint8Array(src);',
      '    } else if (ArrayBuffer.isView(src)) {',
      '        lastWasmBytes = new Uint8Array(src.buffer, src.byteOffset, src.byteLength);',
      '    }',
      '}',
      '',
    ),
  },
  {
    find: lines('    wasm.__wbindgen_start();', '    return wasm;', ''),
    replace: lines(
      '    wasm.__wbindgen_start();',
      '    if (lastWasmBytes && lastWasmBytes.byteLength > 0) {',
      '        hv_init_build_id(lastWasmBytes);',
      '    }',
      '    return wasm;',
      '',
    ),
  },
  {
    // From the blank line before the streaming attempt to the blank line after it.
    find: /\n\n {8}if \(typeof WebAssembly\.instantiateStreaming === 'function'\) \{\n[\s\S]*?\n {8}\}\n\n( {8}const bytes = await module\.arrayBuffer\(\);\n)/g,
    replace: `\n$1${lines('        __captureWasmBytes(bytes);', '')}`,
  },
  {
    find: lines('    } else {', '        const instance = await WebAssembly.instantiate(module, imports);', ''),
    replace: lines('    } else {', '        __captureWasmBytes(module);', '        const instance = await WebAssembly.instantiate(module, imports);', ''),
  },
  {
    find: lines(
      '',
      '',
      '    function expectedResponseType(type) {',
      '        switch (type) {',
      "            case 'basic': case 'cors': case 'default': return true;",
      '        }',
      '        return false;',
      '    }',
      '',
    ),
    replace: '\n',
  },
  {
    find: lines('    const imports = __wbg_get_imports();', '    if (!(module instanceof WebAssembly.Module)) {', ''),
    replace: lines(
      '    __captureWasmBytes(module);',
      '    const imports = __wbg_get_imports();',
      '    if (!(module instanceof WebAssembly.Module)) {',
      '',
    ),
  },
];

/** Apply GLUE_EDITS; each must match exactly once. */
export function patchGlue(text) {
  let out = text;
  GLUE_EDITS.forEach((edit, i) => {
    const count =
      typeof edit.find === 'string' ? out.split(edit.find).length - 1 : [...out.matchAll(edit.find)].length;
    if (count !== 1) throw new Error(`glue edit ${i + 1} matches ${count} times, not once: wasm-bindgen's output moved`);
    out = typeof edit.find === 'string' ? out.replace(edit.find, () => edit.replace) : out.replace(edit.find, edit.replace);
  });
  return out;
}

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });
  if (r.error) throw new Error(`${cmd} could not run (${r.error.code ?? r.error.message}): it must be on PATH`);
  return r;
}

/** The version line of a tool, checked against its pin. */
function checkVersion(cmd, want, cwd) {
  const r = run(cmd, ['--version'], { cwd });
  const line = `${r.stdout}`.trim();
  if (r.status !== 0 || !line.startsWith(want)) {
    throw new Error(`${cmd} --version printed "${line || r.stderr.trim()}", not ${want}`);
  }
  return line;
}

function remapFlags(from, to) {
  const forms = new Set([from]);
  if (existsSync(from)) forms.add(realpathSync(from));
  return [...forms].map((f) => `--remap-path-prefix=${f}=${to}`);
}

/** Build the module and its glue into outDir; returns the sha256 of each output. */
export function build(outDir, { offline = false, crateDir = CRATE_DIR, log = console.error } = {}) {
  const digest = sourceDigest(crateDir);
  const rustc = checkVersion('rustc', `rustc ${RUSTC_VERSION} `, crateDir);
  const bindgen = checkVersion('wasm-bindgen', `wasm-bindgen ${WASM_BINDGEN_VERSION}`, crateDir);
  const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
  // The last matching prefix wins: CARGO_HOME after the crate, should it sit inside the tree.
  const rustflags = [...remapFlags(crateDir, '/build/verifier-rs'), ...remapFlags(cargoHome, '/cargo')].join(' ');
  log(`${rustc}; ${bindgen}; source digest ${digest}`);
  const env = { ...process.env, RUSTFLAGS: rustflags, HV_SOURCE_DIGEST: digest };
  delete env.CARGO_ENCODED_RUSTFLAGS;
  delete env.RUSTC_WRAPPER;
  delete env.CARGO_BUILD_RUSTFLAGS;
  const cargoArgs = ['build', '--release', '--locked', '--lib', '--features', 'wasm', '--target', 'wasm32-unknown-unknown'];
  if (offline) cargoArgs.push('--offline');
  const cargo = run('cargo', cargoArgs, { cwd: crateDir, env, stdio: ['ignore', 'inherit', 'inherit'] });
  if (cargo.status !== 0) throw new Error(`cargo build exited ${cargo.status}`);
  const targetDir = process.env.CARGO_TARGET_DIR || path.join(crateDir, 'target');
  const module = path.join(targetDir, 'wasm32-unknown-unknown', 'release', 'hivemind_receipts_verify.wasm');
  mkdirSync(outDir, { recursive: true });
  const wb = run('wasm-bindgen', [module, '--out-dir', outDir, '--out-name', 'hv_verify', '--target', 'web', '--remove-producers-section'], { cwd: crateDir });
  if (wb.status !== 0) throw new Error(`wasm-bindgen exited ${wb.status}: ${wb.stderr}`);
  const glue = path.join(outDir, 'hv_verify.js');
  writeFileSync(glue, patchGlue(readFileSync(glue, 'utf8')));
  return Object.fromEntries(OUTPUTS.map((f) => [f, sha256(readFileSync(path.join(outDir, f)))]));
}

function main(argv) {
  const offline = argv.includes('--offline');
  if (argv.includes('--digest')) {
    console.log(sourceDigest());
    return 0;
  }
  const committed = path.join(CRATE_DIR, WASM_DIR);
  if (argv.includes('--write')) {
    const built = build(committed, { offline });
    for (const [f, h] of Object.entries(built)) console.log(`${h}  ${WASM_DIR}/${f}`);
    return 0;
  }
  const outAt = argv.indexOf('--out');
  if (outAt >= 0) {
    if (!argv[outAt + 1]) throw new Error('--out needs a directory');
    const outDir = path.resolve(argv[outAt + 1]);
    for (const [f, h] of Object.entries(build(outDir, { offline }))) console.log(`${h}  ${path.join(outDir, f)}`);
    return 0;
  }
  if (argv.includes('--check')) {
    const outDir = path.join(process.env.CARGO_TARGET_DIR || path.join(CRATE_DIR, 'target'), `wasm-check-${process.pid}`);
    try {
      const built = build(outDir, { offline });
      let differ = 0;
      for (const [f, h] of Object.entries(built)) {
        const file = path.join(committed, f);
        const have = existsSync(file) && statSync(file).isFile() ? sha256(readFileSync(file)) : 'missing';
        console.log(`${have === h ? 'same   ' : 'DIFFERS'} ${WASM_DIR}/${f} committed ${have} built ${h}`);
        if (have !== h) differ++;
      }
      if (differ > 0) {
        console.error(
          `${differ} committed file(s) differ from the build of the committed source: rebuild with node build-wasm.mjs --write`,
        );
        return 1;
      }
      console.log('the committed module and glue are the build of the committed source, byte for byte');
      return 0;
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  }
  console.error('usage: build-wasm.mjs --check | --write | --out <dir> | --digest  [--offline]');
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`build-wasm: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 2;
  }
}

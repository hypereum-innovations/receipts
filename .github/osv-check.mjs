// SPDX-License-Identifier: Apache-2.0
// Release check: asks the OSV database (https://osv.dev) which advisories it lists for every package version pinned
// in the release lockfiles, and stops the release on any advisory that no exception below covers.
//
//   node .github/osv-check.mjs [lockfile ...]
//
// Without arguments it reads cli/package-lock.json and verifier-rs/Cargo.lock, relative to the repository root.
// A file named package-lock.json is read as an npm lockfile (version 2 or 3, its "packages" map), and a file named
// Cargo.lock as a Cargo lockfile.
//
// npm: the root entry, entries outside node_modules (local folders) and links are skipped and counted. Every other
// entry needs a version and is queried as a package of the npm registry, including entries without a "resolved"
// field (bundled packages, or a lockfile written without it). An entry whose "resolved" points anywhere but
// https://registry.npmjs.org/ (git, a local file, another host) stops the check, because OSV describes registry
// releases and cannot vouch for code from elsewhere.
// Cargo: entries without a source are local crates, skipped and counted. Entries from the crates.io index are
// queried; any other source stops the check for the same reason.
// A lockfile that leaves no package to query also stops the check.
//
// Exit codes:
//   0  OSV lists no advisory for any queried package, other than advisories covered by a valid exception.
//   1  An advisory that no exception covers, an advisory whose exception has expired, or an exception that matched
//      no advisory.
//   2  The check could not run: a lockfile that cannot be read, parsed or fully queried as described above, a
//      network error that persists after the retries, an OSV answer that is not 200 or not of the documented shape,
//      more than 100 pages of advisories for one package, or an unexpected error in this script.
// The last line printed, stdout and stderr together, is always "OK: ..." or "STOP: ...". Each line before it is one
// item: text that comes from outside this file (file names, lockfile content, OSV answers, error messages) is
// printed with its line breaks and other control characters replaced by spaces. After an unexpected error the
// stack comes first and the STOP line last.
//
// The check runs when node is given this file by any path that resolves to it, a symbolic link included. Imported as
// a module, it only exports its functions. It uses Node built-ins and the global fetch only, so it runs before any
// dependency is installed.

import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// An exception matches one advisory on one exact package version, and nothing else. It lapses after "expires"
// (a UTC date, inclusive): from the next day the advisory counts as a finding again. An exception that matches no
// advisory fails the check, so the table cannot outlive the versions it was written for. The RustSec entries are
// also ignored, with the same reasons at more length, in verifier-rs/.cargo/audit.toml.
const OPTIONAL_FEATURE = (feature) =>
  `Only reachable through the optional ${feature} feature, which is off by default; absent from the default build ` +
  'and from the browser WASM module. Updating it changes the build inputs of the WASM module, so it is planned ' +
  'for 0.3.0.';
const RSA_VERIFY_ONLY =
  'The Marvin attack times RSA private-key operations. The verifier holds no RSA private key: it only verifies ' +
  'public RFC 3161 time-stamp and certificate signatures. Same reason as in verifier-rs/.cargo/audit.toml.';
export const EXCEPTIONS = Object.freeze([
  { ecosystem: 'crates.io', package: 'tough', version: '0.21.0', id: 'GHSA-4v58-8p28-2rq3',
    reason: OPTIONAL_FEATURE('tuf'), expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'tough', version: '0.21.0', id: 'GHSA-8m7c-8m39-rv4x',
    reason: OPTIONAL_FEATURE('tuf'), expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'cel', version: '0.10.0', id: 'GHSA-wxwx-9fh7-5mrw',
    reason: OPTIONAL_FEATURE('cel'), expires: '2027-02-28' },
  // One advisory listed under two IDs; OSV returns both, so each needs its own entry.
  { ecosystem: 'crates.io', package: 'rsa', version: '0.9.10', id: 'GHSA-c38w-74pg-36hr',
    reason: RSA_VERIFY_ONLY, expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'rsa', version: '0.9.10', id: 'RUSTSEC-2023-0071',
    reason: RSA_VERIFY_ONLY, expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'crypto-bigint', version: '0.5.5', id: 'RUSTSEC-2026-0387',
    reason: 'Used only for public-key ECDSA P-256 and P-384 verification over public keys, digests and signatures; ' +
      'no secret value takes that path, so timing reveals nothing. Same reason as in verifier-rs/.cargo/audit.toml.',
    expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'paste', version: '1.0.15', id: 'RUSTSEC-2024-0436',
    reason: 'Unmaintained notice. Only reachable through the optional cel feature, which is off by default; absent ' +
      'from the default build and from the browser WASM module. Same reason as in verifier-rs/.cargo/audit.toml.',
    expires: '2027-02-28' },
  { ecosystem: 'crates.io', package: 'chrono', version: '0.4.45', id: 'RUSTSEC-2026-0543',
    reason: 'Unmaintained notice. Only reachable through the optional cedar, cel and tuf features, which are off by ' +
      'default; absent from the default build and from the browser WASM module. Same reason as in ' +
      'verifier-rs/.cargo/audit.toml.',
    expires: '2027-02-28' },
]);

const OSV_API = 'https://api.osv.dev/v1';
// The querybatch endpoint accepts at most 1,000 queries in one request.
const BATCH_SIZE = 1000;
const TIMEOUT_MS = 30_000;
// Network errors and 5xx answers are tried again this many times, waiting 1 s, 2 s, then 4 s. A 200 answer is read
// as JSON. These stop the check with exit code 2: a 200 whose body is not JSON, any status other than 200 or 5xx,
// and a network error or 5xx answer that is still there after the last retry.
const RETRIES = 3;
// OSV splits a long list of advisories for one package into pages. Past this many pages for one package the check
// stops with exit code 2 instead of asking again.
const MAX_PAGES = 100;
const NPM_REGISTRY = 'https://registry.npmjs.org/';
const CRATES_IO_SOURCE = 'registry+https://github.com/rust-lang/crates.io-index';
const DEFAULT_LOCKFILES = ['cli/package-lock.json', 'verifier-rs/Cargo.lock'];

/** An error that means the check could not run (exit code 2), as opposed to a finding. */
class CannotCheck extends Error {}

/**
 * `value` as text on one line: every control character (line breaks included) becomes a space, and text longer than
 * `max` characters is cut and ends in "...". Every printed line that holds text from outside this file uses it.
 */
export function oneLine(value, max = 300) {
  const text = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
  return text.length > max ? text.slice(0, max - 3) + '...' : text;
}

/**
 * The packages of an npm lockfile's "packages" map. The key of an entry is its install path. The package name is the
 * entry's "name" field when it is a non-empty string, as npm writes it for an alias; otherwise it is the part of the
 * key after the last "node_modules/", so a scoped name such as @scope/name stays whole. `dev` is true when npm marked
 * the entry as needed only for development. The root entry, keys without "node_modules/" (local folders) and links
 * are skipped and counted; the other rules are in the header of this file.
 */
export function npmPackages(text, file = 'package-lock.json') {
  let lock;
  try {
    lock = JSON.parse(text);
  } catch (err) {
    throw new CannotCheck(`${file}: not JSON (${err.message})`);
  }
  if (lock === null || typeof lock !== 'object' || ![2, 3].includes(lock.lockfileVersion) ||
      lock.packages === null || typeof lock.packages !== 'object' || Array.isArray(lock.packages)) {
    throw new CannotCheck(`${file}: expected an npm lockfile of version 2 or 3 with a "packages" map`);
  }
  const packages = [];
  let skipped = 0;
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (entry === null || typeof entry !== 'object') throw new CannotCheck(`${file}: entry "${key}" is not an object`);
    const at = key.lastIndexOf('node_modules/');
    if (key === '' || at < 0 || entry.link === true) {
      skipped += 1;
      continue;
    }
    if (typeof entry.version !== 'string' || entry.version === '') {
      throw new CannotCheck(`${file}: entry "${key}" has no version`);
    }
    if ('resolved' in entry && (typeof entry.resolved !== 'string' || !entry.resolved.startsWith(NPM_REGISTRY))) {
      throw new CannotCheck(`${file}: entry "${key}" is resolved from ${JSON.stringify(entry.resolved)}, not from ` +
        `${NPM_REGISTRY}; OSV cannot vouch for it`);
    }
    const name = typeof entry.name === 'string' && entry.name !== ''
      ? entry.name
      : key.slice(at + 'node_modules/'.length);
    if (name === '') throw new CannotCheck(`${file}: entry "${key}" has no package name`);
    packages.push({ ecosystem: 'npm', name, version: entry.version, dev: entry.dev === true, path: key });
  }
  if (packages.length === 0) throw new CannotCheck(`${file}: no package to query`);
  return { packages, skipped };
}

/**
 * The [[package]] entries of a Cargo.lock. Entries from the crates.io index are returned; entries without a source
 * are local crates, skipped and counted; any other source stops the check. Cargo writes one `key = "value"` per line
 * inside each [[package]] table, so a line parser is enough; the dependency arrays are not needed here.
 */
export function cargoPackages(text, file = 'Cargo.lock') {
  const entries = [];
  let current = null;
  for (const [i, raw] of text.split('\n').entries()) {
    const line = raw.trim();
    if (line === '[[package]]') {
      current = { line: i + 1 };
      entries.push(current);
    } else if (line.startsWith('[')) {
      // Any other table header ([metadata], [[patch.unused]]) ends the current package.
      current = null;
    } else if (current !== null) {
      const m = /^(name|version|source)\s*=\s*"([^"]*)"$/.exec(line);
      if (m) current[m[1]] = m[2];
    }
  }
  if (entries.length === 0) throw new CannotCheck(`${file}: no [[package]] entry`);
  const packages = [];
  let skipped = 0;
  for (const entry of entries) {
    if (!entry.name || !entry.version) throw new CannotCheck(`${file}:${entry.line}: [[package]] without name or version`);
    if (entry.source === undefined) {
      skipped += 1;
      continue;
    }
    if (entry.source !== CRATES_IO_SOURCE) {
      throw new CannotCheck(`${file}:${entry.line}: ${entry.name}@${entry.version} comes from ${entry.source}, not ` +
        `from the crates.io index; OSV cannot vouch for it`);
    }
    packages.push({ ecosystem: 'crates.io', name: entry.name, version: entry.version, dev: false, path: file });
  }
  if (packages.length === 0) throw new CannotCheck(`${file}: no package from the crates.io index to query`);
  return { packages, skipped };
}

function readLockfile(file) {
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (err) {
    throw new CannotCheck(`${file}: cannot read (${err.code ?? err.message})`);
  }
  const base = path.basename(file);
  if (base === 'package-lock.json') return npmPackages(text, file);
  if (base === 'Cargo.lock') return cargoPackages(text, file);
  throw new CannotCheck(`${file}: not a package-lock.json or a Cargo.lock`);
}

/** One HTTP request with a time limit; see RETRIES for which answers are tried again and which stop the check. */
async function request(fetchImpl, sleep, url, init) {
  let last = '';
  for (let attempt = 0; attempt <= RETRIES; attempt += 1) {
    if (attempt > 0) await sleep(1000 * 2 ** (attempt - 1));
    let res;
    try {
      res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (err) {
      last = `${url}: ${err.name === 'TimeoutError' ? 'no answer within ' + TIMEOUT_MS / 1000 + ' s' : err.message}`;
      continue;
    }
    if (res.status >= 500 && res.status <= 599) {
      last = `${url}: HTTP ${res.status}`;
      continue;
    }
    if (res.status !== 200) throw new CannotCheck(`${url}: HTTP ${res.status}`);
    try {
      return await res.json();
    } catch (err) {
      throw new CannotCheck(`${url}: the answer is not JSON (${err.message})`);
    }
  }
  throw new CannotCheck(`${last} (after ${RETRIES + 1} attempts)`);
}

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/**
 * The advisory IDs OSV lists for each query, in query order. Every result must be an object whose "vulns" is absent
 * or a list of objects with a non-empty string "id", and whose "next_page_token" is absent or a string; any other
 * shape stops the check. A result with a non-empty next_page_token has more IDs: the same query is sent again with
 * that token, up to MAX_PAGES pages for one query.
 */
async function queryBatch(fetchImpl, sleep, queries) {
  const ids = queries.map(() => new Set());
  const where = `${OSV_API}/querybatch`;
  for (let start = 0; start < queries.length; start += BATCH_SIZE) {
    let pending = queries.slice(start, start + BATCH_SIZE).map((q, k) => ({ index: start + k, query: q, pages: 1 }));
    while (pending.length > 0) {
      const body = await request(fetchImpl, sleep, where, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ queries: pending.map((p) => p.query) }),
      });
      if (!isObject(body) || !Array.isArray(body.results) || body.results.length !== pending.length) {
        throw new CannotCheck(`${where}: expected ${pending.length} results`);
      }
      const next = [];
      for (const [k, result] of body.results.entries()) {
        const { query, index, pages } = pending[k];
        const what = `${query.package.name}@${query.version}`;
        if (!isObject(result)) throw new CannotCheck(`${where}: the result for ${what} is not an object`);
        if (result.vulns !== undefined && !Array.isArray(result.vulns)) {
          throw new CannotCheck(`${where}: "vulns" for ${what} is not a list`);
        }
        for (const v of result.vulns ?? []) {
          if (!isObject(v) || typeof v.id !== 'string' || v.id === '') {
            throw new CannotCheck(`${where}: an advisory for ${what} has no id`);
          }
          ids[index].add(v.id);
        }
        const token = result.next_page_token;
        if (token !== undefined && typeof token !== 'string') {
          throw new CannotCheck(`${where}: "next_page_token" for ${what} is not a string`);
        }
        if (token) {
          if (pages >= MAX_PAGES) throw new CannotCheck(`${where}: more than ${MAX_PAGES} pages of advisories for ${what}`);
          next.push({ index, query: { ...query, page_token: token }, pages: pages + 1 });
        }
      }
      pending = next;
    }
  }
  return ids;
}

/** Summary, aliases and fixed versions of one advisory, for the log. */
async function advisory(fetchImpl, sleep, id, ecosystem, name) {
  const body = await request(fetchImpl, sleep, `${OSV_API}/vulns/${encodeURIComponent(id)}`, { method: 'GET' });
  if (body === null || typeof body !== 'object' || body.id !== id) {
    throw new CannotCheck(`${OSV_API}/vulns/${id}: the answer is not that advisory`);
  }
  const fixed = new Set();
  for (const affected of Array.isArray(body.affected) ? body.affected : []) {
    if (affected?.package?.ecosystem !== ecosystem || affected?.package?.name !== name) continue;
    for (const range of Array.isArray(affected.ranges) ? affected.ranges : []) {
      for (const event of Array.isArray(range?.events) ? range.events : []) {
        if (typeof event?.fixed === 'string') fixed.add(event.fixed);
      }
    }
  }
  const summary = typeof body.summary === 'string' && body.summary !== ''
    ? body.summary
    : String(body.details ?? '').split('\n')[0] || '(no summary)';
  return { summary, aliases: Array.isArray(body.aliases) ? body.aliases : [], fixed: [...fixed] };
}

function checkExceptionTable(exceptions) {
  for (const e of exceptions) {
    for (const key of ['ecosystem', 'package', 'version', 'id', 'reason', 'expires']) {
      if (typeof e?.[key] !== 'string' || e[key] === '') throw new CannotCheck(`exception without ${key}`);
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(e.expires) || Number.isNaN(Date.parse(e.expires + 'T00:00:00Z'))) {
      throw new CannotCheck(`exception ${e.id}: expires is not a date (${e.expires})`);
    }
  }
}

/**
 * Runs the check and returns its exit code. `fetchImpl`, `now`, `sleep` and `log` are parameters so that the check
 * can be tested without a network.
 */
export async function runCheck({
  lockfiles,
  exceptions = EXCEPTIONS,
  fetchImpl = globalThis.fetch,
  now = new Date(),
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  log = (line) => console.log(line),
} = {}) {
  try {
    checkExceptionTable(exceptions);
    const files = lockfiles && lockfiles.length > 0
      ? lockfiles
      : DEFAULT_LOCKFILES.map((rel) => fileURLToPath(new URL('../' + rel, import.meta.url)));
    // The same name and version can sit at several install paths; OSV is asked once per name and version.
    const byKey = new Map();
    for (const file of files) {
      const { packages, skipped } = readLockfile(file);
      log(`${oneLine(file)}: ${packages.length} registry packages to query, ${skipped} local entries skipped`);
      for (const p of packages) {
        const key = `${p.ecosystem}\0${p.name}\0${p.version}`;
        const seen = byKey.get(key);
        if (seen) {
          seen.dev = seen.dev && p.dev;
          seen.paths.push(p.path);
        } else {
          byKey.set(key, { ecosystem: p.ecosystem, name: p.name, version: p.version, dev: p.dev, paths: [p.path] });
        }
      }
    }
    const packages = [...byKey.values()];
    const ids = await queryBatch(fetchImpl, sleep, packages.map((p) => ({
      package: { ecosystem: p.ecosystem, name: p.name },
      version: p.version,
    })));

    const today = now.toISOString().slice(0, 10);
    const used = new Set();
    const findings = [];
    const excepted = [];
    for (const [i, p] of packages.entries()) {
      for (const id of [...ids[i]].sort()) {
        const info = await advisory(fetchImpl, sleep, id, p.ecosystem, p.name);
        const match = exceptions.find((e) =>
          e.ecosystem === p.ecosystem && e.package === p.name && e.version === p.version && e.id === id);
        const item = { ...p, id, ...info };
        if (match) used.add(match);
        if (match && today <= match.expires) excepted.push({ ...item, exception: match });
        else findings.push({ ...item, expired: match?.expires });
      }
    }

    for (const f of excepted) {
      log(`EXCEPTION ${f.ecosystem} ${oneLine(`${f.name}@${f.version} ${f.id}`)}: ${oneLine(f.summary)}; fixed in ` +
        `${oneLine(f.fixed.join(', ') || 'no listed version')}; until ${f.exception.expires}; ${f.exception.reason}`);
    }
    for (const f of findings) {
      const scope = f.ecosystem === 'npm' ? (f.dev ? 'dev only' : 'runtime') : 'crate';
      const aliases = f.aliases.length ? ` (${oneLine(f.aliases.join(', '))})` : '';
      log(`FINDING ${f.ecosystem} ${oneLine(`${f.name}@${f.version} ${f.id}`)}${aliases}: ${oneLine(f.summary)}; ` +
        `fixed in ${oneLine(f.fixed.join(', ') || 'no listed version')}; ${scope}; ${oneLine(f.paths.join(', '))}` +
        (f.expired ? `; its exception expired after ${f.expired}` : ''));
    }
    const stale = exceptions.filter((e) => !used.has(e));
    for (const e of stale) {
      log(`STALE EXCEPTION ${e.ecosystem} ${e.package}@${e.version} ${e.id}: OSV lists no such advisory for that version`);
    }
    if (findings.length > 0 || stale.length > 0) {
      log(`STOP: ${findings.length} advisories without a valid exception, ${stale.length} stale exceptions ` +
        `(${packages.length} packages checked)`);
      return 1;
    }
    log(`OK: ${packages.length} packages checked; no advisories` +
      (excepted.length ? ` except the ${excepted.length} listed exceptions` : ''));
    return 0;
  } catch (err) {
    if (!(err instanceof CannotCheck)) throw err;
    log(`STOP: the check could not run: ${oneLine(err.message, 600)}`);
    return 2;
  }
}

// Runs the check only when this file is the program node was given. Both paths are resolved to their real paths, so a
// symbolic link to this file runs it too. When process.argv[1] names no file, this file is not the program.
function isProgram() {
  if (!process.argv[1]) return false;
  let program;
  try {
    program = realpathSync(process.argv[1]);
  } catch {
    return false;
  }
  return program === realpathSync(fileURLToPath(import.meta.url));
}

if (isProgram()) {
  runCheck({ lockfiles: process.argv.slice(2) }).then(
    (code) => { process.exitCode = code; },
    (err) => {
      // An error this script did not expect: the stack first, then the STOP line. Both go to stdout, in order, so the
      // output ends with the STOP line.
      console.log(String(err?.stack ?? err));
      console.log(`STOP: the check could not run: ${oneLine(String(err), 600)}`);
      process.exitCode = 2;
    },
  );
}

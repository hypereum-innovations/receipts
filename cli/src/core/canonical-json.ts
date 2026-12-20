/**
 * Returns canonical JSON for the bytes a trust root signs and for the verification
 * run ID. Object keys are sorted, whitespace between tokens omitted, and strings
 * and integers written in JSON.stringify form. Keys whose value is undefined are
 * left out. The Rust port (`verifier-rs/src/ojson.rs`, `OJson::canonical`) uses
 * the same ordering and representation for the profile domain of ASCII field
 * names, strings, safe integers, booleans, arrays and objects.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
    return `{${entries.join(',')}}`;
  }
  return JSON.stringify(value);
}

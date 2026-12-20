//! JSON as `JSON.parse` reads it: objects keep their keys in order (a repeated key keeps its first place and
//! takes its last value), every number is an f64 parsed with correct rounding, and the JavaScript conversions the
//! TS core applies to trust files and disclosures (`String()`, `Number()`, truthiness, `Object.keys`, the `in`
//! operator) are reproduced on top. `canonical` follows `canonicalizeJson` in `cli/src/core/canonical-json.ts`.
use crate::js::{cmp_utf16, json_quote, number_to_string, object_keys_order, string_to_number};

#[derive(Clone, Debug, PartialEq)]
pub enum OJson {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<OJson>),
    Obj(Vec<(String, OJson)>),
}

/// Parse JSON text using `JSON.parse` conventions. This parser rejects nesting deeper than 512
/// and replaces lone surrogates with U+FFFD.
pub fn parse(text: &str) -> Result<OJson, String> {
    let mut p = Parser { b: text.as_bytes(), pos: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.b.len() {
        return Err(format!("Unexpected non-whitespace character after JSON at position {}", p.pos));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn err<T>(&self) -> Result<T, String> {
        Err(format!("Unexpected token in JSON at position {}", self.pos))
    }
    fn value(&mut self, depth: usize) -> Result<OJson, String> {
        if depth > 512 {
            return Err("JSON nesting too deep".into());
        }
        match self.b.get(self.pos) {
            Some(b'{') => {
                self.pos += 1;
                let mut entries: Vec<(String, OJson)> = Vec::new();
                self.ws();
                if self.b.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(OJson::Obj(entries));
                }
                loop {
                    self.ws();
                    if self.b.get(self.pos) != Some(&b'"') {
                        return self.err();
                    }
                    let k = self.string()?;
                    self.ws();
                    if self.b.get(self.pos) != Some(&b':') {
                        return self.err();
                    }
                    self.pos += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    match entries.iter_mut().find(|(ek, _)| *ek == k) {
                        Some(slot) => slot.1 = v,
                        None => entries.push((k, v)),
                    }
                    self.ws();
                    match self.b.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(OJson::Obj(entries));
                        }
                        _ => return self.err(),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.b.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(OJson::Arr(items));
                }
                loop {
                    self.ws();
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(OJson::Arr(items));
                        }
                        _ => return self.err(),
                    }
                }
            }
            Some(b'"') => Ok(OJson::Str(self.string()?)),
            Some(b't') if self.b[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(OJson::Bool(true))
            }
            Some(b'f') if self.b[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(OJson::Bool(false))
            }
            Some(b'n') if self.b[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(OJson::Null)
            }
            Some(c) if *c == b'-' || c.is_ascii_digit() => self.number(),
            _ => self.err(),
        }
    }
    fn number(&mut self) -> Result<OJson, String> {
        let start = self.pos;
        let b = self.b;
        if b.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match b.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(c) if c.is_ascii_digit() => {
                while b.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return self.err(),
        }
        if b.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            if !b.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                return self.err();
            }
            while b.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(b.get(self.pos), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(b.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !b.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                return self.err();
            }
            while b.get(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let text = std::str::from_utf8(&b[start..self.pos]).map_err(|e| e.to_string())?;
        text.parse::<f64>().map(OJson::Num).map_err(|e| e.to_string())
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let s = self.b.get(self.pos..self.pos + 4).ok_or("Bad Unicode escape in JSON")?;
        let s = std::str::from_utf8(s).map_err(|_| "Bad Unicode escape in JSON".to_string())?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("Bad Unicode escape in JSON".into());
        }
        self.pos += 4;
        u32::from_str_radix(s, 16).map_err(|e| e.to_string())
    }
    fn string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while self.pos < self.b.len() && self.b[self.pos] != b'"' && self.b[self.pos] != b'\\' && self.b[self.pos] >= 0x20 {
                self.pos += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.pos]).map_err(|e| e.to_string())?);
            match self.b.get(self.pos) {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = *self.b.get(self.pos).ok_or("Unterminated string in JSON")?;
                    self.pos += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let mut code = hi;
                            if (0xd800..0xdc00).contains(&hi) && self.b[self.pos..].starts_with(b"\\u") {
                                let save = self.pos;
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if (0xdc00..0xe000).contains(&lo) {
                                    code = 0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00);
                                } else {
                                    self.pos = save;
                                }
                            }
                            // JavaScript can retain an unpaired surrogate. Rust substitutes U+FFFD.
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return Err(format!("Bad escaped character in JSON at position {}", self.pos - 1)),
                    }
                }
                _ => return Err(format!("Bad control character in string literal in JSON at position {}", self.pos)),
            }
        }
    }
}

/// The names `in` finds on every object through `Object.prototype`.
const OBJECT_PROTO: &[&str] = &[
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "__lookupGetter__",
    "__lookupSetter__",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toString",
    "valueOf",
    "__proto__",
    "toLocaleString",
];

/// The names `in` finds on every array through `Array.prototype` (Node 20).
const ARRAY_PROTO: &[&str] = &[
    "length", "at", "concat", "copyWithin", "fill", "find", "findIndex", "findLast", "findLastIndex", "lastIndexOf",
    "pop", "push", "reverse", "shift", "unshift", "slice", "sort", "splice", "includes", "indexOf", "join", "keys",
    "entries", "values", "forEach", "filter", "flat", "flatMap", "map", "every", "some", "reduce", "reduceRight",
    "toReversed", "toSorted", "toSpliced", "with",
];

fn array_index(k: &str) -> Option<usize> {
    if k == "0" {
        return Some(0);
    }
    if k.is_empty() || k.starts_with('0') || !k.bytes().all(|b| b.is_ascii_digit()) || k.len() > 10 {
        return None;
    }
    k.parse::<u64>().ok().filter(|n| *n < u32::MAX as u64).map(|n| n as usize)
}

impl OJson {
    /// An own property of an object.
    pub fn get(&self, key: &str) -> Option<&OJson> {
        match self {
            OJson::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    /// `v[key]` as far as a JSON value has it: an own property of an object, or an element of an array.
    pub fn index(&self, key: &str) -> Option<&OJson> {
        match self {
            OJson::Obj(_) => self.get(key),
            OJson::Arr(items) => array_index(key).and_then(|i| items.get(i)),
            _ => None,
        }
    }
    /// `typeof v === 'object' && v !== null`.
    pub fn is_object(&self) -> bool {
        matches!(self, OJson::Obj(_) | OJson::Arr(_))
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            OJson::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_num(&self) -> Option<f64> {
        match self {
            OJson::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[OJson]> {
        match self {
            OJson::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn truthy(&self) -> bool {
        match self {
            OJson::Null => false,
            OJson::Bool(b) => *b,
            OJson::Num(n) => *n != 0.0 && !n.is_nan(),
            OJson::Str(s) => !s.is_empty(),
            _ => true,
        }
    }
    /// `String(v)`, which a template literal also gives.
    pub fn js_string(&self) -> String {
        match self {
            OJson::Null => "null".into(),
            OJson::Bool(b) => b.to_string(),
            OJson::Num(n) => number_to_string(*n),
            OJson::Str(s) => s.clone(),
            OJson::Arr(items) => items
                .iter()
                .map(|x| if matches!(x, OJson::Null) { String::new() } else { x.js_string() })
                .collect::<Vec<_>>()
                .join(","),
            OJson::Obj(_) => "[object Object]".into(),
        }
    }
    /// `Number(v)`: ToNumber after ToPrimitive.
    pub fn js_number(&self) -> f64 {
        match self {
            OJson::Null => 0.0,
            OJson::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            OJson::Num(n) => *n,
            OJson::Str(s) => string_to_number(s),
            OJson::Arr(_) => string_to_number(&self.js_string()),
            OJson::Obj(_) => f64::NAN,
        }
    }
    /// `Object.keys(v)`.
    pub fn keys(&self) -> Vec<String> {
        match self {
            OJson::Obj(entries) => object_keys_order(entries).into_iter().map(String::from).collect(),
            OJson::Arr(items) => (0..items.len()).map(|i| i.to_string()).collect(),
            OJson::Str(s) => (0..s.encode_utf16().count()).map(|i| i.to_string()).collect(),
            _ => Vec::new(),
        }
    }
    /// `key in v` for an object or an array (the caller has checked it is one: `in` throws otherwise).
    pub fn has(&self, key: &str) -> bool {
        match self {
            OJson::Obj(entries) => entries.iter().any(|(k, _)| k == key) || OBJECT_PROTO.contains(&key),
            OJson::Arr(items) => {
                array_index(key).is_some_and(|i| i < items.len()) || ARRAY_PROTO.contains(&key) || OBJECT_PROTO.contains(&key)
            }
            _ => false,
        }
    }
    /// `canonicalizeJson`: object keys sorted by UTF-16 code units, `JSON.stringify` for the leaves.
    pub fn canonical(&self) -> String {
        match self {
            OJson::Null => "null".into(),
            OJson::Bool(b) => b.to_string(),
            OJson::Num(n) => {
                if n.is_finite() {
                    number_to_string(*n)
                } else {
                    "null".into()
                }
            }
            OJson::Str(s) => json_quote(s),
            OJson::Arr(items) => format!("[{}]", items.iter().map(|x| x.canonical()).collect::<Vec<_>>().join(",")),
            OJson::Obj(entries) => {
                let mut sorted: Vec<&(String, OJson)> = entries.iter().collect();
                sorted.sort_by(|a, b| cmp_utf16(&a.0, &b.0));
                format!(
                    "{{{}}}",
                    sorted.iter().map(|(k, v)| format!("{}:{}", json_quote(k), v.canonical())).collect::<Vec<_>>().join(",")
                )
            }
        }
    }
    /// The value without one of its object keys.
    pub fn without(&self, key: &str) -> OJson {
        match self {
            OJson::Obj(entries) => OJson::Obj(entries.iter().filter(|(k, _)| k != key).cloned().collect()),
            other => other.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_as_json_parse_does() {
        let v = parse(r#"{"b":1,"a":[1.5,"xé",null,true],"b":2,"1":0}"#).unwrap();
        assert_eq!(v.keys(), vec!["1", "b", "a"]);
        assert_eq!(v.get("b"), Some(&OJson::Num(2.0)));
        assert_eq!(v.canonical(), r#"{"1":0,"a":[1.5,"xé",null,true],"b":2}"#);
        for bad in ["01", "1.", ".5", "[1,]", "{\"a\":1,}", "'x'", "\"\t\"", "-", "1e", "nul"] {
            assert!(parse(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(parse("1e400").unwrap().canonical(), "null");
        assert_eq!(parse("-0").unwrap().canonical(), "0");
    }
}

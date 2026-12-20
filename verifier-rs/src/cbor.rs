//! Strict deterministic CBOR (RFC 8949 Section 4.2.1, core deterministic encoding), as in `cli/src/core/cbor.ts`.
//! Map keys are sorted bytewise over their encodings (lexicographic, not length-first), so the
//! encoder and the strict decoder agree with go-cose and any other Section 4.2.1 encoder: integer key 24
//! (0x18 0x18) sorts before -1 (0x20).
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(BTreeMap<Key, Value>),
    Tag(u64, Box<Value>),
}

/// A map key. The TS core takes any CBOR value as a key, so this does too: integers in the i64 range, text and
/// bytes are kept as such for lookups, and every other key (a larger integer, a boolean, null, an array, a map or
/// a tag) is kept as its exact encoding, never truncated: a key outside i64 once wrapped to a different key on
/// re-encode (cargo-fuzz cbor_decode regression).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
    Other(Vec<u8>),
}

/// The key for a decoded value whose encoding is `raw`.
pub fn key_of(v: &Value, raw: &[u8]) -> Key {
    match v {
        Value::Int(i) => i64::try_from(*i).map(Key::Int).unwrap_or_else(|_| Key::Other(raw.to_vec())),
        Value::Text(s) => Key::Text(s.clone()),
        Value::Bytes(b) => Key::Bytes(b.clone()),
        _ => Key::Other(raw.to_vec()),
    }
}

pub fn key_bytes(k: &Key) -> Vec<u8> {
    match k {
        Key::Int(i) => encode(&Value::Int(*i as i128)),
        Key::Text(s) => encode(&Value::Text(s.clone())),
        Key::Bytes(b) => encode(&Value::Bytes(b.clone())),
        Key::Other(raw) => raw.clone(),
    }
}

pub fn key_value(k: &Key) -> Value {
    match k {
        Key::Int(i) => Value::Int(*i as i128),
        Key::Text(s) => Value::Text(s.clone()),
        Key::Bytes(b) => Value::Bytes(b.clone()),
        Key::Other(raw) => decode(raw).unwrap_or(Value::Null),
    }
}

/// A map's entries in the order the TS core iterates them: the order of their encoded keys, which is the order
/// the strict decoder read them in.
pub fn entries_in_order(map: &BTreeMap<Key, Value>) -> Vec<(&Key, &Value)> {
    let mut entries: Vec<(Vec<u8>, &Key, &Value)> = map.iter().map(|(k, v)| (key_bytes(k), k, v)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.into_iter().map(|(_, k, v)| (k, v)).collect()
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Int(i) if *i >= 0 => head(0, *i as u64, out),
        Value::Int(i) => head(1, (-1 - i) as u64, out),
        Value::Bytes(b) => {
            head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            head(4, items.len() as u64, out);
            for x in items {
                encode_into(x, out);
            }
        }
        Value::Map(map) => {
            let mut entries: Vec<(Vec<u8>, &Value)> = map.iter().map(|(k, val)| (key_bytes(k), val)).collect();
            // Core deterministic map ordering (RFC 8949 Section 4.2.1): bytewise over the encoded keys.
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            head(5, entries.len() as u64, out);
            for (kb, val) in entries {
                out.extend_from_slice(&kb);
                encode_into(val, out);
            }
        }
        Value::Tag(t, inner) => {
            head(6, *t, out);
            encode_into(inner, out);
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("CBOR: unexpected end")?;
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        // checked: n can be u64::MAX from a hostile length head (cargo-fuzz)
        if n > self.buf.len() - self.pos {
            return Err("CBOR: unexpected end".into());
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn arg(&mut self, ai: u8) -> Result<u64, String> {
        match ai {
            0..=23 => Ok(ai as u64),
            24 => {
                let v = self.byte()? as u64;
                if v < 24 {
                    Err("CBOR: non-shortest form".into())
                } else {
                    Ok(v)
                }
            }
            25 | 26 | 27 => {
                let (w, min) = match ai {
                    25 => (2usize, 256u64),
                    26 => (4, 65536),
                    _ => (8, 4294967296),
                };
                let mut v = 0u64;
                for b in self.take(w)? {
                    v = (v << 8) | *b as u64;
                }
                if v < min {
                    Err("CBOR: non-shortest form".into())
                } else {
                    Ok(v)
                }
            }
            _ => Err("CBOR: indefinite length or reserved additional info".into()),
        }
    }
    /// The capacity to reserve for a declared count: never more than the input left, since every item takes a
    /// byte at least. A larger count is malformed and ends in "unexpected end", as in TS; reserving it verbatim
    /// was an OOM vector (cargo-fuzz, cbor_decode target).
    fn capacity(&self, n: u64) -> usize {
        (n.min((self.buf.len() - self.pos) as u64)) as usize
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 64 {
            return Err("CBOR: nesting too deep".into());
        }
        let ib = self.byte()?;
        let (major, ai) = (ib >> 5, ib & 0x1f);
        match major {
            0 => Ok(Value::Int(self.arg(ai)? as i128)),
            1 => Ok(Value::Int(-1 - self.arg(ai)? as i128)),
            2 => {
                let n = self.arg(ai)?;
                let n = usize::try_from(n).map_err(|_| "CBOR: unexpected end".to_string())?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.arg(ai)?;
                let n = usize::try_from(n).map_err(|_| "CBOR: unexpected end".to_string())?;
                let bytes = self.take(n)?.to_vec();
                Ok(Value::Text(String::from_utf8(bytes).map_err(|_| "CBOR: invalid utf8 text string".to_string())?))
            }
            4 => {
                let n = self.arg(ai)?;
                let mut items = Vec::with_capacity(self.capacity(n));
                for _ in 0..n {
                    items.push(self.value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.arg(ai)?;
                let mut map = BTreeMap::new();
                let mut prev: Option<Vec<u8>> = None;
                for _ in 0..n {
                    let start = self.pos;
                    let k = self.value(depth + 1)?;
                    let kb = self.buf[start..self.pos].to_vec();
                    if let Some(p) = &prev {
                        if *p == kb {
                            return Err("CBOR: duplicate map key".into());
                        }
                        if *p > kb {
                            return Err("CBOR: map keys not in deterministic order".into());
                        }
                    }
                    let key = key_of(&k, &kb);
                    prev = Some(kb);
                    let val = self.value(depth + 1)?;
                    map.insert(key, val);
                }
                Ok(Value::Map(map))
            }
            6 => {
                let t = self.arg(ai)?;
                Ok(Value::Tag(t, Box::new(self.value(depth + 1)?)))
            }
            7 => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err("CBOR: floats and simple values are not in the receipts profile".into()),
            },
            _ => Err("CBOR: bad major type".into()),
        }
    }
}

pub fn decode(buf: &[u8]) -> Result<Value, String> {
    let mut r = Reader { buf, pos: 0 };
    let v = r.value(0)?;
    if r.pos != buf.len() {
        return Err("CBOR: trailing bytes".into());
    }
    Ok(v)
}

impl Value {
    pub fn get<'a>(&'a self, key: &Key) -> Option<&'a Value> {
        if let Value::Map(m) = self {
            m.get(key)
        } else {
            None
        }
    }
    pub fn get_int(&self, k: i64) -> Option<&Value> {
        self.get(&Key::Int(k))
    }
    pub fn get_text(&self, k: &str) -> Option<&Value> {
        self.get(&Key::Text(k.to_string()))
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Value::Bytes(b) = self {
            Some(b)
        } else {
            None
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        if let Value::Text(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_int(&self) -> Option<i128> {
        if let Value::Int(i) = self {
            Some(*i)
        } else {
            None
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        if let Value::Array(a) = self {
            Some(a)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_declared_container_lengths_are_rejected_not_allocated() {
        // cargo-fuzz regression: 0x9a + u32 length 0x1a000000 pre-allocated
        // ~28 GB of element slots before any byte was consumed.
        assert_eq!(decode(&[0x9a, 0x1a, 0x00, 0x00, 0x00]), Err("CBOR: unexpected end".to_string()));
        assert!(decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode(&[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        // a legal small array still decodes and re-encodes identically
        let v = decode(&[0x82, 0x01, 0x02]).expect("small array");
        assert_eq!(encode(&v), vec![0x82, 0x01, 0x02]);
    }

    #[test]
    fn out_of_range_integer_keys_round_trip_not_truncated() {
        // cargo-fuzz: map { 9: 0, -1-0xcda2096060600900: ... } once re-encoded with the huge negative key wrapped
        // into a positive i64. The TS core reads any key, so this reads it too, and re-encodes the same bytes.
        let bytes: [u8; 21] = [
            162, 9, 0, 59, 205, 162, 9, 96, 96, 96, 9, 0, 59, 205, 162, 9, 96, 96, 96, 96, 96,
        ];
        let v = decode(&bytes).expect("a map with an integer key beyond i64");
        assert_eq!(encode(&v), bytes.to_vec());
        // Keys of every other type round-trip too: [1] and true as keys, in encoded order.
        let other = [0xa2, 0x81, 0x01, 0x00, 0xf5, 0x01];
        let v = decode(&other).expect("array and boolean keys");
        assert_eq!(encode(&v), other.to_vec());
        let Value::Map(m) = &v else { panic!("not a map") };
        let order: Vec<Vec<u8>> = entries_in_order(m).iter().map(|(k, _)| key_bytes(k)).collect();
        assert_eq!(order, vec![vec![0x81, 0x01], vec![0xf5]]);
    }

    #[test]
    fn overflow_lengths_do_not_panic() {
        // cargo-fuzz: byte string with u64::MAX length overflowed pos+n
        assert!(decode(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(decode(&[0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x61]).is_err());
    }
}

//! The JavaScript semantics the TypeScript core relies on wherever a decoded value reaches a decision or a detail:
//! `String()` and `Number()` of decoded CBOR and JSON values, truthiness, `Number.prototype.toString`,
//! `String.prototype.trim`, UTF-16 ordering, `JSON.stringify` of a string, `Date.prototype.toUTCString`, and Node's
//! lenient base64 and hex decoders. The verifier must give the answer the TS core gives on every input, including
//! inputs no issuer writes, so these follow the ECMAScript and Node definitions rather than Rust's own.
use crate::cbor::{decode, Key, Value};

/// `Number.MAX_SAFE_INTEGER`.
pub const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// `Number.isSafeInteger`.
pub fn is_safe_integer(x: f64) -> bool {
    x.is_finite() && x.fract() == 0.0 && x.abs() <= MAX_SAFE
}

/// `Number.isInteger`.
pub fn is_integer(x: f64) -> bool {
    x.is_finite() && x.fract() == 0.0
}

/// `Number.prototype.toString()` in base 10: the shortest digits that round-trip, placed as ECMAScript says.
pub fn number_to_string(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x == 0.0 {
        return "0".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if x < 0.0 {
        return format!("-{}", number_to_string(-x));
    }
    let sci = format!("{:e}", x);
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let e: i32 = exp.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = e + 1;
    if k <= n && n <= 21 {
        format!("{}{}", digits, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let e1 = n - 1;
        let sign = if e1 >= 0 { '+' } else { '-' };
        if k == 1 {
            format!("{}e{}{}", digits, sign, e1.abs())
        } else {
            format!("{}.{}e{}{}", &digits[..1], &digits[1..], sign, e1.abs())
        }
    }
}

/// ECMAScript WhiteSpace and LineTerminator: what `trim` removes and what `\s` matches.
pub fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// `String.prototype.trim`.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}

/// `\p{Cc}`: a control character.
pub fn is_control(c: char) -> bool {
    (c as u32) <= 0x1f || (0x7f..=0x9f).contains(&(c as u32))
}

/// A string's length in UTF-16 code units, as `String.prototype.length`.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// The default `Array.prototype.sort` order of strings: by UTF-16 code units.
pub fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// `StringToNumber`: what `Number(text)` gives.
pub fn string_to_number(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [("0x", 16u32), ("0X", 16), ("0o", 8), ("0O", 8), ("0b", 2), ("0B", 2)] {
        if let Some(rest) = t.strip_prefix(prefix) {
            if rest.is_empty() || !rest.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            // Integer parsing is exact through 128 bits. The f64 conversion can round.
            // A larger input already exceeds the safe integer bound.
            return match u128::from_str_radix(rest, radix) {
                Ok(v) => v as f64,
                Err(_) => rest.chars().fold(0.0, |acc, c| acc * radix as f64 + c.to_digit(radix).unwrap_or(0) as f64),
            };
        }
    }
    let (neg, body) = match t.as_bytes()[0] {
        b'+' => (false, &t[1..]),
        b'-' => (true, &t[1..]),
        _ => (false, t),
    };
    let value = if body == "Infinity" {
        f64::INFINITY
    } else if is_decimal_literal(body) {
        body.parse::<f64>().unwrap_or(f64::NAN)
    } else {
        return f64::NAN;
    };
    if neg {
        -value
    } else {
        value
    }
}

/// `StrUnsignedDecimalLiteral` without Infinity: digits with an optional fraction, or a fraction alone, then an
/// optional exponent.
fn is_decimal_literal(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let int_digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
    i += int_digits;
    let mut frac_digits = 0;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        frac_digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        i += frac_digits;
    }
    if int_digits == 0 && frac_digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let exp_digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        if exp_digits == 0 {
            return false;
        }
        i += exp_digits;
    }
    i == b.len()
}

/// `JSON.stringify` of a string.
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn unbase64(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => 255,
    }
}

/// `Buffer.from(text, 'base64')` (and `'base64url'`, the same decoder) in Node 20: both alphabets, characters
/// outside them skipped, decoding stopped at the first `=`, a final lone character dropped and unused bits ignored.
/// Node reads each UTF-16 code unit through its low byte.
pub fn node_base64_decode(s: &str) -> Vec<u8> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let src: Vec<u8> = units.iter().map(|u| (*u & 0xff) as u8).collect();
    let srclen = src.len();
    // The buffer Node allocates (base64ByteLength), and the size its decoder computes (base64_decoded_size).
    let mut bytes = srclen;
    if bytes > 0 && units[bytes - 1] == 0x3d {
        bytes -= 1;
    }
    if bytes > 1 && units[bytes - 1] == 0x3d {
        bytes -= 1;
    }
    let dstlen = (bytes * 3) >> 2;
    let decoded_size = if srclen < 2 {
        0
    } else {
        let mut size = srclen;
        if units[size - 1] == 0x3d {
            size -= 1;
            if units[size - 1] == 0x3d {
                size -= 1;
            }
        }
        if size > 1 {
            (size / 4) * 3 + (size % 4 + 1) / 2
        } else {
            0
        }
    };
    let mut dst = vec![0u8; dstlen];
    let available = dstlen.min(decoded_size);
    let max_k = available / 3 * 3;
    let mut max_i = srclen / 4 * 4;
    let (mut i, mut k) = (0usize, 0usize);
    while i < max_i && k < max_k {
        let txt = [unbase64(src[i]), unbase64(src[i + 1]), unbase64(src[i + 2]), unbase64(src[i + 3])];
        if txt.iter().any(|t| *t & 0x80 != 0) {
            if !decode_group_slow(&mut dst, &src, &mut i, &mut k) {
                dst.truncate(k);
                return dst;
            }
            max_i = i + (srclen - i) / 4 * 4;
        } else {
            let v = ((txt[0] as u32) << 18) | ((txt[1] as u32) << 12) | ((txt[2] as u32) << 6) | txt[3] as u32;
            dst[k] = (v >> 16) as u8;
            dst[k + 1] = (v >> 8) as u8;
            dst[k + 2] = v as u8;
            i += 4;
            k += 3;
        }
    }
    if i < srclen && k < dstlen {
        decode_group_slow(&mut dst, &src, &mut i, &mut k);
    }
    dst.truncate(k);
    dst
}

/// Node's `base64_decode_group_slow` skips invalid bytes within a group of four symbols.
/// A false result stops decoding.
fn decode_group_slow(dst: &mut [u8], src: &[u8], i: &mut usize, k: &mut usize) -> bool {
    let (srclen, dstlen) = (src.len(), dst.len());
    let mut hi = 0u8;
    for step in 0..4 {
        let lo = loop {
            let c = src[*i];
            let lo = unbase64(c);
            *i += 1;
            if lo < 64 {
                break lo;
            }
            if c == b'=' || *i >= srclen {
                return false;
            }
        };
        match step {
            1 => {
                dst[*k] = ((hi & 0x3f) << 2) | ((lo & 0x30) >> 4);
                *k += 1;
            }
            2 => {
                dst[*k] = ((hi & 0x0f) << 4) | ((lo & 0x3c) >> 2);
                *k += 1;
            }
            3 => {
                dst[*k] = ((hi & 0x03) << 6) | (lo & 0x3f);
                *k += 1;
            }
            _ => {}
        }
        if *i >= srclen || *k >= dstlen {
            return false;
        }
        hi = lo;
    }
    true
}

/// `Buffer.from(text, 'hex')`: pairs of hex digits, stopping at the first pair that is not one.
pub fn node_hex_decode(s: &str) -> Vec<u8> {
    let src: Vec<u8> = s.encode_utf16().map(|u| (u & 0xff) as u8).collect();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(src.len() / 2);
    for pair in src.chunks_exact(2) {
        match (hex(pair[0]), hex(pair[1])) {
            (Some(a), Some(b)) => out.push((a * 16 + b) as u8),
            _ => break,
        }
    }
    out
}

/// A decoded CBOR value as the TS core holds it: `None` is `undefined`. `plain` says whether maps have gone
/// through `cborToPlain` (plain objects, "[object Object]") or are still `Map`s ("[object Map]").
pub fn cbor_string(v: Option<&Value>, plain: bool) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Int(i)) => i.to_string(),
        Some(Value::Text(s)) => s.clone(),
        Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| if matches!(x, Value::Null) { String::new() } else { cbor_string(Some(x), plain) })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Map(_)) => if plain { "[object Object]" } else { "[object Map]" }.into(),
        Some(Value::Tag(..)) => "[object Object]".into(),
    }
}

/// `String(v ?? '')`.
pub fn cbor_string_or_empty(v: Option<&Value>, plain: bool) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        other => cbor_string(other, plain),
    }
}

/// `Number(v)`.
pub fn cbor_number(v: Option<&Value>, plain: bool) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Int(i)) => *i as f64,
        Some(Value::Text(s)) => string_to_number(s),
        Some(Value::Bytes(b)) => string_to_number(&String::from_utf8_lossy(b)),
        Some(Value::Array(_)) => string_to_number(&cbor_string(v, plain)),
        Some(Value::Map(_)) | Some(Value::Tag(..)) => f64::NAN,
    }
}

pub fn cbor_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::Text(s)) => !s.is_empty(),
        _ => true,
    }
}

/// The value when TS holds it as a `number` (an integer in the safe range; a larger one is a `bigint`).
pub fn cbor_js_number(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) if (i.unsigned_abs() as f64) <= MAX_SAFE => Some(*i as f64),
        _ => None,
    }
}

/// `String(key)` for a map key, as the TS core names it in an error.
pub fn key_string(k: &Key) -> String {
    match k {
        Key::Int(i) => i.to_string(),
        Key::Text(s) => s.clone(),
        Key::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Key::Other(raw) => decode(raw).map(|v| cbor_string(Some(&v), false)).unwrap_or_default(),
    }
}

/// `new Date(seconds * 1000).toUTCString()`.
pub fn utc_text(seconds: f64) -> String {
    let ms = seconds * 1000.0;
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return "Invalid Date".into();
    }
    let ms = ms.trunc() as i64;
    let days = ms.div_euclid(86_400_000);
    let in_day = ms.rem_euclid(86_400_000) / 1000;
    let (h, m, s) = (in_day / 3600, (in_day / 60) % 60, in_day % 60);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let year_text = if year >= 0 { format!("{:04}", year) } else { format!("-{:04}", -year) };
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        weekday,
        d,
        months[(month - 1) as usize],
        year_text,
        h,
        m,
        s
    )
}

/// `Object.keys` order: array-index keys first in ascending order, then the other keys in insertion order.
pub fn object_keys_order<'a, T>(entries: &'a [(String, T)]) -> Vec<&'a str> {
    let index = |k: &str| -> Option<u32> {
        if k == "0" {
            return Some(0);
        }
        if k.is_empty() || k.starts_with('0') || !k.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        k.parse::<u64>().ok().filter(|n| *n < u32::MAX as u64).map(|n| n as u32)
    };
    let mut indices: Vec<(u32, &str)> = entries.iter().filter_map(|(k, _)| index(k).map(|n| (n, k.as_str()))).collect();
    indices.sort_by_key(|(n, _)| *n);
    let mut keys: Vec<&str> = indices.into_iter().map(|(_, k)| k).collect();
    keys.extend(entries.iter().filter(|(k, _)| index(k).is_none()).map(|(k, _)| k.as_str()));
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_base64_matches_node_20() {
        // Outputs measured with Node v20.20.2 (Buffer.from(text, 'base64url')).
        for (input, hex) in [
            ("QUJD", "414243"),
            ("QU JD", "414243"),
            ("QU$JD", "414243"),
            ("QUJD=", "414243"),
            ("QU=JD", "41"),
            ("QUI", "4142"),
            ("QUI=", "4142"),
            ("QUI==", "4142"),
            ("Q", ""),
            ("QQ", "41"),
            ("QQ=", "41"),
            ("-_-_", "fbffbf"),
            ("+/+/", "fbffbf"),
            ("QUJD\nRUY", "4142434546"),
            ("QUJ=D", "4142"),
            ("Q=UJD", ""),
            ("QUJDR", "414243"),
            ("=QUJD", ""),
            ("QU\u{e9}JD", "414243"),
            ("QUJ\u{0}D", "414243"),
        ] {
            let got: String = node_base64_decode(input).iter().map(|b| format!("{:02x}", b)).collect();
            assert_eq!(got, hex, "{:?}", input);
        }
    }

    #[test]
    fn numbers_print_and_parse_as_in_javascript() {
        for (x, s) in [
            (0.0, "0"),
            (-8.0, "-8"),
            (1.5, "1.5"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (1.2345e-7, "1.2345e-7"),
            (0.000001, "0.000001"),
            (f64::NAN, "NaN"),
            (9007199254740993.0, "9007199254740992"),
        ] {
            assert_eq!(number_to_string(x), s);
        }
        for (s, x) in [("12", 12.0), (" 12 ", 12.0), ("", 0.0), ("0x10", 16.0), ("1e3", 1000.0), (".5", 0.5), ("-8", -8.0)] {
            assert_eq!(string_to_number(s), x, "{:?}", s);
        }
        for s in ["abc", "1_000", "--1", "0x", "1e", "-0x10"] {
            assert!(string_to_number(s).is_nan(), "{:?}", s);
        }
    }

    #[test]
    fn utc_text_matches_to_utc_string() {
        // Outputs measured with Node v20.20.2 (new Date(seconds * 1000).toUTCString()).
        for (seconds, text) in [
            (0.0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (1794052800.0, "Sat, 07 Nov 2026 12:00:00 GMT"),
            (-1.0, "Wed, 31 Dec 1969 23:59:59 GMT"),
            (-0.5, "Wed, 31 Dec 1969 23:59:59 GMT"),
            (1.9999, "Thu, 01 Jan 1970 00:00:01 GMT"),
            (951782400.0, "Tue, 29 Feb 2000 00:00:00 GMT"),
            (4102444800.0, "Fri, 01 Jan 2100 00:00:00 GMT"),
            (8.64e12, "Sat, 13 Sep 275760 00:00:00 GMT"),
            (-8.64e12, "Tue, 20 Apr -271821 00:00:00 GMT"),
            (-62135596800.0, "Mon, 01 Jan 0001 00:00:00 GMT"),
            (-62167219200.0, "Sat, 01 Jan 0000 00:00:00 GMT"),
            (-62198755200.0, "Fri, 01 Jan -0001 00:00:00 GMT"),
            (-62198755201.0, "Thu, 31 Dec -0002 23:59:59 GMT"),
            (253402300800.0, "Sat, 01 Jan 10000 00:00:00 GMT"),
            (8.64e12 + 0.001, "Invalid Date"),
            (-8.64e12 - 0.001, "Invalid Date"),
            (1e17, "Invalid Date"),
            (f64::NAN, "Invalid Date"),
        ] {
            assert_eq!(utc_text(seconds), text, "{}", seconds);
        }
    }
}

//! The action line, as in `cli/src/core/action-line.ts`: one sentence that says what the agent did or tried to do, from the
//! capsule's risk tier, verdict class and method. The method is the issuer's own text and is never translated;
//! the words around it come from two fixed tables.
use crate::js::is_control;
use crate::ojson::OJson;
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "state")]
pub enum ActionLine {
    #[serde(rename = "line")]
    Line { text: String, html: String, before: String, method: String, after: String },
    #[serde(rename = "no_line")]
    NoLine { reason: String },
}

fn action_by_risk_tier(tier: &str) -> Option<(&'static str, &'static str)> {
    Some(match tier {
        "read" => ("Read data", "Tried to read data"),
        "write" => ("Changed data", "Tried to change data"),
        "destructive" => ("Made a permanent change", "Tried to make a permanent change"),
        "financial" => ("Moved money", "Tried to move money"),
        "external_communication" => ("Sent a message", "Tried to send a message"),
        _ => return None,
    })
}

fn outcome_by_verdict_class(verdict: &str) -> Option<Option<&'static str>> {
    Some(match verdict {
        "executed" => None,
        "blocked" => Some("It was blocked."),
        "denied" => Some("It was denied."),
        "errored" => Some("It ended with an error."),
        "engine_failure" => Some("The policy check could not run."),
        "timed_out" => Some("It timed out."),
        _ => return None,
    })
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' | '<' | '>' | '"' | '\'' => out.push_str(&format!("&#{};", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn no_line(reason: &str) -> ActionLine {
    ActionLine::NoLine { reason: reason.into() }
}

/// `actionLine`. An error is the TypeError TS throws for a record without an operation.
pub fn action_line(record: &OJson) -> Result<ActionLine, String> {
    if matches!(record, OJson::Null) {
        return Err("Cannot read properties of null (reading 'operation')".into());
    }
    let operation = match record.index("operation") {
        None => return Err("Cannot read properties of undefined (reading 'risk_tier')".into()),
        Some(OJson::Null) => return Err("Cannot read properties of null (reading 'risk_tier')".into()),
        Some(op) => op,
    };
    let tier = operation.index("risk_tier").and_then(|t| t.as_str()).and_then(action_by_risk_tier);
    let Some(action) = tier else { return Ok(no_line("unknown_risk_tier")) };
    let verdict = record.index("verdict_class").and_then(|v| v.as_str()).and_then(outcome_by_verdict_class);
    let Some(outcome) = verdict else { return Ok(no_line("unknown_verdict_class")) };
    let method = match operation.index("method") {
        Some(OJson::Str(m)) if !m.is_empty() => m.clone(),
        _ => return Ok(no_line("method_missing")),
    };
    if method.chars().any(is_control) {
        return Ok(no_line("method_unprintable"));
    }
    let before = format!("{} with ", if outcome.is_none() { action.0 } else { action.1 });
    let after = match outcome {
        None => ".".to_string(),
        Some(o) => format!(". {}", o),
    };
    Ok(ActionLine::Line {
        text: format!("{}{}{}", before, method, after),
        html: format!("{}<bdi dir=\"auto\">{}</bdi>{}", escape_html(&before), escape_html(&method), escape_html(&after)),
        before,
        method,
        after,
    })
}

fn is_format_or_line_separator(c: char) -> bool {
    let cp = c as u32;
    // Unicode Line/Paragraph Separators (Zl/Zp)
    if cp == 0x2028 || cp == 0x2029 {
        return true;
    }
    // Unicode General Category Cf (Format characters, including all Bidi overrides/isolates, ZWSP, BOM, tags, etc.)
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Strip the listed Unicode Cf format/Bidi controls (including RLO U+202E) and U+2028/U+2029.
pub fn sanitize_plain_text(s: &str) -> String {
    s.chars().filter(|c| !is_format_or_line_separator(*c)).collect()
}

/// `actionLine` with plain-text Bidi/format sanitization applied to `text`.
pub fn action_line_sanitized(record: &OJson) -> Result<ActionLine, String> {
    let mut res = action_line(record)?;
    if let ActionLine::Line { ref mut text, .. } = res {
        *text = sanitize_plain_text(text);
    }
    Ok(res)
}

/// The action line of a record given as JSON text: the line as JSON, or `{"error": ...}` when the record does not
/// read or TS would throw on it.
pub fn action_line_json(record_json: &str) -> String {
    match crate::ojson::parse(record_json).and_then(|r| action_line(&r)) {
        Ok(line) => serde_json::to_string(&line).unwrap_or_default(),
        Err(e) => format!("{{\"error\":{}}}", crate::js::json_quote(&e)),
    }
}

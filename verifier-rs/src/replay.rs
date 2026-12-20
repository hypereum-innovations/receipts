//! Decision and criteria replay with the engines the specification
//! names: cedar-policy (the Cedar reference implementation in Rust) and the
//! cel crate. Both engines sit behind off-by-default Cargo features (`cedar`
//! and `cel`) so the Class-1 verifier and browser WASM builds stay small.
//! When a build leaves out a feature that a check needs, that check returns
//! `unavailable(..., "unsupported", ...)`, never `pass` or `skip`.
use crate::verify::Check;

#[cfg(feature = "cedar")]
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request,
};
#[cfg(feature = "cel")]
use cel::{Context as CelContext, Program, Value as CelValue};
#[cfg(feature = "cel")]
use std::collections::HashMap;
#[cfg(feature = "cedar")]
use std::str::FromStr;

pub const CEDAR_FEATURE_ENABLED: bool = cfg!(feature = "cedar");
pub const CEL_FEATURE_ENABLED: bool = cfg!(feature = "cel");

/// Evaluate a Cedar policy set for one (principal, action, resource, context)
/// request. Entities carry no attributes beyond ids in this API; context is a
/// JSON object (Cedar context record) built from string/bool/integer values.
#[cfg(feature = "cedar")]
pub fn cedar_evaluate(
    policy_text: &str,
    principal: (&str, &str),
    action: &str,
    resource: (&str, &str),
    context_json: &str,
) -> Result<bool, String> {
    let policies: PolicySet = policy_text.parse().map_err(|e| format!("cedar parse: {e}"))?;
    let principal_uid = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str(principal.0).map_err(|e| e.to_string())?,
        EntityId::from_str(principal.1).map_err(|e| e.to_string())?,
    );
    let action_uid = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str("Action").map_err(|e| e.to_string())?,
        EntityId::from_str(action).map_err(|e| e.to_string())?,
    );
    let resource_uid = EntityUid::from_type_name_and_id(
        EntityTypeName::from_str(resource.0).map_err(|e| e.to_string())?,
        EntityId::from_str(resource.1).map_err(|e| e.to_string())?,
    );
    let ctx_value: serde_json::Value =
        serde_json::from_str(context_json).map_err(|e| format!("context json: {e}"))?;
    let context = Context::from_json_value(ctx_value, None).map_err(|e| format!("cedar context: {e}"))?;
    let request = Request::new(principal_uid, action_uid, resource_uid, context, None)
        .map_err(|e| format!("cedar request: {e}"))?;
    let response = Authorizer::new().is_authorized(&request, &policies, &Entities::empty());
    Ok(response.decision() == Decision::Allow)
}

#[cfg(not(feature = "cedar"))]
pub fn cedar_evaluate(
    _policy_text: &str,
    _principal: (&str, &str),
    _action: &str,
    _resource: (&str, &str),
    _context_json: &str,
) -> Result<bool, String> {
    Err("unsupported: this build was compiled without the cedar feature".into())
}

/// Run a `policy_replay` check: `pass` or `fail` when the `cedar` feature is
/// compiled in, or `unavailable(unsupported)` when the build left `cedar` out.
#[cfg(feature = "cedar")]
pub fn cedar_check(
    policy_text: &str,
    principal: (&str, &str),
    action: &str,
    resource: (&str, &str),
    context_json: &str,
    expected_allow: bool,
) -> Check {
    match cedar_evaluate(policy_text, principal, action, resource, context_json) {
        Ok(allow) if allow == expected_allow => Check::ran(
            "policy_replay",
            true,
            &format!("Cedar policy replay matches decision ({})", if allow { "allow" } else { "deny" }),
        ),
        Ok(allow) => Check::ran(
            "policy_replay",
            false,
            &format!(
                "Cedar policy replay gave {}, expected {}",
                if allow { "allow" } else { "deny" },
                if expected_allow { "allow" } else { "deny" }
            ),
        ),
        Err(e) => Check::ran("policy_replay", false, &e),
    }
}

#[cfg(not(feature = "cedar"))]
pub fn cedar_check(
    _policy_text: &str,
    _principal: (&str, &str),
    _action: &str,
    _resource: (&str, &str),
    _context_json: &str,
    _expected_allow: bool,
) -> Check {
    Check::unavailable(
        "policy_replay",
        "unsupported",
        "this build was compiled without the cedar feature: Cedar policy replay cannot run here",
    )
}

/// Evaluate a CEL criteria program over a JSON environment. The environment
/// mirrors the TS evaluator's shape: one object per source system plus any
/// extra variables. Timeline helpers (`reopened_within` etc.) are injected by
/// the caller as precomputed booleans in the environment. The reference CEL
/// engine must agree on everything else.
#[cfg(feature = "cel")]
pub fn cel_evaluate(program_text: &str, env_json: &str) -> Result<bool, String> {
    let program = Program::compile(program_text).map_err(|e| format!("cel compile: {e}"))?;
    let env: serde_json::Value =
        serde_json::from_str(env_json).map_err(|e| format!("env json: {e}"))?;
    let mut context = CelContext::default();
    if let serde_json::Value::Object(map) = env {
        for (k, v) in map {
            context.add_variable(k, json_to_cel(&v)).map_err(|e| format!("cel var: {e}"))?;
        }
    }
    match program.execute(&context).map_err(|e| format!("cel execute: {e}"))? {
        CelValue::Bool(b) => Ok(b),
        other => Err(format!("cel program returned non-bool: {other:?}")),
    }
}

#[cfg(not(feature = "cel"))]
pub fn cel_evaluate(_program_text: &str, _env_json: &str) -> Result<bool, String> {
    Err("unsupported: this build was compiled without the cel feature".into())
}

/// Run a `criteria_replay` check: `pass` or `fail` when the `cel` feature is
/// compiled in, or `unavailable(unsupported)` when the build left `cel` out.
#[cfg(feature = "cel")]
pub fn cel_check(program_text: &str, env_json: &str, expected: bool) -> Check {
    match cel_evaluate(program_text, env_json) {
        Ok(actual) if actual == expected => Check::ran(
            "criteria_replay",
            true,
            &format!("CEL criteria replay matches verdict ({actual})"),
        ),
        Ok(actual) => Check::ran(
            "criteria_replay",
            false,
            &format!("CEL criteria replay gave {actual}, expected {expected}"),
        ),
        Err(e) => Check::ran("criteria_replay", false, &e),
    }
}

#[cfg(not(feature = "cel"))]
pub fn cel_check(_program_text: &str, _env_json: &str, _expected: bool) -> Check {
    Check::unavailable(
        "criteria_replay",
        "unsupported",
        "this build was compiled without the cel feature: CEL criteria replay cannot run here",
    )
}

#[cfg(feature = "cel")]
fn json_to_cel(v: &serde_json::Value) -> CelValue {
    match v {
        serde_json::Value::Null => CelValue::Null,
        serde_json::Value::Bool(b) => CelValue::Bool(*b),
        serde_json::Value::Number(n) => CelValue::Int(n.as_i64().unwrap_or(0)),
        serde_json::Value::String(s) => CelValue::String(s.clone().into()),
        serde_json::Value::Array(a) => {
            CelValue::List(a.iter().map(json_to_cel).collect::<Vec<_>>().into())
        }
        serde_json::Value::Object(o) => {
            let mut map: HashMap<cel::objects::Key, CelValue> = HashMap::new();
            for (k, val) in o {
                map.insert(cel::objects::Key::String(k.clone().into()), json_to_cel(val));
            }
            CelValue::Map(map.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{settle_statuses, verdict_of};

    const POLICY: &str = r#"
        permit (principal, action, resource) when { context.risk_tier == "read" };
        permit (principal, action, resource) when { context.risk_tier == "write" };
        forbid (principal, action, resource) when { context.kill_switch == true };
    "#;

    #[cfg(feature = "cedar")]
    #[test]
    fn cedar_default_posture() {
        assert!(cedar_evaluate(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": false}"#).unwrap());
        assert!(!cedar_evaluate(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": true}"#).unwrap());
        assert!(!cedar_evaluate(POLICY, ("User", "alice"), "tools/call:refund", ("Tool", "refund"),
            r#"{"risk_tier": "financial", "kill_switch": false}"#).unwrap());
        let pass_check = cedar_check(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": false}"#, true);
        assert_eq!(pass_check.status, "pass");
        let fail_check = cedar_check(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": true}"#, true);
        assert_eq!(fail_check.status, "fail");
    }

    #[cfg(not(feature = "cedar"))]
    #[test]
    fn cedar_without_feature_is_unavailable_unsupported() {
        assert!(cedar_evaluate(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": false}"#).is_err());
        let c = cedar_check(POLICY, ("User", "alice"), "tools/call:search", ("Tool", "search"),
            r#"{"risk_tier": "read", "kill_switch": false}"#, true);
        assert_eq!(c.check, "policy_replay");
        assert_eq!(c.status, "unavailable");
        assert_eq!(c.reason.as_deref(), Some("unsupported"));
        let req = vec!["policy_replay".to_string()];
        let settled = settle_statuses(vec![c], &req);
        assert_eq!(settled[0].status, "unavailable");
        assert_eq!(settled[0].reason.as_deref(), Some("unsupported"));
        assert_eq!(verdict_of(&settled, &req), "CANNOT_CHECK");
    }

    #[cfg(feature = "cel")]
    #[test]
    fn cel_reference_cases() {
        assert!(cel_evaluate("a + 2 == 5 && 'x' in ['x', 'y']", r#"{"a": 3}"#).unwrap());
        assert!(cel_evaluate("ticket.state == 'solved'", r#"{"ticket": {"state": "solved"}}"#).unwrap());
        assert!(!cel_evaluate("ticket.state == 'solved'", r#"{"ticket": {"state": "open"}}"#).unwrap());
        assert!(cel_evaluate("size(items) >= 2 && items[1] == 20", r#"{"items": [10, 20]}"#).unwrap());
        assert!(cel_evaluate(
            "timestamp('2026-01-08T00:00:00Z') - timestamp('2026-01-01T00:00:00Z') == duration('168h')",
            "{}"
        ).unwrap());
        let pass_check = cel_check("ticket.state == 'solved'", r#"{"ticket": {"state": "solved"}}"#, true);
        assert_eq!(pass_check.status, "pass");
        let fail_check = cel_check("ticket.state == 'solved'", r#"{"ticket": {"state": "open"}}"#, true);
        assert_eq!(fail_check.status, "fail");
    }

    #[cfg(not(feature = "cel"))]
    #[test]
    fn cel_without_feature_is_unavailable_unsupported() {
        assert!(cel_evaluate("ticket.state == 'solved'", r#"{"ticket": {"state": "solved"}}"#).is_err());
        let c = cel_check("ticket.state == 'solved'", r#"{"ticket": {"state": "solved"}}"#, true);
        assert_eq!(c.check, "criteria_replay");
        assert_eq!(c.status, "unavailable");
        assert_eq!(c.reason.as_deref(), Some("unsupported"));
        let req = vec!["criteria_replay".to_string()];
        let settled = settle_statuses(vec![c], &req);
        assert_eq!(settled[0].status, "unavailable");
        assert_eq!(settled[0].reason.as_deref(), Some("unsupported"));
        assert_eq!(verdict_of(&settled, &req), "CANNOT_CHECK");
    }
}

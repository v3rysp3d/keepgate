//! Canonical JSON and digests of arbitrary JSON. Pins, approvals and the
//! audit log all hash this form, so two spellings of one value must agree
//! and a canonical text must be its own canonical form.
//!
//! Beyond not panicking:
//! - every value JSON can spell has a canonical form (nothing is
//!   "unhashable");
//! - the canonical form parses back to an equal value, and is its own
//!   canonical form (which is what `audit verify` checks of every record);
//! - the order an object's members were written in does not change it.

#![no_main]

use keepgate_core::{canonical_json, digest_json};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

/// The value with every object's members in reverse order.
fn reversed(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(reversed).collect()),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .rev()
                .map(|(key, member)| (key.clone(), reversed(member)))
                .collect::<Map<_, _>>(),
        ),
        other => other.clone(),
    }
}

/// Equality in which numbers compare by value: canonical JSON writes `1.0`
/// as `1`, which parses back as an integer.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x == y || (x.as_f64() == y.as_f64() && (x.is_f64() || y.is_f64()))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, x)| y.get(key).is_some_and(|y| same(x, y)))
        }
        _ => a == b,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let canonical = canonical_json(&value).expect("a parsed value has a canonical form");
    let back: Value = serde_json::from_str(&canonical).expect("canonical JSON is JSON");
    assert!(
        same(&value, &back),
        "canonical form parses to another value"
    );
    assert_eq!(
        canonical_json(&back).expect("canonical again"),
        canonical,
        "a canonical text is not its own canonical form"
    );
    assert_eq!(
        canonical_json(&reversed(&value)).expect("canonical reversed"),
        canonical,
        "member order changed the canonical form"
    );
    let digest = digest_json(&value).expect("a parsed value has a digest");
    assert!(digest.starts_with("sha256:") && digest.len() == 7 + 64);
});

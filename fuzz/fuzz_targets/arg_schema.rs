//! A server's `inputSchema` is compiled by the gateway and every call's
//! arguments are validated against it, so both the schema and the instance
//! are untrusted. Input: a JSON array `[schema, instance]`, or any other
//! JSON value, used as both.
//!
//! Beyond not panicking: validation is a function of its input, and the
//! problems it reports are few and short (they are shown to the model).

#![no_main]

use keepgate_detect::schema::ArgSchema;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let (schema, instance) = match &value {
        Value::Array(pair) if pair.len() == 2 => (&pair[0], &pair[1]),
        other => (other, other),
    };
    let Ok(compiled) = ArgSchema::compile(schema) else {
        return;
    };
    let first = compiled.validate(instance);
    assert_eq!(compiled.validate(instance), first);
    if let Err(problems) = first {
        assert!(!problems.is_empty(), "invalid, with nothing to say why");
        assert!(problems.len() <= 6, "too many problems reported");
        for problem in &problems {
            assert!(problem.chars().count() <= 400, "a problem is too long");
        }
    }
});

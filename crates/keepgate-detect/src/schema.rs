//! Validation of a tool call's arguments against the tool's `inputSchema`.
//!
//! The schema comes from the upstream server, which is not trusted, so
//! compiling it is bounded: a schema larger than [`MAX_SCHEMA_BYTES`] or
//! nested deeper than [`MAX_SCHEMA_DEPTH`] is refused, and `$ref` to
//! anything outside the schema itself (a URL, a file) is refused because
//! this build of the validator has no way to fetch one. Draft 2020-12 is the
//! default dialect; a schema may name another with `$schema`.
//!
//! # What this does not do
//!
//! A schema is the server's description of what it accepts, not a security
//! boundary: a server that wants unsafe input accepted writes a permissive
//! schema. This check catches malformed calls and models that guess at
//! arguments; policy rules are what constrain what is allowed.

use serde_json::Value;

/// Largest schema, serialised, that will be compiled.
pub const MAX_SCHEMA_BYTES: usize = 256 * 1024;
/// Deepest nesting of arrays and objects in a schema that will be compiled.
pub const MAX_SCHEMA_DEPTH: usize = 64;
/// Most problems reported for one call.
const MAX_PROBLEMS: usize = 5;
/// Longest problem description kept, in characters.
const MAX_PROBLEM_CHARS: usize = 300;

/// A compiled `inputSchema`.
pub struct ArgSchema {
    validator: jsonschema::Validator,
}

impl std::fmt::Debug for ArgSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArgSchema").finish_non_exhaustive()
    }
}

/// Why a schema could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError(pub String);

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SchemaError {}

impl ArgSchema {
    /// Compile a schema, refusing one that is too big, too deep, not a valid
    /// schema, or that refers outside itself.
    pub fn compile(schema: &Value) -> Result<Self, SchemaError> {
        if depth(schema) > MAX_SCHEMA_DEPTH {
            return Err(SchemaError(format!(
                "schema is nested deeper than {MAX_SCHEMA_DEPTH} levels"
            )));
        }
        let size = serde_json::to_vec(schema).map_or(usize::MAX, |bytes| bytes.len());
        if size > MAX_SCHEMA_BYTES {
            return Err(SchemaError(format!(
                "schema is larger than {MAX_SCHEMA_BYTES} bytes"
            )));
        }
        let validator =
            jsonschema::validator_for(schema).map_err(|e| SchemaError(e.to_string()))?;
        Ok(ArgSchema { validator })
    }

    /// Check arguments. `Err` carries a few short descriptions of what is
    /// wrong, in words fit to show the model.
    pub fn validate(&self, arguments: &Value) -> Result<(), Vec<String>> {
        let mut problems: Vec<String> = Vec::new();
        for error in self.validator.iter_errors(arguments) {
            if problems.len() == MAX_PROBLEMS {
                problems.push("and more".to_owned());
                break;
            }
            let at = error.instance_path().to_string();
            let mut text = if at.is_empty() {
                error.to_string()
            } else {
                format!("at {at}: {error}")
            };
            text = text
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(MAX_PROBLEM_CHARS)
                .collect();
            problems.push(text);
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}

fn depth(value: &Value) -> usize {
    // Iterative, so a hostile schema cannot overflow the stack here.
    let mut deepest = 0;
    let mut stack = vec![(value, 1usize)];
    while let Some((value, level)) = stack.pop() {
        deepest = deepest.max(level);
        if deepest > MAX_SCHEMA_DEPTH {
            return deepest;
        }
        match value {
            Value::Array(items) => stack.extend(items.iter().map(|v| (v, level + 1))),
            Value::Object(map) => stack.extend(map.values().map(|v| (v, level + 1))),
            _ => {}
        }
    }
    deepest
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn schema() -> ArgSchema {
        ArgSchema::compile(&json!({
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "count": {"type": "integer", "minimum": 1}
            },
            "required": ["path"],
            "additionalProperties": false
        }))
        .unwrap()
    }

    #[test]
    fn valid_and_invalid_arguments() {
        let schema = schema();
        assert!(schema.validate(&json!({"path": "/a", "count": 2})).is_ok());
        for bad in [
            json!({}),
            json!({"path": 3}),
            json!({"path": "/a", "count": 0}),
            json!({"path": "/a", "extra": true}),
            json!([]),
        ] {
            assert!(schema.validate(&bad).is_err(), "{bad}");
        }
        let problems = schema.validate(&json!({"path": 3})).unwrap_err();
        assert!(problems[0].starts_with("at /path"), "{problems:?}");
    }

    #[test]
    fn problems_are_capped_and_printable() {
        let schema =
            ArgSchema::compile(&json!({"type": "object", "additionalProperties": false})).unwrap();
        let mut args = serde_json::Map::new();
        for i in 0..50 {
            args.insert(format!("k\n{i}"), json!(1));
        }
        let problems = schema.validate(&Value::Object(args)).unwrap_err();
        assert!(problems.len() <= MAX_PROBLEMS + 1);
        assert!(problems.iter().all(|p| !p.contains('\n')));
    }

    #[test]
    fn hostile_schemas_are_refused() {
        // Remote and file references cannot be resolved.
        let remote = ArgSchema::compile(&json!({"$ref": "https://example.com/s.json"}));
        assert!(remote.is_err(), "remote $ref must be refused");
        let file = ArgSchema::compile(&json!({"$ref": "file:///etc/passwd"}));
        assert!(file.is_err(), "file $ref must be refused");
        // Not a schema at all.
        assert!(ArgSchema::compile(&json!({"type": 12})).is_err());
        // Too deep.
        let mut deep = json!({"type": "string"});
        for _ in 0..200 {
            deep = json!({"items": deep});
        }
        assert!(ArgSchema::compile(&deep).unwrap_err().0.contains("deeper"));
        // Too big.
        let big = json!({"description": "x".repeat(MAX_SCHEMA_BYTES)});
        assert!(ArgSchema::compile(&big).unwrap_err().0.contains("larger"));
    }

    #[test]
    fn a_schema_may_name_another_dialect() {
        let schema = ArgSchema::compile(&json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "required": ["a"]
        }))
        .unwrap();
        assert!(schema.validate(&json!({})).is_err());
        assert!(schema.validate(&json!({"a": 1})).is_ok());
    }
}

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serialise `value` as canonical JSON: object keys sorted, no insignificant
/// whitespace, and numbers and strings in one fixed spelling.
///
/// Two values that are equal as JSON always produce the same bytes, which is
/// what makes the output safe to hash.
///
/// The form is RFC 8785 (the JSON Canonicalization Scheme) with one deliberate
/// exception. RFC 8785 treats every number as an IEEE 754 double, so it writes
/// `17781180087947685` and `17781180087947684` identically. keepgate hashes
/// tool arguments to bind decisions to an exact call, and two calls that
/// differ in a large integer id must not share a digest. Integers that fit in
/// 64 bits are therefore written exactly; only non-integers go through the
/// RFC's number formatting. For values within the double-safe integer range
/// the output is byte-for-byte RFC 8785.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(value)?;
    let mut out = String::new();
    write_canonical(&value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), serde_json::Error> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => {
            // serde_json's compact form of these is already the RFC 8785 one.
            out.push_str(&serde_json::to_string(value)?);
        }
        Value::Number(number) => {
            if number.is_f64() {
                out.push_str(&serde_json_canonicalizer::to_string(number)?);
            } else {
                out.push_str(&number.to_string());
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 sorts keys by their UTF-16 code units.
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_canonical(item, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(bytes.as_ref());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A digest of a JSON value, in the form `sha256:<hex>`, taken over its
/// canonical JSON. Used wherever a payload is referred to without being stored.
pub fn digest_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    Ok(format!("sha256:{}", sha256_hex(canonical_json(value)?)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    #[test]
    fn sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn canonical_json_sorts_keys_and_drops_whitespace() {
        let value: Value = serde_json::from_str(r#"{ "b": 1, "a": [true, null, "x"] }"#).unwrap();
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":[true,null,"x"],"b":1}"#
        );
    }

    #[test]
    fn canonical_json_matches_the_rfc_8785_number_examples() {
        // From RFC 8785 section 3.2.2.3 and appendix B.
        let value = json!([1e30, 4.5, 0.002, 1e-27, 333_333_333.333_333_3, 1.0, -0.0]);
        assert_eq!(
            canonical_json(&value).unwrap(),
            "[1e+30,4.5,0.002,1e-27,333333333.3333333,1,0]"
        );
    }

    #[test]
    fn canonical_json_matches_the_rfc_8785_string_and_key_order_example() {
        // RFC 8785 section 3.2.3: keys sort by UTF-16 code unit, so the
        // surrogate pair for U+1F600 (0xD83D ...) sorts before U+FB33.
        let value: Value = serde_json::from_str(
            r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        )
        .unwrap();
        assert_eq!(
            canonical_json(&value).unwrap(),
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
        // Control characters use the short escapes, then lowercase \u00xx.
        // DEL (U+007F) is not a control character to JSON and stays literal.
        assert_eq!(
            canonical_json(&json!("\u{8}\t\n\u{c}\r\"\\\u{1b}\u{7f}")).unwrap(),
            "\"\\b\\t\\n\\f\\r\\\"\\\\\\u001b\u{7f}\""
        );
    }

    #[test]
    fn large_integers_keep_every_digit() {
        // RFC 8785 would round both of these to the same double.
        let a = json!({"id": 17_781_180_087_947_685_i64});
        let b = json!({"id": 17_781_180_087_947_684_i64});
        assert_eq!(canonical_json(&a).unwrap(), r#"{"id":17781180087947685}"#);
        assert_ne!(digest_json(&a).unwrap(), digest_json(&b).unwrap());
        assert_eq!(
            canonical_json(&json!(u64::MAX)).unwrap(),
            "18446744073709551615"
        );
        assert_eq!(
            canonical_json(&json!(i64::MIN)).unwrap(),
            "-9223372036854775808"
        );
        // An integral float and the integer are the same JSON number.
        assert_eq!(
            canonical_json(&json!(1.0)).unwrap(),
            canonical_json(&json!(1)).unwrap()
        );
    }

    #[test]
    fn digest_is_independent_of_key_order() {
        let a: Value = serde_json::from_str(r#"{"path":"/tmp/x","mode":"r"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"mode":"r","path":"/tmp/x"}"#).unwrap();
        assert_eq!(digest_json(&a).unwrap(), digest_json(&b).unwrap());
        assert!(digest_json(&a).unwrap().starts_with("sha256:"));
    }

    fn arb_json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::from),
            any::<i64>().prop_map(Value::from),
            "[a-z\u{e9}\u{4e2d}\"\\\\\n]{0,8}".prop_map(Value::from),
        ];
        leaf.prop_recursive(3, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
                prop::collection::btree_map("[a-z]{0,4}", inner, 0..4)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// Canonicalising is a fixed point: parsing the canonical form and
        /// canonicalising again yields the same bytes.
        #[test]
        fn canonical_json_is_a_fixed_point(value in arb_json()) {
            let once = canonical_json(&value).unwrap();
            let reparsed: Value = serde_json::from_str(&once).unwrap();
            prop_assert_eq!(&reparsed, &value);
            prop_assert_eq!(canonical_json(&reparsed).unwrap(), once);
        }
    }
}

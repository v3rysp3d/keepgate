//! Arbitrary JSON as the result of a tool call, a resource read or a
//! prompt, through the relay with the scanners on and one secret known.
//!
//! Input: one selector byte (which request, which policy), then JSON,
//! which the scripted server sends as the `result` of the client's request.
//!
//! Beyond not panicking and not hanging:
//! - the client's request is answered exactly once, whatever the server
//!   sent as its result;
//! - no text the client is given holds the known secret, as written or in
//!   base64 or hex, and a second scan of that text finds no secret of any
//!   provider format either. "Text" is what the scanners claim to cover:
//!   text content blocks, embedded text resources, every string value and
//!   member name of the structured content and of the result's `_meta`,
//!   resource text and prompt message text;
//! - with a size cap and the scanners off, no result passed on is larger
//!   than the cap plus the allowance for the notice.

#![no_main]

use keepgate_detect::{
    encoding::{base64_encode, hex_encode},
    secrets::SecretScanner,
};
use keepgate_fuzz::{
    KNOWN_SECRET, Side, exchange, messages, names, policy, split_selector, strings,
};
use keepgate_proxy::Mediator;
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const WRAP: &str = r#"
version = 1
[defaults]
decision = "allow"
[scan.injection]
results = "wrap"
[scan.secrets]
results = "redact"
[pins]
mode = "off"
"#;

const STRIP: &str = r#"
version = 1
[defaults]
decision = "allow"
[scan.injection]
results = "strip"
block_threshold = 0.5
flag_threshold = 0.3
max_scan_bytes = "1KiB"
oversize = "truncate"
[scan.secrets]
results = "redact"
[pins]
mode = "off"
"#;

const CAPPED: &str = r#"
version = 1
[defaults]
decision = "allow"
[scan.injection]
results = "off"
tool_definitions = "off"
[scan.secrets]
results = "off"
arguments = "off"
[pins]
mode = "off"
[[limit]]
max_result = "1KiB"
on_oversize = "truncate"
"#;

/// The cap of `CAPPED`, plus what a cut result may exceed it by.
const CAP_WITH_ALLOWANCE: usize = 1024 + 2048;

/// The texts of a result that the scanners claim to cover.
fn covered<'a>(result: &'a Value, out: &mut Vec<&'a str>) {
    let block = |block: &'a Value, out: &mut Vec<&'a str>| {
        if let Some(text) = block.get("text").and_then(Value::as_str) {
            out.push(text);
        }
        if let Some(text) = block.pointer("/resource/text").and_then(Value::as_str) {
            out.push(text);
        }
    };
    for item in result
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        block(item, out);
    }
    if let Some(structured) = result.get("structuredContent") {
        strings(structured, out);
        names(structured, out);
    }
    // For secrets only: `_meta` is not scored for injection.
    if let Some(meta) = result.get("_meta") {
        strings(meta, out);
        names(meta, out);
    }
    for item in result
        .get("contents")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        block(item, out);
    }
    for message in result
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(content) = message.get("content") {
            block(content, out);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let (selector, rest) = split_selector(data);
    let Ok(result) = serde_json::from_slice::<Value>(rest) else {
        return;
    };
    let request = match selector % 3 {
        0 => {
            json!({"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "a"}}})
        }
        1 => json!({"method": "resources/read", "params": {"uri": "file:///srv/a.txt"}}),
        _ => json!({"method": "prompts/get", "params": {"name": "review"}}),
    };
    let capped = (selector / 3) % 3 == 2 && selector % 3 == 0;
    let text = match (selector / 3) % 3 {
        _ if capped => CAPPED,
        0 => WRAP,
        _ => STRIP,
    };
    let mediator = Mediator::new("fuzz", policy(text), None)
        .with_known_secrets(vec![("FUZZ_SECRET".to_owned(), KNOWN_SECRET.to_owned())]);

    let mut request = request;
    request["jsonrpc"] = json!("2.0");
    request["id"] = json!(1);
    let request = format!("{request}\n");
    let reply = format!("{}\n", json!({"jsonrpc": "2.0", "id": 1, "result": result}));
    let out = exchange(
        mediator,
        &[
            (Side::Client, request.as_bytes()),
            (Side::Server, reply.as_bytes()),
        ],
    );
    let to_client = messages(&out.to_client);
    messages(&out.to_server);

    let answers: Vec<&Value> = to_client
        .iter()
        .filter(|message| message.get("id") == Some(&json!(1)) && message.get("method").is_none())
        .collect();
    assert_eq!(
        answers.len(),
        1,
        "the request was answered {} times",
        answers.len()
    );
    let Some(passed_on) = answers[0].get("result") else {
        return;
    };

    if capped {
        let size = serde_json::to_vec(passed_on).map_or(0, |json| json.len());
        assert!(
            size <= CAP_WITH_ALLOWANCE,
            "a result of {size} bytes was passed on under a cap of 1KiB"
        );
        return;
    }

    let scanner = SecretScanner::new([("FUZZ_SECRET", KNOWN_SECRET)]);
    let secret = KNOWN_SECRET.as_bytes();
    let forms = [
        KNOWN_SECRET.to_owned(),
        base64_encode(secret, false),
        hex_encode(secret, false),
        hex_encode(secret, true),
    ];
    let mut texts = Vec::new();
    covered(passed_on, &mut texts);
    for text in texts {
        for form in &forms {
            assert!(
                !text.contains(form),
                "the known secret was passed on as {form:?}"
            );
        }
        let found = scanner.find(text, false);
        assert!(
            found.is_empty(),
            "a secret was passed on: {:?}",
            found
                .iter()
                .map(|finding| finding.kind.as_str())
                .collect::<Vec<_>>()
        );
    }
});

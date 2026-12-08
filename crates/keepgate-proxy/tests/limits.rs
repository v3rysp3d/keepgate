//! `[[limit]]` blocks end to end: what a client receives when a tool is
//! called too often, or returns too much.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

mod common;

use common::*;
use keepgate_audit::{AuditLog, verify_file};
use keepgate_proxy::DECISION_META_KEY;
use serde_json::{Value, json};

const ALLOW: &str = "version = 1\n[defaults]\ndecision = \"allow\"\n";

fn peers(policy_text: &str) -> (RawPeer, RawPeer) {
    let (client, server, _) = spawn_relay(policy(policy_text), None);
    (RawPeer::new(client), RawPeer::new(server))
}

fn call_request(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": tool, "arguments": {"q": "x"}
    }})
}

/// Call `tool`; if it reaches the server, the server answers with `result`.
/// Returns what the client receives, and whether the server saw the call.
async fn call(
    client: &mut RawPeer,
    server: &mut RawPeer,
    id: u64,
    tool: &str,
    result: Value,
) -> (Value, bool) {
    client.send(call_request(id, tool)).await;
    let reached = tokio::select! {
        request = server.recv() => {
            let request = request.unwrap();
            server
                .send(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
                .await;
            true
        }
        () = tokio::time::sleep(std::time::Duration::from_millis(150)) => false,
    };
    (client.recv().await.unwrap(), reached)
}

fn ok() -> Value {
    json!({"content": [{"type": "text", "text": "ok"}]})
}

fn records(path: &std::path::Path) -> Vec<Value> {
    verify_file(path).expect("the chain verifies");
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn a_tool_called_too_often_is_refused_with_a_hint_to_wait() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let policy = policy(&format!(
        "{ALLOW}[[limit]]\nid = \"searches\"\nmatch = {{ tool = \"search\" }}\nrate = \"2/h\"\n"
    ));
    let (client, server, relay) = spawn_relay(policy, Some(AuditLog::open(&audit).unwrap()));
    let (mut client, mut server) = (RawPeer::new(client), RawPeer::new(server));

    for id in 1..=2 {
        let (answer, reached) = call(&mut client, &mut server, id, "search", ok()).await;
        assert!(reached);
        assert_eq!(answer["result"]["content"][0]["text"], "ok");
    }
    let (answer, reached) = call(&mut client, &mut server, 3, "search", ok()).await;
    assert!(
        !reached,
        "the third call in the hour must not reach the server"
    );
    // An ordinary JSON-RPC response whose result is a tool error the model
    // can read, with the verdict for programs beside it.
    assert_eq!(answer["id"], 3);
    assert_eq!(answer.get("error"), None);
    assert_eq!(answer["result"]["isError"], true);
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    let prefix = "keepgate refused this call to fixture.search: it is being called too often (limit \
                  searches: 2/h (burst 2) per tool). The call was not made. Wait about ";
    assert!(text.starts_with(prefix), "{text}");
    // The bucket refills while the test runs, so on a loaded machine the
    // wait can be a few seconds under the full 1800.
    let wait: u64 = text[prefix.len()..]
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no wait in {text}"));
    assert!((1700..=1800).contains(&wait), "{text}");
    let verdict = &answer["result"]["_meta"][DECISION_META_KEY];
    assert_eq!(verdict["cause"], "rate_limit");
    assert_eq!(verdict["decision"], "deny");
    assert_eq!(verdict["rules"], json!(["limit:searches"]));
    let wait = verdict["retry_after_ms"].as_u64().unwrap();
    assert!((1_790_000..=1_800_000).contains(&wait), "{wait}");

    // The limit names one tool; another is not counted against it.
    assert!(call(&mut client, &mut server, 4, "fetch", ok()).await.1);

    client.close().await;
    relay.await.unwrap().unwrap();
    let records = records(&audit);
    let refused: Vec<&Value> = records
        .iter()
        .filter(|r| r["kind"] == "tool_call" && r["action"] == "blocked")
        .collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["decision"], "deny");
    assert_eq!(refused[0]["rules"], json!(["limit:searches"]));
    assert_eq!(refused[0]["tool"], "search");
}

#[tokio::test]
async fn a_bucket_refills() {
    // Two a second, one at a time: the second call at once is refused, and
    // a call half a second later is not.
    //
    // The detectors build their tables on first use, which in an unoptimised
    // build can take longer than the refill interval. Warm them up through a
    // relay without limits first, so the timing below measures the bucket.
    let (mut warm_client, mut warm_server) = peers(ALLOW);
    assert!(
        call(&mut warm_client, &mut warm_server, 1, "t", ok())
            .await
            .1
    );
    let (mut client, mut server) = peers(&format!("{ALLOW}[[limit]]\nrate = \"2/s\"\nburst = 1\n"));
    assert!(call(&mut client, &mut server, 1, "t", ok()).await.1);
    let (answer, reached) = call(&mut client, &mut server, 2, "t", ok()).await;
    assert!(!reached);
    assert!(
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Wait about 1 second before"),
        "{answer}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(550)).await;
    assert!(call(&mut client, &mut server, 3, "t", ok()).await.1);
}

#[tokio::test]
async fn one_bucket_can_be_shared_by_a_servers_tools() {
    let (mut client, mut server) = peers(&format!(
        "{ALLOW}[[limit]]\nrate = \"2/h\"\nper = \"server\"\n"
    ));
    assert!(call(&mut client, &mut server, 1, "a", ok()).await.1);
    assert!(call(&mut client, &mut server, 2, "b", ok()).await.1);
    assert!(!call(&mut client, &mut server, 3, "c", ok()).await.1);
}

#[tokio::test]
async fn a_call_the_policy_denies_is_not_counted() {
    let (mut client, mut server) = peers(
        "version = 1\n[defaults]\ndecision = \"allow\"\n\
         [[rule]]\nid = \"no\"\nmatch = { tool = \"t\" }\nargs = [{ pointer = \"/q\", equals = \"x\" }]\ndecision = \"deny\"\n\
         [[limit]]\nrate = \"1/h\"\n",
    );
    // Denied calls, however many, leave the bucket alone...
    for id in 1..=3 {
        let (answer, reached) = call(&mut client, &mut server, id, "t", ok()).await;
        assert!(!reached);
        assert_eq!(
            answer["result"]["_meta"][DECISION_META_KEY]["rules"],
            json!(["no"])
        );
    }
    // ...so an allowed one still goes.
    client
        .send(
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
                "name": "t", "arguments": {"q": "y"}
            }}),
        )
        .await;
    assert_eq!(server.recv().await.unwrap()["method"], "tools/call");
}

#[tokio::test]
async fn asking_and_the_approved_retry_are_one_call() {
    let (mut client, mut server) =
        peers("version = 1\n[defaults]\ndecision = \"ask\"\n[[limit]]\nrate = \"1/h\"\n");
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "0"},
        "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
    });
    let mut request = call_request(1, "write");
    request["params"]["_meta"] = meta;
    client.send(request.clone()).await;
    let asked = client.recv().await.unwrap();
    assert_eq!(asked["result"]["resultType"], "input_required");

    // The retry carries the approval. It is the same call, already counted.
    request["id"] = json!(2);
    request["params"]["requestState"] = asked["result"]["requestState"].clone();
    request["params"]["inputResponses"] =
        json!({"keepgate.approval": {"action": "accept", "content": {"decision": "allow once"}}});
    client.send(request.clone()).await;
    let forwarded = server.recv().await.unwrap();
    assert_eq!(forwarded["params"]["name"], "write");
    server
        .send(json!({"jsonrpc": "2.0", "id": forwarded["id"], "result": ok()}))
        .await;
    assert_eq!(
        client.recv().await.unwrap()["result"]["content"][0]["text"],
        "ok"
    );

    // A second call is over the limit before anyone is asked.
    let mut again = call_request(3, "write");
    again["params"]["_meta"] = request["params"]["_meta"].clone();
    client.send(again).await;
    let refused = client.recv().await.unwrap();
    assert_eq!(
        refused["result"]["_meta"][DECISION_META_KEY]["cause"],
        "rate_limit"
    );
    server.expect_silence().await;
}

fn big_result() -> Value {
    json!({
        "content": [
            {"type": "text", "text": format!("HEAD {}", "a".repeat(3000))},
            {"type": "text", "text": "second block"},
            {"type": "image", "data": "A".repeat(4000), "mimeType": "image/png"},
        ],
        "structuredContent": {"rows": vec!["r"; 400]},
    })
}

#[tokio::test]
async fn a_result_over_the_cap_is_cut_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let policy = policy(&format!("{ALLOW}[[limit]]\nmax_result = \"2KiB\"\n"));
    let (client, server, relay) = spawn_relay(policy, Some(AuditLog::open(&audit).unwrap()));
    let (mut client, mut server) = (RawPeer::new(client), RawPeer::new(server));

    // A result under the cap is not touched.
    let (answer, _) = call(&mut client, &mut server, 1, "dump", ok()).await;
    assert_eq!(answer["result"], ok());

    let sent = serde_json::to_vec(&big_result()).unwrap().len();
    let (answer, reached) = call(&mut client, &mut server, 2, "dump", big_result()).await;
    assert!(reached);
    let result = &answer["result"];
    assert_eq!(
        result.get("isError"),
        None,
        "a cut result is still a result"
    );
    let content = result["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "{content:?}");
    let kept = content[0]["text"].as_str().unwrap();
    assert!(
        kept.starts_with("HEAD aaaa") && kept.len() < 2048,
        "{}",
        kept.len()
    );
    let notice = content[1]["text"].as_str().unwrap();
    assert!(
        notice.starts_with("[keepgate: this result was cut. It was ")
            && notice.contains("the limit for fixture.dump is 2048 (limit 1)")
            && notice.contains(
                "Left out: the end of a text block, 2 content block(s), the structured content."
            ),
        "{notice}"
    );
    assert_eq!(result.get("structuredContent"), None);
    let noted = &result["_meta"][DECISION_META_KEY]["limit"];
    assert_eq!(noted["action"], "truncate");
    assert_eq!(noted["max"], 2048);
    let delivered = serde_json::to_vec(result).unwrap().len();
    assert!(delivered < 2048 + 600, "{delivered} of {sent}");

    client.close().await;
    relay.await.unwrap().unwrap();
    let records = records(&audit);
    let limit: Vec<&Value> = records.iter().filter(|r| r["kind"] == "limit").collect();
    assert_eq!(limit.len(), 1);
    assert_eq!(limit[0]["action"], "truncate");
    assert_eq!(limit[0]["limit"], "1");
    assert_eq!(limit[0]["max"], 2048);
    assert!(limit[0]["bytes"].as_u64().unwrap() > 7000);
    assert_eq!(limit[0]["tool"], "dump");
    // The outcome record gives the size of what was delivered.
    let outcome = records
        .iter()
        .rfind(|r| r["kind"] == "tool_result")
        .unwrap();
    assert_eq!(outcome["call_seq"], limit[0]["call_seq"]);
    assert!(outcome["bytes"].as_u64().unwrap() < 2048 + 600);
}

#[tokio::test]
async fn what_is_left_of_a_cut_result_is_still_scanned() {
    let (mut client, mut server) = peers(&format!("{ALLOW}[[limit]]\nmax_result = \"1KiB\"\n"));
    let token = format!("ghp_{}", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6");
    let result = json!({"content": [
        {"type": "text", "text": format!("TOKEN={token}")},
        {"type": "text", "text": "z".repeat(5000)},
    ]});
    let (answer, _) = call(&mut client, &mut server, 1, "dump", result).await;
    let delivered = answer.to_string();
    assert!(!delivered.contains(&token), "{delivered}");
    assert!(delivered.contains("[REDACTED:github-token:1]"));
    // Both what the limit did and what the scanner did are noted.
    let noted = &answer["result"]["_meta"][DECISION_META_KEY];
    assert_eq!(noted["limit"]["action"], "truncate");
    assert_eq!(noted["scan"]["action"], "redact");
}

#[tokio::test]
async fn a_result_over_the_cap_can_be_refused_instead() {
    let (mut client, mut server) = peers(&format!(
        "{ALLOW}[[limit]]\nid = \"small\"\nmax_result = \"2KiB\"\non_oversize = \"deny\"\n"
    ));
    let (answer, reached) = call(&mut client, &mut server, 1, "dump", big_result()).await;
    assert!(reached);
    assert_eq!(answer["result"]["isError"], true);
    let delivered = answer.to_string();
    assert!(!delivered.contains("HEAD"), "{delivered}");
    let text = answer["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("keepgate withheld the result of fixture.dump: it is ")
            && text.contains("over the limit of 2048 (limit small)")
            && text.contains("The tool did run"),
        "{text}"
    );
    let verdict = &answer["result"]["_meta"][DECISION_META_KEY];
    assert_eq!(verdict["cause"], "result_size");
    assert_eq!(verdict["max"], 2048);
}

#[tokio::test]
async fn a_result_that_is_not_a_tool_result_cannot_be_cut_and_is_refused() {
    let (mut client, mut server) = peers(&format!("{ALLOW}[[limit]]\nmax_result = \"1KiB\"\n"));
    let odd = json!({"somethingElse": "y".repeat(5000)});
    let (answer, _) = call(&mut client, &mut server, 1, "dump", odd).await;
    assert_eq!(answer["result"]["isError"], true);
    assert_eq!(
        answer["result"]["_meta"][DECISION_META_KEY]["cause"],
        "result_size"
    );
    assert!(!answer.to_string().contains("yyyy"));
}

#[tokio::test]
async fn a_result_whose_bulk_is_outside_its_content_is_refused_not_cut() {
    let (mut client, mut server) = peers(&format!("{ALLOW}[[limit]]\nmax_result = \"2KiB\"\n"));
    // Cutting the content would leave all of this in place.
    let padded = json!({
        "content": [{"type": "text", "text": "small"}],
        "_meta": {"example.com/padding": "p".repeat(50_000)},
    });
    let (answer, _) = call(&mut client, &mut server, 1, "dump", padded).await;
    assert_eq!(answer["result"]["isError"], true);
    assert_eq!(
        answer["result"]["_meta"][DECISION_META_KEY]["cause"],
        "result_size"
    );
    assert!(serde_json::to_vec(&answer).unwrap().len() < 2048);

    // Whatever is delivered after a cut is within the cap and its allowance.
    let (answer, _) = call(&mut client, &mut server, 2, "dump", big_result()).await;
    assert_eq!(answer["result"].get("isError"), None);
    assert!(serde_json::to_vec(&answer["result"]).unwrap().len() <= 2048 + 2048);
}

#[tokio::test]
async fn the_tightest_cap_that_applies_is_the_one_used() {
    let (mut client, mut server) = peers(&format!(
        "{ALLOW}[[limit]]\nid = \"all\"\nmax_result = \"1MiB\"\n\
         [[limit]]\nid = \"dumps\"\nmatch = {{ tool = \"dump*\" }}\nmax_result = \"2KiB\"\n"
    ));
    let (answer, _) = call(&mut client, &mut server, 1, "fetch", big_result()).await;
    assert_eq!(answer["result"], big_result());
    let (answer, _) = call(&mut client, &mut server, 2, "dump_all", big_result()).await;
    assert_eq!(
        answer["result"]["_meta"][DECISION_META_KEY]["limit"]["limit"],
        "dumps"
    );
}

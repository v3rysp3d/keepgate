//! Shared helpers for the fuzz targets: a relay between in-memory pipes
//! that is fed a script of byte chunks, and small JSON utilities.

use std::{cell::RefCell, collections::HashMap, time::Duration};

use keepgate_policy::{Config, Policy};
use keepgate_proxy::{ClosedBy, Mediator, RelayError, relay_streams};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A made-up secret the gateway is told about in the targets that check
/// redaction. Its JSON spelling is itself, so it can be looked for in raw
/// output.
pub const KNOWN_SECRET: &str = "kg-fuzz-5ecret-Q7xLm2Rv9TzA";

/// Which side of the relay a chunk of bytes is written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Written as the client, towards the server.
    Client,
    /// Written as the server, towards the client.
    Server,
}

/// What came out of the relay.
#[derive(Debug, Default)]
pub struct Exchange {
    /// Every byte the client was sent.
    pub to_client: Vec<u8>,
    /// Every byte the server was sent.
    pub to_server: Vec<u8>,
}

/// Compile a policy the target wrote itself. Each text is compiled once
/// and copied after that: compiling is most of the cost of a short run.
pub fn policy(text: &'static str) -> Policy {
    thread_local! {
        static COMPILED: RefCell<HashMap<&'static str, Policy>> = RefCell::new(HashMap::new());
    }
    COMPILED.with_borrow_mut(|compiled| {
        compiled
            .entry(text)
            .or_insert_with(|| {
                Config::from_toml(text)
                    .expect("the target's own policy compiles")
                    .policy
            })
            .clone()
    })
}

/// How long one exchange may take before it counts as a hang. Far above
/// anything a healthy run needs, so a slow machine does not trip it.
const HANG: Duration = Duration::from_secs(20);

/// How many times the script yields to the relay after each chunk, so that
/// what was written is read and acted on before the next chunk or the
/// close. The runtime has one thread, so each yield runs the relay until it
/// can go no further.
const YIELDS: usize = 12;

async fn settle() {
    for _ in 0..YIELDS {
        tokio::task::yield_now().await;
    }
}

/// Run the real relay with `mediator` between two in-memory pipes, write
/// each chunk of `script` to its side in order, close the client's side
/// and return everything that came out of each end.
///
/// Panics if the relay does not finish, which is a hang.
pub fn exchange(mediator: Mediator, script: &[(Side, &[u8])]) -> Exchange {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a current-thread runtime starts");
    runtime.block_on(async {
        // Large enough that a script never fills a pipe: nothing here
        // tests backpressure, and a full pipe would make the outcome
        // depend on scheduling.
        const PIPE: usize = 8 * 1024 * 1024;
        let (client_end, relay_down) = tokio::io::duplex(PIPE);
        let (relay_up, server_end) = tokio::io::duplex(PIPE);
        let relay = tokio::spawn(relay_streams(
            tokio::io::split(relay_down),
            tokio::io::split(relay_up),
            mediator,
        ));
        let (mut client_read, mut client_write) = tokio::io::split(client_end);
        let (mut server_read, mut server_write) = tokio::io::split(server_end);
        let to_client = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = client_read.read_to_end(&mut out).await;
            out
        });
        let to_server = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = server_read.read_to_end(&mut out).await;
            out
        });

        for (side, bytes) in script {
            let writer = match side {
                Side::Client => &mut client_write,
                Side::Server => &mut server_write,
            };
            // A write fails only when the relay has already gone.
            let _ = writer.write_all(bytes).await;
            let _ = writer.flush().await;
            settle().await;
        }
        let _ = client_write.shutdown().await;
        drop(client_write);
        settle().await;
        let _ = server_write.shutdown().await;
        drop(server_write);

        let finished: Result<Result<Result<ClosedBy, RelayError>, _>, _> =
            tokio::time::timeout(HANG, relay).await;
        match finished {
            Err(_) => panic!("the relay did not finish after both sides closed"),
            Ok(Err(join)) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
            Ok(_) => {}
        }
        let to_client = tokio::time::timeout(HANG, to_client)
            .await
            .expect("the client's pipe closes")
            .expect("the client's reader does not panic");
        let to_server = tokio::time::timeout(HANG, to_server)
            .await
            .expect("the server's pipe closes")
            .expect("the server's reader does not panic");
        Exchange {
            to_client,
            to_server,
        }
    })
}

/// The messages in a stream the relay wrote: one JSON object per line.
/// Panics if a line is anything else, because the relay must never write
/// something that is not a message.
pub fn messages(stream: &[u8]) -> Vec<Value> {
    let text = std::str::from_utf8(stream).expect("the relay writes UTF-8");
    assert!(
        text.is_empty() || text.ends_with('\n'),
        "the relay ended in a partial line"
    );
    text.lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).expect("the relay writes JSON lines");
            assert!(value.is_object(), "the relay wrote a non-object: {line}");
            assert_eq!(value["jsonrpc"], "2.0", "not JSON-RPC 2.0: {line}");
            value
        })
        .collect()
}

/// Every string value in `value`, depth first. Object keys are not
/// included.
pub fn strings<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(members) => members.values().for_each(|member| strings(member, out)),
        _ => {}
    }
}

/// Split fuzz input into a selector byte and the rest.
pub fn split_selector(data: &[u8]) -> (u8, &[u8]) {
    match data.split_first() {
        Some((first, rest)) => (*first, rest),
        None => (0, data),
    }
}

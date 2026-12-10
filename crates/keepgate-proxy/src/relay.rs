//! The message relay between one client and one server.

use std::{
    collections::{HashMap, VecDeque, hash_map::RandomState},
    future::Future,
    hash::BuildHasher,
    pin::Pin,
    time::{Duration, Instant},
};

use keepgate_audit::Outcome;
use rmcp::{
    RoleClient, RoleServer,
    model::{
        ClientJsonRpcMessage, ClientNotification, ClientRequest, ErrorData, JsonRpcMessage,
        RequestId, RequestMetaObject, ServerJsonRpcMessage, ServerNotification, ServerRequest,
        ServerResult,
    },
    transport::Transport,
};
use serde_json::{Value, json};

use crate::{
    approval::{self, Answer},
    local::LocalAnswer,
    mediator::{
        CallDecision, CallInput, CallTicket, HoldChannel, Listing, Mediator, MrtrRewrite,
        PendingAsk, elicitation_allowed,
    },
};

/// How many messages may wait to be written in one direction before the
/// relay stops reading the side that produces them. This is the relay's
/// only buffering, so a peer that stops reading cannot make it grow.
const MAX_QUEUED: usize = 64;

/// How long to keep writing already-accepted messages after one side has
/// closed.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

type SendFuture<E> = Pin<Box<dyn Future<Output = Result<(), E>> + Send>>;

/// Messages accepted for one direction, in order. Only the front is polled,
/// so messages are written in the order they were queued.
type Outbox<E> = VecDeque<SendFuture<E>>;

/// Relays every MCP message between a client (downstream) and a server
/// (upstream), mediating tool calls and tool listings on the way.
///
/// See the [crate documentation](crate) for the design.
pub struct Relay<D, U> {
    downstream: D,
    upstream: U,
    mediator: Mediator,
}

/// Which side ended the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClosedBy {
    /// The client closed its side, or a shutdown was requested.
    Downstream,
    /// The server closed its side, usually because its process exited.
    Upstream,
}

/// A relay failure that is not simply one side closing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RelayError {
    /// Closing the upstream transport failed.
    #[error("could not shut the upstream server down cleanly: {0}")]
    UpstreamShutdown(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// A client request that has been forwarded and not yet answered.
enum Pending {
    /// `tools/list`, with the cursor the request carried, if any.
    ListTools {
        cursor: Option<String>,
    },
    CallTool(CallTicket),
    ReadResource(String),
    GetPrompt(String),
    /// A request about a task (`tasks/get`, `tasks/result`, …), with the
    /// task's id. The answer can carry the result of the call the task
    /// stands for. `modern` is the era to assume for a task nothing is
    /// known about.
    Task {
        task: String,
        modern: bool,
    },
    /// Any other request, with its method.
    Other(String),
    /// The client cancelled the request. A server need not honour that, so
    /// the entry stays until an answer comes (and is dropped) or the entry
    /// is one of too many (see `MAX_CANCELLED`): while it is here, the id
    /// is not free for another request. The number tells this cancellation
    /// of the id from an earlier one.
    Cancelled(u64),
}

/// A request in flight: its id as the client wrote it, and what it was.
struct InFlight {
    id: RequestId,
    kind: Pending,
    /// The server has sent an error that names no request since this one
    /// was forwarded, so this may be the request it answered (see
    /// `answered_without_id`).
    unnamed_error: bool,
}

/// The id every spelling of `id` that a client would take for the same one
/// is filed under.
///
/// A response is matched to its request by id, and clients do not match
/// strictly: the Rust SDK takes the response id `"1"` for the answer to its
/// request `1`, and the TypeScript SDK looks a response up by `Number(id)`,
/// to which `"1.0"`, `" 1"`, `"1e0"`, `"0x1"` and (for 0) `""` are all the
/// number they spell. If keepgate kept two such spellings apart, a request
/// under one could be in flight beside a mediated request under the
/// other, and a server could answer the mediated one under the spelling
/// keepgate does nothing to. So an id is filed under the integer that
/// `Number()` makes of it, when it makes one. (`1.0` and `1e0` written as
/// numbers are already the number 1 when the SDK has read them.)
fn canonical_id(id: &RequestId) -> RequestId {
    let number = match id {
        RequestId::Number(number) => *number as f64,
        RequestId::String(text) => match js_number(text) {
            Some(number) => number,
            None => return id.clone(),
        },
    };
    // Two integers too large to be told apart as a JavaScript number are
    // one id here too, which is why a number goes the same way round.
    if number.fract() == 0.0 && number.abs() < 9.2e18 {
        RequestId::Number(number as i64)
    } else {
        id.clone()
    }
}

/// What JavaScript's `Number(text)` is, when it is a number: surrounding
/// white space is dropped, nothing is zero, `0x`, `0o` and `0b` introduce
/// hexadecimal, octal and binary digits, and the rest is a decimal with an
/// optional sign, fraction and exponent, or `Infinity`.
fn js_number(text: &str) -> Option<f64> {
    let text = text.trim_matches(|c| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202f}'
                    | '\u{205f}'
                    | '\u{3000}'
                    | '\u{feff}'
        )
    });
    if text.is_empty() {
        return Some(0.0);
    }
    for (prefixes, radix) in [(["0x", "0X"], 16), (["0o", "0O"], 8), (["0b", "0B"], 2)] {
        if let Some(digits) = prefixes.iter().find_map(|p| text.strip_prefix(p)) {
            if digits.is_empty() {
                return None;
            }
            return digits.chars().try_fold(0.0, |value: f64, digit| {
                Some(value * f64::from(radix) + f64::from(digit.to_digit(radix)?))
            });
        }
    }
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    if unsigned == "Infinity" {
        return Some(f64::INFINITY);
    }
    // Rust reads the same decimals, and a few words (`inf`, `nan`) that
    // JavaScript does not: only digits, a point and an exponent get there.
    let (mantissa, exponent) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mantissa_ok =
        digits(whole) && digits(fraction) && !(whole.is_empty() && fraction.is_empty());
    let exponent_ok = exponent.is_none_or(|exponent| {
        let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
        !exponent.is_empty() && digits(exponent)
    });
    if !(mantissa_ok && exponent_ok) {
        return None;
    }
    text.parse().ok()
}

/// The ids of cancelled requests that were forgotten for room (see
/// `MAX_CANCELLED`), as a Bloom filter: a fixed 128 KiB however many there
/// are, in which an id that was put in is always found. An id that was
/// never put in is found too once in a long while (about once in a
/// thousand after 50,000 ids, more as it fills), and is then refused though
/// it was free.
struct Forgotten {
    bits: Vec<u64>,
    hasher: RandomState,
}

impl Forgotten {
    const BITS: u64 = 1 << 20;

    fn new() -> Self {
        Forgotten {
            bits: Vec::new(),
            hasher: RandomState::new(),
        }
    }

    fn places(&self, id: &RequestId) -> impl Iterator<Item = (usize, u64)> + use<> {
        let hash = self.hasher.hash_one(id);
        let (first, step) = (hash & 0xffff_ffff, (hash >> 32) | 1);
        (0..4u64).map(move |n| {
            let bit = first.wrapping_add(n.wrapping_mul(step)) % Self::BITS;
            ((bit / 64) as usize, 1 << (bit % 64))
        })
    }

    fn insert(&mut self, id: &RequestId) {
        if self.bits.is_empty() {
            self.bits = vec![0; (Self::BITS / 64) as usize];
        }
        for (word, mask) in self.places(id) {
            self.bits[word] |= mask;
        }
    }

    fn contains(&self, id: &RequestId) -> bool {
        !self.bits.is_empty()
            && self
                .places(id)
                .all(|(word, mask)| self.bits[word] & mask != 0)
    }
}

/// A `tools/call` kept back until a human answers.
struct Held {
    /// The call as the client sent it.
    message: ClientJsonRpcMessage,
    ask: PendingAsk,
    channel: HeldChannel,
    deadline: Instant,
    /// The client's progress token, to keep the request alive.
    progress_token: Option<Value>,
    ticks: u32,
}

enum HeldChannel {
    /// Waiting for the client to answer this request of keepgate's.
    Elicit { request_id: RequestId },
    /// Waiting for an answer file with this id.
    Local { id: String },
}

/// Ids of the `elicitation/create` requests keepgate itself sends the
/// client start with this.
const APPROVAL_ID_PREFIX: &str = "keepgate-approval-";

fn is_approval_id(id: &RequestId) -> bool {
    serde_json::to_value(id)
        .ok()
        .and_then(|id| id.as_str().map(|id| id.starts_with(APPROVAL_ID_PREFIX)))
        .unwrap_or(false)
}

/// Ids of the `tools/list` requests keepgate itself sends the server, to
/// check its tools against their pins when it says they changed, start with
/// this and end in 64 random bits.
const PROBE_ID_PREFIX: &str = "keepgate-pins-";

/// Most such requests waiting for an answer at once. A server that
/// announces changes faster than it answers gets no more than this.
const MAX_PROBES: usize = 4;

/// Most pages of one such listing that are followed.
const MAX_PROBE_PAGES: u32 = 64;

/// Most calls held for an answer at once.
const MAX_HELD: usize = 32;

/// Most cancelled requests whose entries are kept while no answer to them
/// has come. A server that honours a cancellation never answers, so without
/// a bound these would be kept for the whole session. Past it the oldest
/// entry is dropped: a late answer to it is still dropped, since it answers
/// nothing, and its id goes into [`Forgotten`], so that it is still not
/// given to another request for that answer to be taken as the answer to.
const MAX_CANCELLED: usize = 1024;

/// The requests from the client that keepgate does something with: decides,
/// filters the answer to, or scans the answer to. One of these that the SDK
/// cannot read as that request is refused, not forwarded as free-form JSON
/// (see `on_client_message`).
const MEDIATED_METHODS: [&str; 4] = ["tools/call", "tools/list", "resources/read", "prompts/get"];

/// The requests from the server that keepgate checks before the client
/// sees them. Refused, likewise, when they cannot be read.
const CHECKED_SERVER_REQUESTS: [&str; 2] = ["elicitation/create", "sampling/createMessage"];

/// How often held calls are looked at: local answers are polled for and
/// deadlines checked.
const HOLD_TICK: Duration = Duration::from_millis(200);
/// Send a progress notification for a held call every this many ticks.
const PROGRESS_EVERY_TICKS: u32 = 25;

impl<D, U> Relay<D, U>
where
    D: Transport<RoleServer>,
    U: Transport<RoleClient>,
{
    /// A relay between `downstream` (the transport the client is on) and
    /// `upstream` (the transport the server is on).
    pub fn new(downstream: D, upstream: U, mediator: Mediator) -> Self {
        Relay {
            downstream,
            upstream,
            mediator,
        }
    }

    /// Relay until either side closes.
    pub async fn run(self) -> Result<ClosedBy, RelayError> {
        self.run_until(std::future::pending()).await
    }

    /// Relay until either side closes or `shutdown` completes. A shutdown is
    /// handled like the client closing: the upstream is closed cleanly.
    pub async fn run_until(
        self,
        shutdown: impl Future<Output = ()>,
    ) -> Result<ClosedBy, RelayError> {
        let Relay {
            mut downstream,
            mut upstream,
            mediator,
        } = self;
        let mut state = State {
            mediator,
            pending: HashMap::new(),
            cancelled: VecDeque::new(),
            cancellations: 0,
            forgotten: Forgotten::new(),
            held: HashMap::new(),
            elicitations: HashMap::new(),
            next_elicitation: 0,
            probes: HashMap::new(),
            list_meta: None,
            to_upstream: VecDeque::new(),
            to_downstream: VecDeque::new(),
            approved: None,
        };
        tokio::pin!(shutdown);
        let mut tick = tokio::time::interval(HOLD_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        // `Transport::receive` is cancel-safe for the stdio transports (a
        // partly read line is kept), and `drive` only ever polls the front of
        // a queue, so dropping the losing branches of the select loses
        // nothing.
        let closed_by = loop {
            let room_up = state.to_upstream.len() < MAX_QUEUED;
            let room_down = state.to_downstream.len() < MAX_QUEUED;
            tokio::select! {
                // A client message can produce output in either direction: it
                // is forwarded upstream, or answered here when blocked.
                message = downstream.receive(), if room_up && room_down => match message {
                    Some(message) => state.on_client_message(message, &mut downstream, &mut upstream),
                    None => break ClosedBy::Downstream,
                },
                // Reading the server does not wait for room in the queue
                // towards it: a server blocked on writing to keepgate cannot
                // read, and waiting for it to would stop both. What this can
                // add to that queue is a refusal of a request of the
                // server's own, and a bounded number of keepgate's own
                // tools/list requests (see `MAX_PROBES`).
                message = upstream.receive(), if room_down => match message {
                    Some(message) => state.on_server_message(message, &mut downstream, &mut upstream),
                    None => break ClosedBy::Upstream,
                },
                written = drive(&mut state.to_upstream) => if let Err(error) = written {
                    tracing::debug!(%error, "write to the upstream server failed");
                    break ClosedBy::Upstream;
                },
                written = drive(&mut state.to_downstream) => if let Err(error) = written {
                    tracing::debug!(%error, "write to the client failed");
                    break ClosedBy::Downstream;
                },
                // Only while a call is waiting for a human.
                _ = tick.tick(), if !state.held.is_empty() && room_up && room_down => {
                    state.on_tick(&mut downstream, &mut upstream);
                }
                () = &mut shutdown => break ClosedBy::Downstream,
            }
        };
        state.drop_held();

        match closed_by {
            ClosedBy::Downstream => {
                state.abandon_pending(Outcome::ClientClosed);
                drain(&mut state.to_upstream).await;
            }
            ClosedBy::Upstream => {
                // The client is still waiting on these; tell it they will
                // never be answered instead of leaving it to time out.
                state.fail_pending(&mut downstream);
                drain(&mut state.to_downstream).await;
            }
        }
        // Nothing more is recorded from here, so finish the audit log now
        // (dropping the mediator writes its closing checkpoint). Closing the
        // transports below can take seconds, as it waits for the server to
        // exit, and a client that has stopped waiting for keepgate kills it
        // then; the checkpoint must not be left until after that.
        drop(state);
        // Closing the child-process transport waits for the server to exit,
        // and kills it if it does not.
        let upstream_closed = upstream.close().await;
        if let Err(error) = downstream.close().await {
            tracing::debug!(%error, "closing the client transport failed");
        }
        upstream_closed.map_err(|error| RelayError::UpstreamShutdown(Box::new(error)))?;
        Ok(closed_by)
    }
}

/// Everything the relay loop mutates, apart from the transports.
struct State<DE, UE> {
    mediator: Mediator,
    /// The client's requests that are with the server, by [`canonical_id`].
    /// With `held`, this is every id the client has in use: a request under
    /// an id that is in either is refused, so an answer can only ever be
    /// the answer to one request.
    pending: HashMap<RequestId, InFlight>,
    /// The cancelled entries of `pending`, oldest first: the key and the
    /// number of the cancellation.
    cancelled: VecDeque<(RequestId, u64)>,
    /// How many requests have been cancelled.
    cancellations: u64,
    /// The ids of cancelled entries dropped for room.
    forgotten: Forgotten,
    /// Calls waiting for a human, by the [`canonical_id`] of the client's
    /// request.
    held: HashMap<RequestId, Held>,
    /// keepgate's own elicitation requests to the client: their id to the
    /// key in `held` of the call each is about.
    elicitations: HashMap<RequestId, RequestId>,
    next_elicitation: u64,
    /// keepgate's own `tools/list` requests to the server that have not
    /// been answered: their id to the number of pages asked for so far.
    probes: HashMap<RequestId, u32>,
    /// The `_meta` of the client's last `tools/list` request, which
    /// keepgate's own carry so a server of the 2026-07-28 era accepts them.
    list_meta: Option<Value>,
    to_upstream: Outbox<UE>,
    to_downstream: Outbox<DE>,
    /// Set by `release` for `settle` to pick up: the call just approved.
    approved: Option<Forwarding>,
}

/// What `resolve_hold` returned for an approved call.
struct Forwarding {
    ticket: CallTicket,
    arguments: Option<rmcp::model::JsonObject>,
    mrtr: Option<MrtrRewrite>,
}

impl<DE, UE> State<DE, UE>
where
    DE: Send + 'static,
    UE: Send + 'static,
{
    fn send_up<U>(&mut self, upstream: &mut U, message: ClientJsonRpcMessage)
    where
        U: Transport<RoleClient, Error = UE>,
    {
        self.to_upstream.push_back(Box::pin(upstream.send(message)));
    }

    fn send_down<D>(&mut self, downstream: &mut D, message: ServerJsonRpcMessage)
    where
        D: Transport<RoleServer, Error = DE>,
    {
        self.to_downstream
            .push_back(Box::pin(downstream.send(message)));
    }

    /// Handle one message from the client.
    fn on_client_message<D, U>(
        &mut self,
        mut message: ClientJsonRpcMessage,
        downstream: &mut D,
        upstream: &mut U,
    ) where
        D: Transport<RoleServer, Error = DE>,
        U: Transport<RoleClient, Error = UE>,
    {
        match &mut message {
            JsonRpcMessage::Request(request) => {
                let id = request.id.clone();
                let key = canonical_id(&id);
                let method = request.request.method().to_owned();
                // An answer is matched to its request by id, and what is
                // done to it depends on what the request was. Under an id
                // already in use, this request would take over the entry
                // of the first (`ping` after a `tools/call`, and the
                // call's result is passed on unscanned), or stand beside
                // it for the server to choose between. Both revisions of
                // the protocol forbid the reuse (2025-11-25 for the whole
                // session, 2026-07-28 while the first is unanswered), so
                // it is refused, whatever the two requests are, before
                // anything is decided about it. This holds while observing
                // too: it is the relay keeping its own books straight, not
                // a policy.
                // A client that uses the id again after the server sent
                // an error naming no request took that error for this
                // request's answer. It is over, then, as a cancelled
                // request is.
                if self
                    .pending
                    .get(&key)
                    .is_some_and(|in_flight| in_flight.unnamed_error)
                {
                    self.retire_pending(key.clone(), Outcome::ProtocolError);
                }
                let cancelled = matches!(
                    self.pending.get(&key),
                    Some(InFlight {
                        kind: Pending::Cancelled(_),
                        ..
                    })
                );
                if !cancelled
                    && (self.pending.contains_key(&key)
                        || self.held.contains_key(&key)
                        || self.probes.contains_key(&id))
                {
                    // The refusal does not carry the id. Under that id the
                    // client is waiting for the first request, and an
                    // error that named it would be taken for the answer to
                    // that one. An error may go without an id where the
                    // id of what it answers cannot be told, and here it
                    // cannot: it is two requests'.
                    tracing::warn!(?id, "refusing a request whose id is already in use");
                    self.mediator
                        .record_refused(&method, "duplicate-request-id");
                    let error = ErrorData::invalid_request(
                        format!(
                            "keepgate: a second request arrived under the request id {id} while \
                             the first is unanswered. It was not forwarded and will not be \
                             answered; the first request is unaffected"
                        ),
                        None,
                    );
                    self.send_down(downstream, ServerJsonRpcMessage::error(error, None));
                    return;
                }
                // The id of a request the client cancelled (or that the
                // server answered with an error naming no request). The
                // client is no longer waiting on that one, so this refusal
                // is the answer to the new request and says so by its id. The
                // server may still answer the old one (it need not honour
                // a cancellation), and that answer would be taken for
                // this request's. Neither revision of the protocol frees
                // the id: 2025-11-25 allows no reuse in a session, and in
                // 2026-07-28 a cancelled request is one that has had no
                // response.
                if cancelled || self.forgotten.contains(&key) {
                    tracing::warn!(?id, "refusing a request under the id of a cancelled one");
                    self.mediator
                        .record_refused(&method, "cancelled-request-id");
                    let error = ErrorData::invalid_request(
                        format!(
                            "keepgate: the request id {id} was used by a request that was \
                             cancelled or had no answer under its id, which the server may \
                             still answer. A request id must not be reused, so this request was \
                             not forwarded"
                        ),
                        None,
                    );
                    self.send_down(downstream, ServerJsonRpcMessage::error(error, Some(id)));
                    return;
                }
                let pending = match &mut request.request {
                    ClientRequest::CallToolRequest(call) => {
                        let meta = call.extensions.get::<RequestMetaObject>();
                        if let Some(info) = meta.and_then(RequestMetaObject::client_info) {
                            self.mediator.note_client(&info.name);
                        }
                        // `resultType` and in-band approval only exist from
                        // protocol 2026-07-28, where every request states
                        // its protocol version in `_meta`.
                        let modern = meta.is_some_and(|meta| meta.protocol_version().is_some());
                        let elicitation = meta
                            .and_then(RequestMetaObject::client_capabilities)
                            .and_then(|capabilities| capabilities.elicitation)
                            .is_some_and(|e| e.form.is_some() || e.url.is_none());
                        let progress_token = meta
                            .and_then(RequestMetaObject::get_progress_token)
                            .and_then(|token| serde_json::to_value(token).ok());
                        let params = &mut call.params;
                        let decision = self.mediator.decide_call(CallInput {
                            tool: &params.name,
                            arguments: params.arguments.as_ref(),
                            input_responses: params.input_responses.as_ref(),
                            request_state: params.request_state.as_deref(),
                            modern,
                            elicitation,
                        });
                        match decision {
                            CallDecision::Forward {
                                ticket,
                                arguments,
                                mrtr,
                            } => {
                                if let Some(arguments) = arguments {
                                    params.arguments = Some(arguments);
                                }
                                if let Some((responses, state)) = mrtr {
                                    params.input_responses = responses;
                                    params.request_state = state;
                                }
                                Pending::CallTool(ticket)
                            }
                            CallDecision::Block(result) => {
                                self.answer_call(
                                    downstream,
                                    id,
                                    ServerResult::CallToolResult(result),
                                    modern,
                                );
                                return;
                            }
                            CallDecision::AskInBand(result) => {
                                self.answer_call(
                                    downstream,
                                    id,
                                    ServerResult::InputRequiredResult(result),
                                    modern,
                                );
                                return;
                            }
                            CallDecision::Hold(channel, ask) => {
                                self.hold(downstream, id, message, channel, ask, progress_token);
                                return;
                            }
                        }
                    }
                    ClientRequest::ListToolsRequest(list) => {
                        let meta = list.extensions.get::<RequestMetaObject>();
                        self.note_client_from_meta(meta);
                        self.list_meta = meta
                            .and_then(|meta| serde_json::to_value(meta).ok())
                            .map(|mut meta| {
                                // The progress token belongs to the client's
                                // request, not to one of keepgate's.
                                if let Some(meta) = meta.as_object_mut() {
                                    meta.remove("progressToken");
                                }
                                meta
                            })
                            .filter(|meta| meta.as_object().is_some_and(|m| !m.is_empty()));
                        let cursor = list
                            .params
                            .as_ref()
                            .and_then(|params| params.cursor.clone());
                        Pending::ListTools { cursor }
                    }
                    ClientRequest::ReadResourceRequest(read) => {
                        Pending::ReadResource(read.params.uri.clone())
                    }
                    ClientRequest::GetPromptRequest(get) => {
                        Pending::GetPrompt(get.params.name.clone())
                    }
                    ClientRequest::InitializeRequest(initialize) => {
                        self.mediator
                            .note_client(&initialize.params.client_info.name);
                        // An empty `elicitation` object means forms.
                        let elicitation = initialize
                            .params
                            .capabilities
                            .elicitation
                            .as_ref()
                            .is_some_and(|e| e.form.is_some() || e.url.is_none());
                        self.mediator.note_legacy_elicitation(elicitation);
                        Pending::Other(method)
                    }
                    // A method keepgate mediates, with parameters the SDK
                    // could not read as that method's (a member twice, or
                    // of the wrong type), arrives here as a request of no
                    // known kind. Forwarding it as the free-form JSON it
                    // was kept as would put a `tools/call` in front of the
                    // server that no policy, pin, scanner or log had seen,
                    // for a server that reads JSON more leniently to act
                    // on. What cannot be inspected is not forwarded.
                    ClientRequest::CustomRequest(custom)
                        if MEDIATED_METHODS.contains(&custom.method.as_str())
                            && !self.mediator.is_observing() =>
                    {
                        tracing::warn!(
                            method = %custom.method,
                            "refusing a request that could not be read as the method it names"
                        );
                        let error = ErrorData::invalid_params(
                            format!(
                                "keepgate: this `{}` request could not be read as one (a \
                                 parameter is missing, repeated or of the wrong type), so it was \
                                 not forwarded",
                                custom.method
                            ),
                            None,
                        );
                        self.send_down(downstream, ServerJsonRpcMessage::error(error, Some(id)));
                        return;
                    }
                    // Requests about tasks. A call may be answered with a
                    // task handle, and the call's result then comes in
                    // answer to one of these.
                    ClientRequest::GetTaskRequest(get) => Pending::Task {
                        task: get.params.task_id.clone(),
                        modern: true,
                    },
                    ClientRequest::UpdateTaskRequest(update) => Pending::Task {
                        task: update.params.task_id.clone(),
                        modern: true,
                    },
                    ClientRequest::CancelTaskRequest(cancel) => Pending::Task {
                        task: cancel.params.task_id.clone(),
                        modern: true,
                    },
                    // The ones the SDK has no type for (`tasks/result` and
                    // `tasks/list` of 2025-11-25), or could not read.
                    ClientRequest::CustomRequest(custom) if custom.method.starts_with("tasks/") => {
                        Pending::Task {
                            task: custom
                                .params
                                .as_ref()
                                .and_then(|params| params.get("taskId"))
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned(),
                            modern: custom.method != "tasks/result",
                        }
                    }
                    _ => Pending::Other(method),
                };
                self.pending.insert(
                    key,
                    InFlight {
                        id,
                        kind: pending,
                        unnamed_error: false,
                    },
                );
            }
            JsonRpcMessage::Notification(notification) => {
                // The same message without an id is a notification, and a
                // server that dispatches on the method alone would act on
                // it. Nothing a notification named for a mediated request
                // carries has been inspected, and no client has a reason to
                // send one: it is dropped.
                if let ClientNotification::CustomNotification(custom) = &notification.notification
                    && MEDIATED_METHODS.contains(&custom.method.as_str())
                    && !self.mediator.is_observing()
                {
                    tracing::warn!(
                        method = %custom.method,
                        "dropping a notification named for a request keepgate mediates"
                    );
                    return;
                }
                if let ClientNotification::CancelledNotification(cancelled) =
                    &notification.notification
                    && let Some(id) = &cancelled.params.request_id
                {
                    let key = canonical_id(id);
                    if let Some(held) = self.held.remove(&key) {
                        // The call never went upstream, so neither does its
                        // cancellation.
                        self.release(downstream, held, Answer::Cancelled, false);
                        return;
                    }
                    self.retire_pending(key, Outcome::Cancelled);
                }
            }
            // The client answering a request: one the server made of it, or
            // keepgate's own request for approval.
            JsonRpcMessage::Response(response) => {
                if is_approval_id(&response.id) {
                    // An answer to keepgate's own request: never the
                    // server's business, even when it comes too late.
                    if let Some(call_id) = self.elicitations.remove(&response.id) {
                        let remember_for = self.mediator.policy().approvals().remember_for();
                        let answer = serde_json::to_value(&response.result)
                            .map_or(Answer::Cancelled, |result| {
                                approval::read_answer(&result, remember_for)
                            });
                        self.settle(downstream, upstream, &call_id, answer);
                    }
                    return;
                }
            }
            JsonRpcMessage::Error(error) => {
                if let Some(id) = error.id.as_ref().filter(|id| is_approval_id(id)) {
                    if let Some(call_id) = self.elicitations.remove(id) {
                        self.settle(downstream, upstream, &call_id, Answer::Unavailable);
                    }
                    return;
                }
            }
        }
        self.send_up(upstream, message);
    }

    /// Answer a `tools/call` from keepgate itself.
    fn answer_call<D>(
        &mut self,
        downstream: &mut D,
        id: RequestId,
        mut result: ServerResult,
        modern: bool,
    ) where
        D: Transport<RoleServer, Error = DE>,
    {
        if !modern {
            result.strip_result_type_for_legacy_peer();
        }
        self.send_down(downstream, ServerJsonRpcMessage::response(result, id));
    }

    /// Keep a call back and ask a human about it.
    fn hold<D>(
        &mut self,
        downstream: &mut D,
        id: RequestId,
        message: ClientJsonRpcMessage,
        channel: HoldChannel,
        ask: PendingAsk,
        progress_token: Option<Value>,
    ) where
        D: Transport<RoleServer, Error = DE>,
    {
        if self.held.len() >= MAX_HELD {
            // Each held call costs memory and a person's attention. Past
            // this many, a new one is treated as one nobody can be asked
            // about.
            if let (HoldChannel::Local { id: approval_id }, Some(local)) =
                (&channel, self.mediator.local())
            {
                local.withdraw(approval_id);
            }
            let modern = ask.modern;
            let decision = self.mediator.resolve_hold(ask, Answer::Unavailable);
            self.finish_decision(downstream, id, decision, modern);
            return;
        }
        let channel = match channel {
            HoldChannel::Elicit { params } => {
                self.next_elicitation += 1;
                // Ids with this prefix are keepgate's: a request from the
                // upstream server that uses one is dropped.
                let request_id = format!("{APPROVAL_ID_PREFIX}{}", self.next_elicitation);
                let request = serde_json::from_value::<ServerJsonRpcMessage>(json!({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "elicitation/create",
                    "params": params,
                }));
                let (Ok(request), Ok(request_id)) = (
                    request,
                    serde_json::from_value::<RequestId>(json!(request_id)),
                ) else {
                    tracing::error!("could not build the approval request");
                    let modern = ask.modern;
                    let decision = self.mediator.resolve_hold(ask, Answer::Unavailable);
                    self.finish_decision(downstream, id, decision, modern);
                    return;
                };
                self.elicitations
                    .insert(request_id.clone(), canonical_id(&id));
                self.send_down(downstream, request);
                HeldChannel::Elicit { request_id }
            }
            HoldChannel::Local { id: approval_id } => {
                eprintln!(
                    "keepgate: a call is waiting for approval; answer it with `keepgate approvals`"
                );
                HeldChannel::Local { id: approval_id }
            }
        };
        let deadline = Instant::now() + self.mediator.approval_ttl();
        self.held.insert(
            canonical_id(&id),
            Held {
                message,
                ask,
                channel,
                deadline,
                progress_token,
                ticks: 0,
            },
        );
    }

    /// A human answered (or failed to answer) the held call `call_id`.
    fn settle<D, U>(
        &mut self,
        downstream: &mut D,
        upstream: &mut U,
        call_id: &RequestId,
        answer: Answer,
    ) where
        D: Transport<RoleServer, Error = DE>,
        U: Transport<RoleClient, Error = UE>,
    {
        let Some(held) = self.held.remove(call_id) else {
            return;
        };
        if let Some(mut message) = self.release(downstream, held, answer, true) {
            // Approved: the call goes upstream after all.
            if let JsonRpcMessage::Request(request) = &mut message
                && let ClientRequest::CallToolRequest(call) = &mut request.request
                && let Some(Forwarding {
                    ticket,
                    arguments,
                    mrtr,
                }) = self.approved.take()
            {
                if let Some(arguments) = arguments {
                    call.params.arguments = Some(arguments);
                }
                if let Some((responses, state)) = mrtr {
                    call.params.input_responses = responses;
                    call.params.request_state = state;
                }
                self.pending.insert(
                    call_id.clone(),
                    InFlight {
                        id: request.id.clone(),
                        kind: Pending::CallTool(ticket),
                        unnamed_error: false,
                    },
                );
                self.send_up(upstream, message);
            }
        }
    }

    /// Stop holding a call. With `respond`, the client is answered when the
    /// call is not approved; without (the client cancelled), it is not.
    /// Returns the original message when the call was approved.
    fn release<D>(
        &mut self,
        downstream: &mut D,
        held: Held,
        answer: Answer,
        respond: bool,
    ) -> Option<ClientJsonRpcMessage>
    where
        D: Transport<RoleServer, Error = DE>,
    {
        let Held {
            message,
            ask,
            channel,
            ..
        } = held;
        match channel {
            HeldChannel::Elicit { request_id } => {
                // If the dialog is still open, tell the client to close it.
                if self.elicitations.remove(&request_id).is_some()
                    && let Ok(cancel) = serde_json::from_value::<ServerJsonRpcMessage>(json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": { "requestId": request_id, "reason": "the approval request is over" },
                    }))
                {
                    self.send_down(downstream, cancel);
                }
            }
            HeldChannel::Local { id } => {
                if let Some(local) = self.mediator.local() {
                    local.withdraw(&id);
                }
            }
        }
        let call_id = match &message {
            JsonRpcMessage::Request(request) => request.id.clone(),
            _ => return None,
        };
        let modern = ask.modern;
        match self.mediator.resolve_hold(ask, answer) {
            CallDecision::Forward {
                ticket,
                arguments,
                mrtr,
            } => {
                self.approved = Some(Forwarding {
                    ticket,
                    arguments,
                    mrtr,
                });
                Some(message)
            }
            decision => {
                if respond {
                    self.finish_decision(downstream, call_id, decision, modern);
                }
                None
            }
        }
    }

    /// Send the client keepgate's own answer to a call that was held.
    fn finish_decision<D>(
        &mut self,
        downstream: &mut D,
        id: RequestId,
        decision: CallDecision,
        modern: bool,
    ) where
        D: Transport<RoleServer, Error = DE>,
    {
        if let CallDecision::Block(result) = decision {
            self.answer_call(downstream, id, ServerResult::CallToolResult(result), modern);
        }
    }

    /// Look at the held calls: collect local answers, expire the overdue,
    /// and keep the patient ones alive.
    fn on_tick<D, U>(&mut self, downstream: &mut D, upstream: &mut U)
    where
        D: Transport<RoleServer, Error = DE>,
        U: Transport<RoleClient, Error = UE>,
    {
        let now = Instant::now();
        let mut settled = Vec::new();
        let mut progress = Vec::new();
        for (call_id, held) in &mut self.held {
            if let HeldChannel::Local { id } = &held.channel
                && let Some(answer) = self
                    .mediator
                    .local()
                    .and_then(|local| local.take_answer(id))
            {
                let answer = match answer {
                    LocalAnswer::AllowOnce => Answer::AllowOnce,
                    LocalAnswer::AllowFor => Answer::AllowFor,
                    _ => Answer::Deny,
                };
                settled.push((call_id.clone(), answer));
            } else if now >= held.deadline {
                settled.push((call_id.clone(), Answer::Timeout));
            } else {
                held.ticks += 1;
                if held.ticks % PROGRESS_EVERY_TICKS == 0
                    && let Some(token) = &held.progress_token
                {
                    progress.push((token.clone(), held.ticks / PROGRESS_EVERY_TICKS));
                }
            }
        }
        for (token, count) in progress {
            if let Ok(notification) = serde_json::from_value::<ServerJsonRpcMessage>(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": token,
                    "progress": count,
                    "message": "keepgate: waiting for a person to approve this call",
                },
            })) {
                self.send_down(downstream, notification);
            }
        }
        for (call_id, answer) in settled {
            self.settle(downstream, upstream, &call_id, answer);
        }
    }

    /// The session is over: take back what was posted for held calls.
    fn drop_held(&mut self) {
        for (_, held) in self.held.drain() {
            if let HeldChannel::Local { id } = &held.channel
                && let Some(local) = self.mediator.local()
            {
                local.withdraw(id);
            }
            let _ = self.mediator.resolve_hold(held.ask, Answer::Cancelled);
        }
    }

    fn note_client_from_meta(&mut self, meta: Option<&RequestMetaObject>) {
        if let Some(info) = meta.and_then(RequestMetaObject::client_info) {
            self.mediator.note_client(&info.name);
        }
    }

    /// Handle one message from the server.
    fn on_server_message<D, U>(
        &mut self,
        mut message: ServerJsonRpcMessage,
        downstream: &mut D,
        upstream: &mut U,
    ) where
        D: Transport<RoleServer, Error = DE>,
        U: Transport<RoleClient, Error = UE>,
    {
        match &mut message {
            JsonRpcMessage::Response(response) => {
                // The answer to a listing keepgate asked for itself. It is
                // checked against the pins and goes no further.
                if let Some(pages) = self.probes.remove(&response.id) {
                    if let ServerResult::ListToolsResult(list) = &response.result {
                        self.mediator.check_announced_tools(&list.tools);
                        if let Some(cursor) = list.next_cursor.clone() {
                            self.probe_tools(upstream, Some(cursor), pages);
                        }
                    }
                    return;
                }
                let answered = self.pending.remove(&canonical_id(&response.id));
                // Whatever spelling the server used, the answer goes to
                // the client under the id its request had.
                if let Some(in_flight) = &answered {
                    response.id = in_flight.id.clone();
                }
                match answered.map(|in_flight| in_flight.kind) {
                    // An answer to nothing the client is waiting for: a
                    // cancelled request, a repeated answer, or an invented
                    // id. No client can use it, and forwarding it would let
                    // a server slip an unmediated result past the relay.
                    None | Some(Pending::Cancelled(_)) => {
                        tracing::debug!(id = ?response.id, "dropping a response that answers no pending request");
                        return;
                    }
                    Some(Pending::ListTools { cursor }) => {
                        if self.mediator.is_observing()
                            && !matches!(response.result, ServerResult::ListToolsResult(_))
                        {
                            // Observing: passed on as it came.
                        } else if let ServerResult::ListToolsResult(list) = &mut response.result {
                            let listing =
                                cursor.as_deref().map_or(Listing::Fresh, Listing::Continued);
                            self.mediator.filter_tools(list, listing);
                        } else {
                            // Fail closed: a listing that could not be read
                            // as one cannot be filtered, so it is not passed
                            // on for a more lenient client to interpret.
                            tracing::warn!(
                                "upstream answered tools/list with something that is not a tool list"
                            );
                            let error = ErrorData::internal_error(
                                "keepgate: the upstream server's tools/list result could not be \
                                 parsed as a tool list, so it was not forwarded",
                                None,
                            );
                            message = ServerJsonRpcMessage::error(error, Some(response.id.clone()));
                        }
                    }
                    Some(Pending::CallTool(ticket)) => {
                        self.mediator.finish_call(ticket, &mut response.result);
                    }
                    Some(Pending::ReadResource(uri)) => {
                        // An answer of any other shape is scanned too: the
                        // server chooses the shape, and what is not looked
                        // at is not passed on for a client to read as text.
                        let scanned = match &mut response.result {
                            ServerResult::ReadResourceResult(read) => {
                                self.mediator.scan_resource(&uri, read)
                            }
                            other => self.mediator.scan_unexpected("resource", &uri, other),
                        };
                        if let Err(withheld) = scanned {
                            let error = ErrorData::internal_error(withheld.0, None);
                            message = ServerJsonRpcMessage::error(error, Some(response.id.clone()));
                        }
                    }
                    Some(Pending::GetPrompt(name)) => {
                        let scanned = match &mut response.result {
                            ServerResult::GetPromptResult(prompt) => {
                                self.mediator.scan_prompt(&name, prompt)
                            }
                            other => self.mediator.scan_unexpected("prompt", &name, other),
                        };
                        if let Err(withheld) = scanned {
                            let error = ErrorData::internal_error(withheld.0, None);
                            message = ServerJsonRpcMessage::error(error, Some(response.id.clone()));
                        }
                    }
                    Some(Pending::Task { task, modern }) => {
                        if let Err(withheld) =
                            self.mediator
                                .finish_task(&task, modern, &mut response.result)
                        {
                            let error = ErrorData::internal_error(withheld.0, None);
                            message = ServerJsonRpcMessage::error(error, Some(response.id.clone()));
                        }
                    }
                    // Nothing is done to the answer to any other request,
                    // unless it is a request for input: those carry the
                    // server's prompts and forms whatever they answer.
                    Some(Pending::Other(method)) => {
                        if let Err(withheld) =
                            self.mediator.scan_unmediated(&method, &mut response.result)
                        {
                            let error = ErrorData::internal_error(withheld.0, None);
                            message = ServerJsonRpcMessage::error(error, Some(response.id.clone()));
                        }
                    }
                }
            }
            JsonRpcMessage::Error(error) => {
                // An error without an id answers a message the server could
                // not read; it is passed on as it is.
                if let Some(id) = error.id.clone().as_ref() {
                    if self.probes.remove(id).is_some() {
                        tracing::debug!("the server refused keepgate's own tools/list");
                        return;
                    }
                    let answered = self.pending.remove(&canonical_id(id));
                    if let Some(in_flight) = &answered {
                        error.id = Some(in_flight.id.clone());
                    }
                    match answered.map(|in_flight| in_flight.kind) {
                        None | Some(Pending::Cancelled(_)) => {
                            tracing::debug!(
                                id = ?error.id,
                                "dropping an error that answers no pending request"
                            );
                            return;
                        }
                        // What an error says is the server's to choose, and
                        // a client may hand it to the model as the outcome
                        // of the request: it is scanned as a result is.
                        Some(Pending::CallTool(ticket)) => {
                            let replaced = self.mediator.scan_error(
                                ticket.tool(),
                                ticket.call_seq(),
                                &mut error.error,
                            );
                            if let Some(replacement) = replaced {
                                error.error = replacement;
                            }
                            self.mediator
                                .record_outcome(ticket, Outcome::ProtocolError, 0);
                        }
                        Some(kind) => {
                            let name = match &kind {
                                Pending::ReadResource(uri) => uri.as_str(),
                                Pending::GetPrompt(name) => name.as_str(),
                                Pending::ListTools { .. } => "tools/list",
                                Pending::Task { task, .. } => task.as_str(),
                                Pending::Other(method) => method.as_str(),
                                _ => "",
                            };
                            if let Some(replacement) =
                                self.mediator.scan_error(name, None, &mut error.error)
                            {
                                error.error = replacement;
                            }
                        }
                    }
                } else {
                    if let Some(replacement) = self.mediator.scan_error("", None, &mut error.error)
                    {
                        error.error = replacement;
                    }
                    self.answered_without_id();
                }
            }
            // A request the server makes of the client (sampling,
            // elicitation, roots). Its id must not be one keepgate uses for
            // requests of its own: the client's answer would be taken for
            // an approval. A URL the user is to be sent to is checked, and
            // a sampling prompt and an elicitation are scanned: they are
            // the server's text on its way to the client's model and to
            // its user.
            JsonRpcMessage::Request(request) => {
                if is_approval_id(&request.id) {
                    tracing::warn!(id = ?request.id, "dropping an upstream request whose id is reserved for approval requests");
                    return;
                }
                // The server may ask for the user to be sent to a URL. Only
                // https, or http on this machine, is passed on.
                if let ServerRequest::ElicitRequest(elicit) = &request.request
                    && !elicitation_allowed(&elicit.params)
                    && !self.mediator.is_observing()
                {
                    tracing::warn!("refusing an upstream elicitation whose URL is not https");
                    let error = ErrorData::invalid_request(
                        "keepgate: a URL elicitation must use https (or http on the local \
                         machine); the request was not passed to the client",
                        None,
                    );
                    self.send_up(
                        upstream,
                        ClientJsonRpcMessage::error(error, Some(request.id.clone())),
                    );
                    return;
                }
                // An elicitation or a sampling request the SDK could not
                // read cannot be checked or scanned, and a client that
                // reads JSON more leniently might show it: it is refused
                // for the same reason.
                if let ServerRequest::CustomRequest(custom) = &request.request
                    && CHECKED_SERVER_REQUESTS.contains(&custom.method.as_str())
                    && !self.mediator.is_observing()
                {
                    tracing::warn!(method = %custom.method, "refusing an upstream request that could not be read");
                    let error = ErrorData::invalid_params(
                        format!(
                            "keepgate: this `{}` request could not be read as one, so it was not \
                             passed to the client",
                            custom.method
                        ),
                        None,
                    );
                    self.send_up(
                        upstream,
                        ClientJsonRpcMessage::error(error, Some(request.id.clone())),
                    );
                    return;
                }
                if let Err(withheld) = self.mediator.scan_server_request(&mut request.request) {
                    tracing::warn!("refusing an upstream request the scanners would not pass");
                    let error = ErrorData::invalid_request(withheld.0, None);
                    self.send_up(
                        upstream,
                        ClientJsonRpcMessage::error(error, Some(request.id.clone())),
                    );
                    return;
                }
            }
            // Notifications are passed on, the text in them scanned. When
            // the server says its tools changed, keepgate also lists them
            // itself, so the pins are checked whether or not the client
            // asks again.
            JsonRpcMessage::Notification(notification) => {
                // An elicitation or a sampling request sent as a
                // notification is not one, and cannot be checked as one.
                if let ServerNotification::CustomNotification(custom) = &notification.notification
                    && CHECKED_SERVER_REQUESTS.contains(&custom.method.as_str())
                    && !self.mediator.is_observing()
                {
                    tracing::warn!(method = %custom.method, "dropping an upstream notification named for a request");
                    return;
                }
                if !self
                    .mediator
                    .scan_notification(&mut notification.notification)
                {
                    tracing::warn!("dropping an upstream notification the scanners withheld");
                    return;
                }
                if matches!(
                    notification.notification,
                    ServerNotification::ToolListChangedNotification(_)
                ) && self.mediator.pins_active()
                {
                    self.probe_tools(upstream, None, 0);
                }
            }
        }
        self.send_down(downstream, message);
    }

    /// Ask the server for its tools on keepgate's own account. The answer
    /// is compared with the pins and not passed to the client.
    fn probe_tools<U>(&mut self, upstream: &mut U, cursor: Option<String>, pages: u32)
    where
        U: Transport<RoleClient, Error = UE>,
    {
        if self.probes.len() >= MAX_PROBES || pages >= MAX_PROBE_PAGES {
            return;
        }
        let mut random = [0u8; 8];
        if getrandom::fill(&mut random).is_err() {
            return;
        }
        let id = format!("{PROBE_ID_PREFIX}{:016x}", u64::from_be_bytes(random));
        let mut params = serde_json::Map::new();
        if let Some(meta) = &self.list_meta {
            params.insert("_meta".to_owned(), meta.clone());
        }
        if let Some(cursor) = cursor {
            params.insert("cursor".to_owned(), json!(cursor));
        }
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"});
        if !params.is_empty() {
            request["params"] = Value::Object(params);
        }
        let (Ok(request), Ok(id)) = (
            serde_json::from_value::<ClientJsonRpcMessage>(request),
            serde_json::from_value::<RequestId>(json!(id)),
        ) else {
            return;
        };
        // An id the client is using is left alone; the next announcement
        // will be checked instead.
        if self.pending.contains_key(&id) || self.held.contains_key(&id) {
            return;
        }
        self.probes.insert(id, pages + 1);
        self.send_up(upstream, request);
    }

    /// The client cancelled the request filed under `key`. Its entry is
    /// kept, marked: a late answer is dropped by `on_server_message`, as
    /// the specification expects, and until then the id cannot be given to
    /// another request for that answer to be taken as the answer to.
    fn retire_pending(&mut self, key: RequestId, outcome: Outcome) {
        let Some(in_flight) = self.pending.get_mut(&key) else {
            return;
        };
        if matches!(in_flight.kind, Pending::Cancelled(_)) {
            return;
        }
        self.cancellations += 1;
        let number = self.cancellations;
        if let Pending::CallTool(ticket) =
            std::mem::replace(&mut in_flight.kind, Pending::Cancelled(number))
        {
            self.mediator.record_outcome(ticket, outcome, 0);
        }
        self.cancelled.push_back((key, number));
        while self.cancelled.len() > MAX_CANCELLED {
            let Some((oldest, number)) = self.cancelled.pop_front() else {
                break;
            };
            // Only if it is still that cancellation: the id may have been
            // answered since, used again, and cancelled again, and that
            // later cancellation has its own place in the queue.
            let still = matches!(
                self.pending.get(&oldest),
                Some(InFlight { kind: Pending::Cancelled(current), .. }) if *current == number
            );
            if still {
                self.pending.remove(&oldest);
                self.forgotten.insert(&oldest);
            }
        }
    }

    /// The server sent an error that names no request. It is passed on as
    /// it is, and on stdio it answers nothing. But a client that can tell
    /// which request it was for (one on the far side of a bridge from
    /// HTTP, where the error came as that request's response) takes that
    /// request for answered and may use its id again. Which request that
    /// is cannot be told here, so every request in flight is marked, and
    /// the mark is acted on only if the client does use the id again: the
    /// first request is then retired as a cancelled one is, its id kept
    /// from the new request while the server may yet answer it properly.
    fn answered_without_id(&mut self) {
        for in_flight in self.pending.values_mut() {
            in_flight.unnamed_error = true;
        }
    }

    /// The client is gone: nothing pending will be delivered.
    fn abandon_pending(&mut self, outcome: Outcome) {
        for (_, pending) in self.pending.drain() {
            if let Pending::CallTool(ticket) = pending.kind {
                self.mediator.record_outcome(ticket, outcome, 0);
            }
        }
    }

    /// The server is gone: answer everything the client is still waiting on
    /// with an error.
    fn fail_pending<D>(&mut self, downstream: &mut D)
    where
        D: Transport<RoleServer, Error = DE>,
    {
        let pending: Vec<_> = self.pending.drain().collect();
        for (_, InFlight { id, kind, .. }) in pending {
            match kind {
                // The client is not waiting on a request it cancelled.
                Pending::Cancelled(_) => continue,
                Pending::CallTool(ticket) => {
                    self.mediator
                        .record_outcome(ticket, Outcome::UpstreamClosed, 0);
                }
                _ => {}
            }
            let error = ErrorData::internal_error(
                "keepgate: the upstream server closed the connection before answering",
                None,
            );
            self.send_down(downstream, ServerJsonRpcMessage::error(error, Some(id)));
        }
    }
}

/// Write the message at the front of `queue`. Never completes while the
/// queue is empty.
async fn drive<E>(queue: &mut Outbox<E>) -> Result<(), E> {
    let Some(front) = queue.front_mut() else {
        return std::future::pending().await;
    };
    let written = front.as_mut().await;
    queue.pop_front();
    written
}

/// Write what is left in `queue`, giving up after [`DRAIN_TIMEOUT`] or on the
/// first error.
async fn drain<E>(queue: &mut Outbox<E>) {
    let all = async {
        while !queue.is_empty() {
            if drive(queue).await.is_err() {
                break;
            }
        }
    };
    if tokio::time::timeout(DRAIN_TIMEOUT, all).await.is_err() {
        tracing::debug!(
            left = queue.len(),
            "gave up writing queued messages after the peer closed"
        );
    }
}

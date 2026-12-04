//! The message relay between one client and one server.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    time::Duration,
};

use keepgate_audit::Outcome;
use rmcp::{
    RoleClient, RoleServer,
    model::{
        ClientJsonRpcMessage, ClientNotification, ClientRequest, ErrorData, JsonRpcMessage,
        RequestId, RequestMetaObject, ServerJsonRpcMessage, ServerResult,
    },
    transport::Transport,
};

use crate::mediator::{CallDecision, CallTicket, Mediator};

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
    ListTools,
    CallTool(CallTicket),
    Other,
}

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
            to_upstream: VecDeque::new(),
            to_downstream: VecDeque::new(),
        };
        tokio::pin!(shutdown);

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
                message = upstream.receive(), if room_down => match message {
                    Some(message) => state.on_server_message(message, &mut downstream),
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
                () = &mut shutdown => break ClosedBy::Downstream,
            }
        };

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
    pending: HashMap<RequestId, Pending>,
    to_upstream: Outbox<UE>,
    to_downstream: Outbox<DE>,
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
        message: ClientJsonRpcMessage,
        downstream: &mut D,
        upstream: &mut U,
    ) where
        D: Transport<RoleServer, Error = DE>,
        U: Transport<RoleClient, Error = UE>,
    {
        match &message {
            JsonRpcMessage::Request(request) => {
                let id = request.id.clone();
                let pending = match &request.request {
                    ClientRequest::CallToolRequest(call) => {
                        self.note_client_from_meta(call.extensions.get::<RequestMetaObject>());
                        let params = &call.params;
                        match self
                            .mediator
                            .decide_call(&params.name, params.arguments.as_ref())
                        {
                            CallDecision::Forward(ticket) => Pending::CallTool(ticket),
                            CallDecision::Block(result) => {
                                let mut result = ServerResult::CallToolResult(result);
                                // `resultType` only exists from protocol
                                // 2026-07-28, where every request states its
                                // protocol version in `_meta`.
                                let modern = call
                                    .extensions
                                    .get::<RequestMetaObject>()
                                    .is_some_and(|meta| meta.protocol_version().is_some());
                                if !modern {
                                    result.strip_result_type_for_legacy_peer();
                                }
                                self.send_down(
                                    downstream,
                                    ServerJsonRpcMessage::response(result, id),
                                );
                                return;
                            }
                        }
                    }
                    ClientRequest::ListToolsRequest(list) => {
                        self.note_client_from_meta(list.extensions.get::<RequestMetaObject>());
                        Pending::ListTools
                    }
                    ClientRequest::InitializeRequest(initialize) => {
                        self.mediator
                            .note_client(&initialize.params.client_info.name);
                        Pending::Other
                    }
                    _ => Pending::Other,
                };
                self.pending.insert(id, pending);
            }
            JsonRpcMessage::Notification(notification) => {
                if let ClientNotification::CancelledNotification(cancelled) =
                    &notification.notification
                    && let Some(id) = &cancelled.params.request_id
                    && let Some(pending) = self.pending.remove(id)
                    && let Pending::CallTool(ticket) = pending
                {
                    // A late answer to this request is now dropped by
                    // `on_server_message`, as the specification expects.
                    self.mediator.record_outcome(ticket, Outcome::Cancelled, 0);
                }
            }
            // The client answering a request the server made of it.
            JsonRpcMessage::Response(_) | JsonRpcMessage::Error(_) => {}
        }
        self.send_up(upstream, message);
    }

    fn note_client_from_meta(&mut self, meta: Option<&RequestMetaObject>) {
        if let Some(info) = meta.and_then(RequestMetaObject::client_info) {
            self.mediator.note_client(&info.name);
        }
    }

    /// Handle one message from the server.
    fn on_server_message<D>(&mut self, mut message: ServerJsonRpcMessage, downstream: &mut D)
    where
        D: Transport<RoleServer, Error = DE>,
    {
        match &mut message {
            JsonRpcMessage::Response(response) => {
                match self.pending.remove(&response.id) {
                    // An answer to nothing the client is waiting for: a
                    // cancelled request, a repeated answer, or an invented
                    // id. No client can use it, and forwarding it would let
                    // a server slip an unmediated result past the relay.
                    None => {
                        tracing::debug!(id = ?response.id, "dropping a response that answers no pending request");
                        return;
                    }
                    Some(Pending::ListTools) => {
                        if let ServerResult::ListToolsResult(list) = &mut response.result {
                            self.mediator.filter_tools(list);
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
                        let outcome = match &response.result {
                            ServerResult::CallToolResult(result)
                                if result.is_error == Some(true) =>
                            {
                                Outcome::ToolError
                            }
                            ServerResult::CallToolResult(_) => Outcome::Result,
                            ServerResult::InputRequiredResult(_) => Outcome::InputRequired,
                            _ => Outcome::Unrecognised,
                        };
                        let bytes =
                            serde_json::to_vec(&response.result).map_or(0, |json| json.len());
                        self.mediator.record_outcome(ticket, outcome, bytes);
                    }
                    Some(Pending::Other) => {}
                }
            }
            JsonRpcMessage::Error(error) => {
                // An error without an id answers a message the server could
                // not read; it is passed on as it is.
                if let Some(id) = &error.id {
                    match self.pending.remove(id) {
                        None => {
                            tracing::debug!(
                                ?id,
                                "dropping an error that answers no pending request"
                            );
                            return;
                        }
                        Some(Pending::CallTool(ticket)) => {
                            self.mediator
                                .record_outcome(ticket, Outcome::ProtocolError, 0);
                        }
                        Some(Pending::ListTools | Pending::Other) => {}
                    }
                }
            }
            // Requests the server makes of the client (sampling, elicitation,
            // roots) and notifications are not mediated yet.
            JsonRpcMessage::Request(_) | JsonRpcMessage::Notification(_) => {}
        }
        self.send_down(downstream, message);
    }

    /// The client is gone: nothing pending will be delivered.
    fn abandon_pending(&mut self, outcome: Outcome) {
        for (_, pending) in self.pending.drain() {
            if let Pending::CallTool(ticket) = pending {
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
        for (id, pending) in pending {
            if let Pending::CallTool(ticket) = pending {
                self.mediator
                    .record_outcome(ticket, Outcome::UpstreamClosed, 0);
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

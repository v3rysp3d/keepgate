//! Wrap mode: run one stdio server as a child process and relay to it.

use std::future::Future;

use rmcp::transport::{TokioChildProcess, async_rw::AsyncRwTransport, io::stdio_pipes};
use tokio::process::Command;

use crate::{ClosedBy, Mediator, Relay, RelayError};

/// Why wrap mode could not run.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WrapError {
    /// No server command was given.
    #[error("no server command given")]
    EmptyCommand,
    /// The server process could not be started.
    #[error("cannot start the server `{program}`: {source}")]
    Spawn {
        /// The program that was to be run.
        program: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The relay failed.
    #[error(transparent)]
    Relay(#[from] RelayError),
}

/// Start `command` as an MCP server and relay between it and this process's
/// own standard input and output, until either side closes or `shutdown`
/// completes.
///
/// The server's standard error is passed through to this process's, where
/// MCP clients collect server logs. Nothing but protocol messages is written
/// to standard output.
///
/// The server inherits this process's environment. That keeps wrapping
/// transparent (a client's `env` block still reaches the server), and it
/// means keepgate does not yet limit what the server can read from the
/// environment.
pub async fn run_wrapped(
    command: &[String],
    mediator: Mediator,
    shutdown: impl Future<Output = ()>,
) -> Result<ClosedBy, WrapError> {
    let (program, args) = command.split_first().ok_or(WrapError::EmptyCommand)?;
    let mut server = Command::new(program);
    server.args(args);
    let upstream = TokioChildProcess::new(server).map_err(|source| WrapError::Spawn {
        program: program.clone(),
        source,
    })?;

    let (stdin, stdout) = stdio_pipes();
    let downstream = AsyncRwTransport::new_server(stdin, stdout);

    Ok(Relay::new(downstream, upstream, mediator)
        .run_until(shutdown)
        .await?)
}

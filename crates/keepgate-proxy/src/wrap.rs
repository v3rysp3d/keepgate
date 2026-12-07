//! Wrap mode: run one stdio server as a child process and relay to it.

use std::{ffi::OsString, future::Future};

use rmcp::transport::{TokioChildProcess, async_rw::AsyncRwTransport, io::stdio_pipes};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    process::Command,
};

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
/// The server process is started with exactly `environment` and inherits
/// nothing else from this process, so a secret in the client's environment
/// reaches a server only if the caller put it in the list.
pub async fn run_wrapped(
    command: &[String],
    environment: Vec<(OsString, OsString)>,
    mediator: Mediator,
    shutdown: impl Future<Output = ()>,
) -> Result<ClosedBy, WrapError> {
    let (program, args) = command.split_first().ok_or(WrapError::EmptyCommand)?;
    let mut server = Command::new(program);
    server.args(args).env_clear().envs(environment);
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

/// Relay between a client and a server that are each on a pair of byte
/// streams (newline-delimited JSON, as on stdio), until either side closes.
///
/// This is wrap mode without the processes: tests and the evaluation
/// harness use it to put the real pipeline between in-memory pipes.
pub async fn relay_streams<CR, CW, SR, SW>(
    client: (CR, CW),
    server: (SR, SW),
    mediator: Mediator,
) -> Result<ClosedBy, RelayError>
where
    CR: AsyncRead + Send + Unpin + 'static,
    CW: AsyncWrite + Send + Unpin + 'static,
    SR: AsyncRead + Send + Unpin + 'static,
    SW: AsyncWrite + Send + Unpin + 'static,
{
    Relay::new(
        AsyncRwTransport::new_server(client.0, client.1),
        AsyncRwTransport::new_client(server.0, server.1),
        mediator,
    )
    .run()
    .await
}

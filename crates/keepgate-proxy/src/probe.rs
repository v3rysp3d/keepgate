//! Asking a server for its tools directly, as a client: what `keepgate init`
//! writes a starter policy from and `keepgate doctor --probe` checks.

use std::{ffi::OsString, time::Duration};

use rmcp::{ServiceExt, model::Tool, transport::TokioChildProcess};
use tokio::process::Command;

/// Why a server's tools could not be listed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProbeError {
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
    /// The server started but did not complete the MCP handshake.
    #[error("the server did not answer `initialize`: {0}")]
    Handshake(String),
    /// The server did not answer `tools/list`.
    #[error("the server did not answer `tools/list`: {0}")]
    List(String),
    /// Nothing came back in time.
    #[error("the server did not answer within {0} seconds")]
    Timeout(u64),
}

/// Most pages of a listing that are followed. A server cannot keep `init`
/// or `doctor` reading until the timeout by always offering one more.
const MAX_PAGES: usize = 256;

/// Start `command` as an MCP server with exactly `environment`, complete
/// the handshake, list all its tools (following pagination), and stop it.
///
/// The server's standard error goes to this process's. The server runs for
/// as long as that takes: anything it does on start, it does.
pub async fn list_server_tools(
    command: &[String],
    environment: Vec<(OsString, OsString)>,
    timeout: Duration,
) -> Result<Vec<Tool>, ProbeError> {
    let (program, args) = command.split_first().ok_or(ProbeError::EmptyCommand)?;
    let mut server = Command::new(program);
    server.args(args).env_clear().envs(environment);
    let transport = TokioChildProcess::new(server).map_err(|source| ProbeError::Spawn {
        program: program.clone(),
        source,
    })?;
    let session = async {
        let client = ()
            .serve(transport)
            .await
            .map_err(|error| ProbeError::Handshake(error.to_string()))?;
        let tools = client
            .list_all_tools_with_max_pages(MAX_PAGES)
            .await
            .map(|listed| listed.items)
            .map_err(|error| ProbeError::List(error.to_string()));
        // Closing the transport stops the server process.
        let _ = client.cancel().await;
        tools
    };
    tokio::time::timeout(timeout, session)
        .await
        .map_err(|_| ProbeError::Timeout(timeout.as_secs()))?
}

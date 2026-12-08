//! Asking a server for its tools directly, as a client: what `keepgate init`
//! writes a starter policy from and `keepgate doctor --probe` checks.

use std::{ffi::OsString, path::Path, time::Duration};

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

/// The process group a probed server was started as the leader of. When it
/// goes, everything still in the group is killed: a server started through
/// a shell or a runner (`sh -c`, `npx`, `uvx`, `docker`) is a grandchild,
/// and killing the child alone would leave it running. Only read on Unix:
/// on Windows only the process that was started is stopped.
#[cfg_attr(not(unix), allow(dead_code))]
struct Group(Option<u32>);

impl Drop for Group {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.0.and_then(|pid| i32::try_from(pid).ok()) {
            // Nothing left in the group is not an error.
            let _ = nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
    }
}

/// Start `command` as an MCP server with exactly `environment`, in `cwd`
/// when one is given, complete the handshake, list all its tools
/// (following pagination), and stop it.
///
/// The server's standard error goes to this process's. The server runs for
/// as long as that takes: anything it does on start, it does. On Unix it is
/// started in a process group of its own, and whatever is left in the group
/// when this returns (in time or not) is killed. On Windows only the
/// process that was started is stopped.
pub async fn list_server_tools(
    command: &[String],
    environment: Vec<(OsString, OsString)>,
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<Vec<Tool>, ProbeError> {
    let (program, args) = command.split_first().ok_or(ProbeError::EmptyCommand)?;
    let mut server = Command::new(program);
    server.args(args).env_clear().envs(environment);
    if let Some(cwd) = cwd {
        server.current_dir(cwd);
    }
    #[cfg(unix)]
    server.process_group(0);
    let transport = TokioChildProcess::new(server).map_err(|source| ProbeError::Spawn {
        program: program.clone(),
        source,
    })?;
    let _group = Group(transport.id());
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

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use super::*;

    fn alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    /// A server started through a shell is a grandchild of the probe. When
    /// the probe gives up, it must not be left running.
    #[tokio::test]
    async fn a_server_that_hangs_behind_a_shell_is_killed_with_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("sleep 300 & echo $! > {}; wait", pid_file.display());
        let command = ["sh".to_owned(), "-c".to_owned(), script];
        let environment = vec![("PATH".into(), std::env::var_os("PATH").unwrap())];
        let result = list_server_tools(&command, environment, None, Duration::from_secs(1)).await;
        assert!(matches!(result, Err(ProbeError::Timeout(1))), "{result:?}");
        let pid = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .to_owned();
        // The signal has been sent; give the kernel a moment to act on it.
        for _ in 0..50 {
            if !alive(&pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = std::process::Command::new("kill")
            .args(["-9", &pid])
            .status();
        panic!("the grandchild {pid} outlived the probe");
    }

    #[tokio::test]
    async fn a_server_is_started_in_the_directory_given() {
        let dir = tempfile::tempdir().unwrap();
        let command = [
            "sh".to_owned(),
            "-c".to_owned(),
            "pwd > where; exit 0".to_owned(),
        ];
        let environment = vec![("PATH".into(), std::env::var_os("PATH").unwrap())];
        let result = list_server_tools(
            &command,
            environment,
            Some(dir.path()),
            Duration::from_secs(10),
        )
        .await;
        assert!(result.is_err());
        let seen = std::fs::read_to_string(dir.path().join("where")).unwrap();
        assert_eq!(
            std::fs::canonicalize(seen.trim()).unwrap(),
            std::fs::canonicalize(dir.path()).unwrap()
        );
    }
}

//! The `keepgate` command.
//!
//! In `run` mode standard output carries protocol messages and nothing else;
//! every diagnostic goes to standard error.

mod cli;
mod clients;
mod commands;
mod doctor;
mod init;
mod model;

use clap::Parser;

/// Exit codes, as documented in the README.
mod exit {
    pub(crate) const SUCCESS: u8 = 0;
    /// Something failed: the server could not be started, a file could not
    /// be read.
    pub(crate) const FAILURE: u8 = 1;
    /// A usage error. Most come from clap, with the same code.
    pub(crate) const USAGE: u8 = 2;
    /// The policy is invalid.
    pub(crate) const POLICY: u8 = 3;
    /// The audit log did not verify.
    pub(crate) const AUDIT: u8 = 4;
}

fn main() {
    let cli = cli::Cli::parse();
    init_logging();
    let code = commands::dispatch(cli);
    // `run` reads standard input through a blocking thread when it is not a
    // pipe, and such a read cannot be cancelled; exiting here keeps a
    // finished session from waiting on it.
    std::process::exit(i32::from(code));
}

/// Log to standard error. `KEEPGATE_LOG` sets the filter (for example
/// `debug`, or `keepgate_proxy=trace`); the default shows warnings and errors.
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = std::env::var("KEEPGATE_LOG")
        .ok()
        .and_then(|value| EnvFilter::try_new(value).ok())
        .unwrap_or_else(|| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
}

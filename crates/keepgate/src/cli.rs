use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// A security gateway for the Model Context Protocol.
#[derive(Debug, Parser)]
#[command(name = "keepgate", version, about, long_about = None)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run one stdio MCP server behind the gateway.
    ///
    /// keepgate starts the server, relays every message between it and the
    /// client that started keepgate, applies the policy to tool calls and
    /// tool listings, and writes the audit log.
    Run(RunArgs),
    /// Write a starter policy for one server, from the tools it lists.
    ///
    /// keepgate starts the server, asks for its tools, and writes a policy
    /// that allows the ones whose names say they only read, asks about the
    /// rest, and pins every definition as it was seen. Read the file
    /// before using it: the tool list is the server's word about itself.
    Init(InitArgs),
    /// Check an installation: the policy, the audit log, the state
    /// directory and the server command.
    ///
    /// Exits 0 if nothing would stop `keepgate run` or make it do other
    /// than the policy says, 1 if something would, 3 if the policy is
    /// invalid. Nothing is changed, and the server is started only with
    /// --probe.
    Doctor(DoctorArgs),
    /// Check and explain policy files.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Work with the audit log.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// List and answer the calls waiting for approval on the `local`
    /// channel.
    ///
    /// With no subcommand, lists what is waiting.
    Approvals(ApprovalsArgs),
    /// Review the tool definitions keepgate has pinned, and accept the ones
    /// a server has changed.
    ///
    /// With no subcommand, lists every pinned tool.
    Pins(PinsArgs),
    /// Run the injection and secret detectors over a text and print what
    /// they find. Reads FILE, or standard input.
    ///
    /// For finding out why something was, or was not, flagged.
    Scan {
        /// The text to scan. `-` or nothing reads standard input.
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// Also report high-entropy values next to words such as
        /// `password`, as is done for arguments.
        #[arg(long)]
        generic_secrets: bool,
    },
}

#[derive(Debug, Args)]
pub(crate) struct ApprovalsArgs {
    /// Policy file, to find the state directory from its `[state]` section.
    #[arg(
        long,
        short,
        env = "KEEPGATE_CONFIG",
        value_name = "FILE",
        global = true
    )]
    pub(crate) config: Option<PathBuf>,
    /// The state directory, overriding the policy file.
    #[arg(long, env = "KEEPGATE_STATE_DIR", value_name = "DIR", global = true)]
    pub(crate) state_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Option<ApprovalsCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ApprovalsCommand {
    /// Show the calls waiting for an answer.
    List,
    /// Let a waiting call through.
    Allow {
        /// The approval's id, or enough of its start to be unique.
        #[arg(value_name = "ID")]
        id: String,
        /// Also allow the same call again for the time the policy offers
        /// (`[approvals] remember`).
        #[arg(long)]
        remember: bool,
    },
    /// Refuse a waiting call.
    Deny {
        /// The approval's id, or enough of its start to be unique.
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// The name policy rules will know this server by. Give the same name
    /// to `keepgate run --server`.
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub(crate) server: String,

    /// Where to write the policy.
    #[arg(long, short, default_value = "keepgate.toml", value_name = "FILE")]
    pub(crate) output: PathBuf,

    /// Replace the file if it exists.
    #[arg(long)]
    pub(crate) force: bool,

    /// Print the policy and write nothing: no file, no pins.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Where keepgate keeps files of its own. Written into the policy when
    /// given.
    #[arg(long, env = "KEEPGATE_STATE_DIR", value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,

    /// Pass this environment variable to the server, in addition to PATH,
    /// HOME and a few others. Repeatable.
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub(crate) inherit_env: Vec<String>,

    /// How long to wait for the server to start and answer, in seconds.
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub(crate) timeout: u64,

    /// The server command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorArgs {
    /// Policy file.
    #[arg(long, short, env = "KEEPGATE_CONFIG", value_name = "FILE")]
    pub(crate) config: Option<PathBuf>,

    /// The server name given to `keepgate run --server`.
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub(crate) server: String,

    /// The audit log, overriding `[audit] path` in the policy file.
    #[arg(long, value_name = "FILE")]
    pub(crate) audit_log: Option<PathBuf>,

    /// The state directory, overriding `[state] dir` in the policy file.
    #[arg(long, env = "KEEPGATE_STATE_DIR", value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,

    /// Environment variables passed with `keepgate run --inherit-env`.
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub(crate) inherit_env: Vec<String>,

    /// Start the server, ask for its tools and compare them with the pins.
    /// Whatever the server does on start, it does.
    #[arg(long)]
    pub(crate) probe: bool,

    /// With --probe: how long to wait for the server, in seconds.
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    pub(crate) timeout: u64,

    /// The server command and its arguments, after `--`.
    #[arg(last = true, value_name = "COMMAND")]
    pub(crate) command: Vec<String>,
}

#[derive(Debug, Args)]
pub(crate) struct PinsArgs {
    /// Policy file, to find the state directory from its `[state]` section
    /// and the audit log an approval is recorded in.
    #[arg(
        long,
        short,
        env = "KEEPGATE_CONFIG",
        value_name = "FILE",
        global = true
    )]
    pub(crate) config: Option<PathBuf>,
    /// The state directory, overriding the policy file.
    #[arg(long, env = "KEEPGATE_STATE_DIR", value_name = "DIR", global = true)]
    pub(crate) state_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Option<PinsCommand>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PinsCommand {
    /// Show every pinned tool and whether its definition is the approved
    /// one.
    List {
        /// Only this server (`SERVER`) or tool (`SERVER/TOOL`).
        #[arg(value_name = "SERVER[/TOOL]")]
        target: Option<String>,
    },
    /// Show what differs between the approved definition and the one the
    /// server now offers, for each tool waiting for approval.
    Diff {
        /// Only this server (`SERVER`) or tool (`SERVER/TOOL`).
        #[arg(value_name = "SERVER[/TOOL]")]
        target: Option<String>,
    },
    /// Accept the definition a server now offers as the approved one.
    Approve {
        /// The tool (`SERVER/TOOL`), or every waiting tool of a server
        /// (`SERVER`).
        #[arg(value_name = "SERVER[/TOOL]")]
        target: String,
        /// Accept only the definition whose digest starts with this, as
        /// `pins diff` printed it. Without it, whatever is waiting now is
        /// accepted, which may not be what you read.
        #[arg(long, value_name = "HEX")]
        hash: Option<String>,
    },
    /// Forget the pins of a server or of one tool. The next time the server
    /// is seen its tools are treated as on first sight.
    Forget {
        /// The server (`SERVER`) or tool (`SERVER/TOOL`).
        #[arg(value_name = "SERVER[/TOOL]")]
        target: String,
    },
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Policy file. Without one, everything is forwarded.
    #[arg(long, short, env = "KEEPGATE_CONFIG", value_name = "FILE")]
    pub(crate) config: Option<PathBuf>,

    /// The name policy rules know this server by (`match = { server = "…" }`).
    #[arg(long, default_value = "default", value_name = "NAME")]
    pub(crate) server: String,

    /// Write the audit log here, overriding `[audit] path` in the policy file.
    #[arg(long, value_name = "FILE")]
    pub(crate) audit_log: Option<PathBuf>,

    /// Pass this environment variable to the server, in addition to the
    /// allowlist (`inherit_env` in the policy file, or PATH, HOME and a few
    /// others by default). A `*` matches any run of characters. Repeatable.
    #[arg(long, value_name = "NAME", value_delimiter = ',')]
    pub(crate) inherit_env: Vec<String>,

    /// Where keepgate keeps files of its own (tool pins, pending approvals), overriding
    /// `[state] dir` in the policy file.
    #[arg(long, env = "KEEPGATE_STATE_DIR", value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,

    /// Decide and record everything, and enforce nothing: every call is
    /// forwarded and every result passed on unchanged, and the audit log
    /// says what the policy would have done. For building a policy from
    /// real traffic. It protects nothing while it is on.
    #[arg(long)]
    pub(crate) observe: bool,

    /// The server command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCommand {
    /// Parse and compile a policy file, and report whether it is valid.
    Check {
        /// Policy file.
        #[arg(long, short, env = "KEEPGATE_CONFIG", value_name = "FILE")]
        config: PathBuf,
    },
    /// Show what the policy decides for one call, and which rules matched.
    Explain {
        /// Policy file.
        #[arg(long, short, env = "KEEPGATE_CONFIG", value_name = "FILE")]
        config: PathBuf,
        /// The call, as JSON: {"server": "…", "tool": "…", "arguments": {…}}.
        #[arg(long, value_name = "JSON")]
        call: String,
    },
    /// Run test files against a policy: each `[[case]]` states the decision
    /// a call must get. Exits 3 if any case fails.
    ///
    /// Without FILE arguments, runs every `*.test.toml` in `tests/` beside
    /// the policy file.
    Test {
        /// Policy file.
        #[arg(long, short, env = "KEEPGATE_CONFIG", value_name = "FILE")]
        config: PathBuf,
        /// Test files.
        #[arg(value_name = "FILE")]
        files: Vec<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// Recompute the hash chain of an audit log and report its head.
    Verify {
        /// The audit log file.
        #[arg(value_name = "FILE")]
        path: PathBuf,
        /// Require every checkpoint to be signed by this public key (hex).
        #[arg(long, value_name = "HEX", conflicts_with = "key_file")]
        public_key: Option<String>,
        /// Like --public-key, reading the public half from a signing key file.
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,
    },
}

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context as _;
use keepgate_audit::{AuditLog, Checkpoints, Signer, TrustedKey};
use keepgate_core::{Decision, ToolCall};
use keepgate_policy::{
    ApprovalChannel, AuditSettings, Config, EnvAllowlist, PinChange, PinMode, Policy, PolicyError,
};
use keepgate_proxy::{
    LocalAnswer, LocalApprovals, LocalError, Mediator, PinError, PinStore, describe_change,
    printable,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    cli::{
        ApprovalsArgs, ApprovalsCommand, AuditCommand, Cli, Command, InitArgs, PinsArgs,
        PinsCommand, PolicyCommand, RunArgs,
    },
    exit,
};

pub(crate) fn dispatch(cli: Cli) -> u8 {
    let result = match cli.command {
        Command::Run(args) => run(args),
        Command::Init(args) => init(args),
        Command::Doctor(args) => crate::doctor::doctor(args),
        Command::Policy(PolicyCommand::Check { config }) => policy_check(&config),
        Command::Policy(PolicyCommand::Explain { config, call }) => policy_explain(&config, &call),
        Command::Policy(PolicyCommand::Test { config, files }) => policy_test(&config, &files),
        Command::Audit(AuditCommand::Verify {
            path,
            public_key,
            key_file,
        }) => audit_verify(&path, public_key.as_deref(), key_file.as_deref()),
        Command::Approvals(args) => approvals(args),
        Command::Pins(args) => pins(args),
        Command::Scan {
            file,
            generic_secrets,
        } => scan(file.as_deref(), generic_secrets),
        Command::Model(command) => crate::model::model(command),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("keepgate: {error:#}");
            exit::FAILURE
        }
    }
}

/// Report an invalid policy and give the exit code for it.
fn policy_failure(path: &Path, error: &PolicyError) -> u8 {
    eprintln!("keepgate: {}: {error}", path.display());
    exit::POLICY
}

fn run(args: RunArgs) -> anyhow::Result<u8> {
    // Fail closed: everything that can be wrong with the configuration is
    // found before the server is started.
    let (policy, audit_settings, configured_env, configured_state) = match &args.config {
        Some(path) => match Config::load(path) {
            Ok(config) => {
                let env = config
                    .upstream(&args.server)
                    .and_then(|upstream| upstream.inherit_env.clone());
                (config.policy, config.audit, env, config.state.dir)
            }
            Err(error) => {
                eprintln!("keepgate: not starting the server: the policy is invalid");
                return Ok(policy_failure(path, &error));
            }
        },
        None => {
            eprintln!("keepgate: no policy file given (--config); forwarding everything");
            (Policy::allow_all(), AuditSettings::default(), None, None)
        }
    };
    let allowlist = configured_env
        .unwrap_or_default()
        .with(args.inherit_env)
        .map_err(|message| anyhow::anyhow!("--inherit-env: {message}"))
        .context("not starting the server")?;
    let environment = allowlist.select(std::env::vars_os());
    report_environment(&allowlist, &environment.withheld);
    let audit = match args.audit_log.or_else(|| audit_settings.path.clone()) {
        Some(path) => {
            let path = expand_home(&path);
            let (records, seconds) = audit_settings
                .checkpoint_schedule()
                .map_err(anyhow::Error::msg)?;
            let signer = if audit_settings.sign {
                let key = audit_settings
                    .key
                    .as_deref()
                    .map_or_else(|| path.with_file_name("audit.key"), expand_home);
                let signer = Signer::load_or_create(&key).context("not starting the server")?;
                eprintln!(
                    "keepgate: audit checkpoints are signed; public key {} (check logs with \
                     `keepgate audit verify --public-key`)",
                    signer.public_key()
                );
                Some(signer)
            } else {
                None
            };
            let log = AuditLog::open(&path)
                .context("not starting the server")?
                .with_checkpoints(
                    Checkpoints {
                        every_records: records,
                        every: Duration::from_secs(seconds),
                    },
                    signer,
                );
            Some(log)
        }
        None => {
            eprintln!("keepgate: no audit log configured; decisions are enforced but not recorded");
            None
        }
    };
    let has_audit = audit.is_some();
    // A policy that asks for the classifier stage is not served by the
    // rules alone: the stage is there, or the server is not started.
    let classifier = match crate::model::for_policy(&policy) {
        Ok(classifier) => classifier,
        Err(error) => {
            eprintln!("keepgate: not starting the server: {error}");
            return Ok(exit::FAILURE);
        }
    };
    let known_secrets = known_secrets(&policy);
    let state = state_dir(args.state_dir, configured_state);
    // Tool pins must outlive the session to be worth anything, so a state
    // directory that cannot hold them stops the start.
    let pin_store = if policy.pins().mode == PinMode::Off {
        None
    } else {
        let opened = PinStore::open(&state).and_then(|mut store| {
            store.check_writable()?;
            Ok(store)
        });
        match opened {
            Ok(store) => Some(store),
            Err(error) => {
                eprintln!(
                    "keepgate: not starting the server: tool pins cannot be kept ({error}). \
                     Point --state-dir or `[state] dir` at a directory keepgate can write, or \
                     set `[pins] mode = \"off\"`"
                );
                return Ok(exit::FAILURE);
            }
        }
    };
    let local = policy
        .approvals()
        .channels
        .contains(&ApprovalChannel::Local)
        .then(|| LocalApprovals::new(&state));
    let mut mediator = Mediator::new(args.server, policy, audit).with_known_secrets(known_secrets);
    if let Some(store) = pin_store {
        mediator = mediator.with_pin_store(store);
    }
    if let Some(classifier) = classifier {
        eprintln!(
            "keepgate: the classifier stage is on (model {}); the relay waits while it reads",
            classifier.model()
        );
        mediator = mediator.with_classifier(classifier);
    }
    if args.observe {
        eprintln!(
            "keepgate: OBSERVE MODE (--observe): the policy is evaluated and recorded and \
             NOTHING is enforced. Every call is forwarded and every result is passed on as the \
             server sent it.{}",
            if has_audit {
                " Records are marked \"observe\": true."
            } else {
                " There is no audit log, so nothing is recorded either: give one with \
                 --audit-log or `[audit] path`."
            }
        );
        mediator = mediator.observing();
    }
    if let Some(local) = local {
        eprintln!(
            "keepgate: calls that need approval and cannot be asked about through the client \
             wait in {}; answer them with `keepgate approvals`",
            local.dir().display()
        );
        mediator = mediator.with_local_approvals(local);
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    runtime.block_on(keepgate_proxy::run_wrapped(
        &args.command,
        environment.passed,
        mediator,
        shutdown_signal(),
    ))?;
    Ok(exit::SUCCESS)
}

/// The state directory: the command line, then the policy file, then
/// `~/.local/state/keepgate`.
pub(crate) fn state_dir(flag: Option<PathBuf>, configured: Option<PathBuf>) -> PathBuf {
    let dir = flag
        .or(configured)
        .unwrap_or_else(|| PathBuf::from("~/.local/state/keepgate"));
    expand_home(&dir)
}

/// The values of the environment variables the policy names in
/// `[scan.secrets] known_env`, read from keepgate's own environment. They
/// are held in memory only. Names, never values, are reported.
fn known_secrets(policy: &Policy) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut unusable = Vec::new();
    for name in &policy.scan().secrets.known_env {
        match std::env::var(name) {
            Ok(value) if value.len() >= 8 => found.push((name.clone(), value)),
            _ => unusable.push(name.as_str()),
        }
    }
    if !unusable.is_empty() {
        eprintln!(
            "keepgate: `known_env` names variables that are unset, not text, or shorter than 8 \
             characters, so their values are not looked for: {}",
            unusable.join(", ")
        );
    }
    found
}

/// Say on standard error which variables the server is not getting. Names
/// only; a long list is cut short, since a shell's environment is mostly
/// noise.
pub(crate) fn report_environment(allowlist: &EnvAllowlist, withheld: &[String]) {
    const SHOWN: usize = 8;
    if withheld.is_empty() {
        return;
    }
    let mut names = withheld
        .iter()
        .take(SHOWN)
        .map(|name| name.escape_debug().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if withheld.len() > SHOWN {
        let _ = write!(names, " and {} more", withheld.len() - SHOWN);
    }
    eprintln!(
        "keepgate: the server's environment is limited to {}; withheld: {names}. \
         Pass one with --inherit-env NAME",
        allowlist.patterns().join(", "),
    );
}

/// Completes when the process is asked to stop.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut interrupt), Ok(mut terminate)) = (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
        ) else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Replace a leading `~/` with the user's home directory.
pub(crate) fn expand_home(path: &Path) -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (path.strip_prefix("~"), home) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_owned(),
    }
}

fn approvals(args: ApprovalsArgs) -> anyhow::Result<u8> {
    let configured = match &args.config {
        Some(path) => match Config::load(path) {
            Ok(config) => config.state.dir,
            Err(error) => return Ok(policy_failure(path, &error)),
        },
        None => None,
    };
    let store = LocalApprovals::new(&state_dir(args.state_dir, configured));
    let answered =
        |result: Result<keepgate_proxy::PendingApproval, LocalError>, verb: &str| match result {
            Ok(pending) => {
                println!(
                    "{verb} {}.{} ({})",
                    pending.server,
                    pending.tool,
                    &pending.id[..8]
                );
                Ok(exit::SUCCESS)
            }
            Err(
                error @ (LocalError::NotFound(_)
                | LocalError::Ambiguous(_)
                | LocalError::RememberNotOffered),
            ) => {
                eprintln!("keepgate: {error}");
                Ok(exit::FAILURE)
            }
            Err(error) => Err(anyhow::Error::new(error)),
        };
    match args.command.unwrap_or(ApprovalsCommand::List) {
        ApprovalsCommand::List => {
            let pending = store.pending()?;
            if pending.is_empty() {
                println!(
                    "nothing is waiting for approval in {}",
                    store.dir().display()
                );
                return Ok(exit::SUCCESS);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            for approval in &pending {
                println!(
                    "{}  {}.{}  ({}s left)",
                    &approval.id[..8],
                    approval.server,
                    approval.tool,
                    approval.expires.saturating_sub(now)
                );
                for line in approval.summary.lines() {
                    println!("    {line}");
                }
                let longer = approval
                    .remember_secs
                    .map(|secs| format!(" | allow {} --remember ({}s)", &approval.id[..8], secs))
                    .unwrap_or_default();
                println!(
                    "    answer: keepgate approvals allow {0}{longer} | deny {0}",
                    &approval.id[..8]
                );
            }
            Ok(exit::SUCCESS)
        }
        ApprovalsCommand::Allow { id, remember } => {
            let answer = if remember {
                LocalAnswer::AllowFor
            } else {
                LocalAnswer::AllowOnce
            };
            answered(store.answer(&id, answer), "allowed")
        }
        ApprovalsCommand::Deny { id } => answered(store.answer(&id, LocalAnswer::Deny), "denied"),
    }
}

fn init(args: InitArgs) -> anyhow::Result<u8> {
    use crate::init::{is_plain_name, starter_policy};

    if args.client.is_some() || args.client_config.is_some() {
        return crate::clients::init(&args);
    }
    if args.write
        || args.undo
        || args.probe
        || args.no_probe
        || args.show_args
        || !args.only.is_empty()
    {
        eprintln!(
            "keepgate: --write, --undo, --only, --probe, --no-probe and --show-args go with \
             --client or --client-config"
        );
        return Ok(exit::USAGE);
    }

    // Everything that can be refused is refused before the server runs.
    if !args.dry_run && !args.force && args.output.exists() {
        eprintln!(
            "keepgate: {} exists and was left alone. Use --force to replace it, --output to \
             write elsewhere, or --dry-run to see the policy",
            args.output.display()
        );
        return Ok(exit::FAILURE);
    }
    if !is_plain_name(&args.server) {
        eprintln!(
            "keepgate: --server {:?} cannot be used in a policy: use letters, digits, `_`, `-` \
             and `.`",
            args.server
        );
        return Ok(exit::FAILURE);
    }
    let allowlist = EnvAllowlist::default()
        .with(args.inherit_env.clone())
        .map_err(|message| anyhow::anyhow!("--inherit-env: {message}"))?;
    let environment = allowlist.select(std::env::vars_os());
    report_environment(&allowlist, &environment.withheld);
    eprintln!("keepgate: starting the server to ask for its tools");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    let tools = runtime
        .block_on(keepgate_proxy::list_server_tools(
            &args.command,
            environment.passed,
            None,
            Duration::from_secs(args.timeout),
        ))
        .context("no policy was written")?;
    let definitions: Vec<Value> = tools.iter().map(keepgate_proxy::definition).collect();

    let state_is_default = args.state_dir.is_none();
    // The policy will be read from wherever the client starts keepgate, so
    // the paths in it must not depend on where `init` was run.
    let state = state_dir(args.state_dir, None);
    let state = std::path::absolute(&state).unwrap_or(state);
    let starter = starter_policy(&args.server, &definitions, &state, state_is_default)
        .map_err(anyhow::Error::msg)?;
    // What is written must be a policy `run` accepts.
    let config = Config::from_toml(&starter.text).context(
        "keepgate wrote a policy it cannot read back; this is a bug, nothing was written",
    )?;

    let (allowed, asked): (Vec<_>, Vec<_>) = starter
        .tools
        .iter()
        .partition(|tool| tool.why_not.is_none());
    let names = |tools: &[&crate::init::Sorted]| {
        if tools.is_empty() {
            "none".to_owned()
        } else {
            tools
                .iter()
                .map(|tool| printable(&tool.name, 64))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    // In a dry run standard output is the policy and nothing else.
    let say = |line: String| {
        if args.dry_run {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };
    if args.dry_run {
        print!("{}", starter.text);
        say(format!(
            "No file was written (--dry-run). The policy above is for {} tool(s) of `{}`.",
            definitions.len(),
            args.server
        ));
    } else {
        if let Some(parent) = args.output.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        std::fs::write(&args.output, &starter.text)
            .with_context(|| format!("cannot write {}", args.output.display()))?;
        say(format!(
            "wrote {} for the server `{}` ({} tools)",
            args.output.display(),
            args.server,
            definitions.len()
        ));
    }
    say(format!(
        "  allowed without asking ({}): {}",
        allowed.len(),
        names(&allowed)
    ));
    say(format!(
        "  a person is asked first ({}): {}",
        asked.len(),
        names(&asked)
    ));
    if args.dry_run {
        return Ok(exit::SUCCESS);
    }

    // The catalog as it was just shown is the one that is pinned.
    let mut store = PinStore::open(&state)?;
    let pins = keepgate_proxy::pin_catalog(&mut store, &args.server, &config.policy, &tools);
    if let Some(error) = &pins.error {
        eprintln!(
            "keepgate: the tool definitions could not be pinned ({error}); `keepgate run` will \
             not start until the state directory can be written"
        );
        return Ok(exit::FAILURE);
    }
    say(format!(
        "  pinned {} tool definition(s) in {}{}",
        pins.pinned + pins.unchanged,
        state.join(keepgate_proxy::PINS_FILE).display(),
        if pins.unchanged > 0 {
            format!(" ({} were pinned already)", pins.unchanged)
        } else {
            String::new()
        }
    ));
    if !pins.withheld.is_empty() {
        say(format!(
            "  NOT pinned, because the definition reads as instructions to the model: {}. \
             These tools will be hidden",
            pins.withheld.join(", ")
        ));
    }
    if !pins.unapproved.is_empty() {
        say(format!(
            "  {} tool(s) differ from definitions pinned earlier and are waiting for approval: \
             {}. See `keepgate pins diff {}`",
            pins.unapproved.len(),
            pins.unapproved.join(", "),
            args.server
        ));
    }

    let config_path = std::path::absolute(&args.output).unwrap_or_else(|_| args.output.clone());
    let mut run_args = vec![
        "run".to_owned(),
        "--config".to_owned(),
        config_path.display().to_string(),
        "--server".to_owned(),
        args.server.clone(),
    ];
    for name in &args.inherit_env {
        run_args.push("--inherit-env".to_owned());
        run_args.push(name.clone());
    }
    run_args.push("--".to_owned());
    run_args.extend(args.command.iter().cloned());
    println!(
        "\nRead the policy, then put keepgate in front of the server in your client's MCP \
         configuration:\n\n  \"command\": \"keepgate\",\n  \"args\": {}\n\nCheck the setup with \
         `keepgate doctor --config {} --server {} -- …`.",
        serde_json::to_string(&run_args).unwrap_or_default(),
        args.output.display(),
        args.server
    );
    Ok(exit::SUCCESS)
}

/// Split `SERVER` or `SERVER/TOOL`.
fn pin_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('/') {
        Some((server, tool)) => (server, Some(tool)),
        None => (target, None),
    }
}

/// The first twelve hex digits of a `sha256:` digest: enough to tell two
/// definitions apart. (`pins approve --hash` takes more: see the whole digest.)
fn short_hash(digest: &str) -> &str {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    hex.get(..12).unwrap_or(hex)
}

/// Longest server or tool name printed whole.
const SHOWN_NAME: usize = 128;

fn pins(args: PinsArgs) -> anyhow::Result<u8> {
    let (configured, audit_path) = match &args.config {
        Some(path) => match Config::load(path) {
            Ok(config) => (config.state.dir, config.audit.path),
            Err(error) => return Ok(policy_failure(path, &error)),
        },
        None => (None, None),
    };
    let dir = state_dir(args.state_dir, configured);
    let mut store = PinStore::open(&dir)?;
    let selected = |target: &Option<String>, server: &str, tool: &str| match target.as_deref() {
        None => true,
        Some(target) => {
            let (wanted_server, wanted_tool) = pin_target(target);
            wanted_server == server && wanted_tool.is_none_or(|wanted| wanted == tool)
        }
    };
    let name = |server: &str, tool: &str| {
        format!(
            "{}/{}",
            printable(server, SHOWN_NAME),
            printable(tool, SHOWN_NAME)
        )
    };
    match args.command.unwrap_or(PinsCommand::List { target: None }) {
        PinsCommand::List { target } => {
            let (mut pinned, mut waiting) = (0usize, 0usize);
            for (server, tool, entry) in store.entries() {
                if !selected(&target, server, tool) {
                    continue;
                }
                if entry.is_approved() {
                    pinned += 1;
                } else {
                    waiting += 1;
                }
                let approved = entry
                    .pinned
                    .as_ref()
                    .map_or("-", |recorded| short_hash(&recorded.hash));
                let offered = entry
                    .pending
                    .as_ref()
                    .map(|recorded| format!("  offered {}", short_hash(&recorded.hash)))
                    .unwrap_or_default();
                println!(
                    "{:<8} {}  approved {approved}{offered}",
                    entry.status(),
                    name(server, tool)
                );
            }
            println!(
                "{pinned} pinned, {waiting} waiting for approval, in {}",
                dir.join(keepgate_proxy::PINS_FILE).display()
            );
            if waiting > 0 {
                println!("See what changed with `keepgate pins diff`.");
            }
            Ok(exit::SUCCESS)
        }
        PinsCommand::Diff { target } => {
            let mut shown = 0usize;
            for (server, tool, entry) in store.entries() {
                let Some(pending) = entry
                    .pending
                    .as_ref()
                    .filter(|_| selected(&target, server, tool))
                else {
                    continue;
                };
                shown += 1;
                let target = name(server, tool);
                match &entry.pinned {
                    Some(pinned) => println!(
                        "{target}: CHANGED (approved {}, offered {})",
                        short_hash(&pinned.hash),
                        short_hash(&pending.hash)
                    ),
                    None => println!(
                        "{target}: NEW, never approved (offered {})",
                        short_hash(&pending.hash)
                    ),
                }
                print!("{}", describe_change(entry));
                println!(
                    "  accept: keepgate pins approve {target} --hash {}",
                    pending
                        .hash
                        .strip_prefix("sha256:")
                        .unwrap_or(&pending.hash)
                );
            }
            if shown == 0 {
                println!("nothing is waiting for approval in {}", dir.display());
            }
            Ok(exit::SUCCESS)
        }
        PinsCommand::Approve { target, hash } => {
            let (server, tool) = pin_target(&target);
            let approved = match store.approve(server, tool, hash.as_deref()) {
                Ok(approved) => approved,
                Err(
                    error @ (PinError::NothingPending(_)
                    | PinError::HashMismatch { .. }
                    | PinError::HashTooShort { .. }),
                ) => {
                    eprintln!("keepgate: {error}");
                    return Ok(exit::FAILURE);
                }
                Err(error) => return Err(error.into()),
            };
            // The approval is part of the record, when there is a log to
            // put it in.
            let mut log = match audit_path {
                Some(path) => Some(
                    AuditLog::open(expand_home(&path))
                        .context("the pins were approved, but the audit log could not be opened")?,
                ),
                None => None,
            };
            for one in &approved {
                let was = one
                    .previous
                    .as_deref()
                    .map(|previous| format!(" (was {})", short_hash(previous)))
                    .unwrap_or_default();
                println!(
                    "approved {} {}{was}",
                    name(&one.server, &one.tool),
                    short_hash(&one.hash)
                );
                if let Some(log) = log.as_mut() {
                    log.append(&keepgate_audit::Event::Pin {
                        server: one.server.clone(),
                        tool: printable(&one.tool, SHOWN_NAME),
                        event: "approved".to_owned(),
                        definition: one.hash.clone(),
                        pinned: one.previous.clone(),
                        action: "approve".to_owned(),
                        policy: None,
                    })
                    .context("the pins were approved, but the audit log could not be written")?;
                }
            }
            if log.is_none() {
                println!(
                    "(not recorded in an audit log: pass --config to name the policy whose log \
                     should hold it)"
                );
            }
            Ok(exit::SUCCESS)
        }
        PinsCommand::Forget { target } => {
            let (server, tool) = pin_target(&target);
            let removed = store.forget(server, tool)?;
            println!(
                "forgot {removed} pin(s) under {}",
                printable(&target, SHOWN_NAME)
            );
            Ok(exit::SUCCESS)
        }
    }
}

fn scan(file: Option<&Path>, generic_secrets: bool) -> anyhow::Result<u8> {
    use std::io::Read as _;

    use keepgate_detect::{injection, secrets::SecretScanner};

    let text = match file.filter(|path| *path != Path::new("-")) {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?,
        None => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .context("cannot read standard input")?;
            text
        }
    };
    let scan = injection::scan_text(&text, &[]);
    let score = injection::score(&scan.findings);
    println!("injection score: {score:.2}");
    for finding in &scan.findings {
        let matched = scan
            .normalized
            .text
            .get(finding.span.clone())
            .unwrap_or_default();
        let shown: String = matched
            .chars()
            .take(80)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let hidden = finding
            .hidden
            .map(|origin| format!(" [hidden: {origin:?}]"))
            .unwrap_or_default();
        println!(
            "  {:<22} {:<28} {:.2}{hidden}  {shown}",
            finding.family.as_str(),
            finding.rule,
            finding.weight
        );
    }
    let signals = scan.normalized.signals;
    if signals != Default::default() {
        println!(
            "removed while normalising: {} zero-width, {} bidi, {} tag-block, {} ANSI; \
             words mixing Latin with lookalike letters: {}",
            signals.zero_width, signals.bidi, signals.tag, signals.ansi, signals.mixed_script
        );
    }
    let secrets = SecretScanner::default().find(&text, generic_secrets);
    println!("secrets: {}", secrets.len());
    for secret in &secrets {
        // The kind and the place; never the value.
        println!(
            "  {:<22} bytes {}..{}",
            secret.kind, secret.span.start, secret.span.end
        );
    }
    Ok(exit::SUCCESS)
}

fn policy_check(path: &Path) -> anyhow::Result<u8> {
    match Config::load(path) {
        Ok(config) => {
            let policy = &config.policy;
            let defaults = policy.defaults();
            println!("{}: ok", path.display());
            println!("  rules:    {}", policy.rule_count());
            println!(
                "  default:  {} (when no human can be asked: {})",
                defaults.decision,
                match defaults.on_ask_unavailable {
                    keepgate_policy::AskFallback::Deny => "deny",
                    keepgate_policy::AskFallback::Allow => "allow",
                }
            );
            let scan = policy.scan();
            println!(
                "  scan:     injection in results: {}, in tool definitions: {}; secrets in \
                 arguments: {}, in results: {}",
                format!("{:?}", scan.injection.results).to_lowercase(),
                format!("{:?}", scan.injection.tool_definitions).to_lowercase(),
                format!("{:?}", scan.secrets.arguments).to_lowercase(),
                format!("{:?}", scan.secrets.results).to_lowercase()
            );
            let channels: Vec<String> = policy
                .approvals()
                .channels
                .iter()
                .map(|channel| format!("{channel:?}").to_lowercase())
                .collect();
            println!(
                "  approval: {} (answer within {}s)",
                channels.join(", then "),
                defaults.approval_ttl.as_secs()
            );
            let pins = policy.pins();
            println!(
                "  pins:     {}",
                match (pins.mode, pins.on_change) {
                    (PinMode::Off, _) => "off (tool definitions are not compared)".to_owned(),
                    (PinMode::Warn, _) =>
                        "warn (a changed definition is recorded, not withheld)".to_owned(),
                    (PinMode::Enforce, change) => format!(
                        "enforce: a changed or new tool {}; {}",
                        match change {
                            PinChange::Block => "is hidden and refused until approved",
                            PinChange::Ask => "needs approval for every call",
                        },
                        match pins.on_first_seen {
                            keepgate_policy::FirstSeen::Trust =>
                                "a server's tools are pinned the first time it is seen",
                            keepgate_policy::FirstSeen::Ask => "nothing is trusted on first sight",
                        }
                    ),
                }
            );
            if policy.limits().is_empty() {
                println!("  limits:   none");
            }
            for limit in policy.limits() {
                println!("  limit {}: {}", limit.id, limit.describe());
            }
            for rule in policy.flow_rules() {
                let within = rule
                    .within
                    .map_or("the session".to_owned(), |d| format!("{}s", d.as_secs()));
                println!(
                    "  flow {}: {} then {} within {within}: {}",
                    rule.id, rule.after, rule.then, rule.decision
                );
            }
            println!("  policy:   {}", policy.hash());
            for upstream in &config.upstreams {
                let env = match &upstream.inherit_env {
                    Some(allowlist) if allowlist.patterns().is_empty() => "nothing".to_owned(),
                    Some(allowlist) => allowlist.patterns().join(", "),
                    None => format!(
                        "{} (the default)",
                        keepgate_policy::DEFAULT_INHERITED.join(", ")
                    ),
                };
                println!("  server {}: environment limited to {env}", upstream.name);
            }
            Ok(exit::SUCCESS)
        }
        Err(error) => Ok(policy_failure(path, &error)),
    }
}

fn policy_test(config_path: &Path, files: &[PathBuf]) -> anyhow::Result<u8> {
    let config = match Config::load(config_path) {
        Ok(config) => config,
        Err(error) => return Ok(policy_failure(config_path, &error)),
    };
    let files = if files.is_empty() {
        let dir = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("tests");
        let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
            .with_context(|| format!("no test files given, and cannot read {}", dir.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".test.toml"))
            })
            .collect();
        found.sort();
        if found.is_empty() {
            anyhow::bail!("no *.test.toml files in {}", dir.display());
        }
        found
    } else {
        files.to_vec()
    };

    let (mut passed, mut failed) = (0usize, 0usize);
    for file in &files {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        let tests = match keepgate_policy::TestFile::from_toml(&text) {
            Ok(tests) => tests,
            Err(error) => {
                eprintln!("keepgate: {}: {error}", file.display());
                return Ok(exit::POLICY);
            }
        };
        if tests.is_empty() {
            eprintln!("keepgate: {}: no [[case]] tables", file.display());
            return Ok(exit::POLICY);
        }
        for result in tests.run(&config.policy) {
            if result.passed() {
                passed += 1;
                println!("ok    {}", result.name);
            } else {
                failed += 1;
                println!("FAIL  {}", result.name);
                for failure in &result.failures {
                    println!("        {failure}");
                }
            }
        }
    }
    println!("{passed} passed, {failed} failed");
    Ok(if failed == 0 {
        exit::SUCCESS
    } else {
        exit::POLICY
    })
}

/// The `--call` argument of `policy explain`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CallSpec {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: serde_json::Map<String, Value>,
}

fn policy_explain(path: &Path, call: &str) -> anyhow::Result<u8> {
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => return Ok(policy_failure(path, &error)),
    };
    let call: CallSpec = serde_json::from_str(call)
        .context(r#"--call must be JSON like {"server": "fs", "tool": "read_file", "arguments": {"path": "/tmp/x"}}"#)?;
    print!("{}", explain(&config.policy, &call));
    Ok(exit::SUCCESS)
}

fn explain(policy: &Policy, call: &CallSpec) -> String {
    let arguments = Value::Object(call.arguments.clone());
    let verdict = policy.evaluate(&ToolCall {
        server: &call.server,
        tool: &call.tool,
        arguments: &arguments,
    });

    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(out, "decision: {}", verdict.decision);
    if verdict.is_default() {
        let _ = writeln!(out, "  no rule matched; the default applies");
    }
    let width = verdict
        .matched
        .iter()
        .map(|rule| rule.id.len())
        .max()
        .unwrap_or(0);
    let beaten: Vec<&str> = [Decision::Ask, Decision::Allow]
        .into_iter()
        .filter(|other| {
            *other < verdict.decision && verdict.matched.iter().any(|rule| rule.decision == *other)
        })
        .map(Decision::as_str)
        .collect();
    for rule in &verdict.matched {
        let _ = write!(out, "  matched  {:width$}  {:5}", rule.id, rule.decision);
        if rule.decision == verdict.decision {
            let _ = write!(out, "  <- wins");
            if !beaten.is_empty() {
                let _ = write!(out, " ({} > {})", verdict.decision, beaten.join(" > "));
            }
        }
        let _ = writeln!(out);
        // A pointer with `*` in it: say which elements it matched at.
        for (pointer, places) in &rule.matched_at {
            const SHOWN: usize = 6;
            let mut listed = places
                .iter()
                .take(SHOWN)
                .map(|place| printable(place, 120))
                .collect::<Vec<_>>()
                .join(", ");
            if places.len() > SHOWN {
                let _ = write!(listed, " and {} more", places.len() - SHOWN);
            }
            let _ = writeln!(out, "             {pointer} matched at {listed}");
        }
    }
    if let Some(reason) = verdict.reason() {
        let _ = writeln!(out, "reason: {reason}");
    }
    if verdict.decision == Decision::Ask {
        let channels: Vec<String> = policy
            .approvals()
            .channels
            .iter()
            .map(|channel| format!("{channel:?}").to_lowercase())
            .collect();
        let _ = writeln!(
            out,
            "note: a person is asked through {}; when nobody can be reached, `ask` becomes `{}` (defaults.on_ask_unavailable)",
            channels.join(", then "),
            match policy.defaults().on_ask_unavailable {
                keepgate_policy::AskFallback::Deny => "deny",
                keepgate_policy::AskFallback::Allow => "allow",
            }
        );
    }
    if verdict.decision != Decision::Deny {
        for limit in policy.limits_for(&call.server, &call.tool) {
            let _ = writeln!(out, "limit {}: {}", limit.id, limit.describe());
        }
    }
    if policy.is_denied_outright(&call.server, &call.tool) {
        let _ = writeln!(
            out,
            "note: this tool is denied whatever its arguments, so it is hidden from tools/list"
        );
    }
    out
}

fn audit_verify(
    path: &Path,
    public_key: Option<&str>,
    key_file: Option<&Path>,
) -> anyhow::Result<u8> {
    let trusted = match (public_key, key_file) {
        (Some(hex), _) => Some(TrustedKey::from_hex(hex)?),
        (None, Some(file)) => Some(TrustedKey::from_key_file(file)?),
        (None, None) => None,
    };
    match keepgate_audit::verify_file_with_key(path, trusted.as_ref()) {
        Ok(verified) => {
            println!("{}: ok", path.display());
            println!("  records:  {}", verified.records);
            println!("  head:     {}", verified.head);
            println!(
                "  checkpoints: {} ({} signatures checked), {} record(s) after the last",
                verified.checkpoints, verified.signatures_checked, verified.after_last_checkpoint
            );
            for key in &verified.keys_seen {
                println!("  checkpoint key: {key}");
            }
            if trusted.is_none() && !verified.keys_seen.is_empty() {
                println!(
                    "Signatures were NOT checked: pass --public-key (or --key-file) with a key \
                     you know. A forger would sign with their own."
                );
            }
            println!(
                "The chain is intact. A truncated log also verifies: to detect truncation, keep \
                 the head hash somewhere this user cannot write and compare it later."
            );
            Ok(exit::SUCCESS)
        }
        Err(keepgate_audit::VerifyError::Io(error)) => {
            Err(error).with_context(|| format!("cannot read {}", path.display()))
        }
        Err(error) => {
            eprintln!("keepgate: {}: verification FAILED: {error}", path.display());
            Ok(exit::AUDIT)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"
        version = 1
        [[rule]]
        id = "fs-reads"
        match = { server = "fs", tool = "read_*" }
        decision = "allow"
        [[rule]]
        id = "fs-never-dotfiles"
        match = { server = "fs" }
        args = [{ pointer = "/path", glob = "**/.ssh/**" }]
        decision = "deny"
        reason = "credential paths are never readable or writable through the gateway"
        [[rule]]
        id = "no-shell"
        match = { tool = "run_shell" }
        decision = "deny"
    "#;

    fn explain_call(call: &str) -> String {
        let policy = Config::from_toml(POLICY).unwrap().policy;
        explain(&policy, &serde_json::from_str(call).unwrap())
    }

    #[test]
    fn explain_shows_every_match_and_the_winner() {
        assert_eq!(
            explain_call(
                r#"{"server":"fs","tool":"read_file","arguments":{"path":"/home/me/.ssh/id_ed25519"}}"#
            ),
            "decision: deny\n\
             \x20 matched  fs-reads           allow\n\
             \x20 matched  fs-never-dotfiles  deny   <- wins (deny > allow)\n\
             reason: credential paths are never readable or writable through the gateway\n"
        );
    }

    #[test]
    fn explain_a_single_match() {
        assert_eq!(
            explain_call(r#"{"server":"fs","tool":"read_file","arguments":{"path":"/tmp/a"}}"#),
            "decision: allow\n\x20 matched  fs-reads  allow  <- wins\n"
        );
    }

    #[test]
    fn explain_the_default_and_the_ask_fallback() {
        assert_eq!(
            explain_call(r#"{"server":"fs","tool":"write_file"}"#),
            "decision: ask\n\
             \x20 no rule matched; the default applies\n\
             note: a person is asked through elicitation; when nobody can be reached, `ask` becomes `deny` (defaults.on_ask_unavailable)\n"
        );
    }

    #[test]
    fn explain_lists_the_limits_a_call_is_under() {
        let policy = Config::from_toml(&format!(
            "{POLICY}\n[[limit]]\nrate = \"60/min\"\nburst = 20\nmax_result = \"256KiB\"\n\
             [[limit]]\nid = \"gh\"\nmatch = {{ server = \"gh\" }}\nrate = \"1/s\"\n"
        ))
        .unwrap()
        .policy;
        let explain_call = |call: &str| explain(&policy, &serde_json::from_str(call).unwrap());
        assert_eq!(
            explain_call(r#"{"server":"fs","tool":"read_file","arguments":{"path":"/tmp/a"}}"#),
            "decision: allow\n\
             \x20 matched  fs-reads  allow  <- wins\n\
             limit 1: 60/min (burst 20) per tool; results over 262144 bytes are cut\n"
        );
        // A call that is denied is never counted, so no limit is listed.
        let denied = explain_call(r#"{"server":"gh","tool":"run_shell"}"#);
        assert!(!denied.contains("limit "), "{denied}");
        let both = explain_call(r#"{"server":"gh","tool":"get_issue"}"#);
        assert!(
            both.contains("limit 1: ") && both.contains("limit gh: 1/s (burst 1) per tool"),
            "{both}"
        );
    }

    #[test]
    fn explain_says_which_elements_a_wildcard_matched() {
        let policy = Config::from_toml(
            r#"
            version = 1
            [defaults]
            decision = "allow"
            [[rule]]
            id = "mc-no-chat"
            match = { server = "mc", tool = "mc_run" }
            args = [{ pointer = "/steps/*/type", in = ["chat", "command"] }]
            decision = "deny"
            reason = "scripted runs may not speak or run commands"
            [[rule]]
            id = "mc-jvm-args-ask"
            match = { server = "mc" }
            args = [{ pointer = "/jvm_args", exists = true }]
            decision = "ask"
            "#,
        )
        .unwrap()
        .policy;
        let explain_call = |call: &str| explain(&policy, &serde_json::from_str(call).unwrap());
        let out = explain_call(
            r#"{"server":"mc","tool":"mc_run","arguments":{"jvm_args":[],"steps":[{"type":"move"},{"type":"chat","text":"hi"},{"type":"command","command":"op x"}]}}"#,
        );
        assert_eq!(
            out,
            "decision: deny\n\
             \x20 matched  mc-no-chat       deny   <- wins (deny > ask)\n\
             \x20            /steps/*/type matched at /steps/1/type, /steps/2/type\n\
             \x20 matched  mc-jvm-args-ask  ask  \n\
             reason: scripted runs may not speak or run commands\n"
        );
        // No such step, no such key: neither rule applies.
        let out = explain_call(
            r#"{"server":"mc","tool":"mc_run","arguments":{"steps":[{"type":"move"}]}}"#,
        );
        assert!(
            out.starts_with("decision: allow\n  no rule matched"),
            "{out}"
        );
    }

    #[test]
    fn explain_notes_a_hidden_tool() {
        let out = explain_call(r#"{"server":"gh","tool":"run_shell"}"#);
        assert!(out.starts_with("decision: deny\n"), "{out}");
        assert!(out.ends_with("so it is hidden from tools/list\n"), "{out}");
    }

    #[test]
    fn home_is_expanded_only_as_a_leading_component() {
        let home = PathBuf::from(
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .unwrap(),
        );
        assert_eq!(
            expand_home(Path::new("~/state/audit.jsonl")),
            home.join("state/audit.jsonl")
        );
        assert_eq!(
            expand_home(Path::new("/var/log/~/audit.jsonl")),
            Path::new("/var/log/~/audit.jsonl")
        );
        assert_eq!(
            expand_home(Path::new("~user/audit.jsonl")),
            Path::new("~user/audit.jsonl")
        );
        assert_eq!(
            expand_home(Path::new("relative.jsonl")),
            Path::new("relative.jsonl")
        );
    }
}

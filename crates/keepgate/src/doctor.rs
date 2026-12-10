//! `keepgate doctor`: look over an installation and say what is wrong with
//! it, before a session finds out.
//!
//! It reads; it changes nothing, except that testing whether a directory
//! can be written creates and removes one empty file there. The server is
//! started only with `--probe`.

use std::{
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use keepgate_core::Decision;
use keepgate_policy::{
    ApprovalChannel, AskFallback, Config, EnvAllowlist, PinMode, Policy, ResultAction,
    ResultSecretAction,
};
use keepgate_proxy::{PinStore, definition, definition_digest, printable};

use crate::{
    cli::DoctorArgs,
    commands::{expand_home, state_dir},
    exit,
};

/// How one finding counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// As it should be.
    Ok,
    /// Worth knowing; nothing to fix.
    Note,
    /// Works, and is weaker than it looks.
    Warn,
    /// `keepgate run` would not start, or would not do what the policy says.
    Fail,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Ok => "ok  ",
            Level::Note => "note",
            Level::Warn => "warn",
            Level::Fail => "FAIL",
        })
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub(crate) level: Level,
    pub(crate) text: String,
}

/// Findings under headings, in the order they were made.
#[derive(Debug, Default)]
pub(crate) struct Report {
    findings: Vec<(String, Finding)>,
}

impl Report {
    pub(crate) fn add(&mut self, section: &str, level: Level, text: impl Into<String>) {
        self.findings.push((
            section.to_owned(),
            Finding {
                level,
                text: text.into(),
            },
        ));
    }

    pub(crate) fn extend(&mut self, section: &str, findings: Vec<Finding>) {
        self.findings.extend(
            findings
                .into_iter()
                .map(|finding| (section.to_owned(), finding)),
        );
    }

    /// Print the findings and the count, and give the exit code: 3 if a
    /// policy is invalid, 1 if anything failed, 0 otherwise.
    pub(crate) fn finish(&self, invalid_policy: bool) -> u8 {
        let mut section = "";
        for (name, finding) in &self.findings {
            if name != section {
                section = name;
                println!("{name}");
            }
            println!("  {} {}", finding.level, finding.text);
        }
        let (warnings, failures) = (self.count(Level::Warn), self.count(Level::Fail));
        println!(
            "{} ok, {warnings} warning(s), {failures} failure(s)",
            self.count(Level::Ok)
        );
        if invalid_policy {
            exit::POLICY
        } else if failures > 0 {
            exit::FAILURE
        } else {
            exit::SUCCESS
        }
    }

    fn count(&self, level: Level) -> usize {
        self.findings
            .iter()
            .filter(|(_, finding)| finding.level == level)
            .count()
    }
}

/// Whether a file can be created in `dir`, found out by creating one.
fn can_write_in(dir: &Path) -> Result<(), std::io::Error> {
    let probe = dir.join(format!(".keepgate-doctor-{}", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)?;
    std::fs::remove_file(&probe)
}

/// The nearest ancestor of `path` that exists.
fn existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|ancestor| ancestor.exists())
}

/// The permission bits of a file, where the platform has them.
#[cfg(unix)]
fn mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_path: &Path) -> Option<u32> {
    None
}

/// What the policy itself says that a person should know about.
pub(crate) fn check_policy(config: &Config, server: &str) -> Vec<Finding> {
    let policy = &config.policy;
    let defaults = policy.defaults();
    let mut out = Vec::new();
    let mut add = |level, text: String| out.push(Finding { level, text });
    add(
        Level::Ok,
        format!(
            "the policy compiles: {} rule(s), {} limit(s), digest {}",
            policy.rule_count(),
            policy.limits().len(),
            policy.hash()
        ),
    );
    if defaults.decision == Decision::Allow {
        add(
            Level::Warn,
            "`defaults.decision = \"allow\"`: a call no rule matches is forwarded. A tool the \
             server adds later is allowed too"
                .to_owned(),
        );
    }
    if defaults.on_ask_unavailable == AskFallback::Allow {
        add(
            Level::Warn,
            "`on_ask_unavailable = \"allow\"`: when no person can be asked, `ask` means allow"
                .to_owned(),
        );
    }
    let addressed = policy.rules_naming(server);
    if policy.rule_count() > 0 && addressed == 0 {
        add(
            Level::Warn,
            format!(
                "no rule is addressed to the server name `{server}`, so only the default \
                 applies to it. Rules match the name given to `keepgate run --server`"
            ),
        );
    } else if policy.rule_count() > 0 {
        add(
            Level::Ok,
            format!("{addressed} rule(s) are addressed to the server name `{server}`"),
        );
    }
    let scan = policy.scan();
    if scan.injection.results == ResultAction::Off {
        add(
            Level::Warn,
            "`[scan.injection] results = \"off\"`: results are not scanned for injected text"
                .to_owned(),
        );
    }
    if scan.secrets.results == ResultSecretAction::Off {
        add(
            Level::Warn,
            "`[scan.secrets] results = \"off\"`: secrets in results are not redacted".to_owned(),
        );
    }
    for name in &scan.secrets.known_env {
        if std::env::var(name).is_ok_and(|value| value.len() >= 8) {
            continue;
        }
        add(
            Level::Warn,
            format!(
                "`known_env` names `{name}`, which is unset or shorter than 8 characters \
                 here, so its value is not looked for"
            ),
        );
    }
    match policy.pins().mode {
        PinMode::Enforce => {}
        PinMode::Warn => add(
            Level::Note,
            "`[pins] mode = \"warn\"`: a changed tool definition is recorded, not withheld"
                .to_owned(),
        ),
        PinMode::Off => add(
            Level::Warn,
            "`[pins] mode = \"off\"`: a server can change a tool's definition unnoticed".to_owned(),
        ),
    }
    if policy.limits().is_empty() {
        add(
            Level::Note,
            "no `[[limit]]` blocks: nothing caps how often a tool is called or how large a \
             result is"
                .to_owned(),
        );
    }
    if !policy
        .approvals()
        .channels
        .contains(&ApprovalChannel::Local)
    {
        add(
            Level::Note,
            "approvals go through the client's own dialog only. A client that cannot show one, \
             or answers it automatically, leaves `ask` to `on_ask_unavailable`; add `local` to \
             `[approvals] channels` for a channel the client is not part of"
                .to_owned(),
        );
    }
    out
}

/// The audit log: that it is there, verifies and can be written.
fn check_audit(path: Option<&Path>, sign: bool, key: Option<&Path>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level, text: String| out.push(Finding { level, text });
    let Some(path) = path else {
        add(
            Level::Warn,
            "no audit log is configured (`[audit] path`): decisions are enforced and not \
             recorded"
                .to_owned(),
        );
        return out;
    };
    let shown = path.display();
    if path.exists() {
        match keepgate_audit::verify_file(path) {
            Ok(verified) => add(
                Level::Ok,
                format!(
                    "{shown}: the chain verifies ({} records, head {})",
                    verified.records, verified.head
                ),
            ),
            Err(error) => add(
                Level::Fail,
                format!(
                    "{shown}: the chain does not verify ({error}). `keepgate run` refuses calls \
                     it cannot record; move the file aside to start a new log, and find out \
                     what changed it"
                ),
            ),
        }
        if std::fs::OpenOptions::new().append(true).open(path).is_err() {
            add(Level::Fail, format!("{shown} cannot be opened for writing"));
        }
        if mode(path).is_some_and(|mode| mode & 0o022 != 0) {
            add(
                Level::Warn,
                format!("{shown} can be written by other users"),
            );
        }
    } else {
        match path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .and_then(existing_ancestor)
        {
            Some(dir) if can_write_in(dir).is_ok() => add(
                Level::Ok,
                format!("{shown} does not exist yet and can be created"),
            ),
            Some(dir) => add(
                Level::Fail,
                format!(
                    "{shown} does not exist and {} cannot be written",
                    dir.display()
                ),
            ),
            None => add(
                Level::Ok,
                format!("{shown} does not exist yet; it will be created here"),
            ),
        }
    }
    if sign {
        let key = key.map_or_else(|| path.with_file_name("audit.key"), Path::to_owned);
        match (key.exists(), mode(&key)) {
            (false, _) => add(
                Level::Note,
                format!(
                    "checkpoints are signed; the key {} will be made on the first run",
                    key.display()
                ),
            ),
            (true, Some(mode)) if mode & 0o077 != 0 => add(
                Level::Warn,
                format!(
                    "the signing key {} can be read by other users (mode {mode:o}); it should \
                     be 600",
                    key.display()
                ),
            ),
            (true, _) => add(
                Level::Ok,
                format!("checkpoints are signed with {}", key.display()),
            ),
        }
    } else {
        add(
            Level::Note,
            "checkpoints are not signed (`[audit] sign = true`): whoever can write the log can \
             rewrite it whole"
                .to_owned(),
        );
    }
    out
}

/// The state directory and the pins in it.
fn check_state(dir: &Path, server: &str, pins: PinMode) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level, text: String| out.push(Finding { level, text });
    let shown = dir.display();
    if dir.exists() && !dir.is_dir() {
        add(Level::Fail, format!("{shown} is not a directory"));
        return out;
    }
    if dir.exists() {
        match can_write_in(dir) {
            Ok(()) => add(Level::Ok, format!("{shown} exists and can be written")),
            Err(error) => add(Level::Fail, format!("{shown} cannot be written: {error}")),
        }
        if mode(dir).is_some_and(|mode| mode & 0o077 != 0) {
            add(
                Level::Warn,
                format!(
                    "{shown} is open to other users. Whoever can write it can approve a held \
                     call or a changed tool; it should be mode 700"
                ),
            );
        }
    } else {
        match existing_ancestor(dir).map(can_write_in) {
            Some(Ok(())) => add(
                Level::Ok,
                format!("{shown} does not exist yet and can be created"),
            ),
            _ => add(
                Level::Fail,
                format!("{shown} does not exist and cannot be created"),
            ),
        }
    }
    if pins == PinMode::Off {
        return out;
    }
    match PinStore::open(dir) {
        Err(error) => add(
            Level::Fail,
            format!("{error}. `keepgate run` will not start"),
        ),
        Ok(store) => {
            let (mut pinned, mut waiting) = (0usize, Vec::new());
            for (_, tool, entry) in store.entries().filter(|(name, ..)| *name == server) {
                if entry.is_approved() {
                    pinned += 1;
                } else {
                    waiting.push(printable(tool, 64));
                }
            }
            if pinned == 0 && waiting.is_empty() {
                add(
                    Level::Note,
                    format!(
                        "no tool of `{server}` is pinned yet; its tools are pinned the first \
                         time it is listed"
                    ),
                );
            } else {
                add(
                    Level::Ok,
                    format!("{pinned} tool(s) of `{server}` are pinned"),
                );
            }
            if !waiting.is_empty() {
                add(
                    Level::Warn,
                    format!(
                        "{} tool(s) of `{server}` are waiting for approval and withheld: {}. \
                         See `keepgate pins diff {server}`",
                        waiting.len(),
                        waiting.join(", ")
                    ),
                );
            }
        }
    }
    out
}

/// The package a runner command (`npx`, `uvx`, …) would fetch, if it does
/// not say which version.
pub(crate) fn unpinned_package(command: &[String]) -> Option<String> {
    let program = Path::new(command.first()?).file_stem()?.to_str()?;
    let rest = &command[1..];
    // The first argument that is not an option is the package (after the
    // subcommand, for the runners that have one).
    let skip = match program {
        "npx" | "bunx" | "uvx" | "pipx" => usize::from(program == "pipx"),
        "pnpm" | "yarn" if rest.first().is_some_and(|arg| arg == "dlx") => 1,
        "uv" if rest.first().is_some_and(|arg| arg == "tool")
            && rest.get(1).is_some_and(|arg| arg == "run") =>
        {
            2
        }
        _ => return None,
    };
    if program == "pipx" && rest.first().is_none_or(|arg| arg != "run") {
        return None;
    }
    let package = rest.iter().skip(skip).find(|arg| !arg.starts_with('-'))?;
    // `name@1.2.3`, `@scope/name@1.2.3`, `name==1.2.3`. A bare `@latest` or
    // a tag is not a pin.
    let version = package
        .rsplit_once("==")
        .map(|(_, version)| version)
        .or_else(|| {
            package
                .get(1..)
                .and_then(|tail| tail.rsplit_once('@'))
                .map(|(_, version)| version)
        });
    let pinned = version.is_some_and(|version| {
        version.chars().next().is_some_and(|c| c.is_ascii_digit())
            && version.contains('.')
            && !version.contains(['^', '~', '*', '>', '<', '|', ' '])
            && !version.ends_with(".x")
    });
    (!pinned).then(|| package.clone())
}

/// Find a program the way the system would.
pub(crate) fn resolve_program(program: &str) -> Option<PathBuf> {
    let direct = Path::new(program);
    if direct.components().count() > 1 {
        return direct.is_file().then(|| direct.to_owned());
    }
    let path = std::env::var_os("PATH")?;
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_owned())
            .split(';')
            .map(str::to_owned)
            .collect()
    } else {
        vec![String::new()]
    };
    std::env::split_paths(&path).find_map(|dir| {
        extensions.iter().find_map(|extension| {
            let candidate = dir.join(format!("{program}{extension}"));
            candidate.is_file().then_some(candidate)
        })
    })
}

/// The server command: that it can be found, what it runs, what it is
/// given, and whether what it is given holds keepgate's own files.
fn check_command(
    command: &[String],
    allowlist: &EnvAllowlist,
    own_files: &[(&str, PathBuf)],
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level, text: String| out.push(Finding { level, text });
    let Some(program) = command.first() else {
        add(
            Level::Note,
            "no server command was given (after `--`), so it was not checked".to_owned(),
        );
        return out;
    };
    match resolve_program(program) {
        Some(found) => add(Level::Ok, format!("`{program}` is {}", found.display())),
        None => add(
            Level::Fail,
            format!("`{program}` was not found; `keepgate run` could not start the server"),
        ),
    }
    if let Some(package) = unpinned_package(command) {
        add(
            Level::Warn,
            format!(
                "`{}` is run without a pinned version, so the code behind the server can \
                 change between sessions. Tool pinning sees definitions, not behaviour; name \
                 an exact version",
                printable(&package, 96)
            ),
        );
    }
    let patterns = allowlist.patterns();
    if patterns.iter().any(|pattern| pattern == "*") {
        add(
            Level::Warn,
            "the server inherits every environment variable (`*`), tokens included".to_owned(),
        );
    } else {
        add(
            Level::Ok,
            format!(
                "the server's environment is limited to {}",
                if patterns.is_empty() {
                    "nothing".to_owned()
                } else {
                    patterns.join(", ")
                }
            ),
        );
    }
    // A directory handed to the server is usually what its tools can read
    // and write. keepgate's own files should not be in one.
    for argument in &command[1..] {
        let Ok(given) = std::fs::canonicalize(argument) else {
            continue;
        };
        if !given.is_dir() {
            continue;
        }
        for (what, path) in own_files {
            let inside = existing_ancestor(path)
                .and_then(|existing| std::fs::canonicalize(existing).ok())
                .is_some_and(|existing| existing.starts_with(&given));
            if inside {
                add(
                    Level::Warn,
                    format!(
                        "the server is given the directory {}, and keepgate's {what} ({}) is \
                         inside it. A tool that writes files there could change it; keep it \
                         elsewhere, or deny those paths in the policy",
                        given.display(),
                        path.display()
                    ),
                );
            }
        }
    }
    out
}

pub(crate) fn doctor(args: DoctorArgs) -> anyhow::Result<u8> {
    if args.client.is_some() || args.client_config.is_some() {
        return crate::clients::doctor(&args);
    }
    let mut report = Report::default();
    let mut invalid_policy = false;
    let config = match &args.config {
        None => {
            report.add(
                "policy",
                Level::Warn,
                "no policy file was given (--config). Without one `keepgate run` forwards \
                 everything, scans nothing and pins nothing",
            );
            None
        }
        Some(path) => match Config::load(path) {
            Ok(config) => {
                report.extend("policy", check_policy(&config, &args.server));
                Some(config)
            }
            Err(error) => {
                invalid_policy = true;
                report.add(
                    "policy",
                    Level::Fail,
                    format!(
                        "{}: {error}. `keepgate run` refuses to start the server",
                        path.display()
                    ),
                );
                None
            }
        },
    };

    if let Some(config) = &config {
        report.extend("classifier", crate::model::check(&config.policy));
    }

    let audit_settings = config.as_ref().map(|config| config.audit.clone());
    let audit_path = args
        .audit_log
        .clone()
        .or_else(|| audit_settings.as_ref().and_then(|audit| audit.path.clone()))
        .map(|path| expand_home(&path));
    if config.is_some() || audit_path.is_some() {
        let sign = audit_settings.as_ref().is_some_and(|audit| audit.sign);
        let key = audit_settings
            .as_ref()
            .and_then(|audit| audit.key.as_deref())
            .map(expand_home);
        report.extend(
            "audit log",
            check_audit(audit_path.as_deref(), sign, key.as_deref()),
        );
    }

    let configured_state = config.as_ref().and_then(|config| config.state.dir.clone());
    let state = state_dir(args.state_dir.clone(), configured_state);
    let pins = config
        .as_ref()
        .map_or(PinMode::Off, |config| config.policy.pins().mode);
    if config.is_some() {
        report.extend("state", check_state(&state, &args.server, pins));
    }

    let allowlist = config
        .as_ref()
        .and_then(|config| config.upstream(&args.server))
        .and_then(|upstream| upstream.inherit_env.clone())
        .unwrap_or_default()
        .with(args.inherit_env.clone())
        .map_err(|message| anyhow::anyhow!("--inherit-env: {message}"))?;
    let mut own_files = vec![("state directory", state.clone())];
    if let Some(path) = &args.config {
        own_files.push(("policy file", path.clone()));
    }
    if let Some(path) = &audit_path {
        own_files.push(("audit log", path.clone()));
    }
    report.extend(
        "server",
        check_command(&args.command, &allowlist, &own_files),
    );

    if args.probe && !args.command.is_empty() {
        let environment = allowlist.select(std::env::vars_os());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        match runtime.block_on(keepgate_proxy::list_server_tools(
            &args.command,
            environment.passed,
            None,
            Duration::from_secs(args.timeout),
        )) {
            Err(error) => report.add("server", Level::Fail, error.to_string()),
            Ok(tools) => {
                report.add(
                    "server",
                    Level::Ok,
                    format!("the server answers `tools/list`: {} tool(s)", tools.len()),
                );
                if let Some(config) = &config {
                    let listed: Vec<Listed> = tools
                        .iter()
                        .map(|tool| Listed {
                            name: tool.name.to_string(),
                            read_only: tool.annotations.as_ref().and_then(|a| a.read_only_hint),
                            open_world: tool.annotations.as_ref().and_then(|a| a.open_world_hint),
                        })
                        .collect();
                    report.extend(
                        "flow",
                        check_flow(&config.policy, &args.server, Some(&listed)),
                    );
                }
                // Compared with the pins without writing anything.
                if let (true, Ok(store)) = (pins != PinMode::Off, PinStore::open(&state)) {
                    let mut differ = Vec::new();
                    for tool in &tools {
                        let offered = definition_digest(&definition(tool));
                        let pinned = store
                            .entry(&args.server, &tool.name)
                            .and_then(|entry| entry.pinned.as_ref());
                        match pinned {
                            Some(pinned) if pinned.hash == offered => {}
                            Some(_) => {
                                differ.push(format!("{} (changed)", printable(&tool.name, 64)))
                            }
                            None if store.knows_server(&args.server) => {
                                differ.push(format!("{} (new)", printable(&tool.name, 64)));
                            }
                            None => {}
                        }
                    }
                    if differ.is_empty() {
                        report.add(
                            "server",
                            Level::Ok,
                            "what it lists agrees with the pins".to_owned(),
                        );
                    } else {
                        report.add(
                            "server",
                            Level::Warn,
                            format!(
                                "what it lists does not agree with the pins: {}. These will be \
                                 withheld; a session records them for `keepgate pins diff`",
                                differ.join(", ")
                            ),
                        );
                    }
                }
            }
        }
    } else if !args.command.is_empty() {
        report.add(
            "server",
            Level::Note,
            "the server was not started; `--probe` starts it and asks for its tools",
        );
    }
    if !(args.probe && !args.command.is_empty())
        && let Some(config) = &config
    {
        report.extend("flow", check_flow(&config.policy, &args.server, None));
    }

    Ok(report.finish(invalid_policy))
}

/// A tool the server lists, as far as the flow check cares.
struct Listed {
    name: String,
    read_only: Option<bool>,
    open_world: Option<bool>,
}

/// What the `[[flow]]` rules and the `[[label]]` blocks come to for the
/// tools the server lists. Labels are never guessed; the tool annotations a
/// server sets are shown as hints and change nothing.
fn check_flow(policy: &Policy, server: &str, tools: Option<&[Listed]>) -> Vec<Finding> {
    let rules = policy.flow_rules();
    if rules.is_empty() {
        return Vec::new();
    }
    let finding = |level, text: String| Finding { level, text };
    let Some(tools) = tools else {
        return vec![finding(
            Level::Note,
            format!(
                "{} flow rule(s); `--probe` checks that the server lists a tool with each label",
                rules.len()
            ),
        )];
    };
    let mut out = Vec::new();
    for rule in rules {
        for (part, label) in [("after", &rule.after), ("then", &rule.then)] {
            let carrying: Vec<String> = tools
                .iter()
                .filter(|tool| policy.has_label(server, &tool.name, label))
                .map(|tool| printable(&tool.name, 64))
                .collect();
            if carrying.is_empty() {
                out.push(finding(
                    Level::Warn,
                    format!(
                        "flow rule `{}`: no tool the server lists carries `{label}` ({part}), so \
                         the rule cannot apply to `{server}`. The `[[label]]` patterns may not \
                         match its tool names",
                        rule.id
                    ),
                ));
            } else {
                out.push(finding(
                    Level::Ok,
                    format!(
                        "flow rule `{}`: `{label}` is on {}",
                        rule.id,
                        carrying.join(", ")
                    ),
                ));
            }
        }
    }
    // A hint only: tools that say they write to the outside world and
    // carry no label at all.
    let unlabelled: Vec<String> = tools
        .iter()
        .filter(|tool| {
            let writes = tool.read_only != Some(true);
            let open = tool.open_world != Some(false);
            writes && open && policy.labels_for(server, &tool.name).is_empty()
        })
        .map(|tool| printable(&tool.name, 64))
        .collect();
    if !unlabelled.is_empty() {
        let shown = unlabelled.iter().take(8).cloned().collect::<Vec<_>>();
        out.push(finding(
            Level::Note,
            format!(
                "{} listed tool(s) are not marked read-only or closed-world and carry no label \
                 (hint only, nothing is labelled for you): {}{}",
                unlabelled.len(),
                shown.join(", "),
                if unlabelled.len() > shown.len() {
                    ", ..."
                } else {
                    ""
                }
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_labels_are_checked_against_the_listing_and_annotations_are_only_hints() {
        let policy = Config::from_toml(
            r#"
            version = 1
            [[label]]
            match = { tool = "get_file" }
            labels = { source = "private" }
            [[label]]
            match = { tool = "create_*" }
            labels = { sink = "public" }
            [[flow]]
            id = "pp"
            after = { label = "source=private", within = "10m" }
            then = { label = "sink=public" }
            decision = "ask"
        "#,
        )
        .unwrap()
        .policy;
        let tool = |name: &str, read_only, open_world| Listed {
            name: name.to_owned(),
            read_only,
            open_world,
        };
        let listed = [
            tool("get_file", None, None),
            tool("send_post", None, None),
            tool("local_note", Some(false), Some(false)),
        ];
        let findings = check_flow(&policy, "gh", Some(&listed));
        let text: Vec<_> = findings
            .iter()
            .map(|f| (f.level, f.text.as_str()))
            .collect();
        assert!(
            text.iter()
                .any(|(level, t)| *level == Level::Ok
                    && t.contains("`source=private` is on get_file"))
        );
        // No listed tool matches `create_*`: the rule cannot fire.
        assert!(text.iter().any(|(level, t)| *level == Level::Warn
            && t.contains("`sink=public`")
            && t.contains("cannot apply")));
        // `send_post` looks like a sink and is not labelled; it is only said.
        assert!(text.iter().any(|(level, t)| *level == Level::Note
            && t.contains("send_post")
            && !t.contains("local_note")));
        assert_eq!(policy.labels_for("gh", "send_post"), []);
        // No flow rules, nothing to say.
        assert!(
            check_flow(
                &Config::from_toml("version = 1").unwrap().policy,
                "gh",
                Some(&listed)
            )
            .is_empty()
        );
    }

    fn command(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    fn levels(findings: &[Finding]) -> Vec<Level> {
        findings.iter().map(|finding| finding.level).collect()
    }

    fn has(findings: &[Finding], level: Level, text: &str) -> bool {
        findings
            .iter()
            .any(|finding| finding.level == level && finding.text.contains(text))
    }

    #[test]
    fn a_runner_without_an_exact_version_is_noticed() {
        let unpinned = [
            (
                &["npx", "-y", "@modelcontextprotocol/server-filesystem", "."][..],
                "@modelcontextprotocol/server-filesystem",
            ),
            (&["npx", "some-server@latest"], "some-server@latest"),
            (&["npx", "some-server@^1.2.0"], "some-server@^1.2.0"),
            (&["/usr/bin/npx", "some-server"], "some-server"),
            (&["uvx", "mcp-server-fetch"], "mcp-server-fetch"),
            (&["bunx", "x"], "x"),
            (&["pnpm", "dlx", "x"], "x"),
            (&["pipx", "run", "x"], "x"),
            (&["uv", "tool", "run", "--quiet", "x"], "x"),
        ];
        for (words, package) in unpinned {
            assert_eq!(
                unpinned_package(&command(words)).as_deref(),
                Some(package),
                "{words:?}"
            );
        }
        let fine = [
            &[
                "npx",
                "-y",
                "@modelcontextprotocol/server-filesystem@2.4.1",
                ".",
            ][..],
            &["npx", "some-server@1.0.0"],
            &["uvx", "mcp-server-fetch==2025.4.7"],
            &["uvx", "mcp-server-fetch@0.6.2"],
            &["node", "server.js"],
            &["python", "-m", "server"],
            &["pnpm", "install"],
            &["pipx", "list"],
            &["npx"],
            &[],
        ];
        for words in fine {
            assert_eq!(unpinned_package(&command(words)), None, "{words:?}");
        }
    }

    #[test]
    fn a_policy_is_looked_over() {
        let config = Config::from_toml(
            r#"
            version = 1
            [defaults]
            decision = "allow"
            on_ask_unavailable = "allow"
            [pins]
            mode = "off"
            [scan.injection]
            results = "off"
            [scan.secrets]
            results = "off"
            known_env = ["KEEPGATE_DOCTOR_TEST_UNSET"]
            [[rule]]
            id = "r"
            match = { server = "other" }
            decision = "deny"
            "#,
        )
        .unwrap();
        let findings = check_policy(&config, "fs");
        for expected in [
            "`defaults.decision = \"allow\"`",
            "`on_ask_unavailable = \"allow\"`",
            "no rule is addressed to the server name `fs`",
            "results are not scanned",
            "secrets in results are not redacted",
            "`known_env` names `KEEPGATE_DOCTOR_TEST_UNSET`",
            "`[pins] mode = \"off\"`",
        ] {
            assert!(
                has(&findings, Level::Warn, expected),
                "{expected}: {findings:?}"
            );
        }
        assert!(has(
            &check_policy(&config, "other"),
            Level::Ok,
            "1 rule(s) are addressed"
        ));

        // The defaults raise no warning.
        let quiet = Config::from_toml("version = 1\n[[limit]]\nrate = \"1/s\"").unwrap();
        let findings = check_policy(&quiet, "fs");
        assert!(!levels(&findings).contains(&Level::Warn), "{findings:?}");
        assert!(!levels(&findings).contains(&Level::Fail));
    }

    #[test]
    fn an_audit_log_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs/audit.jsonl");
        assert!(has(
            &check_audit(None, false, None),
            Level::Warn,
            "no audit log"
        ));
        assert!(has(
            &check_audit(Some(&path), false, None),
            Level::Ok,
            "can be created"
        ));

        let mut log = keepgate_audit::AuditLog::open(&path).unwrap();
        log.append(&keepgate_audit::Event::ToolsList {
            principal: "p".to_owned(),
            server: "s".to_owned(),
            offered: 0,
            hidden: Vec::new(),
            policy: "sha256:0".to_owned(),
        })
        .unwrap();
        drop(log);
        let findings = check_audit(Some(&path), true, None);
        assert!(
            has(&findings, Level::Ok, "the chain verifies (1 records"),
            "{findings:?}"
        );
        assert!(has(&findings, Level::Note, "will be made on the first run"));

        std::fs::write(&path, "not a record\n").unwrap();
        assert!(has(
            &check_audit(Some(&path), false, None),
            Level::Fail,
            "does not verify"
        ));
    }

    #[test]
    fn the_state_directory_and_its_pins_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let findings = check_state(&state, "fs", PinMode::Enforce);
        assert!(has(&findings, Level::Ok, "can be created"), "{findings:?}");
        assert!(has(&findings, Level::Note, "no tool of `fs` is pinned yet"));
        assert!(!state.exists(), "doctor creates nothing");

        let mut store = PinStore::open(&state).unwrap();
        let tool = |text: &str| vec![("read".to_owned(), serde_json::json!({"description": text}))];
        store.sight("fs", &tool("one"), None, true);
        let findings = check_state(&state, "fs", PinMode::Enforce);
        assert!(
            has(&findings, Level::Ok, "1 tool(s) of `fs` are pinned"),
            "{findings:?}"
        );
        assert!(!levels(&findings).contains(&Level::Warn), "{findings:?}");
        store.sight("fs", &tool("two"), None, true);
        assert!(has(
            &check_state(&state, "fs", PinMode::Enforce),
            Level::Warn,
            "1 tool(s) of `fs` are waiting for approval and withheld: read"
        ));

        std::fs::write(state.join("pins.json"), "{").unwrap();
        assert!(has(
            &check_state(&state, "fs", PinMode::Enforce),
            Level::Fail,
            "`keepgate run` will not start"
        ));
        // With pinning off the file is not looked at.
        assert!(!levels(&check_state(&state, "fs", PinMode::Off)).contains(&Level::Fail));

        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert!(has(
            &check_state(&file, "fs", PinMode::Enforce),
            Level::Fail,
            "is not a directory"
        ));
    }

    #[test]
    fn the_server_command_is_checked() {
        let allowlist = EnvAllowlist::default();
        assert!(has(
            &check_command(&[], &allowlist, &[]),
            Level::Note,
            "no server command"
        ));
        let findings = check_command(
            &command(&["keepgate-doctor-no-such-program"]),
            &allowlist,
            &[],
        );
        assert!(has(&findings, Level::Fail, "was not found"));
        assert!(has(&findings, Level::Ok, "environment is limited to"));

        let everything = EnvAllowlist::new(["*".to_owned()]).unwrap();
        assert!(has(
            &check_command(&command(&["sh"]), &everything, &[]),
            Level::Warn,
            "inherits every environment variable"
        ));

        // A directory given to the server that holds keepgate's own files.
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("sub")).unwrap();
        let policy = project.join("keepgate.toml");
        std::fs::write(&policy, "version = 1").unwrap();
        let own = [
            ("policy file", policy),
            ("state directory", project.join("sub/state/not-yet")),
            ("audit log", dir.path().join("elsewhere/audit.jsonl")),
        ];
        let findings = check_command(
            &command(&["sh", "-c", "x", project.to_str().unwrap()]),
            &allowlist,
            &own,
        );
        assert!(
            has(&findings, Level::Warn, "keepgate's policy file"),
            "{findings:?}"
        );
        assert!(has(&findings, Level::Warn, "keepgate's state directory"));
        assert!(!has(&findings, Level::Warn, "keepgate's audit log"));
    }
}

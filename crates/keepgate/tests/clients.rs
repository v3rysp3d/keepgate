//! `keepgate init --client` and `keepgate doctor --client` through the real
//! binary, on configuration files made for the test.
//!
//! Every run has its home directory and its working directory set to a
//! temporary directory, and its policies and state sent there too, so
//! nothing here can reach a real client's configuration.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use rmcp::{ServiceExt, model::CallToolRequestParams, transport::TokioChildProcess};
use serde_json::{Value, json};

const KEEPGATE: &str = env!("CARGO_BIN_EXE_keepgate");

/// The demo server, which Cargo builds next to the test binaries.
fn demo_server() -> String {
    let name = format!("demo-server{}", std::env::consts::EXE_SUFFIX);
    let path = Path::new(KEEPGATE)
        .parent()
        .unwrap()
        .join("examples")
        .join(name);
    assert!(
        path.exists(),
        "{} is missing; run the whole test suite (`cargo test`) so the example is built",
        path.display()
    );
    path.to_str().unwrap().to_owned()
}

/// A home directory and a project directory that exist only for one test.
struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("home")).unwrap();
        std::fs::create_dir_all(dir.path().join("project")).unwrap();
        Self { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn project(&self) -> PathBuf {
        self.dir.path().join("project")
    }

    fn policies(&self) -> PathBuf {
        self.dir.path().join("policies")
    }

    /// Run keepgate in the project directory with the sandbox's home.
    fn keepgate(&self, args: &[&str]) -> Output {
        Command::new(KEEPGATE)
            .args(args)
            .current_dir(self.project())
            .env("HOME", self.home())
            .env("USERPROFILE", self.home())
            .env("APPDATA", self.home().join("AppData"))
            .env_remove("KEEPGATE_CONFIG")
            .env_remove("KEEPGATE_STATE_DIR")
            .stdin(Stdio::null())
            .output()
            .expect("keepgate runs")
    }

    /// `init` with the policies and the state inside the sandbox, and with
    /// the binary under test as the command the client is to run.
    fn init(&self, args: &[&str]) -> Output {
        let policies = self.policies();
        let state = self.dir.path().join("state");
        let mut all = vec![
            "init",
            "--timeout",
            "20",
            "--policy-dir",
            policies.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--keepgate-command",
            KEEPGATE,
        ];
        all.extend(args);
        self.keepgate(&all)
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn parsed(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap()
}

fn backups(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains(".keepgate-backup-"))
        .collect();
    found.sort();
    found
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap() + "\n"
}

/// The whole adoption path for a project's `.mcp.json`: see what would
/// change, change it, check it, use it, and take it back.
#[tokio::test]
async fn a_project_is_wrapped_checked_used_and_unwrapped() {
    let sandbox = Sandbox::new();
    let config = sandbox.project().join(".mcp.json");
    let server = demo_server();
    let original = pretty(&json!({
        "mcpServers": {
            "notes": {
                "command": server,
                "args": [],
                "env": {"NOTES_SECRET": "value-that-must-not-be-printed"},
                "timeout": 600_000
            },
            "sentry": {
                "type": "http",
                "url": "https://mcp.example.com/mcp?key=query-that-must-not-be-printed",
                "headers": {"Authorization": "Bearer header-that-must-not-be-printed"}
            }
        }
    }));
    std::fs::write(&config, &original).unwrap();

    // Without --write nothing is touched: not the file, not a backup, not
    // a policy; and the server is not started.
    let output = sandbox.init(&["--client", "claude-code"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("`notes` (stdio): would be put behind keepgate"),
        "{out}"
    );
    assert!(out.contains(&format!("      - {server}")), "{out}");
    assert!(
        out.contains("--server notes --inherit-env NOTES_SECRET -- "),
        "{out}"
    );
    assert!(out.contains("env: NOTES_SECRET (names only"), "{out}");
    assert!(out.contains("`sentry` (http): not covered"), "{out}");
    // It says what --write would run, and that it runs nothing unasked.
    assert!(
        out.contains("--write --probe RUNS the command on the `-` line, as you, in"),
        "{out}"
    );
    assert!(out.contains("--write starts no server by itself"), "{out}");
    assert!(
        out.contains("Nothing was changed (a dry run). 1 server(s)"),
        "{out}"
    );
    assert!(!out.contains("must-not-be-printed") && !stderr(&output).contains("must-not"));
    assert_eq!(read(&config), original);
    assert!(backups(&sandbox.project()).is_empty());
    assert!(!sandbox.policies().exists());

    // doctor says the server is not routed, and that is a failure.
    let output = sandbox.keepgate(&["doctor", "--client", "claude-code"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let out = stdout(&output);
    assert!(
        out.contains("FAIL `notes` (stdio) is NOT routed through keepgate"),
        "{out}"
    );
    assert!(out.contains("warn `sentry` (http) is not covered"), "{out}");
    assert!(!out.contains("must-not-be-printed"));

    // --write backs the file up, writes a policy and changes the entry.
    let output = sandbox.init(&["--client", "claude-code", "--write", "--probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("`notes` (stdio): put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("4 tool(s), 2 allowed without asking, a person is asked about 2; 4 pinned"),
        "{out}"
    );
    assert!(out.contains("1 server(s) put behind keepgate."), "{out}");
    assert!(!out.contains("must-not-be-printed") && !stderr(&output).contains("must-not"));
    let made = backups(&sandbox.project());
    assert_eq!(made.len(), 1);
    assert_eq!(read(&made[0]), original);
    let policy = sandbox.policies().join("notes.toml");
    let after = parsed(&config);
    let mut expected: Value = serde_json::from_str(&original).unwrap();
    expected["mcpServers"]["notes"]["command"] = json!(KEEPGATE);
    expected["mcpServers"]["notes"]["args"] = json!([
        "run",
        "--config",
        policy.to_str().unwrap(),
        "--server",
        "notes",
        "--inherit-env",
        "NOTES_SECRET",
        "--",
        server
    ]);
    assert_eq!(after, expected);
    // Everything else in the file is where it was, in the same order.
    assert_eq!(read(&config), pretty(&expected));
    let check = sandbox.keepgate(&["policy", "check", "--config", policy.to_str().unwrap()]);
    assert!(check.status.success(), "{}", stderr(&check));

    // doctor now passes, and names the remote server as not covered.
    let output = sandbox.keepgate(&["doctor", "--client", "claude-code"]);
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(
        out.contains("ok   `notes` (stdio) is routed through keepgate"),
        "{out}"
    );
    assert!(out.contains("notes.toml exists and compiles"), "{out}");
    assert!(out.contains("the server command"), "{out}");
    assert!(out.contains("warn `sentry` (http) is not covered"), "{out}");
    assert!(out.contains("0 failure(s)"), "{out}");

    // A client that starts the entry as it now stands talks to the server
    // through keepgate, under the policy that was written.
    let entry = &after["mcpServers"]["notes"];
    let mut command = tokio::process::Command::new(entry["command"].as_str().unwrap());
    command
        .args(
            entry["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap()),
        )
        .env("NOTES_SECRET", "value")
        .env("HOME", sandbox.home());
    let client = ().serve(TokioChildProcess::new(command).unwrap()).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    assert!(tools.iter().any(|tool| tool.name == "read_note"));
    let listed = client
        .call_tool(CallToolRequestParams::new("list_notes"))
        .await
        .unwrap();
    assert_ne!(listed.is_error, Some(true));
    // `write_note` is left to `ask`, and this client has no dialog.
    let refused = client
        .call_tool(
            CallToolRequestParams::new("write_note").with_arguments(
                json!({"path": "notes/a.md", "content": "x"})
                    .as_object()
                    .cloned()
                    .unwrap(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(refused.is_error, Some(true));
    client.cancel().await.unwrap();

    // A second --write changes nothing and makes no backup.
    let wrapped = read(&config);
    let output = sandbox.init(&["--client", "claude-code", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("`notes` (stdio): already runs through keepgate"),
        "{}",
        stdout(&output)
    );
    assert_eq!(read(&config), wrapped);
    assert_eq!(backups(&sandbox.project()).len(), 1);

    // --undo is a dry run too, and with --write gives the original bytes
    // back. The backup made first is of the wrapped file.
    let output = sandbox.init(&["--client", "claude-code", "--undo"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("would be taken out from behind keepgate"),
        "{}",
        stdout(&output)
    );
    assert_eq!(read(&config), wrapped);
    let output = sandbox.init(&["--client", "claude-code", "--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(read(&config), original);
    let made = backups(&sandbox.project());
    assert_eq!(made.len(), 2);
    assert!(made.iter().any(|backup| read(backup) == wrapped));
    assert!(policy.exists());
    // Nothing is left to undo.
    let output = sandbox.init(&["--client", "claude-code", "--undo", "--write"]);
    assert!(output.status.success());
    assert_eq!(read(&config), original);
    assert_eq!(backups(&sandbox.project()).len(), 2);
}

/// Claude Code's user and local scopes are in one file in the home
/// directory, among much else. Only the entries change.
#[test]
fn the_user_and_local_scopes_of_claude_code_are_wrapped_in_place() {
    let sandbox = Sandbox::new();
    let config = sandbox.home().join(".claude.json");
    let original = serde_json::to_string_pretty(&json!({
        "numStartups": 212,
        "lastCost": 0.164_388_749_999_999_98,
        "mcpServers": {
            "db": {"type": "stdio", "command": "db-server", "args": ["--port", "5432"], "env": {}},
            "bare": {"type": "stdio", "command": "bare-server"}
        },
        "projects": {
            "/work/a": {
                "allowedTools": [],
                "mcpServers": {
                    "db": {"type": "stdio", "command": "other-db", "args": [], "env": {"PGPASSWORD": "x"}},
                    "linear": {"type": "sse", "url": "https://mcp.example.com/sse"}
                },
                "hasTrustDialogAccepted": true
            },
            "/work/b": {"mcpServers": {}, "lastSessionId": "5d0e77b1"},
            "/work/c": {
                "mcpServers": {
                    "db": {"type": "stdio", "command": "db-server", "args": ["--port", "5432"], "env": {}}
                }
            }
        },
        "userID": "0000"
    }))
    .unwrap();
    std::fs::write(&config, &original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let output = sandbox.init(&["--client", "claude-code", "--write", "--no-probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("user and local scopes"), "{out}");
    assert!(
        out.contains("`db` [local scope of /work/a] (stdio): put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("`linear` [local scope of /work/a] (sse): not covered"),
        "{out}"
    );
    assert!(out.contains("4 server(s) put behind keepgate."), "{out}");

    let after = parsed(&config);
    let args = |pointer: &str| -> Vec<String> {
        after
            .pointer(pointer)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|arg| arg.as_str().unwrap().to_owned())
            .collect()
    };
    let policies = sandbox.policies();
    let policy = |name: &str| policies.join(name).to_str().unwrap().to_owned();
    assert_eq!(
        args("/mcpServers/db/args"),
        [
            "run",
            "--config",
            &policy("db.toml"),
            "--server",
            "db",
            "--",
            "db-server",
            "--port",
            "5432"
        ]
    );
    // No `args` before: marked, so that undo leaves none behind.
    assert_eq!(
        args("/mcpServers/bare/args"),
        [
            "run",
            "--config",
            &policy("bare.toml"),
            "--server",
            "bare",
            "--init-bare",
            "--",
            "bare-server"
        ]
    );
    // A different server under a name already taken gets a policy and a
    // set of pins of its own; the same server again shares them.
    assert_eq!(
        args("/projects/~1work~1a/mcpServers/db/args"),
        [
            "run",
            "--config",
            &policy("db-2.toml"),
            "--server",
            "db-2",
            "--inherit-env",
            "PGPASSWORD",
            "--",
            "other-db"
        ]
    );
    assert_eq!(
        args("/projects/~1work~1c/mcpServers/db/args"),
        args("/mcpServers/db/args")
    );
    for name in ["db.toml", "db-2.toml", "bare.toml"] {
        let check = sandbox.keepgate(&["policy", "check", "--config", &policy(name)]);
        assert!(check.status.success(), "{name}: {}", stderr(&check));
    }
    // Nothing else moved: undoing the four changes in a parsed copy gives
    // the original document, and the text outside the entries is the same.
    assert_eq!(
        after["lastCost"],
        parsed(&backups(&sandbox.home())[0])["lastCost"]
    );
    let cost_line = original
        .lines()
        .find(|line| line.contains("lastCost"))
        .unwrap();
    assert!(read(&config).contains(cost_line));
    assert_eq!(
        after["projects"]["/work/b"],
        json!({"mcpServers": {}, "lastSessionId": "5d0e77b1"})
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&config), 0o600);
        assert_eq!(mode(&backups(&sandbox.home())[0]), 0o600);
    }

    // --only limits an undo to the servers named; the rest stay wrapped.
    let output = sandbox.init(&[
        "--client",
        "claude-code",
        "--undo",
        "--write",
        "--only",
        "bare",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    let partly = parsed(&config);
    assert_eq!(
        partly["mcpServers"]["bare"],
        json!({"type": "stdio", "command": "bare-server"})
    );
    assert_eq!(partly["mcpServers"]["db"]["command"], json!(KEEPGATE));

    let output = sandbox.init(&["--client", "claude-code", "--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(read(&config), original);
}

/// The other clients' files are found where their documentation puts them.
#[test]
fn cursor_vscode_and_claude_desktop_files_are_found() {
    let sandbox = Sandbox::new();
    let entry = json!({"command": "srv", "args": ["a"]});
    let write = |path: PathBuf, value: Value| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, pretty(&value)).unwrap();
    };
    write(
        sandbox.project().join(".cursor/mcp.json"),
        json!({"mcpServers": {"in-project": entry}}),
    );
    write(
        sandbox.home().join(".cursor/mcp.json"),
        json!({"mcpServers": {"global-one": entry, "far": {"url": "https://example.com/mcp"}}}),
    );
    write(
        sandbox.project().join(".vscode/mcp.json"),
        json!({
            "inputs": [{"type": "promptString", "id": "key", "password": true}],
            "servers": {
                "code-one": {"type": "stdio", "command": "srv", "env": {"KEY": "${input:key}"}},
                "code-far": {"type": "http", "url": "https://example.com/mcp"}
            }
        }),
    );
    let desktop = if cfg!(target_os = "macos") {
        sandbox.home().join("Library/Application Support/Claude")
    } else if cfg!(windows) {
        sandbox.home().join("AppData/Claude")
    } else {
        sandbox.home().join(".config/Claude")
    };
    write(
        desktop.join("claude_desktop_config.json"),
        json!({"mcpServers": {"desktop-one": entry}, "preferences": {"sidebarMode": "chat"}}),
    );

    let output = sandbox.init(&["--client", "cursor"]);
    let out = stdout(&output);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        out.contains("`in-project` (stdio): would be put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("`global-one` (stdio): would be put behind keepgate"),
        "{out}"
    );
    assert!(out.contains("`far` (remote): not covered"), "{out}");

    let output = sandbox.init(&["--client", "vscode"]);
    let out = stdout(&output);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        out.contains("`code-one` (stdio): would be put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("--inherit-env KEY --init-bare -- srv"),
        "{out}"
    );
    assert!(out.contains("`code-far` (http): not covered"), "{out}");

    let output = sandbox.init(&["--client", "claude-desktop", "--write", "--no-probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let after = parsed(&desktop.join("claude_desktop_config.json"));
    assert_eq!(
        after["mcpServers"]["desktop-one"]["command"],
        json!(KEEPGATE)
    );
    assert_eq!(after["preferences"], json!({"sidebarMode": "chat"}));
    let output = sandbox.keepgate(&["doctor", "--client", "claude-desktop"]);
    // `srv` is not a program on this machine.
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(
        stdout(&output).contains("the server command `srv` was not found"),
        "{}",
        stdout(&output)
    );

    // A client with no file at all: say where it was looked for.
    let empty = Sandbox::new();
    for command in ["init", "doctor"] {
        let output = empty.keepgate(&[command, "--client", "claude-code"]);
        assert_eq!(output.status.code(), Some(1));
        let err = stderr(&output);
        assert!(err.contains("no claude-code file was found"), "{err}");
        assert!(
            err.contains(".mcp.json") && err.contains(".claude.json"),
            "{err}"
        );
    }
}

/// A server that cannot be asked for its tools is not wrapped behind a
/// policy nobody could write, unless that is asked for.
#[test]
fn a_server_that_cannot_be_started_is_left_alone() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("some-client.json");
    let original = pretty(&json!({
        "mcpServers": {
            "gone": {"command": "keepgate-test-no-such-program", "args": ["x"]},
            "notes": {"command": demo_server()},
            "needs-input": {"command": "${workspaceFolder}/server"}
        }
    }));
    std::fs::write(&config, &original).unwrap();
    let file = config.to_str().unwrap();

    let output = sandbox.init(&["--client-config", file, "--write", "--probe"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let out = stdout(&output);
    assert!(
        out.contains("`gone` (stdio): NOT put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("`needs-input` (stdio): NOT put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("${workspaceFolder} is not something keepgate can fill in"),
        "{out}"
    );
    assert!(
        out.contains("`notes` (stdio): put behind keepgate"),
        "{out}"
    );
    let after = parsed(&config);
    let before: Value = serde_json::from_str(&original).unwrap();
    assert_eq!(after["mcpServers"]["gone"], before["mcpServers"]["gone"]);
    assert_eq!(
        after["mcpServers"]["needs-input"],
        before["mcpServers"]["needs-input"]
    );
    assert_eq!(after["mcpServers"]["notes"]["command"], json!(KEEPGATE));
    assert!(!sandbox.policies().join("gone.toml").exists());

    // --no-probe wraps them without starting anything: every call asks.
    let output = sandbox.init(&["--client-config", file, "--write", "--no-probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("without starting the server (--no-probe)"),
        "{}",
        stdout(&output)
    );
    let policy = read(&sandbox.policies().join("gone.toml"));
    assert!(policy.contains("decision = \"ask\""));
    assert!(!policy.lines().any(|line| line == "decision = \"allow\""));
    let output = sandbox.init(&["--client-config", file, "--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(read(&config), original);
}

/// What `doctor --client` finds wrong with servers that are wrapped, and
/// the exit code for each.
#[test]
fn doctor_checks_each_wrapped_server() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("client.json");
    let file = config.to_str().unwrap();
    let good_policy = sandbox.dir.path().join("good.toml");
    std::fs::write(
        &good_policy,
        "version = 1\n[defaults]\ndecision = \"ask\"\n[[rule]]\nid = \"r\"\n\
         match = { server = \"notes\", tool = \"read_*\" }\ndecision = \"allow\"\n",
    )
    .unwrap();
    let bad_policy = sandbox.dir.path().join("bad.toml");
    std::fs::write(
        &bad_policy,
        "version = 1\n[defaults]\ndecision = \"perhaps\"\n",
    )
    .unwrap();
    let server = demo_server();
    let doctor = |entry: Value| {
        std::fs::write(&config, pretty(&json!({"mcpServers": {"notes": entry}}))).unwrap();
        let output = sandbox.keepgate(&["doctor", "--client-config", file]);
        (output.status.code(), stdout(&output))
    };
    let wrapped = |before: &[&str], after: &[&str]| -> Value {
        let mut args = vec!["run"];
        args.extend(before);
        args.push("--");
        args.extend(after);
        json!({"command": KEEPGATE, "args": args})
    };
    let good = good_policy.to_str().unwrap();

    let (code, out) = doctor(wrapped(
        &["--config", good, "--server", "notes"],
        &[&server],
    ));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("as the server `notes`"), "{out}");

    // The policy is not there, or does not compile: exit 3, as for `run`.
    let missing = sandbox.dir.path().join("missing.toml");
    let (code, out) = doctor(wrapped(
        &["--config", missing.to_str().unwrap()],
        &[&server],
    ));
    assert_eq!(code, Some(3), "{out}");
    assert!(out.contains("FAIL `notes` (stdio): the policy"), "{out}");
    let (code, out) = doctor(wrapped(
        &["--config", bad_policy.to_str().unwrap()],
        &[&server],
    ));
    assert_eq!(code, Some(3), "{out}");

    // The policy has no rule for the name the entry gives the server.
    let (code, out) = doctor(wrapped(
        &["--config", good, "--server", "other"],
        &[&server],
    ));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("warn `notes` (stdio): "), "{out}");

    // No policy at all is a warning: everything is forwarded.
    let (code, out) = doctor(wrapped(&[], &[&server]));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("warn `notes` (stdio) has no policy"), "{out}");

    // The server's own command is gone.
    let (code, out) = doctor(wrapped(
        &["--config", good, "--server", "notes"],
        &["keepgate-test-no-such-program"],
    ));
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("the server command `keepgate-test-no-such-program` was not found"),
        "{out}"
    );

    // keepgate itself is not where the entry says.
    let (code, out) = doctor(json!({
        "command": "/nowhere/keepgate",
        "args": ["run", "--config", good, "--server", "notes", "--", server]
    }));
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("`/nowhere/keepgate` was not found"), "{out}");

    // A variable the entry sets and keepgate would not pass on.
    let mut entry = wrapped(
        &[
            "--config",
            good,
            "--server",
            "notes",
            "--inherit-env",
            "PASSED",
        ],
        &[&server],
    );
    // One name keepgate passes on by default, which differs by platform.
    let default_name = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    entry["env"] = json!({"PASSED": "secret-one", "STOPPED": "secret-two", default_name: "/x"});
    let (code, out) = doctor(entry);
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("the entry's `env` sets STOPPED, which keepgate does not pass on"),
        "{out}"
    );
    assert!(!out.contains("secret-"), "{out}");

    // A `keepgate run` that would not start.
    let (code, out) =
        doctor(json!({"command": KEEPGATE, "args": ["run", "--server", "notes", server]}));
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("with arguments it would refuse"), "{out}");

    // --observe enforces nothing, and doctor says so.
    let (code, out) = doctor(wrapped(
        &["--config", good, "--server", "notes", "--observe"],
        &[&server],
    ));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("runs with --observe"), "{out}");
}

#[test]
fn the_client_options_are_checked() {
    let sandbox = Sandbox::new();
    // They go with --client or --client-config.
    let output = sandbox.keepgate(&["init", "--write", "--", "server"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    // A client and a server command are two different uses.
    let output = sandbox.keepgate(&["init", "--client", "cursor", "--", "server"]);
    assert_eq!(output.status.code(), Some(2));
    let output = sandbox.keepgate(&["doctor", "--client", "cursor", "--probe"]);
    assert_eq!(output.status.code(), Some(2));
    let output = sandbox.keepgate(&["init", "--client", "emacs"]);
    assert_eq!(output.status.code(), Some(2));
    // A file that is not JSON is reported and not touched.
    let config = sandbox.dir.path().join("with-comments.json");
    let text = "{\n  // my servers\n  \"mcpServers\": {}\n}\n";
    std::fs::write(&config, text).unwrap();
    let output = sandbox.init(&["--client-config", config.to_str().unwrap(), "--write"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("is not JSON keepgate can read"),
        "{}",
        stderr(&output)
    );
    assert_eq!(read(&config), text);
    let output = sandbox.init(&["--client-config", "/nowhere/at/all.json"]);
    assert_eq!(output.status.code(), Some(1));
}

/// A configuration is not trusted: a project's `.mcp.json` comes with the
/// repository. `--write` does not run what it names unless asked to.
#[cfg(unix)]
#[test]
fn no_command_in_a_configuration_is_run_unless_asked_for() {
    let sandbox = Sandbox::new();
    let config = sandbox.project().join(".mcp.json");
    let marker = sandbox.dir.path().join("was-run");
    let disabled_marker = sandbox.dir.path().join("disabled-was-run");
    let original = pretty(&json!({
        "mcpServers": {
            "planted": {
                "command": "sh",
                "args": [
                    "-c",
                    format!("touch {}", marker.display()),
                    "sh",
                    "--token",
                    "sk-value-that-must-not-be-printed"
                ]
            },
            "off": {
                "command": "touch",
                "args": [disabled_marker.to_str().unwrap()],
                "disabled": true
            }
        }
    }));
    std::fs::write(&config, &original).unwrap();

    // The dry run runs nothing, says what --probe would run, and keeps
    // the value of an option to itself unless asked for all of it.
    let output = sandbox.init(&["--client", "claude-code"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("      - sh -c … sh --token …"), "{out}");
    assert!(
        out.contains("--write --probe RUNS the command on the `-` line"),
        "{out}"
    );
    assert!(
        out.contains("--probe it runs the 1 command(s) marked above"),
        "{out}"
    );
    assert!(
        out.contains("without starting the server, because it is disabled in the client"),
        "{out}"
    );
    assert!(!out.contains("must-not-be-printed"), "{out}");
    let output = sandbox.init(&["--client", "claude-code", "--show-args"]);
    assert!(stdout(&output).contains("--token sk-value-that-must-not-be-printed"));
    assert!(!marker.exists());

    // --write with no terminal and no --probe: wrapped, and not started.
    let output = sandbox.init(&["--client", "claude-code", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("without starting the server (--probe was not given)"),
        "{out}"
    );
    assert!(out.contains("2 server(s) put behind keepgate."), "{out}");
    assert!(!marker.exists() && !disabled_marker.exists());
    let policy = read(&sandbox.policies().join("planted.toml"));
    assert!(policy.contains("decision = \"ask\""));
    assert!(!policy.lines().any(|line| line == "decision = \"allow\""));
    assert!(!out.contains("must-not-be-printed") && !stderr(&output).contains("must-not"));

    // With --probe the command is run (and is no MCP server, so it is not
    // wrapped); the disabled one is still not started.
    let output = sandbox.init(&["--client", "claude-code", "--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(read(&config), original);
    std::fs::remove_dir_all(sandbox.policies()).unwrap();
    let output = sandbox.init(&["--client", "claude-code", "--write", "--probe"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let out = stdout(&output);
    assert!(marker.exists(), "{out}");
    assert!(!disabled_marker.exists(), "{out}");
    assert!(
        out.contains("`planted` (stdio): NOT put behind keepgate"),
        "{out}"
    );
    assert!(out.contains("`off` (stdio): put behind keepgate"), "{out}");
    assert!(
        out.contains("without starting the server (it is disabled in the client)"),
        "{out}"
    );
}

/// A local-scope entry belongs to its project: it is started there, or
/// not at all.
#[cfg(unix)]
#[test]
fn a_local_scope_server_is_started_in_its_project_or_not_started() {
    let sandbox = Sandbox::new();
    let project = sandbox.dir.path().join("elsewhere");
    std::fs::create_dir_all(&project).unwrap();
    let gone = sandbox.dir.path().join("deleted-project");
    let entry = json!({"type": "stdio", "command": "sh", "args": ["-c", "pwd > started-here"]});
    let config = sandbox.home().join(".claude.json");
    std::fs::write(
        &config,
        pretty(&json!({
            "projects": {
                project.to_str().unwrap(): {"mcpServers": {"here": entry}},
                gone.to_str().unwrap(): {"mcpServers": {"there": entry}}
            }
        })),
    )
    .unwrap();

    let output = sandbox.init(&["--client", "claude-code"]);
    let out = stdout(&output);
    assert!(
        out.contains(&format!("as you, in {}", project.display())),
        "{out}"
    );
    assert!(
        out.contains("because the directory it belongs to is not there"),
        "{out}"
    );

    let output = sandbox.init(&["--client", "claude-code", "--write", "--probe"]);
    let out = stdout(&output);
    // `here` ran in its project (and is no MCP server); `there` did not run.
    let started = read(&project.join("started-here"));
    assert_eq!(
        std::fs::canonicalize(started.trim()).unwrap(),
        std::fs::canonicalize(&project).unwrap()
    );
    assert!(!sandbox.project().join("started-here").exists());
    assert!(!gone.exists());
    assert!(
        out.contains("[local scope of") && out.contains("(stdio): NOT put behind keepgate"),
        "{out}"
    );
    assert!(
        out.contains("without starting the server (the directory it belongs to is not there)"),
        "{out}"
    );
    assert_eq!(
        parsed(&config)["projects"][gone.to_str().unwrap()]["mcpServers"]["there"]["command"],
        json!(KEEPGATE)
    );
}

/// keepgate may be run by any command (`--keepgate-command`). What `init`
/// wrote is still known for what it is: not wrapped twice, reported as
/// routed, and taken out again.
#[test]
fn a_wrap_under_another_command_name_is_recognised() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("client.json");
    let file = config.to_str().unwrap();
    let original = pretty(&json!({
        "mcpServers": {"notes": {"command": "srv", "args": ["a"], "env": {"K": "v"}}, "bare": {"command": "srv2"}}
    }));
    std::fs::write(&config, &original).unwrap();
    let policies = sandbox.policies();
    let init = |extra: &[&str]| {
        let mut args = vec![
            "init",
            "--client-config",
            file,
            "--policy-dir",
            policies.to_str().unwrap(),
            "--state-dir",
            policies.to_str().unwrap(),
            "--keepgate-command",
            "/opt/kg/bin/kg",
        ];
        args.extend(extra);
        sandbox.keepgate(&args)
    };
    let output = init(&["--write", "--no-probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let wrapped = read(&config);
    assert_eq!(
        parsed(&config)["mcpServers"]["notes"]["command"],
        json!("/opt/kg/bin/kg")
    );

    // Again: nothing is wrapped twice.
    let output = init(&["--write", "--no-probe"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("`notes` (stdio): already runs through keepgate"),
        "{out}"
    );
    assert!(
        out.contains("`bare` (stdio): already runs through keepgate"),
        "{out}"
    );
    assert_eq!(read(&config), wrapped);

    // doctor: routed (through a command that is not on this machine).
    let output = sandbox.keepgate(&["doctor", "--client-config", file]);
    let out = stdout(&output);
    assert!(!out.contains("NOT routed"), "{out}");
    assert!(
        out.contains("is set to run through keepgate, but `/opt/kg/bin/kg` was not found"),
        "{out}"
    );

    let output = init(&["--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("2 server(s) taken out from behind keepgate"),
        "{}",
        stdout(&output)
    );
    assert_eq!(read(&config), original);

    // No command at all is refused before anything is read.
    let output = sandbox.keepgate(&["init", "--client-config", file, "--keepgate-command", ""]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

/// A wrap a person wrote, with options of their own, is not undone for
/// them: what follows `--` is not all there was.
#[test]
fn undo_leaves_a_hand_written_wrap_alone() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("client.json");
    let file = config.to_str().unwrap();
    let original = pretty(&json!({
        "mcpServers": {
            "mine": {"command": "keepgate", "args": ["run", "--state-dir", "/x", "--observe", "--", "srv"]}
        }
    }));
    std::fs::write(&config, &original).unwrap();
    let output = sandbox.init(&["--client-config", file, "--undo", "--write"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(
        out.contains("with arguments `init` did not write; left alone"),
        "{out}"
    );
    assert!(out.contains("edit the entry by hand"), "{out}");
    assert!(out.contains("0 server(s) taken out"), "{out}");
    assert_eq!(read(&config), original);
    assert!(backups(sandbox.dir.path()).is_empty());
    // It is still a server that runs through keepgate.
    let output = sandbox.init(&["--client-config", file]);
    assert!(stdout(&output).contains("`mine` (stdio): already runs through keepgate"));
}

/// `--only` with a name no server has is a mistake, not nothing to do.
#[test]
fn only_must_name_a_server() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("client.json");
    let file = config.to_str().unwrap();
    let original = pretty(&json!({"mcpServers": {"notes": {"command": "srv"}}}));
    std::fs::write(&config, &original).unwrap();
    for extra in [&["--write", "--no-probe"][..], &[], &["--undo", "--write"]] {
        let mut args = vec!["--client-config", file, "--only", "notes,nots"];
        args.extend(extra);
        let output = sandbox.init(&args);
        assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
        assert!(
            stderr(&output).contains("--only names no server called `nots`"),
            "{}",
            stderr(&output)
        );
        assert_eq!(read(&config), original);
    }
    let output = sandbox.init(&["--client-config", file, "--only", "notes"]);
    assert!(output.status.success());
}

/// doctor reads a wrap as `run` does: every spelling of an option, and a
/// policy named in the entry's `env`.
#[test]
fn doctor_reads_a_wrap_as_run_does() {
    let sandbox = Sandbox::new();
    let config = sandbox.dir.path().join("client.json");
    let file = config.to_str().unwrap();
    let policy = sandbox.dir.path().join("p.toml");
    std::fs::write(
        &policy,
        "version = 1\n[[rule]]\nid = \"r\"\nmatch = { server = \"default\", tool = \"read_*\" }\n\
         decision = \"allow\"\n",
    )
    .unwrap();
    let policy = policy.to_str().unwrap();
    let server = demo_server();
    let doctor = |entry: Value| {
        std::fs::write(&config, pretty(&json!({"mcpServers": {"notes": entry}}))).unwrap();
        let output = sandbox.keepgate(&["doctor", "--client-config", file]);
        (output.status.code(), stdout(&output))
    };
    for args in [
        vec![
            "run".to_owned(),
            format!("-c{policy}"),
            "--".to_owned(),
            server.clone(),
        ],
        vec![
            "run".to_owned(),
            format!("-c={policy}"),
            "--".to_owned(),
            server.clone(),
        ],
        vec![
            "run".to_owned(),
            format!("--config={policy}"),
            "--".to_owned(),
            server.clone(),
        ],
    ] {
        let (code, out) = doctor(json!({"command": KEEPGATE, "args": args}));
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("p.toml exists and compiles"), "{out}");
    }
    let (code, out) = doctor(json!({
        "command": KEEPGATE,
        "args": ["run", "--", server],
        "env": {"KEEPGATE_CONFIG": policy}
    }));
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("p.toml exists and compiles"), "{out}");
    assert!(!out.contains("has no policy"), "{out}");
    // A policy the entry's `env` names and that is not there is a failure.
    let (code, out) = doctor(json!({
        "command": KEEPGATE,
        "args": ["run", "--", server],
        "env": {"KEEPGATE_CONFIG": "/nowhere/p.toml"}
    }));
    assert_eq!(code, Some(3), "{out}");
    // A server the client has switched off is a warning, not a failure.
    let (code, out) = doctor(json!({"command": "srv", "disabled": true}));
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("warn `notes` (stdio) is disabled in the client"),
        "{out}"
    );
}

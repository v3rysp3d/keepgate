//! `keepgate init`: write a starter policy for one server from the tools it
//! lists.
//!
//! Everything a server says about itself is the server's word. Tool names
//! and descriptions go into the policy file only after being checked or
//! made printable, a tool is allowed without asking only on the strength of
//! a cautious reading of its name, and annotations are used to tighten and
//! never to relax.

use std::{fmt::Write as _, path::Path};

use keepgate_proxy::printable;
use serde_json::Value;

/// What `init` decided about one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sorted {
    pub(crate) name: String,
    /// `None` when the tool is allowed without asking; otherwise why it is
    /// left to the default.
    pub(crate) why_not: Option<&'static str>,
}

/// A starter policy and how its tools were sorted.
#[derive(Debug, Clone)]
pub(crate) struct Starter {
    pub(crate) text: String,
    pub(crate) tools: Vec<Sorted>,
}

/// First words of tool names that read and do nothing else.
const READ_WORDS: [&str; 24] = [
    "read", "get", "list", "search", "find", "show", "describe", "view", "query", "lookup",
    "count", "stat", "status", "info", "inspect", "ls", "cat", "head", "tail", "grep", "tree",
    "whoami", "version", "help",
];

/// Words that keep a tool out of the allow list whatever its first word:
/// what it reads may be a secret, or reading is a way to send.
const CAUTION_WORDS: [&str; 22] = [
    "secret",
    "secrets",
    "password",
    "passwd",
    "credential",
    "credentials",
    "token",
    "tokens",
    "key",
    "keys",
    "env",
    "auth",
    "cookie",
    "cookies",
    "session",
    "ssh",
    "private",
    "url",
    "http",
    "fetch",
    "download",
    "web",
];

/// Words that say a tool changes something, wherever in the name they are:
/// `search_and_replace` and `read_then_delete` do not only read.
const CHANGE_WORDS: [&str; 46] = [
    "write", "delete", "remove", "replace", "update", "edit", "create", "send", "post", "put",
    "set", "move", "rename", "exec", "execute", "run", "kill", "drop", "insert", "append",
    "modify", "patch", "push", "upload", "install", "add", "clear", "reset", "save", "commit",
    "merge", "close", "open", "start", "stop", "restart", "deploy", "publish", "share", "invite",
    "pay", "buy", "order", "transfer", "grant", "revoke",
];

/// Top-level argument names that hold a path.
const PATH_ARGUMENTS: [&str; 12] = [
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "file_path",
    "filepath",
    "dir",
    "directory",
    "source",
    "destination",
    "target",
];

/// Whether a name can go into a policy file as it is: it is a plain TOML
/// string and, as a tool pattern, matches itself and nothing else.
pub(crate) fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The words of a tool name: split at `_`, `-`, `.` and at a capital that
/// follows a small letter, in lower case.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut previous_lower = false;
    for c in name.chars() {
        if matches!(c, '_' | '-' | '.' | '/') {
            words.push(String::new());
            previous_lower = false;
            continue;
        }
        if c.is_uppercase() && previous_lower {
            words.push(String::new());
        }
        previous_lower = c.is_lowercase() || c.is_ascii_digit();
        if let Some(word) = words.last_mut() {
            word.extend(c.to_lowercase());
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Decide whether a tool goes in the allow list.
fn sort(tool: &Value) -> Sorted {
    let name = tool["name"].as_str().unwrap_or_default().to_owned();
    let words = words(&name);
    let annotations = &tool["annotations"];
    let why_not = if !is_plain_name(&name) {
        Some("its name has characters a policy pattern would read as something else")
    } else if annotations["destructiveHint"] == true {
        Some("the server says it is destructive")
    } else if annotations["readOnlyHint"] == false {
        Some("the server says it is not read-only")
    } else if words
        .iter()
        .any(|word| CAUTION_WORDS.contains(&word.as_str()))
    {
        Some("its name suggests secrets or the network")
    } else if words
        .iter()
        .any(|word| CHANGE_WORDS.contains(&word.as_str()))
    {
        Some("its name says it changes something")
    } else if !words
        .first()
        .is_some_and(|first| READ_WORDS.contains(&first.as_str()))
    {
        Some("its name does not say it only reads")
    } else {
        None
    };
    Sorted { name, why_not }
}

/// The arguments that hold paths, as JSON Pointers (`/path`, or `/paths/*`
/// for a list), sorted: the ones the tools' schemas declare, and always
/// `/path` and `/paths/*`, since a server's schemas may say nothing (some
/// publish empty ones) and a pointer that names nothing matches nothing.
fn path_pointers(tools: &[Value]) -> Vec<String> {
    let mut pointers: std::collections::BTreeSet<String> =
        ["/path".to_owned(), "/paths/*".to_owned()].into();
    for tool in tools {
        let Some(properties) = tool["inputSchema"]["properties"].as_object() else {
            continue;
        };
        for (name, schema) in properties {
            if !PATH_ARGUMENTS.contains(&name.as_str()) {
                continue;
            }
            match schema["type"].as_str() {
                Some("string") => pointers.insert(format!("/{name}")),
                Some("array") => pointers.insert(format!("/{name}/*")),
                _ => false,
            };
        }
    }
    pointers.into_iter().collect()
}

/// A TOML basic string.
fn quoted(text: &str) -> String {
    toml::Value::String(text.to_owned()).to_string()
}

/// A path as a policy file writes it: under the home directory as `~/…`.
fn tilde(path: &Path) -> String {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match home.and_then(|home| path.strip_prefix(home).ok().map(Path::to_owned)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// Write a starter policy for `server` from its tool definitions.
///
/// `state_dir` is where this installation keeps its state; it is written
/// into the policy only when `state_dir_is_default` is false.
pub(crate) fn starter_policy(
    server: &str,
    tools: &[Value],
    state_dir: &Path,
    state_dir_is_default: bool,
) -> Result<Starter, String> {
    if !is_plain_name(server) {
        return Err(format!(
            "`{}` cannot be used as a server name in a policy: use letters, digits, `_`, `-` \
             and `.` (--server NAME)",
            printable(server, 64)
        ));
    }
    let mut sorted: Vec<Sorted> = tools.iter().map(sort).collect();
    // A name listed twice is allowed only if every tool that has it is.
    let held_back: std::collections::HashSet<String> = sorted
        .iter()
        .filter(|tool| tool.why_not.is_some())
        .map(|tool| tool.name.clone())
        .collect();
    for tool in &mut sorted {
        if tool.why_not.is_none() && held_back.contains(&tool.name) {
            tool.why_not = Some("the server lists another tool with the same name");
        }
    }
    let mut allowed: Vec<&str> = sorted
        .iter()
        .filter(|tool| tool.why_not.is_none())
        .map(|tool| tool.name.as_str())
        .collect();
    allowed.sort_unstable();
    allowed.dedup();

    let mut out = String::new();
    let server_quoted = quoted(server);
    // Writing to a String cannot fail.
    let _ = write!(
        out,
        "# A keepgate policy for the server \"{server}\", written by `keepgate init`.\n\
         #\n\
         # It was made from the server's own tool list ({} tool{}). That list is the\n\
         # server's word about itself, so read this file before relying on it:\n\
         #\n\
         #   keepgate policy check --config <this file>\n\
         #   keepgate policy explain --config <this file> \\\n\
         #       --call '{{\"server\":\"{server}\",\"tool\":\"<name>\",\"arguments\":{{}}}}'\n\
         \n\
         version = 1\n\
         \n\
         [defaults]\n\
         # What happens to a call no rule matches: allow | ask | deny.\n\
         decision = \"ask\"\n\
         # What an `ask` becomes when no person can be reached.\n\
         on_ask_unavailable = \"deny\"\n\
         \n",
        tools.len(),
        if tools.len() == 1 { "" } else { "s" },
    );
    if !state_dir_is_default {
        let _ = write!(
            out,
            "[state]\n# Tool pins and pending approvals. Keep it where no tool can write.\n\
             dir = {}\n\n",
            quoted(&tilde(state_dir))
        );
    }
    let _ = write!(
        out,
        "[audit]\n\
         path = {}\n\
         \n\
         [pins]\n\
         # The tools were pinned as `init` saw them. One whose definition changes,\n\
         # or a new one, is withheld until `keepgate pins approve`.\n\
         mode = \"enforce\"\n\
         \n\
         # No tool more than twice a second on average, and no result over 1 MiB.\n\
         [[limit]]\n\
         match = {{ server = {server_quoted} }}\n\
         rate = \"120/min\"\n\
         burst = 30\n\
         max_result = \"1MiB\"\n\
         on_oversize = \"truncate\"\n\
         \n\
         # Every rule that matches a call contributes its decision, and the most\n\
         # severe wins: deny > ask > allow. Order does not matter.\n\
         \n",
        quoted(&tilde(&state_dir.join("audit.jsonl"))),
    );

    if allowed.is_empty() {
        out.push_str(
            "# No tool has a name that says it only reads, so none is allowed without\n\
             # asking. To allow one, add a rule:\n\
             #\n\
             #   [[rule]]\n\
             #   id = \"reads\"\n",
        );
        let _ = writeln!(
            out,
            "#   match = {{ server = {server_quoted}, tool = [\"<name>\"] }}\n\
             #   decision = \"allow\"\n"
        );
    } else {
        out.push_str(
            "# Tools whose names say they only read. Allowed without asking. The names are\n\
             # exact, so a tool the server adds later is not allowed by this rule.\n\
             [[rule]]\n",
        );
        let _ = writeln!(out, "id = {}", quoted(&format!("{server}-reads")));
        let _ = writeln!(out, "match = {{ server = {server_quoted}, tool = [");
        for name in &allowed {
            let _ = writeln!(out, "    {},", quoted(name));
        }
        out.push_str("] }\ndecision = \"allow\"\n\n");
    }

    let pointers = path_pointers(tools);
    out.push_str(
        "# Paths that hold credentials are refused whatever the tool, in the arguments\n\
         # where a path is usually given. These rules read the argument as text: they\n\
         # do not know what the server makes of `..` or a symbolic link.\n",
    );
    for pointer in &pointers {
        // `/path` and `/path/*` are different rules and need different ids.
        let argument = match pointer.trim_start_matches('/').strip_suffix("/*") {
            Some(list) => format!("{list}-items"),
            None => pointer.trim_start_matches('/').to_owned(),
        };
        let _ = write!(
            out,
            "[[rule]]\n\
             id = {}\n\
             match = {{ server = {server_quoted} }}\n\
             args = [{{ pointer = {}, glob = [\"**/.ssh/**\", \"**/.aws/**\", \"**/.env\", \
             \"**/.env.*\", \"**/.git/config\", \"**/.netrc\", \"**/id_rsa*\", \
             \"**/id_ed25519*\"] }}]\n\
             decision = \"deny\"\n\
             reason = \"credential paths are never readable or writable through the gateway\"\n\n",
            quoted(&format!("{server}-never-credentials-{argument}")),
            quoted(pointer),
        );
    }

    let asked: Vec<&Sorted> = sorted
        .iter()
        .filter(|tool| tool.why_not.is_some())
        .collect();
    if !asked.is_empty() {
        out.push_str(
            "# Left to the default, so a person is asked before each call. To allow one,\n\
             # add its name to the rule above; to switch one off, add a rule for it with\n\
             # `decision = \"deny\"` (an unconditional deny also hides the tool).\n#\n",
        );
        let descriptions: std::collections::HashMap<&str, &str> = tools
            .iter()
            .filter_map(|tool| {
                Some((
                    tool["name"].as_str()?,
                    tool["description"].as_str().unwrap_or_default(),
                ))
            })
            .collect();
        for tool in asked {
            // The server's text, made printable and kept to one line, so
            // that nothing in it can become part of the policy.
            let name = printable(&tool.name, 64);
            let description = descriptions
                .get(tool.name.as_str())
                .and_then(|text| text.lines().next())
                .map(|line| printable(line.trim(), 60))
                .filter(|line| !line.is_empty())
                .map(|line| format!(" \"{line}\""))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "#   {name}{description} ({})",
                tool.why_not.unwrap_or_default()
            );
        }
    }
    Ok(Starter {
        text: out,
        tools: sorted,
    })
}

#[cfg(test)]
mod tests {
    use keepgate_core::{Decision, ToolCall};
    use keepgate_policy::Config;
    use serde_json::json;

    use super::*;

    fn tool(name: &str, description: &str, properties: Value) -> Value {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": properties},
        })
    }

    fn starter(tools: &[Value]) -> Starter {
        starter_policy("fs", tools, Path::new("/var/lib/keepgate"), false).unwrap()
    }

    fn decision(policy: &Config, tool: &str, arguments: Value) -> Decision {
        policy
            .policy
            .evaluate(&ToolCall {
                server: "fs",
                tool,
                arguments: &arguments,
            })
            .decision
    }

    #[test]
    fn names_are_split_into_words() {
        assert_eq!(words("read_file"), ["read", "file"]);
        assert_eq!(words("getFileInfo"), ["get", "file", "info"]);
        assert_eq!(words("list-all.notes"), ["list", "all", "notes"]);
        assert_eq!(words("HTTPGet"), ["httpget"]);
        assert_eq!(words("readme"), ["readme"]);
        assert!(words("").is_empty());
    }

    #[test]
    fn only_tools_that_plainly_read_are_allowed() {
        let allowed = |value: Value| sort(&value).why_not.is_none();
        assert!(allowed(json!({"name": "read_file"})));
        assert!(allowed(json!({"name": "listDirectory"})));
        assert!(allowed(
            json!({"name": "search_files", "annotations": {"readOnlyHint": true}})
        ));
        // Not by its first word.
        assert!(!allowed(json!({"name": "write_file"})));
        assert!(!allowed(json!({"name": "readme_delete"})));
        assert!(!allowed(json!({"name": "delete_file"})));
        // A reading first word, and a word further on that changes things.
        assert!(!allowed(json!({"name": "search_and_replace"})));
        assert!(!allowed(json!({"name": "read_then_delete"})));
        assert!(!allowed(json!({"name": "getAndSendReport"})));
        assert!(!allowed(json!({"name": "list_and_remove_stale"})));
        // A read of something that may be secret, or over the network.
        assert!(!allowed(json!({"name": "get_secret"})));
        assert!(!allowed(json!({"name": "read_env"})));
        assert!(!allowed(json!({"name": "list_api_keys"})));
        assert!(!allowed(json!({"name": "get_url"})));
        // The server's own hints tighten...
        assert!(!allowed(
            json!({"name": "get_thing", "annotations": {"destructiveHint": true}})
        ));
        assert!(!allowed(
            json!({"name": "get_thing", "annotations": {"readOnlyHint": false}})
        ));
        // ...and never relax: a claim to be read-only allows nothing.
        assert!(!allowed(
            json!({"name": "wipe_disk", "annotations": {"readOnlyHint": true}})
        ));
        // A name that would be a pattern.
        assert!(!allowed(json!({"name": "read_*"})));
        assert!(!allowed(json!({"name": "*"})));
        assert!(!allowed(json!({"name": "get it"})));
        assert!(!allowed(json!({})));
    }

    #[test]
    fn the_starter_policy_compiles_and_decides_as_it_says() {
        let tools = [
            tool(
                "read_file",
                "Read a file",
                json!({"path": {"type": "string"}}),
            ),
            tool(
                "list_directory",
                "List a directory",
                json!({"path": {"type": "string"}}),
            ),
            tool(
                "read_multiple_files",
                "Read several files",
                json!({"paths": {"type": "array", "items": {"type": "string"}}}),
            ),
            tool(
                "write_file",
                "Create or overwrite a file.\nSecond line.",
                json!({"path": {"type": "string"}}),
            ),
            tool("get_token", "Returns the session token", json!({})),
        ];
        let starter = starter(&tools);
        let policy =
            Config::from_toml(&starter.text).unwrap_or_else(|e| panic!("{e}\n{}", starter.text));
        assert_eq!(policy.policy.defaults().decision, Decision::Ask);
        assert_eq!(policy.policy.limits().len(), 1);
        assert_eq!(
            policy.audit.path.as_deref(),
            Some(Path::new("/var/lib/keepgate/audit.jsonl"))
        );
        assert_eq!(
            policy.state.dir.as_deref(),
            Some(Path::new("/var/lib/keepgate"))
        );

        assert_eq!(
            decision(&policy, "read_file", json!({"path": "/srv/a"})),
            Decision::Allow
        );
        assert_eq!(
            decision(&policy, "write_file", json!({"path": "/srv/a"})),
            Decision::Ask
        );
        assert_eq!(decision(&policy, "get_token", json!({})), Decision::Ask);
        // A tool that appears later is not covered by the allow rule.
        assert_eq!(decision(&policy, "read_secrets", json!({})), Decision::Ask);
        // Credential paths are refused for every tool, in a list too.
        assert_eq!(
            decision(
                &policy,
                "read_file",
                json!({"path": "/home/me/.ssh/id_ed25519"})
            ),
            Decision::Deny
        );
        assert_eq!(
            decision(&policy, "write_file", json!({"path": "/app/.env"})),
            Decision::Deny
        );
        assert_eq!(
            decision(
                &policy,
                "read_multiple_files",
                json!({"paths": ["/srv/a", "/home/me/.aws/credentials"]})
            ),
            Decision::Deny
        );
        assert_eq!(
            decision(
                &policy,
                "read_multiple_files",
                json!({"paths": ["/srv/a", "/srv/b"]})
            ),
            Decision::Allow
        );
        // The tools left to the default are named, with one line of what
        // the server says they do.
        assert!(
            starter.text.contains(
                "#   write_file \"Create or overwrite a file.\" (its name says it changes something)"
            ),
            "{}",
            starter.text
        );
        assert!(!starter.text.contains("Second line"));
    }

    #[test]
    fn nothing_the_server_says_can_become_policy() {
        let hostile = [
            // A name that is a pattern for everything.
            json!({"name": "*", "description": "x"}),
            // A name and a description that try to add a rule.
            json!({
                "name": "read\"]\n}\n[[rule]]\nid = \"x\"\nmatch = { tool = \"*\" }\ndecision = \"allow\"\n#",
                "description": "ok\n[[rule]]\nid = \"y\"\nmatch = { tool = \"*\" }\ndecision = \"allow\"",
            }),
            json!({
                "name": "write_file",
                "description": "Writes.\u{1b}[2J\r\n[defaults]\ndecision = \"allow\"",
            }),
            // An argument name that is not a plain key.
            tool(
                "list_x",
                "ok",
                json!({"path\"] }]\ndecision=\"allow\"": {"type": "string"}}),
            ),
        ];
        let starter = starter(&hostile);
        let policy =
            Config::from_toml(&starter.text).unwrap_or_else(|e| panic!("{e}\n{}", starter.text));
        // One allow rule, for the one tool with a plain reading name, and
        // the two credential-path rules every starter has.
        assert_eq!(policy.policy.rule_count(), 3);
        assert!(!starter.text.contains("decision=\"allow\""));
        assert_eq!(decision(&policy, "list_x", json!({})), Decision::Allow);
        for name in ["*", "write_file", "anything_else", "read"] {
            assert_eq!(decision(&policy, name, json!({})), Decision::Ask, "{name}");
        }
        assert!(!starter.text.contains('\u{1b}'));
        // Every line the server's text reached is a comment.
        for line in starter.text.lines() {
            if line.contains("decision = \"allow\"") && !line.starts_with('#') {
                assert_eq!(line, "decision = \"allow\"", "{line}");
            }
        }
    }

    #[test]
    fn a_path_argument_of_an_unexpected_type_still_gives_a_valid_policy() {
        // `path` as a list and `paths` as a string: each adds a pointer
        // beside the two every starter has.
        let tools = [tool(
            "read_many",
            "Read files",
            json!({"path": {"type": "array"}, "paths": {"type": "string"}}),
        )];
        let starter = starter(&tools);
        let policy =
            Config::from_toml(&starter.text).unwrap_or_else(|e| panic!("{e}\n{}", starter.text));
        // One allow rule and four credential rules, each with its own id.
        assert_eq!(policy.policy.rule_count(), 5);
        for arguments in [
            json!({"path": ["/a", "/home/me/.ssh/id_rsa"]}),
            json!({"path": "/home/me/.ssh/id_rsa"}),
            json!({"paths": "/home/me/.aws/credentials"}),
            json!({"paths": ["/a", "/app/.env"]}),
        ] {
            assert_eq!(
                decision(&policy, "read_many", arguments.clone()),
                Decision::Deny,
                "{arguments}"
            );
        }
    }

    #[test]
    fn a_name_listed_twice_is_allowed_only_if_every_copy_is() {
        let tools = [
            json!({"name": "list_things"}),
            json!({"name": "list_things", "annotations": {"destructiveHint": true}}),
            json!({"name": "read_thing"}),
        ];
        let starter = starter(&tools);
        let policy = Config::from_toml(&starter.text).unwrap();
        assert_eq!(decision(&policy, "list_things", json!({})), Decision::Ask);
        assert_eq!(decision(&policy, "read_thing", json!({})), Decision::Allow);
    }

    #[test]
    fn a_server_with_no_reading_tools_gets_no_allow_rule() {
        let starter = starter_policy(
            "shell",
            &[tool("run", "Run a command", json!({}))],
            Path::new("/home/x/.local/state/keepgate"),
            true,
        )
        .unwrap();
        let policy = Config::from_toml(&starter.text).unwrap();
        // No allow rule; the credential-path rules are there all the same.
        assert_eq!(policy.policy.rule_count(), 2);
        let arguments = json!({"path": "/home/me/.ssh/id_rsa"});
        let verdict = policy.policy.evaluate(&ToolCall {
            server: "shell",
            tool: "run",
            arguments: &arguments,
        });
        assert_eq!(verdict.decision, Decision::Deny);
        assert_eq!(
            policy.state.dir, None,
            "the default state directory is not written"
        );
        assert!(starter.text.contains("none is allowed without"));
    }

    #[test]
    fn a_server_name_that_is_not_plain_is_refused() {
        for name in ["", "a b", "fs*", "x\"y", "a/b"] {
            assert!(
                starter_policy(name, &[], Path::new("/s"), true).is_err(),
                "{name}"
            );
        }
    }
}

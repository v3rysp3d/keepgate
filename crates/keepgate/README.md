# keepgate

A security gateway for the [Model Context Protocol](https://modelcontextprotocol.io), written in Rust on the official SDK ([`rmcp`](https://github.com/modelcontextprotocol/rust-sdk)).

keepgate sits between an MCP client and an MCP server. Every tool call passes through a policy that can allow it, deny it, or stop and ask a human. Arguments, results and tool descriptions are scanned for secrets and for text that reads as instructions to the model, and every decision is written to a hash-chained audit log.

```
client ──stdio──▶ keepgate run ──stdio──▶ server process
```

> **Status: pre-alpha.** It has not been reviewed by anyone outside the project. Do not rely on it to protect anything yet.

## Install

```bash
cargo install keepgate
```

Then put it in front of a server by making `keepgate` the command in your client's MCP configuration and moving the original command after `--`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "keepgate",
      "args": ["run", "--config", "keepgate.toml", "--server", "fs", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

The policy file, the approval channels, the scanners and the audit log are described in the [README in the repository](https://github.com/v3rysp3d/keepgate#readme).

## What it does not do

- **It is not a sandbox.** A server process can still read files and open sockets on its own.
- **It does not see an agent's built-in tools.** A coding agent's own shell, file-edit and web-fetch tools do not travel over MCP and never reach keepgate.
- **It is not egress control.**
- **Its scanning is heuristic and will miss things.** The measured detection and false-positive rates, with confidence intervals, are in [SCORECARD.md](https://github.com/v3rysp3d/keepgate/blob/main/SCORECARD.md), and the cases that get through are listed in [KNOWN_MISSES.md](https://github.com/v3rysp3d/keepgate/blob/main/KNOWN_MISSES.md).

Reporting a vulnerability: [SECURITY.md](https://github.com/v3rysp3d/keepgate/blob/main/SECURITY.md).

Licence: Apache-2.0.

mcp-name: io.github.v3rysp3d/keepgate

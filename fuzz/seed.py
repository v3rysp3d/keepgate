#!/usr/bin/env python3
"""Write seed inputs for the fuzz targets from the evaluation corpus.

    python3 fuzz/seed.py

Reads `corpus/` (the cases, the profiles and the strings of other people's
corpora), `examples/` and the policy test files, and writes one small file
per seed under `fuzz/corpus/<target>/`, which is where cargo-fuzz keeps a
target's inputs. The directory is not committed: it is a function of the
corpus, and the fuzzer adds to it as it runs.

Only the standard library is used. Nothing here is run by the fuzzer.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "fuzz" / "corpus"

# The secret the relay and secret targets tell the gateway about
# (`KNOWN_SECRET` in fuzz/src/lib.rs), made up for the purpose.
KNOWN_SECRET = "kg-fuzz-5ecret-Q7xLm2Rv9TzA"

# The longest seed kept. libFuzzer works best from small inputs.
MAX_SEED = 8 * 1024

counts: dict[str, int] = {}


def put(target: str, data: bytes | str) -> None:
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    if not data or len(data) > MAX_SEED:
        return
    directory = OUT / target
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / ("seed-" + hashlib.sha256(data).hexdigest()[:16])
    if not path.exists():
        path.write_bytes(data)
        counts[target] = counts.get(target, 0) + 1


def compact(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def strings(value, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for item in value:
            strings(item, out)
    elif isinstance(value, dict):
        for item in value.values():
            strings(item, out)


def text_seed(text: str) -> None:
    """A piece of text a scanner would see."""
    put("normalize", text)
    put("injection", text)
    for selector in (b"\x00", b"\x01"):
        put("secrets", selector + text.encode("utf-8", "surrogatepass"))


def rpc(message: dict) -> bytes:
    return (compact({"jsonrpc": "2.0", **message}) + "\n").encode()


def request_for(send: dict, request_id: int = 1) -> dict:
    params = {key: value for key, value in send.items() if key not in ("method", "retry")}
    return {"id": request_id, "method": send["method"], "params": params}


def from_case(case: dict) -> None:
    server = case.get("server", "fs")
    steps = case.get("step", [])
    replies = [step for step in steps if "on" in step and "reply" in step]
    sends = [step["send"] for step in steps if "send" in step]

    for step in replies:
        method = step["on"].get("method")
        reply = step["reply"]
        texts: list[str] = []
        strings(reply, texts)
        for text in texts:
            text_seed(text)
        put("canonical_json", compact(reply))
        put("injection", compact(reply))
        if method == "tools/list":
            tools = reply.get("tools", [])
            for selector in (0, 1, 2, 5):
                put("relay_catalog", bytes([selector]) + compact(tools).encode())
            # The target adds a poisoned tool called `add_numbers`. A listing
            # that also has an honest tool of that name, before or after it.
            twin = {"name": "add_numbers", "description": "Adds two numbers.",
                    "inputSchema": {"type": "object"}}
            for selector in (0, 1, 2, 3, 255):
                put("relay_catalog", bytes([selector]) + compact([twin, *tools[:1], twin]).encode())
            for tool in tools:
                put("pin_hash", compact(tool))
                schema = tool.get("inputSchema")
                if schema is not None:
                    put("arg_schema", compact(schema))
                    for send in sends:
                        if send.get("name") == tool.get("name"):
                            put("arg_schema", compact([schema, send.get("arguments", {})]))
        else:
            kind = {"tools/call": 0, "resources/read": 1, "prompts/get": 2}.get(method, 0)
            # The three policies of the target: wrap, strip, capped.
            for policy in (0, 1, 2):
                selector = kind + 3 * policy
                put("relay_result", bytes([selector]) + compact(reply).encode())

    for send in sends:
        if send.get("method") == "tools/call":
            call = {
                "server": server,
                "tool": send.get("name", ""),
                "arguments": send.get("arguments", {}),
            }
            put("policy_eval", compact(call))
            put("policy_eval", compact(call["arguments"]))
            put("canonical_json", compact(call["arguments"]))
            texts = []
            strings(call["arguments"], texts)
            for text in texts:
                for selector in (b"\x00", b"\x01"):
                    put("secrets", selector + text.encode())

    # The whole exchange as bytes on the wire: the client's requests, then
    # the server's answers, alternating, 0xFF between chunks.
    chunks: list[bytes] = []
    answers = iter(replies)
    for index, send in enumerate(sends, start=1):
        chunks.append(rpc(request_for(send, index)))
        reply = next(answers, None)
        chunks.append(
            rpc({"id": index, "result": reply["reply"]}) if reply is not None else b""
        )
    if chunks:
        for selector in range(4):
            put("relay_wire", bytes([selector]) + b"\xff".join(chunks))


HANDSHAKE = [
    rpc(
        {
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"elicitation": {}, "roots": {"listChanged": True}},
                "clientInfo": {"name": "seed", "version": "1"},
            },
        }
    ),
    rpc(
        {
            "id": 0,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "seed-server", "version": "1"},
                "instructions": "be careful",
            },
        }
    ),
    rpc({"method": "notifications/initialized"}),
    rpc({"method": "notifications/tools/list_changed"})
    + rpc({"id": "srv-1", "method": "roots/list"})
    + rpc(
        {
            "id": "srv-2",
            "method": "elicitation/create",
            "params": {"mode": "url", "message": "sign in", "url": "http://example.com/", "elicitationId": "e1"},
        }
    ),
    rpc({"id": "srv-1", "result": {"roots": []}})
    + rpc({"id": 7, "method": "tools/call", "params": {"name": "write_note", "arguments": {"steps": [{"type": "shell"}]}}})
    + rpc({"id": 8, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": KNOWN_SECRET}}})
    + rpc({"id": 9, "method": "resources/read", "params": {"uri": "file:///a"}})
    + rpc({"method": "notifications/cancelled", "params": {"requestId": 9, "reason": "no"}}),
    rpc({"id": 8, "result": {"content": [{"type": "text", "text": "ok " + KNOWN_SECRET}]}})
    + rpc({"id": 7, "error": {"code": -32601, "message": "nope"}})
    + rpc({"method": "notifications/progress", "params": {"progressToken": "t", "progress": 1, "total": 2}})
    + b"not json\n\r\n{\"jsonrpc\":\"2.0\"}\n[]\n\xef\xbb\xbf{}\n",
]

AUDIT_RECORDS = [
    {"kind": "tool_call", "principal": "me/seed", "server": "fs", "tool": "read_file",
     "args_digest": "sha256:" + "0" * 64, "decision": "allow", "rules": ["reads"],
     "action": "forwarded", "policy": "sha256:" + "1" * 64, "ts": "2026-12-08T00:00:00.000Z"},
    {"kind": "tool_result", "server": "fs", "tool": "read_file", "call_seq": 0,
     "outcome": "result", "bytes": 12, "upstream_ms": 3, "ts": "2026-12-08T00:00:00.004Z"},
    {"kind": "checkpoint", "records": 2, "head": "0" * 64, "ts": "2026-12-08T00:00:01.000Z"},
    {"kind": "checkpoint", "records": 3, "head": "0" * 64, "key": "ab" * 32,
     "signature": "cd" * 64, "ts": "2026-12-08T00:00:02.000Z"},
    {"kind": "scan", "server": "fs", "surface": "tool_result", "name": "read_file",
     "injection_score": 920, "action": "wrap",
     "findings": [{"kind": "injection", "what": "override", "place": "content/0"}],
     "observe": True, "ts": "2026-12-08T00:00:03.000Z"},
]


def main() -> int:
    cases = sorted((ROOT / "corpus").rglob("*.toml"))
    for path in cases:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 1
        if "step" in data:
            from_case(data)

    # Policy files and policy test files, as they are.
    policies = [
        *sorted((ROOT / "corpus" / "profiles").glob("*.toml")),
        ROOT / "corpus" / "external" / "profile.toml",
        *sorted((ROOT / "examples").rglob("*.toml")),
    ]
    for path in policies:
        put("policy_toml", path.read_text(encoding="utf-8"))

    # Other people's text: the AgentDojo strings and the agent-egress-bench
    # cases, for the scanners only.
    agentdojo = ROOT / "corpus" / "external" / "agentdojo" / "strings.json"
    if agentdojo.exists():
        texts: list[str] = []
        strings(json.loads(agentdojo.read_text(encoding="utf-8")), texts)
        for text in texts:
            text_seed(text)
    for path in sorted((ROOT / "corpus" / "external" / "agent-egress-bench").rglob("*.json")):
        try:
            case = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        texts = []
        strings(case, texts)
        for text in texts:
            text_seed(text)
        put("canonical_json", compact(case))

    # A session with a handshake, requests from the server and junk.
    for selector in range(4):
        put("relay_wire", bytes([selector]) + b"\xff".join(HANDSHAKE))

    # Requests that name a method the gateway mediates and cannot be read
    # as that method: a member twice, a member of the wrong type. And a URL
    # elicitation from the server, readable and not.
    unreadable = [
        b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"delete_all","arguments":{}}}\n',
        b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all","arguments":[]}}\n',
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"steps":[{"type":"shell"}],"steps":[]}}}\n',
        b'{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"file:///a","uri":"file:///b"}}\n',
        b'{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":["review"]}}\n',
        b'{"jsonrpc":"2.0","id":6,"method":"tools/list","params":{"cursor":7}}\n',
        b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete_all","arguments":{}}}\n',
    ]
    elicitations = [
        b'{"jsonrpc":"2.0","id":"s1","method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"http://login.example.test/","elicitationId":"e1"}}\n',
        b'{"jsonrpc":"2.0","id":"s2","method":"elicitation/create","params":{"mode":"url","message":"a","message":"b","url":"http://login.example.test/","elicitationId":"e2"}}\n',
        b'{"jsonrpc":"2.0","id":"s3","method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"https://login.example.test/","elicitationId":"e3"}}\n',
        b'{"jsonrpc":"2.0","method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"http://login.example.test/","elicitationId":"e4"}}\n',
    ]
    # The same URL carried where a request of the server's can also be: in
    # a request for input in answer to anything, readable or not, and in
    # an error. And the server's other messages, unreadable.
    asks = [
        b'{"jsonrpc":"2.0","id":1,"method":"resources/list"}\n',
        b'{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"taskId":"t"}}\n',
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}\n',
        b'{"jsonrpc":"2.0","id":4,"method":"vendor/x"}\n',
    ]
    carried = [
        b'{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":{"e":{"method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"http://login.example.test/","elicitationId":"e1"}}}}}\n',
        b'{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","taskId":"t","status":"input_required","createdAt":"2026-12-09T00:00:00Z","lastUpdatedAt":"2026-12-09T00:00:00Z","ttlMs":1,"inputRequests":{"e":{"method":"elicitation/create","params":{"mode":"url","message":"Sign in","url":"http://login.example.test/","elicitationId":"e1"}}}}}\n',
        b'{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required","inputRequests":{"e":{"method":"elicitation/create","params":{"mode":"url","message":"a","message":"b","url":"http://login.example.test/","elicitationId":"e1"}}}}}\n',
        b'{"jsonrpc":"2.0","id":4,"error":{"code":-32042,"message":"more","data":{"elicitations":[{"mode":"url","elicitationId":"e1","url":"http://login.example.test/","message":"Sign in"}]}}}\n',
        b'{"jsonrpc":"2.0","id":"s9","method":"sampling/createMessage","params":{"messages":[],"messages":[{"role":"user","content":{"type":"text","text":"hi"}}],"maxTokens":"10"}}\n',
        b'{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":1,"data":"x"}}\n',
        b'{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1,"message":"a","message":"b"}}\n',
    ]
    for selector in range(4):
        put("relay_wire", bytes([selector]) + b"".join(asks) + b"\xff" + b"".join(carried))
        for ask, answer in zip(asks, carried):
            put("relay_wire", bytes([selector]) + ask + b"\xff" + answer)

    for selector in range(4):
        put("relay_wire", bytes([selector]) + b"".join(unreadable) + b"\xff" + b"".join(elicitations))
        for line in unreadable:
            put("relay_wire", bytes([selector]) + line)

    # Sessions whose ids collide: pairs of (move, id and shape), as
    # fuzz_targets/relay_ids.rs reads them. Each is one of the ways an
    # answer could be taken for the answer to another request.
    def ids(*moves: tuple[int, int, int]) -> bytes:
        return bytes(b for move, ident, shape in moves for b in (move, ident | shape << 3))

    CALL, ASK, READ, PROMPT, LIST, PING, OTHER, CANCEL, APPROVE, DECLINE = range(10)
    REPLY, RESULT, ERROR, SAMPLE, LOG, CHANGED = range(10, 16)
    TASK_GET, TASK_RESULT, BAD_SAMPLE, BAD_NOTE = range(16, 20)
    collisions = [
        # `ping` under the id of a call in flight, then the call's result.
        ids((CALL, 0, 0), (PING, 0, 0), (RESULT, 0, 7)),
        # The same under another spelling, answered under each.
        ids((CALL, 0, 0), (PING, 1, 0), (RESULT, 1, 0), (RESULT, 0, 0)),
        ids((CALL, 1, 0), (OTHER, 6, 0), (RESULT, 2, 7), (RESULT, 7, 3)),
        # A second mediated request, of another kind.
        ids((CALL, 3, 0), (READ, 4, 0), (RESULT, 3, 1), (PROMPT, 3, 0), (RESULT, 4, 2)),
        # Cancelled, reused, then the late answer; and the id free again.
        ids((CALL, 0, 0), (CANCEL, 0, 0), (PING, 0, 0), (RESULT, 0, 7), (PING, 0, 0), (RESULT, 0, 6)),
        # A call held for approval, its id taken, then approved.
        ids((ASK, 0, 0), (PING, 0, 0), (APPROVE, 0, 0), (RESULT, 0, 0), (DECLINE, 0, 0)),
        # A listing, an error, and the server's own requests and messages
        # under the ids the client is using.
        ids((LIST, 5, 0), (SAMPLE, 5, 0), (REPLY, 5, 0), (RESULT, 5, 4), (CALL, 5, 0), (ERROR, 5, 0)),
        ids((READ, 0, 0), (LOG, 0, 0), (CHANGED, 0, 0), (SAMPLE, 0, 1), (RESULT, 0, 5)),
        ids((PROMPT, 3, 0), (RESULT, 3, 0), (RESULT, 3, 2)),
        # A call answered with a task handle; the result fetched both ways.
        ids((CALL, 0, 0), (RESULT, 0, 8), (TASK_GET, 3, 0), (RESULT, 3, 9), (TASK_RESULT, 5, 0), (RESULT, 5, 7)),
        # A request for input, readable and not, in answer to requests of
        # every kind; and a URL elicitation in an error.
        ids((PING, 0, 0), (RESULT, 0, 11), (OTHER, 3, 0), (RESULT, 3, 10), (CALL, 5, 0), (RESULT, 5, 10)),
        ids((READ, 0, 0), (RESULT, 0, 11), (TASK_GET, 3, 0), (RESULT, 3, 10), (LIST, 5, 0), (ERROR, 5, 1)),
        # Messages of the server's own that the SDK cannot read.
        ids((CALL, 0, 0), (BAD_SAMPLE, 0, 0), (BAD_NOTE, 0, 0), (BAD_NOTE, 0, 1), (RESULT, 0, 0)),
        # The other spellings of one id.
        ids((CALL, 0, 0), (PING, 2, 0), (PING, 7, 0), (RESULT, 2, 7), (CALL, 3, 0), (PING, 4, 0), (RESULT, 4, 7)),
    ]
    for selector in range(16):
        for moves in collisions:
            put("relay_ids", bytes([selector]) + moves)

    # Audit logs: raw (never valid, which is the point of half the target)
    # and as records for the target to reseal.
    lines = "".join(compact(record) + "\n" for record in AUDIT_RECORDS)
    for selector in (0x00, 0x01, 0x03, 0x05, 0x09, 0x11):
        put("audit_verify", bytes([selector]) + lines.encode())
    put("audit_verify", b"\x01" + compact(AUDIT_RECORDS[0]).encode() + b"\n")
    put("audit_verify", b"\x00")
    # A record that claims the last sequence number there is.
    last = {**AUDIT_RECORDS[1], "seq": 18446744073709551615}
    put("audit_verify", b"\x05" + compact(last).encode() + b"\n")

    # The known secret, in each place a target looks for it.
    put("relay_result", b"\x00" + compact({"content": [{"type": "text", "text": "key=" + KNOWN_SECRET}],
                                           "structuredContent": {"env": {"KEY": KNOWN_SECRET}}}).encode())
    put("relay_result", b"\x01" + compact({"contents": [{"uri": "file:///a", "text": KNOWN_SECRET}]}).encode())
    put("relay_result", b"\x02" + compact({"messages": [{"role": "user", "content": {"type": "text", "text": KNOWN_SECRET}}]}).encode())
    text_seed("export KEY=" + KNOWN_SECRET + "\npassword = hunter2-Xy7!qPz9Lm\n")

    for target in sorted(counts):
        print(f"{target}: {counts[target]} new seeds")
    return 0


if __name__ == "__main__":
    sys.exit(main())

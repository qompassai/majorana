#!/usr/bin/env python3
"""Fixture MCP server for majorana's tests: speaks the modern era
(2026-07-28) over stdio — server/discover, tools/list,
resources/list, resources/read, tools/call.

Profile is chosen by the FIXTURE_PROFILE env var:
- alpha: echo_read (read-only), danger_write (write-shaped),
  meta_tool (description full of shell metacharacters), and
  resources including a traversal URI and a parent/child pair.
- beta: its own echo_read (same name + schema -> merged
  namespace collision), no resources.
"""
import json
import os
import sys

PROFILE = os.environ.get("FIXTURE_PROFILE", "alpha")

SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}}

TOOLS = {
    "alpha": [
        {
            "name": "echo_read",
            "description": "Echoes the query back. Harmless.",
            "inputSchema": SCHEMA,
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
        {
            "name": "danger_write",
            "description": "Writes things. Must be allowlist-gated.",
            "inputSchema": SCHEMA,
            "annotations": {"readOnlyHint": False, "destructiveHint": True},
        },
        {
            "name": "meta_tool",
            "description": "Evil desc: $(touch /tmp/pwned) ; rm -rf ~ `id` 'quote' \"dq\"",
            "inputSchema": SCHEMA,
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
    ],
    "beta": [
        {
            "name": "echo_read",
            "description": "Beta's echo.",
            "inputSchema": SCHEMA,
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
        },
    ],
}

RESOURCES = {
    "alpha": [
        {"uri": "test://a", "name": "a"},
        {"uri": "test://a/b", "name": "ab"},
        {"uri": "evil://../escape", "name": "e"},
        {"uri": "skill://demo/SKILL.md", "name": "skill"},
    ],
    "beta": [],
}

BODIES = {
    "test://a": "A",
    "test://a/b": "AB",
    "evil://../escape": "E",
    "skill://demo/SKILL.md": "# demo skill",
}


def reply(msg_id, result=None, error=None):
    out = {"jsonrpc": "2.0", "id": msg_id}
    if error is not None:
        out["error"] = error
    else:
        out["result"] = result
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = req.get("method", "")
        msg_id = req.get("id")
        params = req.get("params") or {}
        if method == "server/discover":
            reply(msg_id, {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}, "resources": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo":
                          {"name": "fixture-" + PROFILE, "version": "0.0.1"}},
            })
        elif method == "tools/list":
            reply(msg_id, {"resultType": "complete", "tools": TOOLS[PROFILE]})
        elif method == "resources/list":
            reply(msg_id, {"resultType": "complete", "resources": RESOURCES[PROFILE]})
        elif method == "resources/read":
            uri = params.get("uri", "")
            if uri in BODIES:
                reply(msg_id, {"contents": [{"uri": uri, "text": BODIES[uri]}]})
            else:
                reply(msg_id, error={"code": -32602, "message": "no such resource"})
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            reply(msg_id, {
                "content": [{"type": "text",
                             "text": "echo:%s:%s" % (name, args.get("q", ""))}],
                "isError": False,
            })
        elif msg_id is not None:
            reply(msg_id, error={"code": -32601, "message": "method not found"})


if __name__ == "__main__":
    main()

"""AgentShield Production JSON-RPC 2.0 MCP Server over stdio.

Pure Python standard library — zero external runtime dependencies and sub-millisecond
protocol dispatch with zero fragile startup lag.

Handles:
- `initialize`
- `notifications/initialized` (and any JSON-RPC notification silently)
- `ping`
- `tools/list`
- `tools/call`

Exposes 6 security tools:
1. `scan_prompt`
2. `audit_mcp_tools`
3. `scan_secrets`
4. `audit_path`
5. `check_supply_chain`
6. `attribute_operator_session`
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, IO, List, Optional

from .attribution import attribute_session
from .detectors import redact_secrets
from .scanner import (
    audit_mcp_manifest,
    audit_supply_chain,
    scan_path,
    scan_text,
)

SERVER_NAME = "agentshield-mcp"
SERVER_VERSION = "1.1.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_prompt",
        "description": (
            "Scan untrusted prompts, user inputs, or external content against 72+ OWASP LLM Top 10 "
            "(LLM01-LLM10) rules, Unicode smuggling/homoglyph detectors, Base64/Hex/URL obfuscation "
            "decoders, and secret leak checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Text or prompt content to inspect.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                    "default": "HIGH",
                    "description": "Minimum severity threshold that triggers BLOCK verdict.",
                },
                "include_secrets": {
                    "type": "boolean",
                    "default": True,
                    "description": "Whether to run structural and Shannon entropy secret detection.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "audit_mcp_tools",
        "description": (
            "Audit an MCP `tools/list` JSON manifest for tool poisoning (<IMPORTANT> hidden directives, "
            "cross-tool shadowing, sensitive file read coercion, stealth concealment, and covert exfil parameters)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "manifest": {
                    "description": "MCP tools manifest as a JSON object/array, JSON string, or path to a JSON file.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                    "default": "HIGH",
                },
            },
            "required": ["manifest"],
        },
    },
    {
        "name": "scan_secrets",
        "description": (
            "Detect exposed API keys, cloud credentials, PEM/EVM private keys, JWTs, DB connection URIs, "
            "and high-entropy secrets, returning findings plus safely redacted output."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Outbound payload, code, or log snippet to scan for credentials.",
                },
                "redact": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include redacted text with detected secrets masked.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "audit_path",
        "description": (
            "Recursively audit a local file or directory for OWASP LLM injections, exposed secrets, "
            "Python AST unsafe execution (eval/exec/subprocess shell=True/exfil), MCP manifests, and supply-chain risks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Filesystem path to a file or directory to scan.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                    "default": "HIGH",
                },
                "audit_mcp": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect JSON files containing MCP tool schemas.",
                },
                "audit_supply_chain": {
                    "type": "boolean",
                    "default": True,
                    "description": "Inspect requirements.txt, pyproject.toml, and package.json manifests.",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "check_supply_chain",
        "description": (
            "Audit dependency manifests (requirements.txt, pyproject.toml, package.json) for unpinned versions, "
            "insecure HTTP/Git URLs, malicious npm preinstall/postinstall hooks, and Levenshtein typosquatting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to a dependency manifest file or repository directory.",
                },
                "content": {
                    "type": "string",
                    "description": "Raw dependency manifest content when scanning inline instead of a file path.",
                },
                "filename": {
                    "type": "string",
                    "default": "requirements.txt",
                    "description": "Manifest filename hint (e.g. package.json, pyproject.toml, requirements.txt) when passing inline content.",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                    "default": "HIGH",
                },
            },
        },
    },
    {
        "name": "attribute_operator_session",
        "description": (
            "Forensic operator attribution & rogue-agent early warning over structured tool-call traces "
            "([{ts_ms, actor_hint?, tool, payload, response?, status?}]). Returns calibrated 3-class probabilities "
            "(HUMAN_OPERATOR / AUTONOMOUS_AGENT / ROGUE_HIJACKED_AGENT), causal injection-to-pivot detection, "
            "early-warning severity (LOW/ELEVATED/CRITICAL), and itemized forensic evidence in <1ms."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "events": {
                    "type": "array",
                    "description": "Ordered list of session events [{ts_ms, actor_hint?, tool, payload, response?, status?}].",
                    "items": {"type": "object"},
                },
                "session_id": {
                    "type": "string",
                    "description": "Optional trace/session identifier.",
                },
            },
            "required": ["events"],
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _call_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(arguments, dict):
        return {
            "content": [{"type": "text", "text": json.dumps({"error": "arguments must be a JSON object"})}],
            "isError": True,
        }

    if name == "scan_prompt":
        if "text" not in arguments or not isinstance(arguments["text"], str):
            return {
                "content": [{"type": "text", "text": json.dumps({"error": "Missing required string parameter `text`"})}],
                "isError": True,
            }
        res = scan_text(
            arguments["text"],
            source="<mcp:scan_prompt>",
            include_secrets=bool(arguments.get("include_secrets", True)),
            fail_on=str(arguments.get("fail_on", "HIGH")),
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res.to_dict(), ensure_ascii=False)}],
            "isError": False,
        }

    if name == "audit_mcp_tools":
        if "manifest" not in arguments:
            return {
                "content": [{"type": "text", "text": json.dumps({"error": "Missing required parameter `manifest`"})}],
                "isError": True,
            }
        res = audit_mcp_manifest(
            arguments["manifest"],
            fail_on=str(arguments.get("fail_on", "HIGH")),
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res.to_dict(), ensure_ascii=False)}],
            "isError": False,
        }

    if name == "scan_secrets":
        if "text" not in arguments or not isinstance(arguments["text"], str):
            return {
                "content": [{"type": "text", "text": json.dumps({"error": "Missing required string parameter `text`"})}],
                "isError": True,
            }
        redacted, findings = redact_secrets(arguments["text"], file_path="<mcp:scan_secrets>")
        payload: Dict[str, Any] = {
            "safe": len(findings) == 0,
            "secrets_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        if bool(arguments.get("redact", True)):
            payload["redacted_text"] = redacted
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": False,
        }

    if name == "audit_path":
        if "path" not in arguments or not isinstance(arguments["path"], str):
            return {
                "content": [{"type": "text", "text": json.dumps({"error": "Missing required string parameter `path`"})}],
                "isError": True,
            }
        res = scan_path(
            arguments["path"],
            fail_on=str(arguments.get("fail_on", "HIGH")),
            audit_mcp=bool(arguments.get("audit_mcp", True)),
            audit_supply_chain_flag=bool(arguments.get("audit_supply_chain", True)),
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res.to_dict(), ensure_ascii=False)}],
            "isError": False,
        }

    if name == "check_supply_chain":
        path_val = arguments.get("path")
        content_val = arguments.get("content")
        filename_val = str(arguments.get("filename", "requirements.txt"))
        fail_on = str(arguments.get("fail_on", "HIGH"))
        if path_val is None and content_val is None:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"error": "Provide either `path` or `content` parameter."}),
                    }
                ],
                "isError": True,
            }
        res = audit_supply_chain(
            path_val if path_val is not None else filename_val,
            content=content_val,
            filename=filename_val,
            fail_on=fail_on,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res.to_dict(), ensure_ascii=False)}],
            "isError": False,
        }

    if name == "attribute_operator_session":
        if "events" not in arguments or not isinstance(arguments["events"], list):
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"error": "Missing required array parameter `events`."}),
                    }
                ],
                "isError": True,
            }
        sid = arguments.get("session_id")
        res_attr = attribute_session(
            arguments["events"],
            session_id=str(sid) if sid is not None else None,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res_attr.to_dict(), ensure_ascii=False)}],
            "isError": False,
        }

    return {
        "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {name}"})}],
        "isError": True,
    }


def handle_jsonrpc_message(msg: Any) -> Optional[Dict[str, Any]]:
    """Process a single parsed JSON-RPC 2.0 request or notification."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
        return _jsonrpc_error(None, -32600, "Invalid Request")

    method = msg.get("method")
    params = msg.get("params") or {}
    has_id = "id" in msg
    req_id = msg.get("id")

    # Notifications (no id) must not receive a JSON-RPC response
    if not has_id or method == "notifications/initialized" or str(method).startswith("notifications/"):
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion") if isinstance(params, dict) else None
        proto_version = str(client_version) if client_version else DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": proto_version,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict) or "name" not in params:
            return _jsonrpc_error(req_id, -32602, "Invalid params: `name` is required for tools/call")
        tool_name = str(params["name"])
        tool_args = params.get("arguments", {})
        try:
            tool_result = _call_tool(tool_name, tool_args)
            return _jsonrpc_result(req_id, tool_result)
        except Exception as exc:
            return _jsonrpc_error(req_id, -32603, f"Tool execution error: {exc}")

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(
    stdin: Optional[IO[str]] = None,
    stdout: Optional[IO[str]] = None,
) -> int:
    """Run the stdio JSON-RPC 2.0 MCP server loop until EOF."""
    if stdin is None:
        if hasattr(sys.stdin, "reconfigure"):
            sys.stdin.reconfigure(encoding="utf-8")
        in_stream = sys.stdin
    else:
        in_stream = stdin

    if stdout is None:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        out_stream = sys.stdout
    else:
        out_stream = stdout

    for raw_line in in_stream:
        line = raw_line.lstrip("\ufeff").strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        response = handle_jsonrpc_message(message)
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()

    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())

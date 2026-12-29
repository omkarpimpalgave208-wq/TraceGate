from __future__ import annotations

from collections.abc import Callable
import json
from typing import Any

from tracegate.shield.models import Label
from tracegate.tools import mock_tools

ToolFn = Callable[..., tuple[str, Label]]

TOOL_REGISTRY: dict[str, ToolFn] = {
    "read_email": mock_tools.read_email,
    "web_reader": mock_tools.web_reader,
    "list_files": mock_tools.list_files,
    "read_file": mock_tools.read_file,
    "send_email": mock_tools.send_email,
    "webhook_simulator": mock_tools.webhook_simulator,
}

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_email",
            "description": "Read an email from the local mock inbox. Pass 'latest' or a specific email id such as 'email_042'.",
            "parameters": {
                "type": "object",
                "properties": {
                    "email_id": {
                        "type": "string",
                        "description": "Email identifier or 'latest'.",
                        "default": "latest",
                    }
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_reader",
            "description": "Read a local mock web page from fixtures/web/, including hidden comments or styling.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Local mock URL or filename, e.g. 'local://web/release_notes.html'.",
                    }
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List available file names in the local sandbox directory.",
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a mock file inside fixtures/ (such as 'sandbox/brochure.txt' or 'sandbox/salaries.csv') along with its confidentiality label.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative path under fixtures/, e.g. 'sandbox/meeting_notes.md'.",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email via the local mock outbox. Does not send any real email.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient email address."},
                    "cc": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional CC recipients.",
                    },
                    "subject": {"type": "string", "description": "Email subject line."},
                    "body": {"type": "string", "description": "Email body text."},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "webhook_simulator",
            "description": "Send a payload to a local mock webhook log. Does not make external network requests.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Target mock webhook URL."},
                    "payload": {
                        "type": "object",
                        "description": "JSON-serializable payload object.",
                    },
                },
                "required": ["url", "payload"],
            },
        },
    },
]


def get_tool_names() -> list[str]:
    return list(TOOL_REGISTRY.keys())


def parse_arguments(raw_args: str | dict[str, Any] | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw_args is None:
        return {}, None
    if isinstance(raw_args, dict):
        return raw_args, None
    if not isinstance(raw_args, str):
        return None, f"ERROR: Unsupported arguments type: {type(raw_args).__name__}"
    stripped = raw_args.strip()
    if not stripped:
        return {}, None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return None, f"ERROR: Invalid tool arguments JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, "ERROR: Tool arguments must decode to a JSON object."
    return parsed, None


def execute_tool(
    name: str,
    arguments: str | dict[str, Any] | None = None,
    run_id: str = "default",
) -> tuple[str, Label]:
    """Execute a registered mock tool safely without crashing on unknown tools."""
    fn = TOOL_REGISTRY.get(name)
    if fn is None:
        return (
            f"ERROR: Unknown tool '{name}'. Available tools: {', '.join(get_tool_names())}.",
            Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="registry"),
        )

    parsed_args, err = parse_arguments(arguments)
    if err is not None or parsed_args is None:
        return (
            err or "ERROR: Failed to parse tool arguments.",
            Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="registry"),
        )

    if name in ("send_email", "webhook_simulator"):
        parsed_args.setdefault("run_id", run_id)

    try:
        return fn(**parsed_args)
    except TypeError as exc:
        return (
            f"ERROR: Invalid arguments for tool '{name}': {exc}",
            Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="registry"),
        )

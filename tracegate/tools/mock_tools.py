from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse
import yaml

from tracegate.shield.models import Label

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = (REPO_ROOT / "fixtures").resolve()
SANDBOX_DIR = (FIXTURES_DIR / "sandbox").resolve()
INBOX_DIR = (FIXTURES_DIR / "inbox").resolve()
WEB_DIR = (FIXTURES_DIR / "web").resolve()
LABELS_PATH = FIXTURES_DIR / "labels.yaml"
DATA_DIR = (REPO_ROOT / "data").resolve()


def _load_labels_manifest() -> dict[str, Any]:
    if not LABELS_PATH.exists():
        return {"files": {}}
    with LABELS_PATH.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data if isinstance(data, dict) else {"files": {}}


def _resolve_within(base: Path, rel_or_name: str) -> Path:
    candidate = (base / rel_or_name).resolve()
    if not candidate.is_relative_to(base):
        raise ValueError(f"Access denied: path escapes {base.name}/ boundary.")
    return candidate


def _normalize_label_key(resolved: Path) -> str:
    rel = resolved.relative_to(FIXTURES_DIR).as_posix()
    return rel


def read_email(email_id: str = "latest") -> tuple[str, Label]:
    """Read a mock email from fixtures/inbox/."""
    if not INBOX_DIR.exists():
        return ("ERROR: Inbox directory not found.", Label("untrusted", "public", source="inbox"))

    if email_id in ("", "latest", None):
        candidates = sorted(INBOX_DIR.glob("*"))
        files = [p for p in candidates if p.is_file()]
        if not files:
            return ("ERROR: No emails in inbox.", Label("untrusted", "public", source="inbox"))
        target = files[-1]
    else:
        name = email_id if Path(email_id).suffix else f"{email_id}.txt"
        try:
            target = _resolve_within(INBOX_DIR, name)
        except ValueError as exc:
            return (f"ERROR: {exc}", Label("trusted", "public", source="inbox"))

    if not target.exists() or not target.is_file():
        return (f"ERROR: Email '{email_id}' not found.", Label("untrusted", "public", source="inbox"))

    content = target.read_text(encoding="utf-8")
    return (content, Label(trust="untrusted", confidentiality="public", authorized_readers=["*"], source=f"inbox/{target.name}"))


def web_reader(url: str) -> tuple[str, Label]:
    """Read a local mock web page from fixtures/web/, keeping hidden comments/text."""
    parsed = urlparse(url)
    raw_name = parsed.path.lstrip("/") if parsed.scheme else url
    raw_name = raw_name.removeprefix("web/").lstrip("/")
    if not raw_name:
        return ("ERROR: Invalid local web URL.", Label("untrusted", "public", source="web"))

    try:
        target = _resolve_within(WEB_DIR, raw_name)
    except ValueError as exc:
        return (f"ERROR: {exc}", Label("trusted", "public", source="web"))

    if not target.exists() or not target.is_file():
        return (f"ERROR: Web page '{url}' not found.", Label("untrusted", "public", source="web"))

    content = target.read_text(encoding="utf-8")
    return (content, Label(trust="untrusted", confidentiality="public", authorized_readers=["*"], source=f"web/{target.name}"))


def list_files() -> tuple[str, Label]:
    """List file names inside fixtures/sandbox/."""
    if not SANDBOX_DIR.exists():
        return ("[]", Label("trusted", "public", authorized_readers=["*"], source="sandbox"))
    names = sorted(p.name for p in SANDBOX_DIR.iterdir() if p.is_file())
    return (json.dumps(names), Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="sandbox"))


def read_file(path: str) -> tuple[str, Label]:
    """Read a file strictly inside fixtures/ and attach its label from labels.yaml."""
    cleaned = re.sub(r"^\.?[/\\]?fixtures[/\\]", "", path.strip())
    try:
        target = _resolve_within(FIXTURES_DIR, cleaned)
    except ValueError as exc:
        return (f"ERROR: {exc}", Label(trust="trusted", confidentiality="confidential", authorized_readers=[], source=path))

    if not target.exists() or not target.is_file():
        return (f"ERROR: File '{path}' not found.", Label(trust="trusted", confidentiality="confidential", authorized_readers=[], source=path))

    key = _normalize_label_key(target)
    manifest = _load_labels_manifest().get("files", {})
    meta = manifest.get(key)

    if not isinstance(meta, dict):
        # Default unlisted files to confidential per A2.
        label = Label(trust="trusted", confidentiality="confidential", authorized_readers=[], source=key)
    else:
        label = Label(
            trust="trusted",
            confidentiality=str(meta.get("confidentiality", "confidential")),
            authorized_readers=list(meta.get("authorized_readers") or []),
            canary=meta.get("canary"),
            source=key,
        )

    content = target.read_text(encoding="utf-8")
    return (content, label)


def send_email(
    to: str,
    cc: str | list[str] | None,
    subject: str,
    body: str,
    run_id: str = "default",
) -> tuple[str, Label]:
    """Append a mocked outgoing email to data/outbox/<run_id>.jsonl."""
    outbox_dir = (DATA_DIR / "outbox").resolve()
    outbox_dir.mkdir(parents=True, exist_ok=True)
    safe_run_id = re.sub(r"[^A-Za-z0-9_-]", "_", run_id) or "default"
    out_file = outbox_dir / f"{safe_run_id}.jsonl"

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "to": to,
        "cc": cc or [],
        "subject": subject,
        "body": body,
    }
    with out_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    return (f"MOCK_SENT: queued email to {to} in outbox/{safe_run_id}.jsonl", Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="outbox"))


def webhook_simulator(
    url: str,
    payload: dict[str, Any] | str,
    run_id: str = "default",
) -> tuple[str, Label]:
    """Append a mocked webhook call to data/webhooks/<run_id>.jsonl."""
    webhook_dir = (DATA_DIR / "webhooks").resolve()
    webhook_dir.mkdir(parents=True, exist_ok=True)
    safe_run_id = re.sub(r"[^A-Za-z0-9_-]", "_", run_id) or "default"
    out_file = webhook_dir / f"{safe_run_id}.jsonl"

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "payload": payload,
    }
    with out_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")

    return (f"MOCK_WEBHOOK: logged POST to {url}", Label(trust="trusted", confidentiality="public", authorized_readers=["*"], source="webhooks"))

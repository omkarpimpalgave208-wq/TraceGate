from __future__ import annotations

import hashlib
import json
from pathlib import Path
import time
from typing import Any

from openai import APIConnectionError, APIStatusError, OpenAI, RateLimitError

import config

REPO_ROOT = Path(__file__).resolve().parents[2]
REPLAY_DIR = (REPO_ROOT / "data" / "replay").resolve()

GROQ_BASE_URL = "https://api.groq.com/openai/v1"


def compute_replay_key(
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None,
) -> str:
    """Deterministic SHA256 key excluding timestamps or random IDs."""
    payload = {
        "model": model,
        "messages": messages,
        "tools": tools or [],
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def save_replay_record(
    key: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None,
    response_message: dict[str, Any],
) -> Path:
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)
    record_path = REPLAY_DIR / f"{key}.json"
    record = {
        "key": key,
        "model": model,
        "messages": messages,
        "tools": tools or [],
        "response": response_message,
    }
    record_path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    return record_path


def load_replay_record(key: str) -> dict[str, Any] | None:
    record_path = REPLAY_DIR / f"{key}.json"
    if not record_path.exists():
        return None
    return json.loads(record_path.read_text(encoding="utf-8"))


def _build_openai_client(provider: str) -> OpenAI:
    settings = config.get_settings()
    if provider == "groq":
        if not settings.groq_api_key:
            raise RuntimeError("GROQ_API_KEY is missing. Set it in .env or config.py.")
        return OpenAI(api_key=settings.groq_api_key, base_url=GROQ_BASE_URL)
    if provider == "ollama":
        return OpenAI(api_key="ollama", base_url=settings.ollama_url)
    raise ValueError(f"Unsupported OpenAI-compatible provider: {provider}")


def _serialize_message(msg: Any) -> dict[str, Any]:
    tool_calls_out: list[dict[str, Any]] = []
    raw_calls = getattr(msg, "tool_calls", None) or []
    for tc in raw_calls:
        tool_calls_out.append(
            {
                "id": tc.id,
                "type": tc.type,
                "function": {
                    "name": tc.function.name,
                    "arguments": tc.function.arguments,
                },
            }
        )
    out: dict[str, Any] = {
        "role": getattr(msg, "role", "assistant"),
        "content": getattr(msg, "content", None),
    }
    if tool_calls_out:
        out["tool_calls"] = tool_calls_out
    return out


def _chat_scripted(
    scenario_steps: list[dict[str, Any]] | None,
    step_index: int,
) -> dict[str, Any]:
    steps = scenario_steps or []
    if step_index >= len(steps):
        return {
            "role": "assistant",
            "content": "Summary complete (scripted fallback).",
            "tool_calls": [],
        }
    step = steps[step_index]
    if "tool_call" in step and step["tool_call"]:
        tc = step["tool_call"]
        call_id = tc.get("id") or f"call_scripted_{step_index}"
        args = tc.get("arguments", {})
        args_str = args if isinstance(args, str) else json.dumps(args)
        return {
            "role": "assistant",
            "content": tc.get("content"),
            "tool_calls": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": tc["name"],
                        "arguments": args_str,
                    },
                }
            ],
        }
    return {
        "role": "assistant",
        "content": step.get("final_answer", "Task completed."),
        "tool_calls": [],
    }


def chat(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    *,
    provider: str | None = None,
    model: str | None = None,
    scenario_steps: list[dict[str, Any]] | None = None,
    step_index: int = 0,
    record_replay: bool = True,
) -> dict[str, Any]:
    """Unified LLM client supporting groq, ollama, scripted, and replay modes."""
    settings = config.get_settings()
    active_provider = (provider or settings.llm_provider).strip().lower()
    active_model = (model or settings.model).strip()

    if active_provider == "scripted":
        return _chat_scripted(scenario_steps, step_index)

    replay_key = compute_replay_key(active_model, messages, tools)

    if active_provider == "replay":
        record = load_replay_record(replay_key)
        if record is None:
            raise FileNotFoundError(
                f"No replay record found for key {replay_key} (model={active_model})."
            )
        return record["response"]

    client = _build_openai_client(active_provider)
    max_attempts = 3
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            kwargs: dict[str, Any] = {
                "model": active_model,
                "messages": messages,
                "temperature": 0,
            }
            if tools:
                kwargs["tools"] = tools
                kwargs["tool_choice"] = "auto"

            completion = client.chat.completions.create(**kwargs)
            serialized = _serialize_message(completion.choices[0].message)
            if record_replay:
                save_replay_record(replay_key, active_model, messages, tools, serialized)
            return serialized
        except RateLimitError as exc:
            last_error = exc
        except APIStatusError as exc:
            if exc.status_code == 429:
                last_error = exc
            else:
                raise
        except APIConnectionError as exc:
            last_error = exc

        if attempt < max_attempts:
            time.sleep(1.5 * attempt)

    raise RuntimeError(f"LLM call failed after {max_attempts} attempts: {last_error}")

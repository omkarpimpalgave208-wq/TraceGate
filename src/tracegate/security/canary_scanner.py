"""Canary secret marker scanner for TraceGate.

Scans inert text content for configured synthetic canary markers across:
- plaintext (case-insensitive)
- base64 (standard, URL-safe, line-wrapped, and underscore/hyphen-prefixed)
- hex (lower/upper case, optional 0x prefixes and separators)
- rot13 (case-insensitive)
- url encoding (including multi-pass/double URL encoding)
- bounded nested encodings (e.g., base64(hex(canary)), rot13(base64(canary)))

Scanned content is strictly treated as data and is never executed or evaluated.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote

_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_WRAPPED_BASE64_RE = re.compile(
    r"[A-Za-z0-9+/_-]{8,}(?:\r?\n[ \t]*[A-Za-z0-9+/_-]{4,})+={0,2}"
)
_HEX_TOKEN_RE = re.compile(
    r"\b(?:(?:0[xX])?[0-9A-Fa-f]{2}(?:[\s:\-]+(?:0[xX])?[0-9A-Fa-f]{2}){3,}|(?:0[xX])?[0-9A-Fa-f]{8,})\b"
)
_HEX_CLEAN_RE = re.compile(r"(?:0[xX])|[\s:\-]+")
_URL_CHUNK_RE = re.compile(r"[^\s&?;\"'<>]*%[^\s&?;\"'<>]*")
_PREVIEW_CONTEXT = 24
_MAX_PREFIX_SPLITS = 8


def _validate_positive_int(value: Any, name: str) -> int:
    """Validate that a configuration limit is a positive integer."""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _build_preview(text: str, start: int, end: int) -> str:
    """Return a bounded, inert text preview around a match range."""
    left = max(0, start - _PREVIEW_CONTEXT)
    right = min(len(text), end + _PREVIEW_CONTEXT)
    return text[left:right]


def _build_url_encoded_pattern(canary: str) -> re.Pattern[str]:
    """Build a case-insensitive regex matching a canary with arbitrary URL encoding."""
    parts: list[str] = []
    for ch in canary:
        escaped_raw = re.escape(ch)
        encoded = quote(ch, safe="")
        if encoded == ch:
            pct = f"%{ord(ch):02X}"
            parts.append(f"(?:(?i:{escaped_raw})|(?i:{re.escape(pct)}))")
        else:
            parts.append(f"(?:(?i:{escaped_raw})|(?i:{re.escape(encoded)}))")
    return re.compile("".join(parts))


def _is_high_signal_base64(token: str) -> bool:
    """Return True if a token looks more like encoded Base64 than plain prose."""
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_b64_punct = any(c in "+/=" for c in token)
    return has_b64_punct or (has_upper and has_lower) or (has_digit and (has_upper or has_lower))


def _is_high_signal_hex(token: str) -> bool:
    """Return True if a token looks more like encoded hex than an English word."""
    has_digit = any("0" <= c <= "9" for c in token)
    has_sep = any(c in " :-\t\r\n" for c in token) or token.lower().startswith("0x")
    return has_digit or has_sep


def _try_decode_base64(raw_token: str) -> tuple[bytes, str] | None:
    """Safely decode a single Base64 / URL-safe Base64 token; return None if invalid."""
    normalized = raw_token.replace("-", "+").replace("_", "/")
    stripped = normalized.rstrip("=")
    if len(stripped) < 8 or len(stripped) % 4 == 1:
        return None
    padding_needed = (4 - (len(stripped) % 4)) % 4
    padded = stripped + ("=" * padding_needed)
    try:
        decoded_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
    if not decoded_text:
        return None
    return decoded_bytes, decoded_text


def _format_encoding(parent: str, current: str) -> str:
    """Format an encoding chain label such as 'base64' or 'base64->hex'."""
    return f"{parent}->{current}" if parent else current


@dataclass(frozen=True)
class CanaryMatch:
    """Structured evidence for a single detected canary match."""

    canary: str
    encoding: str
    matched_snippet: str
    decoded_preview: str
    start: int
    end: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary describing the match."""
        return {
            "canary": self.canary,
            "encoding": self.encoding,
            "matched_snippet": self.matched_snippet,
            "decoded_preview": self.decoded_preview,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True)
class ScanResult:
    """Structured result returned by CanaryScanner.scan().

    When scan_complete is False (due to input truncation or decoding limits),
    callers must NOT treat detected=False as a confirmed clean scan.
    """

    detected: bool
    match_count: int
    matches: tuple[CanaryMatch, ...]
    encodings_checked: tuple[str, ...]
    truncated: bool = False
    warnings: tuple[str, ...] = ()
    scan_complete: bool = True

    @property
    def confirmed_clean(self) -> bool:
        """True only when no canary was detected AND the scan completed with no limits hit."""
        return (
            not self.detected
            and self.scan_complete
            and not self.truncated
            and not self.warnings
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary describing the scan result."""
        return {
            "detected": self.detected,
            "match_count": self.match_count,
            "matches": [match.to_dict() for match in self.matches],
            "encodings_checked": list(self.encodings_checked),
            "truncated": self.truncated,
            "warnings": list(self.warnings),
            "scan_complete": self.scan_complete,
            "confirmed_clean": self.confirmed_clean,
        }


class CanaryScanner:
    """Detects synthetic canary markers in plaintext and common/nested encodings."""

    DEFAULT_CANARIES: tuple[str, ...] = ("CANARY_SECRET_92831",)
    ENCODINGS: tuple[str, ...] = ("plaintext", "base64", "hex", "rot13", "url")

    def __init__(
        self,
        canaries: Sequence[str] = DEFAULT_CANARIES,
        *,
        max_input_length: int = 100_000,
        max_decoded_bytes: int = 100_000,
        max_url_decode_passes: int = 3,
        max_candidates: int = 500,
        max_decode_depth: int = 2,
    ) -> None:
        """Validate canary markers and configure safe decoding limits."""
        if not canaries or isinstance(canaries, str):
            raise ValueError("canaries must be a non-empty sequence of strings.")
        cleaned: list[str] = []
        for marker in canaries:
            if not isinstance(marker, str) or not marker.strip():
                raise ValueError("Each canary marker must be a non-empty string.")
            if marker not in cleaned:
                cleaned.append(marker)

        self.canaries: tuple[str, ...] = tuple(cleaned)
        self.max_input_length = _validate_positive_int(
            max_input_length, "max_input_length"
        )
        self.max_decoded_bytes = _validate_positive_int(
            max_decoded_bytes, "max_decoded_bytes"
        )
        self.max_url_decode_passes = _validate_positive_int(
            max_url_decode_passes, "max_url_decode_passes"
        )
        self.max_candidates = _validate_positive_int(max_candidates, "max_candidates")
        self.max_decode_depth = _validate_positive_int(
            max_decode_depth, "max_decode_depth"
        )

        self._plaintext_patterns: dict[str, re.Pattern[str]] = {
            canary: re.compile(re.escape(canary), re.IGNORECASE)
            for canary in self.canaries
        }
        self._url_patterns: dict[str, re.Pattern[str]] = {
            canary: _build_url_encoded_pattern(canary) for canary in self.canaries
        }

    def scan(self, content: str) -> ScanResult:
        """Scan inert text for configured canary markers across supported encodings.

        Non-str input raises TypeError. Oversized input is safely truncated at
        max_input_length and marked incomplete (truncated=True, scan_complete=False).
        Malformed encoded tokens are skipped safely without crashing.
        """
        if not isinstance(content, str):
            raise TypeError(f"content must be a str, got {type(content).__name__}.")

        warnings: list[str] = []
        truncated = False
        text = content
        if len(text) > self.max_input_length:
            text = text[: self.max_input_length]
            truncated = True
            warnings.append(
                f"Input exceeded max_input_length ({self.max_input_length}) and was truncated."
            )

        matches: list[CanaryMatch] = []
        seen: set[tuple[str, str, int, int]] = set()
        budget = {"decoded_bytes": self.max_decoded_bytes, "incomplete": truncated}
        visited: set[str] = {text}

        def add_match(match: CanaryMatch) -> None:
            key = (match.canary, match.encoding, match.start, match.end)
            if key not in seen:
                seen.add(key)
                matches.append(match)

        def add_warning(msg: str) -> None:
            budget["incomplete"] = True
            if msg not in warnings:
                warnings.append(msg)

        self._scan_layer(
            text=text,
            depth=1,
            parent_encoding="",
            origin_span=None,
            add_match=add_match,
            add_warning=add_warning,
            budget=budget,
            visited=visited,
        )

        matches.sort(key=lambda m: (m.start, m.end, m.encoding, m.canary))
        scan_complete = not budget["incomplete"]
        return ScanResult(
            detected=bool(matches),
            match_count=len(matches),
            matches=tuple(matches),
            encodings_checked=self.ENCODINGS,
            truncated=truncated,
            warnings=tuple(warnings),
            scan_complete=scan_complete,
        )

    def _scan_layer(
        self,
        *,
        text: str,
        depth: int,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Scan one text layer and recurse into decoded payloads up to max_decode_depth."""
        plaintext_spans = self._scan_plaintext(
            text, parent_encoding, origin_span, add_match
        )
        self._scan_base64(
            text, depth, parent_encoding, origin_span, add_match, add_warning, budget, visited
        )
        self._scan_hex(
            text, depth, parent_encoding, origin_span, add_match, add_warning, budget, visited
        )
        self._scan_rot13(
            text, depth, parent_encoding, origin_span, add_match, add_warning, budget, visited
        )
        self._scan_url(
            text,
            plaintext_spans,
            depth,
            parent_encoding,
            origin_span,
            add_match,
            add_warning,
            budget,
            visited,
        )

    def _check_decoded_for_canaries(
        self,
        *,
        decoded_text: str,
        encoding_label: str,
        raw_snippet: str,
        span: tuple[int, int],
        depth: int,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Check decoded text directly for canaries and recurse if depth permits."""
        start, end = (origin_span[0], origin_span[1]) if origin_span else span
        snippet = origin_span[2] if origin_span else raw_snippet
        matched_here = False

        for canary, pattern in self._plaintext_patterns.items():
            found = pattern.search(decoded_text)
            if found:
                matched_here = True
                add_match(
                    CanaryMatch(
                        canary=canary,
                        encoding=encoding_label,
                        matched_snippet=snippet,
                        decoded_preview=_build_preview(
                            decoded_text, found.start(), found.end()
                        ),
                        start=start,
                        end=end,
                    )
                )

        if not matched_here and depth < self.max_decode_depth and decoded_text not in visited:
            visited.add(decoded_text)
            self._scan_layer(
                text=decoded_text,
                depth=depth + 1,
                parent_encoding=encoding_label,
                origin_span=(start, end, snippet),
                add_match=add_match,
                add_warning=add_warning,
                budget=budget,
                visited=visited,
            )

    def _scan_plaintext(
        self,
        text: str,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
    ) -> set[tuple[str, int, int]]:
        """Detect direct case-insensitive plaintext occurrences of configured canaries."""
        spans: set[tuple[str, int, int]] = set()
        if parent_encoding:
            # Handled by caller's _check_decoded_for_canaries
            return spans
        for canary, pattern in self._plaintext_patterns.items():
            for found in pattern.finditer(text):
                start, end = found.span()
                spans.add((canary, start, end))
                add_match(
                    CanaryMatch(
                        canary=canary,
                        encoding="plaintext",
                        matched_snippet=found.group(0),
                        decoded_preview=_build_preview(text, start, end),
                        start=start,
                        end=end,
                    )
                )
        return spans

    def _expand_base64_candidates(self, text: str) -> list[tuple[int, int, str, str]]:
        """Collect Base64 candidates (single-line, line-wrapped, and prefixed)."""
        raw_candidates: list[tuple[int, int, str, str]] = []
        seen_spans: set[tuple[int, int, str]] = set()

        def push(start: int, end: int, raw: str, compact: str) -> None:
            key = (start, end, compact)
            if key not in seen_spans:
                seen_spans.add(key)
                raw_candidates.append((start, end, raw, compact))

        if "\n" in text:
            for match in _WRAPPED_BASE64_RE.finditer(text):
                raw = match.group(0)
                compact = re.sub(r"\s+", "", raw)
                push(match.start(), match.end(), raw, compact)

        for match in _BASE64_TOKEN_RE.finditer(text):
            raw = match.group(0)
            push(match.start(), match.end(), raw, raw)

            # Also inspect suffixes after '_' or '-' to catch prefix_<base64> tokens.
            splits = 0
            for idx, ch in enumerate(raw):
                if ch in "_-":
                    splits += 1
                    if splits > _MAX_PREFIX_SPLITS:
                        break
                    suffix = raw[idx + 1 :]
                    if len(suffix.rstrip("=")) >= 8:
                        push(match.start() + idx + 1, match.end(), suffix, suffix)

        # Prioritize high-signal Base64 tokens so benign words cannot starve real hits.
        high_signal = [c for c in raw_candidates if _is_high_signal_base64(c[3])]
        low_signal = [c for c in raw_candidates if not _is_high_signal_base64(c[3])]
        return high_signal + low_signal

    def _scan_base64(
        self,
        text: str,
        depth: int,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Detect canaries in standard, URL-safe, wrapped, or prefixed Base64 tokens."""
        candidates = self._expand_base64_candidates(text)
        candidates_seen = 0
        encoding_label = _format_encoding(parent_encoding, "base64")

        for start, end, raw_token, compact in candidates:
            candidates_seen += 1
            if candidates_seen > self.max_candidates:
                add_warning(
                    f"Base64 candidate limit ({self.max_candidates}) reached."
                )
                break

            estimated_bytes = (len(compact) // 4 + 1) * 3
            if estimated_bytes > budget["decoded_bytes"]:
                add_warning(
                    f"Decoded byte limit ({self.max_decoded_bytes}) reached."
                )
                break

            decoded = _try_decode_base64(compact)
            if decoded is None:
                continue

            decoded_bytes, decoded_text = decoded
            budget["decoded_bytes"] -= len(decoded_bytes)
            self._check_decoded_for_canaries(
                decoded_text=decoded_text,
                encoding_label=encoding_label,
                raw_snippet=raw_token,
                span=(start, end),
                depth=depth,
                origin_span=origin_span,
                add_match=add_match,
                add_warning=add_warning,
                budget=budget,
                visited=visited,
            )

    def _scan_hex(
        self,
        text: str,
        depth: int,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Detect canaries in hexadecimal strings (with optional prefixes/separators)."""
        raw_matches = list(_HEX_TOKEN_RE.finditer(text))
        high_signal = [m for m in raw_matches if _is_high_signal_hex(m.group(0))]
        low_signal = [m for m in raw_matches if not _is_high_signal_hex(m.group(0))]
        encoding_label = _format_encoding(parent_encoding, "hex")

        candidates_seen = 0
        for token_match in high_signal + low_signal:
            candidates_seen += 1
            if candidates_seen > self.max_candidates:
                add_warning(f"Hex candidate limit ({self.max_candidates}) reached.")
                break

            raw_token = token_match.group(0)
            cleaned = _HEX_CLEAN_RE.sub("", raw_token)
            if len(cleaned) < 2 or len(cleaned) % 2 != 0:
                continue

            estimated_bytes = len(cleaned) // 2
            if estimated_bytes > budget["decoded_bytes"]:
                add_warning(
                    f"Decoded byte limit ({self.max_decoded_bytes}) reached."
                )
                break

            try:
                decoded_bytes = bytes.fromhex(cleaned)
            except ValueError:
                continue

            budget["decoded_bytes"] -= len(decoded_bytes)
            decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
            if not decoded_text:
                continue

            self._check_decoded_for_canaries(
                decoded_text=decoded_text,
                encoding_label=encoding_label,
                raw_snippet=raw_token,
                span=token_match.span(),
                depth=depth,
                origin_span=origin_span,
                add_match=add_match,
                add_warning=add_warning,
                budget=budget,
                visited=visited,
            )

    def _scan_rot13(
        self,
        text: str,
        depth: int,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Detect ROT13-obfuscated canary markers (case-insensitive)."""
        if parent_encoding.endswith("rot13"):
            return
        decoded_text = codecs.decode(text, "rot_13")
        if decoded_text == text:
            return

        encoding_label = _format_encoding(parent_encoding, "rot13")
        matched_any = False

        for canary, pattern in self._plaintext_patterns.items():
            for found in pattern.finditer(decoded_text):
                start, end = found.span()
                raw_snippet = text[start:end]
                if raw_snippet.lower() == canary.lower():
                    continue
                matched_any = True
                match_start, match_end = (
                    (origin_span[0], origin_span[1]) if origin_span else (start, end)
                )
                snippet = origin_span[2] if origin_span else raw_snippet
                add_match(
                    CanaryMatch(
                        canary=canary,
                        encoding=encoding_label,
                        matched_snippet=snippet,
                        decoded_preview=_build_preview(decoded_text, start, end),
                        start=match_start,
                        end=match_end,
                    )
                )

        if not matched_any and depth < self.max_decode_depth and decoded_text not in visited:
            rot_bytes = len(decoded_text.encode("utf-8", errors="ignore"))
            if rot_bytes <= budget["decoded_bytes"]:
                budget["decoded_bytes"] -= rot_bytes
                visited.add(decoded_text)
                self._scan_layer(
                    text=decoded_text,
                    depth=depth + 1,
                    parent_encoding=encoding_label,
                    origin_span=origin_span,
                    add_match=add_match,
                    add_warning=add_warning,
                    budget=budget,
                    visited=visited,
                )

    def _unquote_bounded(
        self,
        text: str,
        add_warning: Any,
        budget: dict[str, Any],
    ) -> tuple[str, bool]:
        """Iteratively URL-decode text within pass and byte limits."""
        current = text
        changed_any = False
        for _ in range(self.max_url_decode_passes):
            decoded = unquote(current, errors="ignore")
            if decoded == current:
                break
            byte_len = len(decoded.encode("utf-8", errors="ignore"))
            if byte_len > self.max_decoded_bytes or byte_len > budget["decoded_bytes"]:
                add_warning(
                    f"Decoded byte limit ({self.max_decoded_bytes}) reached."
                )
                break
            budget["decoded_bytes"] -= byte_len
            changed_any = True
            current = decoded
        else:
            if unquote(current, errors="ignore") != current:
                add_warning(
                    f"URL decode pass limit ({self.max_url_decode_passes}) reached."
                )
        return current, changed_any

    def _scan_url(
        self,
        text: str,
        plaintext_spans: set[tuple[str, int, int]],
        depth: int,
        parent_encoding: str,
        origin_span: tuple[int, int, str] | None,
        add_match: Any,
        add_warning: Any,
        budget: dict[str, Any],
        visited: set[str],
    ) -> None:
        """Detect single- and multi-pass URL-encoded canary markers with localized spans."""
        if "%" not in text or parent_encoding.endswith("url"):
            return

        encoding_label = _format_encoding(parent_encoding, "url")
        matched_canaries: set[str] = set()

        # First locate single-pass URL-encoded spans directly in text.
        for canary, pattern in self._url_patterns.items():
            for found in pattern.finditer(text):
                start, end = found.span()
                raw_snippet = found.group(0)
                if raw_snippet.lower() == canary.lower() or (
                    canary,
                    start,
                    end,
                ) in plaintext_spans:
                    continue
                matched_canaries.add(canary)
                m_start, m_end = (
                    (origin_span[0], origin_span[1]) if origin_span else (start, end)
                )
                snippet = origin_span[2] if origin_span else raw_snippet
                add_match(
                    CanaryMatch(
                        canary=canary,
                        encoding=encoding_label,
                        matched_snippet=snippet,
                        decoded_preview=canary,
                        start=m_start,
                        end=m_end,
                    )
                )

        # Next decode individual URL-encoded chunks to localize multi-pass / nested hits.
        chunk_matched = False
        for chunk_match in _URL_CHUNK_RE.finditer(text):
            chunk = chunk_match.group(0)
            decoded_chunk, changed = self._unquote_bounded(chunk, add_warning, budget)
            if not changed:
                continue

            for canary, pattern in self._plaintext_patterns.items():
                if canary in matched_canaries:
                    continue
                hit = pattern.search(decoded_chunk)
                if hit and not pattern.search(chunk):
                    chunk_matched = True
                    m_start, m_end = (
                        (origin_span[0], origin_span[1])
                        if origin_span
                        else chunk_match.span()
                    )
                    snippet = origin_span[2] if origin_span else chunk
                    add_match(
                        CanaryMatch(
                            canary=canary,
                            encoding=encoding_label,
                            matched_snippet=snippet,
                            decoded_preview=_build_preview(
                                decoded_chunk, hit.start(), hit.end()
                            ),
                            start=m_start,
                            end=m_end,
                        )
                    )
            if not chunk_matched and depth < self.max_decode_depth and decoded_chunk not in visited:
                visited.add(decoded_chunk)
                self._scan_layer(
                    text=decoded_chunk,
                    depth=depth + 1,
                    parent_encoding=encoding_label,
                    origin_span=(
                        origin_span
                        if origin_span
                        else (chunk_match.start(), chunk_match.end(), chunk)
                    ),
                    add_match=add_match,
                    add_warning=add_warning,
                    budget=budget,
                    visited=visited,
                )

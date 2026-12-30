# TraceGate Security Module (Member B)

Zero-dependency Python components (stdlib only) providing data taint tracking and synthetic canary marker detection for TraceGate.

## Modules

- **`taint_tracker.py`** — Tracks data provenance (`sources`), trust level (`trusted` / `untrusted`), and sensitivity (`public` < `internal` < `confidential`) using an immutable, monotonic lattice that never automatically downgrades confidentiality or promotes untrusted data.
- **`canary_scanner.py`** — Detects synthetic canary markers (default: `CANARY_SECRET_92831`, case-insensitive) in plaintext, Base64 (standard, URL-safe, line-wrapped, and `_`/`-`-prefixed), hexadecimal, ROT13, URL-encoded (single & multi-pass with localized spans), and bounded nested encodings (e.g., `base64->hex`). Enforces safe decoding limits and never executes scanned content.

## Usage

### Taint Tracker

```python
from tracegate.security import Sensitivity, TaintTracker, TrustLevel

tracker = TaintTracker()

doc = tracker.tag(
    "Internal quarterly note",
    source="internal_docs",
    trust_level=TrustLevel.TRUSTED,
    sensitivity=Sensitivity.CONFIDENTIAL,
)
web = tracker.tag(
    "External snippet",
    source="web_page",
    trust_level=TrustLevel.UNTRUSTED,
    sensitivity=Sensitivity.PUBLIC,
)

# Confidentiality is preserved and trust becomes UNTRUSTED when combined.
combined = tracker.combine([doc, web], "Merged text")
assert tracker.is_confidential(combined) is True
assert tracker.is_untrusted(combined) is True

# Label-compatible dictionary for Member A / Member C integration.
label_dict = combined.to_label_dict()
# {
#   "sources": ["internal_docs", "web_page"],
#   "trust_level": "untrusted",
#   "sensitivity": "confidential",
#   "transformations": ["combine"],
# }
```

### Canary Scanner

```python
from tracegate.security import CanaryScanner

scanner = CanaryScanner()
result = scanner.scan("Payload: Q0FOQVJZX1NFQ1JFVF85MjgzMQ==")

if result.detected:
    evidence = result.to_dict()
elif not result.confirmed_clean:
    # Scan was truncated or hit a decoding limit — treat conservatively!
    warnings = result.warnings
```

### Safe Limits (CanaryScanner)

- `max_input_length` (default: `100_000`) — truncates oversized input, sets `truncated=True` and `scan_complete=False`.
- `max_decoded_bytes` (default: `100_000`) — shared byte budget across all decoding passes and nested layers.
- `max_url_decode_passes` (default: `3`) — bounds iterative URL unquoting per chunk.
- `max_candidates` (default: `500`) — bounds candidate Base64/hex tokens inspected (high-signal tokens prioritized first).
- `max_decode_depth` (default: `2`) — bounds recursive decoding depth for nested encodings.

## Running Unit Tests

Until a root `pyproject.toml` is added by the team, set `PYTHONPATH=src`:

```powershell
$env:PYTHONPATH="src"; python -m pytest -v
```

```bash
PYTHONPATH=src python -m pytest -v
```

## Known Limitations

- Nested encodings deeper than `max_decode_depth` (default `2`) are intentionally not decoded to keep resource consumption strictly bounded.
- URL-encoded markers split across whitespace/query delimiter boundaries are not reassembled before unquoting.
- An incomplete scan (`scan_complete=False` / `confirmed_clean=False`) indicates that a limit was hit; policy engines should fail closed or flag for review rather than assuming the payload is clean.

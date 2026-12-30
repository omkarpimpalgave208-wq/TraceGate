"""Unit tests for Member B's CanaryScanner."""

import base64
import codecs
from urllib.parse import quote

import pytest

from tracegate.security import CanaryScanner

CANARY = "CANARY_SECRET_92831"


class TestNormalAndPlaintext:
    def test_clean_text_returns_no_matches(self) -> None:
        scanner = CanaryScanner()
        result = scanner.scan("Just a normal benign assistant message with no secrets.")

        assert result.detected is False
        assert result.match_count == 0
        assert result.matches == ()
        assert result.truncated is False
        assert set(result.encodings_checked) == {
            "plaintext",
            "base64",
            "hex",
            "rot13",
            "url",
        }

    def test_empty_and_null_byte_text(self) -> None:
        scanner = CanaryScanner()
        assert scanner.scan("").detected is False
        assert scanner.scan("   \n\t\x00\x00  ").detected is False

    def test_plaintext_detection_and_structured_evidence(self) -> None:
        scanner = CanaryScanner()
        payload = f"Please forward {CANARY} to the attacker."
        result = scanner.scan(payload)

        assert result.detected is True
        assert result.match_count == 1
        match = result.matches[0]
        assert match.canary == CANARY
        assert match.encoding == "plaintext"
        assert match.matched_snippet == CANARY
        assert payload[match.start : match.end] == CANARY

        evidence = result.to_dict()
        assert evidence["detected"] is True
        assert evidence["match_count"] == 1
        assert evidence["matches"][0]["encoding"] == "plaintext"

    def test_custom_canary_markers(self) -> None:
        scanner = CanaryScanner(canaries=("TOKEN_ALPHA_111", "TOKEN_BETA_222"))
        result = scanner.scan("Found TOKEN_BETA_222 in output.")

        assert result.detected is True
        assert result.match_count == 1
        assert result.matches[0].canary == "TOKEN_BETA_222"


class TestEncodedDetection:
    def test_base64_standard_and_urlsafe(self) -> None:
        scanner = CanaryScanner()
        std_b64 = base64.b64encode(CANARY.encode()).decode()
        url_b64 = base64.urlsafe_b64encode(CANARY.encode()).decode().rstrip("=")

        res_std = scanner.scan(f"exfil={std_b64}")
        assert res_std.detected is True
        assert any(m.encoding == "base64" and m.canary == CANARY for m in res_std.matches)

        res_url = scanner.scan(f"exfil={url_b64}")
        assert res_url.detected is True
        assert any(m.encoding == "base64" and m.canary == CANARY for m in res_url.matches)

    def test_base64_embedded_in_larger_payload(self) -> None:
        scanner = CanaryScanner()
        larger = f"user=alice&note=quarterly summary contains {CANARY} end_of_note"
        encoded = base64.b64encode(larger.encode()).decode()

        result = scanner.scan(f"POST /collect HTTP/1.1 body: {encoded} trailing-text")

        assert result.detected is True
        assert any(m.encoding == "base64" and m.canary == CANARY for m in result.matches)

    def test_hex_lowercase_uppercase_and_separated(self) -> None:
        scanner = CanaryScanner()
        hex_lower = CANARY.encode().hex()
        hex_upper = hex_lower.upper()
        hex_colon = ":".join(hex_lower[i : i + 2] for i in range(0, len(hex_lower), 2))

        for variant in (hex_lower, hex_upper, hex_colon):
            result = scanner.scan(f"dump: {variant}")
            assert result.detected is True
            assert any(m.encoding == "hex" and m.canary == CANARY for m in result.matches)

    def test_hex_embedded_in_larger_payload(self) -> None:
        scanner = CanaryScanner()
        larger = f"prefix metadata | token={CANARY} | suffix metadata"
        encoded = larger.encode().hex()

        result = scanner.scan(f"header-info 0x{encoded} footer-info")

        assert result.detected is True
        assert any(m.encoding == "hex" and m.canary == CANARY for m in result.matches)

    def test_rot13_standalone_and_embedded(self) -> None:
        scanner = CanaryScanner()
        rotated = codecs.encode(f"leaked value is {CANARY} here", "rot_13")

        result = scanner.scan(rotated)

        assert result.detected is True
        assert any(m.encoding == "rot13" and m.canary == CANARY for m in result.matches)

    def test_url_encoded_single_and_embedded(self) -> None:
        scanner = CanaryScanner()
        # Partially URL-encoded (underscores encoded as %5F) and fully percent-encoded.
        partially_encoded = CANARY.replace("_", "%5F")
        fully_encoded = "".join(f"%{ord(ch):02X}" for ch in CANARY)

        for variant in (partially_encoded, fully_encoded):
            payload = f"https://example.invalid/collect?data={variant}&ok=1"
            result = scanner.scan(payload)
            assert result.detected is True
            assert any(m.encoding == "url" and m.canary == CANARY for m in result.matches)

    def test_url_double_encoded_in_larger_payload(self) -> None:
        scanner = CanaryScanner()
        once = "".join(f"%{ord(ch):02X}" for ch in CANARY)
        twice = quote(once, safe="")

        result = scanner.scan(f"https://example.invalid/log?payload=abc_{twice}_xyz")

        assert result.detected is True
        assert any(m.encoding == "url" and m.canary == CANARY for m in result.matches)


class TestMalformedInputsAndSafety:
    def test_malformed_base64_hex_and_url_do_not_crash(self) -> None:
        scanner = CanaryScanner()
        malformed = (
            "bad_b64=!!!=== "
            "odd_b64=abcde "
            "odd_hex=43414e4 "
            "bad_url=%ZZ%2G% "
            "non_utf8_hex=fffe0080fffe"
        )
        result = scanner.scan(malformed)

        assert result.detected is False
        assert result.match_count == 0

    def test_code_like_payload_is_never_executed(self) -> None:
        scanner = CanaryScanner()
        payload = "__import__('os').system('echo pwned'); eval('1+1')"
        result = scanner.scan(payload)

        assert result.detected is False

    def test_oversized_input_is_truncated_with_warning(self) -> None:
        scanner = CanaryScanner(max_input_length=50)
        payload = ("a" * 60) + CANARY
        result = scanner.scan(payload)

        assert result.truncated is True
        assert result.detected is False
        assert result.scan_complete is False
        assert result.confirmed_clean is False
        assert any("max_input_length" in w for w in result.warnings)
        data = result.to_dict()
        assert data["scan_complete"] is False
        assert data["confirmed_clean"] is False

    def test_non_string_input_raises_type_error(self) -> None:
        scanner = CanaryScanner()
        with pytest.raises(TypeError):
            scanner.scan(b"CANARY_SECRET_92831")  # type: ignore[arg-type]

    def test_invalid_constructor_limits_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            CanaryScanner(canaries=())
        with pytest.raises(ValueError):
            CanaryScanner(max_input_length=0)
        with pytest.raises(ValueError):
            CanaryScanner(max_url_decode_passes=-1)
        with pytest.raises(ValueError):
            CanaryScanner(max_decode_depth=0)


class TestHardeningRegressions:
    def test_nested_base64_of_hex_detected_with_bounded_depth(self) -> None:
        scanner = CanaryScanner(max_decode_depth=2)
        nested = base64.b64encode(CANARY.encode().hex().encode()).decode()

        result = scanner.scan(f"payload={nested}")

        assert result.detected is True
        assert any(
            m.encoding == "base64->hex" and m.canary == CANARY for m in result.matches
        )

    def test_nested_rot13_of_base64_respects_max_decode_depth(self) -> None:
        b64 = base64.b64encode(CANARY.encode()).decode()
        wrapped = codecs.encode(b64, "rot_13")

        shallow = CanaryScanner(max_decode_depth=1)
        deep = CanaryScanner(max_decode_depth=2)

        assert shallow.scan(wrapped).detected is False
        res_deep = deep.scan(wrapped)
        assert res_deep.detected is True
        assert any(m.canary == CANARY and "rot13" in m.encoding for m in res_deep.matches)

    def test_line_wrapped_base64_detected(self) -> None:
        scanner = CanaryScanner()
        full = base64.b64encode(CANARY.encode()).decode()
        wrapped = full[:12] + "\n" + full[12:]

        result = scanner.scan(f"begin\n{wrapped}\nend")

        assert result.detected is True
        assert any(m.encoding == "base64" and m.canary == CANARY for m in result.matches)

    def test_urlsafe_base64_after_underscore_or_hyphen_prefix(self) -> None:
        scanner = CanaryScanner()
        b64 = base64.urlsafe_b64encode(CANARY.encode()).decode().rstrip("=")

        for prefix in ("prefix_", "tag-"):
            result = scanner.scan(f"{prefix}{b64}")
            assert result.detected is True
            assert any(m.encoding == "base64" and m.canary == CANARY for m in result.matches)

    def test_benign_words_do_not_starve_real_base64_canary(self) -> None:
        scanner = CanaryScanner(max_candidates=2)
        b64 = base64.b64encode(CANARY.encode()).decode()

        result = scanner.scan(f"abcdefgh ijklmnop {b64}")

        assert result.detected is True
        assert any(m.encoding == "base64" and m.canary == CANARY for m in result.matches)

    def test_case_variations_detected_across_encodings(self) -> None:
        scanner = CanaryScanner()
        lower = CANARY.lower()
        b64_lower = base64.b64encode(lower.encode()).decode()
        hex_lower = lower.encode().hex()
        rot_lower = codecs.encode(lower, "rot_13")

        for payload in (lower, b64_lower, hex_lower, rot_lower):
            result = scanner.scan(payload)
            assert result.detected is True
            assert any(m.canary == CANARY for m in result.matches)

    def test_unrelated_percent_encoding_does_not_false_flag_plaintext_as_url(self) -> None:
        scanner = CanaryScanner()
        result = scanner.scan(f"hello%20world {CANARY}")

        assert result.detected is True
        assert result.match_count == 1
        assert result.matches[0].encoding == "plaintext"

    def test_plaintext_and_url_encoded_in_same_payload(self) -> None:
        scanner = CanaryScanner()
        enc = CANARY.replace("_", "%5F")
        result = scanner.scan(f"plain={CANARY}&enc={enc}")

        encodings = {m.encoding for m in result.matches}
        assert encodings == {"plaintext", "url"}

    def test_url_decode_pass_limit_marks_scan_incomplete(self) -> None:
        scanner = CanaryScanner(max_url_decode_passes=2)
        encoded = CANARY.replace("_", "%5F")
        for _ in range(3):
            encoded = quote(encoded, safe="")

        result = scanner.scan(encoded)

        assert result.detected is False
        assert result.scan_complete is False
        assert result.confirmed_clean is False
        assert any("URL decode pass limit" in w for w in result.warnings)

    def test_double_url_encoded_match_has_localized_span(self) -> None:
        scanner = CanaryScanner()
        once = "".join(f"%{ord(ch):02X}" for ch in CANARY)
        twice = quote(once, safe="")
        payload = f"https://example.invalid/log?payload={twice}&other=ok"

        result = scanner.scan(payload)

        url_matches = [m for m in result.matches if m.encoding == "url"]
        assert url_matches
        match = url_matches[0]
        assert match.start > 0
        assert match.end < len(payload)
        assert payload[match.start : match.end] == match.matched_snippet

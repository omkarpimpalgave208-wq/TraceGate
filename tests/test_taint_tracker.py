"""Unit tests for Member B's TaintTracker."""

from dataclasses import FrozenInstanceError

import pytest

from tracegate.security import (
    Sensitivity,
    TaintedValue,
    TaintLabel,
    TaintTracker,
    TrustLevel,
)


class TestTagging:
    def test_tag_with_enums(self) -> None:
        tracker = TaintTracker()
        item = tracker.tag(
            "secret note",
            source="vault_doc",
            trust_level=TrustLevel.TRUSTED,
            sensitivity=Sensitivity.CONFIDENTIAL,
        )

        assert item.value == "secret note"
        assert item.label.sources == frozenset({"vault_doc"})
        assert item.label.trust_level is TrustLevel.TRUSTED
        assert item.label.sensitivity is Sensitivity.CONFIDENTIAL
        assert item.label.transformations == ()
        assert tracker.is_confidential(item) is True
        assert tracker.is_untrusted(item) is False

    def test_tag_with_strings(self) -> None:
        tracker = TaintTracker()
        item = tracker.tag(
            "hello",
            source="web_search",
            trust_level="UNTRUSTED",
            sensitivity="Internal",
        )

        assert item.label.trust_level is TrustLevel.UNTRUSTED
        assert item.label.sensitivity is Sensitivity.INTERNAL
        assert tracker.is_confidential(item) is False
        assert tracker.is_untrusted(item) is True

    @pytest.mark.parametrize("bad_source", ["", "   ", 123, None])
    def test_tag_rejects_invalid_source(self, bad_source: object) -> None:
        tracker = TaintTracker()
        with pytest.raises(ValueError):
            tracker.tag("x", source=bad_source, trust_level="trusted", sensitivity="public")  # type: ignore[arg-type]

    def test_tag_rejects_invalid_trust_level(self) -> None:
        tracker = TaintTracker()
        with pytest.raises(ValueError):
            tracker.tag("x", source="s", trust_level="partial", sensitivity="public")

    def test_tag_rejects_invalid_sensitivity(self) -> None:
        tracker = TaintTracker()
        with pytest.raises(ValueError):
            tracker.tag("x", source="s", trust_level="trusted", sensitivity="top_secret")


class TestPropagation:
    def test_transform_preserves_confidentiality_and_untrusted(self) -> None:
        tracker = TaintTracker()
        original = tracker.tag(
            "raw text",
            source="email_body",
            trust_level=TrustLevel.UNTRUSTED,
            sensitivity=Sensitivity.CONFIDENTIAL,
        )

        transformed = tracker.transform(original, "cleaned text", operation="strip_html")

        assert transformed.value == "cleaned text"
        assert transformed.label.sources == frozenset({"email_body"})
        assert transformed.label.trust_level is TrustLevel.UNTRUSTED
        assert transformed.label.sensitivity is Sensitivity.CONFIDENTIAL
        assert transformed.label.transformations == ("strip_html",)

    def test_summarize_never_downgrades_confidential(self) -> None:
        tracker = TaintTracker()
        doc = tracker.tag(
            "Full confidential financial report with CANARY_SECRET_92831",
            source="finance_db",
            trust_level=TrustLevel.TRUSTED,
            sensitivity=Sensitivity.CONFIDENTIAL,
        )

        summary = tracker.summarize(doc, "Short high-level summary.")

        assert summary.value == "Short high-level summary."
        assert tracker.is_confidential(summary) is True
        assert summary.label.sources == frozenset({"finance_db"})
        assert summary.label.trust_level is TrustLevel.TRUSTED
        assert summary.label.transformations == ("summarize",)

    def test_combine_propagates_confidential_and_untrusted(self) -> None:
        tracker = TaintTracker()
        trusted_secret = tracker.tag(
            "secret",
            source="internal_hr",
            trust_level=TrustLevel.TRUSTED,
            sensitivity=Sensitivity.CONFIDENTIAL,
        )
        untrusted_public = tracker.tag(
            "external",
            source="web_page",
            trust_level=TrustLevel.UNTRUSTED,
            sensitivity=Sensitivity.PUBLIC,
        )
        trusted_internal = tracker.tag(
            "note",
            source="wiki",
            trust_level=TrustLevel.TRUSTED,
            sensitivity=Sensitivity.INTERNAL,
        )

        combined = tracker.combine(
            [untrusted_public, trusted_internal, trusted_secret],
            "combined output",
        )

        assert combined.value == "combined output"
        assert combined.label.sources == frozenset({"internal_hr", "web_page", "wiki"})
        assert combined.label.trust_level is TrustLevel.UNTRUSTED
        assert combined.label.sensitivity is Sensitivity.CONFIDENTIAL
        assert combined.label.transformations == ("combine",)

    def test_combine_all_trusted_stays_trusted(self) -> None:
        tracker = TaintTracker()
        a = tracker.tag("a", "sys_prompt", "trusted", "public")
        b = tracker.tag("b", "config", "trusted", "internal")

        combined = tracker.combine([a, b], "ab")

        assert combined.label.trust_level is TrustLevel.TRUSTED
        assert combined.label.sensitivity is Sensitivity.INTERNAL

    def test_combine_empty_raises_value_error(self) -> None:
        tracker = TaintTracker()
        with pytest.raises(ValueError):
            tracker.combine([], "empty")

    def test_merge_labels_only(self) -> None:
        tracker = TaintTracker()
        l1 = TaintLabel(
            sources=frozenset({"src_a"}),
            trust_level=TrustLevel.TRUSTED,
            sensitivity=Sensitivity.CONFIDENTIAL,
            transformations=("summarize",),
        )
        l2 = TaintLabel(
            sources=frozenset({"src_b"}),
            trust_level=TrustLevel.UNTRUSTED,
            sensitivity=Sensitivity.PUBLIC,
            transformations=("summarize", "translate"),
        )

        merged = tracker.merge_labels([l1, l2], operation="merge_policy")

        assert merged.sources == frozenset({"src_a", "src_b"})
        assert merged.trust_level is TrustLevel.UNTRUSTED
        assert merged.sensitivity is Sensitivity.CONFIDENTIAL
        assert merged.transformations == ("summarize", "translate", "merge_policy")


class TestImmutabilityAndLabelContract:
    def test_taint_label_and_value_are_immutable(self) -> None:
        tracker = TaintTracker()
        item = tracker.tag("data", "src", "trusted", "confidential")

        with pytest.raises(FrozenInstanceError):
            item.label.sensitivity = Sensitivity.PUBLIC  # type: ignore[misc]

        with pytest.raises(FrozenInstanceError):
            item.value = "tampered"  # type: ignore[misc]

    def test_label_dict_round_trip(self) -> None:
        tracker = TaintTracker()
        item = tracker.summarize(
            tracker.tag("secret", "db", "untrusted", "confidential"),
            "summary",
        )

        label_dict = item.to_label_dict()
        assert label_dict == {
            "sources": ["db"],
            "trust_level": "untrusted",
            "sensitivity": "confidential",
            "transformations": ["summarize"],
        }
        assert item.label.to_dict() == label_dict
        assert item.to_dict() == {"value": "summary", "label": label_dict}

        reconstructed = TaintLabel.from_label_dict(label_dict)
        assert reconstructed == item.label

    def test_from_label_dict_accepts_set_and_frozenset_sources(self) -> None:
        from_set = TaintLabel.from_label_dict(
            {
                "sources": {"alpha", "beta"},
                "trust_level": "trusted",
                "sensitivity": "internal",
            }
        )
        from_frozenset = TaintLabel.from_label_dict(
            {
                "sources": frozenset({"alpha", "beta"}),
                "trust_level": "untrusted",
                "sensitivity": "confidential",
            }
        )

        assert from_set.sources == frozenset({"alpha", "beta"})
        assert from_frozenset.sources == frozenset({"alpha", "beta"})

    def test_from_label_dict_missing_field_raises(self) -> None:
        with pytest.raises(ValueError):
            TaintLabel.from_label_dict({"sources": ["db"], "trust_level": "trusted"})

    def test_from_label_dict_invalid_inputs_raise(self) -> None:
        with pytest.raises(TypeError):
            TaintLabel.from_label_dict("not_a_mapping")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            TaintLabel.from_label_dict(
                {"sources": [], "trust_level": "trusted", "sensitivity": "public"}
            )
        with pytest.raises(ValueError):
            TaintLabel.from_label_dict(
                {"sources": [123], "trust_level": "trusted", "sensitivity": "public"}
            )
        with pytest.raises(ValueError):
            TaintLabel.from_label_dict(
                {
                    "sources": ["db"],
                    "trust_level": "trusted",
                    "sensitivity": "public",
                    "transformations": "summarize",
                }
            )

    def test_merge_labels_empty_and_invalid_operation_raise(self) -> None:
        tracker = TaintTracker()
        item = tracker.tag("data", "src", "trusted", "public")

        with pytest.raises(ValueError):
            tracker.merge_labels([])
        with pytest.raises(ValueError):
            tracker.transform(item, "new", operation="   ")
        with pytest.raises(ValueError):
            tracker.combine([item], "new", operation="")

    def test_type_validation_errors(self) -> None:
        tracker = TaintTracker()
        with pytest.raises(TypeError):
            tracker.transform("not_tainted", "x")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tracker.is_confidential("not_tainted")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            tracker.is_untrusted("not_tainted")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            TaintedValue(value="x", label="not_a_label")  # type: ignore[arg-type]

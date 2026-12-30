"""Taint tracking for data provenance, trust level, and sensitivity.

This module uses a monotonic lattice so that taint metadata is preserved
across transformations, summaries, and combinations:
- TrustLevel: TRUSTED only when all contributing inputs are TRUSTED.
- Sensitivity: max(input sensitivities), where PUBLIC < INTERNAL < CONFIDENTIAL.
- Sources: immutable union of all contributing source identifiers.

No downgrade or declassification methods are provided.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Any


class TrustLevel(str, Enum):
    """Trust classification for data entering or moving through an agent."""

    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Sensitivity(IntEnum):
    """Ordered sensitivity levels used to prevent automatic downgrades."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2

    @property
    def label(self) -> str:
        """Return the lowercase string representation of the sensitivity level."""
        return self.name.lower()


def _parse_trust_level(value: TrustLevel | str) -> TrustLevel:
    """Validate and normalize a TrustLevel enum or string value."""
    if isinstance(value, TrustLevel):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        for member in TrustLevel:
            if member.value == normalized:
                return member
    raise ValueError(
        f"Invalid trust_level {value!r}; expected 'trusted' or 'untrusted'."
    )


def _parse_sensitivity(value: Sensitivity | str) -> Sensitivity:
    """Validate and normalize a Sensitivity enum or string value."""
    if isinstance(value, Sensitivity):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        for member in Sensitivity:
            if member.label == normalized:
                return member
    raise ValueError(
        f"Invalid sensitivity {value!r}; expected 'public', 'internal', or 'confidential'."
    )


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    """Ensure a metadata string field is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string.")
    return value.strip()


@dataclass(frozen=True)
class TaintLabel:
    """Immutable taint metadata attached to a value."""

    sources: frozenset[str]
    trust_level: TrustLevel
    sensitivity: Sensitivity
    transformations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.sources, frozenset):
            object.__setattr__(self, "sources", frozenset(self.sources))
        if not self.sources or any(
            not isinstance(src, str) or not src.strip() for src in self.sources
        ):
            raise ValueError("sources must contain at least one non-empty string.")
        object.__setattr__(self, "trust_level", _parse_trust_level(self.trust_level))
        object.__setattr__(self, "sensitivity", _parse_sensitivity(self.sensitivity))
        if not isinstance(self.transformations, tuple):
            object.__setattr__(self, "transformations", tuple(self.transformations))

    def to_label_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable Label-compatible dict for Member A / Member C."""
        return {
            "sources": sorted(self.sources),
            "trust_level": self.trust_level.value,
            "sensitivity": self.sensitivity.label,
            "transformations": list(self.transformations),
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for to_label_dict()."""
        return self.to_label_dict()

    @classmethod
    def from_label_dict(cls, data: Mapping[str, Any]) -> TaintLabel:
        """Reconstruct a TaintLabel from a Member A / Member C Label-compatible dict."""
        if not isinstance(data, Mapping):
            raise TypeError("data must be a mapping.")
        for key in ("sources", "trust_level", "sensitivity"):
            if key not in data:
                raise ValueError(f"Missing required label field: {key!r}.")

        raw_sources = data["sources"]
        if isinstance(raw_sources, str):
            sources = frozenset({_validate_non_empty_str(raw_sources, "sources")})
        elif isinstance(raw_sources, (Sequence, set, frozenset)):
            sources = frozenset(
                _validate_non_empty_str(src, "sources entry") for src in raw_sources
            )
        else:
            raise ValueError(
                "sources must be a string, sequence, set, or frozenset of strings."
            )

        raw_transforms = data.get("transformations", ())
        if isinstance(raw_transforms, str) or not isinstance(raw_transforms, Sequence):
            raise ValueError("transformations must be a sequence of strings.")
        transformations = tuple(
            _validate_non_empty_str(op, "transformations entry")
            for op in raw_transforms
        )

        return cls(
            sources=sources,
            trust_level=_parse_trust_level(data["trust_level"]),
            sensitivity=_parse_sensitivity(data["sensitivity"]),
            transformations=transformations,
        )


@dataclass(frozen=True)
class TaintedValue:
    """Immutable wrapper pairing arbitrary data with its TaintLabel."""

    value: Any
    label: TaintLabel

    def __post_init__(self) -> None:
        if not isinstance(self.label, TaintLabel):
            raise TypeError("label must be a TaintLabel instance.")

    def to_label_dict(self) -> dict[str, Any]:
        """Return the underlying TaintLabel in Label-compatible dict format."""
        return self.label.to_label_dict()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict containing both value and label."""
        return {
            "value": self.value,
            "label": self.label.to_label_dict(),
        }


class TaintTracker:
    """Tracks and propagates taint labels without allowing automatic downgrades."""

    def tag(
        self,
        value: Any,
        source: str,
        trust_level: TrustLevel | str,
        sensitivity: Sensitivity | str,
    ) -> TaintedValue:
        """Attach an initial source, trust level, and sensitivity to raw data."""
        clean_source = _validate_non_empty_str(source, "source")
        label = TaintLabel(
            sources=frozenset({clean_source}),
            trust_level=_parse_trust_level(trust_level),
            sensitivity=_parse_sensitivity(sensitivity),
            transformations=(),
        )
        return TaintedValue(value=value, label=label)

    def transform(
        self,
        item: TaintedValue,
        new_value: Any,
        operation: str = "transform",
    ) -> TaintedValue:
        """Carry forward all taint metadata unchanged and append operation lineage."""
        if not isinstance(item, TaintedValue):
            raise TypeError("item must be a TaintedValue instance.")
        clean_op = _validate_non_empty_str(operation, "operation")
        new_label = TaintLabel(
            sources=item.label.sources,
            trust_level=item.label.trust_level,
            sensitivity=item.label.sensitivity,
            transformations=item.label.transformations + (clean_op,),
        )
        return TaintedValue(value=new_value, label=new_label)

    def summarize(
        self,
        item: TaintedValue,
        summary: str,
    ) -> TaintedValue:
        """Preserve full taint metadata on summarized text; never downgrades."""
        return self.transform(item, summary, operation="summarize")

    def merge_labels(
        self,
        labels: Sequence[TaintLabel],
        operation: str = "combine",
    ) -> TaintLabel:
        """Pure label-only merge for policy/gateway components.

        - sources: union of all input sources
        - trust_level: UNTRUSTED if any input is UNTRUSTED, else TRUSTED
        - sensitivity: max(input sensitivities) (PUBLIC < INTERNAL < CONFIDENTIAL)
        - transformations: ordered union of existing lineage entries plus operation
        """
        if not labels:
            raise ValueError("labels must contain at least one TaintLabel.")
        clean_op = _validate_non_empty_str(operation, "operation")

        merged_sources: set[str] = set()
        merged_trust = TrustLevel.TRUSTED
        merged_sensitivity = Sensitivity.PUBLIC
        merged_transforms: list[str] = []

        for label in labels:
            if not isinstance(label, TaintLabel):
                raise TypeError("All entries in labels must be TaintLabel instances.")
            merged_sources.update(label.sources)
            if label.trust_level is TrustLevel.UNTRUSTED:
                merged_trust = TrustLevel.UNTRUSTED
            if label.sensitivity > merged_sensitivity:
                merged_sensitivity = label.sensitivity
            for step in label.transformations:
                if step not in merged_transforms:
                    merged_transforms.append(step)

        merged_transforms.append(clean_op)

        return TaintLabel(
            sources=frozenset(merged_sources),
            trust_level=merged_trust,
            sensitivity=merged_sensitivity,
            transformations=tuple(merged_transforms),
        )

    def combine(
        self,
        items: Sequence[TaintedValue],
        combined_value: Any,
        operation: str = "combine",
    ) -> TaintedValue:
        """Merge taint metadata across inputs using conservative lattice rules.

        Raises ValueError if items is empty.
        """
        if not items:
            raise ValueError("items must contain at least one TaintedValue.")
        for item in items:
            if not isinstance(item, TaintedValue):
                raise TypeError("All entries in items must be TaintedValue instances.")
        merged_label = self.merge_labels(
            [item.label for item in items],
            operation=operation,
        )
        return TaintedValue(value=combined_value, label=merged_label)

    def is_confidential(self, item: TaintedValue) -> bool:
        """Return True if the item has CONFIDENTIAL sensitivity."""
        if not isinstance(item, TaintedValue):
            raise TypeError("item must be a TaintedValue instance.")
        return item.label.sensitivity is Sensitivity.CONFIDENTIAL

    def is_untrusted(self, item: TaintedValue) -> bool:
        """Return True if the item has UNTRUSTED trust level."""
        if not isinstance(item, TaintedValue):
            raise TypeError("item must be a TaintedValue instance.")
        return item.label.trust_level is TrustLevel.UNTRUSTED

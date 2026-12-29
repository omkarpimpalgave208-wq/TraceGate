from dataclasses import dataclass, field


@dataclass
class Label:
    """TEMPORARY ADAPTER for Person B's models.py Label contract."""
    trust: str = "untrusted"
    confidentiality: str = "confidential"
    authorized_readers: list[str] = field(default_factory=list)
    canary: str | None = None
    source: str | None = None

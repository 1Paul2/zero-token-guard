"""Built-in detectors (secrets, personal data, packages, Python and JS/TS rules)."""

from zero_token_guard.detectors.base import Detector, SourceFile

__all__ = ["Detector", "SourceFile", "default_detectors"]


def default_detectors() -> list[Detector]:
    """The detectors enabled by default. Each detector issue (#15-#19) adds its own here."""
    return []

"""Built-in detectors (secrets, personal data, packages, Python and JS/TS rules)."""

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.js_rules import JavaScriptRulesDetector
from zero_token_guard.detectors.packages import PackagesDetector
from zero_token_guard.detectors.personal_data import PersonalDataDetector
from zero_token_guard.detectors.python_rules import PythonRulesDetector
from zero_token_guard.detectors.secrets import SecretsDetector

__all__ = [
    "Detector",
    "JavaScriptRulesDetector",
    "PackagesDetector",
    "PersonalDataDetector",
    "PythonRulesDetector",
    "SecretsDetector",
    "SourceFile",
    "default_detectors",
]


def default_detectors() -> list[Detector]:
    """The detectors enabled by default."""
    return [
        SecretsDetector(),
        PersonalDataDetector(),
        PackagesDetector(),
        PythonRulesDetector(),
        JavaScriptRulesDetector(),
    ]

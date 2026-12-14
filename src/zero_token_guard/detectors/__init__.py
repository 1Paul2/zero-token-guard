"""Built-in detectors (secrets, personal data, packages, known vulnerabilities, lockfiles,
Python and JS/TS rules)."""

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.javascript.detector import JavaScriptRulesDetector
from zero_token_guard.detectors.packages.lockfiles import LockfileDetector
from zero_token_guard.detectors.packages.osv import VulnerabilitiesDetector
from zero_token_guard.detectors.packages.registry import PackagesDetector
from zero_token_guard.detectors.personal_data import PersonalDataDetector
from zero_token_guard.detectors.python.detector import PythonRulesDetector
from zero_token_guard.detectors.secrets import SecretsDetector

__all__ = [
    "Detector",
    "JavaScriptRulesDetector",
    "LockfileDetector",
    "PackagesDetector",
    "PersonalDataDetector",
    "PythonRulesDetector",
    "SecretsDetector",
    "SourceFile",
    "VulnerabilitiesDetector",
    "default_detectors",
]


def default_detectors() -> list[Detector]:
    """The detectors enabled by default."""
    return [
        SecretsDetector(),
        PersonalDataDetector(),
        PackagesDetector(),
        VulnerabilitiesDetector(),
        LockfileDetector(),
        PythonRulesDetector(),
        JavaScriptRulesDetector(),
    ]

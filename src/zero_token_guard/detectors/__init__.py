"""Built-in detectors (secrets, personal data, packages, known vulnerabilities, package
sources, Python, JS/TS, PHP and Go rules, HTML templates, GitHub Actions workflows, containers,
Supabase migrations, Firebase rules, Terraform files, shell scripts, agent
settings, hidden text)."""

from zero_token_guard.detectors.agent_config import AgentConfigDetector
from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.containers import ContainersDetector
from zero_token_guard.detectors.firebase import FirebaseDetector
from zero_token_guard.detectors.hidden_text import HiddenTextDetector
from zero_token_guard.detectors.javascript.detector import JavaScriptRulesDetector
from zero_token_guard.detectors.languages.csharp import CSharpRulesDetector
from zero_token_guard.detectors.languages.go import GoRulesDetector
from zero_token_guard.detectors.languages.java import JavaRulesDetector
from zero_token_guard.detectors.languages.php import PhpRulesDetector
from zero_token_guard.detectors.languages.ruby import RubyRulesDetector
from zero_token_guard.detectors.packages.osv import VulnerabilitiesDetector
from zero_token_guard.detectors.packages.registry import PackagesDetector
from zero_token_guard.detectors.packages.sources import SourcesDetector
from zero_token_guard.detectors.personal_data import PersonalDataDetector
from zero_token_guard.detectors.python.detector import PythonRulesDetector
from zero_token_guard.detectors.secrets import SecretsDetector
from zero_token_guard.detectors.shell import ShellDetector
from zero_token_guard.detectors.supabase import SupabaseDetector
from zero_token_guard.detectors.templates import TemplatesDetector
from zero_token_guard.detectors.terraform import TerraformDetector
from zero_token_guard.detectors.workflows import WorkflowsDetector

__all__ = [
    "AgentConfigDetector",
    "CSharpRulesDetector",
    "ContainersDetector",
    "Detector",
    "FirebaseDetector",
    "GoRulesDetector",
    "HiddenTextDetector",
    "JavaRulesDetector",
    "JavaScriptRulesDetector",
    "PackagesDetector",
    "PersonalDataDetector",
    "PhpRulesDetector",
    "PythonRulesDetector",
    "RubyRulesDetector",
    "SecretsDetector",
    "ShellDetector",
    "SourcesDetector",
    "SupabaseDetector",
    "TemplatesDetector",
    "TerraformDetector",
    "SourceFile",
    "VulnerabilitiesDetector",
    "WorkflowsDetector",
    "default_detectors",
]


def default_detectors() -> list[Detector]:
    """The detectors enabled by default."""
    return [
        SecretsDetector(),
        PersonalDataDetector(),
        PackagesDetector(),
        VulnerabilitiesDetector(),
        SourcesDetector(),
        PythonRulesDetector(),
        JavaScriptRulesDetector(),
        PhpRulesDetector(),
        GoRulesDetector(),
        JavaRulesDetector(),
        CSharpRulesDetector(),
        RubyRulesDetector(),
        TemplatesDetector(),
        WorkflowsDetector(),
        ContainersDetector(),
        SupabaseDetector(),
        FirebaseDetector(),
        TerraformDetector(),
        ShellDetector(),
        AgentConfigDetector(),
        HiddenTextDetector(),
    ]

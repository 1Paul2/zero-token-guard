"""Rules for AI models, whose files can run code when they are loaded.

- ZTG-PY-019 A model loaded with a format that runs code: `torch.load(path, weights_only=False)`,
  `numpy.load(path, allow_pickle=True)`, Keras with `safe_mode=False`, and `joblib.load` of a
  file that is not named in the code.
- ZTG-PY-020 `trust_remote_code=True`: the model brings its own program, and the owner of the
  model can change it later. It is accepted with `revision` as a full commit hash.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value
from zero_token_guard.detectors.python.rule import python_rule

MODEL_RULE = python_rule(
    "ZTG-PY-019",
    "AI model that can run code when it is loaded",
    "CWE-502",
    "A08",
    "keep weights_only=True, or use the safetensors format, which only has numbers",
    "Deserialization_Cheat_Sheet",
)
REMOTE_CODE_RULE = python_rule(
    "ZTG-PY-020",
    "AI model that brings its own program",
    "CWE-829",
    "A08",
    "remove trust_remote_code, or read the code of the model and fix its version with "
    'revision="<commit hash>"',
    "Secure_AI_Model_Ops_Cheat_Sheet",
)

FULL_COMMIT = re.compile(r"[0-9a-f]{40}")


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name == "load":
        path = node.args[0] if node.args else keyword_value(node, "filename")
        unsafe = (
            owner == "torch"
            and is_constant(keyword_value(node, "weights_only"), False)
            or owner in {"np", "numpy"}
            and is_constant(keyword_value(node, "allow_pickle"), True)
            or owner == "joblib"
            and path is not None
            and not context.is_static(path)
        )
    else:
        unsafe = name == "enable_unsafe_deserialization" or (
            name == "load_model" and is_constant(keyword_value(node, "safe_mode"), False)
        )
    if unsafe:
        context.report(MODEL_RULE, node)

    if is_constant(keyword_value(node, "trust_remote_code"), True):
        revision = keyword_value(node, "revision")
        if not (isinstance(revision, ast.Constant) and FULL_COMMIT.fullmatch(str(revision.value))):
            context.report(REMOTE_CODE_RULE, node)

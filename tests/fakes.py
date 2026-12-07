"""Fake secrets for tests, assembled at runtime from pieces.

The repository never contains a complete token, which keeps GitHub push protection and other
secret scanners quiet. Example files under tests/rules/ write `@@NAME@@` instead of a value;
`expand` replaces it with the fake value of that name before scanning.
"""

import random
import re
import string

ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"


def rnd(n, seed, alphabet=ALNUM):
    """Deterministic random-looking characters (same output on every run)."""
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


def joined(*parts):
    return "".join(parts)


AWS_ID = joined("AK", "IA", rnd(16, 1, string.ascii_uppercase + string.digits))
AWS_SECRET = rnd(40, 2, B64)
GITHUB = joined("gh", "p_", rnd(36, 3))
GITHUB_PAT = joined("github", "_pat_", rnd(82, 4, ALNUM + "_"))
GITLAB = joined("gl", "pat-", rnd(20, 5))
STRIPE = joined("sk", "_live_", rnd(24, 6))
GOOGLE = joined("AI", "za", rnd(35, 7))
SLACK = joined("xo", "xb-", rnd(11, 8, string.digits), "-", rnd(24, 9))
UPPER = string.ascii_uppercase
SLACK_HOOK = joined(
    "https://hooks.slack", ".com/services/T", rnd(9, 10, UPPER), "/B", rnd(9, 11, UPPER), "/"
) + rnd(24, 12)
PRIVATE_KEY = joined(
    "-----BEGIN RSA ", "PRIVATE KEY-----\n", rnd(64, 13, B64), "\n", rnd(64, 14, B64)
)
OPENAI = joined("sk", "-proj-", rnd(48, 15))
ANTHROPIC = joined("sk", "-ant-api03-", rnd(40, 16))
SENDGRID = joined("S", "G.", rnd(22, 17), ".", rnd(43, 18))
NPM = joined("np", "m_", rnd(36, 19))
PYPI = joined("pypi-AgEI", "cHlwaS5vcmc", rnd(60, 20))
HUGGINGFACE = joined("h", "f_", rnd(34, 21))
TELEGRAM = joined(rnd(9, 22, "123456789"), ":A", "A", rnd(33, 23))
AZURE = joined("Account", "Key=", rnd(86, 24, B64), "==")
JWT = joined("ey", "J", rnd(20, 25), ".ey", "J", rnd(30, 26), ".", rnd(30, 27))
DB_PASSWORD = "Xk9#mP2vLq"  # ztg-ignore: ZTG-SEC-020
PASSWORD = "Tr0ub4dor&3xK"  # ztg-ignore: ZTG-SEC-020

#: Every fake value, by the name used in `@@NAME@@` placeholders.
FAKES = {
    name: value
    for name, value in dict(globals()).items()
    if name.isupper() and isinstance(value, str) and name not in {"ALNUM", "B64", "UPPER"}
}

PLACEHOLDER = re.compile(r"@@([A-Z_]+)@@")


def expand(text):
    """Replace every `@@NAME@@` with the fake value of that name."""
    return PLACEHOLDER.sub(lambda match: FAKES[match.group(1)], text)

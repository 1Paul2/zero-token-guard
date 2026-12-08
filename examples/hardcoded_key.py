"""A hardcoded API key and password: anyone who can read the code can use them.

Fix: read them from the environment, e.g. os.environ["PAYMENTS_API_KEY"], and revoke the
leaked ones. Both values below are fake and match no provider.

AWS's documented example key (AKIAIOSFODNN7EXAMPLE) is not used here on purpose: the guard
knows it is an example and never reports it.
"""

PAYMENTS_API_KEY = "k8Qz3vN1pX7rT2mW9yL4bH6c"  # expected: ZTG-SEC-020
DATABASE_PASSWORD = "Tr0ub4dor&3xK"  # expected: ZTG-SEC-020


def headers():
    return {"Authorization": f"Bearer {PAYMENTS_API_KEY}"}

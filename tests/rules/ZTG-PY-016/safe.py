from datetime import UTC, datetime, timedelta

import jwt


def session(user, key):
    expires = datetime.now(UTC) + timedelta(minutes=15)
    return jwt.encode({"sub": user.id, "exp": expires}, key, algorithm="HS256")

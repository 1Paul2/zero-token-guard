import jwt


def session(user, key):
    return jwt.encode({"sub": user.id}, key, algorithm="HS256")

import os

JWT_SECRET = os.environ["JWT_SECRET"]
LOG_LEVEL = os.environ.get("LOG_LEVEL", "info")

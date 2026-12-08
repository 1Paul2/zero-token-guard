import logging

logger = logging.getLogger(__name__)


def login(username, password):
    logger.info("login attempt user=%s (password length %d)", username, len(password))
    return check(username, password)

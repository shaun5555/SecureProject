import secrets


def session_token():
    return secrets.token_hex(16)

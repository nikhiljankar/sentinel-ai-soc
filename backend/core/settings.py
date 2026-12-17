import os


def get_setting(name, default=None):
    return os.environ.get(name, default)


def oidc_settings():
    return {
        "jwks_url": get_setting("SENTINEL_OIDC_JWKS_URL"),
        "issuer": get_setting("SENTINEL_OIDC_ISSUER"),
        "audience": get_setting("SENTINEL_OIDC_AUDIENCE"),
    }

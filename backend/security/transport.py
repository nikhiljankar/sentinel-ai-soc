"""Select development compatibility or verified deployment transports."""

import os
import ssl


def deployment_transport(environ=None) -> bool:
    environ = os.environ if environ is None else environ
    profile = environ.get("SENTINEL_TRANSPORT_PROFILE", "development")
    if profile not in ("development", "deployment"):
        raise ValueError("SENTINEL_TRANSPORT_PROFILE must be development or deployment")
    return profile == "deployment"


def identity_tls_context(environ=None):
    environ = os.environ if environ is None else environ
    ca_file = environ.get("SENTINEL_IDP_TLS_CA")
    if deployment_transport(environ) and not ca_file:
        raise ValueError("Deployment identity connections require SENTINEL_IDP_TLS_CA")
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    return context

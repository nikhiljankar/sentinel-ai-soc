"""Tenant-bound OpenSearch reader configuration and provisioning contract."""

import json
import os
import re
import ssl
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from backend.analyst_search.fields import FIELDS
from backend.events.storage import OPENSEARCH_INDEX_NAME

_INDEX = re.compile(r"[a-z0-9][a-z0-9_-]{0,199}")


def reader_role(tenant):
    return "sentinel_analyst_" + sha256(tenant.encode()).hexdigest()[:32]


def role_definition(tenant, index):
    if not _INDEX.fullmatch(index):
        raise ValueError("A single concrete search index is required")
    return {"cluster_permissions": [], "index_permissions": [{
        "index_patterns": [index], "allowed_actions": ["search"],
        "dls": json.dumps({"term": {"tenant_id": tenant}}, separators=(",", ":")),
        "fls": ["tenant_id", *FIELDS],
    }]}


def open_reader(tenant):
    from opensearchpy import OpenSearch

    role = reader_role(tenant)
    directory = Path(os.environ["SENTINEL_ANALYST_SEARCH_CREDENTIAL_DIR"])
    with (directory / (role + ".json")).open(encoding="utf-8") as file:
        credentials = json.load(file)
    username = credentials["username"]
    password = credentials["password"]
    if not all(isinstance(value, str) and value for value in (username, password)):
        raise ValueError("Invalid analyst reader identity")

    endpoint = os.environ["SENTINEL_OPENSEARCH_URL"]
    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.query or url.fragment or url.path not in ("", "/")):
        raise ValueError("Analyst search requires verified HTTPS")
    index = os.environ.get("SENTINEL_ANALYST_SEARCH_INDEX", OPENSEARCH_INDEX_NAME)
    if not _INDEX.fullmatch(index):
        raise ValueError("A single concrete search index is required")
    context = ssl.create_default_context(cafile=os.environ.get("SENTINEL_OPENSEARCH_TLS_CA"))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    client = OpenSearch(hosts=[endpoint], http_auth=(username, password),
                        ssl_context=context, timeout=3, max_retries=0, retry_on_timeout=False)
    try:
        identity = client.transport.perform_request("GET", "/_plugins/_security/authinfo")
        if identity.get("user_name") != username or identity.get("roles") != [role]:
            raise ValueError("Analyst search reader role does not match the tenant")
    except Exception:
        client.close()
        raise
    return client, index

"""Tenant- and purpose-bound encryption using an externally provisioned Vault Transit key."""

import base64
from collections.abc import Callable
from dataclasses import dataclass
import http.client
import json
from pathlib import Path
import re
import ssl
from typing import Protocol
from urllib.parse import urlsplit

_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_CIPHERTEXT = re.compile(r"vault:v([1-9][0-9]{0,8}):[A-Za-z0-9+/=]+")


class KeyServiceError(RuntimeError):
    """The provider could not complete the operation."""


@dataclass(frozen=True)
class EncryptedValue:
    key_id: str
    version: int
    ciphertext: str


class KeyProvider(Protocol):
    def encrypt(self, tenant_id: str, plaintext: bytes) -> EncryptedValue: ...

    def decrypt(self, tenant_id: str, value: EncryptedValue) -> bytes: ...


class VaultTransit:
    """One trusted tenant and key binding per workload and credential.

    Vault policy independently limits the credential to the two operations on
    the bound key. Deployment config chooses the purpose. The caller supplies
    an already-authorized tenant identity and cannot change the purpose.
    """

    def __init__(self, *, tenant_id: str, endpoint: str, ca_file: Path,
                 token_file: Path, audit: Callable[[str, str, str, str], None],
                 purpose: str | None = None):
        if not _IDENTIFIER.fullmatch(tenant_id):
            raise ValueError("invalid Transit tenant identifier")
        if purpose is not None and not _IDENTIFIER.fullmatch(purpose):
            raise ValueError("invalid Transit key purpose")
        url = urlsplit(endpoint)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.path not in ("", "/") or url.query or url.fragment):
            raise ValueError("Transit endpoint must be an HTTPS origin")
        self._tenant_id = tenant_id
        self._key_id = (f"tenant-{tenant_id}.purpose-{purpose}" if purpose is not None
                        else f"tenant-{tenant_id}")
        self._host = url.hostname
        self._port = url.port or 443
        self._tls = ssl.create_default_context(cafile=str(ca_file))
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_3
        self._token_file = token_file
        self._audit = audit

    def encrypt(self, tenant_id: str, plaintext: bytes) -> EncryptedValue:
        data = self._request(tenant_id, "encrypt", {
            "plaintext": base64.b64encode(plaintext).decode("ascii"),
        })
        try:
            ciphertext = data["ciphertext"]
            match = _CIPHERTEXT.fullmatch(ciphertext)
            if match is None:
                raise ValueError
            value = EncryptedValue(self._key_id, int(match[1]), ciphertext)
        except (KeyError, TypeError, ValueError):
            self._audit("encrypt", tenant_id, self._key_id, "failed")
            raise KeyServiceError("Transit returned an invalid ciphertext") from None
        self._audit("encrypt", tenant_id, self._key_id, "succeeded")
        return value

    def decrypt(self, tenant_id: str, value: EncryptedValue) -> bytes:
        match = _CIPHERTEXT.fullmatch(value.ciphertext)
        if (value.key_id != self._key_id or match is None
                or int(match[1]) != value.version):
            self._audit("decrypt", tenant_id, self._key_id, "denied")
            raise PermissionError("invalid Transit key reference")
        data = self._request(tenant_id, "decrypt", {"ciphertext": value.ciphertext})
        try:
            plaintext = base64.b64decode(data["plaintext"], validate=True)
        except (KeyError, TypeError, ValueError):
            self._audit("decrypt", tenant_id, self._key_id, "failed")
            raise KeyServiceError("Transit returned invalid plaintext") from None
        self._audit("decrypt", tenant_id, self._key_id, "succeeded")
        return plaintext

    def _request(self, tenant_id: str, operation: str, payload: dict) -> dict:
        if tenant_id != self._tenant_id:
            self._audit(operation, tenant_id, self._key_id, "denied")
            raise PermissionError("tenant is outside the Transit workload scope")
        connection = http.client.HTTPSConnection(
            self._host, self._port, context=self._tls, timeout=5,
        )
        try:
            token = self._token_file.read_text(encoding="ascii").strip()
            if not re.fullmatch(r"[A-Za-z0-9._-]+", token):
                raise ValueError
            connection.request(
                "POST", f"/v1/transit/{operation}/{self._key_id}", json.dumps(payload),
                {"X-Vault-Token": token, "Content-Type": "application/json"},
            )
            with connection.getresponse() as response:
                if response.status != 200:
                    raise ValueError
                body = response.read(4 * 1024 * 1024 + 1)
                if len(body) > 4 * 1024 * 1024:
                    raise ValueError
                data = json.loads(body)["data"]
                if not isinstance(data, dict):
                    raise ValueError
                return data
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            self._audit(operation, tenant_id, self._key_id, "failed")
            raise KeyServiceError("Transit operation failed") from None
        finally:
            connection.close()

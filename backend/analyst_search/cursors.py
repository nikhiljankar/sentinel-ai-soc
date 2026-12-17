"""Short-lived continuation tokens bound to the analyst and query."""

import base64
import binascii
import hmac
import json
import os
import time
from hashlib import sha256
from pathlib import Path

from backend.analyst_search.query import MAX_RESULTS

CURSOR_LIFETIME = 300


def signing_key():
    key = Path(os.environ["SENTINEL_ANALYST_SEARCH_CURSOR_KEY_FILE"]).read_bytes()
    if not 32 <= len(key) <= 128:
        raise ValueError("Invalid analyst cursor signing key")
    return key


def scope_for(principal, plan, index, context=None):
    fields = plan.model_dump(mode="json", exclude={"cursor"})
    # Existing structured-search cursors were signed before these optional fields.
    if not plan.start_exclusive:
        del fields["start_exclusive"]
    if plan.result_cap == MAX_RESULTS:
        del fields["result_cap"]
    identity = [principal.tenant_id, principal.user_id, index, fields]
    if context is not None:
        identity.append(context)
    return sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def issue(key, scope, after, seen, expires_at):
    raw = json.dumps([scope, after, seen, expires_at], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(hmac.digest(key, raw, "sha256") + raw).decode()


def read(key, scope, token):
    try:
        data = base64.b64decode(token, altchars=b"-_", validate=True)
        sig, raw = data[:32], data[32:]
        if not hmac.compare_digest(sig, hmac.digest(key, raw, "sha256")):
            raise ValueError
        token_scope, after, seen, expires_at = json.loads(raw)
        if token_scope != scope or not isinstance(after, list) or not 0 < seen < MAX_RESULTS:
            raise ValueError
        if expires_at <= int(time.time()):
            raise ValueError
        return after, seen, expires_at
    except (ValueError, TypeError, binascii.Error) as exc:
        raise ValueError("Invalid search cursor") from exc

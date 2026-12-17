import json
import uuid


def record_audit(connection, *, tenant_id, actor_id, action, resource_type,
                 resource_id=None, request_id=None, source_ip=None,
                 outcome="success", before=None, after=None, reason=None):
    connection.execute(
        """INSERT INTO audit_events
           (tenant_id,id,actor_type,actor_id,action,resource_type,resource_id,
            request_id,source_ip,outcome,before_json,after_json,reason)
           VALUES(?,?,'user',?,?,?,?,?,?,?,?,?,?)""",
        (tenant_id, "aud_" + uuid.uuid4().hex, actor_id, action, resource_type,
         resource_id, request_id, source_ip, outcome,
         json.dumps(before, separators=(",", ":"), sort_keys=True) if before is not None else None,
         json.dumps(after, separators=(",", ":"), sort_keys=True) if after is not None else None,
         reason),
    )

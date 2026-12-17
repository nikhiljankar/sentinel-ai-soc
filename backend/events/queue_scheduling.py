"""Age-ordered tenant rounds for bounded outbox claims."""


def fair_candidates(connection, table, entry_select, now_text, limit):
    # Only repository-owned table names are passed in. The second eligibility
    # check protects against a row changing before PostgreSQL takes its lock.
    eligibility = "(status='pending' AND available_at<=?) OR (status='leased' AND lease_expires_at<=?)"
    lock = f" FOR UPDATE OF {table} SKIP LOCKED" if getattr(connection, "dialect", None) == "postgresql" else ""
    return connection.execute(
        f"""WITH ranked AS (
               SELECT tenant_id AS ranked_tenant,outbox_id AS ranked_id,ROW_NUMBER() OVER (
                   PARTITION BY tenant_id ORDER BY available_at,created_at,outbox_id
               ) AS tenant_turn
               FROM {table} WHERE {eligibility}
           )
           {entry_select}
           JOIN ranked ON ranked_tenant={table}.tenant_id AND ranked_id={table}.outbox_id
           WHERE ({eligibility})
           ORDER BY tenant_turn,available_at,created_at,outbox_id
           LIMIT ?{lock}""",
        (now_text, now_text, now_text, now_text, limit),
    ).fetchall()

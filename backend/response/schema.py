"""Storage for human recommendations and their independent approvals."""


def install_response_ledger(connection):
    connection.execute(
        """CREATE TABLE response_recommendations (
               tenant_id TEXT NOT NULL,
               recommendation_id TEXT NOT NULL,
               case_id TEXT NOT NULL,
               recommendation TEXT NOT NULL CHECK(length(trim(recommendation)) BETWEEN 1 AND 1000),
               recommended_by TEXT NOT NULL,
               recommended_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,recommendation_id),
               UNIQUE(tenant_id,recommendation_id,recommended_by),
               FOREIGN KEY(tenant_id,case_id) REFERENCES investigation_cases(tenant_id,case_id),
               FOREIGN KEY(tenant_id,recommended_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE response_approvals (
               tenant_id TEXT NOT NULL,
               recommendation_id TEXT NOT NULL,
               recommended_by TEXT NOT NULL,
               approved_by TEXT NOT NULL CHECK(approved_by <> recommended_by),
               approved_at TEXT NOT NULL,
               reason TEXT NOT NULL CHECK(length(trim(reason)) BETWEEN 1 AND 500),
               PRIMARY KEY(tenant_id,recommendation_id),
               FOREIGN KEY(tenant_id,recommendation_id,recommended_by)
                   REFERENCES response_recommendations(tenant_id,recommendation_id,recommended_by),
               FOREIGN KEY(tenant_id,approved_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    for table in ("response_recommendations", "response_approvals"):
        for operation in ("UPDATE", "DELETE"):
            connection.execute(
                f"CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table} "
                "BEGIN SELECT RAISE(ABORT,'response ledger is append only'); END"
            )
        if getattr(connection, "dialect", None) == "postgresql":
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_isolation ON {table} "
                "USING (tenant_id=sentinel_current_tenant_context()) "
                "WITH CHECK (tenant_id=sentinel_current_tenant_context())"
            )
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")
    for permission, description in (
        ("response:recommend", "Record a case response recommendation"),
        ("response:approve", "Approve another user's case response recommendation"),
    ):
        connection.execute("INSERT INTO permissions(code,description) VALUES(?,?)", (permission, description))
        connection.execute(
            """INSERT INTO role_permissions(role_id,permission_code)
               SELECT id,? FROM roles WHERE name='tenant_admin'
                  OR (name='security_analyst' AND ?='response:recommend')""",
            (permission, permission),
        )

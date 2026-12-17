"""Additive storage for incident decisions, feature revisions and ingestion usage."""


def install_capability_schema(connection):
    connection.execute(
        """CREATE TABLE case_incident_decisions (
               tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision > 0),
               rubric_version TEXT NOT NULL, compromise TEXT NOT NULL, business_impact TEXT NOT NULL,
               investigation_priority TEXT,
               severity TEXT NOT NULL, is_incident INTEGER NOT NULL CHECK(is_incident IN (0,1)),
               evidence_json TEXT NOT NULL, rationale TEXT NOT NULL, decided_by TEXT NOT NULL,
               decided_at TEXT NOT NULL,
               PRIMARY KEY(tenant_id,case_id,revision),
               FOREIGN KEY(tenant_id,case_id) REFERENCES investigation_cases(tenant_id,case_id),
               FOREIGN KEY(tenant_id,decided_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE tenant_feature_revisions (
               tenant_id TEXT NOT NULL REFERENCES tenants(id), feature TEXT NOT NULL,
               revision INTEGER NOT NULL CHECK(revision > 0),
               enabled INTEGER CHECK(enabled IN (0,1)), changed_by TEXT NOT NULL,
               changed_at TEXT NOT NULL, reason TEXT NOT NULL,
               PRIMARY KEY(tenant_id,feature,revision),
               FOREIGN KEY(tenant_id,changed_by) REFERENCES tenant_memberships(tenant_id,user_id)
           )"""
    )
    connection.execute(
        """CREATE TABLE accepted_ingestion_usage (
               tenant_id TEXT NOT NULL, ingestion_id TEXT NOT NULL, workload_id TEXT NOT NULL,
               source_id TEXT NOT NULL, accepted_at TEXT NOT NULL,
               accepted_bytes INTEGER NOT NULL CHECK(accepted_bytes > 0),
               processing_us INTEGER NOT NULL CHECK(processing_us >= 0),
               PRIMARY KEY(tenant_id,ingestion_id),
               FOREIGN KEY(tenant_id,workload_id) REFERENCES event_workloads(tenant_id,workload_id)
           )"""
    )
    connection.execute(
        "CREATE INDEX idx_accepted_ingestion_usage_time ON accepted_ingestion_usage(tenant_id,accepted_at)"
    )
    postgres = getattr(connection, "dialect", None) == "postgresql"
    for table in ("case_incident_decisions", "tenant_feature_revisions", "accepted_ingestion_usage"):
        for operation in ("UPDATE", "DELETE"):
            connection.execute(
                f"CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table} "
                "BEGIN SELECT RAISE(ABORT,'capability history is append only'); END"
            )
        if postgres:
            connection.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            connection.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            connection.execute(
                f"CREATE POLICY tenant_read ON {table} FOR SELECT TO sentinel_app "
                "USING (tenant_id=sentinel_current_tenant_context())"
            )
            check = "tenant_id=sentinel_current_tenant_context()"
            if table == "accepted_ingestion_usage":
                check = """EXISTS (SELECT 1 FROM sentinel_collector_context() c
                                   WHERE c.tenant_id=accepted_ingestion_usage.tenant_id
                                     AND c.workload_id=accepted_ingestion_usage.workload_id)"""
            connection.execute(f"CREATE POLICY scoped_write ON {table} FOR INSERT TO sentinel_app WITH CHECK ({check})")
            connection.execute(f"GRANT SELECT, INSERT ON {table} TO sentinel_app")

    connection.execute("INSERT INTO permissions(code,description) VALUES('cases:classify','Review case incident classification')")
    connection.execute(
        """INSERT INTO roles(id,tenant_id,name)
           SELECT id || '_incident_reviewer',id,'incident_reviewer' FROM tenants"""
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'cases:classify' FROM roles WHERE name='incident_reviewer'"""
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'cases:read' FROM roles WHERE name='incident_reviewer'"""
    )
    connection.execute(
        """INSERT INTO role_permissions(role_id,permission_code)
           SELECT id,'alerts:read' FROM roles WHERE name='incident_reviewer'"""
    )

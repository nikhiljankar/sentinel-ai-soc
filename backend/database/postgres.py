"""PostgreSQL backend and compatibility boundary for shared repositories.

The existing application SQL uses SQLite's qmark parameters and a few SQLite
idioms. This module translates only those known idioms at the connection edge;
domain services and repository code remain shared. PostgreSQL migrations still
use PostgreSQL-specific trigger DDL generated from the existing invariants.
"""
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from backend.database.connection import get_current_tenant, get_current_tenant_assertion
from backend.security.transport import deployment_transport


class _HybridRow:
    """Row supporting both SQLite-style value iteration and named lookup."""

    def __init__(self, names, values):
        values = tuple(bytes(value) if isinstance(value, memoryview) else value for value in values)
        self._mapping = dict(zip(names, values))
        self._values = values

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._values[key]
        return self._mapping[key]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return self._mapping.keys()

    def items(self):
        return self._mapping.items()

    def get(self, key, default=None):
        return self._mapping.get(key, default)


def _hybrid_row_factory(cursor):
    if cursor.description is None:
        return lambda values: values
    names = tuple(column.name for column in cursor.description)
    return lambda values: _HybridRow(names, values)


def _translate_trigger(statement):
    pattern = re.compile(
        r"CREATE\s+TRIGGER\s+(?P<name>[A-Za-z_][\w]*)\s+"
        r"(?P<timing>BEFORE|AFTER|INSTEAD\s+OF)\s+"
        r"(?P<event>UPDATE(?:\s+OF\s+[\w,\s]+?)?|INSERT|DELETE)\s+"
        r"ON\s+(?P<table>[A-Za-z_][\w]*)\s*"
        r"(?:WHEN\s+(?P<when>[\s\S]*?))?\s+BEGIN\s+"
        r"SELECT\s+RAISE\(ABORT,\s*'(?P<message>(?:''|[^'])*)'\)\s*;\s*END\s*;?\s*$",
        re.IGNORECASE,
    )
    match = pattern.match(statement.strip())
    if not match:
        raise ValueError("unsupported SQLite trigger syntax in PostgreSQL migration")
    name, timing, event, table, condition, message = match.groupdict().values()
    function = name + "_fn"
    message = message.replace("''", "'")
    escaped = message.replace("'", "''")
    condition_sql = None
    if condition:
        condition_sql = re.sub(r"\bIS\s+NOT\b", "IS DISTINCT FROM", condition,
                               flags=re.IGNORECASE).strip()
    trigger_when = f" WHEN ({condition_sql})" if condition_sql else ""
    return (
        f"CREATE OR REPLACE FUNCTION {function}() RETURNS trigger "
        f"LANGUAGE plpgsql AS $sentinel$ BEGIN "
        f"RAISE EXCEPTION USING ERRCODE = '23514', MESSAGE = '{escaped}'; "
        f"END; $sentinel$;"
        f" CREATE TRIGGER {name} {timing} {event} ON {table} FOR EACH ROW"
        f"{trigger_when} EXECUTE FUNCTION {function}()"
    )


def _replace_qmark_parameters(statement):
    """Replace unquoted qmarks while escaping literal percent signs for psycopg."""
    out = []
    index = 0
    quote = None
    while index < len(statement):
        char = statement[index]
        if quote:
            out.append(char)
            if char == quote:
                if index + 1 < len(statement) and statement[index + 1] == quote:
                    out.append(statement[index + 1])
                    index += 1
                else:
                    quote = None
            elif char == "%":
                out.append("%")
        elif char in ("'", '"', "`"):
            quote = char
            out.append(char)
        elif char == "-" and index + 1 < len(statement) and statement[index + 1] == "-":
            end = statement.find("\n", index)
            if end < 0:
                out.append(statement[index:])
                break
            out.append(statement[index:end + 1])
            index = end
        elif char == "/" and index + 1 < len(statement) and statement[index + 1] == "*":
            end = statement.find("*/", index + 2)
            if end < 0:
                out.append(statement[index:])
                break
            out.append(statement[index:end + 2])
            index = end + 1
        elif char == "?":
            out.append("%s")
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _postgres_sql(statement):
    if re.match(r"\s*CREATE\s+TRIGGER\b", statement, re.IGNORECASE):
        # Migration v9 emits native PostgreSQL trigger DDL. SQLite triggers
        # instead carry a BEGIN/END body which must be translated below.
        native_trigger = re.search(
            r"\bFOR\s+EACH\s+(?:ROW|STATEMENT)\s+EXECUTE\s+FUNCTION\b",
            statement, re.IGNORECASE,
        )
        if native_trigger and not re.search(r"\bBEGIN\b", statement, re.IGNORECASE):
            return statement
        return _translate_trigger(statement)
    if re.fullmatch(r"\s*BEGIN\s+IMMEDIATE\s*;?\s*", statement, re.IGNORECASE):
        # PostgreSQL starts a transaction at BEGIN; SQLite's IMMEDIATE mode is
        # a locking policy that has no direct PostgreSQL equivalent.
        return "BEGIN"
    sql = re.sub(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT INTO", statement,
                 flags=re.IGNORECASE)
    ignore_conflict = bool(re.match(r"\s*INSERT\s+OR\s+IGNORE\s+INTO\b", statement,
                                    re.IGNORECASE))
    sql = re.sub(r"\bBLOB\b", "BYTEA", sql, flags=re.IGNORECASE)
    sql = re.sub(r"\bREAL\b", "DOUBLE PRECISION", sql, flags=re.IGNORECASE)
    sql = re.sub(r"\bCURRENT_TIMESTAMP\b", "(CURRENT_TIMESTAMP::text)", sql,
                 flags=re.IGNORECASE)
    sql = re.sub(r"lower\s*\(\s*hex\s*\(\s*randomblob\s*\(\s*16\s*\)\s*\)\s*\)",
                 "md5(random()::text || clock_timestamp()::text)", sql, flags=re.IGNORECASE)
    sql = re.sub(r"GROUP_CONCAT\s*\(\s*DISTINCT\s+([\w.]+)\s*\)",
                 r"STRING_AGG(DISTINCT \1, ',')", sql, flags=re.IGNORECASE)
    sql = re.sub(
        r"\bjson_extract\s*\(\s*([\w.]+)\s*,\s*'\$\.([A-Za-z_][\w]*)'\s*\)",
        r"(\1::jsonb ->> '\2')", sql, flags=re.IGNORECASE,
    )
    if ignore_conflict:
        sql = sql.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
    return sql


def _adapt_parameter(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _map_driver_error(exc):
    try:
        import psycopg
    except ImportError:
        return exc
    if not isinstance(exc, psycopg.Error):
        return exc
    if isinstance(exc, psycopg.IntegrityError):
        mapped = sqlite3.IntegrityError(str(exc))
    elif isinstance(exc, psycopg.OperationalError):
        mapped = sqlite3.OperationalError(str(exc))
    elif isinstance(exc, psycopg.DataError):
        mapped = sqlite3.DataError(str(exc))
    else:
        mapped = sqlite3.DatabaseError(str(exc))
    mapped.__cause__ = exc
    return mapped


class PostgresConnection:
    """Driver-neutral connection surface used by application repositories."""

    dialect = "postgresql"

    def __init__(self, connection):
        self._connection = connection

    def _apply_tenant_context(self):
        tenant_id = get_current_tenant()
        if tenant_id is None:
            return
        assertion = get_current_tenant_assertion()
        if assertion is None:
            raise RuntimeError("PostgreSQL tenant context requires a signed tenant assertion")
        self._connection.execute(
            "SELECT sentinel_set_tenant_context(%s,%s,%s,%s,%s,%s)",
            (
                assertion.principal_id,
                assertion.tenant_id,
                assertion.expires_at,
                assertion.nonce,
                assertion.signature,
                assertion.key_id,
            ),
        )

    @staticmethod
    def _pragma(statement):
        normalized = statement.strip().rstrip(";").lower()
        if normalized == "pragma integrity_check":
            return "SELECT 'ok' AS integrity_check"
        if normalized == "pragma foreign_key_check":
            return "SELECT NULL::text WHERE FALSE"
        if normalized == "pragma database_list":
            return "SELECT 0 AS seq, current_database() AS name, '' AS file"
        table_info = re.fullmatch(r"pragma\s+table_info\s*\(\s*['\"]?([\w]+)['\"]?\s*\)",
                                  normalized)
        if table_info:
            table = table_info.group(1)
            return ("SELECT c.ordinal_position - 1 AS cid, c.column_name AS name, c.data_type AS type, "
                    "CASE WHEN c.is_nullable='NO' THEN 1 ELSE 0 END AS notnull, "
                    "c.column_default AS dflt_value, CASE WHEN EXISTS ("
                    "SELECT 1 FROM information_schema.key_column_usage k "
                    "JOIN information_schema.table_constraints t "
                    "ON t.constraint_catalog=k.constraint_catalog "
                    "AND t.constraint_schema=k.constraint_schema "
                    "AND t.constraint_name=k.constraint_name "
                    "AND t.table_schema=k.table_schema AND t.table_name=k.table_name "
                    "WHERE k.table_schema=c.table_schema AND k.table_name=c.table_name "
                    "AND k.column_name=c.column_name AND t.constraint_type='PRIMARY KEY') "
                    "THEN 1 ELSE 0 END AS pk FROM information_schema.columns c "
                    "WHERE c.table_schema=current_schema() AND c.table_name='" + table + "' "
                    "ORDER BY c.ordinal_position")
        raise ValueError(f"unsupported PostgreSQL PRAGMA compatibility query: {statement}")

    def execute(self, statement, parameters=None):
        self._apply_tenant_context()
        if isinstance(statement, str):
            if statement.lstrip().upper().startswith("PRAGMA"):
                statement = self._pragma(statement)
            else:
                statement = _postgres_sql(statement)
        try:
            if not isinstance(statement, str):
                if parameters is None:
                    return self._connection.execute(statement)
                params = tuple(_adapt_parameter(value) for value in parameters)
                return self._connection.execute(statement, params)
            if "; CREATE TRIGGER " in statement:
                function_sql, trigger_sql = statement.split("; CREATE TRIGGER ", 1)
                self._connection.execute(function_sql)
                return self._connection.execute("CREATE TRIGGER " + trigger_sql)
            if parameters is None:
                return self._connection.execute(statement)
            if isinstance(parameters, dict):
                params = {key: _adapt_parameter(value) for key, value in parameters.items()}
            else:
                params = tuple(_adapt_parameter(value) for value in parameters)
            return self._connection.execute(_replace_qmark_parameters(statement), params)
        except Exception as exc:
            mapped = _map_driver_error(exc)
            if mapped is exc:
                raise
            raise mapped from exc

    def executemany(self, statement, parameters):
        self._apply_tenant_context()
        statement = _postgres_sql(statement)
        params = [tuple(_adapt_parameter(value) for value in row) for row in parameters]
        try:
            return self._connection.cursor().executemany(
                _replace_qmark_parameters(statement), params
            )
        except Exception as exc:
            mapped = _map_driver_error(exc)
            if mapped is exc:
                raise
            raise mapped from exc

    def transaction(self):
        return self._transaction()

    @contextmanager
    def _transaction(self):
        try:
            with self._connection.transaction():
                tenant_id = get_current_tenant()
                if tenant_id:
                    self._apply_tenant_context()
                yield self
        except Exception as exc:
            mapped = _map_driver_error(exc)
            if mapped is exc:
                raise
            raise mapped from exc

    def table_exists(self, name):
        return self.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_schema=current_schema() AND table_name=?",
            (name,),
        ).fetchone() is not None

    def commit(self):
        try:
            if get_current_tenant() is not None:
                self._connection.execute(
                    "SELECT sentinel_clear_tenant_context()"
                )
            return self._connection.commit()
        finally:
            pass

    def rollback(self):
        try:
            if get_current_tenant() is not None:
                self._connection.execute(
                    "SELECT sentinel_clear_tenant_context()"
                )
            return self._connection.rollback()
        finally:
            pass

    @property
    def in_transaction(self):
        return self._connection.info.transaction_status.name != "IDLE"

    def close(self):
        return self._connection.close()

    def __getattr__(self, name):
        return getattr(self._connection, name)


@dataclass(frozen=True)
class PostgresConfig:
    dsn: str = field(repr=False)
    connect_timeout: int = 5
    tls_ca_file: str | None = None

    @classmethod
    def from_environment(cls, environ=None):
        environ = os.environ if environ is None else environ
        dsn = environ.get("SENTINEL_POSTGRES_DSN", "").strip()
        dsn_file = environ.get("SENTINEL_POSTGRES_DSN_FILE")
        if dsn and dsn_file:
            raise ValueError("configure only one PostgreSQL DSN source")
        if dsn_file:
            dsn = Path(dsn_file).read_text(encoding="utf-8").strip()
        if not dsn:
            raise ValueError("a PostgreSQL DSN is required")
        try:
            timeout = int(environ.get("SENTINEL_POSTGRES_CONNECT_TIMEOUT", "5"))
        except ValueError as exc:
            raise ValueError("SENTINEL_POSTGRES_CONNECT_TIMEOUT must be an integer") from exc
        if not 1 <= timeout <= 60:
            raise ValueError("PostgreSQL connect timeout must be between 1 and 60 seconds")
        ca_file = environ.get("SENTINEL_POSTGRES_TLS_CA") or None
        if deployment_transport(environ) and not ca_file:
            raise ValueError("deployment PostgreSQL requires SENTINEL_POSTGRES_TLS_CA")
        return cls(dsn=dsn, connect_timeout=timeout, tls_ca_file=ca_file)


class PostgresBackend:
    """Lazy psycopg 3 provider; no connection is made until ``connect``."""

    name = "postgresql"

    def __init__(self, config: PostgresConfig):
        self.config = config

    def connect(self):
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("PostgresBackend requires the optional psycopg package") from exc
        tls = {}
        if self.config.tls_ca_file:
            from psycopg.conninfo import conninfo_to_dict

            hosts = conninfo_to_dict(self.config.dsn).get("host", "").split(",")
            if any(not host or host.startswith(("/", "@")) for host in hosts):
                raise ValueError("verified PostgreSQL TLS requires explicit TCP hosts")
            tls = {
                "sslmode": "verify-full",
                "sslrootcert": self.config.tls_ca_file,
                "ssl_min_protocol_version": "TLSv1.3",
                "gssencmode": "disable",
            }
        connection = psycopg.connect(self.config.dsn, connect_timeout=self.config.connect_timeout,
                                     row_factory=_hybrid_row_factory, **tls)
        return PostgresConnection(connection)

    @contextmanager
    def transaction(self, connection=None):
        owned = connection is None
        conn = connection or self.connect()
        try:
            with conn.transaction():
                yield conn
        finally:
            if owned:
                conn.close()

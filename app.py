"""Databricks MCP Server, deployable on Vercel (ASGI, stateless HTTP)."""

import hmac
import os
import re
from contextlib import contextmanager
from typing import Any

from databricks import sql
from fastmcp import FastMCP
from starlette.middleware import Middleware
from starlette.responses import JSONResponse

# Local development only; on Vercel, env vars are injected automatically.
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

mcp = FastMCP("Databricks MCP Server")

IDENTIFIER_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ALLOWED_OPERATORS = {"=", "!=", ">", "<", ">=", "<="}
MAX_LIMIT = 1000


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
@contextmanager
def get_cursor():
    """Open a Databricks SQL Warehouse connection and yield a cursor."""
    with sql.connect(
        server_hostname=os.environ["DATABRICKS_SERVER_HOSTNAME"],
        http_path=os.environ["DATABRICKS_HTTP_PATH"],
        access_token=os.environ["DATABRICKS_TOKEN"],
    ) as connection:
        with connection.cursor() as cursor:
            yield cursor


def validate_identifier(name: str) -> str:
    """Validate a Unity Catalog identifier and return it backtick-quoted."""
    if not isinstance(name, str) or not IDENTIFIER_PATTERN.fullmatch(name):
        raise ValueError(f"Invalid SQL identifier: {name!r}")
    return f"`{name}`"


# --------------------------------------------------------------------------
# Tools
# --------------------------------------------------------------------------
@mcp.tool
def list_tables(catalog: str, schema: str) -> list[str]:
    """
    List all tables available in a given Unity Catalog catalog and schema.
    """
    catalog_q = validate_identifier(catalog)
    schema_q = validate_identifier(schema)

    with get_cursor() as cursor:
        cursor.execute(f"SHOW TABLES IN {catalog_q}.{schema_q}")
        # SHOW TABLES returns (database, tableName, isTemporary)
        return [row[1] for row in cursor.fetchall()]


@mcp.tool
def query_table(
    catalog: str,
    schema: str,
    table: str,
    filters: list[dict[str, Any]] | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """
    Query a Unity Catalog table using optional filters.

    Each filter must contain: column, operator, value.
    Supported operators: =, !=, >, <, >=, <=
    Filters are combined with AND.

    Example filters:
    [{"column": "LedgerName", "operator": "=", "value": "GBP Primary"}]
    """
    catalog_q = validate_identifier(catalog)
    schema_q = validate_identifier(schema)
    table_q = validate_identifier(table)

    if not 1 <= limit <= MAX_LIMIT:
        raise ValueError(f"Limit must be between 1 and {MAX_LIMIT}")

    table_name = f"{catalog_q}.{schema_q}.{table_q}"
    filters = filters or []

    with get_cursor() as cursor:
        # Fetch real column names so filters can be validated against them.
        cursor.execute(f"SELECT * FROM {table_name} LIMIT 0")
        columns = {desc[0].lower(): desc[0] for desc in cursor.description}

        conditions: list[str] = []
        parameters: dict[str, Any] = {}

        for index, item in enumerate(filters):
            missing = {"column", "operator", "value"} - item.keys()
            if missing:
                raise ValueError(
                    f"Filter {index} is missing keys: {sorted(missing)}"
                )

            column = str(item["column"]).lower()
            operator = item["operator"]

            if column not in columns:
                raise ValueError(f"Unknown column: {item['column']}")
            if operator not in ALLOWED_OPERATORS:
                raise ValueError(f"Invalid operator: {operator}")

            param = f"p{index}"
            conditions.append(f"`{columns[column]}` {operator} :{param}")
            parameters[param] = item["value"]

        query = f"SELECT * FROM {table_name}"
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += f" LIMIT {limit}"

        cursor.execute(query, parameters=parameters)
        column_names = [desc[0] for desc in cursor.description]

        return [dict(zip(column_names, row)) for row in cursor.fetchall()]


# --------------------------------------------------------------------------
# Authentication (bearer token, pure ASGI so streaming responses still work)
# --------------------------------------------------------------------------
class BearerAuthMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        api_key = os.environ.get("MCP_API_KEY")
        if not api_key:
            # Fail closed: never run unauthenticated by accident.
            response = JSONResponse(
                {"error": "Server misconfigured: MCP_API_KEY is not set"},
                status_code=500,
            )
            await response(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        provided = headers.get(b"authorization", b"").decode()
        expected = f"Bearer {api_key}"

        if not hmac.compare_digest(provided.encode(), expected.encode()):
            response = JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


# --------------------------------------------------------------------------
# ASGI entrypoint (Vercel imports `app`)
# --------------------------------------------------------------------------
app = mcp.http_app(
    path="/mcp",
    stateless_http=True,
    middleware=[Middleware(BearerAuthMiddleware)],
)

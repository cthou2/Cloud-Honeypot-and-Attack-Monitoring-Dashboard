from psycopg.rows import dict_row

from database.database import get_connection


HIGH_RISK_SQL = (
    "(event_type LIKE %s "
    "OR coalesce(command, '') ~* %s)"
)
HIGH_RISK_PARAMS = ["%file_download%", r"\m(wget|curl|tftp)\M|chmod \+x"]
MEDIUM_TYPES = ("cowrie.login.success", "cowrie.command.input")


def build_event_filters(search=None, event_type=None, risk=None):
    """
    Build a WHERE clause for the events table.
    Every value is passed as a query parameter (never pasted into SQL).
    """

    clauses = []
    params = []

    if search:
        text = search.strip()
        if text.endswith("/32"):
            text = text[:-3]
        escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = "%" + escaped + "%"
        clauses.append(
            "(host(source_ip) ILIKE %s OR username ILIKE %s "
            "OR command ILIKE %s OR event_type ILIKE %s)"
        )
        params += [pattern] * 4

    if event_type:
        clauses.append("event_type = %s")
        params.append(event_type)

    if risk == "high":
        clauses.append(HIGH_RISK_SQL)
        params += HIGH_RISK_PARAMS
    elif risk == "medium":
        clauses.append("(NOT " + HIGH_RISK_SQL + " AND event_type IN (%s, %s))")
        params += HIGH_RISK_PARAMS + list(MEDIUM_TYPES)
    elif risk == "low":
        clauses.append("(NOT " + HIGH_RISK_SQL + " AND event_type NOT IN (%s, %s))")
        params += HIGH_RISK_PARAMS + list(MEDIUM_TYPES)

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def get_all_events(limit=100, offset=0, search=None, event_type=None, risk=None):
    """
    Return security events from PostgreSQL.

    Results are ordered with the newest
    events first.
    """

    sql = """
    SELECT
        id,
        event_hash,
        timestamp,
        event_type,
        session_id,
        host(source_ip) AS source_ip,
        source_port,
        host(destination_ip) AS destination_ip,
        destination_port,
        protocol,
        username,
        command,
        message,
        created_at
    FROM security_events
    {where}
    ORDER BY timestamp DESC NULLS LAST
    LIMIT %s
    OFFSET %s;
    """

    where, params = build_event_filters(search, event_type, risk)
    sql = sql.replace("{where}", where)

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(
                sql,
                params + [limit, offset]
            )

            return cursor.fetchall()


def get_recent_events(limit=20):
    """
    Return the newest security events.
    """

    sql = """
    SELECT
        id,
        timestamp,
        event_type,
        host(source_ip) AS source_ip,
        source_port,
        destination_port,
        username,
        command,
        message
    FROM security_events
    ORDER BY timestamp DESC NULLS LAST
    LIMIT %s;
    """

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(
                sql,
                (limit,)
            )

            return cursor.fetchall()


def get_statistics():
    """
    Return general honeypot statistics.
    """

    sql = """
    SELECT

        COUNT(*) AS total_events,

        COUNT(
            DISTINCT source_ip
        ) AS unique_sources,

        COUNT(*) FILTER (
            WHERE event_type =
            'cowrie.login.success'
        ) AS successful_logins,

        COUNT(*) FILTER (
            WHERE event_type =
            'cowrie.login.failed'
        ) AS failed_logins,

        COUNT(*) FILTER (
            WHERE command IS NOT NULL
        ) AS commands

    FROM security_events;
    """

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(sql)

            return cursor.fetchone()


def get_top_sources(limit=10):
    """
    Return the source IP addresses generating
    the most Cowrie events.
    """

    sql = """
    SELECT
        host(source_ip) AS source_ip,
        COUNT(*) AS event_count
    FROM security_events
    WHERE source_ip IS NOT NULL
    GROUP BY source_ip
    ORDER BY event_count DESC
    LIMIT %s;
    """

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(
                sql,
                (limit,)
            )

            return cursor.fetchall()


def get_top_usernames(limit=10):
    """
    Return the most commonly observed usernames.
    """

    sql = """
    SELECT
        username,
        COUNT(*) AS attempt_count
    FROM security_events
    WHERE username IS NOT NULL
    GROUP BY username
    ORDER BY attempt_count DESC
    LIMIT %s;
    """

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(
                sql,
                (limit,)
            )

            return cursor.fetchall()


def get_top_commands(limit=10):
    """
    Return the most commonly entered commands.
    """

    sql = """
    SELECT
        command,
        COUNT(*) AS command_count
    FROM security_events
    WHERE command IS NOT NULL
    GROUP BY command
    ORDER BY command_count DESC
    LIMIT %s;
    """

    with get_connection() as connection:

        with connection.cursor(
            row_factory=dict_row
        ) as cursor:

            cursor.execute(
                sql,
                (limit,)
            )

            return cursor.fetchall()

import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone


# =========================================================
# SENTINELAI - GROUP 2
# SQLITE DATABASE
# =========================================================


# 1. DATABASE LOCATION

BASE_DIR = Path(__file__).resolve().parent

DATABASE_PATH = BASE_DIR / "sentinelai.db"


# =========================================================
# 2. DATABASE CONNECTION
# =========================================================

def get_connection():

    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# =========================================================
# 3. CREATE DATABASE TABLES
# =========================================================

def init_db():

    connection = get_connection()

    cursor = connection.cursor()

    # -----------------------------------------------------
    # USERS TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            password_hash TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'analyst',

            created_at TEXT DEFAULT CURRENT_TIMESTAMP

        )
    """)

    # -----------------------------------------------------
    # COMPUTERS / ENDPOINTS TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS computers (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            name TEXT UNIQUE NOT NULL,

            ip_address TEXT,

            token_hash TEXT NOT NULL,

            status TEXT DEFAULT 'offline',

            last_seen TEXT,

            created_at TEXT DEFAULT CURRENT_TIMESTAMP

        )
    """)

    # -----------------------------------------------------
    # SECURITY EVENTS TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            computer_id INTEGER,

            computer_name TEXT,

            event_type TEXT NOT NULL,

            event_code TEXT,

            severity TEXT DEFAULT 'low'
                CHECK (
                    severity IN (
                        'low',
                        'medium',
                        'high',
                        'critical'
                    )
                ),

            source TEXT,

            message TEXT,

            event_data TEXT,

            event_time TEXT DEFAULT CURRENT_TIMESTAMP,

            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (computer_id)
                REFERENCES computers(id)
                ON DELETE SET NULL

        )
    """)

    # -----------------------------------------------------
    # INCIDENTS TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            event_id INTEGER,

            title TEXT NOT NULL,

            description TEXT,

            severity TEXT DEFAULT 'medium'
                CHECK (
                    severity IN (
                        'low',
                        'medium',
                        'high',
                        'critical'
                    )
                ),

            status TEXT DEFAULT 'open'
                CHECK (
                    status IN (
                        'open',
                        'investigating',
                        'resolved'
                    )
                ),

            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (event_id)
                REFERENCES events(id)
                ON DELETE SET NULL

        )
    """)

    # -----------------------------------------------------
    # AUDIT LOG TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT,

            action TEXT NOT NULL,

            details TEXT,

            created_at TEXT DEFAULT CURRENT_TIMESTAMP

        )
    """)

    # -----------------------------------------------------
    # AI INVESTIGATION TABLE
    # -----------------------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigations (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            incident_id INTEGER,

            ai_provider TEXT,

            investigation TEXT,

            recommendation TEXT,

            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (incident_id)
                REFERENCES incidents(id)
                ON DELETE SET NULL

        )
    """)

    # -----------------------------------------------------
    # DATABASE INDEXES
    # -----------------------------------------------------

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_computer
        ON events(computer_id)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_severity
        ON events(severity)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_incidents_status
        ON incidents(status)
    """)

    connection.commit()

    connection.close()


# =========================================================
# 4. USER DATABASE FUNCTIONS
# =========================================================

def create_user(username, password_hash, role="analyst"):

    connection = get_connection()

    try:

        connection.execute("""
            INSERT INTO users (
                username,
                password_hash,
                role
            )

            VALUES (?, ?, ?)
        """, (username, password_hash, role))

        connection.commit()

        return True

    except sqlite3.IntegrityError:

        return False

    finally:

        connection.close()


def get_user_by_username(username):

    connection = get_connection()

    user = connection.execute("""
        SELECT *
        FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    connection.close()

    return user


# =========================================================
# 5. COMPUTER / ENDPOINT FUNCTIONS
# =========================================================

def register_computer(name, ip_address, token_hash):

    connection = get_connection()

    try:

        connection.execute("""
            INSERT INTO computers (
                name,
                ip_address,
                token_hash,
                status
            )

            VALUES (?, ?, ?, 'offline')

            ON CONFLICT(name)
            DO UPDATE SET

                ip_address = excluded.ip_address,

                token_hash = excluded.token_hash

        """, (name, ip_address, token_hash))

        connection.commit()

        return True

    except sqlite3.Error:

        return False

    finally:

        connection.close()


def get_computer_by_name(name):

    connection = get_connection()

    computer = connection.execute("""
        SELECT *
        FROM computers
        WHERE name = ?
    """, (name,)).fetchone()

    connection.close()

    return computer


def get_computer_by_id(computer_id):

    connection = get_connection()

    computer = connection.execute("""
        SELECT *
        FROM computers
        WHERE id = ?
    """, (computer_id,)).fetchone()

    connection.close()

    return computer


def get_computers():

    connection = get_connection()

    computers = connection.execute("""
        SELECT *
        FROM computers
        ORDER BY created_at DESC
    """).fetchall()

    connection.close()

    return computers


def update_computer_status(computer_id, status):

    connection = get_connection()

    connection.execute("""
        UPDATE computers

        SET status = ?,
            last_seen = ?

        WHERE id = ?
    """, (
        status,
        datetime.now(timezone.utc).isoformat(),
        computer_id
    ))

    connection.commit()

    connection.close()


# =========================================================
# 6. SECURITY EVENT FUNCTIONS
# =========================================================

def save_event(
    computer_id,
    computer_name,
    event_type,
    event_code=None,
    severity="low",
    source=None,
    message=None,
    event_data=None,
    event_time=None
):

    allowed_severities = [
        "low",
        "medium",
        "high",
        "critical"
    ]

    if severity not in allowed_severities:

        raise ValueError("Invalid event severity")

    if event_data is None:

        event_data = {}

    event_json = json.dumps(event_data)

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO events (

            computer_id,
            computer_name,
            event_type,
            event_code,
            severity,
            source,
            message,
            event_data,
            event_time

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

    """, (
        computer_id,
        computer_name,
        event_type,
        str(event_code) if event_code is not None else None,
        severity,
        source,
        message,
        event_json,
        event_time
    ))

    event_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return event_id


def get_recent_events(limit=100):

    connection = get_connection()

    events = connection.execute("""
        SELECT *
        FROM events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    return events


def get_event_by_id(event_id):

    connection = get_connection()

    event = connection.execute("""
        SELECT *
        FROM events
        WHERE id = ?
    """, (event_id,)).fetchone()

    connection.close()

    return event


# =========================================================
# 7. INCIDENT FUNCTIONS
# =========================================================

def create_incident(
    title,
    description,
    severity="medium",
    event_id=None
):

    allowed_severities = [
        "low",
        "medium",
        "high",
        "critical"
    ]

    if severity not in allowed_severities:

        raise ValueError("Invalid incident severity")

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO incidents (

            event_id,
            title,
            description,
            severity,
            status

        )

        VALUES (?, ?, ?, ?, 'open')

    """, (
        event_id,
        title,
        description,
        severity
    ))

    incident_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return incident_id


def get_incidents():

    connection = get_connection()

    incidents = connection.execute("""
        SELECT *
        FROM incidents
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return incidents


def get_incident_by_id(incident_id):

    connection = get_connection()

    incident = connection.execute("""
        SELECT *
        FROM incidents
        WHERE id = ?
    """, (incident_id,)).fetchone()

    connection.close()

    return incident


def update_incident_status(incident_id, status):

    allowed_statuses = [
        "open",
        "investigating",
        "resolved"
    ]

    if status not in allowed_statuses:

        raise ValueError("Invalid incident status")

    connection = get_connection()

    connection.execute("""
        UPDATE incidents

        SET status = ?,
            updated_at = CURRENT_TIMESTAMP

        WHERE id = ?
    """, (status, incident_id))

    connection.commit()

    connection.close()


# =========================================================
# 8. AUDIT LOG FUNCTIONS
# =========================================================

def save_audit_log(username, action, details=None):

    connection = get_connection()

    connection.execute("""
        INSERT INTO audit_log (
            username,
            action,
            details
        )

        VALUES (?, ?, ?)
    """, (
        username,
        action,
        details
    ))

    connection.commit()

    connection.close()


def get_audit_logs(limit=100):

    connection = get_connection()

    logs = connection.execute("""
        SELECT *
        FROM audit_log
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    return logs


# =========================================================
# 9. AI INVESTIGATION FUNCTIONS
# =========================================================

def save_investigation(
    incident_id,
    ai_provider,
    investigation,
    recommendation
):

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO investigations (

            incident_id,
            ai_provider,
            investigation,
            recommendation

        )

        VALUES (?, ?, ?, ?)

    """, (
        incident_id,
        ai_provider,
        investigation,
        recommendation
    ))

    investigation_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return investigation_id


def get_investigations(incident_id):

    connection = get_connection()

    investigations = connection.execute("""
        SELECT *
        FROM investigations

        WHERE incident_id = ?

        ORDER BY id DESC

    """, (incident_id,)).fetchall()

    connection.close()

    return investigations


# =========================================================
# 10. DASHBOARD STATISTICS
# =========================================================

def get_dashboard_summary():

    connection = get_connection()

    computer_count = connection.execute("""
        SELECT COUNT(*) AS total
        FROM computers
    """).fetchone()["total"]

    event_count = connection.execute("""
        SELECT COUNT(*) AS total
        FROM events
    """).fetchone()["total"]

    open_incidents = connection.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE status != 'resolved'
    """).fetchone()["total"]

    critical_incidents = connection.execute("""
        SELECT COUNT(*) AS total
        FROM incidents
        WHERE severity = 'critical'
          AND status != 'resolved'
    """).fetchone()["total"]

    connection.close()

    return {
        "computers": computer_count,
        "events": event_count,
        "open_incidents": open_incidents,
        "critical": critical_incidents
    }


# =========================================================
# 11. RUN DATABASE DIRECTLY FOR INITIAL SETUP
# =========================================================

if __name__ == "__main__":

    init_db()

    print("SentinelAI database initialized successfully.")

    print("Database location:", DATABASE_PATH)

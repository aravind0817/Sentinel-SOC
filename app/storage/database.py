import sqlite3
import json
import uuid

from pathlib import Path
from datetime import datetime, timezone


DATABASE_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "sentinel_soc.db"
)


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            timestamp TEXT,
            source TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            event_type TEXT,
            severity TEXT,
            details TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            incident_type TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            signals TEXT,
            event_count INTEGER,
            risk_score REAL,
            severity TEXT,
            status TEXT,
            created_at TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS response_actions (
            action_id TEXT PRIMARY KEY,
            incident_id TEXT,
            recommendation TEXT,
            decision TEXT,
            analyst TEXT,
            created_at TEXT,
            reviewed_at TEXT
        )
    """)

    # NEW: Persistent incident timeline.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incident_timeline (
            timeline_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            message TEXT NOT NULL,
            metadata TEXT,
            timestamp TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_timeline_incident
        ON incident_timeline(incident_id, timestamp)
    """)

    connection.commit()
    connection.close()


def save_event(event):

    connection = get_connection()

    connection.execute("""
        INSERT OR REPLACE INTO events
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event["event_id"],
        event["timestamp"],
        event["source"],
        event["source_ip"],
        event["destination_ip"],
        event["event_type"],
        event["severity"],
        event["details"],
    ))

    connection.commit()
    connection.close()


def save_incident(incident):

    connection = get_connection()

    connection.execute("""
        INSERT OR REPLACE INTO incidents
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        incident["incident_id"],
        incident["incident_type"],
        incident["source_ip"],
        incident.get("destination_ip"),
        json.dumps(incident["signals"]),
        incident["event_count"],
        incident.get("risk_score", 0),
        incident.get("severity", "Unknown"),
        incident.get("status", "Open"),
        incident["created_at"],
    ))

    connection.commit()
    connection.close()


def get_all_events():

    connection = get_connection()

    rows = connection.execute(
        "SELECT * FROM events ORDER BY timestamp DESC"
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_all_incidents():

    connection = get_connection()

    rows = connection.execute(
        "SELECT * FROM incidents ORDER BY created_at DESC"
    ).fetchall()

    connection.close()

    incidents = []

    for row in rows:
        incident = dict(row)
        incident["signals"] = json.loads(incident["signals"])
        incidents.append(incident)

    return incidents


def save_response_action(action):

    connection = get_connection()

    connection.execute("""
        INSERT OR REPLACE INTO response_actions
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        action["action_id"],
        action["incident_id"],
        action["recommendation"],
        action["decision"],
        action.get("analyst"),
        action["created_at"],
        action.get("reviewed_at"),
    ))

    connection.commit()
    connection.close()


def get_all_response_actions():

    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM response_actions
        ORDER BY created_at DESC
    """).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_response_action(action_id):

    connection = get_connection()

    row = connection.execute("""
        SELECT * FROM response_actions
        WHERE action_id = ?
    """, (action_id,)).fetchone()

    connection.close()

    return dict(row) if row else None


# NEW: Save an incident timeline entry.

def save_timeline_entry(
    incident_id,
    event_type,
    message,
    metadata=None,
):

    connection = get_connection()

    timestamp = datetime.now(timezone.utc).isoformat()

    connection.execute("""
        INSERT INTO incident_timeline
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        str(uuid.uuid4()),
        incident_id,
        event_type,
        message,
        json.dumps(metadata or {}),
        timestamp,
    ))

    connection.commit()
    connection.close()


# NEW: Retrieve timeline for one incident.

def get_incident_timeline(incident_id):

    connection = get_connection()

    rows = connection.execute("""
        SELECT * FROM incident_timeline
        WHERE incident_id = ?
        ORDER BY timestamp ASC
    """, (incident_id,)).fetchall()

    connection.close()

    timeline = []

    for row in rows:
        item = dict(row)
        item["metadata"] = json.loads(item["metadata"] or "{}")
        timeline.append(item)

    return timeline


if __name__ == "__main__":

    initialize_database()

    print("Sentinel SOC database initialized.")
    print("Events table ready.")
    print("Incidents table ready.")
    print("Response audit table ready.")
    print("Incident timeline table ready.")
    print("Database:", DATABASE_PATH)
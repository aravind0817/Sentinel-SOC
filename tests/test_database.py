from app.storage.database import (
    initialize_database,
    save_event,
    save_incident,
    get_all_events,
    get_all_incidents,
)


def test_database_operations():

    initialize_database()

    event = {
        "event_id": "TEST-EVENT-001",
        "timestamp": "2026-11-01T10:00:00+00:00",
        "source": "authentication",
        "source_ip": "192.168.1.45",
        "destination_ip": "10.0.5.23",
        "event_type": "failed_login",
        "severity": "medium",
        "details": "Test failed login",
    }

    incident = {
        "incident_id": "TEST-INC-001",
        "incident_type": "brute_force_and_port_scan",
        "source_ip": "192.168.1.45",
        "destination_ip": "10.0.5.23",
        "signals": [
            "repeated_failed_logins",
            "port_scanning",
        ],
        "event_count": 8,
        "risk_score": 7.5,
        "severity": "High",
        "status": "Open",
        "created_at": "2026-11-01T10:00:00+00:00",
    }

    save_event(event)
    save_incident(incident)

    events = get_all_events()
    incidents = get_all_incidents()

    assert any(
        item["event_id"] == "TEST-EVENT-001"
        for item in events
    )

    assert any(
        item["incident_id"] == "TEST-INC-001"
        for item in incidents
    )

    print("PASS: Security events saved successfully.")
    print("PASS: Incidents saved successfully.")
    print("PASS: Database records retrieved successfully.")


if __name__ == "__main__":
    test_database_operations()
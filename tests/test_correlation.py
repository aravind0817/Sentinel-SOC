from app.detection.correlation_engine import correlate_events


def test_multiple_signals_create_incident():
    events = []

    # Five failed logins from the same simulated source.
    for i in range(5):
        events.append({
            "event_id": f"login-{i}",
            "timestamp": f"2026-10-17T10:00:{i:02d}+00:00",
            "source": "authentication",
            "source_ip": "192.168.1.45",
            "destination_ip": "10.0.5.23",
            "event_type": "failed_login",
            "severity": "medium",
            "details": "Simulated failed login",
        })

    # Three port-scan events within the same time window.
    for i in range(3):
        events.append({
            "event_id": f"scan-{i}",
            "timestamp": f"2026-10-17T10:00:{10 + i:02d}+00:00",
            "source": "network_monitor",
            "source_ip": "192.168.1.45",
            "destination_ip": "10.0.5.23",
            "event_type": "port_scan",
            "severity": "medium",
            "details": "Simulated port scan",
        })

    incidents = correlate_events(events)

    assert len(incidents) >= 1

    incident = incidents[0]

    assert incident["source_ip"] == "192.168.1.45"
    assert "repeated_failed_logins" in incident["signals"]
    assert "port_scanning" in incident["signals"]

    print("PASS: Multiple signals created a composite incident.")
    print("Incident type:", incident["incident_type"])
    print("Signals:", incident["signals"])
    print("Supporting events:", incident["event_count"])


if __name__ == "__main__":
    test_multiple_signals_create_incident()
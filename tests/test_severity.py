from app.detection.severity_engine import calculate_severity


def test_high_severity_incident():
    incident = {
        "incident_type": "brute_force_and_port_scan",
        "signals": [
            "repeated_failed_logins",
            "port_scanning",
        ],
        "event_count": 8,
    }

    result = calculate_severity(incident)

    assert result["risk_score"] == 7.5
    assert result["severity"] == "High"

    print("PASS: High-severity incident scored correctly.")


def test_critical_severity_incident():
    incident = {
        "incident_type": "possible_data_exfiltration",
        "signals": [
            "traffic_spike",
            "suspicious_outbound_transfer",
        ],
        "event_count": 12,
    }

    result = calculate_severity(incident)

    assert result["severity"] == "Critical"

    print("PASS: Critical-severity incident scored correctly.")


if __name__ == "__main__":
    test_high_severity_incident()
    test_critical_severity_incident()
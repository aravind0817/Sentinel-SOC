def calculate_severity(incident):
    """
    Calculate an incident risk score from 0 to 10
    and assign a severity level.
    """

    signals = incident.get("signals", [])
    event_count = incident.get("event_count", 0)
    incident_type = incident.get("incident_type", "")

    score = 0.0

    # Assign points based on detected suspicious signals.
    signal_weights = {
        "repeated_failed_logins": 3.0,
        "port_scanning": 2.5,
        "traffic_spike": 2.0,
        "suspicious_outbound_transfer": 4.0,
    }

    for signal in set(signals):
        score += signal_weights.get(signal, 0.0)

    # Add a small contribution for repeated supporting events.
    if event_count >= 10:
        score += 1.5
    elif event_count >= 5:
        score += 1.0
    elif event_count >= 3:
        score += 0.5

    # Certain combinations indicate potentially greater risk.
    if incident_type == "possible_data_exfiltration":
        score += 2.0

    elif incident_type == "brute_force_and_port_scan":
        score += 1.0

    # Keep the score within the 0-10 range.
    score = min(round(score, 1), 10.0)

    # Map the score to a severity level.
    if score >= 8.0:
        level = "Critical"
    elif score >= 6.0:
        level = "High"
    elif score >= 3.0:
        level = "Medium"
    else:
        level = "Low"

    return {
        "risk_score": score,
        "severity": level,
    }


if __name__ == "__main__":
    sample_incident = {
        "incident_type": "brute_force_and_port_scan",
        "signals": [
            "repeated_failed_logins",
            "port_scanning",
        ],
        "event_count": 8,
    }

    result = calculate_severity(sample_incident)

    print("Sample incident severity:")
    print(result)
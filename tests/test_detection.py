from app.detection.signal_extractor import extract_signals


def test_repeated_failed_logins():
    events = []

    for i in range(6):
        events.append({
            "event_id": str(i),
            "timestamp": f"2026-10-17T10:00:{i:02d}+00:00",
            "source": "authentication",
            "source_ip": "192.168.1.45",
            "destination_ip": "10.0.5.23",
            "event_type": "failed_login",
            "severity": "medium",
            "details": "Simulated failed login",
        })

    signals = extract_signals(events)

    assert any(
        signal["signal_type"] == "repeated_failed_logins"
        for signal in signals
    )


if __name__ == "__main__":
    test_repeated_failed_logins()
    print("PASS: Repeated failed login detection works.")
import random
import uuid
from datetime import datetime, timezone


EVENT_TYPES = [
    "normal_login",
    "failed_login",
    "port_scan",
    "traffic_spike",
    "suspicious_outbound_transfer",
]


SOURCE_IPS = [
    "192.168.1.45",
    "192.168.1.46",
    "192.168.1.47",
    "10.0.5.23",
]


def generate_event(event_type=None):
    """Generate one simulated security event."""

    if event_type is None:
        event_type = random.choices(
            EVENT_TYPES,
            weights=[60, 18, 10, 8, 4],
            k=1,
        )[0]

    source_ip = random.choice(SOURCE_IPS)

    event_details = {
        "normal_login": {
            "severity": "low",
            "details": "Normal simulated user login",
        },
        "failed_login": {
            "severity": "medium",
            "details": "Simulated failed authentication attempt",
        },
        "port_scan": {
            "severity": "medium",
            "details": "Simulated connections to multiple ports",
        },
        "traffic_spike": {
            "severity": "high",
            "details": "Simulated unusual network traffic increase",
        },
        "suspicious_outbound_transfer": {
            "severity": "high",
            "details": "Simulated unusually large outbound transfer",
        },
    }

    if event_type not in event_details:
        raise ValueError(f"Unsupported event type: {event_type}")

    event_info = event_details[event_type]

    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": (
            "authentication"
            if event_type in ("normal_login", "failed_login")
            else "network_monitor"
        ),
        "source_ip": source_ip,
        "destination_ip": "10.0.5.23",
        "event_type": event_type,
        "severity": event_info["severity"],
        "details": event_info["details"],
    }


def generate_events(count=10):
    """Generate multiple simulated events."""

    if count < 0:
        raise ValueError("count must not be negative")

    return [generate_event() for _ in range(count)]


if __name__ == "__main__":
    print("SIMULATED SECURITY LOG GENERATOR")
    print("-" * 60)

    for event in generate_events(10):
        print(event)
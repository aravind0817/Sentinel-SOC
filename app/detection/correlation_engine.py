from collections import defaultdict
from datetime import datetime, timedelta
import uuid


def correlate_events(events, window_seconds=60):
    """
    Combine related simulated security events into composite incidents.
    Events are grouped by source IP within a time window.
    """

    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    grouped = defaultdict(list)

    for event in events:
        grouped[event["source_ip"]].append(event)

    incidents_by_key = {}

    for source_ip, source_events in grouped.items():
        source_events.sort(
            key=lambda event: datetime.fromisoformat(
                event["timestamp"]
            )
        )

        for current_event in source_events:
            current_time = datetime.fromisoformat(
                current_event["timestamp"]
            )

            start_time = current_time - timedelta(
                seconds=window_seconds
            )

            related_events = [
                event
                for event in source_events
                if start_time <= datetime.fromisoformat(
                    event["timestamp"]
                ) <= current_time
            ]

            counts = defaultdict(int)

            for event in related_events:
                counts[event["event_type"]] += 1

            signals = []

            if counts["failed_login"] >= 5:
                signals.append("repeated_failed_logins")

            if counts["port_scan"] >= 3:
                signals.append("port_scanning")

            if counts["traffic_spike"] >= 1:
                signals.append("traffic_spike")

            if counts["suspicious_outbound_transfer"] >= 1:
                signals.append("suspicious_outbound_transfer")

            # Require at least two different suspicious signal types.
            if len(signals) < 2:
                continue

            if (
                "repeated_failed_logins" in signals
                and "port_scanning" in signals
            ):
                incident_type = "brute_force_and_port_scan"

            elif (
                "traffic_spike" in signals
                and "suspicious_outbound_transfer" in signals
            ):
                incident_type = "possible_data_exfiltration"

            else:
                incident_type = "multiple_suspicious_signals"

            key = (
                source_ip,
                incident_type,
                tuple(sorted(signals)),
            )

            incident = {
                "incident_id": str(uuid.uuid4()),
                "incident_type": incident_type,
                "source_ip": source_ip,
                "destination_ip": current_event.get("destination_ip"),
                "signals": signals,
                "event_count": len(related_events),
                "supporting_event_ids": [
                    event["event_id"]
                    for event in related_events
                    if event.get("event_id")
                ],
                "status": "Open",
                "created_at": current_time.isoformat(),
            }

            # Retain the window containing the most supporting events.
            previous = incidents_by_key.get(key)

            if (
                previous is None
                or incident["event_count"] > previous["event_count"]
            ):
                incidents_by_key[key] = incident

    return list(incidents_by_key.values())
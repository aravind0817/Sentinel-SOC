from datetime import datetime, timezone
import uuid


RESPONSE_RECOMMENDATIONS = {
    "brute_force_and_port_scan": (
        "Investigate repeated login failures and review "
        "the source IP's connection activity."
    ),

    "possible_data_exfiltration": (
        "Investigate unusual outbound traffic and verify "
        "whether the data transfer was authorized."
    ),

    "multiple_suspicious_signals": (
        "Review all correlated security signals and "
        "investigate the source host."
    ),
}


def create_recommendation(incident):

    incident_type = incident.get("incident_type", "")

    recommendation = RESPONSE_RECOMMENDATIONS.get(
        incident_type,
        "Investigate the incident and review supporting events."
    )

    return {
        "action_id": str(uuid.uuid4()),
        "incident_id": incident.get("incident_id"),
        "recommendation": recommendation,
        "decision": "Pending",
        "analyst": None,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def review_response(action, decision, analyst):

    if decision not in ["Approved", "Rejected"]:
        raise ValueError(
            "Decision must be Approved or Rejected"
        )

    if not analyst or not analyst.strip():
        raise ValueError("Analyst name is required")

    reviewed_action = action.copy()

    reviewed_action["decision"] = decision
    reviewed_action["analyst"] = analyst.strip()
    reviewed_action["reviewed_at"] = (
        datetime.now(timezone.utc).isoformat()
    )

    return reviewed_action


if __name__ == "__main__":

    sample_incident = {
        "incident_id": "INC-001",
        "incident_type": "brute_force_and_port_scan",
    }

    action = create_recommendation(sample_incident)

    print("Response recommendation:")
    print(action)

    approved = review_response(
        action,
        "Approved",
        "Analyst-1"
    )

    print("\nReviewed response:")
    print(approved)
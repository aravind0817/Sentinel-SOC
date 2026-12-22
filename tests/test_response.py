from app.response.response_manager import (
    create_recommendation,
    review_response,
)


def test_response_recommendation():

    incident = {
        "incident_id": "INC-001",
        "incident_type": "brute_force_and_port_scan",
    }

    action = create_recommendation(incident)

    assert action["incident_id"] == "INC-001"
    assert action["decision"] == "Pending"
    assert "login failures" in action["recommendation"]

    print("PASS: Response recommendation generated.")


def test_analyst_approval():

    incident = {
        "incident_id": "INC-001",
        "incident_type": "possible_data_exfiltration",
    }

    action = create_recommendation(incident)

    reviewed = review_response(
        action,
        "Approved",
        "Analyst-1"
    )

    assert reviewed["decision"] == "Approved"
    assert reviewed["analyst"] == "Analyst-1"

    print("PASS: Analyst approval recorded.")


def test_analyst_rejection():

    incident = {
        "incident_id": "INC-002",
        "incident_type": "multiple_suspicious_signals",
    }

    action = create_recommendation(incident)

    reviewed = review_response(
        action,
        "Rejected",
        "Analyst-2"
    )

    assert reviewed["decision"] == "Rejected"

    print("PASS: Analyst rejection recorded.")


if __name__ == "__main__":
    test_response_recommendation()
    test_analyst_approval()
    test_analyst_rejection()
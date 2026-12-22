from app.prioritization.queue_manager import assign_analysts


def test_incident_prioritization():

    incidents = [
        {
            "incident_id": "INC-001",
            "severity": "Medium",
            "risk_score": 4.5,
        },
        {
            "incident_id": "INC-002",
            "severity": "Critical",
            "risk_score": 9.5,
        },
        {
            "incident_id": "INC-003",
            "severity": "High",
            "risk_score": 7.5,
        },
        {
            "incident_id": "INC-004",
            "severity": "Low",
            "risk_score": 2.0,
        },
    ]

    result = assign_analysts(
        incidents,
        analyst_capacity=2
    )

    assert len(result["assigned"]) == 2
    assert len(result["waiting"]) == 2

    assert result["assigned"][0]["incident_id"] == "INC-002"
    assert result["assigned"][1]["incident_id"] == "INC-003"

    assert result["waiting"][0]["incident_id"] == "INC-001"
    assert result["waiting"][1]["incident_id"] == "INC-004"

    print("PASS: Incidents prioritized correctly.")
    print("PASS: Analyst capacity enforced correctly.")


if __name__ == "__main__":
    test_incident_prioritization()
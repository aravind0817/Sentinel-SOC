SEVERITY_PRIORITY = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}


def prioritize_incidents(incidents):
    """
    Sort incidents by severity and risk score.
    Highest-priority incidents appear first.
    """

    return sorted(
        incidents,
        key=lambda incident: (
            SEVERITY_PRIORITY.get(
                incident.get("severity", "Low"), 0
            ),
            incident.get("risk_score", 0),
        ),
        reverse=True,
    )


def assign_analysts(incidents, analyst_capacity=3):
    """
    Assign the highest-priority incidents up to
    the available analyst capacity.
    """

    if analyst_capacity < 0:
        raise ValueError("Analyst capacity cannot be negative")

    prioritized = prioritize_incidents(incidents)

    assigned = []
    waiting = []

    for index, incident in enumerate(prioritized):
        incident_copy = incident.copy()

        if index < analyst_capacity:
            incident_copy["queue_status"] = "Assigned"
            incident_copy["assigned_analyst"] = (
                f"Analyst-{index + 1}"
            )
            assigned.append(incident_copy)

        else:
            incident_copy["queue_status"] = "Waiting"
            incident_copy["assigned_analyst"] = None
            waiting.append(incident_copy)

    return {
        "assigned": assigned,
        "waiting": waiting,
        "total_incidents": len(prioritized),
    }


if __name__ == "__main__":

    sample_incidents = [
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

    result = assign_analysts(sample_incidents, analyst_capacity=2)

    print("Assigned incidents:")

    for incident in result["assigned"]:
        print(incident)

    print("\nWaiting incidents:")

    for incident in result["waiting"]:
        print(incident)
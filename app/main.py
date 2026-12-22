from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from datetime import datetime, timezone

# Event Generation
from app.ingestion.log_generator import generate_events

# Detection Engine
from app.detection.signal_extractor import extract_signals
from app.detection.correlation_engine import correlate_events
from app.detection.severity_engine import calculate_severity

# Threat Intelligence
from app.intelligence.threat_intel import lookup_ip_reputation

# Incident Prioritization
from app.prioritization.queue_manager import assign_analysts

# Response Management
from app.response.response_manager import (
    create_recommendation,
    review_response,
)

# Database Operations
from app.storage.database import (
    initialize_database,
    save_event,
    save_incident,
    get_all_events,
    get_all_incidents,
    save_response_action,
    get_all_response_actions,
    get_response_action,
    save_timeline_entry,
    get_incident_timeline,
)


# --------------------------------------------------
# FASTAPI APPLICATION
# --------------------------------------------------

app = FastAPI(
    title="Sentinel SOC API",
    description="Signal-Fused Intrusion Detection and Response Prioritization",
    version="1.3.0",
)


# --------------------------------------------------
# REQUEST MODELS
# --------------------------------------------------

class ReviewRequest(BaseModel):
    decision: str
    analyst: str


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

@app.on_event("startup")
def startup_event():
    initialize_database()


# --------------------------------------------------
# HOME ENDPOINT
# --------------------------------------------------

@app.get("/")
def home():

    return {
        "project": "Sentinel SOC",
        "status": "Running",
        "version": "1.3.0",
    }


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# --------------------------------------------------
# SIMULATE SECURITY EVENTS
# WITH THREAT INTELLIGENCE
# --------------------------------------------------

@app.post("/simulate")
def simulate_security_events(count: int = 10):

    # Validate event count.
    if count < 1 or count > 100:

        raise HTTPException(
            status_code=400,
            detail="Count must be between 1 and 100",
        )

    # ----------------------------------------------
    # STEP 1: GENERATE SECURITY EVENTS
    # ----------------------------------------------

    events = generate_events(count)

    # Store generated events.
    for event in events:
        save_event(event)

    # ----------------------------------------------
    # STEP 2: EXTRACT SUSPICIOUS SIGNALS
    # ----------------------------------------------

    signals = extract_signals(events)

    # ----------------------------------------------
    # STEP 3: CORRELATE SECURITY EVENTS
    # ----------------------------------------------

    incidents = correlate_events(events)

    processed_incidents = []

    threat_detected_count = 0

    # ----------------------------------------------
    # STEP 4: PROCESS EACH INCIDENT
    # ----------------------------------------------

    for incident in incidents:

        # ------------------------------------------
        # THREAT INTELLIGENCE INTEGRATION
        # ------------------------------------------

        threat_info = lookup_ip_reputation(
            incident["source_ip"]
        )

        # Attach threat intelligence to incident.
        incident["threat_intelligence"] = threat_info

        if threat_info.get("is_malicious", False):
            threat_detected_count += 1

        # ------------------------------------------
        # STEP 5: CALCULATE RISK AND SEVERITY
        # ------------------------------------------

        incident.update(
            calculate_severity(incident)
        )

        # ------------------------------------------
        # STEP 6: SAVE INCIDENT
        # ------------------------------------------

        save_incident(incident)

        # ------------------------------------------
        # STEP 7: RECORD INCIDENT CREATION
        # ------------------------------------------

        save_timeline_entry(
            incident["incident_id"],
            "Incident Created",
            f"New incident detected: {incident['incident_type']}",
            {
                "source_ip": incident["source_ip"],
                "event_count": incident["event_count"],
            },
        )

        # ------------------------------------------
        # STEP 8: RECORD DETECTED SIGNALS
        # ------------------------------------------

        save_timeline_entry(
            incident["incident_id"],
            "Signals Detected",
            "Suspicious signals identified and correlated.",
            {
                "signals": incident["signals"],
            },
        )

        # ------------------------------------------
        # STEP 9: RECORD SEVERITY CALCULATION
        # ------------------------------------------

        save_timeline_entry(
            incident["incident_id"],
            "Severity Calculated",
            (
                f"Risk score: {incident.get('risk_score', 0)} - "
                f"{incident.get('severity', 'Unknown')}"
            ),
            {
                "risk_score": incident.get("risk_score", 0),
                "severity": incident.get("severity", "Unknown"),
            },
        )

        # ------------------------------------------
        # STEP 10: RECORD THREAT INTELLIGENCE
        # ------------------------------------------

        save_timeline_entry(
            incident["incident_id"],
            "Threat Intelligence Check",
            (
                f"IP reputation: {threat_info['status']} - "
                f"{threat_info['threat_type']}"
            ),
            {
                "ip_address": incident["source_ip"],
                "status": threat_info["status"],
                "threat_type": threat_info["threat_type"],
                "confidence": threat_info["confidence"],
                "is_malicious": threat_info["is_malicious"],
                "source": threat_info.get(
                    "source",
                    "Unknown",
                ),
            },
        )

        processed_incidents.append(incident)

    # ----------------------------------------------
    # STEP 11: PRIORITIZE INCIDENTS
    # ----------------------------------------------

    queue = assign_analysts(
        processed_incidents,
        analyst_capacity=3,
    )

    assigned_ids = {
        item["incident_id"]
        for item in queue["assigned"]
    }

    waiting_ids = {
        item["incident_id"]
        for item in queue["waiting"]
    }

    # ----------------------------------------------
    # STEP 12: RECORD QUEUE ASSIGNMENTS
    # ----------------------------------------------

    for incident in processed_incidents:

        incident_id = incident["incident_id"]

        if incident_id in assigned_ids:

            save_timeline_entry(
                incident_id,
                "Queue Assignment",
                "Incident assigned to an analyst.",
            )

        elif incident_id in waiting_ids:

            save_timeline_entry(
                incident_id,
                "Queue Assignment",
                "Incident placed in the waiting queue.",
            )

    # ----------------------------------------------
    # STEP 13: RETURN SIMULATION RESULTS
    # ----------------------------------------------

    return {
        "message": "Simulation completed",

        "events_generated": len(events),

        "signals_detected": len(signals),

        "incidents_created": len(processed_incidents),

        "threats_detected": threat_detected_count,

        "assigned_incidents": len(queue["assigned"]),

        "waiting_incidents": len(queue["waiting"]),

        "incidents": processed_incidents,
    }


# --------------------------------------------------
# GET ALL SECURITY EVENTS
# --------------------------------------------------

@app.get("/events")
def events():

    data = get_all_events()

    return {
        "total": len(data),
        "events": data,
    }


# --------------------------------------------------
# GET ALL INCIDENTS
# --------------------------------------------------

@app.get("/incidents")
def incidents():

    data = get_all_incidents()

    # Enrich stored incidents with threat intelligence
    for incident in data:

        threat_info = lookup_ip_reputation(
            incident.get("source_ip", "")
        )

        incident["threat_intelligence"] = threat_info

    return {
        "total": len(data),
        "incidents": data,
    }

# --------------------------------------------------
# INCIDENT RESPONSE QUEUE
# --------------------------------------------------

@app.get("/queue")
def response_queue():

    data = get_all_incidents()

    # Enrich incidents with threat intelligence
    for incident in data:

        threat_info = lookup_ip_reputation(
            incident.get("source_ip", "")
        )

        incident["threat_intelligence"] = threat_info

    # Assign analysts based on incident priority
    queue = assign_analysts(
        data,
        analyst_capacity=3,
    )

    return queue


# --------------------------------------------------
# GENERATE RESPONSE RECOMMENDATION
# --------------------------------------------------

@app.post("/incidents/{incident_id}/recommendation")
def generate_recommendation(incident_id: str):

    incidents = get_all_incidents()

    incident = next(
        (
            item for item in incidents
            if item["incident_id"] == incident_id
        ),
        None,
    )

    if incident is None:

        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    # Reuse an existing pending recommendation.
    existing = get_all_response_actions()

    for action in existing:

        if (
            action["incident_id"] == incident_id
            and action["decision"] == "Pending"
        ):

            return action

    action = create_recommendation(incident)

    save_response_action(action)

    # Record recommendation in timeline.
    save_timeline_entry(
        incident_id,
        "Recommendation Generated",
        "Response recommendation generated for analyst review.",
        {
            "action_id": action["action_id"],
            "recommendation": action["recommendation"],
        },
    )

    return action


# --------------------------------------------------
# ANALYST APPROVAL / REJECTION
# --------------------------------------------------

@app.post("/responses/{action_id}/review")
def review_recommendation(
    action_id: str,
    request: ReviewRequest,
):

    action = get_response_action(action_id)

    if action is None:

        raise HTTPException(
            status_code=404,
            detail="Response action not found",
        )

    if action["decision"] != "Pending":

        raise HTTPException(
            status_code=409,
            detail="This response has already been reviewed",
        )

    try:

        reviewed = review_response(
            action,
            request.decision,
            request.analyst,
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    save_response_action(reviewed)

    # Record analyst decision in timeline.
    save_timeline_entry(
        action["incident_id"],
        "Analyst Decision",
        (
            f"Response {reviewed['decision']} "
            f"by {reviewed['analyst']}."
        ),
        {
            "action_id": action_id,
            "decision": reviewed["decision"],
            "analyst": reviewed["analyst"],
        },
    )

    return {
        "message": "Analyst decision recorded",
        "response": reviewed,
    }


# --------------------------------------------------
# RESPONSE AUDIT HISTORY
# --------------------------------------------------

@app.get("/responses")
def response_history():

    actions = get_all_response_actions()

    return {
        "total": len(actions),
        "responses": actions,
    }


# --------------------------------------------------
# INCIDENT INVESTIGATION TIMELINE
# --------------------------------------------------

@app.get("/incidents/{incident_id}/timeline")
def incident_timeline(incident_id: str):

    incidents = get_all_incidents()

    incident = next(
        (
            item for item in incidents
            if item["incident_id"] == incident_id
        ),
        None,
    )

    if incident is None:

        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    timeline = get_incident_timeline(incident_id)

    return {
        "incident_id": incident_id,
        "total_events": len(timeline),
        "timeline": timeline,
    }
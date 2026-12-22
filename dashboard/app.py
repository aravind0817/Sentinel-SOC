import streamlit as st
import requests
import pandas as pd
import plotly.express as px
from datetime import datetime
from streamlit_autorefresh import st_autorefresh


# ---------------- CONFIGURATION ----------------

API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="Sentinel SOC",
    page_icon="🛡️",
    layout="wide",
)
st_autorefresh(interval=5000, key="sentinel_soc_refresh")


# ---------------- CUSTOM CSS ----------------

st.markdown("""
<style>

.stApp {
    background-color: #0b1120;
    color: #e5e7eb;
}

section[data-testid="stSidebar"] {
    background-color: #111827;
}

.metric-card {
    background-color: #172033;
    padding: 20px;
    border-radius: 12px;
    border: 1px solid #263449;
}

.metric-title {
    color: #94a3b8;
    font-size: 14px;
}

.metric-value {
    color: #ffffff;
    font-size: 30px;
    font-weight: bold;
}

.status-online {
    color: #22c55e;
    font-weight: bold;
}

</style>
""", unsafe_allow_html=True)


# ---------------- API FUNCTIONS ----------------

def get_api_data(endpoint):

    try:
        response = requests.get(
            f"{API_URL}/{endpoint}",
            timeout=5
        )

        response.raise_for_status()

        return response.json()

    except requests.RequestException:
        return None


def simulate_events(count):

    try:
        response = requests.post(
            f"{API_URL}/simulate",
            params={"count": count},
            timeout=15
        )

        response.raise_for_status()

        return response.json()

    except requests.RequestException as error:
        st.error(f"Simulation failed: {error}")
        return None


# ---------------- SIDEBAR ----------------

st.sidebar.title("🛡️ SENTINEL SOC")

st.sidebar.caption("Signal-Fused Security Operations Center")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "Incidents",
        "Response Queue",
        "Response Management",
        "Logs & Events",
        "Analytics",
        "Incident Timeline",
        "Threat Intelligence",
    ]
)

st.sidebar.divider()

st.sidebar.markdown(
    '<p class="status-online">● API CONNECTION</p>',
    unsafe_allow_html=True
)

st.sidebar.caption("Monitoring simulated security events")


# ---------------- FETCH DATA ----------------

event_data = get_api_data("events")
incident_data = get_api_data("incidents")
queue_data = get_api_data("queue")
health_data = get_api_data("health")
response_data = get_api_data("responses")

if event_data is None or incident_data is None:
    st.error(
        "Cannot connect to FastAPI. "
        "Make sure the backend is running on port 8000."
    )
    st.stop()


events = event_data.get("events", [])
incidents = incident_data.get("incidents", [])

assigned = queue_data.get("assigned", []) if queue_data else []
waiting = queue_data.get("waiting", []) if queue_data else []
response_actions = (
    response_data.get("responses", [])
    if response_data else []
)

# ---------------- HEADER ----------------

st.title("🛡️ Sentinel Security Operations Center")

st.caption(
    "Signal-Fused Intrusion Detection & Response Prioritization"
)

if health_data:
    st.success("● Backend connected | Monitoring active")
else:
    st.warning("Backend health status unavailable")


# ---------------- DASHBOARD PAGE ----------------

if page == "Dashboard":

    st.subheader("Security Overview")

    col1, col2, col3, col4 = st.columns(4)

    metrics = [
        ("TOTAL EVENTS", len(events)),
        ("TOTAL INCIDENTS", len(incidents)),
        ("ASSIGNED", len(assigned)),
        ("WAITING", len(waiting)),
    ]

    for column, (title, value) in zip(
        [col1, col2, col3, col4],
        metrics
    ):
        with column:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-title">{title}</div>
                    <div class="metric-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True
            )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Incident Severity Distribution")

        if incidents:

            severity_counts = pd.DataFrame(incidents)[
                "severity"
            ].value_counts().reset_index()

            severity_counts.columns = [
                "Severity",
                "Count"
            ]

            fig = px.pie(
                severity_counts,
                names="Severity",
                values="Count",
                hole=0.55,
                title="Threat Distribution"
            )

            st.plotly_chart(fig, use_container_width=True)

        else:
            st.info("No incidents detected yet.")

    with right:

        st.subheader("Analyst Response Queue")

        st.metric("Available assignments", len(assigned))
        st.metric("Waiting for investigation", len(waiting))

        if assigned:
            st.dataframe(
                pd.DataFrame(assigned),
                use_container_width=True,
                hide_index=True
            )

    st.divider()

    st.subheader("Recent Security Incidents")

    if incidents:
        st.dataframe(
            pd.DataFrame(incidents),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No security incidents available.")


# ---------------- INCIDENTS PAGE ----------------

elif page == "Incidents":

    st.subheader("Security Incident Management")

    if incidents:

        incident_df = pd.DataFrame(incidents)

        severity_filter = st.selectbox(
            "Filter by severity",
            ["All", "Critical", "High", "Medium", "Low"]
        )

        if severity_filter != "All":
            incident_df = incident_df[
                incident_df["severity"] == severity_filter
            ]

        st.dataframe(
            incident_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No incidents available.")


# ---------------- RESPONSE QUEUE PAGE ----------------

elif page == "Response Queue":

    st.subheader("Analyst Response Prioritization")

    st.markdown("### Assigned Incidents")

    if assigned:
        st.dataframe(
            pd.DataFrame(assigned),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No assigned incidents.")

    st.markdown("### Waiting Incidents")

    if waiting:
        st.dataframe(
            pd.DataFrame(waiting),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No waiting incidents.")

# ---------------- RESPONSE MANAGEMENT PAGE ----------------

elif page == "Response Management":

    st.subheader("🛡️ Incident Response Management")

    st.caption(
        "Review security recommendations and record analyst decisions."
    )

    st.info(
        "All response actions are simulated. "
        "No real systems or network configurations are modified."
    )

    st.markdown("### Detected Incidents")

    if incidents:

        for incident in incidents:

            incident_id = incident["incident_id"]

            existing_action = next(
                (
                    action for action in response_actions
                    if action["incident_id"] == incident_id
                    and action["decision"] == "Pending"
                ),
                None
            )

            with st.expander(
                f"{incident['severity']} | "
                f"{incident['incident_type']} | "
                f"{incident['source_ip']}"
            ):

                col1, col2 = st.columns(2)

                with col1:
                    st.write("**Incident ID**")
                    st.code(incident_id)

                    st.write("**Source IP**")
                    st.write(incident["source_ip"])

                with col2:
                    st.write("**Risk Score**")
                    st.metric(
                        "Risk",
                        f"{incident.get('risk_score', 0)}/10"
                    )

                    st.write("**Detected Signals**")
                    st.write(", ".join(incident["signals"]))

                st.divider()

                if existing_action is None:

                    if st.button(
                        "Generate Recommendation",
                        key=f"recommend_{incident_id}"
                    ):

                        try:
                            response = requests.post(
                                f"{API_URL}/incidents/"
                                f"{incident_id}/recommendation",
                                timeout=10
                            )

                            response.raise_for_status()

                            st.success(
                                "Recommendation generated successfully."
                            )

                            st.rerun()

                        except requests.RequestException as error:
                            st.error(str(error))

                else:

                    st.markdown("### Response Recommendation")

                    st.write(
                        existing_action["recommendation"]
                    )

                    st.warning("Waiting for analyst decision.")

                    analyst = st.text_input(
                        "Analyst name",
                        value="Analyst-1",
                        key=f"analyst_{incident_id}"
                    )

                    col1, col2 = st.columns(2)

                    with col1:

                        if st.button(
                            "Approve",
                            key=f"approve_{incident_id}"
                        ):

                            try:
                                response = requests.post(
                                    f"{API_URL}/responses/"
                                    f"{existing_action['action_id']}/review",
                                    json={
                                        "decision": "Approved",
                                        "analyst": analyst,
                                    },
                                    timeout=10
                                )

                                response.raise_for_status()

                                st.success(
                                    "Response approved and recorded."
                                )

                                st.rerun()

                            except requests.RequestException as error:
                                st.error(str(error))

                    with col2:

                        if st.button(
                            "Reject",
                            key=f"reject_{incident_id}"
                        ):

                            try:
                                response = requests.post(
                                    f"{API_URL}/responses/"
                                    f"{existing_action['action_id']}/review",
                                    json={
                                        "decision": "Rejected",
                                        "analyst": analyst,
                                    },
                                    timeout=10
                                )

                                response.raise_for_status()

                                st.success(
                                    "Response rejected and recorded."
                                )

                                st.rerun()

                            except requests.RequestException as error:
                                st.error(str(error))

    else:
        st.info("No incidents available for investigation.")

    st.divider()

    st.markdown("### Response Audit History")

    if response_actions:

        st.dataframe(
            pd.DataFrame(response_actions),
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No response actions recorded yet.")


# ---------------- INCIDENT TIMELINE PAGE ----------------

elif page == "Incident Timeline":

    st.subheader("🕒 Incident Investigation Timeline")

    st.caption(
        "Chronological history of incident detection, "
        "risk assessment, prioritization and analyst decisions."
    )

    if incidents:

        # Create incident selection options.
        incident_options = {
            (
                f"{item['severity']} | "
                f"{item['incident_type']} | "
                f"{item['source_ip']} | "
                f"{item['incident_id'][:8]}"
            ): item["incident_id"]
            for item in incidents
        }

        selected_label = st.selectbox(
            "Select an incident",
            list(incident_options.keys())
        )

        selected_id = incident_options[selected_label]

        # Retrieve incident details.
        selected_incident = next(
            (
                item for item in incidents
                if item["incident_id"] == selected_id
            ),
            None
        )

        if selected_incident:

            st.divider()

            # Incident overview.
            col1, col2, col3, col4 = st.columns(4)

            col1.metric(
                "Severity",
                selected_incident["severity"]
            )

            col2.metric(
                "Risk Score",
                f"{selected_incident.get('risk_score', 0)}/10"
            )

            col3.metric(
                "Supporting Events",
                selected_incident["event_count"]
            )

            col4.metric(
                "Source IP",
                selected_incident["source_ip"]
            )

            st.markdown("### Incident Information")

            st.write("**Incident ID:**")
            st.code(selected_id)

            st.write("**Incident Type:**")
            st.write(selected_incident["incident_type"])

            st.write("**Detected Signals:**")

            for signal in selected_incident["signals"]:
                st.markdown(f"- 🔍 {signal}")

            st.divider()

            # Retrieve timeline from FastAPI.
            timeline_data = get_api_data(
                f"incidents/{selected_id}/timeline"
            )

            st.markdown("### 🕒 Chronological Timeline")

            if timeline_data is None:

                st.error(
                    "Unable to retrieve incident timeline. "
                    "Check the backend connection."
                )

            else:

                timeline = timeline_data.get("timeline", [])

                st.metric(
                    "Total Timeline Events",
                    len(timeline)
                )

                if timeline:

                    for index, item in enumerate(timeline):

                        timestamp = pd.to_datetime(
                            item["timestamp"],
                            utc=True
                        )

                        formatted_time = timestamp.strftime(
                            "%d %b %Y | %H:%M:%S UTC"
                        )

                        st.markdown(
                            f"""
                            <div style="
                                border-left: 3px solid #22c55e;
                                padding: 5px 0 15px 18px;
                                margin-left: 8px;
                                margin-bottom: 8px;
                            ">
                                <div style="
                                    color: #22c55e;
                                    font-size: 13px;
                                    font-weight: bold;
                                ">
                                    {formatted_time}
                                </div>
                                <div style="
                                    color: #ffffff;
                                    font-size: 17px;
                                    font-weight: bold;
                                    margin-top: 5px;
                                ">
                                    {item['event_type']}
                                </div>
                                <div style="
                                    color: #cbd5e1;
                                    margin-top: 5px;
                                ">
                                    {item['message']}
                                </div>
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                        metadata = item.get("metadata", {})

                        if metadata:

                            with st.expander(
                                f"View event details - {item['event_type']}",
                                expanded=False
                            ):

                                st.json(metadata)

                else:

                    st.info(
                        "No timeline records found for this incident. "
                        "New incidents generated after timeline "
                        "integration will contain timeline records."
                    )

    else:

        st.info(
            "No incidents available. "
            "Generate simulated security events to begin."
        )


# ---------------- THREAT INTELLIGENCE PAGE ----------------

elif page == "Threat Intelligence":

    st.subheader("🛡️ Threat Intelligence Center")

    st.caption(
        "IP reputation analysis and threat indicator monitoring."
    )

    st.info(
        "Threat intelligence currently uses a simulated IOC database. "
        "It does not represent a live external threat feed."
    )

    # Extract threat intelligence from incidents
    threat_records = []

    for incident in incidents:

        threat = incident.get("threat_intelligence", {})

        threat_records.append({
            "Incident ID": incident.get("incident_id", "N/A"),
            "Source IP": incident.get("source_ip", "N/A"),
            "Threat Status": threat.get("status", "Not Available"),
            "Threat Type": threat.get("threat_type", "Unknown"),
            "Confidence": threat.get("confidence", 0),
            "Malicious": threat.get("is_malicious", False),
            "Threat Severity": threat.get("severity", "Unknown"),
            "Incident Severity": incident.get("severity", "Unknown"),
            "Risk Score": incident.get("risk_score", 0),
            "Intelligence Source": threat.get("source", "Unknown")
        })

    if threat_records:

        threat_df = pd.DataFrame(threat_records)

        # Unique IP statistics
        unique_ips = threat_df["Source IP"].nunique()

        malicious_ips = threat_df[
            threat_df["Malicious"] == True
        ]["Source IP"].nunique()

        internal_ips = threat_df[
            threat_df["Threat Status"] == "Internal Address"
        ]["Source IP"].nunique()

        unknown_ips = threat_df[
            threat_df["Threat Status"] == "Unknown"
        ]["Source IP"].nunique()

        # KPI cards
        col1, col2, col3, col4 = st.columns(4)

        col1.metric("TOTAL IPs ANALYZED", unique_ips)

        col2.metric("MALICIOUS IPs", malicious_ips)

        col3.metric("INTERNAL IPs", internal_ips)

        col4.metric("UNKNOWN IPs", unknown_ips)

        st.divider()

        # Threat status chart
        left, right = st.columns(2)

        with left:

            st.markdown("### Threat Status Distribution")

            status_counts = (
                threat_df["Threat Status"]
                .value_counts()
                .reset_index()
            )

            status_counts.columns = [
                "Status",
                "Count"
            ]

            fig = px.pie(
                status_counts,
                names="Status",
                values="Count",
                hole=0.5,
                title="IP Reputation Overview"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        with right:

            st.markdown("### Threat Type Distribution")

            type_counts = (
                threat_df["Threat Type"]
                .value_counts()
                .reset_index()
            )

            type_counts.columns = [
                "Threat Type",
                "Count"
            ]

            fig = px.bar(
                type_counts,
                x="Threat Type",
                y="Count",
                title="Detected Threat Categories"
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.divider()

        # Malicious IP details
        st.markdown("### 🚨 Malicious IP Indicators")

        malicious_df = threat_df[
            threat_df["Malicious"] == True
        ]

        if not malicious_df.empty:

            st.dataframe(
                malicious_df,
                use_container_width=True,
                hide_index=True
            )

        else:

            st.success(
                "No malicious IP indicators found in the current incidents."
            )

        st.divider()

        # Complete reputation table
        st.markdown("### IP Reputation Analysis")

        st.dataframe(
            threat_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "Confidence represents the simulated IOC feed's "
            "confidence value, not a verified live threat score."
        )

    else:

        st.warning(
            "No incident intelligence available. "
            "Generate simulated security events to populate this page."
        )

    st.subheader("Security Event Monitoring")

    if events:

        event_df = pd.DataFrame(events)

        st.dataframe(
            event_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No events recorded.")


# ---------------- ANALYTICS PAGE ----------------

elif page == "Analytics":

    st.subheader("Security Analytics")

    if events:

        event_df = pd.DataFrame(events)

        event_counts = (
            event_df["event_type"]
            .value_counts()
            .reset_index()
        )

        event_counts.columns = [
            "Event Type",
            "Count"
        ]

        fig = px.bar(
            event_counts,
            x="Event Type",
            y="Count",
            title="Security Event Distribution"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    else:
        st.info("No analytics data available.")


# ---------------- SIMULATION CONTROL ----------------

st.sidebar.divider()

st.sidebar.subheader("Simulation Control")

simulation_count = st.sidebar.slider(
    "Number of events",
    min_value=5,
    max_value=100,
    value=20,
    step=5
)

if st.sidebar.button(
    "Generate Security Events",
    use_container_width=True
):

    with st.spinner("Generating simulated security events..."):

        result = simulate_events(simulation_count)

    if result:

        st.sidebar.success("Simulation completed!")

        st.sidebar.write(
            f"Events: {result['events_generated']}"
        )

        st.sidebar.write(
            f"Incidents: {result['incidents_created']}"
        )

        st.rerun()


st.sidebar.divider()

st.sidebar.caption(
    f"Last page refresh: {datetime.now().strftime('%H:%M:%S')}"
)

st.sidebar.caption("Sentinel SOC | Development Version 1.0")
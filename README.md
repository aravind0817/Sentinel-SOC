\# Sentinel SOC

\### Signal-Fused Intrusion Detection \& Response Prioritization Dashboard



\## Project Overview



Sentinel SOC is a simulated Security Operations Center (SOC) platform designed to detect, correlate, analyze and prioritize security events.



The system combines multiple security signals to identify suspicious activities, generate incidents, assess threat severity and assist security analysts in managing incident response decisions.



\## Key Features



\- Simulated security event generation.

\- Security signal extraction.

\- Multi-signal event correlation.

\- Risk scoring and severity classification.

\- Automated incident prioritization.

\- Analyst assignment and response queue management.

\- Simulated threat intelligence integration.

\- Incident timeline tracking.

\- Response recommendation and analyst approval/rejection.

\- Interactive SOC monitoring dashboard.



\## Technology Stack



\- Python

\- FastAPI

\- Streamlit

\- SQLite

\- Pandas

\- Plotly

\- Uvicorn



\## System Architecture



1\. Event Generation

2\. Signal Extraction

3\. Event Correlation

4\. Risk and Severity Assessment

5\. Incident Prioritization

6\. Threat Intelligence Enrichment

7\. Analyst Response Management

8\. Dashboard Visualization



\## Project Structure



```text

signal-fused-soc/

│

├── app/

│   ├── detection/

│   ├── ingestion/

│   ├── intelligence/

│   ├── prioritization/

│   ├── response/

│   ├── storage/

│   ├── config.py

│   └── main.py

│

├── dashboard/

│   └── app.py

│

├── data/

│

├── tests/

│

├── .gitignore

├── README.md

└── requirements.txt

```



\## Installation



Clone the repository:



```bash

git clone YOUR\_REPOSITORY\_URL

cd signal-fused-soc

```



Create a virtual environment:



```bash

python -m venv .venv

```



Activate it on Windows:



```bash

.venv\\Scripts\\activate

```



Install dependencies:



```bash

python -m pip install -r requirements.txt

```



\## Running the Application



\### Start the Backend



```bash

python -m uvicorn app.main:app --reload

```



Backend API:



http://127.0.0.1:8000



API Documentation:



http://127.0.0.1:8000/docs



\### Start the Dashboard



Open another terminal:



```bash

python -m streamlit run dashboard/app.py

```



\## Testing



Run the individual test modules using:



```bash

python -m tests.test\_detection

python -m tests.test\_correlation

python -m tests.test\_severity

python -m tests.test\_prioritization

python -m tests.test\_response

python -m tests.test\_database

```



\## Disclaimer



This project is developed for educational and cybersecurity research purposes.



Security events and threat intelligence indicators are simulated. The platform does not represent a live threat intelligence service or perform real-world automated response actions.



\## Author



Developed as a cybersecurity project.


# Cloud-Native Log Analyzer SaaS

A FastAPI-based microservice designed to ingest application or system logs via Webhooks and instantly detect critical security anomalies and attack indicators.

## 📖 Complete Brief
This project serves as a lightweight Security Information and Event Management (SIEM) backend MVP. Built with Python's FastAPI framework for high-performance asynchronous request handling, it exposes a webhook endpoint (`/ingest`) where distributed systems can send their log entries. As logs stream in, the service passes them through a rule-based heuristic engine looking for common attack signatures (e.g., unauthorized access attempts, SQL injection syntax, or segmentation faults). Alerts are dynamically generated and available via a RESTful dashboard endpoint. 

## ✨ Features
- **Real-Time Webhook Ingestion:** Lightning-fast POST endpoint designed for massive log dumping.
- **Immediate Anomaly Detection:** Pattern matching for critical security events instantly triggers alerts.
- **RESTful Alert Dashboard:** Endpoints to monitor overall log processing statistics and view high-priority alerts.
- **Asynchronous Architecture:** Uses `uvicorn` and FastAPI for non-blocking I/O operations, mimicking production-ready cloud-native services.

## 🛠 Prerequisites
- Python 3.x
- FastAPI and Uvicorn (`pip install fastapi uvicorn`)

## 🚀 How to Run

1. **Navigate to the analyzer directory:**
   ```bash
   cd ./cloud-native-log-analyzer/
   ```

2. **Install dependencies:**
   ```bash
   pip3 install -r requirements.txt
   ```
   *(Alternatively, run: `pip3 install fastapi uvicorn`)*

3. **Start the application:**
   ```bash
   python3 main.py
   ```
   The service will start running locally on `http://0.0.0.0:8000`.

4. **Testing the Webhook (Simulating Log Ingestion):**
   Open another terminal and use `curl` to send a POST request containing a malicious log entry:
   ```bash
   curl -X POST "http://localhost:8000/ingest" \
     -H "Content-Type: application/json" \
     -d '{"log": "Warning: SQL syntax error near SELECT * FROM users"}'
   ```

5. **Viewing Alerts:**
   In your browser or via `curl`, fetch the generated security alerts:
   ```bash
   curl http://localhost:8000/dashboard/alerts
   ```

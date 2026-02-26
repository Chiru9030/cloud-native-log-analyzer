from fastapi import FastAPI, Request
import json
import uvicorn

app = FastAPI(title="Cloud-Native Log Analyzer SaaS")

# In-memory storage for MVP
logs_db = []
alerts_db = []

SECURITY_RISK_KEYWORDS = ["unauthorized", "invalid token", "sql syntax", "segfault", "login failed"]

@app.post("/ingest")
async def ingest_logs(request: Request):
    """Webhook endpoint for servers to push logs to."""
    data = await request.json()
    log_entry = data.get("log", "").lower()
    
    logs_db.append(data)
    
    # Simple rule-based security heuristic
    for keyword in SECURITY_RISK_KEYWORDS:
        if keyword in log_entry:
            alert = {"level": "HIGH", "reason": f"Matched keyword: {keyword}", "raw_log": data}
            alerts_db.append(alert)
            print(f"[ALERT] Security Risk Detected: {keyword}")
            break
            
    return {"status": "Ingested", "id": len(logs_db)}

@app.get("/dashboard/alerts")
def get_alerts():
    """Returns detected security anomalies."""
    return {"total_alerts": len(alerts_db), "alerts": alerts_db}

@app.get("/dashboard/stats")
def get_stats():
    """Returns general log statistics."""
    return {"total_logs_processed": len(logs_db)}

if __name__ == "__main__":
    print("[+] Cloud-Native Log Analyzer SaaS starting on port 8000...")
    uvicorn.run(app, host="0.0.0.0", port=8000)

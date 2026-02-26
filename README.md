# Cloud-Native Log Analyzer SaaS

A mock SaaS backend built with FastAPI that acts as a centralized log ingestion and analysis platform. 

## Overview
In modern cloud environments, microservices generate thousands of logs per second. This service exposes a high-performance `/ingest` webhook. As JSON logs stream in, it heuristically scans the payload for security-critical indicators of compromise (IoCs), such as SQL injection syntax errors, authentication bypass attempts, and memory corruption (segfaults).

If anomalous strings are detected, it elevates the log to an Alert state, reviewable via the `/dashboard/alerts` API.

## Usage
```bash
pip install -r requirements.txt
python main.py
```
*(You can test the ingestion endpoint using `curl` or Postman).*

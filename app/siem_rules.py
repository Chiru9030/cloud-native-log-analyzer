from __future__ import annotations

import re
import time
from collections import defaultdict
from threading import Lock
from typing import Any

SIEM_RULES = [
    ("SIEM-SQLI", "CRITICAL", re.compile(r"(?:union\s+select|sql\s+syntax|'\s*or\s*'1'\s*=\s*'1|;\s*drop\s+table)", re.IGNORECASE), "SQL Injection attempt observed in application/DB log"),
    ("SIEM-CMDI", "CRITICAL", re.compile(r"(?:;\s*cat\s+/etc/passwd|\$\((?:curl|wget|bash)|&&\s*rm\s+-rf)", re.IGNORECASE), "OS Command Injection payload detected"),
    ("SIEM-XSS", "HIGH", re.compile(r"(?:<script\b|javascript:|onerror\s*=)", re.IGNORECASE), "Reflected/Stored XSS probe spotted in HTTP trace"),
    ("SIEM-TRAVERSAL", "HIGH", re.compile(r"(?:\.\./\.\./|/etc/shadow|%2e%2e%2f)", re.IGNORECASE), "Directory path traversal signature"),
    ("SIEM-IAM-ESC", "CRITICAL", re.compile(r"(?:PrivilegeEscalation|AssumeRole.*admin|iam:CreatePolicyVersion)", re.IGNORECASE), "Suspicious cloud IAM privilege escalation event"),
    ("SIEM-AUTH-FAIL", "MEDIUM", re.compile(r"(?:unauthorized|invalid\s+token|failed\s+password|login\s+failed|authentication\s+failed)", re.IGNORECASE), "Authentication failure event"),
    ("SIEM-RUNTIME-FAULT", "HIGH", re.compile(r"(?:segfault|OutOfMemoryError|panic:\s+runtime\s+error|SIGSEGV)", re.IGNORECASE), "Critical runtime memory/crash signal"),
]


class LogCorrelator:
    """Evaluates SIEM signature patterns and sliding-window credential stuffing bursts per IP."""

    def __init__(self, burst_threshold: int = 5, burst_window_sec: int = 30) -> None:
        self.burst_threshold = burst_threshold
        self.burst_window_sec = burst_window_sec
        self._lock = Lock()
        self._auth_failures: dict[str, list[float]] = defaultdict(list)

    def evaluate(self, *, service: str, source_ip: str, message: str) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        auth_hit = False

        for rule_id, severity, pattern, reason in SIEM_RULES:
            if pattern.search(message):
                matched.append({"rule_id": rule_id, "severity": severity, "reason": f"{reason} [{service}]"})
                if rule_id == "SIEM-AUTH-FAIL":
                    auth_hit = True

        if auth_hit:
            now = time.monotonic()
            cutoff = now - self.burst_window_sec
            with self._lock:
                hits = [ts for ts in self._auth_failures[source_ip] if ts > cutoff]
                hits.append(now)
                self._auth_failures[source_ip] = hits
                if len(hits) >= self.burst_threshold:
                    matched.append(
                        {
                            "rule_id": "SIEM-CRED-STUFFING-BURST",
                            "severity": "CRITICAL",
                            "reason": f"Credential stuffing burst ({len(hits)} auth failures in {self.burst_window_sec}s from {source_ip})",
                        }
                    )
        return matched

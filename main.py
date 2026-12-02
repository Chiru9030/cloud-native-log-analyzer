from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from app.config import load_settings
from app.siem_rules import LogCorrelator


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cloud-Native Log Analyzer SIEM v1.0")
    sub = parser.add_subparsers(dest="cmd")

    eval_p = sub.add_parser("evaluate", help="Evaluate a log string against SIEM correlation rules")
    eval_p.add_argument("message", help="Log text to evaluate")
    eval_p.add_argument("--service", default="edge-api")
    eval_p.add_argument("--ip", default="198.51.100.24")

    sub.add_parser("serve", help="Run FastAPI Cloud-Native SIEM Console")
    args = parser.parse_args(argv)

    if args.cmd == "evaluate":
        corr = LogCorrelator()
        alerts = corr.evaluate(service=args.service, source_ip=args.ip, message=args.message)
        sys.stdout.write(json.dumps({"alerts": alerts}, indent=2) + "\n")
        return 1 if alerts else 0

    cfg = load_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level=cfg.log_level.lower())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

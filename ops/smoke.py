#!/usr/bin/env python3
"""Validate the synthetic pilot across the Agent, both nodes and the read API."""

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

from client import OneLog, settings


def append_events(path, events):
    with path.open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps({
                "log": json.dumps(event) if isinstance(event, dict) else event,
                "time": datetime.now(timezone.utc).isoformat(),
                "stream": "stdout",
            }) + "\n")


def wait_for(operation, predicate, deadline, label):
    while time.monotonic() < deadline:
        value = operation()
        if predicate(value):
            return value
        time.sleep(1)
    raise RuntimeError(f"timed out checking {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--center-url", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--center-env", type=Path, required=True)
    parser.add_argument("--app-id", default="onelog-smoke", help="registered synthetic application")
    parser.add_argument("--docker-log", type=Path, required=True, help="synthetic fixture watched by the Agent")
    parser.add_argument("--dial-host", help="optional local dial address while preserving TLS hostname verification")
    args = parser.parse_args()
    client = OneLog(args.center_url, args.ca, args.dial_host)
    credentials = settings(args.center_env)
    token = credentials["ONELOG_OPS_TOKEN"]
    marker = f"onelog-smoke-{uuid4().hex}"
    query = f'_time:10m "{marker}"'
    deadline = time.monotonic() + 90

    selector = f'app_http_requests_total{{app_id={json.dumps(args.app_id)},route="/api/check",status="503"}}'

    def metric(expression):
        status, body = client.request("/metrics/api/v1/query?" + urlencode({
            "query": expression,
        }), token)
        if status != 200:
            raise RuntimeError(f"metric query returned HTTP {status}")
        rows = json.loads(body)["data"]["result"]
        return float(rows[0]["value"][1]) if rows else 0.0

    initial_count = metric(f"sum({selector})")
    sent_at = time.time()
    append_events(args.docker_log, [
        {"message": f"{marker}-request password=fixture-credential", "event": "http_request_completed",
         "route": "/api/check", "status": 503, "latency_ms": 1100},
        {"message": f"{marker}-admin", "audit_action": "admin_login", "level": "ERROR"},
        {"message": f"{marker}-permission", "audit_action": "permission_change"},
        {"message": f"{marker}-regular", "level": "INFO"},
        f"ERROR {marker}-stack",
        "    at fixture.Work.run(Work.java:42)",
    ])

    for endpoint, expected in (("logs-critical", 2), ("logs-audit", 2), ("logs-all", 5), ("logs-beijing", 5)):
        data = wait_for(lambda: client.rows(endpoint, token, query), lambda rows: len(rows) >= expected, deadline, endpoint)
        if len(data) != expected or any("fixture-credential" in json.dumps(row) for row in data):
            raise RuntimeError(f"unexpected count or unredacted fixture in {endpoint}")
        if endpoint == "logs-critical":
            messages = [row["_msg"] for row in data]
            if not any("credential=[REDACTED]" in msg for msg in messages) or not any("Work.java:42" in msg for msg in messages):
                raise RuntimeError("expected redaction and merged stack trace")
        if endpoint == "logs-audit" and {row.get("audit_action") for row in data} != {"admin_login", "permission_change"}:
            raise RuntimeError("expected both audit actions in the separate store")
        print(f"{endpoint}: {expected} records", flush=True)

    wait_for(lambda: metric(f"max(timestamp({selector}))"), lambda value: value >= sent_at, deadline, "fresh request counter")
    count = metric(f"sum({selector})")
    if count not in (initial_count + 1, 1):
        raise RuntimeError("expected one request, allowing the counter to reset")
    print("request counter: increased by one")

    cases = [
        ("/ingest/logs/insert/jsonline", credentials["ONELOG_CRITICAL_TOKEN"], "GET", 403),
        ("/ingest/audit/insert/jsonline", credentials["ONELOG_CRITICAL_TOKEN"], "POST", 0),
        ("/ingest/logs/insert/jsonline", token, "POST", 0),
        ("/logs-audit/internal/partition/list", token, "GET", 0),
    ]
    for path, key, method, expected in cases:
        status, _ = client.request(path, key, method=method)
        denied = status == expected if expected else status in (400, 401, 403, 404)
        if not denied:
            raise RuntimeError(f"unexpected access to {method} {path}: HTTP {status}")
    print("ingest method and credential separation: passed")


if __name__ == "__main__":
    main()

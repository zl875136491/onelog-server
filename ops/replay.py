#!/usr/bin/env python3
"""Compare a bounded Beacon time window with the center and replay missing event IDs."""

import argparse
import gzip
import json
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from client import OneLog, settings


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("use an ISO 8601 timestamp with a timezone") from error
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("a timezone is required")
    return parsed.astimezone(timezone.utc)


def present_ids(client, endpoint, token, ids):
    found = set()
    ordered = sorted(ids)
    for start in range(0, len(ordered), 50):
        chunk = ordered[start:start + 50]
        query = f"event_id:in({','.join(chunk)}) | uniq by (event_id)"
        found.update(row["event_id"] for row in client.rows(endpoint, token, query))
    return found


def replay_rows(client, endpoint, token, rows):
    headers = {
        "Content-Type": "application/stream+json",
        "Content-Encoding": "gzip",
        "VL-Stream-Fields": "region,app_id,env,log_type",
        "VL-Time-Field": "event_time",
        "VL-Msg-Field": "message",
    }
    batch = bytearray()
    for row in rows:
        event = {key: value for key, value in row.items() if not key.startswith("_")}
        event["event_time"] = row["_time"]
        event["message"] = row["_msg"]
        line = (json.dumps(event, ensure_ascii=False) + "\n").encode()
        if batch and len(batch) + len(line) > 4 * 1024 * 1024:
            post_batch(client, endpoint, token, batch, headers)
            batch.clear()
        batch.extend(line)
    if batch:
        post_batch(client, endpoint, token, batch, headers)


def post_batch(client, endpoint, token, batch, headers):
    status, _ = client.request(endpoint, token, method="POST", body=gzip.compress(batch), headers=headers)
    if status != 200:
        raise RuntimeError(f"replay POST returned HTTP {status}")
    time.sleep(0.25)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--center-url", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--center-env", type=Path, required=True)
    parser.add_argument("--dial-host")
    parser.add_argument("--class", dest="retention", choices=("critical", "audit"), required=True)
    parser.add_argument("--start", type=timestamp, required=True)
    parser.add_argument("--end", type=timestamp, required=True)
    parser.add_argument("--region", default="北京")
    parser.add_argument("--limit", type=int, default=1000)
    parser.add_argument("--apply", action="store_true", help="write the missing records after comparison")
    args = parser.parse_args()
    if args.start >= args.end or args.end - args.start > timedelta(days=1):
        parser.error("select a strictly increasing window of at most one day")
    if not 1 <= args.limit <= 5000:
        parser.error("--limit must be 1–5000")

    credentials = settings(args.center_env)
    client = OneLog(args.center_url, args.ca, args.dial_host)
    ops = credentials["ONELOG_OPS_TOKEN"]
    destination = f"logs-{args.retention}"
    region = json.dumps(args.region, ensure_ascii=False)
    rows = client.rows("logs-beijing", ops, f'{{region={region}}} retention_class:={args.retention}',
                       start=args.start.isoformat(), end=args.end.isoformat(), limit=args.limit + 1)
    if len(rows) > args.limit:
        raise RuntimeError("window exceeds --limit; narrow the window before replaying")
    events = {}
    for row in rows:
        event_id = row.get("event_id", "")
        if not re.fullmatch(r"[0-9a-f]{64}", event_id):
            raise RuntimeError("a selected row has no stable event_id")
        events.setdefault(event_id, row)

    missing = events.keys() - present_ids(client, destination, ops, events)
    print(f"Found {len(events)} distinct events, {len(missing)} missing", flush=True)
    if not args.apply or not missing:
        return
    insert = "/ingest/audit/insert/jsonline" if args.retention == "audit" else "/ingest/logs/insert/jsonline"
    write_token = credentials[f"ONELOG_{args.retention.upper()}_TOKEN"]
    replay_rows(client, insert, write_token, (events[event_id] for event_id in sorted(missing)))

    deadline = time.monotonic() + 30
    pending = missing
    while time.monotonic() < deadline:
        pending = missing - present_ids(client, destination, ops, missing)
        if not pending:
            print(f"Verified {len(missing)} replayed events in {destination}")
            return
        time.sleep(1)
    raise RuntimeError(f"{len(pending)} records are still missing after replay")


if __name__ == "__main__":
    main()

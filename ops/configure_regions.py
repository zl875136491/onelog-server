#!/usr/bin/env python3
"""Render the center's federated query and ingress configuration for registered regions."""

import argparse
import json
import re
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from client import settings


LOGS_API = r"(health|select/logsql/(query|hits|stats_query|stats_query_range|field_names|field_values|stream_field_names|stream_field_values|streams))"
INGEST = (
    ("CRITICAL", "logs/insert/jsonline", "http://critical:9428/"),
    ("AUDIT", "audit/insert/jsonline", "http://audit:9428/"),
    ("METRICS", "metrics/api/v1/write", "http://metrics:8428/"),
)


def private_replace(path, text):
    with NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        scratch = Path(handle.name)
        try:
            handle.write(text)
            handle.close()
            scratch.replace(path)
        finally:
            scratch.unlink(missing_ok=True)


def route(pattern, backend, prefixes=1, **kwargs):
    return {
        "src_paths": [pattern], "drop_src_path_prefix_parts": prefixes,
        "url_prefix": backend, **kwargs,
    }


def render(inventory, output):
    regions = json.loads(inventory.read_text())
    if not isinstance(regions, list) or not regions:
        raise ValueError("register at least one region in the inventory")
    known = {"all", "critical", "audit"}
    endpoints = set()
    issued = set()
    command = ["-insert.disable", "-search.maxQueryDuration=20s"]
    queries = [
        route(f"/logs-{name}/{LOGS_API}", f"http://{backend}:9428/")
        for name, backend in (("critical", "critical"), ("audit", "audit"), ("all", "federated"))
    ]
    queries.append(route(r"/metrics/(health|api/v1/(query|query_range|labels|label/[^/]+/values|series|metadata|status/buildinfo))",
                         "http://metrics:8428/"))
    users = []
    tokens = {}
    for region in regions:
        name = region["id"]
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name) or name in known:
            raise ValueError(f"invalid or duplicate region ID: {name}")
        known.add(name)
        target = region["query_target"]
        url = urlsplit("https://" + target)
        if (not url.port or not url.hostname or not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]+", target)
                or target in endpoints):
            raise ValueError(f"invalid or duplicate query address for {name}")
        endpoints.add(target)
        secrets = settings(inventory.parent / region["beacon_env"])
        for key in ("BEACON_QUERY", *(purpose for purpose, _, _ in INGEST)):
            token = secrets[f"ONELOG_{key}_TOKEN"]
            if not re.fullmatch(r"[A-Fa-f0-9]{64}", token) or token in issued:
                raise ValueError(f"region {name} needs a distinct valid {key} token")
            issued.add(token)
        token = secrets["ONELOG_BEACON_QUERY_TOKEN"]
        tokens[name] = token
        command.extend((f"-storageNode={target}", "-storageNode.tls=true",
                        "-storageNode.tlsCAFile=/tls/ca.crt", f"-storageNode.bearerTokenFile=/regional/{name}.token"))
        queries.append(route(f"/logs-{name}/{LOGS_API}", f"https://{target}/",
                             headers=[f"Authorization: Bearer {token}"]))
        users.extend({
            "bearer_token": secrets[f"ONELOG_{purpose}_TOKEN"],
            "url_map": [route(f"/ingest/{path}", backend, 2)],
        } for purpose, path, backend in INGEST)

    users.append({"bearer_token": "%{ONELOG_OPS_TOKEN}", "url_map": queries})
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, token in tokens.items():
        private_replace(output / f"{name}.token", token + "\n")
    private_replace(output / "auth.json", json.dumps({"users": users}, indent=2) + "\n")
    private_replace(output / "compose.json", json.dumps({"services": {
        "federated": {"command": command, "volumes": [f"{output}:/regional:ro"]},
        "vmauth": {"volumes": [f"{output / 'auth.json'}:/etc/onelog/auth.yaml:ro"]},
    }}, indent=2) + "\n")
    return len(regions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        count = render(args.inventory.resolve(), args.output.resolve())
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(f"Prepared center routing for {count} regions in {args.output.resolve()}")


if __name__ == "__main__":
    main()

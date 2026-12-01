#!/usr/bin/env python3
"""Issue one machine identity and the Beacon policy for approved app scopes."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from init_pilot import issue, private_write


def identifier(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}", value):
        raise argparse.ArgumentTypeError(f"invalid identifier: {value}")
    return value


def app_scope(value):
    app, separator, env = value.partition(":")
    if not separator:
        raise argparse.ArgumentTypeError("use APP:ENV for each scope")
    return identifier(app), identifier(env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-id", required=True, type=identifier)
    parser.add_argument("--allow", required=True, action="append", type=app_scope)
    parser.add_argument("--beacon-url", required=True)
    parser.add_argument("--ca-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    url = urlsplit(args.beacon_url)
    if url.scheme != "https" or not url.hostname or not url.port or url.username or url.path or url.query or url.fragment:
        parser.error("use https://HOST:PORT for the regional Beacon")
    ca_dir = args.ca_dir.resolve()
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    try:
        identity = args.agent_id
        issue(output, "agent", f"onelog-{identity}", "clientAuth", issuer=ca_dir)
        cert = subprocess.check_output(["openssl", "x509", "-in", str(output / "agent/tls/agent.crt"), "-outform", "DER"])
        policy = {
            "certificate_sha256": hashlib.sha256(cert).hexdigest(),
            "scopes": [{"app_id": app, "env": env} for app, env in sorted(set(args.allow))],
        }
        private_write(output / f"{identity}.json", json.dumps(policy, indent=2) + "\n")
        profile = {"agent_id": identity, "beacon_url": args.beacon_url}
        private_write(output / "agent/profile.json", json.dumps(profile, indent=2) + "\n")
    except BaseException:
        shutil.rmtree(output)
        raise
    print(f"Beacon policy: {output / (identity + '.json')}")
    print(f"Machine bundle: {output / 'agent'}")


if __name__ == "__main__":
    main()

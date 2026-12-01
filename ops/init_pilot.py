#!/usr/bin/env python3
"""Create private Compose inputs and a CA for a new pilot."""

import argparse
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def host(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
            raise argparse.ArgumentTypeError("use a DNS name or IPv4 address")
        return value


def certificate_names(name):
    return f"IP:{name}" if re.fullmatch(r"[0-9.]+", name) else f"DNS:{name}"


def openssl(arguments):
    subprocess.run(["openssl", *arguments], check=True, stdout=subprocess.DEVNULL)


def create_ca(root, common_name):
    (root / "ca").mkdir(mode=0o700)
    openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-sha256", "-days", "365", "-subj", f"/CN={common_name}",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", str(root / "ca/ca.key"), "-out", str(root / "ca/ca.crt")])
    (root / "ca/ca.key").chmod(0o600)


def issue(root, role, name, usage, issuer=None):
    issuer = issuer or root / "ca"
    tls = root / role / "tls"
    tls.mkdir(parents=True, mode=0o700)
    key = tls / f"{role}.key"
    cert = tls / f"{role}.crt"
    with TemporaryDirectory() as temporary:
        request = Path(temporary) / "request.csr"
        extensions = Path(temporary) / "extensions.cnf"
        extensions.write_text(
            f"subjectAltName={certificate_names(name)}\n"
            f"extendedKeyUsage={usage}\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
        )
        openssl(["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                 "-nodes", "-subj", f"/CN={name}", "-keyout", str(key), "-out", str(request)])
        openssl(["x509", "-req", "-in", str(request), "-CA", str(issuer / "ca.crt"),
                 "-CAkey", str(issuer / "ca.key"), "-set_serial", "0x" + secrets.token_hex(16),
                 "-extfile", str(extensions), "-days", "90", "-sha256", "-out", str(cert)])
    key.chmod(0o600)
    shutil.copyfile(issuer / "ca.crt", tls / "ca.crt")


def private_write(path, content):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
        handle.write(content)


def dotenv(path, entries):
    if any("'" in value or "\n" in value or "\r" in value for value in entries.values()):
        raise ValueError("Compose input values cannot contain single quotes or line breaks")
    private_write(path, "".join(f"{key}='{value}'\n" for key, value in entries.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--center-host", required=True, type=host)
    parser.add_argument("--beacon-host", required=True, type=host)
    parser.add_argument("--center-bind", default="127.0.0.1", type=host)
    parser.add_argument("--beacon-bind", default="127.0.0.1", type=host)
    parser.add_argument("--region", default="北京")
    parser.add_argument("--writer-id", default="beijing-beacon-1")
    parser.add_argument("--center-port", default=8427, type=int)
    parser.add_argument("--beacon-query-port", default=9429, type=int)
    parser.add_argument("--agent-port", default=6000, type=int)
    parser.add_argument("--grafana-port", default=3000, type=int)
    parser.add_argument("--download-proxy", default="")
    parser.add_argument("--ca-dir", type=Path, help="issue only an additional Beacon using the existing OneLog CA")
    args = parser.parse_args()

    root = args.output.resolve()
    root.mkdir(mode=0o700)
    if not args.ca_dir:
        create_ca(root, "OneLog pilot CA")
        issue(root, "center", args.center_host, "serverAuth")
    issue(root, "beacon", args.beacon_host, "serverAuth", issuer=args.ca_dir)

    tokens = {f"ONELOG_{role}_TOKEN": secrets.token_hex(32)
              for role in ("CRITICAL", "AUDIT", "METRICS", "BEACON_QUERY")}
    if not args.ca_dir:
        private_write(root / "center/tls/beacon-query.token", tokens["ONELOG_BEACON_QUERY_TOKEN"] + "\n")
        dotenv(root / "center/.env", {
            **tokens,
            "ONELOG_OPS_TOKEN": secrets.token_hex(32),
            "ONELOG_GRAFANA_PASSWORD": secrets.token_urlsafe(24),
            "ONELOG_CENTER_TLS_DIR": str(root / "center/tls"),
            "ONELOG_CENTER_BIND": args.center_bind,
            "ONELOG_CENTER_PORT": str(args.center_port),
            "ONELOG_GRAFANA_PORT": str(args.grafana_port),
            "ONELOG_BEACON_TARGET": f"{args.beacon_host}:{args.beacon_query_port}",
            "ONELOG_DOWNLOAD_PROXY": args.download_proxy,
        })
    dotenv(root / "beacon/.env", {
        **tokens,
        "ONELOG_BEACON_TLS_DIR": str(root / "beacon/tls"),
        "ONELOG_BEACON_BIND": args.beacon_bind,
        "ONELOG_CENTER_URL": f"https://{args.center_host}:{args.center_port}",
        "ONELOG_BEACON_QUERY_PORT": str(args.beacon_query_port),
        "ONELOG_AGENT_PORT": str(args.agent_port),
        "ONELOG_REGION": args.region,
        "ONELOG_WRITER_ID": args.writer_id,
        "ONELOG_INTERNAL_TOKEN": secrets.token_hex(32),
        "ONELOG_BEACON_REGISTRY_DIR": str(root / "beacon/registry"),
    })
    (root / "beacon/registry/machines").mkdir(parents=True, mode=0o700)
    print(f"Pilot configuration written to {root}")


if __name__ == "__main__":
    main()

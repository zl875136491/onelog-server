import http.client
import json
import re
import socket
import ssl
from urllib.parse import urlencode, urlsplit


def settings(path):
    return dict(re.findall(r"(?m)^([A-Z_]+)='([^'\r\n]*)'$", path.read_text()))


class OneLog:
    def __init__(self, url, ca, dial_host=None):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("OneLog URL must be https://HOST[:PORT]")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.dial_host = dial_host or self.host
        self.tls = ssl.create_default_context(cafile=ca)

    def request(self, path, token, *, method="GET", body=None, headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        try:
            with socket.create_connection((self.dial_host, self.port), timeout=10) as raw:
                conn.sock = self.tls.wrap_socket(raw, server_hostname=self.host)
                conn.request(method, path, body, {**(headers or {}), "Authorization": f"Bearer {token}"})
                with conn.getresponse() as response:
                    return response.status, response.read()
        finally:
            conn.close()

    def rows(self, endpoint, token, query, **parameters):
        path = f"/{endpoint}/select/logsql/query?" + urlencode({"query": query, **parameters})
        status, content = self.request(path, token)
        if status != 200:
            raise RuntimeError(f"{endpoint} query returned HTTP {status}")
        return [json.loads(line) for line in content.splitlines() if line]

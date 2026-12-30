"""A scanner for the tests of this package, with the two requests of api/scanner.yaml. It only finds the EICAR test file."""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# In two parts, so that virus scanners leave this file alone.
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
ZIP = b"PK\x03\x04"  # also of Office documents. It can start behind other data.
ARCHIVES = (b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"BZh", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"%PDF")


class Engine:
    """Looks at a file part by part, because a file can have several GB."""

    def __init__(self):
        self.bytes, self.end, self.virus, self.archive = 0, b"", False, False

    def read(self, part):
        text = self.end + part  # with the end of the part before: what it looks for can be in both
        self.virus = self.virus or EICAR in text
        self.archive = self.archive or ZIP in text or (len(self.end) == self.bytes and text.startswith(ARCHIVES))
        self.end = text[-len(EICAR) :]
        self.bytes += len(part)

    def result(self):
        if self.virus:
            return {"verdict": "MALICIOUS", "bytes": self.bytes, "findings": [{"type": "malware", "name": "EICAR test file"}]}
        if self.archive:
            return {"verdict": "UNKNOWN", "bytes": self.bytes, "coverage_gaps": ["An archive or a document that this scanner cannot open"]}
        return {"verdict": "CLEAN", "bytes": self.bytes}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/v1/version":
            return self.respond(404, {"error": "not found"})
        # Without signature_time: the policy needs maxSignatureAge: ignore.
        self.respond(200, {"engine_version": "example"})

    def do_POST(self):
        if self.path != "/v1/scan":
            return self.respond(404, {"error": "not found"})
        engine, left = Engine(), int(self.headers["Content-Length"])
        while left > 0:
            part = self.rfile.read(min(left, 1 << 20))
            if not part:
                return  # the worker has closed the connection, so nobody waits for a result
            engine.read(part)
            left -= len(part)
        self.respond(200, engine.result())

    def respond(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    server = ThreadingHTTPServer((os.environ.get("HOST", ""), int(os.environ.get("PORT", "8000"))), Handler)
    print(f"This is not a scanner: it only finds the EICAR test file. Port {server.server_port}", flush=True)
    server.serve_forever()

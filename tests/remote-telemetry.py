"""Use only inside an isolated, disposable Linux guest as root.

IMONITOR_ACCEPT_DISPOSABLE=1 python3 tests/remote-telemetry.py /qa/imonitor
"""
import contextlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time

if (os.getenv("IMONITOR_ACCEPT_DISPOSABLE") != "1" or os.geteuid()
        or set(os.listdir("/sys/class/net")) - {"lo", "dummy0"}):
    sys.exit("Requires a root shell in a disposable guest without external interfaces")
if not Path("/usr/bin/curl").is_file():
    sys.exit("Missing /usr/bin/curl")
os.umask(0o077)
binary = str(Path(sys.argv[1]).resolve())
address = "192.0.2.7"
host = "telemetry.test"
admin = "127.0.0.1:16455"
cookie = secrets.token_hex(24)
directory = Path("/etc/imonitor/agents")
if directory.exists() or directory.is_symlink() or directory.parent.is_symlink():
    sys.exit("The pairing directory must not already exist")
expected = {
    "fresh": "online", "stale": "stale", "broken": "invalid_response",
    "forbidden": "unauthorized", "wrongname": "unavailable", "redirect": "unavailable",
    "changed": "invalid_config", "public": "unverified", "symlink": "unverified",
}
ids = {k: secrets.token_hex(16) for k in expected}
tokens = {k: "im_" + secrets.token_hex(32) for k in expected}
seen = []


class Peer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        case = next((k for k, v in tokens.items() if
                     self.headers.get("Authorization") == "Bearer " + v), "invalid")
        if (self.path != "/api/v1/servers/local/resources"
                or self.headers.get("Host") != host + ":" + str(self.server.server_port)):
            case = "unexpected"
        seen.append(case)
        if case == "redirect":
            self.send_response(302)
            self.send_header("Location", "/must-not-follow")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(403 if case == "forbidden" else 200)
        self.send_header("Content-Type", "application/json")
        record = dict(observed_at_unix=int(time.time()) - (200 if case == "stale" else 0),
                      cpu_percent=101 if case == "broken" else 55.5, ram_percent=47,
                      disk_percent=19, rx_bps=1024, tx_bps=4096,
                      untrusted="PRIVATE_ECHO", authorization=self.headers.get("Authorization"))
        payload = json.dumps({"data": {"id": "local", "system": record}}).encode()
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def read(path, authorized=True, status=200):
    connection = http.client.HTTPConnection(admin, timeout=12)
    try:
        headers = {"Cookie": "im_admin_session=" + cookie} if authorized else {}
        connection.request("GET", "/api/v1/" + path, headers=headers)
        response = connection.getresponse()
        body = response.read()
        assert response.status == status, (path, response.status)
        assert b"PRIVATE_ECHO" not in body and all(t.encode() not in body for t in tokens.values())
        return json.loads(body).get("data")
    finally:
        connection.close()


with contextlib.ExitStack() as cleanup:
    base = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
    database = base / "node.db"
    args = ["--db", str(database), "--data-dir", str(base), "--listen", admin]
    subprocess.run([binary, "init", *args, "--username", "operator"],
                   check=True, stdout=subprocess.DEVNULL)
    key, cert = Path("/qa/telemetry.key"), Path("/qa/telemetry.crt")
    if not key.exists() or not cert.exists():
        key, cert = base / "key.pem", base / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=" + host,
                        "-addext", "subjectAltName=DNS:" + host,
                        "-keyout", str(key), "-out", str(cert)],
                       check=True, stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(cert), str(key))
    subprocess.run(["ip", "addr", "add", address + "/32", "dev", "lo"], check=True)
    cleanup.callback(subprocess.run, ["ip", "addr", "del", address + "/32", "dev", "lo"], check=True)
    peer = cleanup.enter_context(http.server.ThreadingHTTPServer((address, 0), Peer))
    peer.socket = tls.wrap_socket(peer.socket, server_side=True)
    threading.Thread(target=peer.serve_forever, daemon=True).start()
    cleanup.callback(peer.shutdown)
    if not directory.parent.exists():
        directory.parent.mkdir()
        cleanup.callback(directory.parent.rmdir)
    directory.mkdir()
    cleanup.callback(directory.rmdir)
    db = cleanup.enter_context(contextlib.closing(sqlite3.connect(database, timeout=15)))
    now = int(time.time())
    with db:
        db.execute("DELETE FROM checks")
        db.execute("INSERT INTO admin_sessions VALUES (?,1,?,?)", (cookie, now + 3600, now))
        for case, identity in ids.items():
            check = dict(id=case, target=address, port=16456, kind="tcp", interval_secs=600)
            row = db.execute("""INSERT INTO checks(check_id,label,kind,enabled,public_visible,
                check_json,created_at_unix,updated_at_unix) VALUES (?,?,'tcp',1,0,?,?,?)""",
                             (case, case, json.dumps(check), now, now))
            db.execute("""INSERT INTO api_servers(id,name,location,monitor_id,monitor_row,address,
                port,bound_at_unix) VALUES (?,?,'',?,?,?,16456,?)""",
                       (identity, case, case, row.lastrowid, address, now))
            settings = dict(address=address, monitor_id=case,
                            bound_at_unix=now - int(case == "changed"),
                            name="mismatch.test" if case == "wrongname" else host,
                            port=peer.server_port, token=tokens[case], private_ca=True)
            ca = directory / (identity + ".crt")
            ca.write_bytes(cert.read_bytes())
            cleanup.callback(ca.unlink)
            config = directory / (identity + ".json")
            if case == "symlink":
                config.symlink_to(directory / (ids["fresh"] + ".json"))
            else:
                config.write_text(json.dumps(settings))
            if case == "public":
                config.chmod(0o644)
            cleanup.callback(config.unlink)
    process = subprocess.Popen([binary, "serve", *args], stdout=subprocess.DEVNULL)
    try:
        for attempt in range(120):
            if process.poll() is not None:
                raise RuntimeError("Node startup failed")
            try:
                data = read("servers?limit=100")
            except OSError:
                time.sleep(.25)
                continue
            statuses = {s["name"]: s["agent_status"] for s in data["items"] if s["id"] != "local"}
            if statuses == expected:
                break
            time.sleep(.25)
        else:
            raise AssertionError(("Unexpected agent status", locals().get("statuses"), seen))
        assert set(seen) == {"fresh", "stale", "broken", "forbidden", "redirect"}, seen
        fresh = "servers/" + ids["fresh"]
        read(fresh + "/resources", authorized=False, status=401)
        sample = read(fresh + "/resources")["system"]
        assert sample["cpu_percent"] == 55.5 and sample["rx_bps"] == 1024
        assert read(fresh + "/agent")["observed_at_unix"] == sample["observed_at_unix"]
        assert read(fresh)["system"] == sample
        for case in ("stale", "broken", "forbidden", "wrongname", "redirect", "changed"):
            read("servers/" + ids[case] + "/resources", status=409)
        print("PASS HTTPS pin, host verification, bearer auth, fresh, stale, invalid data,"
              " redirects, file ownership controls and redaction", flush=True)
        with db:
            db.execute("""UPDATE checks SET check_json=replace(check_json,?,?)
                       WHERE check_id='fresh'""", (address, "192.0.2.8"))
        assert read(fresh + "/agent")["agent_status"] == "unverified"
        assert read(fresh)["system"] is None
        read(fresh + "/resources", status=409)
        print("PASS retargeting a registered monitor hides the cached sample immediately", flush=True)
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=18)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
    assert process.returncode == 0

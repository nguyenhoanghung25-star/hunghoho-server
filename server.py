import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from certnew import certnew_request

TOKEN = os.environ.get("CERTNEW_TOKEN", "")
ADMIN_PASSWORD = os.environ.get("HHH_ADMIN_PASSWORD", "")
DATABASE = Path(os.environ.get("HHH_DB", "hunghoho.sqlite3"))
PAGE = Path(__file__).with_name("admin.html").read_bytes()
LOCKS = [threading.Lock() for _ in range(64)]


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def database():
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def initialize():
    with closing(database()) as connection, connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("""CREATE TABLE IF NOT EXISTS codes (
            digest TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            package_id INTEGER NOT NULL,
            udid TEXT,
            order_id TEXT,
            status TEXT NOT NULL DEFAULT 'NEW',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )""")


def issue(package_id, quantity):
    if type(package_id) is not int or not 1 <= package_id <= 999999999:
        raise RequestError(400, "Nhập ID gói hợp lệ.")
    if type(quantity) is not int or not 1 <= quantity <= 50:
        raise RequestError(400, "Mỗi lượt tạo từ 1 đến 50 mã.")
    issued = []
    with closing(database()) as connection, connection:
        for _ in range(quantity):
            code = "HHH-" + base64.b32encode(secrets.token_bytes(12)).decode().rstrip("=")
            digest = hashlib.sha256(code.encode()).hexdigest()
            connection.execute("INSERT INTO codes(digest,label,package_id) VALUES(?,?,?)",
                               (digest, "HHH-…" + code[-6:], package_id))
            issued.append(code)
    return issued


def order_for(row, udid, digest):
    order_id = row["order_id"]
    if order_id:
        result = certnew_request("/orders/" + order_id, TOKEN)
    else:
        result = certnew_request("/orders", TOKEN, {"packageId": row["package_id"], "udid": udid}, digest)
    order = result["order"]
    received_id = str(uuid.UUID(order["id"]))
    status = order["status"]
    if ((order_id and order_id != received_id)
            or order["device"]["udid"].replace("-", "").upper() != udid.replace("-", "")
            or order["package"]["id"] != row["package_id"]
            or status not in ("PENDING", "PROCESSING", "COMPLETED", "FAILED")):
        raise RuntimeError("Dữ liệu đơn CertNew không khớp. Liên hệ quản trị.")
    return received_id, status


def activate(code, udid):
    if not isinstance(code, str) or not isinstance(udid, str):
        raise RequestError(400, "Thiếu mã hoặc UDID.")
    code, udid = code.strip().upper(), udid.strip().upper()
    if not re.fullmatch(r"HHH-[A-Z2-7]{20}", code):
        raise RequestError(403, "Mã kích hoạt không hợp lệ.")
    if not re.fullmatch(r"(?:[A-F0-9]{8}-[A-F0-9]{16}|[A-F0-9]{40})", udid):
        raise RequestError(400, "UDID iPhone không hợp lệ.")
    digest = hashlib.sha256(code.encode()).hexdigest()
    lock = LOCKS[int(digest[:2], 16) % len(LOCKS)]
    with lock:
        with closing(database()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM codes WHERE digest=?", (digest,)).fetchone()
            if row is None:
                raise RequestError(403, "Mã kích hoạt không hợp lệ.")
            if row["udid"] and row["udid"] != udid:
                raise RequestError(409, "Mã đã gắn với iPhone khác.")
            if not row["udid"]:
                connection.execute("UPDATE codes SET udid=?,status='REQUESTING' WHERE digest=?", (udid, digest))
        order_id, status = order_for(row, udid, digest)
        with closing(database()) as connection, connection:
            connection.execute("UPDATE codes SET order_id=?,status=? WHERE digest=?", (order_id, status, digest))

    if status == "FAILED":
        raise RequestError(409, "CertNew cấp thất bại. Liên hệ quản trị để tra đơn.")
    if status != "COMPLETED":
        return {"status": "pending", "order_id": order_id}
    result = certnew_request("/orders/" + order_id + "/certificate", TOKEN)
    if result["state"] != "valid":
        raise RequestError(409, "Chứng chỉ CertNew đã mất hiệu lực.")
    return {"status": "ready", "order_id": order_id, **{key: result[key] for key in ("p12", "mobileprovision", "password")}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        # Requests may contain activation codes in their body. Avoid request logging.
        pass

    def respond(self, status, data, content_type="application/json; charset=utf-8"):
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Hunghoho"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authenticate(self):
        expected = b"Basic " + base64.b64encode(("admin:" + ADMIN_PASSWORD).encode())
        received = self.headers.get("Authorization", "").encode()
        if not secrets.compare_digest(received, expected):
            raise RequestError(401, "Đăng nhập bằng tài khoản admin.")

    def read_json(self):
        # Requiring JSON prevents cross-origin HTML forms from issuing codes.
        if self.headers.get_content_type() != "application/json":
            raise RequestError(415, "Yêu cầu JSON.")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 2048:
            raise RequestError(400, "Kích thước yêu cầu không hợp lệ.")
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise RequestError(400, "Dữ liệu yêu cầu không hợp lệ.")
        return data

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def handle_request(self, method):
        path = self.path.partition("?")[0]
        try:
            if method == "GET" and path == "/health":
                self.respond(200, {"status": "ok"})
                return
            if path in ("/", "/admin", "/admin/codes"):
                self.authenticate()
                if method == "GET" and path != "/admin/codes":
                    self.respond(200, PAGE, "text/html; charset=utf-8")
                    return
                if path == "/admin/codes":
                    if method == "POST":
                        body = self.read_json()
                        self.respond(201, {"issued": issue(body.get("packageId"), body.get("quantity"))})
                    else:
                        with closing(database()) as connection:
                            rows = connection.execute("SELECT label,package_id,udid,order_id,status "
                                                      "FROM codes ORDER BY rowid DESC LIMIT 200")
                            self.respond(200, {"codes": [dict(row) for row in rows]})
                    return
            if method == "POST" and path == "/api/activate":
                body = self.read_json()
                self.respond(200, activate(body.get("code"), body.get("udid")))
                return
            raise RequestError(404, "Không tìm thấy.")
        except RequestError as exc:
            self.respond(exc.status, {"error": str(exc)})
        except RuntimeError as exc:
            self.respond(502, {"error": str(exc)})
        except (ValueError, KeyError, AttributeError, TypeError):
            self.respond(400, {"error": "Yêu cầu hoặc phản hồi CertNew không hợp lệ."})
        except sqlite3.Error:
            self.respond(503, {"error": "Không truy cập được dữ liệu cấp mã. Thử lại cùng mã."})


if __name__ == "__main__":
    if not TOKEN or len(ADMIN_PASSWORD) < 16:
        raise SystemExit("Cần CERTNEW_TOKEN và HHH_ADMIN_PASSWORD dài ít nhất 16 ký tự.")
    initialize()
    host = os.environ.get("HHH_BIND", "127.0.0.1")
    port = int(os.environ.get("PORT", "8787"))
    with ThreadingHTTPServer((host, port), Handler) as server:
        print(f"Hunghoho listening on {host}:{port}", flush=True)
        server.serve_forever()

#!/usr/bin/env python3
"""
OKU GENESIS v155 â€” ULTRA FORTRESS AUTH, FREE VIP ACCESS CODES & 0%-FEE UPI SERVER
Founder: LAKSHAY AGARWAL
Zero external pip packages (100% Python 3 Stdlib) â€¢ Windows pythonw-safe!

Security & Monetization Features:
  1. PBKDF2-HMAC-SHA256 (260,000 rounds) salted password hashing
  2. HMAC-SHA256 signed session tokens + signed tamper-proof license tokens
  3. Hardware-ID (HWID) device binding + instant server-side Kick/Ban revocation
  4. Brute-force protection (5 wrong passwords -> 5-min lockout) + 40 req/min rate limiter
  5. Founder Free VIP Access Codes (OKU-VIP-XXXX-XXXX) -> Instant Direct Login with Rs. 0 payment!
  6. 0%-Fee Direct UPI Payment UTR Verification & 1-Click Founder Approval
  7. SQLite WAL-mode Users, Access Codes, UPI Payments & Security Audit Log
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import urllib.request
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", os.environ.get("OKU_AUTH_PORT", "8787")))
DATA_DIR = Path(os.environ.get("OKU_DATA_DIR", ".")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "oku_fortress_v155.db"
SECRET_FILE = DATA_DIR / ".oku_fortress_secrets.json"
ADMIN_KEY = os.environ.get("OKU_ADMIN_KEY", "LAKSHAY-ADMIN-2026")
FOUNDER_UPI_ID = os.environ.get("OKU_UPI_ID", "yourupi@oksbi")
DEFAULT_PLAN_PRICE_INR = int(os.environ.get("OKU_PRICE_INR", "400"))
RAZORPAY_CFG_FILE = DATA_DIR / ".oku_razorpay_config.json"

def load_razorpay_cfg() -> dict:
    cfg = {
        "key_id": os.environ.get("RAZORPAY_KEY_ID", "").strip(),
        "key_secret": os.environ.get("RAZORPAY_KEY_SECRET", "").strip(),
        "upi_id": os.environ.get("OKU_UPI_ID", FOUNDER_UPI_ID).strip(),
        "price_inr": DEFAULT_PLAN_PRICE_INR,
    }
    if RAZORPAY_CFG_FILE.exists():
        try:
            d = json.loads(RAZORPAY_CFG_FILE.read_text(encoding="utf-8"))
            for k in ("key_id", "key_secret", "upi_id"):
                if d.get(k):
                    cfg[k] = str(d[k]).strip()
            if d.get("price_inr"):
                cfg["price_inr"] = int(d["price_inr"])
        except Exception:
            pass
    return cfg

def verify_razorpay_signature(order_id: str, payment_id: str, signature: str, secret: str) -> bool:
    if not (order_id and payment_id and signature and secret):
        return False
    msg = f"{order_id}|{payment_id}".encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip())

RAZORPAY_PAYMENT_URL = os.environ.get("OKU_RAZORPAY_URL", "https://rzp.io/l/oku-genesis-400")
CASHFREE_PAYMENT_URL = os.environ.get("OKU_CASHFREE_URL", "https://payments.cashfree.com/forms/oku-genesis-400")
MAX_BODY_BYTES = 65536
TOKEN_TTL_SECONDS = 86400 * 7

_DB_LOCK = threading.RLock()
_RATE_BUCKETS: dict[str, deque] = defaultdict(deque)
_FAIL_LOCKOUT: dict[str, list] = {}


def _load_or_create_secret() -> str:
    env_s = os.environ.get("OKU_SERVER_SECRET", "").strip()
    if len(env_s) >= 32:
        return env_s
    if SECRET_FILE.exists():
        try:
            d = json.loads(SECRET_FILE.read_text(encoding="utf-8"))
            if d.get("server_secret") and len(d["server_secret"]) >= 32:
                return d["server_secret"]
        except Exception:
            pass
    sec = secrets.token_hex(32)
    try:
        SECRET_FILE.write_text(json.dumps({"server_secret": sec}, indent=2), encoding="utf-8")
    except Exception:
        pass
    return sec


SERVER_SECRET = _load_or_create_secret()


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with _DB_LOCK:
        conn = _db()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                pw_salt TEXT NOT NULL,
                pw_hash TEXT NOT NULL,
                hwid TEXT DEFAULT '',
                licensed INTEGER DEFAULT 0,
                license_type TEXT DEFAULT 'unpaid',
                access_code_used TEXT DEFAULT '',
                banned INTEGER DEFAULT 0,
                ban_reason TEXT DEFAULT '',
                ban_until REAL DEFAULT 0,
                token_version INTEGER DEFAULT 1,
                created_at REAL NOT NULL,
                last_login REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS access_codes (
                code TEXT PRIMARY KEY,
                plan TEXT DEFAULT 'VIP-FREE',
                max_uses INTEGER DEFAULT 1,
                used_count INTEGER DEFAULT 0,
                expires_at REAL DEFAULT 0,
                active INTEGER DEFAULT 1,
                note TEXT DEFAULT '',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS payment_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                name TEXT DEFAULT '',
                amount_inr INTEGER DEFAULT 400,
                utr TEXT UNIQUE NOT NULL,
                status TEXT DEFAULT 'pending',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS security_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                ip TEXT NOT NULL,
                email TEXT DEFAULT '',
                event TEXT NOT NULL,
                detail TEXT DEFAULT ''
            );
        """)
        conn.commit()
        conn.close()


def audit(ip: str, email: str, event: str, detail: str = "") -> None:
    try:
        with _DB_LOCK:
            conn = _db()
            conn.execute(
                "INSERT INTO security_audit (ts, ip, email, event, detail) VALUES (?, ?, ?, ?, ?)",
                (time.time(), ip, email[:120], event[:60], detail[:300]),
            )
            conn.commit()
            conn.close()
    except Exception:
        pass


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 260_000, dklen=32)
    return salt.hex(), dk.hex()


def sign_token(email: str, token_version: int, hwid: str = "", licensed: bool = False) -> str:
    payload = {
        "sub": email,
        "tv": token_version,
        "hw": hashlib.sha256(hwid.encode()).hexdigest()[:16] if hwid else "",
        "lic": 1 if licensed else 0,
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
        "jti": secrets.token_hex(8),
    }
    p_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(SERVER_SECRET.encode(), p_b64.encode(), hashlib.sha256).hexdigest()
    return f"{p_b64}.{sig}"


def verify_token(token: str, hwid: str = "") -> tuple[bool, dict | str]:
    try:
        p_b64, sig = token.strip().split(".", 1)
        expected = hmac.new(SERVER_SECRET.encode(), p_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False, "Invalid token signature"
        pad = "=" * (-len(p_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(p_b64 + pad).decode("utf-8"))
        if payload.get("exp", 0) < time.time():
            return False, "Session expired"
        if hwid and payload.get("hw"):
            if hashlib.sha256(hwid.encode()).hexdigest()[:16] != payload["hw"]:
                return False, "Device HWID mismatch"
        with _DB_LOCK:
            conn = _db()
            row = conn.execute("SELECT banned, ban_until, token_version, licensed FROM users WHERE email=?", (payload["sub"],)).fetchone()
            conn.close()
        if not row:
            return False, "User not found"
        if row["banned"] and (row["ban_until"] == 0 or row["ban_until"] > time.time()):
            return False, "Account banned by Founder LAKSHAY AGARWAL"
        if row["token_version"] != payload.get("tv"):
            return False, "Session revoked"
        return True, {"email": payload["sub"], "licensed": bool(row["licensed"]), "exp": payload["exp"]}
    except Exception:
        return False, "Malformed token"


def check_rate_limit(ip: str, limit: int = 40, window_sec: int = 60) -> bool:
    now = time.time()
    q = _RATE_BUCKETS[ip]
    while q and now - q[0] > window_sec:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


def is_locked_out(key: str) -> int:
    rec = _FAIL_LOCKOUT.get(key)
    if not rec:
        return 0
    if rec[1] > time.time():
        return int(rec[1] - time.time())
    if rec[1] != 0 and rec[1] <= time.time():
        _FAIL_LOCKOUT.pop(key, None)
    return 0


def record_fail(key: str) -> int:
    rec = _FAIL_LOCKOUT.get(key, [0, 0])
    rec[0] += 1
    if rec[0] >= 5:
        rec[1] = time.time() + 300
    _FAIL_LOCKOUT[key] = rec
    return rec[0]


def clear_fail(key: str) -> None:
    _FAIL_LOCKOUT.pop(key, None)


def generate_vip_code(prefix: str = "OKU-VIP") -> str:
    p1 = secrets.token_hex(2).upper()
    p2 = secrets.token_hex(2).upper()
    return f"{prefix}-{p1}-{p2}"


class FortressV155Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _client_ip(self) -> str:
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def _send_json(self, code: int, obj: dict):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Key, X-HWID")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        cl = int(self.headers.get("Content-Length") or 0)
        if cl > MAX_BODY_BYTES:
            self._send_json(413, {"ok": False, "error": "Payload too large"})
            return None
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "error": "Invalid JSON"})
            return None

    def _is_admin(self) -> bool:
        k = (self.headers.get("X-Admin-Key") or "").strip()
        return bool(k) and hmac.compare_digest(k, ADMIN_KEY)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Admin-Key, X-HWID")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        ip = self._client_ip()
        if not check_rate_limit(ip):
            return self._send_json(429, {"ok": False, "error": "Too many requests."})
        path = urlparse(self.path).path

        if path in ("/", "/health"):
            return self._send_json(200, {
                "ok": True,
                "service": "OKU-Fortress-v155",
                "founder": "LAKSHAY AGARWAL",
                "upi_id": FOUNDER_UPI_ID,
                "price_inr": DEFAULT_PLAN_PRICE_INR,
            })

        if path == "/api/payment/config":
            rc = load_razorpay_cfg()
            amt = rc["price_inr"]
            upi = rc["upi_id"]
            return self._send_json(200, {
                "ok": True,
                "upi_id": upi,
                "payee_name": "LAKSHAY AGARWAL (OKU AI)",
                "amount_inr": amt,
                "upi_uri": f"upi://pay?pa={upi}&pn=OKU%20AI&am={amt}&cu=INR&tn=OKU%20Genesis%20Pro%20{amt}",
                "razorpay_enabled": bool(rc["key_id"] and rc["key_secret"]),
                "razorpay_key_id": rc["key_id"],
                "razorpay_url": RAZORPAY_PAYMENT_URL,
                "cashfree_url": CASHFREE_PAYMENT_URL,
            })

        if path == "/api/verify":
            auth = (self.headers.get("Authorization") or "").replace("Bearer ", "").strip()
            hwid = (self.headers.get("X-HWID") or "").strip()
            ok, res = verify_token(auth, hwid)
            if not ok:
                return self._send_json(401, {"ok": False, "error": res})
            return self._send_json(200, {"ok": True, **res})

        if path == "/api/admin/codes":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Forbidden"})
            with _DB_LOCK:
                conn = _db()
                rows = [dict(r) for r in conn.execute("SELECT * FROM access_codes ORDER BY created_at DESC LIMIT 100").fetchall()]
                conn.close()
            return self._send_json(200, {"ok": True, "codes": rows})

        if path == "/api/admin/payments":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Forbidden"})
            with _DB_LOCK:
                conn = _db()
                rows = [dict(r) for r in conn.execute("SELECT * FROM payment_requests ORDER BY id DESC LIMIT 100").fetchall()]
                conn.close()
            return self._send_json(200, {"ok": True, "payments": rows})

        if path == "/api/admin/audit":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Forbidden"})
            with _DB_LOCK:
                conn = _db()
                rows = [dict(r) for r in conn.execute("SELECT * FROM security_audit ORDER BY id DESC LIMIT 100").fetchall()]
                conn.close()
            return self._send_json(200, {"ok": True, "logs": rows})

        return self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self):
        ip = self._client_ip()
        if not check_rate_limit(ip):
            return self._send_json(429, {"ok": False, "error": "Too many requests."})
        path = urlparse(self.path).path
        data = self._read_json()
        if data is None:
            return

        # 1. STANDARD LOGIN (Checks password + optional Free VIP Access Code!)
        if path in ("/api/login", "/api/redeem-code"):
            name = (data.get("name") or "User").strip()[:40]
            email = (data.get("email") or "").strip().lower()
            password = str(data.get("password") or "")
            hwid = str(data.get("hwid") or self.headers.get("X-HWID") or "").strip()[:80]
            access_code = str(data.get("access_code") or data.get("code") or "").strip().upper()

            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                return self._send_json(400, {"ok": False, "message": "Valid email daalo!"})
            if len(password) < 6:
                return self._send_json(400, {"ok": False, "message": "Password kam se kam 6 characters ka hona chahiye!"})

            lock_key = f"{ip}:{email}"
            rem = is_locked_out(lock_key)
            if rem > 0:
                audit(ip, email, "login_locked", f"{rem}s left")
                return self._send_json(429, {"ok": False, "message": f"Too many wrong attempts! Locked for {rem}s."})

            with _DB_LOCK:
                conn = _db()
                now = time.time()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if row:
                    if row["banned"] and (row["ban_until"] == 0 or row["ban_until"] > now):
                        conn.close()
                        audit(ip, email, "login_banned", row["ban_reason"])
                        return self._send_json(403, {"ok": False, "message": f"Blocked by Founder LAKSHAY AGARWAL: {row['ban_reason']}"})
                    _, calc = hash_password(password, row["pw_salt"])
                    if not hmac.compare_digest(calc, row["pw_hash"]):
                        conn.close()
                        fails = record_fail(lock_key)
                        audit(ip, email, "login_wrong_pw", f"{fails}/5")
                        return self._send_json(401, {"ok": False, "message": f"Wrong password! ({fails}/5)"})
                    clear_fail(lock_key)
                    licensed = bool(row["licensed"])
                    tv = row["token_version"]
                else:
                    salt_h, pw_h = hash_password(password)
                    conn.execute(
                        "INSERT INTO users (name, email, pw_salt, pw_hash, hwid, licensed, created_at, last_login) VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
                        (name, email, salt_h, pw_h, hwid, now, now),
                    )
                    licensed = False
                    tv = 1

                # If user provided a Free VIP Access Code -> verify & unlock instantly!
                if access_code:
                    crow = conn.execute("SELECT * FROM access_codes WHERE code=?", (access_code,)).fetchone()
                    if not crow or not crow["active"]:
                        conn.commit(); conn.close()
                        audit(ip, email, "invalid_code", access_code)
                        return self._send_json(403, {"ok": False, "message": "Invalid or revoked Access Code!"})
                    if crow["expires_at"] and crow["expires_at"] < now:
                        conn.commit(); conn.close()
                        return self._send_json(403, {"ok": False, "message": "Access Code expired!"})
                    if crow["max_uses"] > 0 and crow["used_count"] >= crow["max_uses"]:
                        conn.commit(); conn.close()
                        return self._send_json(403, {"ok": False, "message": "Access Code already used (limit reached)!"})
                    conn.execute("UPDATE access_codes SET used_count = used_count + 1 WHERE code=?", (access_code,))
                    conn.execute(
                        "UPDATE users SET licensed=1, license_type=?, access_code_used=?, hwid=?, last_login=? WHERE email=?",
                        (crow["plan"], access_code, hwid, now, email),
                    )
                    licensed = True
                else:
                    conn.execute("UPDATE users SET last_login=?, hwid=COALESCE(NULLIF(hwid,''), ?) WHERE email=?", (now, hwid, email))

                conn.commit()
                conn.close()
            if access_code and licensed:
                audit(ip, email, "vip_code_redeemed", access_code)

            if not licensed:
                return self._send_json(402, {
                    "ok": False,
                    "payment_required": True,
                    "message": "Activation required! Pay via 0%-Fee UPI OR enter a Founder Free VIP Access Code.",
                    "upi_id": FOUNDER_UPI_ID,
                    "amount_inr": DEFAULT_PLAN_PRICE_INR,
                })

            tok = sign_token(email, tv, hwid=hwid, licensed=True)
            audit(ip, email, "login_licensed_ok", "direct login granted")
            return self._send_json(200, {"ok": True, "licensed": True, "email": email, "name": name, "token": tok})

        # 2. USER SUBMITS 0%-FEE UPI UTR TRANSACTION ID
        if path == "/api/payment/submit-utr":
            email = (data.get("email") or "").strip().lower()
            name = (data.get("name") or "User").strip()[:40]
            utr = re.sub(r"\s+", "", str(data.get("utr") or ""))
            amount = int(data.get("amount_inr") or DEFAULT_PLAN_PRICE_INR)
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                return self._send_json(400, {"ok": False, "message": "Valid email required."})
            if len(utr) < 10 or len(utr) > 24:
                return self._send_json(400, {"ok": False, "message": "Sahi 12-digit UPI UTR / Reference number daalo!"})
            try:
                with _DB_LOCK:
                    conn = _db()
                    conn.execute(
                        "INSERT INTO payment_requests (email, name, amount_inr, utr, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)",
                        (email, name, amount, utr, time.time()),
                    )
                    conn.commit(); conn.close()
                audit(ip, email, "upi_utr_submitted", f"UTR={utr} INR={amount}")
                return self._send_json(200, {"ok": True, "message": "UTR submitted! Founder LAKSHAY AGARWAL approve karte hi tera account unlock ho jayega."})
            except sqlite3.IntegrityError:
                return self._send_json(409, {"ok": False, "message": "Ye UTR number pehle se submit ho chuka hai."})

        # 3. FOUNDER ADMIN: CREATE FREE VIP ACCESS CODE
        if path == "/api/admin/codes/create":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Invalid admin key"})
            custom_code = str(data.get("code") or "").strip().upper()
            code = custom_code if len(custom_code) >= 6 else generate_vip_code()
            max_uses = int(data.get("max_uses", 1))
            days_valid = int(data.get("days_valid", 0))
            plan = str(data.get("plan") or "VIP-FREE")[:32]
            note = str(data.get("note") or "Founder VIP Pass")[:120]
            exp = (time.time() + days_valid * 86400) if days_valid > 0 else 0
            try:
                with _DB_LOCK:
                    conn = _db()
                    conn.execute(
                        "INSERT INTO access_codes (code, plan, max_uses, used_count, expires_at, active, note, created_at) VALUES (?, ?, ?, 0, ?, 1, ?, ?)",
                        (code, plan, max_uses, exp, note, time.time()),
                    )
                    conn.commit(); conn.close()
                audit(ip, "FOUNDER", "code_created", f"{code} max_uses={max_uses}")
                return self._send_json(200, {"ok": True, "code": code, "max_uses": max_uses, "plan": plan})
            except sqlite3.IntegrityError:
                return self._send_json(409, {"ok": False, "error": "Code already exists"})

        # 4. FOUNDER ADMIN: REVOKE ACCESS CODE
        if path == "/api/admin/codes/revoke":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Invalid admin key"})
            code = str(data.get("code") or "").strip().upper()
            with _DB_LOCK:
                conn = _db()
                conn.execute("UPDATE access_codes SET active=0 WHERE code=?", (code,))
                conn.commit(); conn.close()
            audit(ip, "FOUNDER", "code_revoked", code)
            return self._send_json(200, {"ok": True, "revoked": code})

        # 5. FOUNDER ADMIN: APPROVE UPI PAYMENT -> AUTO-UNLOCK USER!
        if path == "/api/admin/payments/approve":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Invalid admin key"})
            utr = str(data.get("utr") or "").strip()
            with _DB_LOCK:
                conn = _db()
                pr = conn.execute("SELECT * FROM payment_requests WHERE utr=?", (utr,)).fetchone()
                if not pr:
                    conn.close()
                    return self._send_json(404, {"ok": False, "error": "UTR not found"})
                conn.execute("UPDATE payment_requests SET status='approved' WHERE utr=?", (utr,))
                conn.execute("UPDATE users SET licensed=1, license_type='UPI-PAID' WHERE email=?", (pr["email"],))
                conn.commit(); conn.close()
            audit(ip, pr["email"], "upi_approved", f"UTR={utr}")
            return self._send_json(200, {"ok": True, "email": pr["email"], "utr": utr, "status": "approved"})

        # 6. FOUNDER ADMIN: KICK / BAN USER
        if path == "/api/admin/kick":
            if not self._is_admin():
                return self._send_json(403, {"ok": False, "error": "Invalid admin key"})
            email = (data.get("email") or "").strip().lower()
            ban = 1 if data.get("ban", False) else 0
            reason = str(data.get("reason") or "Removed by Founder")[:120]
            with _DB_LOCK:
                conn = _db()
                conn.execute(
                    "UPDATE users SET token_version = token_version + 1, banned=?, ban_reason=? WHERE email=?",
                    (ban, reason, email),
                )
                conn.commit(); conn.close()
            audit(ip, email, "admin_kick_ban", f"ban={ban}")
            return self._send_json(200, {"ok": True, "email": email, "banned": bool(ban)})

        # 7. RAZORPAY CREATE ORDER (Official API, Rs. 400 = 40000 paise)
        if path == "/api/razorpay/create-order":
            rc = load_razorpay_cfg()
            if not (rc["key_id"] and rc["key_secret"]):
                return self._send_json(400, {"ok": False, "message": "Razorpay keys not configured yet. Run SET_RAZORPAY_KEYS.bat first!"})
            email = (data.get("email") or "").strip().lower()
            amt_paise = int(rc["price_inr"]) * 100
            payload = json.dumps({
                "amount": amt_paise,
                "currency": "INR",
                "receipt": f"oku_{int(time.time())}",
                "notes": {"email": email, "product": "OKU Genesis Pro"},
            }).encode("utf-8")
            auth_b64 = base64.b64encode(f"{rc['key_id']}:{rc['key_secret']}".encode()).decode("ascii")
            req = urllib.request.Request(
                "https://api.razorpay.com/v1/orders",
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": f"Basic {auth_b64}"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=12) as resp:
                    order = json.loads(resp.read().decode("utf-8"))
                return self._send_json(200, {
                    "ok": True,
                    "order_id": order.get("id"),
                    "amount": order.get("amount", amt_paise),
                    "currency": "INR",
                    "key_id": rc["key_id"],
                })
            except Exception as e:
                return self._send_json(502, {"ok": False, "message": f"Razorpay order error: {e}"})

        # 8. RAZORPAY SIGNATURE VERIFICATION -> AUTOMATIC INSTANT UNLOCK!
        if path == "/api/razorpay/verify":
            rc = load_razorpay_cfg()
            email = (data.get("email") or "").strip().lower()
            name = (data.get("name") or "User").strip()[:40]
            password = str(data.get("password") or "")
            hwid = str(data.get("hwid") or self.headers.get("X-HWID") or "").strip()[:80]
            order_id = str(data.get("razorpay_order_id") or "").strip()
            payment_id = str(data.get("razorpay_payment_id") or "").strip()
            signature = str(data.get("razorpay_signature") or "").strip()

            if not verify_razorpay_signature(order_id, payment_id, signature, rc["key_secret"]):
                audit(ip, email, "razorpay_bad_sig", f"order={order_id} pay={payment_id}")
                return self._send_json(403, {"ok": False, "message": "Invalid Razorpay payment signature! Tampering blocked."})

            with _DB_LOCK:
                conn = _db()
                now = time.time()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if row:
                    conn.execute(
                        "UPDATE users SET licensed=1, license_type='RAZORPAY-PAID', hwid=COALESCE(NULLIF(hwid,''), ?), last_login=? WHERE email=?",
                        (hwid, now, email),
                    )
                    tv = row["token_version"]
                else:
                    salt_h, pw_h = hash_password(password if len(password) >= 6 else secrets.token_hex(8))
                    conn.execute(
                        "INSERT INTO users (name, email, pw_salt, pw_hash, hwid, licensed, license_type, created_at, last_login) VALUES (?, ?, ?, ?, ?, 1, 'RAZORPAY-PAID', ?, ?)",
                        (name, email, salt_h, pw_h, hwid, now, now),
                    )
                    tv = 1
                try:
                    conn.execute(
                        "INSERT INTO payment_requests (email, name, amount_inr, utr, status, created_at) VALUES (?, ?, ?, ?, 'approved', ?)",
                        (email, name, rc["price_inr"], payment_id, now),
                    )
                except sqlite3.IntegrityError:
                    pass
                conn.commit()
                conn.close()

            tok = sign_token(email, tv, hwid=hwid, licensed=True)
            audit(ip, email, "razorpay_verified_unlock", f"pay={payment_id}")
            return self._send_json(200, {"ok": True, "licensed": True, "email": email, "token": tok, "message": "Payment verified! OKU Genesis Pro unlocked!"})

        return self._send_json(404, {"ok": False, "error": "Not found"})


def main():
    init_db()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), FortressV155Handler)
    srv.daemon_threads = True
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

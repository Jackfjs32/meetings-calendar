#!/usr/bin/env python3
"""
Календарь совещаний руководителя.
Сервер без внешних зависимостей (только стандартная библиотека Python 3.9+).

Запуск:
    python server.py init                 # создать первого пользователя (руководителя)
    python server.py                      # запустить на http://0.0.0.0:8080
    python server.py --port 8443 --cert cert.pem --key key.pem   # с HTTPS

Роли:
    owner  - руководитель: видит всё, может править, управляет пользователями, видит журнал
    editor - сотрудник (помощник): добавляет / изменяет / удаляет совещания
    viewer - только просмотр
"""
import argparse
import getpass
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import ssl
import sys
import threading
import time
from datetime import date, datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.environ.get("CAL_DB", os.path.join(BASE_DIR, "data", "calendar.db"))

SESSION_IDLE_SEC = 12 * 3600          # сессия истекает после 12 ч бездействия
SESSION_ABSOLUTE_SEC = 30 * 24 * 3600 # и в любом случае через 30 дней
MAX_BODY = 64 * 1024                  # максимальный размер запроса
LOGIN_MAX_FAILS = 5                   # попыток входа
LOGIN_WINDOW_SEC = 15 * 60            # за 15 минут -> блокировка
MIN_PASSWORD_LEN = 10
ROLES = ("owner", "editor", "viewer")
STATUSES = ("planned", "moved", "cancelled", "done")
PRIORITIES = ("normal", "high", "low")
COLORS = ("blue", "green", "red", "orange", "yellow", "purple", "teal", "pink", "gray")

SECURE_COOKIES = False  # включается при HTTPS или флаге --secure-cookies


# ---------------------------------------------------------------- база данных
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('owner','editor','viewer')),
    pw_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    must_change_pw INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE TABLE IF NOT EXISTS meetings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    day TEXT NOT NULL,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    title TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    participants TEXT NOT NULL DEFAULT '',
    agenda TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned',
    priority TEXT NOT NULL DEFAULT 'normal',
    version INTEGER NOT NULL DEFAULT 1,
    created_by INTEGER REFERENCES users(id),
    updated_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_meetings_day ON meetings(day, start_time);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    user_id INTEGER,
    username TEXT,
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    ip TEXT
);
CREATE TABLE IF NOT EXISTS push_subs (
    endpoint TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    day TEXT,
    is_read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, id);
CREATE TABLE IF NOT EXISTS reminders_sent (
    user_id INTEGER NOT NULL,
    meeting_id INTEGER NOT NULL,
    slot TEXT NOT NULL,
    PRIMARY KEY (user_id, meeting_id, slot)
);
"""


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with db() as conn:
        conn.executescript(SCHEMA)
        # обновление старых баз: добавляем цвет совещания
        cols = {r[1] for r in conn.execute("PRAGMA table_info(meetings)")}
        if "color" not in cols:
            conn.execute("ALTER TABLE meetings ADD COLUMN color TEXT NOT NULL DEFAULT 'blue'")
        # настройки уведомлений пользователя
        ucols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        if "notify_before" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN notify_before INTEGER NOT NULL DEFAULT 15")
        if "notify_changes" not in ucols:
            conn.execute("ALTER TABLE users ADD COLUMN notify_changes INTEGER NOT NULL DEFAULT 1")


# ---------------------------------------------------------------- уведомления
import queue
import webpush

VAPID = None                     # ключ подписи push, создаётся при запуске (data/vapid.json)
VAPID_SUBJECT = "mailto:calendar@example.com"
PUSH_QUEUE = queue.Queue()
WD = ["пн", "вт", "ср", "чт", "пт", "сб", "вс"]
MON = ["янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек"]
NOTIFY_BEFORE_CHOICES = (0, 5, 10, 15, 30, 60)


def human_day(day):
    d = date.fromisoformat(day)
    if d == date.today():
        return "сегодня"
    if d == date.today() + timedelta(days=1):
        return "завтра"
    return f"{WD[d.weekday()]}, {d.day} {MON[d.month - 1]}"


def notify(conn, user_ids, kind, title, body, day, pending):
    """Записывает уведомление каждому получателю; push отправляется после фиксации транзакции."""
    for uid in user_ids:
        conn.execute("INSERT INTO notifications (user_id, at, kind, title, body, day) VALUES (?,?,?,?,?,?)",
                     (uid, now_iso(), kind, title[:200], body[:500], day))
        pending.add(uid)


def change_recipients(conn, actor_id):
    return [r[0] for r in conn.execute(
        "SELECT id FROM users WHERE active = 1 AND notify_changes = 1 AND id != ?", (actor_id,))]


def push_worker():
    while True:
        uid = PUSH_QUEUE.get()
        try:
            conn = db()
            try:
                subs = [r[0] for r in conn.execute("SELECT endpoint FROM push_subs WHERE user_id = ?", (uid,))]
                for ep in subs:
                    status = webpush.send(VAPID, ep, VAPID_SUBJECT)
                    if status in (404, 410):  # подписка отозвана браузером
                        with conn:
                            conn.execute("DELETE FROM push_subs WHERE endpoint = ?", (ep,))
                    elif status not in (200, 201, 202):
                        sys.stderr.write(f"push: ответ {status} от {ep[:40]}…\n")
            finally:
                conn.close()
        except Exception as e:
            sys.stderr.write(f"push error: {e!r}\n")


def enqueue_push(user_ids):
    for uid in set(user_ids):
        PUSH_QUEUE.put(uid)


def reminder_worker():
    """Раз в 30 секунд проверяет, не пора ли напомнить о совещании."""
    while True:
        try:
            pending = set()
            now = datetime.now()
            today = now.date().isoformat()
            now_min = now.hour * 60 + now.minute
            conn = db()
            try:
                with conn:
                    users = conn.execute("SELECT id, notify_before FROM users WHERE active = 1 AND notify_before > 0").fetchall()
                    if users:
                        meetings = conn.execute(
                            "SELECT * FROM meetings WHERE day = ? AND status IN ('planned','moved')", (today,)).fetchall()
                        for u in users:
                            for m in meetings:
                                h_, mi = map(int, m["start_time"].split(":"))
                                left = h_ * 60 + mi - now_min
                                if 0 <= left <= u["notify_before"]:
                                    slot = f"{m['day']} {m['start_time']}"
                                    cur = conn.execute("INSERT OR IGNORE INTO reminders_sent (user_id, meeting_id, slot) "
                                                       "VALUES (?,?,?)", (u["id"], m["id"], slot))
                                    if cur.rowcount:
                                        when = "сейчас" if left == 0 else f"через {left} мин"
                                        body = f"{m['start_time']}–{m['end_time']}" + (f" · {m['location']}" if m["location"] else "")
                                        notify(conn, [u["id"]], "reminder", f"⏰ {when}: {m['title']}", body, m["day"], pending)
                    # уборка: уведомления старше 30 дней
                    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
                    conn.execute("DELETE FROM notifications WHERE at < ?", (cutoff,))
                    conn.execute("DELETE FROM reminders_sent WHERE slot < ?", ((now.date() - timedelta(days=2)).isoformat(),))
            finally:
                conn.close()
            enqueue_push(pending)
        except Exception as e:
            sys.stderr.write(f"reminder error: {e!r}\n")
        time.sleep(30)


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- пароли
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 2 ** 15, 8, 1
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                              maxmem=64 * 1024 * 1024, dklen=len(bytes.fromhex(dk)))
        return hmac.compare_digest(calc, bytes.fromhex(dk))
    except Exception:
        return False


# Хэш-«пустышка», чтобы время ответа не выдавало существование логина
_DUMMY_HASH = None


def dummy_hash():
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_hex(16))
    return _DUMMY_HASH


def password_problem(pw: str):
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD_LEN:
        return f"Пароль должен быть не короче {MIN_PASSWORD_LEN} символов"
    if len(pw) > 200:
        return "Пароль слишком длинный"
    if not (re.search(r"[A-Za-zА-Яа-яЁё]", pw) and re.search(r"\d", pw)):
        return "Пароль должен содержать буквы и цифры"
    return None


# ---------------------------------------------------------------- защита от перебора
class LoginLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.fails = {}  # key -> [timestamps]

    def _prune(self, key):
        cutoff = time.time() - LOGIN_WINDOW_SEC
        self.fails[key] = [t for t in self.fails.get(key, []) if t > cutoff]

    def blocked(self, *keys):
        # для IP порог выше: в офисе за одним IP сидят многие сотрудники
        with self.lock:
            for k in keys:
                self._prune(k)
                limit = LOGIN_MAX_FAILS * 4 if k.startswith("ip:") else LOGIN_MAX_FAILS
                if len(self.fails[k]) >= limit:
                    return True
        return False

    def fail(self, *keys):
        with self.lock:
            for k in keys:
                self.fails.setdefault(k, []).append(time.time())

    def reset(self, *keys):
        with self.lock:
            for k in keys:
                self.fails.pop(k, None)


limiter = LoginLimiter()


# ---------------------------------------------------------------- валидация
DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def valid_day(s):
    if not isinstance(s, str) or not DAY_RE.match(s):
        return False
    try:
        date.fromisoformat(s)
        return True
    except ValueError:
        return False


def clean_text(value, field, max_len, required=False):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ApiError(400, f"Поле «{field}» должно быть строкой")
    value = value.replace("\x00", "").strip()
    if required and not value:
        raise ApiError(400, f"Поле «{field}» обязательно")
    if len(value) > max_len:
        raise ApiError(400, f"Поле «{field}» длиннее {max_len} символов")
    return value


def validate_meeting(data):
    if not isinstance(data, dict):
        raise ApiError(400, "Неверный формат данных")
    m = {
        "day": data.get("day"),
        "start_time": data.get("start_time"),
        "end_time": data.get("end_time"),
        "title": clean_text(data.get("title"), "Тема", 200, required=True),
        "location": clean_text(data.get("location"), "Место", 300),
        "participants": clean_text(data.get("participants"), "Участники", 1000),
        "agenda": clean_text(data.get("agenda"), "Повестка", 5000),
        "status": data.get("status") or "planned",
        "priority": data.get("priority") or "normal",
        "color": data.get("color") or "blue",
    }
    if m["color"] not in COLORS:
        raise ApiError(400, "Неверный цвет")
    if not valid_day(m["day"]):
        raise ApiError(400, "Неверная дата")
    if not (isinstance(m["start_time"], str) and TIME_RE.match(m["start_time"])):
        raise ApiError(400, "Неверное время начала")
    if not (isinstance(m["end_time"], str) and TIME_RE.match(m["end_time"])):
        raise ApiError(400, "Неверное время окончания")
    if m["end_time"] <= m["start_time"]:
        raise ApiError(400, "Окончание должно быть позже начала")
    if m["status"] not in STATUSES:
        raise ApiError(400, "Неверный статус")
    if m["priority"] not in PRIORITIES:
        raise ApiError(400, "Неверная важность")
    return m


def meeting_dict(row):
    d = dict(row)
    return d


def user_public(row):
    return {
        "id": row["id"], "username": row["username"], "full_name": row["full_name"],
        "role": row["role"], "active": bool(row["active"]),
        "must_change_pw": bool(row["must_change_pw"]),
        "notify_before": row["notify_before"], "notify_changes": bool(row["notify_changes"]),
    }


def audit(conn, user, action, details, ip):
    conn.execute(
        "INSERT INTO audit (at, user_id, username, action, details, ip) VALUES (?,?,?,?,?,?)",
        (now_iso(), user["id"] if user else None, user["username"] if user else None,
         action, details[:2000], ip))


# ---------------------------------------------------------------- HTTP
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; manifest-src 'self'; worker-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

STATIC_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/app.js": "app.js",
    "/style.css": "style.css",
    "/manifest.webmanifest": "manifest.webmanifest",
    "/sw.js": "sw.js",
    "/icon.svg": "icon.svg",
    "/icon-192.png": "icon-192.png",
    "/icon-512.png": "icon-512.png",
    "/badge-96.png": "badge-96.png",
}

COOKIE_NAME_PLAIN = "sid"
COOKIE_NAME_SECURE = "__Host-sid"


def cookie_name():
    return COOKIE_NAME_SECURE if SECURE_COOKIES else COOKIE_NAME_PLAIN


class Handler(BaseHTTPRequestHandler):
    server_version = "MeetingsCalendar"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # ---------- утилиты
    def log_message(self, fmt, *args):
        sys.stderr.write("%s [%s] %s\n" % (self.client_ip(), self.log_date_time_string(), fmt % args))

    def client_ip(self):
        ip = self.client_address[0] if self.client_address else "?"
        # на облачном хостинге запросы приходят через прокси; настоящий IP клиента — первый в X-Forwarded-For
        if BEHIND_PROXY:
            fwd = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
            if fwd and len(fwd) <= 45:
                return fwd
        # через туннель Cloudflare все запросы приходят с 127.0.0.1; настоящий IP — в заголовке CF-Connecting-IP
        if TUNNEL_ON and ip in ("127.0.0.1", "::1"):
            real = (self.headers.get("CF-Connecting-IP") or "").strip()
            if real and len(real) <= 45:
                return real
        return ip

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if SECURE_COOKIES:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra_headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_json(self):
        length = self.headers.get("Content-Length")
        try:
            length = int(length or 0)
        except ValueError:
            raise ApiError(400, "Неверная длина")
        if length > MAX_BODY:
            raise ApiError(413, "Слишком большой запрос")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if length and ctype != "application/json":
            raise ApiError(415, "Ожидается JSON")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "Неверный JSON")

    def get_cookie(self, name):
        header = self.headers.get("Cookie")
        if not header:
            return None
        c = cookies.SimpleCookie()
        try:
            c.load(header)
        except cookies.CookieError:
            return None
        return c[name].value if name in c else None

    def session_cookie(self, token, max_age):
        parts = [f"{cookie_name()}={token}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={max_age}"]
        if SECURE_COOKIES:
            parts.append("Secure")
        return ("Set-Cookie", "; ".join(parts))

    def same_origin_ok(self):
        """Дополнительная защита от CSRF (основная — CSRF-токен)."""
        # Современные браузеры сами сообщают, откуда запрос; подделать этот заголовок чужой сайт не может.
        # Работает и за HTTPS-прокси/туннелем, где Host может отличаться от адреса в браузере.
        site = self.headers.get("Sec-Fetch-Site")
        if site:
            return site in ("same-origin", "none")
        origin = self.headers.get("Origin")
        if not origin:
            return True  # некоторые браузеры не шлют Origin на same-origin; CSRF-токен всё равно проверяется
        hosts = {self.headers.get("Host", ""), self.headers.get("X-Forwarded-Host", "")}
        return urlparse(origin).netloc in hosts

    # ---------- сессии
    def current_session(self, conn):
        token = self.get_cookie(cookie_name())
        if not token or len(token) > 100:
            return None, None
        th = hashlib.sha256(token.encode()).hexdigest()
        row = conn.execute(
            "SELECT s.*, u.id AS uid, u.username, u.full_name, u.role, u.active, u.must_change_pw, "
            "u.notify_before, u.notify_changes "
            "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (th,)).fetchone()
        if not row:
            return None, None
        t = time.time()
        if (not row["active"] or t - row["last_seen"] > SESSION_IDLE_SEC
                or t - row["created_at"] > SESSION_ABSOLUTE_SEC):
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
            return None, None
        if t - row["last_seen"] > 60:
            conn.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (t, th))
        user = {"id": row["uid"], "username": row["username"], "full_name": row["full_name"],
                "role": row["role"], "must_change_pw": bool(row["must_change_pw"]),
                "notify_before": row["notify_before"], "notify_changes": bool(row["notify_changes"])}
        return user, {"token_hash": th, "csrf": row["csrf"]}

    # ---------- маршрутизация
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/api/"):
            return self.handle_api("GET")
        return self.serve_static(path)

    def do_POST(self):
        self.handle_api("POST")

    def do_PUT(self):
        self.handle_api("PUT")

    def do_DELETE(self):
        self.handle_api("DELETE")

    def serve_static(self, path):
        name = STATIC_FILES.get(path)
        if not name:
            return self.send_json(404, {"error": "Не найдено"})
        fpath = os.path.join(STATIC_DIR, name)
        try:
            with open(fpath, "rb") as f:
                body = f.read()
        except OSError:
            # на хостинге PNG-иконки лежат текстом в icons_b64.py (хостинг не принимает двоичные файлы)
            try:
                import base64
                import icons_b64
                body = base64.b64decode(icons_b64.ICONS[name])
            except (ImportError, KeyError):
                return self.send_json(404, {"error": "Не найдено"})
        ctype = {
            ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml",
            ".webmanifest": "application/manifest+json",
        }.get(os.path.splitext(name)[1], mimetypes.guess_type(name)[0] or "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if SECURE_COOKIES:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_api(self, method):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)
        conn = db()
        self.pending_push = set()
        try:
            with conn:
                user, sess = self.current_session(conn)
                # Все изменяющие запросы (кроме входа) требуют CSRF-токен и same-origin
                if method != "GET":
                    if not self.same_origin_ok():
                        raise ApiError(403, "Запрос с чужого сайта отклонён")
                    if path != "/api/login":
                        if not user:
                            raise ApiError(401, "Требуется вход")
                        token = self.headers.get("X-CSRF-Token", "")
                        if not hmac.compare_digest(token, sess["csrf"]):
                            raise ApiError(403, "Неверный CSRF-токен, обновите страницу")
                result = self.route(conn, method, path, query, user, sess)
            enqueue_push(self.pending_push)  # транзакция зафиксирована — можно будить телефоны
            status, payload, headers = result if len(result) == 3 else (*result, None)
            self.send_json(status, payload, headers)
        except ApiError as e:
            self.send_json(e.status, {"error": e.message})
        except Exception as e:  # не раскрываем детали клиенту
            sys.stderr.write(f"ERROR: {e!r}\n")
            self.send_json(500, {"error": "Внутренняя ошибка сервера"})
        finally:
            conn.close()

    def route(self, conn, method, path, query, user, sess):
        if path == "/api/login" and method == "POST":
            return self.api_login(conn)
        if not user:
            raise ApiError(401, "Требуется вход")
        if path == "/api/me" and method == "GET":
            return 200, {"user": user, "csrf": sess["csrf"]}
        if path == "/api/logout" and method == "POST":
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (sess["token_hash"],))
            return 200, {"ok": True}, [self.session_cookie("", 0)]
        if path == "/api/password" and method == "POST":
            return self.api_change_password(conn, user, sess)
        if user["must_change_pw"]:
            raise ApiError(403, "Сначала смените временный пароль")

        if path == "/api/meetings":
            if method == "GET":
                return self.api_list_meetings(conn, query)
            if method == "POST":
                self.require(user, "owner", "editor")
                return self.api_create_meeting(conn, user)
        m = re.fullmatch(r"/api/meetings/(\d+)", path)
        if m:
            mid = int(m.group(1))
            if method == "PUT":
                self.require(user, "owner", "editor")
                return self.api_update_meeting(conn, user, mid)
            if method == "DELETE":
                self.require(user, "owner", "editor")
                return self.api_delete_meeting(conn, user, mid, query)

        if path == "/api/users":
            self.require(user, "owner")
            if method == "GET":
                rows = conn.execute("SELECT * FROM users ORDER BY role, username").fetchall()
                return 200, {"users": [user_public(r) for r in rows]}
            if method == "POST":
                return self.api_create_user(conn, user)
        m = re.fullmatch(r"/api/users/(\d+)", path)
        if m:
            self.require(user, "owner")
            uid = int(m.group(1))
            if method == "PUT":
                return self.api_update_user(conn, user, uid)
            if method == "DELETE":
                return self.api_delete_user(conn, user, uid)

        if path == "/api/audit" and method == "GET":
            self.require(user, "owner")
            rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
            return 200, {"audit": [dict(r) for r in rows]}

        # ---------- уведомления
        if path == "/api/notifications" and method == "GET":
            only_unread = (query.get("unread") or ["0"])[0] == "1"
            rows = conn.execute(
                "SELECT id, at, kind, title, body, day, is_read FROM notifications WHERE user_id = ? "
                + ("AND is_read = 0 " if only_unread else "") + "ORDER BY id DESC LIMIT 50", (user["id"],)).fetchall()
            unread = conn.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0",
                                  (user["id"],)).fetchone()[0]
            return 200, {"items": [dict(r) for r in rows], "unread": unread}
        if path == "/api/notifications/read" and method == "POST":
            conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0", (user["id"],))
            return 200, {"ok": True}
        if path == "/api/notify-settings" and method == "PUT":
            data = self.read_json()
            before, changes = data.get("notify_before"), data.get("notify_changes")
            if before not in NOTIFY_BEFORE_CHOICES or not isinstance(changes, bool):
                raise ApiError(400, "Неверные настройки")
            conn.execute("UPDATE users SET notify_before = ?, notify_changes = ? WHERE id = ?",
                         (before, int(changes), user["id"]))
            return 200, {"ok": True}
        if path == "/api/push/key" and method == "GET":
            return 200, {"key": VAPID.public_b64}
        if path == "/api/push/subscribe" and method == "POST":
            endpoint = self.read_json().get("endpoint")
            if not webpush.endpoint_allowed(endpoint):
                raise ApiError(400, "Неизвестный push-сервис")
            # одно устройство = один получатель: при входе другого пользователя подписка переходит к нему
            conn.execute("INSERT INTO push_subs (endpoint, user_id, created_at) VALUES (?,?,?) "
                         "ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id",
                         (endpoint, user["id"], now_iso()))
            return 200, {"ok": True}
        if path == "/api/push/unsubscribe" and method == "POST":
            endpoint = self.read_json().get("endpoint")
            conn.execute("DELETE FROM push_subs WHERE endpoint = ? AND user_id = ?", (endpoint, user["id"]))
            return 200, {"ok": True}
        if path == "/api/push/test" and method == "POST":
            if not conn.execute("SELECT 1 FROM push_subs WHERE user_id = ?", (user["id"],)).fetchone():
                raise ApiError(400, "Уведомления не включены ни на одном устройстве")
            notify(conn, [user["id"]], "test", "🔔 Проверка уведомлений", "Если вы это видите — всё работает",
                   None, self.pending_push)
            return 200, {"ok": True}

        raise ApiError(404, "Не найдено")

    @staticmethod
    def require(user, *roles):
        if user["role"] not in roles:
            raise ApiError(403, "Недостаточно прав")

    # ---------- вход / пароль
    def api_login(self, conn):
        data = self.read_json()
        username = data.get("username") if isinstance(data.get("username"), str) else ""
        password = data.get("password") if isinstance(data.get("password"), str) else ""
        username = username.strip()[:64]
        ip = self.client_ip()
        keys = ("ip:" + ip, "user:" + username.lower())
        if limiter.blocked(*keys):
            raise ApiError(429, "Слишком много неудачных попыток. Подождите 15 минут.")
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = verify_password(password[:200], row["pw_hash"] if row else dummy_hash())
        if not row or not ok or not row["active"]:
            limiter.fail(*keys)
            audit(conn, None, "login_failed", f"логин: {username}", ip)
            conn.commit()  # запись в журнал должна сохраниться, несмотря на ошибку
            raise ApiError(401, "Неверный логин или пароль")
        limiter.reset(*keys)
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        t = time.time()
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf, created_at, last_seen, ip, user_agent) "
            "VALUES (?,?,?,?,?,?,?)",
            (hashlib.sha256(token.encode()).hexdigest(), row["id"], csrf, t, t, ip,
             (self.headers.get("User-Agent") or "")[:200]))
        # чистим просроченные сессии
        conn.execute("DELETE FROM sessions WHERE last_seen < ? OR created_at < ?",
                     (t - SESSION_IDLE_SEC, t - SESSION_ABSOLUTE_SEC))
        u = user_public(row)
        audit(conn, u, "login", "", ip)
        return 200, {"user": u, "csrf": csrf}, [self.session_cookie(token, SESSION_ABSOLUTE_SEC)]

    def api_change_password(self, conn, user, sess):
        data = self.read_json()
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not verify_password(str(data.get("old_password", ""))[:200], row["pw_hash"]):
            raise ApiError(400, "Текущий пароль указан неверно")
        new = data.get("new_password", "")
        problem = password_problem(new)
        if problem:
            raise ApiError(400, problem)
        if verify_password(new, row["pw_hash"]):
            raise ApiError(400, "Новый пароль совпадает со старым")
        conn.execute("UPDATE users SET pw_hash = ?, must_change_pw = 0 WHERE id = ?",
                     (hash_password(new), user["id"]))
        # завершаем все остальные сессии пользователя
        conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                     (user["id"], sess["token_hash"]))
        audit(conn, user, "password_changed", "", self.client_ip())
        return 200, {"ok": True}

    # ---------- совещания
    def api_list_meetings(self, conn, query):
        d_from = (query.get("from") or [""])[0]
        d_to = (query.get("to") or [""])[0]
        if not (valid_day(d_from) and valid_day(d_to)):
            raise ApiError(400, "Укажите период from/to в формате ГГГГ-ММ-ДД")
        if (date.fromisoformat(d_to) - date.fromisoformat(d_from)).days > 400:
            raise ApiError(400, "Слишком большой период")
        rows = conn.execute(
            "SELECT m.*, cu.full_name AS created_by_name, uu.full_name AS updated_by_name "
            "FROM meetings m LEFT JOIN users cu ON cu.id = m.created_by "
            "LEFT JOIN users uu ON uu.id = m.updated_by "
            "WHERE m.day BETWEEN ? AND ? ORDER BY m.day, m.start_time, m.id", (d_from, d_to)).fetchall()
        return 200, {"meetings": [meeting_dict(r) for r in rows]}

    def api_create_meeting(self, conn, user):
        m = validate_meeting(self.read_json())
        ts = now_iso()
        cur = conn.execute(
            "INSERT INTO meetings (day, start_time, end_time, title, location, participants, agenda, "
            "status, priority, color, created_by, updated_by, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (m["day"], m["start_time"], m["end_time"], m["title"], m["location"], m["participants"],
             m["agenda"], m["status"], m["priority"], m["color"], user["id"], user["id"], ts, ts))
        audit(conn, user, "meeting_created",
              f"#{cur.lastrowid} {m['day']} {m['start_time']}–{m['end_time']} «{m['title']}»", self.client_ip())
        notify(conn, change_recipients(conn, user["id"]), "created", f"➕ Новое совещание: {m['title']}",
               f"{human_day(m['day'])}, {m['start_time']}–{m['end_time']}" + (f" · {m['location']}" if m["location"] else "")
               + f"\nДобавил(а): {user['full_name']}", m["day"], self.pending_push)
        return 201, {"id": cur.lastrowid}

    def api_update_meeting(self, conn, user, mid):
        data = self.read_json()
        m = validate_meeting(data)
        version = data.get("version")
        old = conn.execute("SELECT * FROM meetings WHERE id = ?", (mid,)).fetchone()
        if not old:
            raise ApiError(404, "Совещание не найдено (возможно, его уже удалили)")
        if not isinstance(version, int) or version != old["version"]:
            raise ApiError(409, "Совещание уже изменил другой сотрудник. Обновите и повторите.")
        names = {"day": "дата", "start_time": "начало", "end_time": "конец", "title": "тема", "location": "место",
                 "participants": "участники", "agenda": "повестка", "status": "статус", "priority": "важность", "color": "цвет"}
        changes = [f"{names[k]}: «{old[k]}» → «{m[k]}»" for k in m if str(old[k]) != str(m[k])]
        audit_title = f"«{old['title']}» "
        conn.execute(
            "UPDATE meetings SET day=?, start_time=?, end_time=?, title=?, location=?, participants=?, "
            "agenda=?, status=?, priority=?, color=?, updated_by=?, updated_at=?, version=version+1 WHERE id=?",
            (m["day"], m["start_time"], m["end_time"], m["title"], m["location"], m["participants"],
             m["agenda"], m["status"], m["priority"], m["color"], user["id"], now_iso(), mid))
        audit(conn, user, "meeting_updated", audit_title + "; ".join(changes), self.client_ip())
        self.notify_update(conn, user, old, m)
        return 200, {"ok": True}

    def notify_update(self, conn, user, old, m):
        changed = [k for k in m if str(old[k]) != str(m[k])]
        if not changed or changed == ["color"]:
            return
        who = f"\nИзменил(а): {user['full_name']}"
        when_new = f"{human_day(m['day'])}, {m['start_time']}–{m['end_time']}"
        if m["status"] == "cancelled" and old["status"] != "cancelled":
            kind, title, body = "cancelled", f"❌ Отменено: {m['title']}", \
                f"Было: {human_day(old['day'])}, {old['start_time']}–{old['end_time']}"
        elif {"day", "start_time", "end_time"} & set(changed):
            kind, title, body = "moved", f"🔄 Перенесено: {m['title']}", \
                f"{human_day(old['day'])} {old['start_time']} → {when_new}"
        elif m["status"] != old["status"]:
            labels = {"planned": "запланировано", "moved": "перенесено", "cancelled": "отменено", "done": "состоялось"}
            kind, title, body = "status", f"ℹ️ {m['title']}: {labels[m['status']]}", when_new
        else:
            names = {"title": "тема", "location": "место", "participants": "участники", "agenda": "повестка",
                     "priority": "важность"}
            what = ", ".join(names[k] for k in changed if k in names)
            kind, title, body = "updated", f"✏️ Изменено: {m['title']}", f"{when_new}\nИзменено: {what}"
        notify(conn, change_recipients(conn, user["id"]), kind, title, body + who, m["day"], self.pending_push)

    def api_delete_meeting(self, conn, user, mid, query):
        old = conn.execute("SELECT * FROM meetings WHERE id = ?", (mid,)).fetchone()
        if not old:
            raise ApiError(404, "Совещание не найдено")
        conn.execute("DELETE FROM meetings WHERE id = ?", (mid,))
        audit(conn, user, "meeting_deleted",
              f"#{mid} {old['day']} {old['start_time']}–{old['end_time']} «{old['title']}»", self.client_ip())
        notify(conn, change_recipients(conn, user["id"]), "deleted", f"🗑 Удалено: {old['title']}",
               f"Было: {human_day(old['day'])}, {old['start_time']}–{old['end_time']}\nУдалил(а): {user['full_name']}",
               old["day"], self.pending_push)
        return 200, {"ok": True}

    # ---------- пользователи
    def api_create_user(self, conn, user):
        data = self.read_json()
        username = data.get("username", "")
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            raise ApiError(400, "Логин: 3–32 символа, латиница, цифры, . _ -")
        full_name = clean_text(data.get("full_name"), "ФИО", 100, required=True)
        role = data.get("role")
        if role not in ROLES:
            raise ApiError(400, "Неверная роль")
        password = data.get("password", "")
        problem = password_problem(password)
        if problem:
            raise ApiError(400, problem)
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ApiError(409, "Такой логин уже существует")
        conn.execute(
            "INSERT INTO users (username, full_name, role, pw_hash, active, must_change_pw, created_at) "
            "VALUES (?,?,?,?,1,1,?)", (username, full_name, role, hash_password(password), now_iso()))
        audit(conn, user, "user_created", f"{username} ({role})", self.client_ip())
        return 201, {"ok": True}

    def owners_left(self, conn, excluding_id):
        return conn.execute("SELECT COUNT(*) FROM users WHERE role='owner' AND active=1 AND id != ?",
                            (excluding_id,)).fetchone()[0]

    def api_update_user(self, conn, user, uid):
        data = self.read_json()
        target = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if not target:
            raise ApiError(404, "Пользователь не найден")
        role = data.get("role", target["role"])
        active = data.get("active", bool(target["active"]))
        full_name = clean_text(data.get("full_name", target["full_name"]), "ФИО", 100, required=True)
        if role not in ROLES or not isinstance(active, bool):
            raise ApiError(400, "Неверные данные")
        if target["role"] == "owner" and (role != "owner" or not active) and self.owners_left(conn, uid) == 0:
            raise ApiError(400, "Нельзя лишить прав последнего руководителя")
        conn.execute("UPDATE users SET role=?, active=?, full_name=? WHERE id=?",
                     (role, int(active), full_name, uid))
        details = f"{target['username']}: роль {role}, {'активен' if active else 'заблокирован'}"
        new_pw = data.get("reset_password")
        if new_pw:
            problem = password_problem(new_pw)
            if problem:
                raise ApiError(400, problem)
            conn.execute("UPDATE users SET pw_hash=?, must_change_pw=1 WHERE id=?", (hash_password(new_pw), uid))
            details += ", пароль сброшен"
        if not active or new_pw or role != target["role"]:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))  # выкидываем из всех устройств
        if not active:
            conn.execute("DELETE FROM push_subs WHERE user_id = ?", (uid,))  # и отключаем уведомления
        audit(conn, user, "user_updated", details, self.client_ip())
        return 200, {"ok": True}

    def api_delete_user(self, conn, user, uid):
        target = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if not target:
            raise ApiError(404, "Пользователь не найден")
        if uid == user["id"]:
            raise ApiError(400, "Нельзя удалить самого себя")
        if target["role"] == "owner" and self.owners_left(conn, uid) == 0:
            raise ApiError(400, "Нельзя удалить последнего руководителя")
        conn.execute("UPDATE meetings SET created_by = NULL WHERE created_by = ?", (uid,))
        conn.execute("UPDATE meetings SET updated_by = NULL WHERE updated_by = ?", (uid,))
        conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        audit(conn, user, "user_deleted", target["username"], self.client_ip())
        return 200, {"ok": True}


# ---------------------------------------------------------------- CLI
def cmd_init():
    init_db()
    print("Создание учётной записи руководителя (роль owner).")
    username = input("Логин (латиница): ").strip()
    if not USERNAME_RE.match(username):
        sys.exit("Логин: 3–32 символа, латиница, цифры, . _ -")
    full_name = input("ФИО: ").strip() or username
    while True:
        pw = getpass.getpass("Пароль: ")
        problem = password_problem(pw)
        if problem:
            print(problem)
            continue
        if getpass.getpass("Повторите пароль: ") != pw:
            print("Пароли не совпадают")
            continue
        break
    with db() as conn:
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            sys.exit("Такой логин уже существует")
        conn.execute(
            "INSERT INTO users (username, full_name, role, pw_hash, active, must_change_pw, created_at) "
            "VALUES (?,?,?,?,1,0,?)", (username, full_name, "owner", hash_password(pw), now_iso()))
        audit(conn, None, "user_created", f"{username} (owner) через консоль", "console")
    print(f"Готово. Пользователь «{username}» создан. Запустите: python server.py")


TUNNEL_ON = False
BEHIND_PROXY = False
PHONE_URL_FILE = os.path.join(BASE_DIR, "АДРЕС_ДЛЯ_ТЕЛЕФОНА.txt")


def start_tunnel(port):
    """Запускает cloudflared: он даёт временный https://...trycloudflare.com адрес для телефона."""
    global TUNNEL_ON
    import atexit
    import subprocess
    exe = os.path.join(BASE_DIR, "tools", "cloudflared.exe" if os.name == "nt" else "cloudflared")
    if not os.path.exists(exe):
        print("  (Для телефона с уведомлениями нужен tools/cloudflared.exe — см. README.)")
        return
    TUNNEL_ON = True
    print("  Получаю HTTPS-адрес для телефона… (5–15 секунд)", flush=True)
    proc = subprocess.Popen(
        [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    atexit.register(lambda: proc.poll() is None and proc.terminate())

    def reader():
        found = False
        url = None
        for line in proc.stderr:
            m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line)
            if m and not url:
                url = m.group(0)
            # адрес объявляем только когда туннель реально подключился
            if url and not found and "Registered tunnel connection" in line:
                found = True
                with open(PHONE_URL_FILE, "w", encoding="utf-8") as f:
                    f.write(f"Адрес календаря для телефона (действует, пока открыто окно календаря):\n{url}\n")
                print("\n" + "*" * 60)
                print("  ДЛЯ ТЕЛЕФОНА (любая сеть, с уведомлениями):")
                print(f"  {url}")
                print("  Адрес меняется при каждом запуске.")
                print("*" * 60 + "\n", flush=True)
        if not found:
            print("  Не удалось получить адрес для телефона: сеть блокирует Cloudflare Tunnel.\n"
                  "  Календарь работает; с телефона в этой же Wi-Fi откройте адрес, указанный выше.", flush=True)

    def watchdog():
        # если туннель так и не подключился за 40 секунд — останавливаем его, чтобы не висел
        time.sleep(40)
        if not os.path.exists(PHONE_URL_FILE) and proc.poll() is None:
            proc.terminate()

    if os.path.exists(PHONE_URL_FILE):
        os.remove(PHONE_URL_FILE)
    threading.Thread(target=watchdog, daemon=True).start()

    threading.Thread(target=reader, daemon=True).start()


def lan_ip():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # пакет не отправляется, только выбирается сетевой интерфейс
        return s.getsockname()[0]
    except OSError:
        return "IP-адрес-компьютера"
    finally:
        s.close()


DEMO_USERS = [
    # логин, ФИО, роль, пароль (ТОЛЬКО для проверки — перед реальной работой удалите демо-базу)
    ("boss", "Иван Петрович", "owner", "Boss2026test"),
    ("pomoshnik", "Анна Смирнова", "editor", "Pomosh2026test"),
    ("prosmotr", "Олег Ким", "viewer", "View2026test"),
]


def cmd_demo(interactive=True):
    """Создаёт демо-базу с тестовыми пользователями и совещаниями на эту неделю."""
    if interactive and os.path.exists(DB_PATH):
        ans = input(f"База {DB_PATH} уже есть. Удалить её и создать демо? (да/нет): ").strip().lstrip("﻿").lower()
        if ans not in ("да", "y", "yes", "д"):
            return
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(DB_PATH + suffix):
                os.remove(DB_PATH + suffix)
    init_db()
    today = date.today()
    samples = [
        (0, "09:00", "09:30", "Планёрка", "Переговорная 1", "Руководители отделов", "", "normal", "blue"),
        (0, "11:00", "12:30", "Бюджет на 2027 год", "Кабинет директора", "Финансовый отдел", "Согласовать статьи расходов", "high", "red"),
        (0, "12:00", "13:00", "Встреча с подрядчиком", "Видеозвонок", "ООО «Ромашка»", "", "normal", "orange"),
        (0, "15:00", "16:00", "Собеседование", "Переговорная 2", "Отдел кадров", "", "low", "green"),
        (0, "17:00", "18:00", "Обзор проектов", "Конференц-зал", "Проектный офис", "", "normal", "purple"),
        (1, "09:00", "09:30", "Планёрка", "Переговорная 1", "Руководители отделов", "", "normal", "blue"),
        (1, "10:00", "11:00", "Отчёт отдела продаж", "Переговорная 1", "Отдел продаж", "", "normal", "teal"),
        (1, "14:00", "15:30", "Совет директоров", "Конференц-зал", "Совет директоров", "Итоги квартала", "high", "red"),
        (2, "09:00", "09:30", "Планёрка", "Переговорная 1", "Руководители отделов", "", "normal", "blue"),
        (2, "13:00", "14:00", "Обед с партнёром", "Ресторан", "", "", "low", "yellow"),
        (2, "16:00", "17:00", "Звонок с партнёрами", "Видеозвонок", "", "", "normal", "orange"),
        (3, "11:00", "12:00", "Стратегическая сессия", "Конференц-зал", "Топ-менеджмент", "", "high", "purple"),
        (3, "15:00", "15:45", "Интервью для СМИ", "Кабинет директора", "PR-отдел", "", "normal", "pink"),
        (4, "10:00", "10:30", "Итоги недели", "Кабинет директора", "Заместители", "", "normal", "green"),
        (-1, "10:00", "11:30", "Встреча с инвесторами", "Конференц-зал", "", "", "high", "red"),
        (-2, "14:00", "15:00", "Обучение персонала", "Переговорная 2", "Отдел кадров", "", "normal", "teal"),
    ]
    with db() as conn:
        ids = {}
        for u, n, r, p in DEMO_USERS:
            cur = conn.execute(
                "INSERT INTO users (username, full_name, role, pw_hash, active, must_change_pw, created_at) "
                "VALUES (?,?,?,?,1,0,?)", (u, n, r, hash_password(p), now_iso()))
            ids[u] = cur.lastrowid
        # совещания на сегодня и ближайшие дни (off = сколько дней от сегодня)
        for off, st, en, t, loc, part, ag, pr, col in samples:
            d = today + timedelta(days=off)
            conn.execute(
                "INSERT INTO meetings (day,start_time,end_time,title,location,participants,agenda,status,priority,color,"
                "created_by,updated_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'planned',?,?,?,?,?,?)",
                (d.isoformat(), st, en, t, loc, part, ag, pr, col, ids["pomoshnik"], ids["pomoshnik"], now_iso(), now_iso()))
    print("Демо-база создана. Тестовые входы:")
    for u, n, r, p in DEMO_USERS:
        print(f"  {n:16} ({r:6})  логин: {u:10} пароль: {p}")


def main():
    global SECURE_COOKIES
    parser = argparse.ArgumentParser(description="Календарь совещаний руководителя")
    parser.add_argument("command", nargs="?", choices=["serve", "init", "demo"], default="serve")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    parser.add_argument("--seed-demo", action="store_true",
                        help="если база пустая — создать демо-пользователей и совещания (для показа на хостинге)")
    parser.add_argument("--behind-proxy", action="store_true",
                        help="сервер за HTTPS-прокси хостинга: Secure-куки и настоящий IP из X-Forwarded-For")
    parser.add_argument("--cert", help="путь к сертификату TLS (PEM) для HTTPS")
    parser.add_argument("--key", help="путь к закрытому ключу TLS (PEM)")
    parser.add_argument("--secure-cookies", action="store_true",
                        help="включить Secure-куки (если HTTPS делает обратный прокси, например nginx)")
    parser.add_argument("--open", action="store_true", help="открыть календарь в браузере после запуска")
    parser.add_argument("--tunnel", action="store_true",
                        help="получить HTTPS-адрес для телефона через Cloudflare (нужен tools/cloudflared.exe)")
    parser.add_argument("--db", help="путь к файлу базы данных (по умолчанию data/calendar.db)")
    args = parser.parse_args()
    if args.db:
        global DB_PATH
        DB_PATH = os.path.abspath(args.db)

    if args.command == "init":
        return cmd_init()
    if args.command == "demo":
        return cmd_demo()

    init_db()
    with db() as conn:
        no_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    if no_users and args.seed_demo:
        cmd_demo(interactive=False)
    elif no_users:
        if not sys.stdin.isatty():
            print("Пользователей ещё нет. Сначала выполните:  python server.py init")
            return
        cmd_init()

    global VAPID
    VAPID = webpush.VapidKey.load_or_create(os.path.join(os.path.dirname(DB_PATH), "vapid.json"))
    threading.Thread(target=push_worker, daemon=True).start()
    threading.Thread(target=reminder_worker, daemon=True).start()

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    scheme = "http"
    if args.cert and args.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.cert, args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        SECURE_COOKIES = True
        scheme = "https"
    if args.secure_cookies or args.behind_proxy:
        SECURE_COOKIES = True
    if args.behind_proxy:
        global BEHIND_PROXY
        BEHIND_PROXY = True
    print("=" * 60)
    print("Календарь совещаний запущен.")
    print(f"  На этом компьютере:  {scheme}://localhost:{args.port}")
    if args.host in ("0.0.0.0", ""):
        print(f"  С телефона (та же Wi-Fi сеть):  {scheme}://{lan_ip()}:{args.port}")
    print("  Остановить: закройте это окно или нажмите Ctrl+C")
    print("=" * 60, flush=True)
    if args.open:
        import webbrowser
        threading.Timer(1.0, lambda: webbrowser.open(f"{scheme}://localhost:{args.port}")).start()
    if args.tunnel:
        start_tunnel(args.port)
    if scheme == "http" and not args.secure_cookies:
        print("ВНИМАНИЕ: без HTTPS пароли передаются открыто. Для работы через интернет включите HTTPS (см. README).")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")


if __name__ == "__main__":
    main()

"""
Отправка Web Push-уведомлений без сторонних библиотек.

Используется push БЕЗ содержимого (payload): сервис-воркер, получив сигнал,
сам забирает текст уведомления с сервера по защищённой сессии. Поэтому шифрование
содержимого не нужно — нужна только подпись VAPID (ECDSA P-256 / ES256),
реализованная ниже на чистом Python.
"""
import base64
import hashlib
import json
import os
import secrets
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

# ---------------------------------------------------------------- кривая P-256
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
A = P - 3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    result = None
    while k:
        if k & 1:
            result = _add(result, pt)
        pt = _add(pt, pt)
        k >>= 1
    return result


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class VapidKey:
    def __init__(self, d: int):
        self.d = d
        x, y = _mul(d, G)
        self.public_bytes = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
        self.public_b64 = b64u(self.public_bytes)
        self._q = (x, y)

    @classmethod
    def load_or_create(cls, path):
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return cls(int(json.load(f)["d"], 16))
        d = secrets.randbelow(N - 1) + 1
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"d": format(d, "064x")}, f)
        return cls(d)

    def sign(self, msg: bytes) -> bytes:
        z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        while True:
            k = secrets.randbelow(N - 1) + 1
            r = _mul(k, G)[0] % N
            if r == 0:
                continue
            s = pow(k, -1, N) * (z + r * self.d) % N
            if s:
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(self, msg: bytes, sig: bytes) -> bool:
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        if not (0 < r < N and 0 < s < N):
            return False
        z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        w = pow(s, -1, N)
        pt = _add(_mul(z * w % N, G), _mul(r * w % N, self._q))
        return pt is not None and pt[0] % N == r

    def jwt(self, audience: str, subject: str) -> str:
        header = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
        claims = b64u(json.dumps({"aud": audience, "exp": int(time.time()) + 12 * 3600, "sub": subject},
                                 separators=(",", ":")).encode())
        signing_input = f"{header}.{claims}".encode()
        return f"{header}.{claims}.{b64u(self.sign(signing_input))}"


# Разрешены только адреса настоящих push-сервисов браузеров (защита от SSRF:
# злоумышленник не сможет заставить сервер слать запросы на произвольные адреса).
ALLOWED_PUSH_HOSTS = (
    "fcm.googleapis.com", "android.googleapis.com",
    "updates.push.services.mozilla.com", "push.services.mozilla.com",
    "web.push.apple.com", ".push.apple.com",
    ".notify.windows.com",
)


def endpoint_allowed(endpoint: str) -> bool:
    if not isinstance(endpoint, str) or len(endpoint) > 1000:
        return False
    u = urlparse(endpoint)
    if u.scheme != "https" or not u.hostname or u.port not in (None, 443):
        return False
    host = u.hostname.lower()
    return any(host == h or (h.startswith(".") and host.endswith(h)) for h in ALLOWED_PUSH_HOSTS)


def send(key: VapidKey, endpoint: str, subject: str, ttl=86400):
    """Возвращает HTTP-код ответа push-сервиса (201 — доставлено; 404/410 — подписка больше не действует)."""
    u = urlparse(endpoint)
    audience = f"{u.scheme}://{u.netloc}"
    req = urllib.request.Request(endpoint, data=b"", method="POST", headers={
        "Authorization": f"vapid t={key.jwt(audience, subject)}, k={key.public_b64}",
        "TTL": str(ttl),
        "Urgency": "high",
        "Content-Length": "0",
    })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0

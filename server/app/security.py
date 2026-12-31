"""Everything about who may do what: the owner's password, wrong tries, limits for phones, and the
headers of the web page. Only Python's own library, so that setup.py runs without installing anything."""

import hashlib
import hmac
import ipaddress
import secrets
import threading
import time

HOURS_SIGNED_IN = 12
COOKIE = "__Host-session"  # A browser only takes this name over https and never gives it to another site.

HEADERS = {
    "Cache-Control": "no-store",
    # No scripts at all, nothing from other sites, and nobody can put this page into theirs.
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'",
    # Not "no-referrer": a browser would then leave out Origin, which every form is checked for.
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex",
}


# ---- The owner's password ----

def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r, dklen=32)


def hash_password(password: str) -> str:
    """What goes into ADMIN_HASH. Colons and not dollar signs, because Docker reads those as variables."""
    n, r, p, salt = 2**15, 8, 3, secrets.token_bytes(16)
    return f"scrypt:{n}:{r}:{p}:{salt.hex()}:{_scrypt(password, salt, n, r, p).hex()}"


def verify_password(password: str, stored: str) -> bool:
    kind, n, r, p, salt, right = stored.split(":")
    if kind != "scrypt":
        raise ValueError("ADMIN_HASH isn't one that setup.py made")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p)), bytes.fromhex(right))


# ---- Sessions ----

def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    """The database only knows this, so a stolen copy of it opens nothing."""
    return hashlib.sha256(token.encode()).hexdigest()


def hidden_word(token: str) -> str:
    """Stands in every form. Another site can't know it, so it can't send forms in the owner's name."""
    return hmac.new(token.encode(), b"form", hashlib.sha256).hexdigest()


# ---- Limits. All of them live in memory only and are forgotten when the server restarts ----

class Tries:
    """Wrong passwords: 5 in 15 minutes, no matter from where."""

    MOST, SECONDS = 5, 15 * 60

    def __init__(self, clock=time.monotonic):
        self._clock, self._wrong, self._lock = clock, [], threading.Lock()

    def check(self, right) -> bool | None:
        """`right` does the checking. None: too many wrong ones, nothing was checked. One at a time, so that a
        hundred at once don't slip through."""
        with self._lock:
            now = self._clock()
            self._wrong = [t for t in self._wrong if now - t < self.SECONDS]
            if len(self._wrong) >= self.MOST:
                return None
            if right():
                return True
            self._wrong.append(now)
            return False


class Limits:
    """How often one address may ask in an hour. An address is never kept: only a number made from it with a random
    key, and both are thrown away."""

    ADDRESSES = 200_000  # More than these are no real phones: start over instead of filling the memory.

    def __init__(self, clock=time.time):
        self._clock, self._lock, self._hour, self._day = clock, threading.Lock(), None, None
        self._key, self._counts = b"", {}

    def allow(self, what: str, address: str, most: int) -> bool:
        now = int(self._clock())
        with self._lock:
            if self._day != now // 86400:
                self._day, self._key = now // 86400, secrets.token_bytes(32)
            if self._hour != now // 3600 or len(self._counts) >= self.ADDRESSES:
                self._hour, self._counts = now // 3600, {}
            who = hmac.new(self._key, f"{what} {_home_of(address)}".encode(), hashlib.sha256).digest()[:16]
            self._counts[who] = self._counts.get(who, 0) + 1
            return self._counts[who] <= most


def _home_of(address: str) -> str:
    """With IPv6 every home has a whole block of addresses, so the block counts."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))

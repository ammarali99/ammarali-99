"""Everything about who may do what: the owner's password, wrong tries, limits for phones, and the
headers of the web page. Only Python's own library, so that setup.py runs without installing anything."""

import hashlib
import hmac
import ipaddress
import re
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


def is_token(token: str) -> bool:
    """Whether it could be one of ours at all. Asked before the database is."""
    return re.fullmatch("[A-Za-z0-9_-]{43}", token) is not None


def token_hash(token: str, admin_hash: str) -> str:
    """The database only knows this, so a stolen copy of it opens nothing. With a new password all of them change, so
    whoever was signed in with the old one is out."""
    return hashlib.sha256(f"{token} {admin_hash}".encode()).hexdigest()


def hidden_word(token: str) -> str:
    """Stands in every form. Another site can't know it, so it can't send forms in the owner's name."""
    return hmac.new(token.encode(), b"form", hashlib.sha256).hexdigest()


# ---- Limits. All of them live in memory only and are forgotten when the server restarts ----

class Tries:
    """Wrong passwords in 15 minutes: 5 from one address, and 100 from everywhere, which still leaves a guesser far too few.
    A stranger must not be able to lock the owner out. So only the address itself is stopped at 5, and the limit for all
    doesn't count where the owner has signed in since the start."""

    MOST, IN_ALL, SECONDS = 5, 100, 15 * 60

    def __init__(self, clock=time.monotonic):
        self._clock, self._lock, self._key = clock, threading.Lock(), secrets.token_bytes(32)
        self._wrong, self._known = [], set()

    def check(self, address: str, right) -> bool | None:
        """`right` does the checking. None: too many wrong ones, nothing was checked. One at a time, so that a
        hundred at once don't slip through."""
        with self._lock:
            now, who = self._clock(), _number(self._key, _home_of(address))
            self._wrong = [(t, w) for t, w in self._wrong if now - t < self.SECONDS]
            its = sum(w == who for _, w in self._wrong)
            if its >= self.MOST or len(self._wrong) >= self.IN_ALL and who not in self._known:
                return None
            if right():
                self._known.add(who)
                return True
            self._wrong.append((now, who))
            return False


class Limits:
    """How often one address may ask in an hour. An address is never kept: only a number made from it with a random
    key, and both are thrown away."""

    ADDRESSES = 200_000  # More than these are no real phones. Then new ones wait for the next hour, instead of all starting over.

    def __init__(self, clock=time.time):
        self._clock, self._lock, self._hour, self._day = clock, threading.Lock(), None, None
        self._key, self._counts = b"", {}

    def allow(self, what: str, address: str, most: int) -> bool:
        now = int(self._clock())
        with self._lock:
            if self._day != now // 86400:
                self._day, self._key = now // 86400, secrets.token_bytes(32)
            if self._hour != now // 3600:
                self._hour, self._counts = now // 3600, {}
            # Somebody with a /48 of IPv6 has 65,536 homes. All of them together get half as much again as one.
            asked = [(_number(self._key, _home_of(address), what), most)]
            if block := _block_of(address):
                asked.append((_number(self._key, block, what), most * 3 // 2))
            new = sum(who not in self._counts for who, _ in asked)
            full = new and len(self._counts) + new > self.ADDRESSES
            if full or any(self._counts.get(who, 0) >= its_most for who, its_most in asked):
                return False
            for who, _ in asked:
                self._counts[who] = self._counts.get(who, 0) + 1
            return True


def _number(key: bytes, home: str, what: str = "") -> bytes:
    """Stands for an address. Without the key, which is only in memory, nobody can find out which."""
    return hmac.new(key, f"{what} {home}".encode(), hashlib.sha256).digest()[:16]


def _read(address: str):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return ip.version == 6 and ip.ipv4_mapped or ip


def _home_of(address: str) -> str:
    """With IPv6 every home has a whole block of addresses, so the block counts."""
    ip = _read(address)
    if ip is None:
        return "unknown"
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((ip, 64), strict=False))


def _block_of(address: str) -> str | None:
    """The /48 around an IPv6 address: what one customer can get from many companies for the asking."""
    ip = _read(address)
    return None if ip is None or ip.version == 4 else str(ipaddress.ip_network((ip, 48), strict=False))

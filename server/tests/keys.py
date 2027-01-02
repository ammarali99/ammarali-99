"""Signing keys for the tests, thrown away afterwards. Real ones are made with sign.html."""

import base64
import json
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class Key:
    def __init__(self):
        self._private = Ed25519PrivateKey.generate()
        self.public = self._private.public_key().public_bytes_raw().hex()

    def sign(self, library: bytes) -> bytes:
        """The file that sign.html makes."""
        signature = self._private.sign(b"network-app cards 1\n" + library)
        return json.dumps({"format": 1, "library": base64.b64encode(library).decode(), "signature": base64.b64encode(signature).decode()}).encode()

    def file(self, password: str) -> dict:
        """The key file that sign.html makes."""
        salt, iv, rounds = secrets.token_bytes(16), secrets.token_bytes(12), 600_000
        key = PBKDF2HMAC(hashes.SHA256(), 32, salt, rounds).derive(password.encode())
        pkcs8 = self._private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        b64 = lambda b: base64.b64encode(b).decode()
        return {"format": 1, "public": self.public, "salt": b64(salt), "iv": b64(iv), "rounds": rounds, "locked": b64(AESGCM(key).encrypt(iv, pkcs8, None))}

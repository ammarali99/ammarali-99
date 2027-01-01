"""The cards: the fixed words, the check by our own Rust program, writing the file, and the signature.

Nothing here decides whether a card is good. Only `a2_rules` does, the same program that runs on the phones."""

import base64
import binascii
import json
import os
import subprocess
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SIGNED_MOST = 400 * 1024  # As on the phone.
SIGNED_TEXT = b"network-app cards 1\n"  # What the signature stands for: this, then the bytes of the cards.


class Broken(Exception):
    """The checking program itself doesn't work. Never the fault of a card."""


# ---- Our own programs ----

class Rules:
    """`a2_rules` and `a7_sync`. They hold the only list of what is allowed; the server has none of its own."""

    def __init__(self, a2_rules: str, a7_sync: str):
        self._a2_rules = a2_rules
        self.words = _run(a2_rules, "--words")
        self.case_words = _run(a7_sync, "--words")
        try:
            self.format = int(self.words["format"])
            missing = {"signs", "problems", "brands", "families", "who", "sure", "places", "questions", "tell", "pictures"} - self.words.keys()
            missing |= {"brands", "models", "tried", "ends", "results", "solved_by", "helper_sure", "ai_models",
                        "picks"} - self.case_words.keys()
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise Broken("--words doesn't answer as expected") from e
        if missing:
            raise Broken(f"--words leaves out {sorted(missing)}")

    def check(self, library: bytes, situations: list[dict]) -> dict:
        """`situations`: [{"name", "signs", "card"}]. The answer is described in the plan, 5.3."""
        with tempfile.TemporaryDirectory() as folder:
            cards, tests = f"{folder}/cards.json", f"{folder}/situations.json"
            with open(cards, "wb") as f:
                f.write(library)
            with open(tests, "w", encoding="utf-8") as f:
                json.dump({"situations": situations}, f, ensure_ascii=False)
            answer = _run(self._a2_rules, "--check-library", cards, "--situations", tests)
        if not isinstance(answer.get("ok"), bool) or not isinstance(answer.get("wrong"), list):
            raise Broken("--check-library doesn't answer as expected")
        return answer

    def cards_for(self, library: bytes, situations: list[list[str]]) -> list[str | None]:
        """Which card each of these lists of signs gets. Asked by claiming that none fits: every other answer
        comes back as wrong, with the card that it got."""
        answer = self.check(library, [{"name": str(i), "signs": s, "card": None} for i, s in enumerate(situations)])
        if answer.get("problem"):
            return [None] * len(situations)
        got = {wrong["name"]: wrong["got"] for wrong in answer["wrong"]}
        return [got.get(str(i)) for i in range(len(situations))]


def _run(program: str, *arguments: str) -> dict:
    try:
        # Without this server's own settings: the program needs none of its passwords.
        done = subprocess.run([program, *arguments], capture_output=True, timeout=30, env={"PATH": os.environ.get("PATH", "")})
        answer = json.loads(done.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        raise Broken(f"{os.path.basename(program)} {arguments[0]}: {type(e).__name__}") from e
    if not isinstance(answer, dict):
        raise Broken(f"{os.path.basename(program)} {arguments[0]}: not an object")
    return answer


# ---- Writing the file ----

LINES = [["all", "any", "none"], ["finding", "who", "sure", "place", "severity"],
         ["show", "button", "restart", "question", "tell"]]


def write(cards: list[dict], version: int, file_format: int) -> bytes:
    """The file as it stands in the repository, line by line, so that git shows only what really changed."""
    one = lambda value: json.dumps(value, ensure_ascii=False)
    parts = []
    for card in cards:
        lines = [f'  {{"id": {one(card["id"])},']
        lines += ["   " + ", ".join(f'"{k}": {one(card[k])}' for k in keys if k in card) + "," for keys in LINES]
        # A word that a newer format brings along must not get lost here.
        more = [k for k in card if k not in {"id", "text"}.union(*LINES)]
        lines += [f'   "{k}": {one(card[k])},' for k in more]
        text = card["text"]
        if text is None:
            lines.append('   "text": null}')
        else:
            both = lambda b: f'{{"en": {one(b["en"])}, "ar": {one(b["ar"])}}}'
            lines += ['   "text": {', f'     "title": {both(text["title"])},', f'     "meaning": {both(text["meaning"])},']
            # The words first, then what a newer format brings along.
            whole = lambda s: ", ".join(f"{one(k)}: {one(s[k])}" for k in ["en", "ar", *(k for k in s if k not in ("en", "ar"))])
            steps = ",\n".join(f"       {{{whole(step)}}}" for step in text["steps"])
            lines.append(f'     "steps": [\n{steps}\n     ]}}}}' if steps else '     "steps": []}}')
        parts.append("\n".join(lines))
    head = f'{{\n"format": {file_format},\n"version": {version},\n"cards": [\n'
    return (head + ",\n".join(parts) + "\n]\n}\n").encode()


# ---- Comparing two sets of cards ----

def differences(old: list[dict], new: list[dict]) -> list[dict]:
    """What a person has to know before signing: [{"id", "kind": "new"|"gone"|"changed"|"moved", "fields"}]."""
    before, after = {c["id"]: c for c in old}, {c["id"]: c for c in new}
    found = [{"id": i, "kind": "new", "fields": []} for i in after if i not in before]
    found += [{"id": i, "kind": "gone", "fields": []} for i in before if i not in after]
    for i, card in after.items():
        if i in before and card != before[i]:
            fields = sorted(k for k in card.keys() | before[i].keys() if card.get(k) != before[i].get(k))
            found.append({"id": i, "kind": "changed", "fields": fields})
    found += [{"id": i, "kind": "moved", "fields": []} for i in _moved([i for i in before if i in after],
                                                                       [i for i in after if i in before])]
    return found


def _moved(old: list[str], new: list[str]) -> list[str]:
    """The fewest cards that explain another order: all but the longest run that kept its order."""
    place = {i: n for n, i in enumerate(old)}
    best: list[list[str]] = []
    for i in new:
        longest = max((run for run in best if place[run[-1]] < place[i]), key=len, default=[])
        best.append([*longest, i])
    stayed = set(max(best, key=len, default=[]))
    return [i for i in new if i not in stayed]


# ---- The signature ----

class NotSigned(Exception):
    """In words for the owner."""


def read_keys(text: str) -> list[Ed25519PublicKey]:
    """CARDS_KEYS: public keys of 64 hex digits, with a comma between them. First the one in use, then the spare one, as in the app."""
    keys = [k.strip() for k in text.split(",") if k.strip()]
    if not 1 <= len(keys) <= 2 or any(len(k) != 64 for k in keys):
        raise ValueError("CARDS_KEYS must be one or two public keys of 64 letters and digits, with a comma between them")
    return [Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for k in keys]


def signer(upload: bytes, library: bytes, keys: list[Ed25519PublicKey]) -> str:
    """The public key that these cards were signed with. For a file that `check_signed` has read."""
    signature = base64.b64decode(json.loads(upload)["signature"])
    return next(key.public_bytes_raw().hex() for key in keys if _fits(key, signature, library))


def _fits(key: Ed25519PublicKey, signature: bytes, library: bytes) -> bool:
    try:
        key.verify(signature, SIGNED_TEXT + library)
    except InvalidSignature:
        return False
    return True


def check_signed(upload: bytes, library: bytes, keys: list[Ed25519PublicKey]) -> bytes:
    """The file to hand to phones, if `upload` is exactly these cards, signed with one of the owner's keys."""
    if len(upload) > SIGNED_MOST:
        raise NotSigned("This file is too large.")
    try:
        signed = json.loads(upload)
        if signed.keys() != {"format", "library", "signature"} or signed["format"] != 1:
            raise ValueError
        its_library = base64.b64decode(signed["library"], validate=True)
        signature = base64.b64decode(signed["signature"], validate=True)
    except (ValueError, TypeError, AttributeError, RecursionError, binascii.Error):
        raise NotSigned("This isn't a signed file. Choose the one that ends in .signed.json.") from None
    if its_library != library:
        raise NotSigned("This file holds other cards than the ones that were checked here. "
                        "Download them again, sign them, and upload that file.")
    if any(_fits(key, signature, library) for key in keys):
        # Written anew, so that nothing else can hide in it.
        return json.dumps({"format": 1, "library": base64.b64encode(library).decode(),
                           "signature": base64.b64encode(signature).decode()}).encode()
    raise NotSigned("The signature isn't from one of your keys (CARDS_KEYS on this server).")

"""Asks for what the server needs and writes it into .env. Needs only Python itself:

    python3 -m app.setup --save       asks everything and saves it as .env, next to compose.yaml
    python3 -m app.setup              the same, but prints it
    python3 -m app.setup --password   only a new line ADMIN_HASH, after a forgotten password"""

import argparse
import getpass
import os
import re
import secrets
import sys
from pathlib import Path

from .security import hash_password

ENV = Path(__file__).parent.parent / ".env"


def ask(question: str, pattern: str, hint: str) -> str:
    while True:
        print(question, end=" ", file=sys.stderr, flush=True)
        answer = sys.stdin.readline()
        if not answer:
            raise SystemExit("\nStopped. Nothing was saved.")
        if re.fullmatch(pattern, answer.strip(), re.ASCII):
            return answer.strip()
        print(f"  {hint}", file=sys.stderr)


def ask_password() -> str:
    while True:
        password = getpass.getpass("A password for the web page, 12 letters or more: ")
        if len(password) < 12:
            print("  That's too short.", file=sys.stderr)
        elif getpass.getpass("The same again: ") != password:
            print("  These two aren't the same.", file=sys.stderr)
        else:
            return password


def fill_in() -> str:
    domain = ask("The server's name on the internet, like cards.example.org:", r"[a-z0-9-]+(\.[a-z0-9-]+)+",
                 "Only the name: small letters, no https:// and no / at the end.")
    keys = [ask(f"The public key of the {which} key, from sign.html:", "[0-9a-f]{64}", "It has 64 letters and digits, 0-9 and a-f.")
            for which in ("first", "spare")]
    if keys[0] == keys[1]:
        raise SystemExit("These are twice the same key. Make a second one with sign.html. Nothing was saved.")
    name = ask("Your name for signing in:", r"[A-Za-z0-9._-]{1,40}", "Only letters, digits and . _ -")
    return (f"# Made by app/setup.py. This file holds secrets: never put it on GitHub.\n"
            f"DOMAIN={domain}\nADMIN_NAME={name}\nADMIN_HASH={hash_password(ask_password())}\n"
            f"CARDS_KEYS={','.join(keys)}\nDB_PASSWORD={secrets.token_hex(24)}\n")


def main():
    parser = argparse.ArgumentParser(description="Sets up the server.")
    parser.add_argument("--save", action="store_true", help="save it as .env")
    parser.add_argument("--password", action="store_true", help="only make a new ADMIN_HASH")
    options = parser.parse_args()
    if options.password:
        print(f"ADMIN_HASH={hash_password(ask_password())}")
        return
    if options.save and ENV.exists():
        # Its database password belongs to the database that is there already.
        raise SystemExit(f"{ENV} is there already. To change only your password: python3 -m app.setup --password")
    text = fill_in()
    if not options.save:
        print(text, end="")
        return
    with open(os.open(ENV, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(text)
    print(f"Saved in {ENV}.", file=sys.stderr)


if __name__ == "__main__":
    main()

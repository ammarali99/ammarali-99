# Zajil's server

Phones that may share send a finished fault here, without anything that says who they are. You look at these cases on a web page, improve the
cards, and every phone gets the better cards by itself. **The app works fully without this server.** If it's off or gone, phones keep the cards
they have.

- [Install it](#install-it) · [Every week](#every-week) · [Look after it](#look-after-it) · [When something is wrong](#when-something-is-wrong) · [For developers](#for-developers)

## What you need

| | |
|---|---|
| A server | Ubuntu 24.04 or newer, 2 GB memory, 20 GB disk, with a public address. Any seller of a "VPS" will do |
| A domain | For example `cards.example.org`. Below, always write your own instead |
| Your own computer | With a new Chrome, Edge or Firefox, to make the keys and to sign |
| Four USB sticks | For the two keys, two sticks each |

## Install it

### 1. Make the two keys, on your own computer
Copy the file `sign.html` from this folder **on GitHub** to your computer and open it with a double click. It needs no internet. Never take it from
the server, also not later: whoever got into the server could give you a page that hides something.
1. Under **Make a key**, type a password (12 letters or more) twice and press the button. Your browser saves `cards-key.json`.
2. Copy the long **public key** from the page into a text file. It isn't secret.
3. Move `cards-key.json` to two USB sticks, and delete it from the computer.
4. Do the same once more. This is the **spare key**, for two other sticks. Note which one is which: the spare key stays in its place until
   the first one is lost or stolen. Phones that have cards signed with it take none any more that are signed with the first one.

Write the passwords on paper and keep them somewhere else than the sticks. Never put a key on the server, in a cloud or on GitHub.
**Nobody can replace a lost key or a forgotten password.** If one is lost, you use the other. If both are lost, phones keep their cards until they get a new app.

### 2. Point the domain to the server
At the seller of the domain, add a record of type `A` with the server's address (and `AAAA`, if the server has an IPv6 address too).
You should see: `ping cards.example.org` shows the server's address. That can take an hour.

### 3. Prepare the server
Sign in to the server (`ssh root@cards.example.org`) and copy these lines one after the other:
```
apt-get update && apt-get -y upgrade && apt-get -y install git ufw
curl -fsSL https://get.docker.com | sh
ufw allow OpenSSH && ufw allow 80 && ufw allow 443 && ufw --force enable
fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile && echo '/swapfile none swap sw 0 0' >> /etc/fstab
```
The last line gives the small server enough memory to build the checking program.
You should see: `docker compose version` prints a number.

### 4. Copy the project and answer the questions
```
git clone THE-ADDRESS-OF-THE-REPOSITORY /opt/zajil
cd /opt/zajil/server
python3 -m app.setup --save
```
It asks for the domain, both public keys (first the one that you use, then the spare one), a name and a password for the web page. You should see: `Saved in /opt/zajil/server/.env`.
This file holds secrets. It stays on the server.

### 5. Start
```
docker compose up -d --build
```
The first time takes about 10 minutes, on a small server longer. You should see: `docker compose ps` lists `app`, `caddy`, `db`, `backup` and `presort`, all "Up".

### 6. Look
- `https://cards.example.org/health` in your browser shows `{"ok":true}`. The certificate for https comes by itself.
- `https://cards.example.org` asks for your name and password. Then you see "What phones reported", still empty.

### 7. Build the app for it
On GitHub, under *Settings, Secrets and variables, Actions, Variables*, add two **variables** (not secrets, both are public):

| Name | Value |
|---|---|
| `A7_SERVER` | `https://cards.example.org` |
| `A7_KEYS` | both public keys with a comma between them, in the same order as in `CARDS_KEYS` in `.env` |

The next app that you build and give out talks to this server. Older ones never do.

**Always update the server first** (see *Look after it*), and then give out a new app. A new app can use words that an older server doesn't know. It refuses
such a case, and the phone doesn't send it again.

## Every week

1. **Situations.** Each one stands for all cases with the same signs. Look at what helped.
   - *The card is right*: the situation becomes a test, so no later change can spoil it by accident.
   - *Another card fits*: also a test. The check fails until the cards give that answer.
   - *New card from this*: a copy of the present card with exactly these signs. Take away the signs that don't matter.
   - *For which router?* makes a card or a test count for one kind of router only.
   - A test by mistake? *Versions*, *My tests*, *Take it back*.
   - *Suggested by the app's rules* appears the day after: what the app's own rule for the next step says about these signs. It only sorts the list.
2. **Cards.** The app goes through the list from the top and shows the first card that fits. So special cards stand above general ones.
3. **New version.** You see what changes and which tests fail. The usual reasons: the card stands too far up, or needs one sign more. Change what a test
   expects only if the new answer really is better.
4. When it's clean: *make version*, download the file, sign it with `sign.html` **on your own computer**, upload it, publish. Phones get it within an hour of use.
   In `sign.html` also choose the file that you signed last (the first time `rust/data/cards.json` from GitHub). It then shows every change, and warns if the
   number isn't the next one. Read this list: it's the only check that somebody in the server can't get around. If something in it isn't from you, don't sign.
   Keep all your files that end in `.signed.json` on your computer.
5. **Versions.** If a new version was a mistake: *Go back to these cards*, then sign and publish. It gets a new number, because phones only go up.
   *Stop handing out* only helps phones that haven't fetched it yet.

Before each new app, put the published `cards.json` and *My tests* (*Download them*) into the repository (`rust/data/cards.json`, `rust/tests/phone/`). Both are under *Versions*.

A few cases prove nothing: anybody can send one. Look for the same thing on many days and with different routers.

## Look after it

All commands in `/opt/zajil/server`.

| | |
|---|---|
| **Update**, about once a month | `apt-get update && apt-get -y upgrade`, then `git pull && docker compose up -d --build` |
| **Backup** | Every night by itself into `backups/`, the newest 14 stay. Now: `docker compose exec backup sh /backup.sh now` |
| **Copy it away**, now and then | On your computer: `scp -r root@cards.example.org:/opt/zajil/server/backups .` |
| **New password** | `python3 -m app.setup --password`, put the line it prints into `.env` in place of the old one, then `docker compose up -d`. Everybody who was signed in is out then |
| **Stop, start** | `docker compose stop`, `docker compose start` |

**Bring a backup back** (everything after it is lost):
```
ls backups
docker compose stop app presort
docker compose exec backup sh -c 'pg_restore --clean --if-exists --no-owner --exit-on-error -d server /backups/server-2027-01-10-0200.dump'
docker compose start app presort
```
Write the name of your file from the list in place of `server-2027-01-10-0200.dump`. You should see: no message at all, and your cards on the page again.

If you had published a version after that backup, the server has forgotten it, but the phones have it, and they only take higher numbers. So look on
your computer for the newest file that ends in `.signed.json`. With your next version open *Another number* and type one more than the number in that
file's name: after `cards-57.signed.json` comes 58. Never more than that: phones refuse a step of more than 1000, and `sign.html` warns.
If your changes are gone too, take them from that file: `sign.html` shows them all if you choose it under 4 and the new cards under 3.

**Move to another server:** make a backup now and copy `.env` and that file to your computer. On the new server do steps 3 to 5, but copy your old `.env`
there instead of running the setup. Put the file into `backups/`, bring it back as above, and point the domain to the new address.
If the old server is gone and you have only a backup: run the setup again, with the same two public keys, and bring the backup back.

**The key was stolen or lost:**
1. Make your next version and sign it with the spare key, from now on always. Phones take cards signed with the spare key in place of any that are
   signed with the first one, whatever their number, also in place of somebody else's. The way back to the first key is closed then, and the server refuses it.
2. Make one new key. In `CARDS_KEYS` and `A7_KEYS` the old spare key now comes **first**, and the new one is the spare one:
   `OLD-SPARE,NEW`. Then `docker compose up -d`, and give out a new app. So the apps that people have and the new one both take what you sign.
3. If it was stolen, somebody may have been in the server too: a new password, look through the cards, and best a new server (see above).

With a stolen key alone nobody can do anything: they'd also need this server or its domain. With both they could give phones other cards, and the worst
that cards can do is show wrong words. They could also give each phone another version number, and then know a phone again by the number that it asks with.
A phone takes no step of more than 1000, and the spare key ends it.

**The server is gone for good:** nothing happens on the phones. They keep their cards and try again now and then.

## When something is wrong

| You see | Do |
|---|---|
| The browser finds nothing | Is the domain pointing here (`ping`)? Does `docker compose ps` say "Up"? |
| A warning about the certificate | Ports 80 and 443 must be open, also at the server's seller. `docker compose logs caddy` says what it's waiting for |
| Error 502 | The app isn't running: `docker compose logs app`. It names a missing setting |
| "Too many wrong tries" | Wait 15 minutes. After 5 wrong tries only the internet connection they came from has to wait. If a stranger keeps you out all the same: `docker compose restart app` |
| "You were signed out in the meantime" | That's after 12 hours. Sign in, and press *Save it now*: what you typed is still there |
| "This form is out of date" | Load the page again |
| "The server itself has a problem" | `docker compose ps`: is `db` "Up"? Then `docker compose logs app` |
| The build stops or hangs | Too little memory: was the swap line of step 3 run? `free -h` shows it |
| `failed to create network ... IPv6` | This server has IPv6 switched off. In `compose.yaml` change `enable_ipv6: true` to `false` |
| Nothing is "suggested by the app's rules" | It runs at 1:00 UTC, only for new situations. Now: `docker compose exec presort python -m app.presort`. All else works without it |
| Nothing arrives | Phones only send after a yes, at most one case an hour, and only a finished one |

The logs say only what kind of error it was, never who asked or what was sent.

## What it knows about people

Nothing. A case holds only words from a fixed list (section 4 of the plan, `app/phone_api.py`): no names, no Wi-Fi name, no addresses, no time, only a day. Everything
else is refused. A server always sees the address of who is talking to it. This one writes it nowhere: to count requests it makes a number from it with a
random key, in memory, for an hour, and for signing in until the next restart. Cases are deleted after 12 months.

What stays visible: whoever runs the network that a phone is on (the Wi-Fi's owner, the internet company, a VPN) can see **that** it talks to this server, when,
and roughly how much. So they can guess that somebody has this app and that a case was just sent. They can't see **what** is in it.
For the text about privacy in the app and the store: say both.

## For developers

| | |
|---|---|
| `app/phone_api.py` | What phones may ask |
| `app/admin.py`, `templates/`, `static/` | The owner's page. No scripts at all |
| `app/cards.py` | Our Rust programs, writing `cards.json`, the signature |
| `app/plain.py` | The fixed words in plain English. After a new word in `a2_rules.rs`: add a line |
| `app/security.py`, `app/setup.py` | Passwords, sessions, limits. `.env` |
| `app/presort.py` | The nightly sorting with `ai1_advisor --ask -`, the app's own rule. No AI model |
| `sign.html` | Keys and signing. After a change of its script the test says which fingerprint to write into it |

The server has no list of allowed words of its own. It asks `a2_rules --words` and `a7_sync --words` at the start, and `a2_rules --check-library` judges cards.
One process only, because it counts requests in its memory.

```
pip install --require-hashes -r requirements-test.txt
pytest                                        needs PostgreSQL (apt-get install postgresql), node and Playwright
python tests/circle.py --phone real           the whole way with the app's own engine, needs cargo
python tests/running.py                       starts it here with made-up cases, to look at it
```
`A2_RULES`, `A7_SYNC` and `AI1_ADVISOR` name the real programs (`cargo build --no-default-features --bin a2_rules --bin a7_sync --bin ai1_advisor` in `rust/`). Without them the tests use the stand-ins in
`tests/stand_in/`, and say so in their last line. New versions of the packages: change `requirements.in`, then run the command that stands there.

# Rust version

The app moved from Python to Rust one module at a time, so customers get programs with nothing to install. Everything
that existed in Python is done, and new modules are written here directly. The Python files in the folder above are kept as the reference the tests compare with.

Customers start one program, `network_app`: a window that holds all the engines. On Android it's an app with the same
engines, see [Android](#android). Each engine is one file, and that file
is also a complete program of its own, for testing:

| Engine | File | Notes |
|---|---|---|
| A1 Discovery | `a1_discovery.rs` v0.24.0 | Everything `network_discovery_v0.15.0.py` does, plus the full device maker list. Loads `router.rs` v0.8.0, which [recognises the router](#recognising-the-router), and for A3 [does things in it](#in-the-router), and `isp.rs` v0.1.0, which [names the internet company](#the-internet-companys-name) |
| A2 Rule Engine | `a2_rules.rs` v0.20.0 | The same 27 rules as `a2_rule_engine_v0.9.0.py`, and 11 problems that only a phone has. On a phone it also says [who is at fault](#who-is-at-fault) |
| A3 Fix Engine | `a3_fix.rs` v0.11.0 | New, no Python version. See below |
| A4 Snapshot/Rollback | `a4_rollback.rs` v0.8.0 | Everything `a4_snapshot_rollback_v0.4.0.py` does, plus what A3 needs |
| A5 Report Generator | `a5_report.rs` v0.11.0 | New. Explains everything in plain English and Arabic |
| A6 Encrypted Cache | `a6_cache.rs` v0.10.0 | Same file format as `a6_encrypted_cache_v0.3.0.py`, plus tables for fixes, reports, a person's answers, verdicts, finished faults and newer cards |
| A7 Sync | `a7_sync.rs` v0.6.0 | New, only on a phone. [Learning from cases](#learning-from-cases), off until there's a server. It also loads the file of [a model](#a-model-on-the-phone) and [what is known about this router](#what-is-loaded-for-a-router) |
| AI1 Advisor | `ai1_advisor.rs` v0.6.0 | New, only on a phone. [What to try next](#what-to-try-next), by rules written by hand. During an auto fix [a model](#a-model-on-the-phone) can pick |
| Credential Manager | `credential_manager.rs` v0.4.0 | New. Keeps router logins. Only the phone uses them, [in the router](#in-the-router), and it has [a page for them](#passwords-homes-and-synchronizing) |
| Manager | `manager.rs` v0.13.0 | New. Starts each engine when it's its turn, and runs the phone's [auto fix](#auto-fix) |
| App window | `app.rs` + `app.html` v0.2.1 | New. What the customer sees |
| Phone app | `phone.rs` + `phone.html` v0.11.0 | New. The same on Android |

Some things can't go in an engine's own file: `data/oui.txt`, the list of 55,000 device makers A1 looks names up in;
`data/app.ico` and `build.rs`, the program's icon; `data/cards.json`, the verdicts for a phone; `data/drawings.svg`, a drawing for each step;
`data/isp.json`, the internet companies; `data/routers.json`, [what is known about routers](#what-is-known-about-a-model);
`data/models.json`, `data/ai_words.json` and the licence texts, for [a model](#a-model-on-the-phone); `Cargo.toml`, which lists the libraries; and the tests. Engines that
need another one load its file instead of copying it, so keep all the files together.

The server that A7 talks to is in `../server`, with a guide of its own. It isn't running anywhere yet.

## How the engines work together

All data between engines goes through A6: each engine reads what it needs there and saves its results there. Two links are
direct: A3 tells A4 to change a setting and gets the result back, and the Credential Manager gives a password only to A3.

The engines don't watch the cache. The manager calls one, it does its job, saves and returns, and the next one starts:

1. **A check:** A1 scans. A2 finds the problems. A5 writes the report. A3 does the two repairs that need no question, and
   A5 updates the report. Every step works on the same scan number.
2. **A repair** (Fix or Undo): A3, which uses A4, then A5.
3. **Going back to an earlier check:** A3, which uses A4, then A5. It can be undone, and it's put back if the connection
   got worse. Settings the earlier check couldn't read are left alone.

One job runs at a time, and one copy of the app. A job that crashes or a scan that takes over 10 minutes ends with a
message, and the app keeps running. Every saved row is read at the start; a cache that's damaged is moved to a folder of
its own and a new one is started, with a message. Closing the window in the middle of a repair waits until the repair is
finished, for 10 minutes at most. After a repair that was cut off, the next start says so. Only the newest 100 checks are kept; what was changed is kept
for good, because undo needs it.

The window shows `app.html` with the browser part of the system: WebView2 on Windows (part of Windows 11 and most Windows
10 computers), WebKit elsewhere. Nothing is loaded from the internet and no port is opened. Names found on the network are
shown as text only, and no script but the app's own can run.

The app runs with administrator rights, so it trusts little: tools are started only from the system's own folders, links
in the app's folder are refused, saved changes are checked again before they're put back, and what devices on the network
send has a size and time limit.

The app's files are in `%LOCALAPPDATA%\Network App`, `~/.local/share/network-app` or
`~/Library/Application Support/Network App`. On Windows it asks for administrator rights when it starts; without them it
still checks, but most repairs don't work.

## Use

    cargo build --release                     # on Linux: apt install libwebkit2gtk-4.1-dev first
    target/release/network_app                # the app
    target/release/manager --quick            # the same check without the window (--lang ar for Arabic)

One engine at a time:

    target/release/a1_discovery --cache       # scan and save
    target/release/a1_discovery --router-check  # which router is this? A short text to send
    target/release/a2_rules --cache           # judge the latest saved scan
    target/release/a4_rollback --diff         # what changed since the latest saved scan
    target/release/a4_rollback --rollback     # put it back (add --dry-run to only look)
    target/release/a3_fix --list              # the problems, and how each can be fixed
    target/release/a3_fix --fix 1             # fix number 1 in that list (or --fix-all, or --auto)
    target/release/a3_fix --undo              # take back the latest fix (--history lists them)
    target/release/a5_report --lang ar        # the report (--html FILE for a page to send or print)
    target/release/a6_cache --list-findings   # what's saved

The options are the same as the Python versions'; `--help` lists them. On Windows, put the engines' `.exe` files next to
`run_scan_rust.bat` and double-click that. Some checks, and nearly every change A4 makes, need Administrator or root.

## How A3 fixes things

A2 classes every problem, and A3 keeps to it: **auto-fix** runs without asking, **guided-fix** asks first or shows the
steps for a person, **not-fixable** changes nothing. Only two repairs ever run unasked, clearing the DNS cache and
setting the clock. A change of settings always needs a yes.

| Problem | What A3 does |
|---|---|
| DNS isn't resolving | Clears the DNS cache. If that doesn't help, asks to switch to servers that answered just now |
| No DNS server set | Sets servers that answered just now: the router, 1.1.1.1 or 8.8.8.8 |
| Clock not in sync | Sets it from the internet |
| Adapter or Wi-Fi switched off | Turns it on |
| No router found | Asks the router for a new address |
| Hosts file redirects a test site | Removes that line |
| A firewall rule blocks the connection (Windows) | Switches that rule off, never deletes it |
| Proxy on (Windows, macOS) | Turns it off, keeping its address |
| Large packets vanish | Lowers the MTU to the largest size that got through |
| Wi-Fi power saving causes drops (Linux) | Turns it off |
| Anything else | Shows the steps a person can take |

Every fix follows the same order: check the problem is still there, save the present settings in A6, let A4 make the
change and read it back, then check the connection and the problem again. If the connection got worse, or the fix didn't
help, the settings are put back without being asked. If saving fails, nothing is changed.

**Circuit breaker.** The same fix for the same problem stops after 3 times in 24 hours. One that made the connection
worse stops at once. `--try-again` allows it again. Fixes that a person undid don't count, nor do ones
dated in the future by a wrong clock.

**Undo** goes back to the settings from just before that fix, and touches nothing else. The window asks first and shows
the values. If someone changed the setting
again since, it's left alone. A fix that was cut off (power, crash) can be undone too.

**Internet use.** A3 makes no checks of its own. It runs A1's again to see if a fix worked, and asks 1.1.1.1 and 8.8.8.8
one DNS question before suggesting them. None of it is needed for a fix to run.

## Android

The app for Android 10 and newer has the same engines, compiled into one library. `phone.rs` takes the place of the
window, `phone.html` is what people see, and a small Java part in `../android` shows that page and asks Android for facts:
which connection the phone uses, the Wi-Fi's signal, and settings such as airplane mode. A1 then runs its tests on
exactly that connection, so mobile data can't answer for a Wi-Fi without internet.

**Building.** GitHub does it (`.github/workflows/android.yml`) for every pull request that touches it, and keeps the test
app as `network-app-test`. By hand it needs the Android SDK and NDK 29:

    cd rust && cargo ndk -t arm64-v8a -t armeabi-v7a -P 29 -o ../android/app/src/main/jniLibs \
      build --lib --profile phone --no-default-features --features phone
    cd ../android && ./gradlew assembleDebug

`android-release.yml` makes the signed app for customers. The beginning of that file says how.

**What it can repair.** Android lets no app change network settings. So for 16 problems the app opens the right settings
screen, says what to do there, and checks again when the person comes back. For the rest it shows the steps. There's
no undo and no going back to an earlier check. What it does itself is [in the router](#in-the-router), and the one thing below.

**A wrong fixed address, with the app's own taps** (Ammar, 2027-01-02: "App taps the settings by itself"). Android has no
call with which an app could change the address of a saved Wi-Fi. So `Hand.java` is an accessibility service that does the taps of a
person: the Wi-Fi that says "Connected", its details, "IP settings", DHCP, save, back to the app, which then checks again.

- It's always these same taps, and no AI is asked. They begin only after "Fix it for me" and a yes. Before the first time
  the app says what the service can read and do, and the person switches it on in Android. For an app from outside the Play Store Android 13 and newer first
  asks to "Allow restricted settings".
- Without a job the service gets no events. With one it looks only at windows of `com.android.settings`, for at most 40 seconds, and
  stops when the person comes back to the app or opens another one. What it reads is never kept, logged or sent.
- It finds the buttons by the words of the phone's own settings app in the phone's language, and by Samsung's in English and Arabic. If it
  doesn't find them it changes nothing, and the steps with drawings are there as before.
- With such an address some phones leave the Wi-Fi and join it again all the time. A check that finds nothing answering in two tries with the same
  fixed address stops waiting for a quiet moment and says so (`lost_twice` in `phone.rs`).
- **Only tried on GitHub's pretend phones with plain Android**, never on a Samsung. Some banking apps don't like it when such a
  service is on; it can be switched off again in Android's accessibility settings. Google looks closely at such apps in the Play Store, and this one's use has to be explained there.
Hardware addresses, the firewall and the DHCP search can't be seen on Android; the scan leaves them out.

**Router check.** More > Router check shows which router it is, whether the app can restart it, and the saved password's
"Forget". It can send what the app found out as a short text.

**The look.** The page is black. The network is drawn in sparks on a canvas: the phone, the router, the internet company and
the internet, and a few devices. At a fault everything is grey and only the faulty part is red and breathes; at work it's blue,
when all is well green, and amber for something small. A tap on the red part opens the ways to fix it: auto fix (the ready
steps and the AI in one list), do it yourself, tell the company. Any other part shows what is known of it. Under "More" the
person picks "Around you" or "Tree". A fibre box of its own isn't drawn, because a phone can't see one. The two fonts
(Space Grotesk, IBM Plex Sans Arabic, both under the SIL Open Font License) are inside the page, cut down to the letters it needs.

### Restarting the router

If no internet arrives although the router answers, or website names don't work, the app can restart many Tenda and TP-Link
routers. **It has only been tried with pretend routers, never with a real one.** All others get the steps.

The person says yes on a sheet and types the password of the router's settings page. The app recognises the router again,
signs in once, restarts it once, waits until it's back (4 minutes at most), looks whether the internet works, and says
honestly how it ended. Nothing is ever sent twice. If Android ends the app meanwhile, the next start goes on waiting.

- **The password** is kept only if the router took it and "Remember it" is on, in `credentials.vault`, whose key Android's
  Keystore locks. It's used again without asking only if the router said over UPnP which one it is when the password was
  saved, says the same in the check, and again right before the password is sent. For a router that doesn't say it (UPnP is
  off) nothing is kept, and the app asks each time.
- **No password is sent** over mobile data, a VPN, a hotspot, or a Wi-Fi that is open or of which Android doesn't say.
  Before version 12 Android never says it, so there the sheet tells the person to do it only on a Wi-Fi with a password.
- **At most** 2 restarts and 3 sign-ins that didn't get in, for each router in 24 hours. A sign-in is noted in A6 before it's
  sent, so it also counts if nothing came back or the app was ended. A router that says it's locked is left alone for 2 hours.
- While the password's sheet is open, Android shows the app neither in screenshots nor in the list of recent apps.

**Limits of the restart**
- These routers' own pages use plain HTTP, and so does the app. Somebody on the same Wi-Fi who listens can read the password
  of the families `tplink_cgi`, `tenda_n_old` and some `tplink_rpm` (their page asks for it readably). `tenda_ac`, `tenda_stok`
  and the other `tplink_rpm` get an md5 that opens the router just like the password. The rest encrypt it or mix it with a
  number, partly with old, weak methods.
- A pretend router on the same Wi-Fi, at the router's address, can get a password that is typed. The app can't tell it from a
  real one that behaves the same. It's meant for homes, where whoever is on the Wi-Fi is trusted.
- What a router says about itself over UPnP isn't secret. Somebody on the Wi-Fi can repeat it, and so also get a saved password.
- While it's typed and used, the password is in the memory of the page, of Java and of Rust. Nobody can wipe it there reliably.
- If the phone goes to another Wi-Fi or a VPN starts meanwhile, the app can't see whether the restart helped, and says so.

### In the router

In an [auto fix](#auto-fix) the app signs in to the router with the password that the person typed or saved, and does a few
things there. **All of it has only been tried with pretend routers, never with a real one.** There is no lock for that: Ammar
wants it for every router whose family the app is certain about.

| Family | Look | Connect again | Another DNS | Restart |
|---|---|---|---|---|
| `tplink_rpm`, `tplink_cgi`, `tplink_gdpr` | yes | yes | yes | yes |
| `tplink_luci` | yes | with DHCP; with PPPoE only kind `sg` | yes | yes |
| `tplink_c80` | yes | yes | no | yes |
| `tplink_mr` | yes | on a cable with DHCP, without a SIM | no | yes |
| `tenda_ac`, `tenda_n_old` | yes | no | yes | yes |
| `tenda_n`, `tplink_deco` | yes | no | no | yes |
| `tenda_stok` | only its address and DHCP | no | no | yes |

A "no" means that we don't know for sure how that family wants it, and a guess that changes a setting isn't tried.
Another Wi-Fi channel: only `tenda_ac`, `tenda_n_old`, `tplink_cgi` and `tplink_gdpr`. WPS off: only `tenda_ac` and
`tplink_luci`. The DHCP server on: every family that can get another DNS.

- **Look** (`look:router`) is always first. It changes nothing, and reads only fixed things: whether the line is up, whether
  something is plugged in, whether the company refused the login or didn't answer, the kind of the address, the DNS servers,
  whether the DHCP server is on, and how many devices there are. The cards then say "nothing is plugged in", "the company
  refuses the router's login", "the company doesn't answer", "the router's DNS" or "the company's DNS". A router that says
  nothing about this leaves the earlier verdict. What it said counts until the person's next check.
- **Secrets**: names and passwords of the line, Wi-Fi passwords and serial numbers that stand in a reply are dropped where it's
  read. They are never kept, shown, logged or sent, also not in an error. Tests look for them everywhere.
- **Connect again**: the router ends its line and starts it. No setting is changed and no PPPoE password is sent back. A router
  that wouldn't take this without one is left alone.
- **Another DNS**, only if names don't work and plain addresses do. It changes what the router's DHCP server hands out to the
  devices, nothing else. First everything is read; if a field is missing or the DHCP server is off, nothing is sent. The
  earlier values are noted in A6 before the change. What was read goes back with only the DNS changed, and is read again. The
  router then restarts, so that all devices get it. If it didn't help, the app puts the earlier one back by itself. If it
  helped, "Undo" in the history does that later, unless somebody else has changed it since.
- **Another Wi-Fi channel**, only if the phone is on a crowded one of 2.4 GHz and its Wi-Fi suffers from it. Of 1, 6 and 11 it takes
  the emptiest. The Wi-Fi is measured before and after, and unless it's clearly better the earlier channel comes back.
- **WPS off and a quieter channel also go by themselves** after a whole check, if nothing serious is wrong, the router's password is
  saved and the person was told so where it was saved (`by_itself` in the vault). At most once a week for each router, never again
  after an "Undo", and the history shows them. For anybody else there's a button.
- **The DHCP server on**, only if the router said that it's off and this phone has a typed address.
- **If the router answers strangely after a change**, the app tries once to put the earlier DNS back. If it can't tell what is
  in it now, it says so, and the history offers the way back.
- **Each of these is a sign-in of its own**, with all rules of the [restart](#restarting-the-router): one try, never a second guess
  of a password, only the router's private address, a fixed list of paths. They share its limits: 3 sign-ins that didn't get in, and
  2 restarts a day, also those after another DNS.

**What stays with the person**, because no app can or may do it:

| What | Why |
|---|---|
| Cables, plugs, the fibre, an empty or missing SIM card, a router that hangs or is off, going closer | It needs hands |
| A line that the company cut, refused or has a fault on, the bundle, the subscription | Only the company can. The app writes the message |
| The phone's own switches: Wi-Fi, airplane mode, VPN, private DNS, date, data saver | Android forbids it to apps. The app opens the right screen |
| A forgotten Wi-Fi or router password, the PPPoE login of a router that was reset | Nobody but the person or the company knows it |
| The router's list of allowed devices, its Wi-Fi timetable, Telnet, its MTU, two boxes with the same addresses | We found no certain way to change it in any family. A guess could shut people out |

### Passwords, homes and synchronizing

- **Passwords** (More > Passwords) has one place for the router and every other device. They stay in the vault, and the page gets
  one only after "Show". A login knows its device by the number that it tells (UPnP) or by its name at home, so a
  new address is noticed at the next check. A device that tells nothing keeps the address that was typed. A saved password never goes to
  a router that it wasn't typed for. If Android can't open the vault nothing is deleted, only the person can do that.
- **One home, several routers** (`homes` in `manager.rs`): two Wi-Fi networks count as one home if the same router or two of the same devices
  are seen from both, or if the same box is in front of both and the phone changed within 5 minutes. If there's only a hint, such as the same public
  address, the app asks once. So moving to another router in the house isn't "another network" any more.
- **The box in front of the router** is a part of the picture. A1 finds it through the router's own address (UPnP) and asks only at 192.168.x.1 and .254.
- **Synchronizing**, only while the app is open: once a minute a short look for new devices, without a check. On another router the
  app makes a quick check by itself. At most once an hour it signs in to the router and keeps how it's set: kind of line, DNS, DHCP, channel,
  WPS, filter and timetable, and what changed since. That's a list to read, not a file of the router, and **nothing is put back from it**. A
  failed sign-in counts for the limits, and every other job goes first.

- **It looks inside by itself** (Ammar, 2027-01-02, after pulling the cable out of their router): if a check finds no internet or no
  names, and the router's password is saved, the app signs in once, asks how the line is, and only then says what's wrong. It changes nothing
  by that, and the limits for signing in count. Many routers also show a page of their own in the place of every website while they have no internet.
  A1 tells it from a café's sign-in page (`probes::is_answered_by`), and for A2 it means "the router has no internet".

### The speed that is paid for

Nothing on a phone knows the subscription, so the person types it once for each home (More > Your internet speed). From then on a whole check that
the person starts measures over four connections for about 7 seconds, at most 90 MB and only on a Wi-Fi that costs nothing; the short
2 MB test is over before a line is at its speed, and is never compared. Under 60% of the subscription is a problem, also if nobody complained, and
A2 goes through the causes in this order: VPN, weak Wi-Fi, crowded channel, this phone's own downloads, a tired router, the slower Wi-Fi name, a Wi-Fi link
that can't carry the speed, a wire or socket for 100 Mbps, many devices, and the line itself. The message for the company names both speeds.
These are rules. The AI only picks among the steps of an auto fix, as always. The limits (60%, and that Wi-Fi carries 60% of the
rate that it names) are estimates, never compared with real lines.

### Auto fix

"Start auto fix" does, after one yes, everything that the app can do by itself for the fault on the screen, one step after
the other, until the internet works or nothing is left. Then it says what it did, and what the person or the company must do.

- **The steps**, and only those that fit: look inside the router, let it connect again, give it another DNS or Wi-Fi channel, restart it, wait for a
  router that is starting (4 minutes at most), let Android test the Wi-Fi again, check everything, and watch whether the line comes
  back (2 minutes). If the router says that its cable is out or that the company refuses it, nothing more is done in it. For a
  router that the app can't sign in to only the last ones are left, so there it mostly looks and waits.
- **All limits stay**, see [In the router](#in-the-router), and it's one yes with one password for all of them. The question says what
  is read and what may be changed. The router can be left out ("Start without the router"). No step comes twice within 24 hours for one fault. At most 6 picked steps or 15 minutes.
- **"Solved" only after a check** at home that found internet and no fault any more. If the line came back by itself, it says so.
- **Stop** works within a second. Only a sign-in on its way is finished first, and then nothing is sent after it. What was sent
  can't be called back, and the app says so.
- **If Android ends the app**, it goes on at the next start within 10 minutes, and never sends anything to the router again.
  It only works while the app is open.
- It isn't offered where only a person can help: a setting of the phone, a red light, mobile data, somebody else's network.

It's `auto_fix` in `manager.rs`. Which step is next comes from `ai1_advisor.rs` (`alone`, `pick_alone`), by rules, or from
[a model](#a-model-on-the-phone) if the person has one. The list of steps is the same for both.
**Only tried with pretend routers.**

### Who is at fault

After a check on a phone, the first thing people read is whose fault it is: the phone, the router, the line to the
house, the internet company, the signal, the data bundle or the mobile company, and what to do about it. No AI is
involved. A2 turns the scan and the person's answers into signs ("the router answers", "nothing behind it does", "the
LOS light is red"), goes down the 87 cards in `data/cards.json`, and takes the first whose signs are all there.

- **Certain, probably, or not clear.** Only a direct sign makes it certain, such as a red LOS light or airplane mode. If
  two causes fit, the app blames nobody and asks one question. The picture then shows a cut wire, and the company as
  unknown.
- **Questions with one tap**, one at a time and only if the answer decides something: what should work (the Wi-Fi at home or mobile
  data), are you at home, do you see your Wi-Fi's name in the phone's list, what the LOS light does, what happens when you join the
  Wi-Fi, do others near you have internet, and is the subscription paid. Answers can be taken back.
- **"Something is still wrong"** is for who has trouble although the check finds internet: it's slow, it cuts out, only some apps
  fail, only this phone, only one place in the house, or a device can't join.
- **Earlier checks count too**: the router has another address than before, looks as new (somebody reset it), or its line cut out at
  least three times in a day. All of that stays on the phone.
- **On mornings in the months of the school exams** the app says that the internet may be off in the whole country then, and that
  waiting helps. Only the phone's clock says so, and it stays "not clear".
- **A ready message** for the internet company or the mobile company, with what was tested. The person sends it, the app
  doesn't. It holds no addresses or Wi-Fi names.
- **A silent router gets up to 90 seconds** in a whole check, because most need 1 to 2 minutes to start after the power
  comes back. Only then it may be called frozen. It waits once per check, also if the person leaves the app meanwhile
  to look at the router. Android still calls such a Wi-Fi fine for minutes, so its word doesn't count here.
- **The phone is blamed for silence only on evidence**: Android says that it blocks this app, or the phone itself refuses
  to send the app's packets to the router, as a maker's own firewall does.
- To add a verdict: a card with its signs and its words in both languages, and a situation for it in
  `tests/phone/cases.json`. Order matters. A test refuses unknown signs, missing words, and blaming nobody for certain.

### A drawing for every step

Not everybody reads well, so each step of a guide has a line drawing: 25 of them in `data/drawings.svg`, in the order of
`PICTURES` in `a2_rules.rs`. A step in `data/cards.json` names its own (format 4). For all other steps A5 finds one from the
English words. A new one: draw it at 160 x 120 in the same lines, add its name to `PICTURES`, and look at all of them with
`node tests/phone/drawings.mjs PICTURE.png`.

### The internet company's name

The ready message greets the company by its name. `isp.rs` finds it in `data/isp.json` from the home's address on the
internet, which the check has found anyway. Nobody is asked, and it's only done on a Wi-Fi with internet, without a VPN and
not on a hotspot. The name is kept on the phone for the last 10 networks, without the address, and is never in a case.

- **The page asks "Is this your company?"** until there's an answer. What the person picks or types always wins. Many pay a shop or an agent who gets
  the internet from a larger company; the table only knows the larger one.
- **14 companies**, each with the page that proves its name in `tests/isp/names.json`. An address counts only if the
  company holds the range and its own network announces it. A wrong name is worse than none, so the rest has none.
- `isp-table.yml`, started by hand, makes a new table; a person looks at it and commits it.
- **Known gaps:** Fastlink and Iraqcell are missing. Without the permission for the Wi-Fi's name, two homes whose routers have the same
  address count as one network. Not yet tried on a real line in Iraq.

### What to try next

If the verdict isn't sure, or a repair didn't help, the page suggests one next step, as a technician would: a question whose
answer decides, a repair that A3 offers right now, a verdict that nearly fits, or a full check. `ai1_advisor.rs` makes the list
of what's possible (`choices`) and picks one (`pick`). It works on every phone, at once and without internet.

- It never repairs anything and never says who's to blame. A repair still needs a yes, with all of A3's limits.
- It only sees A2's signs, in fixed words, and can only pick from its own list. Names and router texts never reach it.
- Nothing is suggested twice for one fault, for 24 hours. If nothing is left, it says so, and whom to call.
- **Why rules and no language model:** two trials on GitHub had Gemma 4 E2B and E4B pick from the same lists. On 20 situations that
  nobody had tuned anything for, the rules picked well in 17 (18 by now), E2B in 15 at best (and once something forbidden), E4B in 12. A model would
  also be a download of 2.6 GB. `tests/ai/try_model.py` compares any other one. Only in an auto fix may [a model](#a-model-on-the-phone) pick.
- **For training a smaller one**, `ai1_advisor --prompt -` turns situations into the very text that a model gets on the phone.
  `tests/ai/prompts.jsonl` has 29 of them. With `--model` and `--library` it asks a model file too, as the phone does.
- **The training** is in `tests/ai/train/`: `simulate.py` invents faults in homes, and `train.py` trains FunctionGemma 270M with
  them and makes the phone's file. The workflow `AI training` does all of it when it is started by hand, or by a change of `run.txt` there, and says whether the model passed. All the
  chances in `simulate.py` are our guesses, so a model learns no more than those. By itself the
  simulator picks worse than the rule, which was checked by hand. So a model is taught the rule's own step, unless another one is better
  by more than the simulator's guesses differ among themselves.
  **The first full training (2027-01-02) didn't pass.** On 2,000 held-out invented faults the model was a little better than the rule (45.53
  points against 45.21, and 46.24 are possible), and it picked nothing forbidden. But of the 20 situations judged by hand it got 14, the rule
  18, and 18 are needed. The simulator, its teacher, got 14 too: it takes better examples, not more training.
  **The examples were corrected the same day.** Most of them taught to stop too early. The simulator now counts a second restart or visit
  to the settings for little, knows that a router answers before its line is back, counts trouble in the order in which things are done, and
  gives a look or a question as many tries after it as any other step. The labels are the mean of 25 sets of guesses. `new_picks.json` has 36 new
  situations, 24 of them from an auto fix, judged by hand by somebody who saw neither the rule nor the simulator: the rule gets 31. Half of
  them are an exam that a model has to pass as well, at least as well as the rule. Against these examples **a model has little to win**: in an
  auto fix, where it would pick, even the best possible pick is only 0.6 of 100 points better than the rule (44.95 against 44.36, 1,142 invented
  faults). No second training was started. New signs or steps need a new training. `e2b_colab.ipynb` does the same for the large model.

### A model on the phone

The app loads a language model by itself after the first check, on a Wi-Fi that costs nothing (More > AI). During an [auto fix](#auto-fix) it picks the next step in
place of the rule. **No customer is offered one yet**, and where none is offered the page says nothing about it.

- **It only picks.** It gets the text of `ai1_advisor --prompt` (fixed words, no names) and answers with one letter of the rules' own
  list. Our own model gets the form `letter-1` that it was trained with. Gemma 4 E2B gets `words-1`, whole sentences with what it has to do
  (`data/ai_words.json`), and the library lets only the letters through: on the first real phone (2027-01-02) it had answered
  `letter-1` with "Based". It's also told which step the rule would take: without that it found a good one in 38 of 85 situations
  judged by hand, and the rule in 78. With it, it found one in 76 and mostly repeats the rule. Anything else, no answer, or one that comes too late: the rule picks. After three of those in a row it's switched off.
- **Which one:** `data/models.json` has the facts. `best_for` takes the largest that the phone can carry. FunctionGemma 270M, trained
  by us, didn't pass its test, so there's no file of it and the app refuses it. Gemma 4 E2B is only shown in the test app (feature `testers`).
  Nobody sees either until it says `everybody` there.
- **Loading it is the app's second way into the internet besides the checks.** Nothing needs it.
  It's a plain request for one file, from a fixed https address, in parts of 4 MB: no name, number or cookie. The website that keeps the
  file sees the phone's internet address, as every website does. It waits for a Wi-Fi that costs nothing and has no VPN, or for a second
  yes that names the size. It stops for every check and repair, goes on where it was cut, and is used only if its SHA-256 is right.
- **Running it:** Google's LiteRT-LM 0.21.0, one file (`liblitert-lm.so`, 20 MB, 9 MB in the APK) that `tests/phone/litert.sh` takes from
  the package on PyPI by its hash. It runs in a process of its own (`AiService.java`), so its crash isn't the app's. First comes a
  trial of two questions with one right answer each, and only then the page says "Loaded successfully". Too slow: it's never used there. After each run the process ends and its memory is free.
- **Only phones with 64-bit ARM** have the library. The signed app gets it once there's a model for everybody (`android-release.yml`).
- **The terms** can be read in the app, offline. Those of Gemma are in `data/gemma-terms.txt` and
  `data/gemma-prohibited-use.txt` (as of 2027-01-01). `gemma-terms.yml` says whether Google's pages still say the same. Without
  them the app offers no model that needs them.
- **Guesses:** how much memory and storage a phone needs and the seconds that it may take (`data/models.json`). Only the 270M's memory was
  measured, on a computer: 832 MB. Gemma 4 E2B has loaded and answered on one real phone, in the wrong form. The workflow `AI model` asks the real
  file through the app's own code whenever `models.json` or `ai_words.json` changes. `tests/ai/tiny.litertlm`, which always says "B", stands for
  one in the tests.

### Learning from cases

When a fault is over, the app can ask what helped and, only after a yes, send the case to our server. A person there turns
cases into better cards, and phones get them by themselves. `a7_sync.rs` is the only part that talks to that server. **An app
built without the variables `A7_SERVER` and `A7_KEYS` shows none of this and never connects.** No server runs yet.

- **What a case holds** is 14 fixed fields with fixed words: the router's brand and model from our own list, the signs, the verdict,
  what was tried and how it ended. No name, address, Wi-Fi name, password or typed text. The page shows exactly what's
  sent before it's sent, and the yes can be taken back.
- **When:** at most once an hour, never during a check or a repair, and nothing waits for it.
- **New cards** count only if one of two keys signed them, A2 understands them completely, and their number is higher. Whoever
  takes over the server can't send any. Cards signed with the spare key end the first key for good on that phone.
- Cards are only words and signs. They can't bring a new repair or a link.

**Tests**, none of which need Android except the last:

    cargo test --lib --no-default-features --features phone  # 244 situations and their verdicts, and a pretend Android
    node tests/phone/page.mjs                 # the page with a pretend engine (needs Playwright)
    node tests/phone/seam.mjs                 # the page with the real engine, on a pretend phone
    tests/phone/engine.sh                     # the library as Java loads it (needs a JDK)
    tests/phone/litert.sh linux /tmp/litert   # Google's library for a model, for engine.sh and ai1_advisor --model
    tests/phone/emulator.py                   # the whole app on an emulator, with real faults. GitHub runs it

The emulator test really cuts the network (airplane mode, a dead line, a silent router, dead mobile data, a firewall for
this app only) and mends it. With `tenda` or `tplink` it restarts a pretend router, through a door that only the app for
emulators has: there the emulator's Wi-Fi, which has no password, counts as one that has. If the app ever
doesn't answer Android in time, it prints the reason and where it stood. When Google's own services die there and Android
ends our app with them, it repeats that one test once and says so. Our own crashes always count.

**Known gaps on Android**
- The verdicts were only tried with pretend routers and on emulators. What real Tenda, TP-Link and Huawei boxes say
  isn't known yet.
- What a router says about its line comes over UPnP, which is often off, and sometimes wrong. Then the light decides.
- A router that never answers pings or connections looks frozen when the line is dead.
- A home Wi-Fi with a hidden name, or used without the location permission, can't be missed by itself, so the app asks.
- When the state or the company switches the internet off for a whole area, it looks like a fault of the company.
- Homes with a wireless link or a 4G router have no LOS light. "I can't find it" is the right answer there, and then the
  app doesn't choose between the line and the company.
- On a phone with two SIM cards only the one chosen for mobile data is looked at.
- The Arabic texts need a check by a native reader.
- It hasn't been tried on a real phone yet, only on emulators. Phone makers name and place some settings differently.
- When the phone keeps this app offline, Android doesn't say what does it: an always-on VPN or a switch for each app. The
  app says what's likeliest and names the other.
- A firewall of the phone's maker that swallows only the answers, and not what the app sends, looks like a silent router.
- A Wi-Fi with a wrong clock and no trust from Android gets no word about the clock: nothing trustworthy tells the time.
- Checks don't run by themselves in the background.

## Recognising the router

`router.rs` finds out the brand, model and family of the router without a password. A1 saves it as `router` in the scan; on
a phone only while it's on Wi-Fi or a cable, without a VPN. `supported` says whether the app could [do
something in it](#in-the-router). Only the phone uses that, the app on a computer doesn't.

It asks the gateway's private address on port 80 and nothing else: `/`, `/login.html`, `/index.html`, one ordinary page that
the front page leads to on the same router, how a Tenda's login works, and the questions with which a TP-Link shows its public
key, its certificate and its model before a login. For this it never logs in. At most two questions run at a time, each reply is cut at
256 KB, and everything together takes 10 seconds at most.

In a short check on a phone it's asked too, but never if it's silent.

- **certain** is about the brand: two signs from different places (UPnP, a name on its page, something only this brand's
  login does) and none against it. If two brands show up, no brand is given.
- **family** is how the router is spoken to: one of the eleven in `FAMILIES`. `kind` is the variant within a family.
- **id** tells two routers of one model apart. It's a part of the SHA-256 of the router's UPnP name, never the name itself.
- **The router check** is the text a tester sends. It's made from `router` alone, so it has no Wi-Fi name, passwords,
  addresses or serial numbers. It's in English for everybody, because it's for us.

### What is known about a model

`router::facts` gives what the maker's manuals and support pages say about the router of a check: whether it's a fibre box, a
router or a SIM router, how its lights are called, what they do when all is well and when it isn't, and how long it takes to
start. It's `data/routers.json`, with more than 120 entries of 17 makers. Every entry names the pages that were read and the day.
What they don't say is `null`, never a guess. A model that isn't in the list gets nothing, also if one that is written almost
the same is there. Many were read through a tool that describes the page, so a light of an important model is worth a second
look. A test refuses an entry without a source, a model that is there twice, and any word that isn't fixed. Nobody wrote down
which of them are common in Iraq, because no source says it. How a router is restarted is in `FAMILIES`, not here.

### What is loaded for a router

Ammar's wish: the knowledge about a router comes by itself, only for the models that are there, and goes with them.

- **What:** `data/packs` has one small file for each entry of `data/routers.json` (about 0.6 KB), one for each maker, and
  `index.json` with their sizes and SHA-256. They are made by a test, never by hand: `WRITE_PACKS=1 cargo test the_packs_hold_the_catalogue`.
  Without the variable the same test fails if they don't fit the catalogue any more.
- **When:** each check notes the routers that it saw: the one that the phone uses, and any other that says over UPnP that it's a router or an
  access point. If the internet works, A7 loads the file of exactly that model. Is there none, or is the model unknown, then that of the whole maker.
  After 30 days without the router its file goes, and if the router comes back, the file does too. The list is asked for again after a week.
- **From where:** the public repository on GitHub, `master` first and then the branch of the pull request (take that out of `packs::HOMES` after the merge). GitHub sees
  which model is asked for and the phone's internet address. Unlike a case or a model this needs no yes, because nothing of the person goes out; the page says it, and it can be switched off.
- **Or all of them** (Ammar, 2027-01-02): on that page the person can choose "All routers". Then A7 loads every file of the list, 151 of them and 0.7 MB
  together, and keeps them apart from the others (`router_shelf` in A6). "Only my routers" is what an app begins with, and deletes them again.
- **Why it's safe:** the app takes a file only if its SHA-256 is the one in the index and every word in it is on the app's own list
  (`read_checked`). So a changed file could at most say something wrong about a light, never a text, an address or a command.
- **The built-in list stays** (78 KB, 9 KB in the APK). A phone in an outage can't load anything, and that's when the app is needed.
  So today a file brings nothing that a fresh app doesn't know. It matters for models that are added and for corrections, which now reach phones without a new app.
- **Who uses it:** A2's words about the lights, the kind of router that AI1 and a model are told, and the page (More > What the app knows about your router).

**Nothing here has been tried on a real router.** It's tested with pretend ones only. These parts are guesses: the address of
the C80 question, that a Tenda AC's page itself holds `/login/Auth` or leads to `/main.html`, that a Tenda's model name tells
its family, and that a page shows the firmware before the login. A wrong guess leaves a field empty or "not certain".

## What changed from the Python version

The JSON has the same keys in the same order. These are problems found in the Python version while porting it, fixed
only in Rust.

### A1

**Windows**
- The subnet mask and DHCP/static mode came from the first adapter listed, even if it was unplugged or virtual.
- The gateway was missed when the router also has an IPv6 address.
- On Windows 11, a "Channel Utilization" line wiped out each network's Wi-Fi channel, so the channel advice was wrong.
- Outbound firewall rules were checked by local port, so a rule blocking DNS (remote port 53) went unnoticed.
- A rule blocking one address was reported as blocking everything.
- A rule that blocks one program, or port 443 to certain websites, was blamed for the whole computer being offline, and
  A4 could then switch it off. Found on GitHub's Windows machine, where a rule for Google's updater was picked.
- The profile's default outbound setting wasn't found in the "Firewall Policy" line current Windows prints.
- IPv4 DNS servers listed below two or more IPv6 ones were missed.
- "Destination host unreachable" could count as a ping reply, and the broadcast address as a device.

**macOS**
- Reading the ARP table looked up a name for every device, which could take minutes on a large network.
- No network adapters were found at all, and ping waited 1 millisecond instead of 1 second.
- Some MAC addresses in the ARP table were skipped, and manual IP settings weren't recognised.

**Linux**
- `192.168.1.5` could match another adapter's `192.168.1.50`.
- A firewall rule for one address, adapter, program or kind of packet was blamed for the whole outage.
- An nft chain for incoming traffic was taken for one for outgoing traffic.

**All systems**
- The NAT check used two separate sockets, which get different ports behind any router, so nearly every
  router looked "symmetric".
- A captive portal that redirects to its login page is now detected from the redirect itself.
- A slow traceroute keeps the hops it found instead of losing them all.
- Words after `#` in the hosts file were taken for names.
- A network larger than a /20 took hours. Now only the parts around this computer and its router are searched, and the
  scan says so.
- With no network connected, the machine no longer "finds" 254 devices that are all itself.

Devices are also checked for names and open ports at the same time instead of one by one.

The device maker table had 17 entries, 3 of them wrong. It's now the full IEEE list (about 55,000 prefixes), taken from
the npm package `oui-data` 2.1.89.

### A2

- A firewall rule for incoming or forwarded traffic was blamed for DNS or internet failures, which only a rule for
  outgoing traffic can cause. So was a rule that blocks only HTTP/3 (UDP 443).
- A proxy set on a Mac was never recognised.
- A redirect in the hosts file written in capitals was missed.
- A router that ignores pings was called a critical problem even with working internet. Many do that on purpose, so it's
  now only a note then, and a firewall rule isn't blamed for it.

### A4

- The Windows Wi-Fi radio switch asked Windows for the wrong setting (number 6 instead of 4), so it could never work.
- "Reverted" meant only that a command ran. Now the setting is read again, and it's a failure if it didn't change.
- Settings that couldn't be read looked like "no differences", or like every adapter had gone. Now it says so.
- A fixed address changed to another fixed address wasn't noticed.
- On Linux, going back to DHCP left the fixed address in place next to the new one.
- Switching off a firewall rule switched off every rule with the same name. It's now narrowed by direction and
  protocol, checked afterwards, recorded in the cache, and the message says how to undo it.
- Removing a line from the hosts file could change the file's other line endings or characters. A copy,
  `hosts.network-app-backup`, is now saved next to it first.
- A DNS server that doesn't answer right now can be put back. Windows refused it.
- The Windows proxy is put back to "none" if there was none, and open programs are told about it.

### A6

- Databases made by v0.2.0 can be opened.
- If the key file is missing but the database isn't, it stops instead of making a new key that can't read anything.

## Tests

    cargo test
    cargo build --bins --examples
    python3 tests/a1/compare.py     # Linux or macOS
    python3 tests/a2/compare.py
    python3 tests/a4/compare.py     # Linux or macOS
    python3 tests/a6/compare.py     # needs: pip install cryptography
    python tests/a1/compare_live.py target/release/a1_discovery

Each `compare.py` gives the Python and Rust versions the same input and fails on any difference that isn't listed in it
with a reason. `compare_live.py` runs both versions of A1 on the machine you're on.

`tests/a1/garbage.py` gives A1 cut-off and scrambled tool output. `tests/manager/bad_moments.py` (Linux, as root, with
`cargo build --release --bins && cargo build --bins` done) kills a check, starts two at once, takes the network away and
tries a very large one. `tests/app/odd_cases.py` opens the window with damaged data, twice at once, and after a repair
that was killed.

`tests/a4/real_change.py` changes real settings and has A4 put them back. It's for throwaway machines: GitHub
runs it on Windows, Linux and macOS for every pull request. `tests/a3/real_change.py` does the same for A3: it breaks
something for real, then checks the fix, a second run, and the undo.

`tests/app/click_through.py` opens the real window and uses it like a person, including a repair and its undo. GitHub runs
it on all three systems. It needs `cargo build --features self-test`, which is never in what customers get.

## Known gaps

- The Arabic texts haven't been read by a native speaker yet.
- A computer without WebView2 gets a message, but the app can't install it. An installer should bring it along.
- The programs aren't signed, so Windows warns about them.
- Logins are locked to the Windows account. On Linux and macOS their key is only a private file.

- **English Windows only.** The Windows checks read tool output such as "Subnet Mask", which other languages
  translate. Same as the Python version.
- `wmic` (link speed, drivers) is missing from newer Windows 11 versions; those two checks then say so.
- SNMP isn't built.
- On a phone A4 does nothing. What the app changes in a router, A3 puts back.
- A4 puts DNS servers back as fixed ones, even if DHCP had supplied them: a scan doesn't record which it was. The
  servers are the same.
- A3 doesn't have that problem: before a fix it asks the system whether the servers were typed in.
- A3's automatic put-back after a lost connection is tested with a pretend computer only, not by really losing one.
- If Administrator rights come from another person's account, the Windows proxy A3 sees is that person's.
- A4 can switch firewall rules off on Windows only, and can turn a Mac's proxy off but not on.
- A4 covers this computer only. In the router A3 changes a few things on a phone, and puts them back.
- Nothing that the app does [in a router](#in-the-router) has been tried with a real one.
- An app from before cards version 5 refuses newer cards, because it doesn't know their signs, and keeps its own.
- The Wi-Fi radio switch hasn't been tried on a real Windows computer with Wi-Fi yet. Test it carefully.
- A7 and AI1 are for the phone. The computer's window shows neither them nor the verdict yet.
- The server has only run on GitHub's test machines, never on a rented one, and no real phone has sent a case.
- The cache key sits in a file next to the database, also on Windows, so another program of the same user could read or
  change it. An installer could use a folder only administrators can write to.

## Dependencies

Python's standard library covered most of this; Rust's is smaller, so the modules use a few common libraries. All are compiled
into the program, so there is still nothing to install: `clap` (options), `serde`/`serde_json` (JSON), `regex`,
`roxmltree` (UPnP replies), `ureq` (HTTP), `socket2` and `dns-lookup` (network sockets and names), `mac_address`,
`getrandom`, `sha2` (finding ids), `aes`, `base64`, `cbc`, `hmac`, `md-5`, `rsa` and `sha1` (only for the logins of routers, whose
own pages want these; the app's files are locked by `fernet`), `aws-lc-rs` (the signature of new cards; `rustls` brings it anyway), `chrono` (times), `rusqlite` with `fernet` (the encrypted cache), and on Windows
`winreg` and `windows-sys` (settings that have no command). The Android app can also hold Google's LiteRT-LM (Apache License 2.0),
a finished library that isn't compiled in but opened when [a model](#a-model-on-the-phone) is asked. The window uses `wry` and `tao`, and `rfd` for the save dialog.

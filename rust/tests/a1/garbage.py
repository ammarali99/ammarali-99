"""
Gives A1 damaged tool output, for Windows, Linux and macOS: the recorded output
in fixtures/ with parts cut off, doubled, swapped or replaced by nonsense, and
tools that print nothing, only noise, or a great deal. A1 must never crash or
hang, always answer with valid JSON, and never take nonsense for an address.

    cargo build --examples
    python3 tests/a1/garbage.py [ROUNDS]      (needs Linux or macOS)

The same round always gives the same damage, so a failure can be repeated.
"""
import ipaddress
import json
import os
import random
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
A1 = HERE.parents[1] / "target" / "debug" / "examples" / "parity_a1"
SETS = {"windows": "windows", "linux": "linux", "linux-nft": "linux", "macos": "macos"}
ODD = [b"", b"\x00", b"\xff\xfe\x00", b": : :", b"=", b"999999999999999999999", b"-1", b"\xe2\x80\xae", b"NaN", b"1e999",
       "شبكة".encode(), b"<b>", b"0.0.0.0", b"%n", b"\t" * 50]


def damage(rng, good):
    kind = rng.randrange(12)
    if kind == 0:
        return b""
    if kind == 1:
        return bytes(rng.randrange(256) for _ in range(3000))
    if kind == 2:
        return good * 200
    data = good
    for _ in range(rng.randint(1, 5)):
        lines = data.split(b"\n")
        i = rng.randrange(len(lines))
        what = rng.randrange(6)
        if what == 0:
            data = data[:rng.randrange(len(data) + 1)]
            continue
        if what == 1:
            del lines[i]
        elif what == 2:
            lines.insert(i, rng.choice(lines))
        elif what == 3:
            lines[i] = lines[i][:rng.randrange(len(lines[i]) + 1)]
        elif what == 4:
            words = lines[i].split(b" ")
            words[rng.randrange(len(words))] = rng.choice(ODD)
            lines[i] = b" ".join(words)
        else:
            lines[i] = rng.choice(ODD)
        data = b"\n".join(lines) or b"\n"
    return data


def one_round(job):
    name, seed = job
    rng = random.Random(f"{name}{seed}")
    fixtures = HERE / "fixtures" / name
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / "out").mkdir()
        for f in fixtures.glob("*.txt"):
            good = f.read_bytes()
            # Some tools stay healthy, or the later checks would never be reached.
            (folder / "out" / f.name).write_bytes(damage(rng, good) if rng.random() < 0.6 else good)
        for tool in {f.name.split()[0].removesuffix(".txt") for f in fixtures.glob("*.txt")}:
            script = folder / tool
            script.write_text(
                "#!/bin/sh\n"
                'f=$(printf "%s" "${0##*/}${*:+ $*}" | /usr/bin/tr "/:" "__")\n'
                f'[ -f "{folder}/out/$f.txt" ] || exit 1\n'
                f'/bin/cat "{folder}/out/$f.txt"; exit {rng.choice([0, 0, 0, 1])}\n')
            script.chmod(0o755)
        try:
            done = subprocess.run([A1, SETS[name], "192.168.1.5", "192.168.1.1"], capture_output=True, timeout=60,
                                  env={"PATH": str(folder)})
        except subprocess.TimeoutExpired:
            return f"{name} {seed}: no answer within 60 s"
    if done.returncode:
        return f"{name} {seed}: exit code {done.returncode}: {done.stderr.decode(errors='replace')[-400:]}"
    result = json.loads(done.stdout)
    # What A3 and A4 would act on.
    addresses = [result["gateway"], *result["dns_servers"][0]]
    for config in result["network_config"][0].values():
        addresses += [config["gateway"], *config["dns_servers"]]
    for a in filter(None, addresses):
        try:
            ipaddress.ip_address(a.split("%")[0])
        except ValueError:
            return f"{name} {seed}: {a!r} is not an address"
    return None


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    jobs = [(name, seed) for name in SETS for seed in range(rounds)]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failed = [f for f in pool.map(one_round, jobs) if f]
    print("\n".join(failed[:20]))
    print(f"{len(jobs)} rounds, {len(failed)} failed")
    return bool(failed)


sys.exit(main())

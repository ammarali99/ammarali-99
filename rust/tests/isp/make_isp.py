#!/usr/bin/env python3
"""Makes data/isp.json: which address range belongs to which internet company.

    python3 -I make_isp.py --list alloclist.txt --commit COMMIT --out ../../data/isp.json   (what isp-table.yml does)
    python3 -I make_isp.py --commit COMMIT --out ../../data/isp.json                        (ranges.json in place of the list)
    python3 -I make_isp.py --selftest

A range gets a name only if all of this is true:
  1. RIPE's list, or its database, says that the company holds it;
  2. names.json has a proof of the public name of that company;
  3. one of the company's own networks, as in names.json, carries it on the internet today
     (ipverse/as-ip-blocks, CC0, at one commit). Otherwise another company may sell it.
A person reads the result before it's committed: a wrong name is worse than none.
"""
import argparse, datetime, hashlib, ipaddress, json, pathlib, re, sys, urllib.error, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
LIST = "https://ftp.ripe.net/pub/stats/ripencc/membership/alloclist.txt"
BLOCKS = "https://raw.githubusercontent.com/ipverse/as-ip-blocks/{commit}/as/{number}/ipv4-aggregated.txt"


def same(name):
    """The list and the database write a name with other commas and dots."""
    return re.sub(r"[^a-z0-9&]+", " ", name.lower()).strip()


def read_list(text):
    """RIPE's list: a member's short name, the indented name of the company, and a line for each range:
    day, range, status. Returns {name: [(first, last)]}."""
    held, name, fresh = {}, None, False
    for line in text.splitlines():
        words = line.split()
        if not words:
            continue
        if not line[0].isspace():
            name, fresh = None, True
        elif fresh:
            name, fresh = same(line), False
        elif name and re.fullmatch(r"\d{8}", words[0]) and len(words) > 2 and "ALLOCATED" in " ".join(words[2:]):
            if ":" not in words[1]:
                net = ipaddress.ip_network(words[1])
                held.setdefault(name, []).append((int(net[0]), int(net[-1])))
    return held


def read_ranges(saved):
    return {org: [tuple(int(ipaddress.ip_address(ip)) for ip in r.split("-")) for r in ranges] for org, ranges in saved["holders"].items()}


def common(held, carried):
    """The parts that are in both, as few networks as possible."""
    parts = []
    for first, last in held:
        for net in carried:
            a, b = max(first, int(net[0])), min(last, int(net[-1]))
            if a <= b:
                parts += ipaddress.summarize_address_range(ipaddress.ip_address(a), ipaddress.ip_address(b))
    return list(ipaddress.collapse_addresses(parts))


def table(names, held, carried):
    """`held(holder)` and `carried(number)` give the ranges. Returns the lines for the file."""
    lines = []
    for name in names:
        mine = [r for holder in name["holders"] for r in held(holder)]
        nets = common(mine, [net for number in name["as"] for net in carried(number)])
        size, used = sum(b - a + 1 for a, b in mine), sum(n.num_addresses for n in nets)
        print(f"{name['id']:<10} holds {size:>7}, carries {used:>7} itself, {len(nets)} ranges")
        lines += [(net, name["id"]) for net in nets]
    lines.sort()
    for (a, x), (b, y) in zip(lines, lines[1:]):
        if a.overlaps(b):
            sys.exit(f"{a} ({x}) and {b} ({y}) are in each other's way")
    return lines


def write(names, lines, sources, day):
    one = lambda value: json.dumps(value, ensure_ascii=False)
    rows = lambda all: ",\n".join(f"  {one(x)}" for x in all)
    return (f'{{\n"format": 1,\n"made": {one(day)},\n"sources": [\n{rows(sources)}\n],\n"names": [\n'
            + rows({k: n[k] for k in ("id", "en", "ar")} for n in names)
            + f'\n],\n"ranges": [\n{rows([str(net), i] for net, i in lines)}\n]\n}}\n')


def load(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "make_isp"}), timeout=120) as answer:
        return answer.read()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--list", type=pathlib.Path, help=f"saved from {LIST}")
    p.add_argument("--commit", help="of github.com/ipverse/as-ip-blocks")
    p.add_argument("--out", type=pathlib.Path)
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args()
    if a.selftest:
        return selftest()
    if not re.fullmatch("[0-9a-f]{40}", a.commit or "") or not a.out:
        p.error("--commit needs 40 letters and digits, and --out a file")
    names = json.loads((HERE / "names.json").read_text("utf-8"))["names"]
    if any(not n["proof"] for n in names):
        sys.exit("a name has no proof")
    source = a.list or HERE / "ranges.json"
    raw = source.read_bytes()
    if a.list:
        held = read_list(raw.decode("utf-8", "replace"))
        find = lambda holder: held.get(same(holder["name"]), [])
    else:
        held = read_ranges(json.loads(raw))
        find = lambda holder: held.get(holder["org"], [])
    for n in names:
        for holder in n["holders"]:
            if not find(holder):
                print(f"NOT FOUND: {holder['name']}", file=sys.stderr)
    seen = hashlib.sha256()

    def carried(number):
        try:
            text = load(BLOCKS.format(commit=a.commit, number=number))
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            return []  # It carries nothing today.
        seen.update(text)
        return [ipaddress.ip_network(line) for line in text.decode().split("\n") if line and line[0] != "#"]

    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    lines = table(names, find, carried)
    sources = [
        {"what": LIST if a.list else "tests/isp/ranges.json, from https://rest.db.ripe.net", "sha256": hashlib.sha256(raw).hexdigest()},
        {"what": "https://github.com/ipverse/as-ip-blocks (CC0)", "commit": a.commit, "sha256": seen.hexdigest()}]
    a.out.write_text(write(names, lines, sources, day), "utf-8")
    print(f"{len(lines)} ranges of {len(names)} companies in {a.out}")


def selftest():
    text = "ab.one\n    One Co., Ltd.\n\n    20120413\t37.236.0.0/14\tALLOCATED PA\n    20120413\t2a00::/32\n\nab.two\n    Two\n\n    20150101\t5.0.0.0/22\tALLOCATED PA\n"
    held = read_list(text)
    assert [str(ipaddress.ip_address(x)) for x in held[same("One Co Ltd")][0]] == ["37.236.0.0", "37.239.255.255"], held
    assert list(held) == ["one co ltd", "two"] and len(held["one co ltd"]) == 1
    nets = [ipaddress.ip_network(n) for n in ("37.236.0.0/16", "37.237.0.0/16", "5.0.1.0/24", "5.0.3.0/24", "8.0.0.0/8")]
    assert [str(n) for n in common(held["one co ltd"], nets)] == ["37.236.0.0/15"]
    assert [str(n) for n in common(held["two"], nets)] == ["5.0.1.0/24", "5.0.3.0/24"]
    print("fine")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Prints Google's terms for Gemma as they stand today, and says whether data/gemma-*.txt holds the same words. Whoever gives
somebody a Gemma model, also a changed one, has to give them these texts."""

import re
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

DATA = Path(__file__).resolve().parents[3] / "data"
PAGES = {"gemma-terms.txt": "https://ai.google.dev/gemma/terms", "gemma-prohibited-use.txt": "https://ai.google.dev/gemma/prohibited_use_policy"}
BLOCKS = {"p", "li", "h1", "h2", "h3", "h4", "ol", "ul", "div", "br", "section", "table", "tr"}


# Where the words of the page may stand, the best place first.
PLACES = [("div", "devsite-article-body"), ("article", ""), ("main", ""), ("body", "")]


class Article(HTMLParser):
    """The words inside the first tag of this kind, a line for each block."""

    def __init__(self, tag, its_class):
        super().__init__()
        self.tag, self.its_class = tag, its_class
        self.depth, self.skip, self.text = 0, 0, []

    def handle_starttag(self, tag, attrs):
        if tag == self.tag and (self.depth or self.its_class in (dict(attrs).get("class") or "")):
            self.depth += 1
        if self.depth:
            self.skip += tag in ("script", "style", "button")
            mark = "- " if tag == "li" else "#" * int(tag[1]) + " " if re.fullmatch("h[1-4]", tag) else ""
            self.text.append("\n" * (tag in BLOCKS) + mark)

    def handle_endtag(self, tag):
        if self.depth:
            self.skip -= tag in ("script", "style", "button")
            self.text.append("\n" * (tag in BLOCKS))
            self.depth -= tag == self.tag

    def handle_data(self, data):
        if self.depth and not self.skip:
            self.text.append(re.sub(r"\s+", " ", data))


def words(html):
    for place in PLACES:
        page = Article(*place)
        page.feed(html)
        # Without the page's own marks: a sign behind each heading, and a link above the text.
        lines = (line.strip().removesuffix("¶") for line in "".join(page.text).splitlines())
        text = re.sub(r"^-\n+", "- ", "\n\n".join(line for line in lines if line and line != "View as markdown"), flags=re.M) + "\n"
        if len(text) > 2000:
            print(f"found in {place}")
            return text
    print(f"nothing found. It begins with: {html[:1500]!r} and has {len(html)} letters")
    return text


failed = False
for name, url in PAGES.items():
    asked = urllib.request.Request(url + "?hl=en", headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "en"})
    with urllib.request.urlopen(asked, timeout=60) as its:
        print(f"{its.status} {its.url}")
        text = words(its.read().decode("utf-8"))
    ours = (DATA / name).read_text(encoding="utf-8")
    print(f"==== BEGIN {name} ({url}, {len(text)} letters)\n{text}==== END {name}")
    print(f"{name}: " + ("the app has the same" if text == ours else "THE APP HAS ANOTHER TEXT" if ours else "the app has none yet"))
    failed |= len(text) < 2000
sys.exit("too short to be the terms" if failed else 0)

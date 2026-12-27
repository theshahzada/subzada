#!/usr/bin/env python3
"""Looks for passages that Subzada shares with the source code of other tools.

usage: python scripts/similarity/check.py DIRECTORY

DIRECTORY holds one folder per tool. Two passes over Go, Rust and Python files,
without comments and imports: 25 equal tokens in a row, and 60 in a row when the
names, texts and numbers are ignored, which also finds renamed copies. A match is
a place to look at, not a proof: short standard code and word lists match too.
"""

import collections
import os
import re
import sys

KEYWORDS = set(
    "break case chan const continue default defer else fallthrough for func go goto if import interface map package "
    "range return select struct switch type var fn let mut match impl pub use while def class try except raise with as "
    "in is not and or lambda yield async await nil true false None True False string int bool byte error len append make".split()
)
TOKEN = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'|[A-Za-z_]\w*|\d+|[^\sA-Za-z_0-9]')
SKIP = {".git", "vendor", "testdata", "node_modules", ".venv"}


def shape(token):
    if token[0] in "\"`'":
        return "S"
    if token[0].isdigit():
        return "N"
    return "I" if re.match(r"[A-Za-z_]", token) and token not in KEYWORDS else token


def tokens(path, shapes):
    text = open(path, encoding="utf8", errors="replace").read()
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    comment = r"#.*" if path.endswith(".py") else r"(^|\s)//.*"
    out, imports = [], False
    for number, line in enumerate(text.split("\n"), 1):
        line = re.sub(comment, "", line)
        if line.startswith("import ("):
            imports = True
        if imports:
            imports = not line.startswith(")")
            continue
        out += [(shape(t) if shapes else t, number) for t in TOKEN.findall(line)]
    return out


def sources(directory, endings):
    for root, dirs, names in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in SKIP]
        yield from (os.path.join(root, n) for n in sorted(names) if n.endswith(endings))


def runs(path, length, shapes):
    t = tokens(path, shapes)
    for i in range(len(t) - length + 1):
        yield i, t[i][1], hash(tuple(x[0] for x in t[i : i + length]))


def main():
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit(__doc__)
    others = sys.argv[1]
    own = list(sources(os.path.join(os.path.dirname(__file__), "..", ".."), (".go",)))
    for length, shapes in ((25, False), (60, True)):
        print(f"\n{length} tokens in a row, " + ("names ignored" if shapes else "exact"))
        mine = {p: list(runs(p, length, shapes)) for p in own}
        total = sum(len(r) + length - 1 for r in mine.values() if r)
        for tool in sorted(os.listdir(others)):
            seen = {}
            for path in sources(os.path.join(others, tool), (".go", ".rs", ".py")):
                for _, line, h in runs(path, length, shapes):
                    seen.setdefault(h, (path, line))
            shared, places = 0, collections.Counter()
            first = {}
            for path, r in mine.items():
                covered = set()
                for i, line, h in r:
                    if h in seen:
                        covered.update(range(i, i + length))
                        key = (path, seen[h][0])
                        places[key] += 1
                        first.setdefault(key, (line, seen[h][1]))
                shared += len(covered)
            print(f"  {tool}: {shared} of {total} tokens ({100 * shared / total:.2f} %)")
            for (a, b), n in places.most_common(4):
                la, lb = first[a, b]
                print(f"      {os.path.relpath(a)}:{la}  {os.path.relpath(b, others)}:{lb}  {n} runs")


if __name__ == "__main__":
    main()

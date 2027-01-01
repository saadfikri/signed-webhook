#!/usr/bin/env python3
"""api.py: is each signature and contract of API.md the one of the source, and are they all there? Does it name each public type
and each case, in the order of the checks? Do the links between the files lead somewhere?"""
import re, sys
from pathlib import Path
root = Path(__file__).resolve().parent.parent; wrong = []
source = (root / "src/lib.rt").read_text(); page = (root / "API.md").read_text()
there = [re.sub(r"^    ", "", m[0], flags=re.M).rstrip() for m in re.finditer(r"^    pub fn .*?(?=^    \{\n)", source, re.M | re.S)]
here = [b.rstrip() for b in re.findall(r"```rust\n(.*?)```", page, re.S)]; name = lambda b: re.match(r"pub fn (\w+)", b)[1]
if len(there) != len(re.findall(r"\bpub fn ", source)): wrong.append("a public function of the source is not read by this script")
wrong += [f"API.md: {name(b)} is not as in the source, or is missing" for b in there if b not in here] + [f"API.md: {b.splitlines()[0]} is not in the source" for b in here if b not in there]
if len(here) != len(set(here)): wrong.append("API.md has a block twice")
types = re.findall(r"^pub (?:struct|enum) (\w+)", source, re.M)
wrong += [f"API.md has no part for {t}" for t in types if f"\n## `{t}`\n" not in page]
numbers = dict(zip(("five", "nine"), (len(types), len(there))))
if numbers != {"five": 5, "nine": 9} or "five public types and nine public functions" not in page: wrong.append("API.md: how many types and functions there are")
for kind in ("Reason", "Setting"):
    cases = re.findall(r"^    (\w+),$", re.search(rf"^pub enum {kind} \{{\n(.*?)^\}}", source, re.M | re.S)[1], re.M)
    part = page[page.index(f"## `{kind}`"):].split("\n## ")[0]; named = [n for row in re.findall(r"^\| (`[^|]*) \|", part, re.M) for n in re.findall(r"`(\w+)`", row)]
    if sorted(cases) != sorted(named): wrong.append(f"API.md: the cases of {kind} are {cases}, not {named}")
    if kind == "Reason":
        check = source[source.index("\nfn check("):]; check = check[:check.index("\n}\n")]; order = re.findall(r"Reason::(\w+)", check)
        if named[2:] != order: wrong.append(f"API.md: the order of the checks is {order}, not {named[2:]}")
for file in sorted(root.glob("*.md")):
    for link in re.findall(r"\]\(([^)#]+)\)", file.read_text()):
        link = link.removeprefix("https://github.com/saadfikri/signed-webhook/blob/main/")
        if "://" not in link and not (file.parent / link).exists(): wrong.append(f"{file.name}: no file {link}")
print("\n".join(wrong) or f"{len(there)} functions and {len(types)} types are as in the source"); sys.exit(bool(wrong))

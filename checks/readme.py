#!/usr/bin/env python3
"""readme.py: runs each command of README.md's first two sections as it is printed, in one shell that stops at the first
error, and compares what the example prints with what the README says. It installs the compiler in ~/.rattle."""
import re, shutil, subprocess, sys, tempfile
from pathlib import Path
here = Path(__file__).resolve().parent.parent; text = (here / "README.md").read_text()
part = text[text.index("## The first five minutes"):text.index("## What is proved")]
blocks = re.findall(r"```console\n(.*?)```", part, re.S); printed = re.findall(r"```text\n(.*?)```", part, re.S)
if len(blocks) != 3 or len(printed) != 1: sys.exit("the README does not have the three blocks of commands and the output that this expects")
with tempfile.TemporaryDirectory() as work:
    shutil.copytree(here, Path(work) / "signed-webhook", ignore=shutil.ignore_patterns("target", "replay-work", "replay-results", ".git"))
    lines = ["set -eo pipefail", "cd signed-webhook"]
    for n, block in enumerate(blocks):
        commands = [l[2:] for l in block.splitlines() if l.startswith("$ ")]
        if len(commands) != len(block.splitlines()): sys.exit(f"block {n + 1} has a line that is no command")
        lines += [f"echo '== block {n + 1}'", *commands]
    run = subprocess.run(["bash", "-c", "\n".join([*lines])], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
print(run.stdout); times = run.stdout.count(printed[0])
print(f"exit status {run.returncode}; the output of the README came {times} times of 2"); sys.exit(run.returncode != 0 or times != 2)

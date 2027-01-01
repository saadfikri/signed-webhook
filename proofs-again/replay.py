#!/usr/bin/env python3
"""Proves signed-webhook again from nothing, on Linux x86-64, and checks that planted bugs are refused, each where it
has to be.

    python3 replay.py [--work DIR] [--results DIR] [--archive FILE | --compiler DIR] [--jobs N]
                      [--no-bugs | --only-bugs K/N]

Needs Python 3.11.4 or newer; the largest process of our runs took 1.6 GB. Each step prints its time and its memory. It downloads the compiler package of Rattle
0.1.0-preview.4 (314 MB) from its release page, and stops if its SHA-256 is not the one below. --archive takes a copy
that you downloaded, and --compiler a folder where it is unpacked (each of its files is then checked). It changes
nothing outside --work (default: ./replay-work) and --results (default: ./replay-results). Neither may
be inside one of the folders of PARTS, which are copied into --work.

Each command's full output is a file in --results. Exit status: 0 if every step gave what is written here, 1 if one
didn't, 2 if the steps could not be run.
"""
import argparse, hashlib, os, platform, re, shutil, signal, subprocess, sys, tarfile, threading, time, urllib.request
from pathlib import Path

VERSION = "0.1.0-preview.4"
URL = f"https://github.com/rattle-foundation/rattle/releases/download/v{VERSION}/rattle-x86_64-linux.tar.xz"
ARCHIVE = "28c8ecdd1abdf68c17d87b962b176458b3c00cf6e19b6eb7bab692b1baa77ef8"
SUMS = "e5c23282657ce4fbbd148525b562474f5aa7957ec72c596392dcf2b7d37d193d"  # the file SHA256SUMS in the archive
ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ("Rattle.json", "rattle.toml", "README.md", "LICENSE", "NOTICE", "NOTICE-rattle", "NOTICE-rattle-root", "src", "specs", "proofs", "tests", "hmac", "sha256")
USERS = ("example", "witness")  # packages of their own, in folders beside src/
PARTS = PACKAGE + USERS
PRINTED = ["as it came: 200", "another body: 401", "an hour later: 401", "no signature: 401", "to work on: 45 bytes, sent at 1731705121"]
PROVED = "Proved `signed_webhook_sha256`, `signed_webhook_hmac`, `signed_webhook`"

# Name, what the bug is, the file, the text it replaces, the new text, and what must stop the proof: the theorems of
# proofs/ or specs/ that no longer hold, or the goals that no proof answers.
L, S = "src/lib.rt", "specs/Lib.antt"
BUGS = [
    ("refuse-all", "every message is refused", L, "    if one_key(", "    if false && one_key(",
     {"check-returns-clause-all"}),
    ("accept-all", "a wrong signature is accepted", L, "        Answer::Refused(Reason::BadSignature)", "        Answer::Accepted(sent)",
     {"check-returns-clause-only"}),
    ("old", "an old message is accepted", L, "if now > sent && now - sent > tolerance {", "if now > sent && now - sent > tolerance && false {",
     {"check-returns-clause-only"}),
    ("new", "a message from the future is accepted", L, "if sent > now && sent - now > tolerance {", "if sent > now && sent - now > tolerance && false {",
     {"check-returns-clause-only"}),
    ("edge", "a message of exactly the tolerance is refused", L, "if now > sent && now - sent > tolerance {", "if now > sent && now - sent >= tolerance {",
     {"check-returns-then-now-tolerance-clause-all"}),
    ("underflow", "the clock may be before the time in a subtraction", L, "if now > sent && now - sent > tolerance {", "if now - sent > tolerance {",
     {"check-overflow_sub-now"}),
    ("dot", "an identifier may hold a full stop", L, "if b == 46 {", "if b == 47 {",
     {"good_id-loop-b-preserved", "good_id-returns-then-b-eq47-clause-all"}),
    ("empty-id", "an identifier may be empty", L, "if id.is_empty() || id.len() > 256 {", "if id.len() > 256 {",
     {"good_id-returns-clause-yes"}),
    ("long-id", "an identifier of 257 bytes passes", L, "id.len() > 256", "id.len() > 257",
     {"good_id-returns-clause-yes"}),
    ("empty-time", "an empty time passes", L, "if text.is_empty() || text.len() > 20 {", "if text.len() > 20 {",
     {"seconds-returns-clause-read"}),
    ("letter-in-time", "the byte after `9` is a digit", L, "b > 57", "b > 58",
     {"seconds-loop-b-preserved"}),
    ("big-time", "the time has no largest value", L, "        if n > LAST {\n            return None;\n        }\n", "",
     {"seconds-loop-b-preserved"}),
    ("comma", "the list is cut at commas", L, "if b == 32 {", "if b == 44 {",
     {"pieces-loop-b-preserved"}),
    ("last-piece", "the last signature is forgotten", L, "    all.push(piece);\n    all\n", "    all\n",
     {"pieces-returns"}),
    ("prefix", "the start of a signature is enough", L, "if a.len() != b.len() {", "if a.len() > b.len() {",
     {"same-loop-i-init"}),
    ("first-byte", "the first byte is not compared", L, "    let mut i = 0;\n    while i < a.len() {\n        diff", "    let mut i = if a.len() > 0 { 1 } else { 0 };\n    while i < a.len() {\n        diff",
     {"same-loop-i-init", "same-loop-i-preserved", "same-returns-clause-yes"}),
    ("last-byte", "only the last byte is compared", L, "diff |= a[i] ^ b[i];", "diff = a[i] ^ b[i];",
     {"same-loop-i-preserved"}),
    ("last-of-list", "only the last signature counts", L, "        if same(piece, expected) {\n            found = true;\n        }", "        found = same(piece, expected);",
     {"one_of-loop-piece-preserved"}),
    ("last-key", "only the last key counts", L, "        if one_of(pieces, &expected) {\n            found = true;\n        }", "        found = one_of(pieces, &expected);",
     {"one_key-loop-key-preserved"}),
    ("no-stop", "the full stop after the identifier is not signed", L, "    mac.update(id);\n    mac.update(&[46]);\n", "    mac.update(id);\n    mac.update(&[]);\n",
     {"sign-finish-allowed", "sign-returns", "sign-update-3-allowed", "sign-update-4-allowed", "sign-update-5-allowed"}),
    ("no-time", "the time is not signed", L, "    mac.update(stamp);", "    mac.update(&[]);",
     {"sign-finish-allowed", "sign-returns", "sign-update-4-allowed", "sign-update-5-allowed"}),
    ("padding", "one `=` is missing", L, "        out.push(61);\n        out.push(61);\n", "        out.push(61);\n",
     {"base64-returns-then-len-eq1"}),
    ("bounds", "base64 may cut off more bytes than there are", L, "        rest = &rest[3..];", "        rest = &rest[4..];",
     {"base64-index-rest-requires", "base64-loop-rest-preserved"}),
    ("twice", "of two headers the last one counts", L, "            if found.is_some() {\n                return Found::Twice;\n            }\n", "",
     {"find-loop-header-preserved"}),
    ("case", "a header with a capital letter is not seen", L, "a[0].to_ascii_lowercase() != b[0]", "a[0] != b[0]",
     {"is_name-loop-a-preserved", "is_name-returns-then-a-b"}),
    ("name-start", "a header whose name starts the same counts", L, "    a.is_empty() && b.is_empty()\n", "    b.is_empty()\n",
     {"is_name-returns"}),
    ("large-list", "the list has no limit", L, "if signatures.len() > 4096 || body.len() > largest {", "if body.len() > largest {",
     {"check-returns-clause-only"}),
    ("large-body", "the body has no limit", L, "if signatures.len() > 4096 || body.len() > largest {", "if signatures.len() > 4096 {",
     {"check-returns-clause-only"}),
    ("svix-name", "the other headers are read for Svix", L, 'b"svix-id"', 'b"webhook-id"',
     {"impl-Verifier-verify_svix-returns-clause-all", "impl-Verifier-verify_svix-returns-clause-only"}),
    ("leak", "a key is written to the screen", L, "        let expected = sign(&key.bytes, id, stamp, body);", "        println!(\"{:?}\", key.bytes);\n        let expected = sign(&key.bytes, id, stamp, body);",
     {"input or output"}),
    ("alphabet", "`/` is written as `3`", L, "(n > 62) as u8 * 3", "(n > 62) as u8 * 7",
     {"letter-returns"}),
    ("short-key", "a key may have 15 bytes", L, "if bytes.len() < 16 || bytes.len() > 64 {", "if bytes.len() < 15 || bytes.len() > 64 {",
     {"impl-Key-from_bytes-returns-clause-only"}),
    ("long-key", "a key may have 65 bytes", L, "if bytes.len() < 16 || bytes.len() > 64 {", "if bytes.len() < 16 || bytes.len() > 65 {",
     {"impl-Key-from_bytes-returns-clause-only"}),
    ("no-key", "a verifier may have no key", L, "if keys.is_empty() || keys.len() > 4 {", "if keys.len() > 4 {",
     {"impl-Verifier-new-returns-clause-only"}),
    ("five-keys", "a verifier may have 5 keys", L, "if keys.is_empty() || keys.len() > 4 {", "if keys.is_empty() || keys.len() > 5 {",
     {"impl-Verifier-new-returns-clause-only"}),
    ("tolerance", "the tolerance has no limit", L, "if tolerance > 3600 {", "if tolerance > 3600 && false {",
     {"impl-Verifier-new-returns-clause-only"}),
    ("no-verifier", "no settings are good", L, "if tolerance > 3600 {", "if tolerance > 3600 || true {",
     {"impl-Verifier-new-returns-then-clause-all"}),
    ("no-secret", "no secret is good", L, "        Key::from_bytes(bytes)\n", "        let _ = bytes;\n        None\n",
     {"impl-Key-from_secret-returns-clause-all"}),
    ("loose-secret", "a secret that is no good base64 gives a key", L, "        if !same(&again, secret) {", "        if !same(&again, secret) && false {",
     {"impl-Key-from_secret-returns-clause-only"}),
    ("bad-six", "`+` is read as another letter", L, "        62\n    } else if c == 47", "        61\n    } else if c == 47",
     {"six-returns-clause-back"}),
    ("bad-read", "the last byte of a key is read wrong", L, "    bytes.push(c % 4 * 64 + d);\n    bytes\n", "    bytes.push(c % 4 * 64 + d / 2);\n    bytes\n",
     {"decode-returns"}),
    ("sign-dot", "`sign` takes any identifier", L, "        if !good_id(id) {\n", "        if !good_id(id) && false {\n",
     {"impl-Key-sign-returns-clause-only"}),
    ("sign-time", "`sign` takes any time", L, "if seconds(stamp).is_none() {", "if seconds(stamp).is_none() && false {",
     {"impl-Key-sign-returns-clause-only"}),
    ("sign-nothing", "`sign` signs nothing", L, "        Some(sign(&self.bytes, id, stamp, body))\n", "        None\n",
     {"impl-Key-sign-returns-clause-all"}),
    ("other-key", "the identifier is the key", L, "HmacSha256::new(key)", "HmacSha256::new(id)",
     {"sign-finish-allowed", "sign-returns", "sign-update-2-allowed", "sign-update-3-allowed", "sign-update-4-allowed", "sign-update-5-allowed", "sign-update-allowed"}),
    ("no-id", "the identifier is not signed", L, "    mac.update(id);\n", "    mac.update(&[]);\n",
     {"sign-finish-allowed", "sign-returns", "sign-update-2-allowed", "sign-update-3-allowed", "sign-update-4-allowed", "sign-update-5-allowed"}),
    ("no-body", "the body is not signed", L, "    mac.update(body);\n", "    mac.update(&[]);\n",
     {"sign-finish-allowed", "sign-returns"}),
    ("version", "a signature starts with `v2,`", L, "    out.push(49);\n", "    out.push(50);\n",
     {"written-returns"}),
    ("other-id", "the event holds the time and not the identifier", L, "id: id.to_vec()", "id: stamp.to_vec()",
     {"impl-Verifier-verify_named-returns-clause-all", "impl-Verifier-verify_named-returns-clause-only"}),
    ("other-sent", "the event holds the caller's clock and not the time", L, "sent, body })", "sent: now, body })",
     {"impl-Verifier-verify_named-returns-clause-all", "impl-Verifier-verify_named-returns-clause-only"}),
    ("other-body", "the event holds no body", L, "sent, body })", "sent, body: &body[..0] })",
     {"impl-Verifier-verify_named-returns-clause-all", "impl-Verifier-verify_named-returns-clause-only"}),
    ("endless", "the compare does not end", L, "        i += 1;\n", "        i += 0;\n",
     {"same-loop-i-preserved", "same-loop-i-smaller"}),
    ("one-dot", "the statement signs no full stop after the time, so that a text can be cut in two ways", "specs/Lib.antt", "(stamp ++ (46 ∷ body))", "(stamp ++ body)",
     {"message-unique", "svix-signature"}),
    ("any-id", "the statement about one cut does not ask for an identifier without a full stop", "specs/Unique.antt", "    → no_dot id ≡ true → no_dot id' ≡ true → digits", "    → no_dot id ≡ true → no_dot id ≡ true → digits",
     {"message-unique"}),
    ("statement", "`/` is another letter in the statement itself", "specs/Lib.antt", "(cond (eqb n 62) 43 47)", "(cond (eqb n 62) 43 95)",
     {"alphabet", "svix-signature"}),
]


# Lines that are added to the example program, and the error that they have to give.
FORGED = [
    ("event", "fn forged() -> Event<'static> { Event { id: Vec::new(), sent: 0, body: b\"\" } }", "`Event` has no visible field `id`"),
    ("verifier", "fn forged() -> Verifier { Verifier { keys: Vec::new(), tolerance: 0, largest: 0 } }", "`Verifier` has no visible field `keys`"),
    ("key", "fn forged() -> Key { Key { bytes: Vec::new() } }", "`Key` has no visible field `bytes`"),
    ("read-key", "fn forged(k: &Key) -> usize { k.bytes.len() }", "`&Key` has no visible field `bytes`"),
    ("print-key", "fn forged(k: &Key) { println!(\"{:?}\", k); }", "`Key` doesn't implement `Debug`"),
    ("print-verifier", "fn forged(v: &Verifier) { println!(\"{:?}\", v); }", "`Verifier` doesn't implement `Debug`"),
    ("bytes-as-key", "fn forged(b: Vec<u8>) { let _ = Verifier::new(vec![b], 300, 1); }", "expected `Key`, found `Vec<u8, Global>`"),
    ("nothing", "fn forged(e: &Event) -> u64 { e.sent() }", None),
]


# Bugs that the proof of the library lets pass, since they are in the statement itself, or in the order and the time of the
# work. The witness (which reads the contracts) or the tests have to see them: (name, what it does, the edits, what sees it).
OLD = "    if now > sent && now - sent > tolerance {\n        return Answer::Refused(Reason::TooOld);\n    }\n"
SIZE = "    if signatures.len() > 4096 || body.len() > largest {\n        return Answer::Refused(Reason::TooLarge);\n    }\n"
ID = "    if !good_id(id) {\n        return Answer::Refused(Reason::BadId);\n    }\n"
KEYS = "    if one_key(keys, &all, id, stamp, body) {"
ONLY = "self.now.largest headers.now body.now now\n                e.id e.sent\n                × (e.body ≡ body)"
SEEN = [
    ("says-less", "the contract of `verify` is silent about the body", [(L, "→ specs.Verified specs.webhook " + "self.now.keys self.now.tolerance " + ONLY, "→ specs.Verified specs.webhook " + "self.now.keys self.now.tolerance " + ONLY.replace("\n                × (e.body ≡ body)", ""))],
     "witness", "`body_is_the_one_that_came`"),
    ("says-less-svix", "the contract of `verify_svix` is silent about the body", [(L, "→ specs.Verified specs.svix " + "self.now.keys self.now.tolerance " + ONLY, "→ specs.Verified specs.svix " + "self.now.keys self.now.tolerance " + ONLY.replace("\n                × (e.body ≡ body)", ""))],
     "witness", "`svix_body_is_the_one_that_came`"),
    ("no-dash", "the code and the statement refuse `-` in an identifier", [
        (L, "        if b == 46 {", "        if b == 46 || b == 45 {"), (S, "cond (eqb x 46) false (no_dot xs)", "cond (eqb x 46 || eqb x 45) false (no_dot xs)"), (S, "ltb, ◌&&◌,", "ltb, ◌&&◌, ◌||◌,")],
     "test", "each_character"),
    ("time-before-id", "the time is read before the identifier is checked", [(L, ID, ""), (L, OLD, ID + OLD)], "test", "order_of_reasons"),
    ("size-after", "the size is looked at after the HMAC", [(L, SIZE, ""), (L, KEYS, KEYS.replace("if ", "let good = ").replace(" {", ";") + "\n" + SIZE + "    if good {")], "test", "refused_at_once"),
    ("window-after", "an old message is refused after the HMAC", [(L, OLD, ""), (L, KEYS, KEYS.replace("if ", "let good = ").replace(" {", ";") + "\n" + OLD + "    if good {")], "test", "refused_at_once"),
    ("first-key", "the keys after the one that fits are not tried", [(L, "        if one_of(pieces, &expected) {\n            found = true;\n", "        if one_of(pieces, &expected) {\n            return true;\n")], "test", "all_keys"),
    ("first-piece", "the signatures after the good one are not tried", [(L, "        if same(piece, expected) {\n            found = true;\n", "        if same(piece, expected) {\n            return true;\n")], "test", "all_letters"),
    ("first-letter", "the compare stops at the first wrong byte", [(L, "        diff |= a[i] ^ b[i];\n", "        if a[i] != b[i] {\n            return false;\n        }\n        diff |= a[i] ^ b[i];\n")], "test", "all_letters"),
]


def stop(why):
    print("cannot run:", why); sys.exit(2)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def compiler(args, work):
    if args.compiler:
        folder = Path(args.compiler).resolve(); sums = folder / "SHA256SUMS"
        if not sums.is_file() or sha256(sums) != SUMS:
            stop(f"{folder} is not the package of {VERSION}")
        for line in sums.read_text().splitlines():
            want, name = line.split(" *", 1)
            if not (folder / name).is_file() or sha256(folder / name) != want:
                stop(f"{folder / name} is not the file of the release")
        return folder, f"{folder}, each file checked against SHA256SUMS ({SUMS})"
    archive = Path(args.archive).resolve() if args.archive else work / "rattle-x86_64-linux.tar.xz"
    if not args.archive and not archive.is_file():
        print("downloading", URL, flush=True)
        part = archive.with_suffix(".part")
        with urllib.request.urlopen(URL, timeout=60) as source, open(part, "wb") as out:
            shutil.copyfileobj(source, out, 1 << 20)
        part.rename(archive)
    if not archive.is_file() or sha256(archive) != ARCHIVE:
        stop(f"{archive} does not have the SHA-256 {ARCHIVE}")
    folder = work / "compiler"; shutil.rmtree(folder, ignore_errors=True)
    with tarfile.open(archive) as t:
        t.extractall(folder, filter="data")
    return folder / "rattle-x86_64-linux", f"{URL if not args.archive else archive}, SHA-256 {ARCHIVE}"


# A step that takes longer than this, in seconds, is stopped, and so does not count as expected.
LONGEST = 3600


def main():
    p = argparse.ArgumentParser(description="Proves signed-webhook again, and plants bugs that must be refused.")
    p.add_argument("--work", default="replay-work"); p.add_argument("--results", default="replay-results")
    p.add_argument("--archive"); p.add_argument("--compiler"); p.add_argument("--jobs", default="1")
    some = p.add_mutually_exclusive_group(); some.add_argument("--no-bugs", action="store_true", help="leave out the planted bugs, which take most of the time")
    some.add_argument("--only-bugs", metavar="K/N", help="only the K-th of N parts of the planted bugs; 0/1 only fetches the compiler")
    args = p.parse_args(); which, parts = 0, 0
    if args.only_bugs is not None:
        if not re.fullmatch(r"0/1|[1-9]\d?/[1-9]\d?", args.only_bugs): p.error("--only-bugs takes K/N, as 1/3")
        which, parts = (int(x) for x in args.only_bugs.split("/"))
        if which > parts or parts > len(BUGS): p.error(f"--only-bugs takes K/N with K at most N, and N at most {len(BUGS)}")
    for folder in (Path(args.work).resolve(), Path(args.results).resolve()):
        if any(folder.is_relative_to(ROOT / part) for part in PARTS): p.error(f"{folder} would be copied with the package: take another folder")
    if sys.version_info < (3, 11, 4): stop("this needs Python 3.11.4 or newer")
    if platform.system() != "Linux" or platform.machine() != "x86_64": stop("this needs Linux on x86-64")
    work, results = Path(args.work).resolve(), Path(args.results).resolve()
    work.mkdir(parents=True, exist_ok=True); results.mkdir(parents=True, exist_ok=True)
    try:
        kit, origin = compiler(args, work)
    except (OSError, tarfile.TarError) as error:
        stop(error)
    summary, wrong = [], 0
    # What `prove` keeps from one run to the next goes into a folder that is empty now, so nothing comes from before.
    home = work / "home"; shutil.rmtree(home, ignore_errors=True); home.mkdir()
    os.environ.update(HOME=str(home), XDG_CACHE_HOME=str(home / "cache"), XDG_DATA_HOME=str(home / "data"), PYTHONDONTWRITEBYTECODE="1")

    def say(line):
        print(line, flush=True); summary.append(line)
        (results / "summary.txt").write_text("\n".join(summary) + "\n")

    def run(name, folder, command):
        start = time.time()
        with open(results / f"{name}.txt", "w+", errors="replace") as out:
            out.write(f"$ {' '.join(command)}\n"); out.flush()
            child = subprocess.Popen(command, cwd=folder, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
            timer = threading.Timer(LONGEST, os.killpg, (child.pid, signal.SIGKILL)); timer.start()
            _, status, usage = os.wait4(child.pid, 0); timer.cancel(); child.returncode = os.waitstatus_to_exitcode(status)
            seconds, peak = time.time() - start, usage.ru_maxrss / 1e6
            out.seek(0); text = out.read().split("\n", 1)[1]; out.seek(0, 2)
            out.write(f"[exit status {child.returncode}, {seconds:.1f} s, largest process {peak:.1f} GB]\n")
        return child.returncode, text, seconds, peak

    def check(name, folder, command, good):
        nonlocal wrong
        code, out, seconds, peak = run(name, folder, command); ok = good(code, out); wrong += not ok
        say(f"{'as expected' if ok else 'NOT AS EXPECTED':15} {seconds:6.1f} s {peak:4.1f} GB  {name}: exit status {code}")

    def fresh():
        copy = work / "copy"; shutil.rmtree(copy, ignore_errors=True); copy.mkdir()
        for part in PARTS:
            if (ROOT / part).is_file(): shutil.copyfile(ROOT / part, copy / part)
            else: shutil.copytree(ROOT / part, copy / part, ignore=shutil.ignore_patterns("target"))
        return copy

    # A proof can also break because the bug renames a fact that it uses (`has no field`). That says nothing about the bug,
    # so it does not count as a refusal.
    def stopped(text, folder):
        """The goals that no proof answers, and the theorems that hold an error."""
        found = {f"{function}-{goal}" for function, goals in re.findall(r"error: `([\w-]+)` has goals.*?\n(.*?)(?=\nerror|\nfound|\Z)", text, re.S)
                 for goal in re.findall(r"^\s+goal ([A-Za-z0-9_-]+), line \d+", goals, re.M)}
        if "which may do any IO" in text: found.add("input or output")
        for file, line in set(re.findall(r"((?:(?:sha256|hmac)/)?(?:proofs|specs)/\w+\.antt):(\d+)", text)):
            above = (folder / file).read_text().splitlines()[:int(line)]
            names = [m.group(1) for m in (re.match(r"(?:abbrev )?(?:pub )?([\w-]+)(?: \{[^}]*\})* :", l) for l in above) if m]
            if names: found.add(names[-1])
        return found

    def mine(bugs):
        return [] if args.no_bugs else bugs if not parts else [b for i, b in enumerate(bugs) if which and i % parts == which - 1]

    rattle = [sys.executable, str(kit / "cargo-rattle")]; prove = [*rattle, "prove", "-j", args.jobs]
    say(f"compiler: {origin}")
    say("version: " + run("version", work, [*rattle, "--version"])[1].strip())
    say(f"system: {platform.platform()}, Python {platform.python_version()}")
    for part in PARTS:
        for f in sorted((ROOT / part).rglob("*")) or [ROOT / part]:
            if f.is_file() and "target" not in f.relative_to(ROOT).parts: say(f"source: {sha256(f)}  {f.relative_to(ROOT)}")

    copy = fresh(); library, program = copy, copy / "example"
    if not args.only_bugs:
        check("check", library, [*rattle, "check"], lambda c, o: c == 0)
        check("test", library, [*rattle, "test", "--", "--test-threads", "1"], lambda c, o: c == 0 and "test result: ok. 6 passed; 0 failed" in o and "test result: ok. 20 passed; 0 failed" in o and "test result: ok. 3 passed; 0 failed" in o)
    if not args.only_bugs or which:
        check("prove-library", library, prove, lambda c, o: c == 0 and PROVED in o)
        # Preview 4 doesn't find the name of a function in `impl<'a> Event<'a>`, so it lists these three as unproved. Main does.
        check("status-library", library, [*rattle, "status"], lambda c, o: c == 0 and "\n35 proved, 0 proved up to assumptions, 3 unproved" in o
              and set(re.findall(r"^\s+unproved\s+(\S+)", o, re.M)) == {f"signed_webhook::Event::{name}" for name in ("id", "sent", "body")}
              and len(re.findall(r"the proof names no function `impl-Event-(?:id|sent|body)`", o)) == 3)
        kept = work / "kept"; shutil.rmtree(kept, ignore_errors=True); shutil.copytree(library, kept, ignore=lambda folder, names: USERS if Path(folder) == library else ())
    if not args.only_bugs:
        check("prove-program", program, prove, lambda c, o: c == 0 and (PROVED + ", `example`") in o and "Made the proved program" in o)
        check("status-program", program, [*rattle, "status"],
              lambda c, o: c == 0 and bool(re.search(r"^\s+proved\s+example::status\s", o, re.M)) and " 0 unproved" in o)
        check("prove-witness", copy / "witness", prove, lambda c, o: c == 0 and PROVED + ", `witness`" in o)
        binary = program / "target/prove/bin/example"
        if binary.is_file():
            check("run-program", program, [str(binary)], lambda c, o: c == 0 and o.splitlines() == PRINTED)
        else:
            wrong += 1; say("NOT AS EXPECTED          run-program: there is no proved program")

        # What a program outside the package must not be able to do. The last line is the control: it is allowed.
        main = (program / "src/main.rt").read_text()
        for name, line, error in FORGED:
            (program / "src/main.rt").write_text(main + line + "\n")
            check(f"forged-{name}", program, [*rattle, "check"], lambda c, o: error in o and c == 101 if error else c == 0)
        (program / "src/main.rt").write_text(main)

    def back():
        """The package as it was proved with no bug; the packages that use it stay."""
        for p in library.iterdir():
            if p.name not in USERS: shutil.rmtree(p) if p.is_dir() else p.unlink()
        shutil.copytree(kept, library, dirs_exist_ok=True)

    # Each bug starts from the two crates below, proved here with no bug: `prove` keeps what has not changed.
    for name, what, file, old, new, expected in mine(BUGS):
        source = (ROOT / file).read_text()
        if source.count(old) != 1: stop(f"the text of the bug `{name}` is not in {file} exactly once")
        back(); (library / file).write_text(source.replace(old, new))
        code, out, seconds, peak = run(f"bug-{name}", library, prove); seen = stopped(out, library)
        ok = code == 101 and "has no field" not in out and "Proved" not in out and seen == expected; wrong += not ok
        say(f"{'refused' if ok else 'NOT AS EXPECTED':15} {seconds:6.1f} s {peak:4.1f} GB  bug `{name}` ({what}): {', '.join(sorted(seen)) or 'nothing named'}")
    for name, what, edits, by, sign in mine(SEEN):
        back()
        for file, old, new in edits:
            source = (library / file).read_text()
            if source.count(old) != 1: stop(f"the text of the bug `{name}` is not in {file} exactly once")
            (library / file).write_text(source.replace(old, new))
        passes, _, seconds, peak = run(f"bug-{name}-proof", library, prove); folder = copy / "witness" if by == "witness" else library
        code, out, more, _ = run(f"bug-{name}", folder, prove if by == "witness" else [*rattle, "test", "--", "--test-threads", "1"])
        failed = set(re.findall(r"^test ([\w:]+) \.\.\. FAILED", out, re.M)) if by == "test" else set(re.findall(r"^error: (`\w+`) has goals", out, re.M))
        ok = passes == 0 and code != 0 and failed == {sign}; wrong += not ok
        say(f"{'seen' if ok else 'NOT AS EXPECTED':15} {seconds + more:6.1f} s {peak:4.1f} GB  bug `{name}` ({what}): the proof ends with {passes}, the {by} with {code}: {', '.join(sorted(failed)) or 'nothing named'}")
    if args.no_bugs: say("the planted bugs were left out")
    if args.only_bugs: say(f"only part {args.only_bugs} of the planted bugs: {len(mine(BUGS))} of {len(BUGS)}, and {len(mine(SEEN))} of {len(SEEN)} that the proof lets pass")
    say("everything as expected" if not wrong else f"{wrong} not as expected")
    sys.exit(bool(wrong))


if __name__ == "__main__":
    main()

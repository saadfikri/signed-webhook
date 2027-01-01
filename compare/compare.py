#!/usr/bin/env python3
"""compare.py JUDGE COUNT [--seed N] [--processes N] [--quiet] [--large]: gives COUNT messages, most of them changed, to `Verifier`
and to the published libraries of Standard Webhooks for Python and JavaScript, and compares.

Checked for each message: `Verifier` gives the answer and the time that `expected` gives below, which is written from the
text of the standard and the limits of README.md; what `Verifier` accepts both libraries accept; where the answers differ,
the message is outside the limits of README.md; and the three signatures of the message before it was changed are the same
bytes. --large takes bodies of up to 1 MiB. Exit status 0 if all of it holds, else 1.
"""
import argparse, base64, collections, datetime, hashlib, hmac, multiprocessing, os, random, re, struct, subprocess, sys, tempfile, time, uuid
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE / "python"))
from standardwebhooks import webhooks
CLOCK = [0]


class Clock(datetime.datetime):
    @classmethod
    def now(cls, tz=None): return cls.fromtimestamp(CLOCK[0], tz)


webhooks.datetime = Clock
NAMES = ("webhook-id", "webhook-timestamp", "webhook-signature")
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def new_id(r):
    """As services write them: `msg_` and letters, a UUID, `evt-` and digits, or any visible characters but the full stop."""
    kind = r.randrange(4)
    if kind == 0: return "msg_" + "".join(r.choices(LETTERS[:62], k=r.randrange(28)))
    if kind == 1: return str(uuid.UUID(int=r.getrandbits(128), version=4))
    if kind == 2: return f"evt-{r.randrange(10 ** 9)}"
    return "".join(r.choices([chr(c) for c in range(33, 127) if c != 46], k=r.randrange(1, 40)))


def mac(key, id, stamp, body):
    return "v1," + base64.b64encode(hmac.new(key, b".".join((id.encode(), stamp.encode(), body)), hashlib.sha256).digest()).decode()


def expected(now, keys, headers, body):
    found = []
    for name in NAMES:
        all = [v for n, v in headers if re.fullmatch(name, n, re.I | re.A)]
        if len(all) != 1: return "r" if all else "m", 0
        found += all
    id, stamp, list = found
    if len(list.encode()) > 4096 or len(body) > 1048576: return "l", 0
    if not 1 <= len(id.encode()) <= 256 or "." in id: return "i", 0
    if not re.fullmatch("[0-9]{1,20}", stamp) or int(stamp) > 999999999999: return "t", 0
    if now - int(stamp) > 300: return "o", 0
    if int(stamp) - now > 300: return "n", 0
    if {mac(k, id, stamp, body) for k in keys} & set(list.split(" ")): return "A", int(stamp)
    return "s", 0


def change(r, m):
    """Changes one thing. `m`: now, keys, headers (pairs), body."""
    h, n = m["headers"], len(m["headers"]); i = r.randrange(n) if n else 0; what = r.randrange(24)
    def value(f):
        if n: h[i] = (h[i][0], f(h[i][1]))
    def byte(t):
        if not t: return "x"
        j = r.randrange(len(t)); return t[:j] + r.choice((chr(r.randrange(33, 127)), chr(ord(t[j]) ^ 1), "", t[j] * 2, " ", ".", ",", "\u00e9")) + t[j + 1:]
    if what < 4 and m["body"]:
        b = bytearray(m["body"]); j = r.randrange(len(b)); b[j] ^= 1 << r.randrange(8); m["body"] = bytes(b)
    elif what == 4: m["body"] += bytes([r.randrange(256)])
    elif what == 5: m["body"] = m["body"][:-1]
    elif what < 10: value(byte)
    elif what == 10 and n: h.pop(i)
    elif what == 11 and n: h.insert(r.randrange(n + 1), h[i])
    elif what == 12 and n: h.insert(r.randrange(n + 1), (h[i][0].upper(), h[r.randrange(n)][1]))
    elif what == 13: m["now"] = max(0, m["now"] + r.choice((1, -1, 2, -2, 300, -300, 301, -301, 10**9, -10**9)))
    elif what == 14: m["keys"] = [r.randbytes(len(k)) for k in m["keys"]]
    elif what == 15: m["keys"] = m["keys"][1:] or m["keys"]
    elif what == 16 and n > 2: j = r.randrange(n); a, b = h[i], h[j]; h[i], h[j] = (a[0], b[1]), (b[0], a[1])
    elif what == 17: value(lambda t: r.choice(("+", " ", "0", "-", "v1,", "v1a,", "\t")) + t)
    elif what == 18: value(lambda t: t + r.choice((".0", " ", "0", "e0", "=", ",", " v1,", "\n", ".9")))
    elif what == 19: value(lambda t: r.choice(("", "0", "1e400", "nan", "inf", "v1," + "A" * 43 + "=", "18446744073709551616", "a" * 257, " " * 4097)))
    elif what == 20: value(lambda t: t.replace("=", "") if r.random() < .5 else re.sub(r"(.)=$", lambda g: LETTERS[LETTERS.find(g[1]) ^ 1] + "=", t))
    elif what == 21: value(lambda t: t.swapcase())
    elif what == 22 and len(h) > 2:
        # The same signed text, cut in another place: the time goes into the identifier.
        d = {k.lower(): j for j, (k, _) in enumerate(h)}
        if all(x in d for x in NAMES):
            a, b = h[d[NAMES[0]]], h[d[NAMES[1]]]
            if b"." in m["body"]:
                t, m["body"] = m["body"].split(b".", 1)
                h[d[NAMES[0]]] = (a[0], a[1] + "." + b[1]); h[d[NAMES[1]]] = (b[0], t.decode("latin1"))
    elif what == 23: value(lambda t: t + " " + t)


def message(r, large=False):
    now = r.choice((1_735_689_600, r.randrange(400, 4_000_000_000)))
    keys = [r.randbytes(r.choice((16, 24, 32, 63, 64))) for _ in range(r.choice((1, 1, 2, 3, 4)))]
    id = new_id(r); stamp = str(now + r.choice((0, r.randrange(-300, 301), 300, -300)))
    body = r.choice((b"", b'{"event_type":"ping"}', str(now).encode() + b".hello", r.randbytes(r.randrange(200))))
    if large: body = r.randbytes(min(1048576, int(2 ** r.uniform(0, 20.01))))
    good = mac(keys[0], id, stamp, body); list = [mac(r.choice(keys), id, stamp, body)] + [r.choice(("v1," + "A" * 43 + "=", "v1a,x", "", "v2a," + good[3:])) for _ in range(r.choice((0, 0, 1, 2)))]
    r.shuffle(list)
    headers = [(r.choice((n, n, n.title(), n.upper())), v) for n, v in zip(NAMES, (id, stamp, " ".join(list)))] + r.choice(([], [("content-type", "application/json")]))
    r.shuffle(headers); return {"now": now, "keys": keys, "headers": headers, "body": body}, (id, stamp, body, good)


def field(b): return struct.pack(">I", len(b)) + b


def outside(letter, headers):
    """Whether the message is outside the limits of README.md, by the answer that `expected` gives, or its time has zeros
    in front. There the answers may differ, and nowhere else."""
    return letter in "rlit" or any(re.fullmatch("0[0-9]+", v) for n, v in headers if n.lower() == NAMES[1])


def batch(job):
    judge, seed, count, large = job; r = random.Random(seed); made, data = [], []
    for _ in range(count):
        m, base = message(r, large)
        for _ in range(r.choice((0, 1, 1, 1, 1, 2, 2, 3))): change(r, m)
        made.append((m, base))
        data.append(struct.pack(">QI", m["now"], len(m["keys"])) + b"".join(map(field, m["keys"])) + struct.pack(">I", len(m["headers"]))
            + b"".join(field(n.encode()) + field(v.encode()) for n, v in m["headers"]) + field(m["body"]) + field(base[0].encode()) + field(base[1].encode()) + field(base[2]))
    data = b"".join(data); seen, wrong = collections.Counter(), []
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "in").write_bytes(data)
        ours = subprocess.run([judge], input=data, capture_output=True, check=True).stdout
        subprocess.run(["node", HERE / "judge.mjs", Path(d) / "in", Path(d) / "out"], check=True); js = (Path(d) / "out").read_text("latin1")
    if len(ours) != 56 * count or len(js) != 48 * count: return seen, [f"seed {seed}: {len(ours)} and {len(js)} bytes for {count} messages"]
    for n, (m, (id, stamp, body, _)) in enumerate(made):
        good = mac(m["keys"][0], id, stamp, body)  # the keys may have changed
        o = ours[56 * n:56 * n + 56]; j = js[48 * n:48 * n + 48]; letter, sent = chr(o[0]), int.from_bytes(o[1:9], "big")
        CLOCK[0] = m["now"]; py = "-"; h = dict(m["headers"])
        for k in m["keys"]:
            try: webhooks.Webhook(k).verify(m["body"], h, json_parse=False); py = "A"; break
            except webhooks.WebhookVerificationError: pass
        want = expected(m["now"], m["keys"], m["headers"], m["body"]); seen["answer " + letter] += 1
        signed = webhooks.Webhook(m["keys"][0]).sign(id, datetime.datetime.fromtimestamp(int(stamp), datetime.timezone.utc), body)
        if (letter, sent) != want: wrong.append(f"seed {seed} message {n}: {letter} {sent}, expected {want}: {m}")
        if letter == "A" and (py, j[0]) != ("A", "A"): wrong.append(f"seed {seed} message {n}: accepted, but not by both libraries: {m}")
        if not o[9:].decode() == j[1:] == signed == good: wrong.append(f"seed {seed} message {n}: signatures {o[9:]} {j[1:]} {signed}")
        if letter != "A" and "A" in (py, j[0]):
            if outside(letter, m["headers"]): seen["answers differ, outside the limits of README.md"] += 1
            else: wrong.append(f"seed {seed} message {n}: the answers differ inside the limits: {letter} {m}")
    return seen, wrong


def main():
    p = argparse.ArgumentParser(); p.add_argument("judge"); p.add_argument("count", type=int); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--processes", type=int, default=4); p.add_argument("--quiet", action="store_true"); p.add_argument("--large", action="store_true"); a = p.parse_args()
    if a.count < 1: p.error("COUNT is 1 or more")
    start = time.time(); size = 200 if a.large else 20000
    jobs = [(str(Path(a.judge).resolve()), a.seed * 1_000_000 + i, min(size, a.count - i * size), a.large) for i in range((a.count + size - 1) // size)]
    total, wrong = collections.Counter(), []
    with multiprocessing.Pool(a.processes) as pool:
        for done, (seen, bad) in enumerate(pool.imap_unordered(batch, jobs), 1):
            total += seen; wrong += bad
            if done % 50 == 0: print(f"{done} of {len(jobs)} batches, {len(wrong)} wrong, {time.time() - start:.0f} s", flush=True)
    print(f"{a.count} messages, seed {a.seed}, {time.time() - start:.0f} s")
    for name, n in sorted(total.items()): print(f"{n:10}  {name}")
    for w in wrong[:1 if a.quiet else 20]: print("WRONG", w[:1500])
    if a.count >= 20000: wrong += [f"never seen: {x}" for x in "Alimnorst" if not total["answer " + x]]
    print(f"{len(wrong)} wrong"); sys.exit(bool(wrong))


if __name__ == "__main__": main()

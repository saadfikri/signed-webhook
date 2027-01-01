#!/usr/bin/env python3
"""trials.py SERVER [KILLS]: starts the example server and tries what goes wrong in real life. Exit status 0 if all holds.

- a request cut after each byte leaves nothing, and the server still answers;
- a request that comes byte by byte is taken;
- the file cut after each byte, as by a crash, then a new start, and each message sent again: one line for each message;
- the same message from 8 connections at once: one line;
- the server killed KILLS times while messages come, and each sender sends again until it gets 200: one line for each
  message, and each message that got 200 is there;
- a message that is signed anew, and an old request sent again later, leave one line, also after the first is too old;
- silent connections do not hold up the others;
- a file of somebody else is refused and not changed, also one line without an end; an empty file is taken;
- a secret with an end of line or a space gets a message that says so;
- a second server on the same file does not start, and harms nothing; a write that fails stops the server, and a new start is right;
- what is no good request gets its status, and no output shows a key or a signature.
"""
import base64, collections, hashlib, hmac, os, random, resource, signal, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
SERVER = str(Path(sys.argv[1]).resolve()); KILLS = int(sys.argv[2]) if len(sys.argv) > 2 else 200
KEYS = [b"0123456789abcdef", b"another key, another key"]; SECRET = ",".join("whsec_" + base64.b64encode(k).decode() for k in KEYS)
WORK = Path(tempfile.mkdtemp()); FILE = WORK / "inbox"; LOG = WORK / "log"; bad = 0


def port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


class Server:
    def __init__(self, tolerance=300, most=None):
        self.port = port(); self.log = open(os.devnull if most else LOG, "ab")  # `most` would limit the log too
        self.p = subprocess.Popen([SERVER, f"127.0.0.1:{self.port}", str(FILE), str(tolerance)], env={"WEBHOOK_SECRET": SECRET}, stdout=self.log, stderr=self.log, restore_signals=False,
            preexec_fn=most and (lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (most, most))))
        end = time.time() + 20
        while True:
            try: socket.create_connection(("127.0.0.1", self.port), 1).close(); return
            except OSError:
                if self.p.poll() is not None or time.time() > end: raise SystemExit("the server did not start: " + LOG.read_text()[-300:])
                time.sleep(.002)
    def kill(self): self.p.send_signal(signal.SIGKILL); self.p.wait(); self.log.close()


def request(id, body=b"{}", key=KEYS[0], stamp=None, extra=b""):
    stamp = str(stamp if stamp is not None else int(time.time()))
    s = "v1," + base64.b64encode(hmac.new(key, f"{id}.{stamp}.".encode() + body, hashlib.sha256).digest()).decode()
    return f"POST /hook HTTP/1.1\r\nHost: x\r\nWebhook-Id: {id}\r\nWebhook-Timestamp: {stamp}\r\nWebhook-Signature: {s}\r\nContent-Length: {len(body)}\r\n".encode() + extra + b"\r\n" + body


def send(port, data, half=False):
    """The status, or None if no whole answer came."""
    try:
        with socket.create_connection(("127.0.0.1", port), 15) as s:
            s.sendall(data)
            if half: s.shutdown(socket.SHUT_WR)
            got = b""
            while chunk := s.recv(4096): got += chunk
        return (int(got[9:12]), got.split(b"\r\n\r\n", 1)[1]) if b"\r\n\r\n" in got else None
    except OSError: return None


def lines():
    def id(l):
        try: return bytes.fromhex(l.split(" ")[0]).decode()
        except ValueError: return "not a line: " + l[:20]
    return collections.Counter(id(l) for l in FILE.read_text().splitlines()[1:])


def ends(p):
    """The exit status, or None if it still runs."""
    try: return p.wait(10)
    except subprocess.TimeoutExpired: return None


def check(name, ok, more=""):
    global bad; bad += not ok; print(f"{'ok' if ok else 'WRONG':6}{name}{': ' + str(more) if more else ''}", flush=True)


s = Server(); now = int(time.time())
first = [send(s.port, request("m1")), send(s.port, request("m1")), send(s.port, request("m2", key=KEYS[1]))]
check("new, already here, and a second key", first == [(200, b"new"), (200, b"already here"), (200, b"new")], first)
cases = [("other key", request("x1", key=b"z" * 16), 401), ("too old", request("x2", stamp=now - 400), 401), ("too new", request("x3", stamp=now + 400), 401),
    ("identifier with a full stop", request("x.4"), 401), ("no signature", b"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 401), ("header twice", request("x5", extra=b"Webhook-Id: x5\r\n"), 401),
    ("GET", request("x6").replace(b"POST", b"GET", 1), 405), ("no length", b"POST / HTTP/1.1\r\n\r\n", 411), ("chunked", request("x7", extra=b"Transfer-Encoding: chunked\r\n"), 411),
    ("two lengths", request("x8", extra=b"Content-Length: 2\r\n"), 400), ("length +2", request("x9").replace(b"Length: 2", b"Length: +2"), 400), ("large body", b"POST / HTTP/1.1\r\nContent-Length: 1048577\r\n\r\n", 413),
    ("endless header", b"POST / HTTP/1.1\r\nA: " + b"a" * 20400, 431), ("header of 16385 bytes with its end", b"POST / HTTP/1.1\r\nA: " + b"a" * 16365 + b"\r\n\r\n", 431), ("header of 16384 bytes", b"POST / HTTP/1.1\r\nA: " + b"a" * 16364 + b"\r\n\r\n", 411), ("not UTF-8", b"POST / HTTP/1.1\r\nA: \xff\r\n\r\n", 400), ("space in a name", request("y1", extra=b"Webhook-Id : y1\r\n"), 400), ("a line feed alone", request("y2", extra=b"A: b\nTransfer-Encoding: chunked\r\n"), 400), ("a zero byte", request("y3", extra=b"A\0: b\r\n"), 400), ("noise", b"\1" + os.urandom(300).replace(b"\r\n", b"") + b"\r\n\r\n", 400)]
for name, data, want in cases: got = send(s.port, data); check(name, got is not None and got[0] == want, got)
big = send(s.port, request("big", os.urandom(1048576))); check("a body of 1048576 bytes", big == (200, b"new"), big)
check("what was refused left no line", set(lines()) == {"m1", "m2", "big"}, dict(lines()))
whole = request("cut"); answers = [send(s.port, whole[:i], half=True) for i in range(len(whole))]
check(f"a request cut after each of {len(whole)} bytes", set(answers) == {None} and "cut" not in lines() and send(s.port, whole) == (200, b"new"))
with socket.create_connection(("127.0.0.1", s.port), 15) as c:
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); data = request("slow")
    for i in range(len(data)): c.sendall(data[i:i + 1]); time.sleep(.002)
    got = c.recv(4096)
check("a request that comes byte by byte", got.startswith(b"HTTP/1.1 200") and got.endswith(b"new"), got)
with ThreadPoolExecutor(8) as pool: same = collections.Counter(pool.map(lambda _: send(s.port, request("race")), range(200)))
check("one message 200 times from 8 connections", same == {(200, b"new"): 1, (200, b"already here"): 199} and lines()["race"] == 1, dict(same)); s.kill()

FILE.unlink(); s = Server(); three = [f"n{i}" for i in range(3)]; [send(s.port, request(i)) for i in three]; s.kill(); full = FILE.read_bytes(); wrong = []
for cut in range(len(full) + 1):
    FILE.write_bytes(full[:cut]); s = Server(); got = [send(s.port, request(i)) for i in three]; s.kill()
    if lines() != dict.fromkeys(three, 1) or any(g is None or g[0] != 200 for g in got): wrong.append((cut, got))
check(f"the file cut after each of {len(full)} bytes", not wrong, wrong[:2])

def refused(secret=SECRET):
    """Starts a server that should not start: its exit status, or None if it runs, and what it says."""
    p = subprocess.Popen([SERVER, f"127.0.0.1:{port()}", str(FILE)], env={"WEBHOOK_SECRET": secret}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE); end = ends(p); p.kill(); return end, p.stderr.read()


head = full[:full.index(b"\n") + 1]
for name, data in [("one line without an end, a secret", SECRET.encode()), ("the same with an end", SECRET.encode() + b"\n"), ("64 hexadecimal digits without an end", os.urandom(32).hex().encode()),
    ("a line as of a message, and no first line", full[len(head):]), ("the first line with another letter", head.replace(b"m", b"n", 1) + full[len(head):]), ("one letter", b"x"), ("an end of line", b"\n"), ("noise", os.urandom(100000)),
    ("a good first line, then a line of somebody else", head + b"hello\n" + full[len(head):]), ("a time that is no number", head + b"6d31 soon 7b7d\n"), ("no time", head + b"6d31  7b7d\n"), ("a body that is not hexadecimal", head + b"6d31 1 zz\n"), ("four fields", head + b"6d31 1 7b7d 00\n"), ("two fields", head + b"6d31 1\n")]:
    FILE.write_bytes(data); then = FILE.stat().st_mtime_ns; got = refused()
    check(f"a file of somebody else: {name}", got[0] == 2 and FILE.read_bytes() == data and FILE.stat().st_mtime_ns == then and (b"left as it is" in got[1] or b"did not write" in got[1]), f"{got}, {FILE.stat().st_size} of {len(data)} bytes there")
FILE.write_bytes(b""); s = Server(); got = send(s.port, request("e1")); s.kill(); check("an empty file is taken", got == (200, b"new") and lines() == {"e1": 1} and FILE.read_bytes().startswith(head), got)
for name, secret in [("an end of line", SECRET + "\n"), ("an end of line of Windows", SECRET + "\r\n"), ("a space after the comma", SECRET.replace(",", ", "))]:
    got = refused(secret); check(f"a secret with {name}", got[0] == 2 and b"a space or an end of line" in got[1] and b"whsec_" not in got[1], got)

FILE.unlink(); s = Server(tolerance=3); t = int(time.time()); a = send(s.port, request("again", stamp=t)); time.sleep(4.2)
later = request("again", stamp=int(time.time())); b = send(s.port, later); time.sleep(2.2); send(s.port, request("other")); c = send(s.port, later)
check("signed anew after 4 s, and that sent again 2 s later, tolerance 3", (a, b, c) == ((200, b"new"), (200, b"already here"), (200, b"already here")) and lines()["again"] == 1, (a, b, c))
before = FILE.read_bytes(); second = subprocess.Popen([SERVER, f"127.0.0.1:{port()}", str(FILE)], env={"WEBHOOK_SECRET": SECRET}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE); end = ends(second); second.kill(); said = second.stderr.read()
check("a second server on the same file", end == 2 and b"another program" in said and FILE.read_bytes() == before, said)
check("only the owner can read the file", FILE.stat().st_mode & 0o777 == 0o600, oct(FILE.stat().st_mode)); s.kill()
FILE.unlink(); s = Server(); silent = [socket.create_connection(("127.0.0.1", s.port)) for _ in range(200)]; t = time.time(); got = send(s.port, request("quick")); t = time.time() - t
check("200 silent connections do not hold up the others", got == (200, b"new") and t < 2, f"{got} after {t:.2f} s"); [c.close() for c in silent]; time.sleep(.5)
silent = [socket.create_connection(("127.0.0.1", s.port)) for _ in range(300)]; time.sleep(.5); got = send(s.port, request("full")); [c.close() for c in silent]; time.sleep(1); after = send(s.port, request("full"))
check("with 300 it says 503, and is right afterwards", (got is None or got[0] == 503) and after == (200, b"new"), (got, after)); s.kill()
FILE.unlink(); s = Server(most=3000); got = [send(s.port, request(f"f{i}", b"x" * 400)) for i in range(5)]; end = ends(s.p); s.kill(); s = Server(); again = [send(s.port, request(f"f{i}", b"x" * 400)) for i in range(5)]
check("a write that fails", got == [(200, b"new")] * 3 + [None] * 2 and end == 1 and again == [(200, b"already here")] * 3 + [(200, b"new")] * 2 and set(lines().values()) == {1}, (got, end, again)); s.kill()

FILE.unlink(); s = Server(); a = send(s.port, request("r1")); old = FILE.rename(FILE.with_suffix(".old")); b = send(s.port, request("r2")); end = ends(s.p); s.kill(); there = old.read_bytes().count(b"\n") - 1; old.rename(FILE)
check("the file renamed while it runs: no 200, and it stops", a == (200, b"new") and b is None and end == 1 and there == 1, (a, b, end, there))
FILE.chmod(0o644); p = subprocess.Popen([SERVER, f"127.0.0.1:{port()}", str(FILE)], env={"WEBHOOK_SECRET": SECRET}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE); end = ends(p); p.kill(); said = p.stderr.read()
check("a file that others can read is refused", end == 2 and b"chmod 600" in said, said); FILE.chmod(0o600)

FILE.unlink(); s = Server(); box = [s]; done, stop, tries = [], threading.Event(), [0]
def sender(n):
    i = 0
    while not stop.is_set():
        id = f"k{n}-{i}"; i += 1
        while not (stop.is_set()):
            tries[0] += 1; got = send(box[0].port, request(id))
            if got and got[0] == 200: done.append(id); break
            time.sleep(.001)
threads = [threading.Thread(target=sender, args=(n,)) for n in range(8)]; [t.start() for t in threads]; r = random.Random(1)
for _ in range(KILLS): time.sleep(r.uniform(.01, .08)); box[0].kill(); box[0] = Server()
stop.set(); [t.join() for t in threads]; box[0].kill(); box[0] = Server(); box[0].kill(); there = lines()
check(f"killed {KILLS} times", len(done) > KILLS and all(there[i] == 1 for i in done) and max(there.values()) == 1, f"{len(done)} messages got 200, {tries[0]} were sent, {len(there)} lines, most for one message {max(there.values())}")
log = LOG.read_bytes(); hidden = [*KEYS, *(base64.b64encode(k) for k in KEYS), b"v1,", *(k.hex().encode() for k in KEYS), *(", ".join(map(str, k)).encode() for k in KEYS)]
check("the output shows no key and no signature", not any(h in log for h in hidden), f"{len(log)} bytes of output"); print("all as expected" if not bad else f"{bad} wrong"); sys.exit(bool(bad))

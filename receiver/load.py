#!/usr/bin/env python3
"""load.py SERVER SECONDS [PER_SECOND]: 8 connections at a time send good, changed and repeated messages to the example
server. Each answer is checked, and the memory of the server is written down every 10 seconds. The server keeps each
identifier, so new messages come only in the first half. In the second half a message that is good is an old one,
signed anew. Exit status 0 if no answer was wrong, if the medians of the last two quarters differ by at most 5 %, and
if the first half took at most 200 bytes for each new message (if there are 50000 or more: the start also takes
memory).
"""
import base64, hashlib, hmac, os, platform, random, socket, statistics, subprocess, sys, tempfile, threading, time
from pathlib import Path
SERVER = str(Path(sys.argv[1]).resolve()); SECONDS = int(sys.argv[2]); RATE = float(sys.argv[3]) if len(sys.argv) > 3 else 120
KEY = b"0123456789abcdef"; work = Path(tempfile.mkdtemp())
with socket.socket() as s: s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
p = subprocess.Popen([SERVER, f"127.0.0.1:{PORT}", str(work / "inbox")], env={"WEBHOOK_SECRET": "whsec_" + base64.b64encode(KEY).decode()}, stdout=subprocess.DEVNULL); time.sleep(3)
counts, wrong, slow, lock, start = {}, [], [0.0], threading.Lock(), time.time()


def memory():
    if platform.system() == "Linux": return next(int(l.split()[1]) for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS"))
    return int(subprocess.run(["ps", "-o", "rss=", "-p", str(p.pid)], capture_output=True, text=True).stdout)


def sender(n):
    r = random.Random(n); i = 0; old = None; known = []; due = time.time() + r.random()
    while time.time() - start < SECONDS:
        due += 8 / RATE; time.sleep(max(0, due - time.time())); i += 1; what = r.choice(("good", "good", "good", "again", "body", "signature", "old", "noise")); body = os.urandom(r.choice((0, 50, 200, 500)) if r.random() < .99 else 20000)
        id = f"c{n}-{i}"; now = int(time.time()); stamp = str(now - 400 if what == "old" else now); want = b"refused"
        if what == "good":
            want = b"new"
            if time.time() - start > SECONDS / 2: id, want = r.choice(known), b"already here"; what = "signed anew"
            else: known.append(id)
        sign = bytearray(b"v1," + base64.b64encode(hmac.new(KEY, f"{id}.{stamp}.".encode() + body, hashlib.sha256).digest()))
        if what == "signature": j = r.randrange(3, 46); sign[j] = 65 if sign[j] != 65 else 66
        if what == "body": body = bytes([body[0] ^ 1]) + body[1:] if body else b"x"
        data = f"POST / HTTP/1.1\r\nwebhook-id: {id}\r\nwebhook-timestamp: {stamp}\r\nwebhook-signature: {sign.decode()}\r\ncontent-length: {len(body)}\r\n\r\n".encode() + body
        if what == "again":
            if not old or now - old[1] > 250: continue
            data, want = old[0], b"already here"
        if what == "noise": data, want = b"\1" + os.urandom(200).replace(b"\r\n", b"") + b"\r\n\r\n", b"not a request for this server"
        t = time.time()
        try:
            with socket.create_connection(("127.0.0.1", PORT), 20) as s:
                s.sendall(data); got = b""
                while c := s.recv(4096): got += c
        except OSError as e: got = repr(e).encode()
        if what in ("good", "signed anew"): old = (data, now)
        with lock:
            counts[what] = counts.get(what, 0) + 1; slow[0] = max(slow[0], time.time() - t)
            if not got.endswith(b"\r\n\r\n" + want): wrong.append((round(t - start), what, got[-120:]))


threads = [threading.Thread(target=sender, args=(n,)) for n in range(8)]; [t.start() for t in threads]; seen = []
while time.time() - start < SECONDS:
    time.sleep(10)
    if p.poll() is not None: print(f"{time.time() - start:5.0f} s: the server stopped, status {p.returncode}; {sum(counts.values())} messages, {len(wrong)} wrong, memory {seen[-3:]}", *wrong[:12], sep="\n", flush=True); os._exit(1)
    seen.append(memory())
    if len(seen) % 30 == 0: print(f"{time.time() - start:5.0f} s  {seen[-1]} KiB  {sum(counts.values())} messages  {len(wrong)} wrong", flush=True)
[t.join() for t in threads]; p.kill(); q = len(seen) // 4; three, four = statistics.median(seen[2 * q:3 * q]), statistics.median(seen[3 * q:]); new = counts.get("good", 0)
print(f"{platform.platform()}: {SECONDS} s, {sum(counts.values())} messages {counts}, slowest answer {slow[0]:.2f} s")
print("memory in KiB, every 10 s:", *seen); each = (three - seen[0]) * 1024 / max(new, 1)
print(f"median of the third quarter {three:.0f} KiB, of the last {four:.0f} KiB, {100 * (four / three - 1):+.1f} %; {each:.0f} bytes for each new message")
there = sum(1 for _ in open(work / "inbox")) - 1; print(f"{there} lines in the file, {new} new messages; {len(wrong)} wrong answers", *wrong[:10], sep="\n")
(work / "inbox").unlink(); sys.exit(bool(wrong) or there != new or abs(four / three - 1) > .05 or new >= 50000 and each > 200)

import sys, time, datetime; sys.path.insert(0, sys.argv[1])
from standardwebhooks.webhooks import Webhook
w = Webhook(bytes([7]) * 32)
for size, rounds in ((200, 20000), (2048, 20000), (20480, 8000), (1024000, 200)):
    body = b"a" * size; best = 1e18
    for _ in range(7):
        now = int(time.time()); h = {"webhook-id": "msg_1", "webhook-timestamp": str(now), "webhook-signature": w.sign("msg_1", datetime.datetime.fromtimestamp(now, datetime.timezone.utc), body)}
        t = time.perf_counter()
        for _ in range(rounds): w.verify(body, h, json_parse=False)
        best = min(best, (time.perf_counter() - t) / rounds * 1e9)
    print(size, round(best))

#!/usr/bin/env python3
"""timing.py FILE: Welch's t between the times of the four places, for each compare. Place `again` is the first place once
more, so its t against the first is what the instrument does by itself. The slowest hundredth is left out, by a limit common
to the four: an interruption is not the compare. Exit status 1 if a compare depends on the place, or if the control does not."""
import math, struct, sys
data = open(sys.argv[1], "rb").read(); times = {}; worst = {}
for what, place, t in struct.iter_unpack("<BBI", data): times.setdefault((what, place), []).append(t)
NAMES = ("`same`, 32 times", "stops early, 32 times (control)", "`verify`, whole", "`base64`, 32 times, by its letters")
for what in range(4):
    all = sorted(t for p in range(4) for t in times[what, p]); limit = all[len(all) * 99 // 100]; stats = []; names = ("A", "/", "A and /", "A again") if what == 3 else ("first", "middle", "last", "again")
    for p in range(4):
        v = [t for t in times[what, p] if t <= limit]; m = sum(v) / len(v); stats.append((len(v), m, sum((t - m) ** 2 for t in v) / (len(v) - 1)))
    print(NAMES[what] + ": " + "; ".join(f"{name} {m:.2f} ns of {n}" for name, (n, m, _) in zip(names, stats)))
    for a, b in ((0, 3), (0, 1), (0, 2), (1, 2)):
        t = (stats[a][1] - stats[b][1]) / math.sqrt(stats[a][2] / stats[a][0] + stats[b][2] / stats[b][0]); same = (a, b) == (0, 3)
        worst[what, same] = max(worst.get((what, same), 0), abs(t)); print(f"  {names[a]} against {names[b]}: t {t:.2f}{' (the same place twice)' if same else ''}")
for what in range(4): print(f"{NAMES[what]}: largest |t| {worst[what, False]:.2f}, and {worst[what, True]:.2f} for the same place twice")
sys.exit(not (worst[0, False] < 4.5 and worst[2, False] < 4.5 and worst[3, False] < 4.5 and worst[1, False] > 4.5))

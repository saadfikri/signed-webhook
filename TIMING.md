# What the time of a check shows

No proof speaks of it, and a compiler may change it. In the source, neither the compare nor the base64 has a
branch on a byte of a signature, and all keys are tried. Reading a secret (`Key::from_secret`) does have branches on
its letters; do it once, at the start. The length of the body and of the key shows in the time. We measured builds
that check no proof, with `measure/timing` of the repository, on 1 January 2027. The numbers are Welch's t, and 4.5 is
the usual limit:

| Machine | The compare | `verify` | base64, by its letters | The same case twice | A compare that stops early |
|---|---|---|---|---|---|
| Apple M1 Pro | 0.4 | 2.4 | 0.8 | at most 1.8 | 56221 |
| AMD EPYC 9V74, x86-64, at GitHub | 1.5 | 0.7 | 1.5 | at most 1.2 | 23497 |
| Apple M4 Pro, the worse of two runs | 0.7 | 2.4 | **143.1** | at most 1.8 | 20659 |

So we saw no dependence of the compare or of `verify` on the place of the first wrong letter, on these three
processors. **The time of base64 does depend on its letters on the Apple M4 Pro**: 1.4 ns between the cheapest and the
dearest of the three texts, in a call of about 250 ns. What it writes is the right signature, which nobody outside
should learn. We don't know the cause: we read the machine code of that build, and its jumps depend on lengths, or
lead to a stop that the proof excludes. The same build showed nothing on the M1 Pro. On it and on x86-64 that is one
run. A first program on x86-64, which kept the three cases at three addresses, gave 18.6 for the compare and 68.0 for
`verify` on the same model of processor (less than 5 ns of 1361). The one in the repository uses the same memory for
all cases and measures one of them twice, and the difference is gone with no change in the package; it would have seen
one of that size. The machine code was read for x86-64 too, of a build that keeps the two functions apart: no jump of
the compare depends on a byte, and those of base64 that do lead to an overflow that the proof excludes.

## A server under load

Under the emulator `qemu-x86_64` 9.2.4, the example server stopped twice while it was loaded: the second time because
the emulator refused a good address, which a small C program gets there too, and the first time, which left no memory
image, we put down to the same cause without direct proof. The server now answers 500 if the clock is refused, and
then took 431,939 messages in an hour there, with no wrong answer. On a real x86-64 at GitHub that C program was
refused no address in 549 million calls, and the server took 431,942 messages in an hour with no wrong answer. Since
then it has a first line of its own in its file.

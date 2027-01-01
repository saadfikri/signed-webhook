# Speed

It is slow on large bodies, since its SHA-256 uses no special instructions of the processor: for 1 MB it takes about 41
times as long as the Python library on an Apple M1 Pro, and about 6 times on the x86-64 machine. Time of one `verify` in
microseconds, in builds that check no proof, on 1 January 2027. Each is the better of two runs, and a run is the best of
7 rounds (`measure/speed` of the repository).

On an AMD EPYC 9V74, a virtual machine of GitHub with 2 processors:

| Body | This package | `standardwebhooks` 1.4.2, Rust | the same, Python |
|---|---|---|---|
| 200 bytes | 2.0 | 1.8 | 6.3 |
| 2 048 bytes | 8.4 | 7.6 | 7.5 |
| 20 480 bytes | 71.2 | 65.4 | 18.1 |
| 1 024 000 bytes | 3494.1 | 3204.2 | 603.8 |

On an Apple M1 Pro that was busy. The Rust column was measured twelve hours before the others:

| Body | This package | `standardwebhooks` 1.4.2, Rust | the same, Python |
|---|---|---|---|
| 200 bytes | 10.4 | 1.9 | 4.6 |
| 2 048 bytes | 44.2 | 7.9 | 5.5 |
| 20 480 bytes | 380.0 | 67.3 | 13.5 |
| 1 024 000 bytes | 18529.1 | 3293.2 | 448.0 |

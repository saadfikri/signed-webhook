#!/bin/bash
# ci.sh PART: what one job of .github/workflows/check.yml runs. It also works in any fresh Linux x86-64 with the network, Python
# 3.11.4 or newer, a C compiler, Node.js and cargo. Its output is in replay-results.
set -euo pipefail
cd "$(dirname "$0")/.."; top=$PWD; kit=$top/replay-work/compiler/rattle-x86_64-linux; out=$top/replay-results; mkdir -p "$out"
rattle() { python3 "$kit/cargo-rattle" "$@"; }
fetch() { python3 proofs-again/replay.py --only-bugs 0/1; }
machine() { uname -a; grep -m1 'model name' /proc/cpuinfo || echo 'the processor has no name here'; nproc; grep -m1 MemTotal /proc/meminfo; }
case $1 in
  proofs)
    python3 checks/api.py
    python3 proofs-again/replay.py --no-bugs --jobs 2
    python3 checks/release.py "$kit" "$out/release"; (cd "$out/release" && sha256sum --check SHA256SUMS) ;;
  bugs-[123]) python3 proofs-again/replay.py --only-bugs "${1#bugs-}/3" --jobs 2 ;;
  compare)
    # The published libraries for Python and JavaScript, and the example server with crashes.
    fetch
    (cd compare && python3 -m pip install --no-deps --only-binary :all: --require-hashes -t python -r requirements.txt && npm ci --ignore-scripts)
    (cd compare/judge && rattle build --release); (cd receiver && rattle build --release)
    { python3 compare/compare.py compare/judge/target/release/judge 200000 --seed "${GITHUB_RUN_NUMBER:-1}"
      python3 compare/compare.py compare/judge/target/release/judge 2000 --large
      python3 receiver/trials.py receiver/target/release/receiver 100; } 2>&1 | tee "$out/compare.txt" ;;
  measure)
    failed=0; fetch; machine | tee "$out/machine.txt"
    # Speed: this package, and `standardwebhooks` in Rust and in Python. Each line is a size and nanoseconds.
    (cd measure/speed && rattle build --release); (cd measure/speed-rust && cargo build --release --locked)
    (cd compare && python3 -m pip install --no-deps --only-binary :all: --require-hashes -t python -r requirements.txt)
    for turn in 1 2; do
      echo "turn $turn, this package"; measure/speed/target/release/speed
      echo "turn $turn, Rust"; measure/speed-rust/target/release/other
      echo "turn $turn, Python"; python3 measure/speed.py compare/python
    done | tee "$out/speed.txt"
    # Time of the compare by the place of the first wrong letter. The copy has two functions made public, and no other change.
    mkdir replay-work/timed; cp -R Rattle.json rattle.toml src specs proofs hmac sha256 example measure replay-work/timed/
    for f in same base64; do
      [ "$(grep -c "^fn $f(" replay-work/timed/src/lib.rt)" = 1 ]
      sed -i "s/^fn $f(/pub fn $f(/" replay-work/timed/src/lib.rt
    done
    (cd replay-work/timed/measure/timing && rattle build --release && target/release/timing > times.bin)
    python3 measure/timing.py replay-work/timed/measure/timing/times.bin | tee "$out/timing.txt" || failed=1
    # The stop that was seen under an emulator: does this system refuse a good address too? No call should be refused
    # here. All of them run, and then the part fails if one did.
    for c in clock shape; do cc -O2 -static -nostdlib -ffreestanding -fno-stack-protector -fno-pie -no-pie -o "replay-work/$c" "measure/$c.c"; done
    cc -O2 -Wall -pthread -o replay-work/clock-libc measure/clock-libc.c
    { bad=0; for others in 0 1 2; do echo "-- clock, $others others"; replay-work/clock 60 "$others" || bad=1; done
      echo "-- clock with the C library"; replay-work/clock-libc 60 2 || bad=1
      echo "-- shape"; replay-work/shape 120 || bad=1; exit $bad; } 2>&1 | tee "$out/stop.txt" || failed=1
    exit $failed ;;
  hour)
    fetch; machine | tee "$out/machine.txt"; (cd receiver && rattle build --release); ulimit -c unlimited
    python3 receiver/load.py receiver/target/release/receiver 3600 | tee "$out/hour.txt" ;;
  *) echo "no such part: $1"; exit 2 ;;
esac

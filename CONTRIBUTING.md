# Contributing

- **Statements first.** If a change is about what is accepted, change `specs/Lib.antt` and explain it in words. A proof
  of a wrong statement is worth nothing.
- Before you send a change, run `python3 proofs-again/replay.py` (Linux x86-64; the script says how long each step takes). It
  proves everything again and plants bugs, each of which has to be refused where the script says.
- If a public signature or contract changes, change it in `API.md` too: `python3 checks/api.py` compares them.
- **A new promise needs a new planted bug.** A bug that only renames something in a proof does not count.
- No `unproved`, no axiom, no `#[unconfined]` in the package.
- The files in `sha256/` and `hmac/` are copies. Don't change them here: change them in Rattle's `stack/crypto`, then copy
  them again. `NOTICE` says from which commit they come.
- What you send is under the Apache License 2.0, like the rest.

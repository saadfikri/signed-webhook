# signed-webhook

Checks the signature of a webhook, as [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks) writes
it: HMAC-SHA-256 over the identifier, the time and the body (`v1`). It also reads the same headers under the names
`svix-…`. It is written in Rattle, with a proof of what it accepts.

**Try-out version, not released. No service is known to use it, and there was no audit.**

```rust
use signed_webhook::{Key, Verifier};

let Some(key) = Key::from_secret(b"whsec_plJ3nmyCDGBKInavdOK15jsl") else { /* stop */ };
// The keys, the tolerance in seconds, and the most bytes of a body.
let Ok(hooks) = Verifier::new(vec![key], 300, 1048576) else { /* stop */ };

match hooks.verify(headers, body, now) {
    Ok(event) => { /* work on event.body(), event.id(), event.sent() */ }
    Err(reason) => { /* answer 401, and don't say why */ }
}
```

`headers` is a `&[(String, String)]`, `body` the bytes **as they came** (not JSON that was read and written again), and
`now` your clock in seconds since 1970. The package `example` is a whole program.

**Take the body from `event.body()`**, and not from the request. The compiler says nothing if you don't look at the
answer of `verify`; but without the answer there is no event, and so no body to work on.

## The first five minutes

You need Linux on x86-64, on a processor with AVX2, and Python 3.11.4 or newer. **Rattle 0.1.0-preview.4 has no compiler for
macOS**, nor for Linux on arm64. It has one for Windows, where we have tried nothing.

Install the compiler. This is [Rattle's own script](https://rattlefoundation.org/install/), and it writes to `~/.rattle`:

```console
$ curl -fsSL https://rattlefoundation.org/install.sh | sh -s -- --version v0.1.0-preview.4
$ . ~/.rattle/env
```

It stops if it sees no AVX2. These commands, and those of the next section, were run as they are printed on GitHub's
`ubuntu-24.04` on 1 January 2027, and `checks/readme.py` runs them again at each change. The compiler is also in the
[release](https://github.com/rattle-foundation/rattle/releases/tag/v0.1.0-preview.4): unpack
`rattle-x86_64-linux.tar.xz` and put its folder in `PATH`.

Get the repository (`git clone https://github.com/saadfikri/signed-webhook`), and in its folder run the example. It is
the published message of Svix, and three bad ones:

```console
$ cd example && cargo-rattle run
```

After a few lines of the compiler, it prints:

```text
as it came: 200
another body: 401
an hour later: 401
no signature: 401
to work on: 45 bytes, sent at 1731705121
```

## Add it to your project

It needs no other package, and no registry has it yet, so add its folder. The first line leaves `example` and the folder
of the repository, here called `signed-webhook`, so that your project is beside it:

```console
$ cd ../..
$ cargo-rattle new hook && cd hook
$ cargo-rattle add --path ../signed-webhook
$ sed -i 's/"std"/"std", "signed_webhook"/' Rattle.json
$ cp ../signed-webhook/example/src/main.rt src/main.rt
$ cargo-rattle run
```

The line with `sed` lets your program use the package. The one with `cp` gives you the example to start from, and the
last prints the same five lines. `run` checks no proof: for that, see below.

## What is proved

The command is `cargo-rattle prove`, in this folder. `proofs-again/replay.py` of the repository does it from nothing, with
the compiler checked by its SHA-256, and plants bugs that have to be refused.

`cargo-rattle status` of preview 4 then counts 35 functions as proved and lists `Event::id`, `Event::sent` and `Event::body` as
unproved. The proof has these three: that version looks for them under a name without the lifetime of `Event<'a>`. Rattle's
`main` looks for the right one.

`specs/Lib.antt` says what a genuine request is, in 129 lines. Read `Verified` and `Genuine` there. It uses the
statements of HMAC and SHA-256, `hmac/specs/Lib.antt` and `sha256/specs/Lib.antt` (143 and 200 lines). The proof says:

- **Accepted only if genuine.** If `verify` gives `Ok(event)`, then each of the three headers is there once; the time is
  digits, and at most the tolerance away from `now`, before or after; the identifier has 1 to 256 bytes and no full
  stop; and one piece of the list is `v1,` and the base64 of the HMAC, under one of the keys, of this identifier, this
  time and this body. `event` holds that identifier, that time and that body.
- **Genuine, so accepted.** If all of that holds, and the sizes are within the limits, `verify` gives `Ok`.
- **Secrets.** `Key::from_secret` reads each secret that is `whsec_` and the base64 of 16 to 64 bytes, and nothing else.
- **Signing.** `Key::sign` gives the signature, or `None` exactly when the identifier or the time is not one that
  `specs/Lib.antt` allows (`Id`, `Time`; see Limits).
- **One way to cut.** Two texts whose identifiers have no full stop and whose times are digits are the same only if
  their identifiers, times and bodies are (`specs/Unique.antt`).
- All of this ends, never panics while there is memory, and does no input or output of its own.

So a version that refuses everything would not pass: the package `witness` proves a good example for each function that
can refuse. It also has callers that need what the public contracts promise, so a contract that says less would not pass
either. We weakened the 29 parts of these contracts, one at a time, and the proof of `witness` broke for 25. The other 4
follow from another part, and it broke when both were weakened. The statement is also computed on published examples
(`specs/Examples.antt`): RFC 4648 for base64, its whole alphabet, and the example of Svix, which meets all of
`Verified`.

## What is not proved

- **That nobody can make a signature without the key.** That is an assumption about HMAC-SHA-256.
- **That the sender keeps the rule about full stops.** See below.
- **Which reason a refusal gives**, and that size, identifier and time are checked before the HMAC. The tests check both.
- **Time.** No proof speaks of it, and a compiler may change it. In the source, neither the compare nor the base64 has a
  branch on a byte of a signature, and all keys are tried. On three processors we saw no dependence of the compare or of
  `verify` on the place of the first wrong letter, though an earlier program of ours had seen one. The time of the base64
  does depend on its letters on one of them, the Apple M4 Pro, by about 1.4 ns.
  [The measurements](https://github.com/saadfikri/signed-webhook/blob/main/TIMING.md) say how, why we trust the later
  program, and what they can't show.
- **Later changes of the code.** `tests/time.rt` turns red if the compare stops at the first wrong byte, if the keys or
  the signatures after a good one are skipped, or if a message that is refused for its size or time costs an HMAC. It is
  coarse: it would not see a small difference, nor one that a new compiler makes.
- **Memory.** The keys are not wiped. When there is no memory left, the program stops, and says nothing.
- **Your program.** If it gives another body than the one that came, or a wrong clock, the proof is about those.
- **That the message is new.** See below.
- The compiler, its checker and the contracts of the standard library are assumed.
- Only x86-64 Linux is proved. The proofs ran there in an emulator, and on a real processor at GitHub. A comparison with
  the published libraries for Python and JavaScript ran at GitHub too, with 200,000 messages. The long one, of ten
  million, ran on arm64 macOS, in a build that checks no proof. Linux on arm64 was not tried.

## If you send webhooks

`key.sign(id, stamp, body)` gives the signature, or `None` if the identifier is empty, has more than 256 bytes or
**holds a full stop**, or if the time is not 1 to 20 digits that give at most 999999999999. The signed text is
`id.time.body`. With a full stop in the identifier, the same text can be cut in another place, and the signature is then
good for a message that nobody signed: `a.1000`, `900`, `x` and `a`, `1000`, `900.x` are the same text. The one who
checks can't see that, so the one who signs must not do it. The specification says that the identifier and the time must
not be chosen by a user, "or at the very least not be allowed to include any `.`". So a service may follow it and still
send an identifier with a full stop: this package refuses all such messages (`BadId`). Look at the identifiers of your
service first.

The three are all bytes, and nothing notices if two are exchanged and still look right: with the identifier `42` and the
time `1731705121`, `sign(stamp, id, body)` signs another message.

## The same message twice

Inside the tolerance, a message that comes again is accepted again. This package keeps nothing. Keep `event.id()`
**together with the message**, in one step, in a place that outlives a restart and that all your servers share, and only
then answer 200. If it is there already, answer 200 and do no more. Do the work from that place, and mark it when it is
done. Don't use the signature instead of the identifier: one message can have several. `GUIDE.md` of the repository says
for how long, and its `receiver` is a small example.

## Several keys

Give up to 4 keys, all of the **same** service: they are there to change a key. Add the new key, change the sender, wait
until no old message is on its way, take the old key out. All keys are tried, also after one that fits. Don't make a new
key by adding a zero byte to an old one: HMAC takes the two for the same.

## Limits

| What | Limit | Else |
|---|---|---|
| Identifier | 1 to 256 bytes, no full stop | `BadId` |
| Time | 1 to 20 digits, at most 999999999999. Zeros in front are fine | `BadTime` |
| List of signatures | 4096 bytes | `TooLarge` |
| Body | the one you give | `TooLarge` |
| Key | 16 to 64 bytes. The standard says 24 to 64 | no `Key` |
| Keys | 1 to 4 | no `Verifier` |
| Tolerance | 3600 seconds | no `Verifier` |

Keys of 16 to 23 bytes are read since the service chooses them, and some are in use: the published example of Svix has 18
bytes. If you choose the key, take at least 24 bytes at random. `Key::from_bytes` takes the bytes themselves: if you give
it the text `whsec_...`, you get a key that fits nothing. Use `Key::from_secret` for the text.

`v1a` and `v2a` (Ed25519) are not read. `verify` looks at `webhook-...` only, and `verify_svix` at `svix-...` only: a
request that has both is judged by the one that you call.

## Speed

About 2 µs for a body of 200 bytes on an x86-64 server, close to the Rust library. It is slow on large bodies, since its
SHA-256 uses no special instructions of the processor: for 1 MB it takes about 6 times as long as the Python library
there, and about 41 times on an Apple M1 Pro. [The tables](https://github.com/saadfikri/signed-webhook/blob/main/SPEED.md) have four sizes on two machines.

## More

[The API](https://github.com/saadfikri/signed-webhook/blob/main/API.md), [running it in a server](https://github.com/saadfikri/signed-webhook/blob/main/GUIDE.md), [who could attack it, and how](https://github.com/saadfikri/signed-webhook/blob/main/THREAT-MODEL.md), [security
reports](https://github.com/saadfikri/signed-webhook/blob/main/SECURITY.md), [changes](https://github.com/saadfikri/signed-webhook/blob/main/CHANGELOG.md), [how to help](https://github.com/saadfikri/signed-webhook/blob/main/CONTRIBUTING.md).

## Built with

- **The language** is [Rattle](https://github.com/anthropics/rattle), which Anthropic created and released under Apache 2.0.
- **The compiler, `cargo-rattle` and the standard library** are those of the
  [Rattle Foundation](https://github.com/rattle-foundation/rattle), release
  [0.1.0-preview.4](https://github.com/rattle-foundation/rattle/releases/tag/v0.1.0-preview.4), commit `9e5782279`. It is a modified
  version of Anthropic's Rattle and of [Open Rattle](https://github.com/openrattleorg/rattle). With Anthropic's own version we
  have tried nothing.
- **SHA-256 and HMAC**, with their proofs, are copies from the Rattle Foundation's repository, commit `1a4ce60ad`, by the Open
  Rattle and Rattle Foundation contributors. The compare of two signatures follows the one there.
  [Where each file comes from](https://github.com/saadfikri/signed-webhook/blob/main/SOURCES.md) has each SHA-256 and what
  differs, and [NOTICE](https://github.com/saadfikri/signed-webhook/blob/main/NOTICE) has the notices. The rest was written for this project.

This project is not affiliated with or endorsed by Anthropic, the Rattle Foundation or Open Rattle.

Copyright 2026 Saad Fikri. License: [Apache-2.0](https://github.com/saadfikri/signed-webhook/blob/main/LICENSE).

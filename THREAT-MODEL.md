# Threat model

What `signed-webhook` is for: a server gets a request from the Internet, and wants to know that a service that holds a
secret key wrote it, a short time ago.

## Assumed

If one of these is false, the rest says nothing.

- HMAC-SHA-256 can't be forged by who does not have the key. This is an assumption about cryptography, and no proof here
  speaks of it.
- The keys are secret and were made at random.
- The Rattle compiler, its proof checker and the contracts of its standard library are right.
- The service never signs an identifier with a full stop. The specification advises this, but leaves
  another way open. If it does, somebody can cut that
  signed text in another place and get a message that nobody signed, and the one who checks can't see it. `Key::sign` of
  this package refuses such an identifier.
- The caller gives the headers and the body as they came, and a right clock.

## Against whom

| Who | What happens | How we know |
|---|---|---|
| Somebody who makes a message up | Refused | Proved, given the assumption about HMAC |
| Somebody who saw a genuine message and changes its identifier, time or body | Refused | The same |
| Somebody who cuts the same signed text in another place | Refused, if the service keeps the rule about full stops: two texts without one in the identifier are the same only if their parts are | Proved |
| Somebody who sends a genuine message again, later than the tolerance | Refused | Proved, given a right clock |
| Somebody who sends it again **within** the tolerance | **Accepted.** The caller has to remember identifiers | The example server does, and is tried with processes that are killed, not with power cuts; no proof covers it |
| Somebody who sends a header twice, so that two programs read two values | Refused. But `verify` does not look at `svix-...` headers, nor `verify_svix` at `webhook-...`: take the identifier from the event | Proved |
| Somebody who sends huge headers or bodies | The list of signatures, the identifier, the time and the body have limits, which are checked before any HMAC. The caller has to limit what it reads from the network | Proved that nothing above the limits is accepted; the order of the checks is read in the source |
| Somebody who makes the program stop with a strange request | No panic and no endless loop | Proved, except when there is no memory left |
| Somebody who measures how long a refusal takes | Neither the compare nor the base64 has a branch on a byte of a signature, and all keys are tried. How long a message takes still shows how long its body is | Read in the source, and measured on three processors: no dependence on the place of the first wrong letter seen, after a first measure on x86-64 that saw one. **The base64 of the right signature takes up to 1.4 ns more for some letters on an Apple M4 Pro.** [TIMING.md](TIMING.md) has the numbers, and why we trust the second measure. **Not proved**. Reading a secret does have branches on its letters |

## Not covered

- Who reads the memory, the logs or the settings of your server, or has the key. The keys are not wiped from memory.
- A service that signs something false, or that lost its key.
- Messages that do not come, or come in another order.
- Hiding what is in a message: a signature hides nothing. Use TLS.
- Signatures with a public key (`v1a`, `v2a`). They are not read.

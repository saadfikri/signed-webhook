# Running it

## Settings

| Setting | Use | Why |
|---|---|---|
| Keys | The secret of the service, as it gives it (`whsec_...`), from a file or a variable that only the server reads | Who has the key can write messages |
| Tolerance | 300 seconds | More gives an attacker more time to send a message again. Less refuses genuine messages if a clock is wrong |
| Largest body | The largest that your service sends | The body is hashed once for each key, so 4 keys on a large body cost 4 times as much |

A secret that is read from a file often has an end of line after it. Take it away, and any space: `Key::from_secret`
reads the secret and nothing else, and gives `None` for the rest. A tolerance of 0 is allowed, and then only a message
of the same second passes.

Set the clock with NTP. If many messages get `TooOld` or `TooNew`, look at the clock first.

## In the server

1. Use one `Verifier`, and one place for identifiers, **for each service**. Several keys are for changing a key. Two
   services can use the same identifier for two messages, and the second one would be lost.
2. Keep the body **as it came**, as bytes. JSON that was read and written again has another signature.
   Give the values of the headers without the spaces around them, as HTTP says: `5 ` is no time here, and `a ` is another
   identifier than `a`.
3. Limit what you read from the network before you call `verify`: size, and time.
4. On `Err`, answer 401 and say no more. Write the reason to your own log if you want: it holds nothing of the request and
   nothing of a key.
5. On `Ok(event)`, write `event.id()` and the body to a place that outlives a crash, in **one** step that fails if the
   identifier is there already. Answer 200 once that is done, or if it was there. Take the body from `event.body()`.
   An identifier can hold spaces, ends of line and other control bytes, since only the full stop is refused. Escape it
   before you write it to a log or use it as a name of a file.
6. Do the work afterwards, from that place, and mark it as done there. A crash between the work and the mark does the
   work twice, so the work itself should bear that, or be in one transaction with the mark.

`receiver/` is a small server that does steps 1 to 5 with a file. It is an example: it needs a server in front that
speaks TLS, gathers whole requests and limits connections; it never forgets an identifier, so its memory grows. It stops
if its file is renamed while it runs, and something has to start it again. Don't just give it a new file: it would know
none of the old identifiers, and take their messages again. Stop it, and copy its first line, and the lines that the
next part still asks for, into the new file first. The last one needs its end of line: a line without one is taken for
one that a crash cut short. It refuses a file that does not start with that first line, and leaves it as it is.

## How long to keep an identifier

At least twice the tolerance, counted from the **last** time that it came, against somebody who sends a message
again. And for as long as the service itself sends a message again after a failure, often days, against doing the work
twice: a service can sign such a message anew, with a new time and the same identifier.

## Changing a key

1. Make the new key at random, of 24 to 64 bytes. Don't add a zero byte to the old one: HMAC takes the two for the same.
   Add it to the list of the server. Now both are good.
2. Change it at the service.
3. Wait for the tolerance, and until the service has no more old messages to send again.
4. Take the old key out. Check that it is out: a message that it signs must get 401.

If a key was stolen, do step 4 at once. Genuine messages that are on their way are then refused, and their service has to
send them again.

## Watching

Count the reasons. Many `BadSignature` can be an attack, a key that was changed on one side only, or a proxy that changes
bodies.

If a program made with Preview 4 stops by itself, the number of the signal says what to look for:

- **4**: an ordinary failure of the program. Its last line on the error output says which, unless the system refuses the
  call `pwritev2`, which writes that line. The emulator `qemu-x86_64` 9.2.4 refuses it, and so can a seccomp filter.
  `Instant::now` and `SystemTime::now` also end in this way if the system refuses the clock, and there is no line.
  `try_now` and `try_elapsed` give an error instead. That emulator refuses good addresses now and then, also to a
  program in C, when another thread changes the memory beside them: don't serve from it.
- **5**: no memory was left, or a thread's stack was full. There is no line.

Keep the error output and a core file, and let something start the server again.

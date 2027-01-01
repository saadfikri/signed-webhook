# The API

The package has one module, `signed_webhook`, with five public types and nine public functions. Each block below is copied
from `src/lib.rt`, with its contract, and `checks/api.py` compares the two. What is not in a contract is
said in the text, and is not proved. Each function is `#[total]`: it ends and does not panic while there is memory.

How to read a contract: `ensures only` says what holds if the function gives a value, and `ensures all` says when it has to
give one. `x.now` is what `x` holds at the call. `specs.Verified`, `specs.Id`, `specs.Time`, `specs.signature`,
`specs.message`, `specs.base64`, `specs.Octets` and `specs.whsec` are in `specs/Lib.antt`, in a few lines
each.

## `Key`

A secret key of 16 to 64 bytes. It can be cloned. It has no `Debug`, its bytes can't be read from outside, and it is not wiped
from memory.

### `Key::from_secret`

```rust
pub fn from_secret(secret: &[u8]) -> Option<Key>
    ensures only {
        (k : Key) → result ≡ Some k
        → (secret.now ≡ specs.whsec ++ specs.base64 k.bytes) × (16 ≤ length k.bytes) × (length k.bytes ≤ 64)
    }
    ensures all {
        (k : List ℕ) → specs.Octets k → 16 ≤ length k → length k ≤ 64 → secret.now ≡ specs.whsec ++ specs.base64 k
        → result ≡ Some (record { bytes = k })
    }
```

Reads a secret as services give it: `whsec_`, then base64. `None` for everything else, also for base64 with other letters,
without an `=` that it needs, or with unused bits that are set. A space or an end of line before or after it also gives
`None`, and a file often ends with one: take it away first.

### `Key::from_bytes`

```rust
pub fn from_bytes(bytes: Vec<u8>) -> Option<Key>
    ensures only { (k : Key) → result ≡ Some k → (k.bytes ≡ bytes) × (16 ≤ length bytes) × (length bytes ≤ 64) }
    ensures all { 16 ≤ length bytes → length bytes ≤ 64 → result ≡ Some (record { bytes = bytes }) }
```

Takes the bytes of the key themselves. `None` if they are fewer than 16 or more than 64. The text `whsec_...` is not such
bytes: if it has a good length it gives a key, and that key fits nothing.

### `Key::sign`

```rust
pub fn sign(&self, id: &[u8], stamp: &[u8], body: &[u8]) -> Option<Vec<u8>>
    ensures only {
        (s : List ℕ) → result ≡ Some s
        → (s ≡ specs.signature self.now.bytes (specs.message id.now stamp.now body.now)) × specs.Id id.now
            × ((n : ℕ) × specs.Time stamp.now n)
    }
    ensures all {
        (n : ℕ) → specs.Id id.now → specs.Time stamp.now n
        → result ≡ Some (specs.signature self.now.bytes (specs.message id.now stamp.now body.now))
    }
```

For who sends a webhook. `stamp` is the time in seconds since 1970, in decimal. `None` exactly when the identifier or
the time is not one that `specs/Lib.antt` allows (`Id`, `Time`). `id`, `stamp` and `body` are all bytes, so nothing
notices if two of them are exchanged and still look right.

## `Verifier`

The keys and the limits. It has no `Debug` either, and can't be cloned.

### `Verifier::new`

```rust
pub fn new(keys: Vec<Key>, tolerance: u64, largest: usize) -> Result<Verifier, Setting>
    ensures only {
        (v : Verifier) → result ≡ Ok v
        → (v.keys ≡ keys) × (v.tolerance ≡ tolerance) × (v.largest ≡ largest)
            × (1 ≤ length keys) × (length keys ≤ 4) × (tolerance ≤ 3600)
    }
    ensures all {
        1 ≤ length keys → length keys ≤ 4 → tolerance ≤ 3600
        → result ≡ Ok (record { keys = keys; tolerance = tolerance; largest = largest })
    }
```

| Argument | |
|---|---|
| `keys` | 1 to 4 keys of the same service, else `Setting::Keys` |
| `tolerance` | How many seconds a message may be old or early: at most 3600, else `Setting::Tolerance` |
| `largest` | The most bytes of a body. Each value is taken |

If both are wrong, the answer is `Setting::Keys`. Which `Setting` comes back is not in the contract.

### `Verifier::verify`

```rust
pub fn verify<'a>(&self, headers: &[(String, String)], body: &'a [u8], now: u64) -> Result<Event<'a>, Reason>
    ensures only {
        (e : Event) → result ≡ Ok e
        → specs.Verified specs.webhook self.now.keys self.now.tolerance self.now.largest headers.now body.now now
            e.id e.sent
            × (e.body ≡ body)
    }
    ensures all {
        (id : List ℕ) (sent : ℕ)
        → specs.Verified specs.webhook self.now.keys self.now.tolerance self.now.largest headers.now body.now now id sent
        → result ≡ Ok (record { id = id; sent = sent; body = body })
    }
```

Reads the headers `webhook-id`, `webhook-timestamp` and `webhook-signature`, in capital or small letters. `body` is the bytes
as they came, before any parsing, and `now` is your clock in seconds since 1970. Other headers are ignored. It keeps nothing,
so a message that comes again is accepted again.

### `Verifier::verify_svix`

```rust
pub fn verify_svix<'a>(&self, headers: &[(String, String)], body: &'a [u8], now: u64) -> Result<Event<'a>, Reason>
    ensures only {
        (e : Event) → result ≡ Ok e
        → specs.Verified specs.svix self.now.keys self.now.tolerance self.now.largest headers.now body.now now
            e.id e.sent
            × (e.body ≡ body)
    }
    ensures all {
        (id : List ℕ) (sent : ℕ)
        → specs.Verified specs.svix self.now.keys self.now.tolerance self.now.largest headers.now body.now now id sent
        → result ≡ Ok (record { id = id; sent = sent; body = body })
    }
```

The same with `svix-id`, `svix-timestamp` and `svix-signature`. Neither function looks at the names of the other.

## `Event`

What `verify` and `verify_svix` give for a genuine message. Nothing outside the package can make one: its fields are private,
and no function takes them. It can be cloned.

```rust
pub fn id(&self) -> &[u8]
    ensures { result.now ≡ self.now.id }
```

The identifier that was signed. Keep it, to see that a message comes twice.

```rust
pub fn sent(&self) -> u64
    ensures { result ≡ self.now.sent }
```

The time that was signed, in seconds since 1970.

```rust
pub fn body(&self) -> &'a [u8]
    ensures { result.now ≡ self.now.body.now }
```

The body that was signed. Take it from here and not from the request.

## `Reason`

Why a message is refused. It holds nothing of the message and nothing of a key. It can be copied, compared and printed.
**Don't send it to the one who asked**: it says how far a false message came.

The checks go in this order, and the first that fails gives the reason. The order is tested, not proved.

| | |
|---|---|
| `MissingHeader`, `RepeatedHeader` | The identifier is not there, or is there more than once. Then the same for the time, then for the signatures |
| `TooLarge` | The list of signatures has more than 4096 bytes, or the body more than `largest` |
| `BadId` | The identifier is empty, has more than 256 bytes, or holds a full stop |
| `BadTime` | The time is not 1 to 20 digits that write a number of at most 12 digits |
| `TooOld` | It was signed longer ago than the tolerance |
| `TooNew` | It was signed for a time further ahead than the tolerance |
| `BadSignature` | No signature is that of the message under one of the keys |

## `Setting`

Why there is no `Verifier`. It can be copied, compared and printed.

| | |
|---|---|
| `Keys` | There is no key, or there are more than 4 |
| `Tolerance` | The tolerance is more than an hour |

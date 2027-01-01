# Changelog

Versions are 0.x: any of them can change a name, a type or a limit, and this file says so. What a version accepts will
not become wider without a line here that starts with "Accepts more".

## 0.1.0, the first version

- `Verifier`: 1 to 4 keys, a tolerance of at most an hour, a limit for the body.
- `verify` for the headers `webhook-...`, and `verify_svix` for `svix-...`.
- `Key::from_secret` reads a secret (`whsec_...`), `Key::from_bytes` takes bytes, and `Key::sign` writes a signature, for
  an identifier and a time within the limits.
- `Event` holds the identifier, the time and the body that were signed.
- A proof that `verify` accepts exactly the requests that `specs/Lib.antt` calls genuine.

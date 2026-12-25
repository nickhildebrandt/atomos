# A fixed db key and its certificate

The key and certificate `tests/secure_boot.rs` signs a kernel module and a
PE image with in its golden test, so that the bytes of the module's PKCS #7
and of Authenticode's `SignedData` are the same at every run (RSA PKCS #1
v1.5 is deterministic) and held to `tests/golden/secure_boot/`.

| File | What it is |
| --- | --- |
| `db.key` | an RSA-2048 key, PKCS #8 in PEM, made for this test alone; nothing trusts it and no project has it |
| `db.crt` | its self-signed certificate, `CN=atomos test db`, serial 1, valid for 36500 days from 2026-12-25 |

Both were made on 2026-12-25 on atomos-build14 by OpenSSL 3.5.10, a writer
independent of the one under test:

```text
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out db.key
openssl req -x509 -new -key db.key -subj "/CN=atomos test db" -set_serial 1 \
    -days 36500 -sha256 -out db.crt
```

They are never written again: the goldens are what is blessed
(`ATOMOS_BLESS=1 cargo test -p atomos-engine --test secure_boot
a_fixed_key_signs`), and only once the ignored oracles of the same file --
`sign-file`, `sbverify` and OpenSSL's `cms -verify` -- believe the new
bytes.

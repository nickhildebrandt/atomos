# Known answers

Fixed vectors in the format this atomos writes, which the vault's tests open
(`tests/vault.rs`): each pins a key derivation or a wrapping, so that a
changed label, cost or derivation fails a test instead of passing unseen.
They are never written again by the tree they test: a vector the code under
test rewrites pins nothing.

| File | What it is | What it pins |
| --- | --- | --- |
| `operator.vault` | an operator's vault at the floor's cost, two entries | the unlock key by Argon2id, the master key's wrapping under the key HKDF derives from it, each entry's seal, the seal over every line |
| `operator.device` | a device vault under the key that vault derives for it | the device vault's key, derived by HKDF |
| `operator.keys` | the early key the unlock key derives, and the pool key the vault derives | the early key and the pool key of `tank`, each by HKDF under its label |
| `administrator.key` | an administrator's key file, encrypted PKCS#8 (scrypt, AES-256-CBC) under its passphrase | the key file's read |
| `project.vault` | a project's vault for that administrator, one entry generated, anchored to the key as founder and administrator | the recipient's wrapping, the entries' seals, the anchor's seal |

Every secret is a test's own, made for these files, and no project has
them.

The operator's files and the administrator's key were written on
2026-12-14 by the vault at commit `f5fd66de`: an independent writer, before
the vault's cryptography moved into `atomos-cryptography`
([decision 0074](../../../../../docs/decisions/0074-the-cryptography-crate.md)).
On 2026-12-23 the vault's master key came to be wrapped under a key HKDF
derives from the unlock key, no longer under the unlock key itself, and the
early key came to be derived from it rather than sealed beside the pool
(decision 0258, as amended that day): `operator.vault`'s wrapped line and
seal, and `operator.keys`' early key, were written again by a program of
their own -- OpenSSL's command line for Argon2id, Python's `cryptography`
43 for HKDF and AES-256-GCM-SIV, and RFC 8452's algorithm written out for
the seal over the lines, whose empty plaintext that library refuses, held
first to that library on non-empty input and to RFC 8452's Appendix C.2 --
never by the tree it pins. The master key and the entries are the ones of
2026-12-14, so the device vault's key below is too: the program checked the
old wrapping and the old seal before it wrote the new ones. `operator.early` went with the
early key's line on the pool.
The project vault was written on 2026-12-20 by the vault of this tree, to
pin the anchor, which the vault of `f5fd66de` did not have. The programs
below are shown as they ran, with the `secrecy` crate's `SecretBox`; since
[decision 0156](../../../../../docs/decisions/0156-simplification-audit-first-measured-cuts.md)
the box is `atomos_secret::SecretBox`, read by its inherent
`expose_secret`. A device vault's entries are put in today by
`DeviceVault::with_entries`: a device vault is a value since roadmap M6.35,
and the `put` both programs below call is gone.

`operator.device` replaced `operator.runtime` on 2026-12-25, when the
runtime vault was named the device vault (roadmap M3.33, decision 0033 as
amended): its first line and the information its key is derived under
became `atomos device vault`. It was written by the vault of develop
`46b25c9926`, before the rename, with those two strings set to the new
ones and nothing else changed, from `operator.vault` as it is -- so its key
is the one that vault's master key gives under the new label -- by the
test below, run once and taken out again. That vault's HKDF is the
derivation under test, so this vector pins the label and the format the
renamed code reads, not the derivation itself: that stays pinned by the
pool key of `operator.keys`, which `f5fd66de` wrote.
`operator.runtime`'s program, below, is shown as it ran, with the names of
then.

The operator's files as they were first written, on 2026-12-14, by a program
that depends on `atomos-vault` by path:

```rust
use atomos_vault::{Cost, EarlyKey, Runtime, Vault};
use secrecy::{ExposeSecret, SecretBox};

fn main() {
    let phrase = |text: &str| SecretBox::<str>::new(Box::from(text));
    let passphrase = phrase("the passphrase of a vault written before the move");
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).unwrap();
    vault.put("wlan_office", &SecretBox::new(Box::new(b"the wireless passphrase".to_vec()))).unwrap();
    vault.put("pppoe-isp", &SecretBox::new(Box::new(b"hunter2".to_vec()))).unwrap();
    std::fs::write("operator.vault", vault.written().unwrap()).unwrap();
    let mut runtime = Runtime::create(vault.runtime_key().unwrap()).unwrap();
    runtime.put("wireguard", &SecretBox::new(Box::new(b"a private key".to_vec()))).unwrap();
    std::fs::write("operator.runtime", runtime.written().unwrap()).unwrap();
    let early = EarlyKey::create().unwrap();
    std::fs::write("operator.early", early.sealed(&passphrase, Cost::FLOOR).unwrap()).unwrap();
    let mut keys = String::new();
    keys += &format!("early {}\n", hex::encode(early.bytes()));
    keys += &format!("pool tank {}\n", hex::encode(vault.pool_key("tank").unwrap().expose_secret()));
    std::fs::write("operator.keys", keys).unwrap();
}
```

`operator.device`, by a test of `tests/vault.rs` in that tree, run once
with `--nocapture`:

```rust
#[test]
fn writer_of_the_device_vault_fixture() {
    let vault = Vault::open(
        include_str!("fixtures/known/operator.vault"),
        &phrase(KNOWN),
    )
    .expect("it opens");
    let mut device = Runtime::create(vault.runtime_key().expect("a key")).expect("made");
    device
        .put(
            "wireguard",
            &atomos_secret::SecretBox::new(Box::new(b"a private key".to_vec())),
        )
        .expect("put");
    println!("BEGIN-FIXTURE\n{}END-FIXTURE", device.written().expect("written"));
}
```

Its `operator.vault` and `operator.keys` written again on 2026-12-23, by
`python3 repin.py operator.vault new.vault` beside `siv.py`; the early
key's line is what it prints. `siv.py`:

```python
# RFC 8452 AES-256-GCM-SIV, for the empty plaintext the library refuses;
# held to the library on non-empty input before it is used.
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
P = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1
def clmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a <<= 1; b >>= 1
    return r
def mod(a):
    while a.bit_length() > 128:
        a ^= P << (a.bit_length() - 129)
    return a
def mul(a, b): return mod(clmul(a, b))
def power(a, e):
    r = 1
    while e:
        if e & 1: r = mul(r, a)
        a = mul(a, a); e >>= 1
    return r
XINV128 = power(2, (1 << 128) - 1 - 128)  # x^-128
def dot(a, b): return mul(mul(a, b), XINV128)
def polyval(h, data):
    hk = int.from_bytes(h, "little"); s = 0
    for i in range(0, len(data), 16):
        s = dot(s ^ int.from_bytes(data[i:i+16], "little"), hk)
    return s.to_bytes(16, "little")
def ecb(key, block):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()
def pad(b): return b + b"\0" * (-len(b) % 16)
def seal_empty_tag(key, nonce, aad, pt=b""):
    blocks = [ecb(key, i.to_bytes(4, "little") + nonce)[:8] for i in range(6)]
    auth, enc = blocks[0] + blocks[1], b"".join(blocks[2:])
    lengths = (len(aad) * 8).to_bytes(8, "little") + (len(pt) * 8).to_bytes(8, "little")
    s = bytearray(polyval(auth, pad(aad) + pad(pt) + lengths))
    for i in range(12): s[i] ^= nonce[i]
    s[15] &= 0x7f
    return ecb(enc, bytes(s))
```

`repin.py`:

```python
from siv import seal_empty_tag
import base64, os, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
KNOWN = "the passphrase of a vault written before the move"
def b64d(t): return base64.b64decode(t + "=" * (-len(t) % 4))
def b64e(b): return base64.b64encode(b).decode().rstrip("=")
def hkdf(k, info): return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(k)
lines = open(sys.argv[1]).read().split("\n")
assert lines[0] == "atomos vault"
header = lines[1]
_, name, ver, params, salt = header.split("$")
p = dict(x.split("=") for x in params.split(","))
salt = b64d(salt)
out = subprocess.run(["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:" + KNOWN, "-kdfopt", "hexsalt:" + salt.hex(),
    "-kdfopt", "iter:" + p["t"], "-kdfopt", "memcost:" + p["m"], "-kdfopt", "lanes:" + p["p"], "ARGON2ID"], capture_output=True, text=True, check=True).stdout
K = bytes.fromhex(out.strip().replace(":", ""))
wrapped = b64d(lines[2])
master = AESGCMSIV(K).decrypt(wrapped[:12], wrapped[12:], header.encode())
print("old wrapping opens with Argon2id(passphrase): master key", len(master), "bytes", file=sys.stderr)
wrapping = hkdf(K, b"atomos vault wrapping")
nonce = os.urandom(12)
new_wrapped = nonce + AESGCMSIV(wrapping).encrypt(nonce, master, header.encode())
entries = [l for l in lines[3:] if l and not l.startswith("sealed ")]
body = "atomos vault\n" + header + "\n" + b64e(new_wrapped) + "\n" + "".join(e + "\n" for e in entries)
nonce2 = os.urandom(12)
seal = nonce2 + seal_empty_tag(master, nonce2, b"atomos vault seal\n" + body.encode())
open(sys.argv[2], "w").write(body + "sealed " + b64e(seal) + "\n")
# the old seal still checks with the master key: the entries are this vault's
old_body = "\n".join(lines[:-2]) + "\n"
old_seal = b64d(lines[-2][len("sealed "):])
assert seal_empty_tag(master, old_seal[:12], b"atomos vault seal\n" + old_body.encode()) == old_seal[12:]
print("early " + hkdf(K, b"atomos early key").hex())
```

The administrator's key:

```rust
use atomos_vault::administrator::PrivateKey;
use secrecy::{ExposeSecret, SecretBox};

fn main() {
    let passphrase = SecretBox::<str>::new(Box::from("the administrator's passphrase before the move"));
    let key = PrivateKey::generate().unwrap();
    std::fs::write("administrator.key", key.written(&passphrase).unwrap().expose_secret()).unwrap();
}
```

The project's vault, for that key:

```rust
use atomos_vault::administrator::PrivateKey;
use atomos_vault::project::{Anchor, Vault};
use secrecy::SecretBox;

fn main() {
    let passphrase = SecretBox::<str>::new(Box::from("the administrator's passphrase before the move"));
    let key = PrivateKey::read(&std::fs::read_to_string("administrator.key").unwrap(), &passphrase).unwrap();
    let public = key.public().unwrap();
    let fingerprint = public.fingerprint();
    let mut vault = Vault::create(&[public]).unwrap();
    vault.put("registry", &SecretBox::new(Box::new(b"a registry's token".to_vec()))).unwrap();
    vault.put_generated("backup", &SecretBox::new(Box::new(b"a generated backup key".to_vec()))).unwrap();
    vault.anchored(&Anchor {
        founder: Some(fingerprint.clone()),
        administrators: [fingerprint].into(),
        ..Anchor::default()
    }).unwrap();
    std::fs::write("project.vault", vault.written().unwrap()).unwrap();
}
```

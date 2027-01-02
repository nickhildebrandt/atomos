# Known answers

Fixed vectors in the format this atomos writes, which the vault's tests open
(`tests/vault.rs`): each pins a key derivation or a wrapping, so that a
changed label, cost or derivation fails a test instead of passing unseen.
They are never written again by the tree they test: a vector the code under
test rewrites pins nothing.

| File | What it is | What it pins |
| --- | --- | --- |
| `operator.vault` | an operator's vault at the floor's cost, two entries | the unlock key by Argon2id, the master key's wrapping under the key HKDF derives from it, each entry's seal, the tag over every line |
| `operator.device` | a device vault under the key the vault's unlock key derives for it | the device vault's key, derived by HKDF from the unlock key, and its tag over every line |
| `operator.keys` | the early key and the pool key of `tank` the unlock key derives, and the pool key of `tank` and the early key a device's own unlock key derives | each by HKDF under its label |
| `operator.master` | the operator's vault's master key wrapped under a device's own unlock key, 32 bytes of `0x44` | the device's master wrap: the key HKDF derives from the device's key, AES-256-GCM-SIV bound to the wrap's first line |
| `administrator.key` | an administrator's key file, encrypted PKCS#8 (scrypt, AES-256-CBC) under its passphrase | the key file's read |
| `project.vault` | a project's vault for that administrator, one entry generated, anchored to the key as founder and administrator | the recipient's wrapping, the entries' seals, the anchor's seal, the tag over every line |

Every secret is a test's own, made for these files, and no project has
them.

On 2027-01-01 a vault's last line became its tag (D-20270101-1108-6):
HMAC-SHA-256 under the key HKDF-SHA-256 derives from the vault's own key
under `atomos vault tag`, over every line above it, in place of the seal
under the vault's key itself. The last line of `operator.vault`,
`operator.device` and `project.vault` was written again that day by
`python3 retag.py` beside `siv.py`, below -- Python's `hmac` and `hashlib`
for the HKDF and the tag, and for opening the vaults' keys OpenSSL's
command line and Python's `cryptography` 43 as `repin_device.py` did --
never by the tree it pins. It checked each file's old seal under the key
it opened before it wrote the tag; no other line changed. The project
vault's key is the one Python's `cryptography` opened its stanza to,
pinned in `atomos-cryptography`'s `age.rs`. `tests/vault.rs` holds each
file's old seal and new tag.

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
was the one that vault's master key gave under the new label -- by the
test below, run once and taken out again. That vault's HKDF was the
derivation under test, so this vector pinned the label and the format the
renamed code reads, not the derivation itself, until devicekey wrote it
again (below).
`operator.runtime`'s program, below, is shown as it ran, with the names of
then.

On 2026-12-24 (devicekey, D-20261224-0120) the device vault's key and each
pool's key came to be derived from the unlock key K rather than from the
master key two devices of one image share, and a device came to keep the
master key wrapped under an unlock key of its own. `operator.keys`' pool
key was written again, and `operator.master` and the device's lines of
`operator.keys` written, that day by `python3 repin_device.py` beside
`siv.py` -- OpenSSL's command line for Argon2id, Python's `cryptography`
43 for HKDF and AES-256-GCM-SIV, `siv.py` for the seal over the lines --
never by the tree it pins; that program ran before the rename, on
`operator.runtime`, and called the master wrap `operator.device`. When
devicekey was laid on the renamed tree, on 2026-12-27, `operator.device`'s
wrapped line and seal were written again, under the device vault's key K
derives, by the `repin_device.py` of that day, beside the same `siv.py`;
it checked the old wrapping and the old seal, the master wrap and the four
keys of `operator.keys` before it wrote, and the device vault's master key
and entry are the ones of 2026-12-14. Both programs are below.

The operator's files as they were first written, on 2026-12-14, by a program
that depends on `atomos-vault` by path:

```rust
use atomos_vault::{Cost, EarlyKey, Runtime, Vault};
use secrecy::{ExposeSecret, SecretBox};

fn main() {
    let phrase = |text: &str| SecretBox::<str>::new(Box::from(text));
    let passphrase = phrase("the passphrase of a vault written before the move");
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).unwrap();
    vault.put("wlan_office", &Buffer::from(&b"the wireless passphrase"[..])).unwrap();
    vault.put("pppoe-isp", &Buffer::from(&b"hunter2"[..])).unwrap();
    std::fs::write("operator.vault", vault.written().unwrap()).unwrap();
    let mut runtime = Runtime::create(vault.runtime_key().unwrap()).unwrap();
    runtime.put("wireguard", &Buffer::from(&b"a private key"[..])).unwrap();
    std::fs::write("operator.runtime", runtime.written().unwrap()).unwrap();
    let early = EarlyKey::create().unwrap();
    std::fs::write("operator.early", early.sealed(&passphrase, Cost::FLOOR).unwrap()).unwrap();
    let mut keys = String::new();
    keys += &format!("early {}\n", atomos_hexadecimal::encode(early.bytes()));
    keys += &format!("pool tank {}\n", atomos_hexadecimal::encode(vault.pool_key("tank").unwrap().expose_secret()));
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
    vault.put("registry", &Buffer::from(&b"a registry's token"[..])).unwrap();
    vault.put_generated("backup", &Buffer::from(&b"a generated backup key"[..])).unwrap();
    vault.anchored(&Anchor {
        founder: Some(fingerprint.clone()),
        administrators: [fingerprint].into(),
        ..Anchor::default()
    }).unwrap();
    std::fs::write("project.vault", vault.written().unwrap()).unwrap();
}
```

`repin_device.py`, of 2026-12-24 (the device's runtime line it printed is
not kept: a runtime key is read by nothing but the runtime vault it opens):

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
lines = open("operator.vault").read().split("\n")
assert lines[0] == "atomos vault"
header = lines[1]
_, name, ver, params, salt = header.split("$")
p = dict(x.split("=") for x in params.split(","))
salt = b64d(salt)
out = subprocess.run(["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:" + KNOWN, "-kdfopt", "hexsalt:" + salt.hex(),
    "-kdfopt", "iter:" + p["t"], "-kdfopt", "memcost:" + p["m"], "-kdfopt", "lanes:" + p["p"], "ARGON2ID"], capture_output=True, text=True, check=True).stdout
K = bytes.fromhex(out.strip().replace(":", ""))
wrapped = b64d(lines[2])
master = AESGCMSIV(hkdf(K, b"atomos vault wrapping")).decrypt(wrapped[:12], wrapped[12:], header.encode())
rlines = open("operator.runtime").read().split("\n")
assert rlines[0] == "atomos runtime vault"
rwrapped = b64d(rlines[1])
rmaster = AESGCMSIV(hkdf(master, b"atomos runtime vault")).decrypt(rwrapped[:12], rwrapped[12:], b"atomos runtime vault")
nonce = os.urandom(12)
new_rwrapped = nonce + AESGCMSIV(hkdf(K, b"atomos runtime vault")).encrypt(nonce, rmaster, b"atomos runtime vault")
rentries = [l for l in rlines[2:] if l and not l.startswith("sealed ")]
rbody = "atomos runtime vault\n" + b64e(new_rwrapped) + "\n" + "".join(e + "\n" for e in rentries)
old_rbody = "\n".join(rlines[:-2]) + "\n"
old_rseal = b64d(rlines[-2][len("sealed "):])
assert seal_empty_tag(rmaster, old_rseal[:12], b"atomos vault seal\n" + old_rbody.encode()) == old_rseal[12:]
nonce2 = os.urandom(12)
rseal = nonce2 + seal_empty_tag(rmaster, nonce2, b"atomos vault seal\n" + rbody.encode())
open("new.runtime", "w").write(rbody + "sealed " + b64e(rseal) + "\n")
D = bytes([0x44]) * 32
nonce3 = os.urandom(12)
dwrap = nonce3 + AESGCMSIV(hkdf(D, b"atomos vault wrapping")).encrypt(nonce3, master, b"atomos device vault master")
open("new.device", "w").write("atomos device vault master\n" + b64e(dwrap) + "\n")
keys = open("operator.keys").read().split("\n")
early = [l for l in keys if l.startswith("early ")][0]
assert early == "early " + hkdf(K, b"atomos early key").hex()
out = early + "\n"
out += "pool tank " + hkdf(K, b"atomos pool tank").hex() + "\n"
out += "device pool tank " + hkdf(D, b"atomos pool tank").hex() + "\n"
out += "device early " + hkdf(D, b"atomos early key").hex() + "\n"
out += "device runtime " + hkdf(D, b"atomos runtime vault").hex() + "\n"
open("new.keys", "w").write(out)
```

`repin_device.py` of 2026-12-27, on the renamed tree:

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
lines = open("operator.vault").read().split("\n")
assert lines[0] == "atomos vault"
header = lines[1]
_, name, ver, params, salt = header.split("$")
p = dict(x.split("=") for x in params.split(","))
salt = b64d(salt)
out = subprocess.run(["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:" + KNOWN, "-kdfopt", "hexsalt:" + salt.hex(),
    "-kdfopt", "iter:" + p["t"], "-kdfopt", "memcost:" + p["m"], "-kdfopt", "lanes:" + p["p"], "ARGON2ID"], capture_output=True, text=True, check=True).stdout
K = bytes.fromhex(out.strip().replace(":", ""))
wrapped = b64d(lines[2])
master = AESGCMSIV(hkdf(K, b"atomos vault wrapping")).decrypt(wrapped[:12], wrapped[12:], header.encode())
LINE = b"atomos device vault"
rlines = open("operator.device").read().split("\n")
assert rlines[0] == LINE.decode()
rwrapped = b64d(rlines[1])
# the device vault as the tree before devicekey wrote it: under the master key's derivation
rmaster = AESGCMSIV(hkdf(master, LINE)).decrypt(rwrapped[:12], rwrapped[12:], LINE)
old_rbody = "\n".join(rlines[:-2]) + "\n"
old_rseal = b64d(rlines[-2][len("sealed "):])
assert seal_empty_tag(rmaster, old_rseal[:12], b"atomos vault seal\n" + old_rbody.encode()) == old_rseal[12:]
nonce = os.urandom(12)
new_rwrapped = nonce + AESGCMSIV(hkdf(K, LINE)).encrypt(nonce, rmaster, LINE)
rentries = [l for l in rlines[2:] if l and not l.startswith("sealed ")]
rbody = LINE.decode() + "\n" + b64e(new_rwrapped) + "\n" + "".join(e + "\n" for e in rentries)
nonce2 = os.urandom(12)
rseal = nonce2 + seal_empty_tag(rmaster, nonce2, b"atomos vault seal\n" + rbody.encode())
open("new.device", "w").write(rbody + "sealed " + b64e(rseal) + "\n")
# devicekey's master wrap and keys of 2026-12-24, checked, not written again
D = bytes([0x44]) * 32
mlines = open("operator.master").read().split("\n")
assert mlines[0] == "atomos device vault master" and mlines[2:] == [""]
dwrap = b64d(mlines[1])
assert AESGCMSIV(hkdf(D, b"atomos vault wrapping")).decrypt(dwrap[:12], dwrap[12:], b"atomos device vault master") == master
keys = dict(l.rsplit(" ", 1) for l in open("operator.keys").read().split("\n") if l)
assert keys["early"] == hkdf(K, b"atomos early key").hex()
assert keys["pool tank"] == hkdf(K, b"atomos pool tank").hex()
assert keys["device pool tank"] == hkdf(D, b"atomos pool tank").hex()
assert keys["device early"] == hkdf(D, b"atomos early key").hex()
print("checked: the old wrapping and seal, the master wrap, the four keys", file=sys.stderr)
```

`retag.py`, of 2027-01-01:

```python
# The known answers' last lines written again on 2027-01-01, when a vault's
# last line became its tag (D-20270101-1108-6): HMAC-SHA-256 under the key
# HKDF-SHA-256 derives from the vault's key under b"atomos vault tag", over
# every line above it -- both by Python's hmac and hashlib. The vaults' keys
# are opened as repin_device.py opened them (OpenSSL's command line for
# Argon2id, Python's cryptography for AES-256-GCM-SIV); the project vault's
# is the one Python's cryptography opened its stanza to
# (atomos-cryptography's age.rs, its test of the pinned project vault). Each
# file's old seal is checked under its key by siv.py before the tag is
# written.
from siv import seal_empty_tag
import base64, hashlib, hmac, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
KNOWN = "the passphrase of a vault written before the move"
PROJECT = bytes.fromhex("f2ede98408e83e02fb26700735f342f70e0316c82899d748d9e29bb8696fe921")
def b64d(t): return base64.b64decode(t + "=" * (-len(t) % 4))
def b64e(b): return base64.b64encode(b).decode().rstrip("=")
def hkdf(k, info):
    prk = hmac.new(b"\0" * 32, k, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
def retag(name, key):
    lines = open(name).read().split("\n")
    assert lines[-1] == "" and lines[-2].startswith("sealed ")
    body = "\n".join(lines[:-2]) + "\n"
    old = b64d(lines[-2][len("sealed "):])
    assert seal_empty_tag(key, old[:12], b"atomos vault seal\n" + body.encode()) == old[12:]
    tag = hmac.new(hkdf(key, b"atomos vault tag"), body.encode(), hashlib.sha256).digest()
    open(name, "w").write(body + "tag " + b64e(tag) + "\n")
    print(name, "old", lines[-2][len("sealed "):], "new", b64e(tag))
lines = open("operator.vault").read().split("\n")
assert lines[0] == "atomos vault"
header = lines[1]
_, name, ver, params, salt = header.split("$")
p = dict(x.split("=") for x in params.split(","))
out = subprocess.run(["openssl", "kdf", "-keylen", "32", "-kdfopt", "pass:" + KNOWN, "-kdfopt", "hexsalt:" + b64d(salt).hex(),
    "-kdfopt", "iter:" + p["t"], "-kdfopt", "memcost:" + p["m"], "-kdfopt", "lanes:" + p["p"], "ARGON2ID"], capture_output=True, text=True, check=True).stdout
K = bytes.fromhex(out.strip().replace(":", ""))
wrapped = b64d(lines[2])
master = AESGCMSIV(hkdf(K, b"atomos vault wrapping")).decrypt(wrapped[:12], wrapped[12:], header.encode())
LINE = b"atomos device vault"
rlines = open("operator.device").read().split("\n")
assert rlines[0] == LINE.decode()
rwrapped = b64d(rlines[1])
rmaster = AESGCMSIV(hkdf(K, LINE)).decrypt(rwrapped[:12], rwrapped[12:], LINE)
retag("operator.vault", master)
retag("operator.device", rmaster)
retag("project.vault", PROJECT)
```

# Known answers

Fixed vectors in the format this atomos writes, which the vault's tests open
(`tests/vault.rs`): each pins a key derivation or a wrapping, so that a
changed label, cost or derivation fails a test instead of passing unseen.
They are never written again by the tree they test: a vector the code under
test rewrites pins nothing.

| File | What it is | What it pins |
| --- | --- | --- |
| `operator.vault` | an operator's vault at the floor's cost, two entries | the passphrase's key by Argon2id, the master key's wrapping, each entry's seal, the seal over every line |
| `operator.device` | a device vault under the key that vault derives for it | the device vault's key, derived by HKDF |
| `operator.early` | an early key sealed under the vault's passphrase | the early key's file and its wrapping |
| `operator.keys` | the early key, and the pool key the vault derives | the pool key of `tank`, by HKDF under its label |
| `administrator.key` | an administrator's key file, encrypted PKCS#8 (scrypt, AES-256-CBC) under its passphrase | the key file's read |
| `project.vault` | a project's vault for that administrator, one entry generated, anchored to the key as founder and administrator | the recipient's wrapping, the entries' seals, the anchor's seal |

Every secret is a test's own, made for these files, and no project has
them.

The operator's files and the administrator's key were written on
2026-12-14 by the vault at commit `f5fd66de`, in the same format as today's:
an independent writer, before the vault's cryptography moved into
`atomos-cryptography`
([decision 0074](../../../../../docs/decisions/0074-the-cryptography-crate.md)).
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

The operator's files, by a program that depends on `atomos-vault` by path:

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

# Written before the move

The files here were written by `atomos-vault` as it was at commit
`f5fd66de`, before its seal, its Argon2id, its HKDF and its randomness moved
into `atomos-cryptography` ([decision
0074](../../../../../docs/decisions/0074-the-cryptography-crate.md)). The
vault's tests hold the code after the move to open them as they were
written (`tests/vault.rs`). They are evidence of the move, so they are
never written again by the tree they test: the programs below use the
vault's interface at `f5fd66de`, which no longer builds against today's.

| File | What it is |
| --- | --- |
| `before-the-move.vault` | an operator's vault at the floor's cost, two entries |
| `before-the-move.runtime` | a runtime vault under that vault's runtime key |
| `before-the-move.early` | an early key sealed under the vault's passphrase |
| `before-the-move.keys` | the early key, and the pool and members keys the vault derived |
| `before-the-move.administrator` | an administrator's key file, encrypted PKCS#8 under its passphrase |
| `before-the-move.project` | a project vault for that administrator, one entry generated |

Every secret is a test's own, made for these files.

To write them again from `f5fd66de`: take its `crates/atomos-vault` out of
the repository into a directory of its own, give its `Cargo.toml` the
workspace's versions in place of `workspace = true`, and build a program
that depends on it by path; run it here.

The operator's vaults and the early key:

```rust
use atomos_vault::{Cost, EarlyKey, Runtime, Vault};
use secrecy::{ExposeSecret, SecretBox};

fn main() {
    let phrase = |text: &str| SecretBox::<str>::new(Box::from(text));
    let passphrase = phrase("the passphrase of a vault written before the move");
    let mut vault = Vault::create(&passphrase, Cost::FLOOR).unwrap();
    vault.put("wlan_office", &SecretBox::new(Box::new(b"the wireless passphrase".to_vec()))).unwrap();
    vault.put("pppoe-isp", &SecretBox::new(Box::new(b"hunter2".to_vec()))).unwrap();
    std::fs::write("before-the-move.vault", vault.written().unwrap()).unwrap();
    let mut runtime = Runtime::create(vault.runtime_key().unwrap()).unwrap();
    runtime.put("wireguard", &SecretBox::new(Box::new(b"a private key".to_vec()))).unwrap();
    std::fs::write("before-the-move.runtime", runtime.written().unwrap()).unwrap();
    let early = EarlyKey::create().unwrap();
    std::fs::write("before-the-move.early", early.sealed(&passphrase, Cost::FLOOR).unwrap()).unwrap();
    let mut keys = String::new();
    keys += &format!("early {}\n", hex::encode(early.bytes()));
    keys += &format!("pool tank {}\n", hex::encode(vault.pool_key("tank").unwrap().expose_secret()));
    keys += &format!("members {}\n", hex::encode(vault.members_key().unwrap().expose_secret()));
    std::fs::write("before-the-move.keys", keys).unwrap();
}
```

The administrator's key and the project vault:

```rust
use atomos_vault::administrator::PrivateKey;
use atomos_vault::project::Vault;
use secrecy::{ExposeSecret, SecretBox};

fn main() {
    let passphrase = SecretBox::<str>::new(Box::from("the administrator's passphrase before the move"));
    let key = PrivateKey::generate().unwrap();
    std::fs::write("before-the-move.administrator", key.written(&passphrase).unwrap().expose_secret()).unwrap();
    let mut vault = Vault::create(&[key.public().unwrap()]).unwrap();
    vault.put("registry", &SecretBox::new(Box::new(b"a registry's token".to_vec()))).unwrap();
    vault.put_generated("backup", &SecretBox::new(Box::new(b"a generated backup key".to_vec()))).unwrap();
    std::fs::write("before-the-move.project", vault.written().unwrap()).unwrap();
}
```

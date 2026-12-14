// SPDX-License-Identifier: Apache-2.0

//! A vault, from a passphrase to a file and back.
//!
//! Everything here derives a key at the real floor — m = 64 MiB, t = 3, p = 4
//! — because there are no fast parameters to use: [`Cost::is_sound`] refuses
//! anything below it, for a test as much as for a release
//! ([decision 0001](../../../docs/decisions/0001-argon2-parameters.md)). That
//! costs a fraction of a second per derivation and is the point rather than
//! the price.

use atomos_cryptography::password::Cost;
use atomos_vault::{Error, Runtime, SECRET_LENGTHS, Vault, random_passphrase, random_secret};
use secrecy::SecretBox;

/// A passphrase, as the type that will not print itself.
fn phrase(text: &str) -> SecretBox<str> {
    SecretBox::new(text.to_owned().into_boxed_str())
}

/// A secret, as one goes in.
fn secret(bytes: &[u8]) -> SecretBox<Vec<u8>> {
    SecretBox::new(Box::new(bytes.to_vec()))
}

/// What comes out, as bytes a test can look at.
fn seen(vault: &Vault, name: &str) -> Vec<u8> {
    use secrecy::ExposeSecret as _;
    vault
        .get(name)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_journal::said(&error)))
        .expose_secret()
        .clone()
}

/// A vault with two entries in it, and what it is written as.
fn two_entries() -> (Vault, String) {
    let mut vault = Vault::create(&phrase("a long passphrase"), Cost::FLOOR).expect("a vault");
    vault
        .put("wlan_office", &secret(b"the wireless passphrase"))
        .expect("a name and a secret");
    vault
        .put("pppoe-isp", &secret(b"hunter2"))
        .expect("a name and a secret");

    let written = vault.written().expect("written");
    (vault, written)
}

#[test]
fn what_went_in_comes_out_again() {
    let (_, written) = two_entries();
    let opened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");

    assert_eq!(seen(&opened, "wlan_office"), b"the wireless passphrase");
    assert_eq!(seen(&opened, "pppoe-isp"), b"hunter2");
    assert_eq!(
        Vault::names(&written).expect("the names"),
        ["pppoe-isp", "wlan_office"],
        "and nothing else"
    );
}

#[test]
fn the_names_are_readable_without_the_passphrase() {
    // The whole reason the file is shaped the way it is: `atomos validate`
    // resolves a `vault:` reference against a vault it cannot open.
    let (_, written) = two_entries();
    assert_eq!(
        Vault::names(&written).expect("names"),
        ["pppoe-isp", "wlan_office"]
    );
    assert!(
        !written.contains("hunter2"),
        "and nothing else is readable:\n{written}"
    );
}

#[test]
fn another_passphrase_does_not_open_it() {
    let (_, written) = two_entries();
    let Err(error) = Vault::open(&written, &phrase("a different passphrase")) else {
        panic!("that is not the passphrase");
    };
    assert!(
        matches!(error, Error::Passphrase),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("cannot tell the difference"),
        "and it does not pretend to know which half is wrong: {}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_cheaper_derivation_in_the_header_is_refused_rather_than_used() {
    // An attacker who can rewrite the file could otherwise ask for a key
    // derived from nothing. Two things refuse it: the floor, and the fact that
    // the header is what the master key was sealed against.
    let (_, written) = two_entries();
    let weakened = written.replace("m=65536", "m=8");

    let Err(error) = Vault::open(&weakened, &phrase("a long passphrase")) else {
        panic!("a vault that cheap is not one to open");
    };
    assert!(
        matches!(error, Error::Weak { .. }),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("decision 0001"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_derivation_no_machine_finishes_is_refused_before_it_is_started() {
    // The cost is read before anything in the vault can be checked: a header
    // asking for four billion passes would hold the command for hours.
    let (_, written) = two_entries();
    let endless = written.replace("t=3", "t=4294967295");

    let started = std::time::Instant::now();
    let Err(error) = Vault::open(&endless, &phrase("a long passphrase")) else {
        panic!("a vault that costly is not one to open");
    };
    assert!(
        matches!(error, Error::Excessive { .. }),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    let Err(error) = Vault::create(
        &phrase("a long passphrase"),
        Cost::new(
            Cost::CEILING.memory() + 1,
            Cost::DEFAULT.passes(),
            Cost::DEFAULT.lanes(),
        ),
    ) else {
        panic!("nor one to make");
    };
    assert!(
        matches!(error, Error::Excessive { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_entry_written_twice_is_damage_rather_than_an_update() {
    // A merge that kept both lines would otherwise open with whichever came
    // last.
    let (_, written) = two_entries();
    let line = written
        .lines()
        .find(|line| line.starts_with("wlan_office\t"))
        .expect("the entry")
        .to_owned();
    // Beside the first, where a merge would leave it: above the seal.
    let twice = written.replacen(&line, &format!("{line}\n{line}"), 1);

    let Err(error) = Vault::open(&twice, &phrase("a long passphrase")) else {
        panic!("one name, two secrets");
    };
    assert!(
        error.to_string().contains("in it twice"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_header_that_was_edited_at_all_stops_the_vault_opening() {
    // Even an edit that raises the cost: the header is associated data, so a
    // different header is a different key.
    let (_, written) = two_entries();
    let raised = written.replace("t=3", "t=4");

    assert!(Vault::open(&raised, &phrase("a long passphrase")).is_err());

    // And one that leaves the key as it was: the same three parameters in
    // another order, which the reader accepts and the derivation cannot tell
    // apart. Only the header being sealed with the key refuses it.
    let parameters = written
        .split('$')
        .find(|part| part.starts_with("m="))
        .expect("the parameters");
    let mut reordered: Vec<&str> = parameters.split(',').collect();
    reordered.reverse();
    let edited = written.replacen(parameters, &reordered.join(","), 1);
    assert_ne!(edited, written, "the edit has to be an edit");
    let Err(error) = Vault::open(&edited, &phrase("a long passphrase")) else {
        panic!("a header that is not the one sealed opened");
    };
    assert!(
        matches!(error, Error::Passphrase),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_entry_moved_to_another_name_does_not_open() {
    // Each entry is sealed against its own name, so renaming one in an editor
    // produces a line that is there and does not work -- rather than a secret
    // answering to a name nobody gave it.
    let (_, written) = two_entries();
    let swapped = written.replace("wlan_office\t", "wlan_elsewhere\t");

    // The vault as a whole says so first: it is not what its seal was made
    // over.
    let Err(error) = Vault::open(&swapped, &phrase("a long passphrase")) else {
        panic!("a renamed line opened");
    };
    assert!(
        matches!(error, Error::Unsealed),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_secret_that_was_edited_stops_being_a_secret() {
    let (_, written) = two_entries();
    // One character of the sealed value, which is base64, so this is a byte.
    let at = written.find("pppoe-isp\t").expect("it is in there") + 12;
    let mut damaged = written.clone();
    let letter = if &damaged[at..=at] == "A" { "B" } else { "A" };
    damaged.replace_range(at..=at, letter);

    let Err(error) = Vault::open(&damaged, &phrase("a long passphrase")) else {
        panic!("an edited line opened");
    };
    assert!(
        matches!(error, Error::Unsealed),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn an_entry_put_back_from_an_older_version_does_not_open() {
    // Q-100: each entry is sealed with its own name, so a line from git
    // history for the same name opened as well as it ever did -- a password
    // rotated because it leaked came back, and nothing noticed. The seal over
    // the whole file is what notices.
    let (mut vault, before) = two_entries();
    vault
        .put("pppoe-isp", &secret(b"the rotated password"))
        .expect("replaced");
    let after = vault.written().expect("written");
    let line = |written: &str| {
        written
            .lines()
            .find(|line| line.starts_with("pppoe-isp\t"))
            .expect("the entry")
            .to_owned()
    };
    let put_back = after.replacen(&line(&after), &line(&before), 1);
    assert_ne!(put_back, after, "the old line is a different line");

    let Err(error) = Vault::open(&put_back, &phrase("a long passphrase")) else {
        panic!("the leaked password came back");
    };
    assert!(
        matches!(error, Error::Unsealed),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("put back"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_line_taken_away_or_added_stops_the_vault_opening() {
    let (_, written) = two_entries();
    let without_one: String = written
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("wlan_office\t"))
        .collect();
    let (other, _) = two_entries();
    let another = other.written().expect("written");
    let theirs = another
        .lines()
        .find(|line| line.starts_with("wlan_office\t"))
        .expect("an entry")
        .replacen("wlan_office", "wlan_guest", 1);
    let with_one_more = written.replacen("pppoe-isp\t", &format!("{theirs}\npppoe-isp\t"), 1);

    for edited in [without_one, with_one_more] {
        let Err(error) = Vault::open(&edited, &phrase("a long passphrase")) else {
            panic!("an edited vault opened:\n{edited}");
        };
        assert!(
            matches!(error, Error::Unsealed),
            "{}",
            atomos_journal::said(&error)
        );
    }

    // A vault without its seal is no vault at all, and says so before
    // anybody is asked for a passphrase.
    let unsealed: String = written
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("sealed "))
        .collect();
    assert!(matches!(
        Vault::names(&unsealed),
        Err(Error::Damaged { .. })
    ));
}

#[test]
fn the_same_vault_written_twice_holds_the_same_secrets() {
    // Not the same bytes: the master key is wrapped with a fresh nonce each
    // time, so two files that look different hold the same thing. What is
    // deterministic is the *order*, which is what a diff needs.
    let (vault, written) = two_entries();
    let again = vault.written().expect("written");

    assert_ne!(written, again, "the wrapping is fresh");
    assert_eq!(
        Vault::names(&written).expect("names"),
        Vault::names(&again).expect("names")
    );

    let opened = Vault::open(&again, &phrase("a long passphrase")).expect("it opens");
    assert_eq!(seen(&opened, "pppoe-isp"), b"hunter2");
}

#[test]
fn an_entry_can_be_replaced_and_taken_out() {
    let (mut vault, _) = two_entries();
    vault
        .put("pppoe-isp", &secret(b"a new password"))
        .expect("replaced");
    assert_eq!(seen(&vault, "pppoe-isp"), b"a new password");

    assert!(vault.remove("wlan_office"));
    assert!(!vault.remove("wlan_office"), "it was already gone");

    let Err(error) = vault.get("wlan_office") else {
        panic!("it is gone");
    };
    assert!(
        matches!(error, Error::Missing { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_name_a_vault_cannot_hold_is_refused_when_it_is_put_in() {
    let mut vault = Vault::create(&phrase("a long passphrase"), Cost::FLOOR).expect("a vault");
    let Err(error) = vault.put("Not A Name", &secret(b"x")) else {
        panic!("that is not a name");
    };
    assert!(
        matches!(error, Error::Name { .. }),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("vault:<name>"),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_vault_cannot_be_made_below_the_floor_either() {
    // The floor is not a rule about files somebody else wrote: it is a rule
    // about vaults, so there are no fast parameters for a test to use.
    let cheap = Cost::new(8, 1, 1);
    let Err(error) = Vault::create(&phrase("a long passphrase"), cheap) else {
        panic!("that is not a vault anybody should have");
    };
    assert!(
        matches!(error, Error::Weak { .. }),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_vault_says_how_many_entries_it_has_and_nothing_else() {
    // A Debug that printed the key or the ciphertexts would put them in a log
    // the first time somebody added a `dbg!` to something holding one.
    let (vault, _) = two_entries();
    let printed = format!("{vault:?}");
    assert!(printed.contains("entries: 2"), "{printed}");
    assert!(!printed.contains("master"), "{printed}");
}

/// What the shipped cost actually costs, on this machine.
///
/// Decision 0001 sets the budget at about a second of wall clock and makes
/// `m` the knob. `#[ignore]`d because it is a measurement rather than an
/// assertion: it runs when somebody asks, and what it prints goes into
/// `docs/measurements/`.
#[test]
#[ignore = "a measurement: run it with --ignored when the default cost is in question"]
fn what_the_default_cost_costs() {
    let started = std::time::Instant::now();
    let vault = Vault::create(&phrase("a long passphrase"), Cost::DEFAULT).expect("a vault");
    let made = started.elapsed();

    let started = std::time::Instant::now();
    let written = vault.written().expect("written");
    let saved = started.elapsed();

    let started = std::time::Instant::now();
    Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    let opened = started.elapsed();

    println!(
        "m={} KiB, t={}, p={}: create {made:?}, write {saved:?}, open {opened:?}",
        Cost::DEFAULT.memory(),
        Cost::DEFAULT.passes(),
        Cost::DEFAULT.lanes()
    );
}

// --- the runtime half (Q-128) -----------------------------------------------

/// What comes out of a runtime vault, as bytes a test can look at.
fn kept(runtime: &Runtime, name: &str) -> Vec<u8> {
    use secrecy::ExposeSecret as _;
    runtime
        .get(name)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_journal::said(&error)))
        .expose_secret()
        .clone()
}

#[test]
fn a_machine_s_runtime_vault_opens_with_the_vault_it_was_built_with() {
    // Made on a first boot with the key the image's vault gives, and opened
    // on every boot after with the key the same vault file gives again --
    // a rebuild from it, opened anew.
    let (vault, written) = two_entries();
    let mut runtime = Runtime::create(vault.runtime_key().expect("a key")).expect("a vault");
    runtime
        .put("ssh_host_ed25519_key", &secret(b"the host key"))
        .expect("a name and a secret");
    runtime.put("gone", &secret(b"soon")).expect("put");
    assert!(runtime.remove("gone"));
    assert!(!runtime.remove("gone"), "it was already gone");
    let kept_file = runtime.written().expect("written");
    assert!(
        kept_file.starts_with("atomos runtime vault\n"),
        "{kept_file}"
    );

    let rebuilt = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    let opened =
        Runtime::open(&kept_file, rebuilt.runtime_key().expect("a key")).expect("it opens");
    assert_eq!(kept(&opened, "ssh_host_ed25519_key"), b"the host key");
    assert_eq!(opened.names().collect::<Vec<_>>(), ["ssh_host_ed25519_key"]);
    assert!(opened.holds("ssh_host_ed25519_key") && !opened.holds("wlan_office"));

    // Another vault -- another configuration's, or one made again -- does
    // not, and says which kind of wrong that is.
    let (other, _) = two_entries();
    let Err(error) = Runtime::open(&kept_file, other.runtime_key().expect("a key")) else {
        panic!("another vault's key opened it");
    };
    assert!(
        matches!(error, Error::Foreign),
        "{}",
        atomos_journal::said(&error)
    );
}

#[test]
fn a_runtime_vault_is_sealed_whole_as_the_vault_is() {
    let (vault, _) = two_entries();
    let key = || vault.runtime_key().expect("a key");
    let mut runtime = Runtime::create(key()).expect("a vault");
    runtime
        .put("ssh_host_ed25519_key", &secret(b"the first key"))
        .expect("put");
    let first = runtime.written().expect("written");
    runtime
        .put("ssh_host_ed25519_key", &secret(b"the second key"))
        .expect("put");
    runtime.put("another", &secret(b"x")).expect("put");
    let second = runtime.written().expect("written");

    // An entry put back from the first file into the second, a line taken
    // away, and the seal taken away: none of them open.
    let older = first
        .lines()
        .find(|line| line.starts_with("ssh_host_ed25519_key\t"))
        .expect("the entry");
    let put_back: String = second
        .lines()
        .map(|line| {
            if line.starts_with("ssh_host_ed25519_key\t") {
                format!("{older}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    let without_one: String = second
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("another\t"))
        .collect();
    for edited in [put_back, without_one] {
        let Err(error) = Runtime::open(&edited, key()) else {
            panic!("an edited runtime vault opened:\n{edited}");
        };
        assert!(
            matches!(error, Error::Unsealed),
            "{}",
            atomos_journal::said(&error)
        );
    }
    let unsealed: String = second
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("sealed "))
        .collect();
    assert!(matches!(
        Runtime::open(&unsealed, key()),
        Err(Error::Damaged { .. })
    ));
    let opened = Runtime::open(&second, key()).expect("the file as written opens");
    assert_eq!(kept(&opened, "ssh_host_ed25519_key"), b"the second key");
}

#[test]
fn one_half_is_never_read_as_the_other() {
    let (vault, written) = two_entries();
    let runtime = Runtime::create(vault.runtime_key().expect("a key")).expect("a vault");
    let kept_file = runtime.written().expect("written");
    assert!(matches!(
        Runtime::open(&written, vault.runtime_key().expect("a key")),
        Err(Error::Damaged { .. })
    ));
    assert!(matches!(
        Vault::names(&kept_file),
        Err(Error::Damaged { .. })
    ));
    assert!(matches!(
        Vault::open(&kept_file, &phrase("a long passphrase")),
        Err(Error::Damaged { .. })
    ));
}

#[test]
fn the_runtime_key_is_the_vault_s_own_and_no_other() {
    // One vault gives one key, however often it is asked and however it was
    // opened; two vaults give two. Seen through what each key opens, as the
    // key itself is never shown.
    let (vault, written) = two_entries();
    let runtime = Runtime::create(vault.runtime_key().expect("a key")).expect("a vault");
    let kept_file = runtime.written().expect("written");
    for _ in 0..2 {
        let reopened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
        assert!(Runtime::open(&kept_file, reopened.runtime_key().expect("a key")).is_ok());
    }
    assert_eq!(
        format!("{:?}", vault.runtime_key().expect("a key")),
        "RuntimeKey"
    );
    assert_eq!(format!("{runtime:?}"), "Runtime { entries: 0, .. }");
}

#[test]
fn a_pool_s_key_is_the_vault_s_own_for_that_pool_and_no_other() {
    // Q-131, Q-369: thirty-two bytes, the raw key ZFS takes; the same for
    // one vault and one pool however often it is asked and however the vault
    // was opened -- the keyring derives it again at every boot -- and another
    // for another pool, another vault, or the runtime vault.
    use secrecy::ExposeSecret as _;
    let (vault, written) = two_entries();
    let key = |vault: &Vault, pool: &str| *vault.pool_key(pool).expect("a key").expose_secret();
    let data = key(&vault, "data");
    assert_eq!(data.len(), atomos_vault::POOL_KEY);
    let reopened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    assert_eq!(key(&reopened, "data"), data);
    assert_ne!(key(&vault, "system"), data);
    // A name that is a prefix of another's is another pool all the same.
    assert_ne!(key(&vault, "dat"), data);
    let other = Vault::create(&phrase("a long passphrase"), Cost::FLOOR).expect("a vault");
    assert_ne!(key(&other, "data"), data);
    assert!(data.iter().any(|byte| *byte != 0));
}

#[test]
fn the_key_of_the_pools_members_is_the_vault_s_own_and_no_pool_s() {
    // Q-370: the same for one vault however it was opened -- a rebuild
    // gives its disks the same GUIDs -- another for another vault, and
    // neither the runtime vault's nor any pool's.
    use secrecy::ExposeSecret as _;
    let (vault, written) = two_entries();
    let key = |vault: &Vault| *vault.members_key().expect("a key").expose_secret();
    let members = key(&vault);
    let reopened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    assert_eq!(key(&reopened), members);
    let other = Vault::create(&phrase("a long passphrase"), Cost::FLOOR).expect("a vault");
    assert_ne!(key(&other), members);
    for pool in ["data", "member", "member guid v1"] {
        assert_ne!(
            *vault.pool_key(pool).expect("a key").expose_secret(),
            members,
            "{pool}"
        );
    }
    assert!(members.iter().any(|byte| *byte != 0));
}

/// What the vaults in `fixtures/` were written with.
const PASSPHRASE: &str = "the passphrase of a vault written with RustCrypto";

#[test]
fn a_vault_written_before_openssl_is_converted_as_it_was_written() {
    // Written on 2026-10-19 by the vault as it was then -- Argon2id from the
    // `argon2` crate, HKDF from `hkdf`, base64 from `base64ct`, randomness
    // from getrandom(2), every sealing XChaCha20-Poly1305's -- and read by
    // whatever derives the keys now (decision 0040). Opened, it says it is
    // in the form before Q-236; converted, every entry is as it was written.
    let written = include_str!("../data/before-openssl.vault");
    let kept_file = include_str!("fixtures/conversion/before-openssl.runtime");
    assert!(matches!(
        Vault::open(written, &phrase(PASSPHRASE)),
        Err(Error::Before)
    ));
    let vault = Vault::converted(written, &phrase(PASSPHRASE)).expect("converted");
    assert_eq!(seen(&vault, "wlan_office"), b"the wireless passphrase");
    assert_eq!(seen(&vault, "pppoe-isp"), b"hunter2");
    // The same passphrase gives the same key, and the same vault the same
    // runtime key: the machine's runtime vault of then, which a build makes
    // anew, is told to be in the old form -- which only the key that
    // unwraps its master key is told -- rather than another vault's.
    assert!(matches!(
        Runtime::open(kept_file, vault.runtime_key().expect("a key")),
        Err(Error::Before)
    ));
    // And it is written again as a vault the same code opens: what changed
    // is how, never what.
    let again = vault.written().expect("written");
    let reopened = Vault::open(&again, &phrase(PASSPHRASE)).expect("it opens");
    assert_eq!(seen(&reopened, "pppoe-isp"), b"hunter2");
}

/// What the vaults of `fixtures/move/` were written with.
const BEFORE_THE_MOVE: &str = "the passphrase of a vault written before the move";

#[test]
fn what_the_vault_sealed_and_derived_before_its_cryptography_moved_opens_as_it_was() {
    // Written by the vault as it was at f5fd66de -- its seal, its Argon2id,
    // its HKDF and its randomness its own -- by the generator its README
    // holds, and read by atomos-cryptography's (decision 0074): every
    // byte a vault, a runtime vault and an early key hold opens as it was
    // written, and every key derived is the one derived then.
    use secrecy::ExposeSecret as _;

    let written = include_str!("fixtures/move/before-the-move.vault");
    let runtime = include_str!("fixtures/move/before-the-move.runtime");
    let early = include_str!("fixtures/move/before-the-move.early");
    let keys: std::collections::BTreeMap<&str, &str> =
        include_str!("fixtures/move/before-the-move.keys")
            .lines()
            .filter_map(|line| line.rsplit_once(' '))
            .collect();
    let vault = Vault::open(written, &phrase(BEFORE_THE_MOVE)).expect("it opens");
    assert_eq!(seen(&vault, "wlan_office"), b"the wireless passphrase");
    assert_eq!(seen(&vault, "pppoe-isp"), b"hunter2");
    assert_eq!(
        hex::encode(vault.pool_key("tank").expect("a key").expose_secret()),
        keys["pool tank"]
    );
    assert_eq!(
        hex::encode(vault.members_key().expect("a key").expose_secret()),
        keys["members"]
    );
    let runtime = Runtime::open(runtime, vault.runtime_key().expect("a key")).expect("it opens");
    assert_eq!(
        runtime
            .get("wireguard")
            .expect("the entry")
            .expose_secret()
            .as_slice(),
        b"a private key"
    );
    let early = atomos_vault::EarlyKey::open(early, &phrase(BEFORE_THE_MOVE)).expect("it opens");
    assert_eq!(hex::encode(early.bytes()), keys["early"]);
    // And what is written now is read back by the same code.
    let again = vault.written().expect("written");
    let reopened = Vault::open(&again, &phrase(BEFORE_THE_MOVE)).expect("it opens");
    assert_eq!(seen(&reopened, "pppoe-isp"), b"hunter2");
}

#[test]
fn the_project_vault_and_the_key_written_before_the_move_open_as_they_were() {
    // A project vault for one administrator, and that administrator's key
    // file, written by the vault at f5fd66de (fixtures/move/README.md): the
    // key opens under its passphrase, and the vault's recipient wrapping and
    // its seal under the key -- atomos-cryptography's seal now -- give every
    // entry back, the generated one still said to be generated.
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;
    use secrecy::ExposeSecret as _;

    let key = PrivateKey::read(
        include_str!("fixtures/move/before-the-move.administrator"),
        &phrase("the administrator's passphrase before the move"),
    )
    .expect("the key opens");
    let written = include_str!("fixtures/move/before-the-move.project");
    let vault = project::Vault::open(written, &key).expect("it opens");
    let entry = |name: &str| vault.get(name).expect("the entry").expose_secret().clone();
    assert_eq!(entry("registry"), b"a registry's token");
    assert_eq!(entry("backup"), b"a generated backup key");
    assert!(vault.is_generated("backup") && !vault.is_generated("registry"));
    // And what is written now is read back by the same code.
    let again = project::Vault::open(&vault.written().expect("written"), &key).expect("it opens");
    assert_eq!(
        again
            .get("registry")
            .expect("the entry")
            .expose_secret()
            .as_slice(),
        b"a registry's token"
    );
}

#[test]
fn a_vault_under_another_passphrase_is_the_same_vault_to_everything_but_it() {
    // The shadow a test opens (Q-170): every entry, and the key the machine's
    // runtime vault is wrapped with, as the operator's vault has them -- and
    // only the run's passphrase opens it, never the operator's.
    let (vault, written) = two_entries();
    let shadow = vault
        .under(&phrase("the run's own passphrase"))
        .expect("a shadow")
        .written()
        .expect("written");
    let opened = Vault::open(&shadow, &phrase("the run's own passphrase")).expect("it opens");
    assert_eq!(seen(&opened, "wlan_office"), b"the wireless passphrase");
    assert_eq!(seen(&opened, "pppoe-isp"), b"hunter2");
    assert_eq!(
        Vault::names(&shadow).expect("the names"),
        Vault::names(&written).expect("the names")
    );
    assert!(matches!(
        Vault::open(&shadow, &phrase("a long passphrase")),
        Err(Error::Passphrase)
    ));
    // At the cost the operator's was written with, under a salt of its own.
    let header = |file: &str| {
        file.lines()
            .find(|line| line.starts_with("$argon2id$"))
            .expect("a header")
            .to_owned()
    };
    let cost = |file: &str| {
        header(file)
            .rsplit_once('$')
            .map(|(cost, _)| cost.to_owned())
    };
    assert_eq!(cost(&shadow), cost(&written));
    assert_ne!(header(&shadow), header(&written));

    // The runtime vault a machine built with the operator's vault keeps is
    // the one the shadow opens.
    let mut runtime = Runtime::create(vault.runtime_key().expect("a key")).expect("a vault");
    runtime
        .put("ssh_host_ed25519_key", &secret(b"the host key"))
        .expect("a name and a secret");
    let kept_file = runtime.written().expect("written");
    let reopened =
        Runtime::open(&kept_file, opened.runtime_key().expect("a key")).expect("it opens");
    assert_eq!(kept(&reopened, "ssh_host_ed25519_key"), b"the host key");
}

#[test]
fn a_passphrase_nobody_chose_is_a_new_one_each_time_and_typeable() {
    use secrecy::ExposeSecret as _;
    let (one, other) = (
        random_passphrase().expect("one"),
        random_passphrase().expect("another"),
    );
    assert_eq!(one.expose_secret().len(), 64);
    assert!(
        one.expose_secret()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    assert_ne!(one.expose_secret(), other.expose_secret());
}

#[test]
fn a_generated_secret_is_letters_and_digits_of_its_length_and_each_as_likely() {
    // Q-224: what `vault generate` puts in.
    use secrecy::ExposeSecret as _;
    let secret = random_secret(40).expect("made");
    let secret = secret.expose_secret();
    assert_eq!(secret.len(), 40);
    assert!(
        secret.bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "{secret}"
    );
    assert_ne!(
        random_secret(40).expect("another").expose_secret(),
        secret,
        "never the same twice"
    );
    for refused in [0, 15, 4097] {
        assert!(random_secret(refused).is_err(), "{refused}");
    }
    assert!(random_secret(*SECRET_LENGTHS.start()).is_ok());
    // Every character about as often as every other: 62 of them, drawn
    // 62 000 times, each within a fifth of a thousand -- which a byte taken
    // modulo 62 without the rejection would miss for the first eight.
    let many = random_secret(4096).expect("made");
    let mut counts = std::collections::BTreeMap::new();
    for _ in 0..15 {
        for byte in random_secret(4096).expect("made").expose_secret().bytes() {
            *counts.entry(byte).or_insert(0usize) += 1;
        }
    }
    for byte in many.expose_secret().bytes() {
        *counts.entry(byte).or_insert(0usize) += 1;
    }
    assert_eq!(counts.len(), 62);
    let total: usize = counts.values().sum();
    let expected = total / 62;
    for (byte, count) in counts {
        assert!(
            count.abs_diff(expected) < expected / 5,
            "{} drawn {count} times of an expected {expected}",
            char::from(byte)
        );
    }
}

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
use atomos_secret::{Buffer, SecretBox};
use atomos_vault::{DeviceVault, Error, SECRET_LENGTHS, Vault, random_passphrase, random_secret};

/// A passphrase, as the type that will not print itself.
fn phrase(text: &str) -> SecretBox<str> {
    SecretBox::new(text.to_owned().into_boxed_str())
}

/// A secret, as one goes in.
fn secret(bytes: &[u8]) -> Buffer {
    Buffer::from(bytes)
}

/// What comes out, as bytes a test can look at.
fn seen(vault: &Vault, name: &str) -> Vec<u8> {
    vault
        .get(name)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
        .expose_secret()
        .to_vec()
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
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("cannot tell the difference"),
        "and it does not pretend to know which half is wrong: {}",
        atomos_error::said(&error)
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
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("decision 0001"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_derivation_no_machine_finishes_is_refused_before_it_is_started() {
    // The cost is read before anything in the vault can be checked: a header
    // asking for four billion passes would hold the command for hours.
    let (_, written) = two_entries();
    let endless = written.replace("t=3", "t=4294967295");

    // Counted in the thread's own time, which a derivation would fill and
    // a loaded machine's run queue does not (§5d rule 45).
    let (opened, took) =
        atomos_testkit::own_time::own_time(|| Vault::open(&endless, &phrase("a long passphrase")));
    let Err(error) = opened else {
        panic!("a vault that costly is not one to open");
    };
    assert!(
        matches!(error, Error::Excessive { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");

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
        atomos_error::said(&error)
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
        atomos_error::said(&error)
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
    // another order, which the derivation cannot tell apart. The header is
    // read in the one form it is written in, so such a file is refused as
    // damaged before anything is derived.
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
        matches!(error, Error::Damaged { .. }),
        "{}",
        atomos_error::said(&error)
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
        atomos_error::said(&error)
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
        atomos_error::said(&error)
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
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("put back"),
        "{}",
        atomos_error::said(&error)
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
            atomos_error::said(&error)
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
        atomos_error::said(&error)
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
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("vault:<name>"),
        "{}",
        atomos_error::said(&error)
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
        atomos_error::said(&error)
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
    let early = Vault::open(&written, &phrase("a long passphrase"))
        .and_then(|vault| vault.early_key())
        .expect("it opens");
    let opened = started.elapsed();

    // The start the TPM opens: the unlock key as it unseals it, the vault
    // opened by it and the early key derived from it -- no passphrase.
    let unlock =
        atomos_vault::UnlockKey::unsealed(vault.unlock_key().expose_secret()).expect("32 bytes");
    let started = std::time::Instant::now();
    let by_key = Vault::open_with(&written, unlock)
        .and_then(|vault| vault.early_key())
        .expect("it opens");
    let unsealed = started.elapsed();
    assert_eq!(early.expose_secret(), by_key.expose_secret());

    println!(
        "m={} KiB, t={}, p={}: create {made:?}, write {saved:?}, open and early key by the \
         passphrase {opened:?}, by the unlock key {unsealed:?}",
        Cost::DEFAULT.memory(),
        Cost::DEFAULT.passes(),
        Cost::DEFAULT.lanes()
    );
}

/// What a start a passphrase opens costs at the default cost, before and
/// after the device's own key (D-20261224-0120): before, the image's vault
/// opened by the passphrase and the early key derived from the image's key;
/// after, the same one Argon2id, the device's key wrap and master wrap
/// opened and the early key derived from the device's key. Eleven rounds,
/// the two in turn, each round's times and the medians printed.
/// `#[ignore]`d because it is a measurement rather than an assertion: what
/// it prints goes into `docs/measurements/`.
#[test]
#[ignore = "a measurement: run it with --ignored when the passphrase's way is in question"]
fn what_the_passphrase_s_way_costs_on_the_device() {
    const ROUNDS: usize = 11;
    let vault = Vault::create(&phrase("a long passphrase"), Cost::DEFAULT).expect("a vault");
    let written = vault.written().expect("written");
    let kept = [installed_by_passphrase(&vault, 7)];
    let mut before = Vec::with_capacity(ROUNDS);
    let mut after = Vec::with_capacity(ROUNDS);
    for round in 1..=ROUNDS {
        let started = std::time::Instant::now();
        let image = Vault::open(&written, &phrase("a long passphrase"))
            .and_then(|vault| vault.early_key())
            .expect("it opens");
        before.push(started.elapsed());
        let started = std::time::Instant::now();
        let own =
            Vault::open_on_device_by_passphrase(&written, &phrase("a long passphrase"), &kept)
                .and_then(|(vault, _)| vault.early_key())
                .expect("it opens");
        after.push(started.elapsed());
        assert_ne!(image.expose_secret(), own.expose_secret());
        println!(
            "round {round}: before {:?}, after {:?}",
            before[round - 1],
            after[round - 1]
        );
    }
    before.sort_unstable();
    after.sort_unstable();
    println!(
        "m={} KiB, t={}, p={}: median of {ROUNDS} before {:?}, after {:?}",
        Cost::DEFAULT.memory(),
        Cost::DEFAULT.passes(),
        Cost::DEFAULT.lanes(),
        before[ROUNDS / 2],
        after[ROUNDS / 2]
    );
}

// --- the device vault (Q-128) -----------------------------------------------

/// What comes out of a device vault, as bytes a test can look at.
fn kept(device_vault: &DeviceVault, name: &str) -> Vec<u8> {
    device_vault
        .get(name)
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
        .expose_secret()
        .to_vec()
}

#[test]
fn a_machine_s_device_vault_opens_with_the_vault_it_was_built_with() {
    // Made on a first boot with the key the image's vault gives, and opened
    // on every boot after with the key the same vault file gives again --
    // a rebuild from it, opened anew.
    let (vault, written) = two_entries();
    let made = DeviceVault::create(vault.device_vault_key().expect("a key")).expect("a vault");
    let device_vault = made
        .with_entries([("ssh_host_ed25519_key", &secret(b"the host key"))])
        .expect("a name and a secret");
    // A device vault is a value: its next state is a copy, and the one it
    // was made from holds what it held.
    assert_eq!(made.names().collect::<Vec<_>>(), Vec::<&str>::new());
    // A name no entry can have gives no next state, whatever comes with it.
    assert!(matches!(
        device_vault.with_entries([
            ("ssh_host_ed25519_key", &secret(b"another key")),
            ("no/name", &secret(b"x")),
        ]),
        Err(Error::Name { name, .. }) if name == "no/name"
    ));
    assert_eq!(kept(&device_vault, "ssh_host_ed25519_key"), b"the host key");
    let kept_file = device_vault.written().expect("written");
    assert!(
        kept_file.starts_with("atomos device vault\n"),
        "{kept_file}"
    );

    let rebuilt = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    let opened = DeviceVault::open(&kept_file, rebuilt.device_vault_key().expect("a key"))
        .expect("it opens");
    assert_eq!(kept(&opened, "ssh_host_ed25519_key"), b"the host key");
    assert_eq!(opened.names().collect::<Vec<_>>(), ["ssh_host_ed25519_key"]);
    assert!(opened.holds("ssh_host_ed25519_key") && !opened.holds("wlan_office"));

    // Another vault -- another configuration's, or one made again -- does
    // not, and says which kind of wrong that is.
    let (other, _) = two_entries();
    let Err(error) = DeviceVault::open(&kept_file, other.device_vault_key().expect("a key")) else {
        panic!("another vault's key opened it");
    };
    assert!(
        matches!(error, Error::Foreign),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_device_vault_is_sealed_whole_as_the_vault_is() {
    let (vault, _) = two_entries();
    let key = || vault.device_vault_key().expect("a key");
    let device_vault = DeviceVault::create(key())
        .expect("a vault")
        .with_entries([("ssh_host_ed25519_key", &secret(b"the first key"))])
        .expect("put");
    let first = device_vault.written().expect("written");
    let device_vault = device_vault
        .with_entries([
            ("ssh_host_ed25519_key", &secret(b"the second key")),
            ("another", &secret(b"x")),
        ])
        .expect("put");
    let second = device_vault.written().expect("written");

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
        let Err(error) = DeviceVault::open(&edited, key()) else {
            panic!("an edited device vault opened:\n{edited}");
        };
        assert!(
            matches!(error, Error::Unsealed),
            "{}",
            atomos_error::said(&error)
        );
    }
    let unsealed: String = second
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("sealed "))
        .collect();
    assert!(matches!(
        DeviceVault::open(&unsealed, key()),
        Err(Error::Damaged { .. })
    ));
    let opened = DeviceVault::open(&second, key()).expect("the file as written opens");
    assert_eq!(kept(&opened, "ssh_host_ed25519_key"), b"the second key");
}

/// Verifies: REQ-VAULT-363. Technique: partition -- the count written, and
/// the third line changed to another count. Oracle: specification
/// (decision 0019, amended 2026-12-31): a device vault carries the count
/// its anchor in the TPM is asked to reach under the seal over every line,
/// so that what it says is what its writer recorded, and a file whose count
/// was changed opens not at all.
#[test]
fn a_device_vault_carries_its_anchor_s_count_under_its_seal() {
    let (vault, _) = two_entries();
    let key = || vault.device_vault_key().expect("a key");
    let made = DeviceVault::create(key()).expect("a vault");
    assert_eq!(made.anchored(), 0, "made, and never written");
    let device_vault = made
        .with_entries([("ssh_host_ed25519_key", &secret(b"the key"))])
        .expect("put")
        .anchored_at(41);
    let written = device_vault.written().expect("written");
    assert_eq!(written.lines().nth(2), Some("anchored 41"));
    let opened = DeviceVault::open(&written, key()).expect("it opens");
    assert_eq!(opened.anchored(), 41);
    // Its next state keeps the count until its writer records another.
    let next = opened
        .with_entries([("another", &secret(b"x"))])
        .expect("put");
    assert_eq!(next.anchored(), 41);
    assert_eq!(next.anchored_at(42).anchored(), 42);
    // A count changed by hand: the seal over every line refuses it.
    let raised = written.replacen("anchored 41\n", "anchored 42\n", 1);
    assert!(
        matches!(DeviceVault::open(&raised, key()), Err(Error::Unsealed)),
        "a count changed under the seal opened"
    );
}

/// Verifies: REQ-VAULT-363. Technique: partition -- a device vault as its
/// writer writes it, opened with its key and with another vault's; a
/// vault's file, and one cut short before its seal, under each. Oracle:
/// specification (decision 0019 as amended 2026-12-31): opening a device
/// vault takes every line of its file apart before any key is tried -- a
/// file that is no device vault's is damaged under its own key and under
/// another's alike, and only a whole one is foreign to a key not its own
/// --, and one opened says its entries' names and the count it carries (the
/// fuzz target `open_device_vault` reaches the reading under one key).
#[test]
fn a_device_vault_s_file_is_taken_apart_before_a_key_is_tried() {
    let (vault, written) = two_entries();
    let (another, _) = two_entries();
    let device_vault = DeviceVault::create(vault.device_vault_key().expect("a key"))
        .expect("a vault")
        .with_entries([
            ("ssh_host_ed25519_key", &secret(b"the key")),
            ("another", &secret(b"x")),
        ])
        .expect("put")
        .anchored_at(41);
    let kept_file = device_vault.written().expect("written");
    let opened =
        DeviceVault::open(&kept_file, vault.device_vault_key().expect("a key")).expect("opened");
    assert_eq!(
        opened.names().collect::<Vec<_>>(),
        ["another", "ssh_host_ed25519_key"]
    );
    assert_eq!(opened.anchored(), 41);
    assert!(matches!(
        DeviceVault::open(&kept_file, another.device_vault_key().expect("a key")),
        Err(Error::Foreign)
    ));
    let cut = &kept_file[..kept_file.rfind("sealed ").expect("its seal")];
    for damaged in [written.as_str(), cut] {
        for key in [&vault, &another] {
            assert!(
                matches!(
                    DeviceVault::open(damaged, key.device_vault_key().expect("a key")),
                    Err(Error::Damaged { .. })
                ),
                "{damaged}"
            );
        }
    }
}

#[test]
fn one_half_is_never_read_as_the_other() {
    let (vault, written) = two_entries();
    let device_vault =
        DeviceVault::create(vault.device_vault_key().expect("a key")).expect("a vault");
    let kept_file = device_vault.written().expect("written");
    assert!(matches!(
        DeviceVault::open(&written, vault.device_vault_key().expect("a key")),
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
fn the_device_vault_key_is_the_vault_s_own_and_no_other() {
    // One vault gives one key, however often it is asked and however it was
    // opened; two vaults give two. Seen through what each key opens, as the
    // key itself is never shown.
    let (vault, written) = two_entries();
    let device_vault =
        DeviceVault::create(vault.device_vault_key().expect("a key")).expect("a vault");
    let kept_file = device_vault.written().expect("written");
    for _ in 0..2 {
        let reopened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
        assert!(DeviceVault::open(&kept_file, reopened.device_vault_key().expect("a key")).is_ok());
    }
    assert_eq!(
        format!("{:?}", vault.device_vault_key().expect("a key")),
        "DeviceVaultKey"
    );
    assert_eq!(
        format!("{device_vault:?}"),
        "DeviceVault { entries: 0, anchored: 0, .. }"
    );
}

/// Verifies: REQ-VAULT-363. Technique: partition -- one vault asked twice
/// and reopened, another vault, and the keys the same unlock key gives for
/// other uses. Oracle: specification (the coordinator's answer (b) to
/// 03-ledgergeneration, 2026-12-30): the persons' records' key is derived
/// from the unlock key under a label of its own -- the same for one vault,
/// another for another, and none of its other keys.
#[test]
fn the_persons_records_key_is_the_unlock_key_s_own_under_its_label() {
    let (vault, written) = two_entries();
    let key = |vault: &Vault| *vault.persons_key().expect("a key").expose_secret();
    let reopened = Vault::open(&written, &phrase("a long passphrase")).expect("it opens");
    assert_eq!(key(&vault), key(&reopened));
    let (other, _) = two_entries();
    assert_ne!(key(&vault), key(&other));
    assert_ne!(
        key(&vault),
        *vault.pool_key("persons").expect("a key").expose_secret()
    );
    assert_ne!(
        key(&vault),
        *vault.early_key().expect("a key").expose_secret()
    );
}

#[test]
fn a_pool_s_key_is_the_vault_s_own_for_that_pool_and_no_other() {
    // Q-131, Q-369: thirty-two bytes, the raw key ZFS takes; the same for
    // one vault and one pool however often it is asked and however the vault
    // was opened -- the keyring derives it again at every boot -- and another
    // for another pool, another vault, or the device vault.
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
fn a_vault_under_another_passphrase_is_the_same_vault_to_everything_but_it() {
    // The shadow a test opens (Q-170): every entry as the operator's vault
    // has it -- and only the run's passphrase opens it, never the
    // operator's.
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

    // The keys that are the machine's own come from its unlock key, which
    // is the run's: a test machine keeps nothing under the operator's.
    let mut ours = Vec::new();
    for vault in [&vault, &opened] {
        ours.push(*vault.pool_key("data").expect("a key").expose_secret());
    }
    assert_ne!(ours[0], ours[1]);
}

/// A device's own unlock key, as its installation makes it: from two
/// sources of its own.
fn device(seed: u8) -> atomos_vault::UnlockKey {
    atomos_vault::UnlockKey::combined(
        &SecretBox::new(Box::new([seed; atomos_vault::SOURCE])),
        &[seed.wrapping_add(1); atomos_vault::SOURCE],
    )
    .expect("derived")
}

/// Verifies: REQ-VAULT-283. Technique: pairwise (two devices of one image).
/// Oracle: relation. Each device opens the image's vault with its own key
/// alone, and their pool keys, device vault keys and early keys differ.
#[test]
fn two_devices_of_one_image_open_its_vault_each_with_its_own_key_and_share_no_key() {
    // D-20261224-0120: the image's vault, its master key wrapped under each
    // device's own unlock key. Both open its entries; every key that is a
    // device's -- the early key, the device vault's, each pool's -- is its
    // own; neither device's key opens the other's master wrap.
    let (vault, written) = two_entries();
    let (first, second) = (device(1), device(2));
    let wraps = [
        vault.wrapped_for(&first).expect("wrapped"),
        vault.wrapped_for(&second).expect("wrapped"),
    ];
    let mut pools = Vec::new();
    let mut early = Vec::new();
    let mut device_vaults = Vec::new();
    for (wrap, seed) in wraps.iter().zip([1, 2]) {
        let read = atomos_vault::MasterWrap::read(&wrap.written()).expect("read");
        let opened = Vault::open_on_device(&written, &read, device(seed)).expect("it opens");
        assert_eq!(seen(&opened, "wlan_office"), b"the wireless passphrase");
        assert_eq!(
            opened.unlock_key().expose_secret(),
            device(seed).expose_secret()
        );
        pools.push(*opened.pool_key("data").expect("a key").expose_secret());
        early.push(*opened.early_key().expect("derived").expose_secret());
        device_vaults.push(
            DeviceVault::create(opened.device_vault_key().expect("a key"))
                .expect("made")
                .written()
                .expect("written"),
        );
    }
    assert_ne!(pools[0], pools[1]);
    assert_ne!(early[0], early[1]);
    // Each device vault opens under its own device's key, never the other's.
    let reopened = |device_vault: &str, seed: u8| {
        let opened = Vault::open_on_device(&written, &wraps[usize::from(seed - 1)], device(seed))
            .expect("it opens");
        DeviceVault::open(device_vault, opened.device_vault_key().expect("a key"))
    };
    assert!(reopened(&device_vaults[0], 1).is_ok());
    assert!(matches!(
        reopened(&device_vaults[0], 2),
        Err(Error::Foreign)
    ));
    // The other device's key opens neither master wrap but its own.
    assert!(matches!(
        Vault::open_on_device(&written, &wraps[0], second),
        Err(Error::DeviceMaster)
    ));
    // The image's own unlock key, which opens the image's vault, opens no
    // device's master wrap.
    let image =
        atomos_vault::UnlockKey::unsealed(vault.unlock_key().expose_secret()).expect("32 bytes");
    assert!(matches!(
        Vault::open_on_device(&written, &wraps[1], image),
        Err(Error::DeviceMaster)
    ));
}

/// A device of `vault`'s image installed where a passphrase opens it: its
/// key wrap under the image's unlock key and its master wrap under its own
/// key, each read back from what the installation writes.
fn installed_by_passphrase(
    vault: &Vault,
    seed: u8,
) -> (atomos_vault::KeyWrap, atomos_vault::MasterWrap) {
    let key = vault.key_wrapped_for(&device(seed)).expect("wrapped");
    let master = vault.wrapped_for(&device(seed)).expect("wrapped");
    (
        atomos_vault::KeyWrap::read(&key.written()).expect("read"),
        atomos_vault::MasterWrap::read(&master.written()).expect("read"),
    )
}

/// Verifies: REQ-VAULT-346, REQ-VAULT-283. Technique: pairwise (two
/// devices of one image). Oracle: D-20261224-0120, "two devices of one
/// image never share it". On the passphrase's way the one passphrase of
/// the image opens each device's vault with that device's own key: their
/// early keys, pool keys and device vault keys differ, and neither is the
/// image's.
#[test]
fn the_passphrase_opens_each_device_of_one_image_with_its_own_key() {
    let (vault, written) = two_entries();
    let image_early = *vault.early_key().expect("derived").expose_secret();
    let image_pool = *vault.pool_key("data").expect("a key").expose_secret();
    let mut early = Vec::new();
    let mut pools = Vec::new();
    for seed in [1, 2] {
        let kept = [installed_by_passphrase(&vault, seed)];
        let (opened, at) =
            Vault::open_on_device_by_passphrase(&written, &phrase("a long passphrase"), &kept)
                .expect("it opens");
        assert_eq!(at, 0);
        assert_eq!(seen(&opened, "wlan_office"), b"the wireless passphrase");
        assert_eq!(
            opened.unlock_key().expose_secret(),
            device(seed).expose_secret()
        );
        early.push(*opened.early_key().expect("derived").expose_secret());
        pools.push(*opened.pool_key("data").expect("a key").expose_secret());
    }
    assert_ne!(early[0], early[1]);
    assert_ne!(pools[0], pools[1]);
    for (early, pool) in early.iter().zip(&pools) {
        assert_ne!(early, &image_early);
        assert_ne!(pool, &image_pool);
    }
}

/// Verifies: REQ-VAULT-346. Technique: decision table. Oracle:
/// specification. What the passphrase meets on the device decides what is
/// said: another passphrase is a wrong passphrase, asked again; the
/// image's passphrase beside no wrap, or beside a key wrap whose master
/// wrap is another device's, is a device whose files are not whole; beside
/// key wraps none of which opens with the image's key -- a vault made anew,
/// or a wrap changed, which look alike -- both causes said, each with its
/// way back, and never the version before alone, which is no way back from
/// a changed wrap (the review of 2026-12-28, finding 2); neither is ever a
/// wrong passphrase; the first place whose two wraps open is taken.
#[test]
fn the_passphrase_s_way_tells_a_wrong_passphrase_from_a_device_not_whole() {
    let (vault, written) = two_entries();
    let right = phrase("a long passphrase");
    let ours = installed_by_passphrase(&vault, 1);
    let theirs = installed_by_passphrase(&vault, 2);
    let open = |passphrase: &SecretBox<str>,
                kept: &[(atomos_vault::KeyWrap, atomos_vault::MasterWrap)]| {
        Vault::open_on_device_by_passphrase(&written, passphrase, kept).map(|(_, at)| at)
    };
    // Another passphrase: wrong, whatever the device keeps.
    for kept in [vec![ours.clone()], Vec::new()] {
        assert!(matches!(
            open(&phrase("another passphrase"), &kept),
            Err(Error::Passphrase)
        ));
    }
    // The image's passphrase and nothing whole beside it.
    let crossed = (theirs.0.clone(), ours.1.clone());
    let changed = {
        let text = ours.0.written();
        let mut lines: Vec<&str> = text.lines().collect();
        let mut bytes = atomos_cryptography::base64::decode(lines[1]).expect("base64");
        bytes[30] ^= 1;
        let line = atomos_cryptography::base64::encode(&bytes);
        lines[1] = &line;
        atomos_vault::KeyWrap::read(&format!("{}\n", lines.join("\n"))).expect("read")
    };
    for kept in [Vec::new(), vec![crossed.clone()]] {
        let refused = open(&right, &kept).expect_err("not whole");
        assert!(matches!(refused, Error::DeviceKey), "{refused:?}");
        assert!(
            refused
                .to_string()
                .contains("the passphrase is this image's")
        );
    }
    // One byte changed in the key wrap on every ESP: no key wrap opens, and
    // both causes are said with their ways back.
    let refused = open(&right, &[(changed.clone(), ours.1.clone())]).expect_err("changed");
    assert!(matches!(refused, Error::KeyWrapsUnopened), "{refused:?}");
    let said = refused.to_string();
    for part in [
        "the passphrase is this image's",
        "the vault was made anew since the device was installed -- the version before opens it",
        "the key wraps on its ESPs were changed -- install it again with atomos Setup, or \
         recover its key from the escrow",
    ] {
        assert!(said.contains(part), "{part:?}: {said}");
    }
    // The first place that is whole opens it, places before it passed over.
    assert_eq!(
        open(&right, &[crossed, (changed, ours.1.clone()), ours]).expect("it opens"),
        2
    );
    // A vault made anew under the same passphrase -- another salt, so
    // another image's key -- beside a device's wraps: told by nothing from
    // a changed wrap, and said the same.
    let (_, anew) = two_entries();
    assert!(matches!(
        Vault::open_on_device_by_passphrase(&anew, &right, &[theirs]),
        Err(Error::KeyWrapsUnopened)
    ));
}

/// Verifies: REQ-VAULT-346. Technique: specification. Oracle: the wrap's
/// construction. The image's unlock key opens a key wrap to its device's
/// key; another image's key -- another vault's, under another salt -- opens
/// it to nothing.
#[test]
fn a_key_wrap_opens_with_its_own_image_s_passphrase_alone() {
    let (vault, written) = two_entries();
    let (_, other_written) = two_entries();
    let kept = [installed_by_passphrase(&vault, 1)];
    // The same passphrase, another image's vault: its salt is another, so
    // is the image's key, and the wrap opens to nothing.
    let refused =
        Vault::open_on_device_by_passphrase(&other_written, &phrase("a long passphrase"), &kept)
            .expect_err("another image");
    assert!(matches!(refused, Error::KeyWrapsUnopened), "{refused:?}");
    assert!(
        Vault::open_on_device_by_passphrase(&written, &phrase("a long passphrase"), &kept).is_ok()
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-VAULT-346, REQ-VAULT-283. Technique: property. Oracle:
    /// D-20261224-0120, "two devices of one image never share it". Two
    /// installations of one image, from any two pairs of sources that
    /// differ, give two keys, two fingerprints, two early keys and two
    /// keys of every pool, and two key wraps.
    #[test]
    fn an_image_installed_twice_gives_its_devices_no_key_in_common(
        first in (proptest::array::uniform32(proptest::num::u8::ANY), proptest::array::uniform32(proptest::num::u8::ANY)),
        second in (proptest::array::uniform32(proptest::num::u8::ANY), proptest::array::uniform32(proptest::num::u8::ANY)),
        pool in "[a-z][a-z0-9]{0,15}",
    ) {
        proptest::prop_assume!(first != second);
        let image = imaged();
        let made = |(kernel, tpm): ([u8; 32], [u8; 32])| {
            atomos_vault::UnlockKey::combined(&SecretBox::new(Box::new(kernel)), &tpm)
                .expect("derived")
        };
        let (one, two) = (made(first), made(second));
        let wraps = [
            image.0.key_wrapped_for(&one).expect("wrapped"),
            image.0.key_wrapped_for(&two).expect("wrapped"),
        ];
        let opened: Vec<Vault> = [&one, &two]
            .into_iter()
            .map(|device| {
                let master = image.0.wrapped_for(device).expect("wrapped");
                let again = atomos_vault::UnlockKey::unsealed(device.expose_secret()).expect("32");
                Vault::open_on_device(&image.1, &master, again).expect("it opens")
            })
            .collect();
        proptest::prop_assert_ne!(one.expose_secret(), two.expose_secret());
        proptest::prop_assert_ne!(one.fingerprint().expect("derived"), two.fingerprint().expect("derived"));
        let early = |vault: &Vault| *vault.early_key().expect("derived").expose_secret();
        let pooled = |vault: &Vault| *vault.pool_key(&pool).expect("a key").expose_secret();
        proptest::prop_assert_ne!(early(&opened[0]), early(&opened[1]));
        proptest::prop_assert_ne!(pooled(&opened[0]), pooled(&opened[1]));
        proptest::prop_assert_ne!(wraps[0].written(), wraps[1].written());
    }
}

/// One image's vault for the property above, made once: its key
/// derivation at the floor costs a fraction of a second.
fn imaged() -> &'static (Vault, String) {
    static IMAGE: std::sync::OnceLock<(Vault, String)> = std::sync::OnceLock::new();
    IMAGE.get_or_init(two_entries)
}

/// Verifies: REQ-VAULT-284. Technique: state transition. Oracle:
/// specification. A vault made anew, under another master key, is said as
/// such on a device installed with the one before.
#[test]
fn a_vault_made_anew_is_said_as_another_master_key_on_a_device() {
    // A version whose vault was made anew -- another master key -- opens
    // with nothing the device keeps, and says so, apart from a key that is
    // not the device's. The same vault written again, an entry changed,
    // opens as before: its master key stays.
    let (mut vault, _) = two_entries();
    let wrap = vault.wrapped_for(&device(1)).expect("wrapped");
    vault
        .put("wlan_office", &secret(b"a new passphrase"))
        .expect("put");
    let changed = vault.written().expect("written");
    let opened = Vault::open_on_device(&changed, &wrap, device(1)).expect("it opens");
    assert_eq!(seen(&opened, "wlan_office"), b"a new passphrase");
    let (_, anew) = two_entries();
    let refused = Vault::open_on_device(&anew, &wrap, device(1)).expect_err("another master");
    assert!(matches!(refused, Error::AnotherMaster), "{refused:?}");
    assert!(
        refused
            .to_string()
            .contains("sealed under another master key than the one this device was installed")
    );
    // A file that is no vault is said as one, before any key is tried.
    assert!(matches!(
        Vault::open_on_device("atomos vault\n", &wrap, device(1)),
        Err(Error::Damaged { .. })
    ));
}

#[test]
fn a_passphrase_nobody_chose_is_a_new_one_each_time_and_typeable() {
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
    // Q-224: what `vault set --generate` puts in.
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

/// What the operator's vaults of `fixtures/known/` are sealed under.
const KNOWN: &str = "the passphrase of a vault written before the move";

#[test]
fn every_key_the_vault_derives_is_the_one_pinned_for_it() {
    // Known answers in the format this atomos writes (fixtures/known/): an
    // operator's vault, its device vault and a device's master wrap, written
    // never by the tree they test (their README says how). Every entry opens
    // as it was sealed, and every key derived -- the unlock key by Argon2id,
    // the wrapping key, the early key, the device vault's key and each
    // pool's and the persons' records' by HKDF under its label, and the
    // count the device vault's anchor is asked to reach -- is the one
    // pinned: a changed label, cost or derivation fails here.

    let keys: std::collections::BTreeMap<&str, &str> = include_str!("fixtures/known/operator.keys")
        .lines()
        .filter_map(|line| line.rsplit_once(' '))
        .collect();
    let vault = Vault::open(
        include_str!("fixtures/known/operator.vault"),
        &phrase(KNOWN),
    )
    .expect("it opens");
    assert_eq!(seen(&vault, "wlan_office"), b"the wireless passphrase");
    assert_eq!(seen(&vault, "pppoe-isp"), b"hunter2");
    assert_eq!(
        atomos_hexadecimal::encode(vault.pool_key("tank").expect("a key").expose_secret()),
        keys["pool tank"]
    );
    let device_vault = DeviceVault::open(
        include_str!("fixtures/known/operator.device"),
        vault.device_vault_key().expect("a key"),
    )
    .expect("it opens");
    assert_eq!(
        device_vault
            .get("wireguard")
            .expect("the entry")
            .expose_secret(),
        b"a private key"
    );
    // The count its anchor is asked to reach, under the seal (decision
    // 0019's Consequences as amended by 03-ledgergeneration), and the
    // persons' records' key the unlock key derives under its label.
    assert_eq!(device_vault.anchored(), 7);
    assert_eq!(
        atomos_hexadecimal::encode(vault.persons_key().expect("a key").expose_secret()),
        keys["persons"]
    );
    // The early key the unlock key derives (Q-399), and the same through
    // the unlock key alone, as the TPM's way opens it.
    let early = vault.early_key().expect("derived");
    assert_eq!(
        atomos_hexadecimal::encode(early.expose_secret()),
        keys["early"]
    );
    let unlock =
        atomos_vault::UnlockKey::unsealed(vault.unlock_key().expose_secret()).expect("32 bytes");
    let by_key =
        Vault::open_with(include_str!("fixtures/known/operator.vault"), unlock).expect("it opens");
    assert_eq!(
        atomos_hexadecimal::encode(by_key.early_key().expect("derived").expose_secret()),
        keys["early"]
    );
    // The device's own (D-20261224-0120): the master key it keeps, wrapped
    // under its unlock key, opens the operator's vault, and its early and
    // pool keys are its key's, not the vault's.
    let device = || atomos_vault::UnlockKey::unsealed(&[0x44; 32]).expect("32 bytes");
    let master = atomos_vault::MasterWrap::read(include_str!("fixtures/known/operator.master"))
        .expect("read");
    let on_device = Vault::open_on_device(
        include_str!("fixtures/known/operator.vault"),
        &master,
        device(),
    )
    .expect("it opens on the device");
    assert_eq!(seen(&on_device, "wlan_office"), b"the wireless passphrase");
    assert_eq!(
        atomos_hexadecimal::encode(on_device.pool_key("tank").expect("a key").expose_secret()),
        keys["device pool tank"]
    );
    assert_eq!(
        atomos_hexadecimal::encode(on_device.early_key().expect("derived").expose_secret()),
        keys["device early"]
    );
    assert_ne!(keys["device pool tank"], keys["pool tank"]);
}

#[test]
fn the_pinned_administrator_key_opens_the_pinned_project_vault_and_its_anchor() {
    // An administrator's key file in encrypted PKCS#8 and a project's vault
    // encrypted to that key and anchored to it (fixtures/known/): the key
    // opens under its passphrase, the recipient's wrapping and the seal give
    // every entry back -- the generated one said generated -- and the anchor
    // names the key as founder and administrator.
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    let key = PrivateKey::read(
        include_str!("fixtures/known/administrator.key"),
        &phrase("the administrator's passphrase before the move"),
    )
    .expect("the key opens");
    let fingerprint = key.public().expect("its public half").fingerprint();
    assert_eq!(
        fingerprint,
        "SHA256:G7dt1Vb9/bm0etSkq8xoSvbJU8+rqUgqtGbiJI4W72s"
    );
    let vault =
        project::Vault::open(include_str!("fixtures/known/project.vault"), &key).expect("it opens");
    let entry = |name: &str| vault.get(name).expect("the entry").expose_secret().to_vec();
    assert_eq!(entry("registry"), b"a registry's token");
    assert_eq!(entry("backup"), b"a generated backup key");
    assert!(vault.is_generated("backup") && !vault.is_generated("registry"));
    assert_eq!(
        vault.anchor().expect("it opens"),
        Some(project::Anchor {
            founder: Some(fingerprint.clone()),
            administrators: [fingerprint].into(),
            ..project::Anchor::default()
        })
    );
}

// SPDX-License-Identifier: Apache-2.0

//! Every person's record as the login daemon keeps it, on a software TPM
//! (`swtpm`, decision 0316 point 4, D-20261230-0108-4; roadmap M6.36):
//! [`Keys`] over the daemon's own [`Machine`], at the floor of the
//! derivation's cost -- opened at a login, found changed, sealed anew under
//! the password before, set aside where it is not known, and set aside
//! where another TPM made it -- with every wrong password counted by the
//! TPM itself, read back from it (`TPM2_PT_LOCKOUT_COUNTER`,
//! `tpm2_getcap`), the oracle no code of atomos's answers; and that count,
//! the TPM's own (D-20261230-0240-6), holding every guess the daemon makes
//! at a password before below REQ-VAULT-98's lockout whatever is guessed.
//! Each test needs `swtpm` and `tpm2-tools`.

use std::path::Path;
use std::time::Duration;

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::{Device, Lockout};
use atomos_login::store_key::{
    Keys, Machine, NAMES, OFFLINE_TRIES, Opened, Resealed, Sealer as _, offline_wait,
};
use atomos_secret::{KEY, Key, SecretString};
use atomos_testkit_machines::tpm::{Emulator, PARENTS};

/// A machine's TPM started in `directory`, its storage parent kept, its
/// dictionary-attack protection as REQ-VAULT-98 sets a machine's -- 32
/// failures, one healed every 900 s, a lockout of a day; the reference's
/// own lockout of three would hold the daemon's guesses at two --, and the
/// daemon's TPM on it, at the floor of the derivation's cost.
fn tpm_of_a_machine(directory: &Path) -> (Emulator, Machine) {
    std::fs::create_dir_all(directory).expect("a directory");
    let emulator = Emulator::started(directory);
    emulator.with_parent(PARENTS[0], directory);
    emulator.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "32", "-t", "900", "-l", "86400"],
    );
    let machine = daemon_s_tpm(&emulator);
    (emulator, machine)
}

/// The daemon's TPM on `emulator`, as each run of the daemon opens it.
fn daemon_s_tpm(emulator: &Emulator) -> Machine {
    Machine {
        device: Device::Emulator {
            port: emulator.port(),
        },
        cost: Cost::FLOOR,
    }
}

/// The TPM's count of authorization failures now, as `tpm2_getcap` says
/// it.
fn counted_failures(emulator: &Emulator) -> u32 {
    let said = emulator.asked("tpm2_getcap", &["properties-variable"]);
    let said = String::from_utf8_lossy(&said.stdout);
    let value = said
        .lines()
        .find_map(|line| line.trim().strip_prefix("TPM2_PT_LOCKOUT_COUNTER:"))
        .unwrap_or_else(|| panic!("the lockout counter in {said}"));
    let value = value.trim();
    u32::from_str_radix(value.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("{value}"))
}

/// The daemon's keys over `machine`, the records in `directory`'s
/// `persons`.
fn daemon(directory: &Path, machine: Machine) -> Keys {
    Keys::new(directory.join("persons"), Box::new(machine))
}

/// S, as `secret`, R, derives it.
fn store_key_of(secret: &Key) -> [u8; KEY] {
    *atomos_tpm::person::keys(secret)
        .expect("derived")
        .store
        .expose_secret()
}

/// `text` as a password.
fn typed(text: &str) -> SecretString {
    SecretString::from(text)
}

/// The key a password opened, where it opened one.
fn opened_key(opened: Opened) -> Option<[u8; KEY]> {
    match opened {
        Opened::Key(key) => Some(*key.expose_secret()),
        Opened::Changed => None,
        Opened::Replaced(..) => panic!("set aside, where it was to open"),
    }
}

/// Verifies: REQ-SECRETS-79, REQ-SECRETS-80. Technique: state-transition, scenario. Oracle: observation.
///
/// The person's first login makes their key, and later ones open it, the
/// TPM counting nothing; a password changed elsewhere opens nothing, one
/// failure the TPM counts, and the next login does not ask the TPM with it
/// again; a typo of the password before is one more, and changes nothing;
/// the password before seals the key anew under the current one, which
/// opens it from then on. Not known, the file is set aside, a new key made,
/// and the file set aside still opens with the password it was sealed
/// under.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_daemon_s_keys_on_a_tpm_count_each_wrong_password_once() {
    let directory = atomos_testkit::shallow::directory("login-machine").expect("a directory");
    let (emulator, machine) = tpm_of_a_machine(&directory.path().join("tpm"));
    let keys = daemon(directory.path(), machine);
    let first = opened_key(keys.opened(1000, &typed("before"), 1).expect("made")).expect("a key");
    let base = counted_failures(&emulator);
    assert_eq!(
        opened_key(keys.opened(1000, &typed("before"), 1).expect("opened")),
        Some(first)
    );
    assert_eq!(counted_failures(&emulator), base, "a right password");

    assert_eq!(
        opened_key(keys.opened(1000, &typed("after"), 2).expect("asked")),
        None
    );
    assert_eq!(counted_failures(&emulator), base + 1, "changed elsewhere");
    assert_eq!(
        opened_key(keys.opened(1000, &typed("after"), 3).expect("asked")),
        None
    );
    assert_eq!(counted_failures(&emulator), base + 1, "not asked again");

    let typo = keys
        .resealed(1000, &typed("befor"), &typed("after"), 4)
        .expect("tried");
    assert!(matches!(typo, Resealed::Wrong), "{typo:?}");
    assert_eq!(counted_failures(&emulator), base + 2, "the typo");
    let right = keys
        .resealed(1000, &typed("before"), &typed("after"), 5)
        .expect("resealed");
    let Resealed::Kept(kept) = right else {
        panic!("{right:?}");
    };
    assert_eq!(*kept.expose_secret(), first);
    assert_eq!(
        opened_key(keys.opened(1000, &typed("after"), 6).expect("opened")),
        Some(first)
    );
    assert_eq!(counted_failures(&emulator), base + 2, "nothing more");

    let (made, aside) = keys.forgotten(1000, &typed("reset"), 7).expect("set aside");
    let aside = aside.expect("a file set aside");
    assert_ne!(*made.expose_secret(), first);
    assert_eq!(
        opened_key(keys.opened(1000, &typed("reset"), 8).expect("opened")),
        Some(*made.expose_secret())
    );
    let text = std::fs::read_to_string(&aside).expect("kept aside");
    let secret = daemon_s_tpm(&emulator)
        .open(&text, &typed("after"))
        .expect("the password it was sealed under opens it");
    assert_eq!(store_key_of(&secret), first);
    assert_eq!(counted_failures(&emulator), base + 2);
}

/// Verifies: REQ-SECRETS-82. Technique: fault-injection, scenario. Oracle: observation.
///
/// A machine's records brought to another TPM -- a mainboard replaced --:
/// the naming key is that TPM's own word another's, and whose each record
/// is nobody can say any more; the first login sets the naming key and
/// every record aside, makes a new naming key and its own record, and is
/// told; the next person's login makes theirs. The new TPM counts no
/// failure; and each record set aside still opens on the TPM that made it,
/// named by the naming key set aside.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn records_another_tpm_made_are_set_aside_and_no_failure_counted() {
    let directory = atomos_testkit::shallow::directory("login-machines").expect("a directory");
    let (before, made_on) = tpm_of_a_machine(&directory.path().join("before"));
    let (after, brought_to) = tpm_of_a_machine(&directory.path().join("after"));
    let earlier = daemon(directory.path(), made_on);
    let first = [1000, 1001].map(|uid| {
        opened_key(earlier.opened(uid, &typed("before"), 1).expect("made")).expect("a key")
    });
    let later = daemon(directory.path(), brought_to);
    let base = counted_failures(&after);

    let Opened::Replaced(new, aside) = later.opened(1000, &typed("before"), 2).expect("replaced")
    else {
        panic!("set aside at a login");
    };
    let persons = directory.path().join("persons");
    assert_eq!(aside, persons.join(format!("{NAMES}.locked-2")));
    assert_ne!(*new.expose_secret(), first[0]);
    let Resealed::Kept(other) = later
        .resealed(1001, &typed("before"), &typed("now"), 2)
        .expect("made")
    else {
        panic!("a record of their own made");
    };
    assert_ne!(*other.expose_secret(), first[1]);
    assert_eq!(counted_failures(&after), base, "no failure counted");
    assert_eq!(
        opened_key(later.opened(1000, &typed("before"), 3).expect("opened")),
        Some(*new.expose_secret())
    );
    assert_eq!(
        opened_key(later.opened(1001, &typed("now"), 3).expect("opened")),
        Some(*other.expose_secret())
    );
    let made_it = daemon_s_tpm(&before);
    let names = std::fs::read_to_string(&aside).expect("kept aside");
    let naming = made_it.naming(&names).expect("it opens where it was made");
    for (uid, held) in [(1000, first[0]), (1001, first[1])] {
        let name = atomos_tpm::person::record_name(&naming, uid).expect("named");
        let text =
            std::fs::read_to_string(persons.join(format!("{name}.locked-2"))).expect("kept aside");
        let secret = made_it
            .open(&text, &typed("before"))
            .expect("it opens where it was made");
        assert_eq!(store_key_of(&secret), held);
    }
}

/// Verifies: REQ-VAULT-356, REQ-VAULT-98. Technique: fault-injection, scenario. Oracle: specification.
///
/// On a TPM set as REQ-VAULT-98 sets a machine's -- 32 tries, one healed
/// every 900 s, a lockout of a day --, no sequence of guesses at a
/// password before reaches its lockout: of forty guesses at once, the
/// TPM's own count lets three through after the password PAM took was
/// refused, and holds the rest before the TPM is asked, saying the TPM's
/// figures; a restart of the daemon gives none back, as the count is the
/// TPM's. The TPM's count cleared, a guess goes to it again; a TPM another
/// system set to lock out at three holds the third, by its own figures.
/// The TPM's own count says so, `TPM2_PT_LOCKOUT_COUNTER` below its most.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn no_sequence_of_offline_guesses_reaches_the_tpm_s_lockout() {
    let directory = atomos_testkit::shallow::directory("login-offline").expect("a directory");
    let (emulator, _) = tpm_of_a_machine(&directory.path().join("tpm"));
    let start = || daemon(directory.path(), daemon_s_tpm(&emulator));
    let keys = start();
    opened_key(keys.opened(1000, &typed("before"), 1).expect("made")).expect("a key");
    assert_eq!(counted_failures(&emulator), 0);
    assert_eq!(
        opened_key(keys.opened(1000, &typed("after"), 2).expect("asked")),
        None
    );
    let guess = |keys: &Keys, number: u32| {
        keys.resealed(1000, &typed(&format!("guess {number}")), &typed("after"), 3)
            .expect("tried")
    };
    let machine_s = Lockout {
        counter: OFFLINE_TRIES,
        max_tries: 32,
        interval: Duration::from_mins(15),
    };
    let mut held = 0;
    for number in 0..40 {
        match guess(&keys, number) {
            Resealed::Wrong => {}
            Resealed::Held(lockout) => {
                assert_eq!(lockout, machine_s);
                held += 1;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(held, 37);
    assert_eq!(counted_failures(&emulator), OFFLINE_TRIES);
    assert_eq!(offline_wait(&machine_s), Some(Duration::from_mins(15)));
    // The daemon started again: still held.
    drop(keys);
    let keys = start();
    assert!(matches!(guess(&keys, 40), Resealed::Held(lockout) if lockout == machine_s));
    assert_eq!(counted_failures(&emulator), OFFLINE_TRIES);
    // The count cleared by the TPM's lockout authorisation: asked again.
    emulator.tool("tpm2_dictionarylockout", &["-c"]);
    assert!(matches!(guess(&keys, 41), Resealed::Wrong));
    assert_eq!(counted_failures(&emulator), 1);
    // A TPM another system set to lock out at three: held at two.
    emulator.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "3", "-t", "60", "-l", "86400"],
    );
    assert!(matches!(guess(&keys, 42), Resealed::Wrong));
    let strict = Lockout {
        counter: 2,
        max_tries: 3,
        interval: Duration::from_mins(1),
    };
    assert!(matches!(guess(&keys, 43), Resealed::Held(lockout) if lockout == strict));
    assert_eq!(counted_failures(&emulator), 2, "below its lockout");
}

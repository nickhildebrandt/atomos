// SPDX-License-Identifier: Apache-2.0

//! Every person's store key as the login daemon keeps it, on a software
//! TPM (`swtpm`, decision 0316 point 4; roadmap M6.36): [`Keys`] over the
//! daemon's own [`Machine`], at the floor of the derivation's cost --
//! opened at a login, found changed, sealed anew under the password
//! before, set aside where it is not known, and set aside where another TPM
//! made it -- with every wrong password counted by the TPM itself, read
//! back from it (`TPM2_PT_LOCKOUT_COUNTER`, `tpm2_getcap`), the oracle no
//! code of atomos's answers. Each test needs `swtpm` and `tpm2-tools`.

use std::path::Path;

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::Device;
use atomos_login::store_key::{Keys, Machine, Opened, Resealed, Sealer as _};
use atomos_secret::{KEY, SecretString};
use atomos_testkit::tpm::{Emulator, PARENTS};

/// A machine's TPM started in `directory`, its storage parent kept, and
/// the daemon's TPM on it, at the floor of the derivation's cost.
fn tpm_of_a_machine(directory: &Path) -> (Emulator, Machine) {
    std::fs::create_dir_all(directory).expect("a directory");
    let emulator = Emulator::started(directory);
    emulator.with_parent(PARENTS[0], directory);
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
    let keys = Keys::new(directory.path().join("keys"), Box::new(machine));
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
    assert_eq!(
        *daemon_s_tpm(&emulator)
            .open(&text, &typed("after"))
            .expect("the password it was sealed under opens it")
            .expose_secret(),
        first
    );
    assert_eq!(counted_failures(&emulator), base + 2);
}

/// Verifies: REQ-SECRETS-82. Technique: fault-injection, scenario. Oracle: observation.
///
/// A machine's store keys brought to another TPM -- a mainboard replaced
/// -- are each said by that TPM to be another's: at a login, and under the
/// password before, the file is set aside and a new key made under the
/// current password, the new TPM counting no failure; and each file set
/// aside still opens on the TPM that made it.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn store_keys_another_tpm_made_are_set_aside_and_no_failure_counted() {
    let directory = atomos_testkit::shallow::directory("login-machines").expect("a directory");
    let (before, made_on) = tpm_of_a_machine(&directory.path().join("before"));
    let (after, brought_to) = tpm_of_a_machine(&directory.path().join("after"));
    let files = directory.path().join("keys");
    let earlier = Keys::new(files.clone(), Box::new(made_on));
    let first = [1000, 1001].map(|uid| {
        opened_key(earlier.opened(uid, &typed("before"), 1).expect("made")).expect("a key")
    });
    let later = Keys::new(files, Box::new(brought_to));
    let base = counted_failures(&after);

    let Opened::Replaced(new, aside) = later.opened(1000, &typed("before"), 2).expect("replaced")
    else {
        panic!("set aside at a login");
    };
    assert_ne!(*new.expose_secret(), first[0]);
    let Resealed::Replaced(other, other_aside) = later
        .resealed(1001, &typed("before"), &typed("now"), 2)
        .expect("replaced")
    else {
        panic!("set aside under the password before");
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
    for (place, held) in [(aside, first[0]), (other_aside, first[1])] {
        let text = std::fs::read_to_string(&place).expect("kept aside");
        assert_eq!(
            *daemon_s_tpm(&before)
                .open(&text, &typed("before"))
                .expect("it opens where it was made")
                .expose_secret(),
            held
        );
    }
}

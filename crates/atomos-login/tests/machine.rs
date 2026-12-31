// SPDX-License-Identifier: Apache-2.0

//! Every person's record as the login daemon keeps it, on a software TPM
//! (`swtpm`, decision 0316 point 4, D-20261230-0108-4; roadmap M6.36):
//! [`Keys`] over the daemon's own [`Machine`], at the floor of the
//! derivation's cost -- opened at a login, found changed, sealed anew under
//! the password before, set aside where it is not known, and set aside
//! where another TPM made it -- with every wrong password counted by the
//! TPM itself, read back from it (`TPM2_PT_LOCKOUT_COUNTER`,
//! `tpm2_getcap`), the oracle no code of atomos's answers; each person's
//! own wait holding that person alone, and the machine's gate on the TPM's
//! count -- 28 of 32 where its lockout authorization is set, four where it
//! is clear (D-20261230-0939 as amended 2026-12-31) --, across restarts of
//! the daemon and starts of the machine; and the TPM's own sign of a start
//! that followed no shutdown, read as the daemon reads it. Each test needs
//! `swtpm` and `tpm2-tools`.

use std::path::Path;

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::Device;
use atomos_login::offline::{Held, OFFLINE, Offline, gate};
use atomos_login::store_key::{Keys, Machine, NAMES, Opened, Resealed, Sealer as _};
use atomos_password_policy::throttle::Throttle;
use atomos_secret::{KEY, Key, SecretString};
use atomos_testkit::tpm::{Emulator, PARENTS};

/// A machine's TPM started in `directory`, its storage parent kept, its
/// dictionary-attack protection's figures as REQ-VAULT-98 sets a
/// machine's -- 32 failures, one healed every 900 s, a lockout of a day;
/// the reference's own lockout of three would hold the daemon's guesses at
/// two -- but its lockout authorization left empty, as another system's
/// setup may leave it; and the daemon's TPM on it, at the floor of the
/// derivation's cost.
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

/// The lockout's authorization of the machines these tests set, as the
/// device's setup sets and escrows one (05-setupdeviceact2, item 5).
const LOCKOUT: &str = "the lockout's authorization";

/// A machine's TPM as [`tpm_of_a_machine`] starts it, its lockout's
/// authorization then set, as atomos's setup sets it.
fn tpm_atomos_set(directory: &Path) -> (Emulator, Machine) {
    let (emulator, machine) = tpm_of_a_machine(directory);
    emulator.tool("tpm2_changeauth", &["-c", "lockout", LOCKOUT]);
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
/// `persons` and the tries at the TPM in its `attempts`, as each start of
/// the daemon opens them at `now`.
fn daemon_at(directory: &Path, machine: Machine, now: u64) -> Keys {
    let attempts = directory.join("attempts");
    std::fs::create_dir_all(&attempts).expect("the place of attempts");
    let (lines, unread) = Throttle::open(&attempts.join(OFFLINE), now);
    assert!(unread.is_none(), "the line reads");
    Keys::new(
        directory.join("persons"),
        Offline::new(lines),
        Box::new(machine),
    )
}

/// The daemon's keys over `machine`, as [`daemon_at`] opens them at the
/// tests' first second.
fn daemon(directory: &Path, machine: Machine) -> Keys {
    daemon_at(directory, machine, 1)
}

/// The account of the person `uid`, as these tests name it.
fn account(uid: u32) -> String {
    format!("p{uid}")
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
        Opened::Held(held) => panic!("held, where it was to open: {held:?}"),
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
    let first = opened_key(
        keys.opened(1000, &account(1000), &typed("before"), 1)
            .expect("made"),
    )
    .expect("a key");
    let base = counted_failures(&emulator);
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("before"), 1)
                .expect("opened")
        ),
        Some(first)
    );
    assert_eq!(counted_failures(&emulator), base, "a right password");

    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 2)
                .expect("asked")
        ),
        None
    );
    assert_eq!(counted_failures(&emulator), base + 1, "changed elsewhere");
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 3)
                .expect("asked")
        ),
        None
    );
    assert_eq!(counted_failures(&emulator), base + 1, "not asked again");

    let typo = keys
        .resealed(1000, &account(1000), &typed("befor"), &typed("after"), 4)
        .expect("tried");
    assert!(matches!(typo, Resealed::Wrong), "{typo:?}");
    assert_eq!(counted_failures(&emulator), base + 2, "the typo");
    let right = keys
        .resealed(1000, &account(1000), &typed("before"), &typed("after"), 5)
        .expect("resealed");
    let Resealed::Kept(kept) = right else {
        panic!("{right:?}");
    };
    assert_eq!(*kept.expose_secret(), first);
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 6)
                .expect("opened")
        ),
        Some(first)
    );
    assert_eq!(counted_failures(&emulator), base + 2, "nothing more");

    let (made, aside) = keys.forgotten(1000, &typed("reset"), 7).expect("set aside");
    let aside = aside.expect("a file set aside");
    assert_ne!(*made.expose_secret(), first);
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("reset"), 8)
                .expect("opened")
        ),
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
        opened_key(
            earlier
                .opened(uid, &account(uid), &typed("before"), 1)
                .expect("made"),
        )
        .expect("a key")
    });
    let later = daemon(directory.path(), brought_to);
    let base = counted_failures(&after);

    let Opened::Replaced(new, aside) = later
        .opened(1000, &account(1000), &typed("before"), 2)
        .expect("replaced")
    else {
        panic!("set aside at a login");
    };
    let persons = directory.path().join("persons");
    assert_eq!(aside, persons.join(format!("{NAMES}.locked-2")));
    assert_ne!(*new.expose_secret(), first[0]);
    let Resealed::Kept(other) = later
        .resealed(1001, &account(1001), &typed("before"), &typed("now"), 2)
        .expect("made")
    else {
        panic!("a record of their own made");
    };
    assert_ne!(*other.expose_secret(), first[1]);
    assert_eq!(counted_failures(&after), base, "no failure counted");
    assert_eq!(
        opened_key(
            later
                .opened(1000, &account(1000), &typed("before"), 3)
                .expect("opened")
        ),
        Some(*new.expose_secret())
    );
    assert_eq!(
        opened_key(
            later
                .opened(1001, &account(1001), &typed("now"), 3)
                .expect("opened")
        ),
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

/// A try of `uid`'s at `keys` with a password before, `previous`, at
/// `now`.
fn guessed(keys: &Keys, uid: u32, previous: &str, now: u64) -> Resealed {
    keys.resealed(uid, &account(uid), &typed(previous), &typed("after"), now)
        .expect("tried")
}

/// The TPM's own sign of its last start, as the daemon reads it: whether it
/// followed a shutdown.
fn orderly(machine: &Machine) -> bool {
    machine.lockout().expect("the figures").orderly
}

/// Verifies: REQ-VAULT-356, REQ-VAULT-98. Technique: state-transition, scenario. Oracle: specification.
///
/// On a TPM set as atomos sets a machine's -- 32 tries, one healed every
/// 900 s, its lockout's authorization set --, one person's wrong tries
/// hold that person alone (the coordinator's ruling of 2026-12-30 20:10):
/// the password PAM took and four guesses go to the TPM, the next is held
/// by her own wait without the TPM asked, and a second person's sign-in
/// opens their store at once, the TPM's count below the gate of 28. A
/// restart of the daemon and a start of the machine -- after a power cut,
/// which the TPM counts and signs, and after a shutdown, which it signs
/// too -- keep both counts: the TPM's and her line's.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn one_person_s_wrong_tries_hold_her_alone_across_restarts_and_starts() {
    let directory = atomos_testkit::shallow::directory("login-own-wait").expect("a directory");
    let tpm = directory.path().join("tpm");
    let (emulator, machine) = tpm_atomos_set(&tpm);
    let keys = daemon(directory.path(), machine);
    opened_key(
        keys.opened(1000, &account(1000), &typed("before"), 1)
            .expect("made"),
    )
    .expect("a key");
    let second = opened_key(
        keys.opened(1001, &account(1001), &typed("theirs"), 1)
            .expect("made"),
    )
    .expect("a key");
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 2)
                .expect("asked")
        ),
        None
    );
    for number in 0..4 {
        assert!(matches!(
            guessed(&keys, 1000, &format!("guess {number}"), 2),
            Resealed::Wrong
        ));
    }
    assert_eq!(counted_failures(&emulator), 5);
    let held = guessed(&keys, 1000, "guess 4", 2);
    assert!(
        matches!(
            held,
            Resealed::Held(Held {
                person: Some(30),
                machine: None
            })
        ),
        "{held:?}"
    );
    assert_eq!(counted_failures(&emulator), 5, "the TPM not asked");
    assert_eq!(
        opened_key(
            keys.opened(1001, &account(1001), &typed("theirs"), 2)
                .expect("opened")
        ),
        Some(second)
    );
    let read = daemon_s_tpm(&emulator).lockout().expect("the figures");
    assert!(read.authorization_set);
    assert_eq!(gate(&read), 28);
    assert!(read.counter < gate(&read));
    // The daemon started again: her wait and the TPM's count kept.
    drop(keys);
    let keys = daemon_at(directory.path(), daemon_s_tpm(&emulator), 3);
    assert!(matches!(
        guessed(&keys, 1000, "guess 5", 3),
        Resealed::Held(Held {
            person: Some(29),
            ..
        })
    ));
    assert_eq!(counted_failures(&emulator), 5);
    // The machine started after a power cut: the TPM counts the start,
    // and says it followed no shutdown; her wait is kept.
    drop(keys);
    let emulator = Emulator::on(emulator.lost_power());
    assert_eq!(counted_failures(&emulator), 6, "the cut counted");
    assert!(!orderly(&daemon_s_tpm(&emulator)));
    let keys = daemon_at(directory.path(), daemon_s_tpm(&emulator), 4);
    assert!(matches!(
        guessed(&keys, 1000, "guess 6", 4),
        Resealed::Held(Held {
            person: Some(28),
            ..
        })
    ));
    // After a shutdown, a start counts nothing, and says so.
    drop(keys);
    emulator.tool("tpm2_shutdown", &["-c"]);
    let emulator = Emulator::on(emulator.lost_power());
    assert_eq!(counted_failures(&emulator), 6, "nothing counted");
    assert!(orderly(&daemon_s_tpm(&emulator)));
    let keys = daemon_at(directory.path(), daemon_s_tpm(&emulator), 32);
    assert!(
        matches!(guessed(&keys, 1000, "before", 32), Resealed::Kept(_)),
        "her wait run out"
    );
    assert_eq!(
        opened_key(
            keys.opened(1001, &account(1001), &typed("theirs"), 32)
                .expect("opened")
        ),
        Some(second)
    );
    assert_eq!(counted_failures(&emulator), 6);
}

/// Verifies: REQ-VAULT-356. Technique: decision table, scenario. Oracle: the coordinator's ruling of 2026-12-31 12:00 on simpler-r55 T3 (b).
///
/// The gate reads the TPM's lockout authorization in the same read as its
/// figures: empty, as another system may leave it, the gate stays at
/// four, and a second person's sign-in is held once the TPM's count reads
/// four -- let in, their store shut; set, as atomos sets it, the same
/// count lets it through, and every person's try waits only at 28.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_gate_is_four_where_the_lockout_authorization_is_empty_and_28_where_it_is_set() {
    let directory = atomos_testkit::shallow::directory("login-gate").expect("a directory");
    let (emulator, machine) = tpm_of_a_machine(&directory.path().join("tpm"));
    let keys = daemon(directory.path(), machine);
    for uid in [1000, 1001] {
        opened_key(
            keys.opened(uid, &account(uid), &typed("before"), 1)
                .expect("made"),
        )
        .expect("a key");
    }
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 2)
                .expect("asked")
        ),
        None
    );
    for number in 0..3 {
        assert!(matches!(
            guessed(&keys, 1000, &format!("guess {number}"), 2),
            Resealed::Wrong
        ));
    }
    assert_eq!(counted_failures(&emulator), 4);
    let read = daemon_s_tpm(&emulator).lockout().expect("the figures");
    assert!(!read.authorization_set);
    assert_eq!(gate(&read), 4);
    let held = keys
        .opened(1001, &account(1001), &typed("before"), 2)
        .expect("held");
    assert!(
        matches!(held, Opened::Held(Held { person: None, machine: Some(at) }) if at.counter == 4),
        "{held:?}"
    );
    assert_eq!(counted_failures(&emulator), 4, "the TPM not asked");
    // The lockout's authorization set, as atomos's setup sets it: the
    // same count, a gate of 28.
    emulator.tool("tpm2_changeauth", &["-c", "lockout", LOCKOUT]);
    assert!(
        opened_key(
            keys.opened(1001, &account(1001), &typed("before"), 2)
                .expect("opened")
        )
        .is_some()
    );
    // The count cleared by the lockout's authorization, its holder's
    // alone: tries go again.
    emulator.tool("tpm2_dictionarylockout", &["-c", "-p", LOCKOUT]);
    assert_eq!(counted_failures(&emulator), 0);
}

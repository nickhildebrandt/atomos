// SPDX-License-Identifier: Apache-2.0

//! Every person's record as the login daemon keeps it, on a software TPM
//! (`swtpm`, decision 0316 point 4, D-20261230-0108-4; roadmap M6.36):
//! [`Keys`] over the daemon's own [`Machine`], at the floor of the
//! derivation's cost -- opened at a login, found changed, sealed anew under
//! the password before, set aside where it is not known, and set aside
//! where another TPM made it -- with every wrong password counted by the
//! TPM itself, read back from it (`TPM2_PT_LOCKOUT_COUNTER`,
//! `tpm2_getcap`), the oracle no code of atomos's answers; each person's
//! own share of the TPM's count holding that person alone, forgiven only as
//! the TPM's count falls, and the machine's gate on the TPM's count -- 28
//! of 32 where its lockout authorization is set, four where it is clear
//! (D-20261230-0939 as amended 2026-12-31) --, across restarts of the
//! daemon and starts of the machine; and the TPM's own sign of a start
//! that followed no shutdown, read as the daemon reads it. Each test needs
//! `swtpm` and `tpm2-tools`.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_cryptography::password::Cost;
use atomos_cryptography::tpm::Device;
use atomos_ledger::anchor::Reading;
use atomos_login::offline::{Held, OFFLINE, Offline, gate};
use atomos_login::store_key::{
    Anchored, Error, Keys, MANIFEST, Machine, NAMES, Opened, Resealed, Sealer as _,
};
use atomos_secret::{KEY, Key, SecretBox, SecretString};
use atomos_testkit::tpm::{Emulator, PARENTS};
use atomos_tpm::anchor::{Anchor, Anew, Chip, Holder as _, OnDevice};

/// A machine's TPM started in `directory`, its storage parent kept,
/// atomos's indices laid, its dictionary-attack protection's figures as
/// REQ-VAULT-98 sets a machine's -- 32 failures, one healed every 900 s,
/// a lockout of a day; the reference's own lockout of three would hold the
/// daemon's guesses at two -- but its lockout authorization left empty,
/// as another system's setup may leave it; and the daemon's TPM on it,
/// at the floor of the derivation's cost.
fn tpm_of_a_machine(directory: &Path) -> (Emulator, Machine) {
    std::fs::create_dir_all(directory).expect("a directory");
    let emulator = Emulator::started(directory);
    emulator.with_parent(PARENTS[0], directory);
    emulator.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "32", "-t", "900", "-l", "86400"],
    );
    let machine = daemon_s_tpm(&emulator);
    // atomos's indices as the machine's install lays them, the persons'
    // records' anchor among them: the one call that lays them.
    atomos_tpm::nv::lay(machine.device, 1, &atomos_monotonic::Moved::default())
        .expect("the indices laid");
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
/// `persons`, held to their anchor in its TPM under the records' key, and
/// the tries at the TPM in its `attempts`, as each start of the daemon
/// opens them at `now`.
fn daemon_at(directory: &Path, machine: Machine, now: u64) -> Keys {
    let attempts = directory.join("attempts");
    std::fs::create_dir_all(&attempts).expect("the place of attempts");
    let (lines, unread) = Offline::open(&attempts.join(OFFLINE), now);
    assert!(unread.is_none(), "the line reads");
    let anchor = OnDevice {
        device: machine.device,
        anchor: Anchor::PERSONS,
    };
    Keys::new(
        directory.join("persons"),
        lines,
        Box::new(machine),
        Anchored {
            key: Ok(SecretBox::new(Box::new(RECORDS))),
            anchor: Box::new(anchor),
        },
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

/// The persons' records' key of these tests' machines, as the keyring
/// hands it.
const RECORDS: [u8; KEY] = [9; KEY];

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

/// Every file in `directory`, by its name.
fn files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            let entry = entry.expect("an entry");
            let name = entry.file_name().into_string().expect("a name");
            (name, std::fs::read(entry.path()).expect("read"))
        })
        .collect()
}

/// Of `kept`, what differs from what `directory` holds now put back:
/// the manifest where `manifest`, the records else; the names of what
/// was put back.
fn put_back(directory: &Path, kept: &BTreeMap<String, Vec<u8>>, manifest: bool) -> Vec<String> {
    let now = files(directory);
    kept.iter()
        .filter(|(name, text)| {
            (name.as_str() == MANIFEST) == manifest && now.get(*name) != Some(text)
        })
        .map(|(name, text)| {
            std::fs::write(directory.join(name), text).expect("put back");
            name.clone()
        })
        .collect()
}

/// Verifies: REQ-VAULT-363. Technique: scenario -- the breaker of
/// attack-r21-3. Oracle: observation, the TPM's own count of failures.
///
/// A person's record put back after their password was changed does not
/// open with the password before: the copy is not one the manifest lists,
/// and is refused before the password is tried, the TPM counting nothing;
/// the manifest put back beside it is behind its anchor in the TPM, and
/// refused as well -- by a daemon started again too, as the anchor is the
/// TPM's. The record as the change left it put back opens with the new
/// password.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_record_put_back_after_a_password_change_does_not_open_with_the_old_password() {
    let directory = atomos_testkit::shallow::directory("login-back").expect("a directory");
    let (emulator, _) = tpm_of_a_machine(&directory.path().join("tpm"));
    let start = || daemon(directory.path(), daemon_s_tpm(&emulator));
    let keys = start();
    let key = opened_key(
        keys.opened(1000, &account(1000), &typed("before"), 1)
            .expect("made"),
    )
    .expect("a key");
    let persons = directory.path().join("persons");
    let before = files(&persons);
    let Resealed::Kept(kept) = keys
        .resealed(1000, &account(1000), &typed("before"), &typed("after"), 2)
        .expect("resealed")
    else {
        panic!("sealed anew");
    };
    assert_eq!(*kept.expose_secret(), key);
    let after = files(&persons);
    let base = counted_failures(&emulator);

    assert_eq!(put_back(&persons, &before, false).len(), 1, "the record");
    let refused = keys
        .opened(1000, &account(1000), &typed("before"), 3)
        .expect_err("refused");
    assert!(matches!(refused, Error::Unlisted { .. }), "{refused:?}");
    assert_eq!(put_back(&persons, &before, true), [MANIFEST]);
    let refused = keys
        .opened(1000, &account(1000), &typed("before"), 4)
        .expect_err("refused");
    assert!(matches!(refused, Error::Unanchored { .. }), "{refused:?}");
    drop(keys);
    let keys = start();
    let refused = keys
        .opened(1000, &account(1000), &typed("before"), 5)
        .expect_err("refused");
    assert!(matches!(refused, Error::Unanchored { .. }), "{refused:?}");
    assert_eq!(counted_failures(&emulator), base, "no password tried");

    assert_eq!(put_back(&persons, &after, false).len(), 1);
    assert_eq!(put_back(&persons, &after, true), [MANIFEST]);
    assert_eq!(
        opened_key(
            keys.opened(1000, &account(1000), &typed("after"), 6)
                .expect("opened")
        ),
        Some(key)
    );
}

/// Verifies: REQ-SECRETS-82. Technique: fault-injection, scenario. Oracle: observation.
///
/// A machine's records brought to another TPM -- a mainboard replaced --:
/// behind its anchor, refused until the machine's recovery on the new chip
/// keeps them anew (REQ-VAULT-363); then the naming key is that TPM's own
/// word another's, and whose each record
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
    // The records behind the new TPM's anchor, never begun: refused, until
    // the machine's recovery on the new chip names its cause.
    assert!(matches!(
        later.opened(1000, &account(1000), &typed("before"), 2),
        Err(Error::Unanchored { .. })
    ));
    later
        .anew(&Anew::Recovered {
            chip: Chip::New,
            by: "SHA256:administrator".to_owned(),
        })
        .expect("kept anew");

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

/// The machine stopped and started again: after a shutdown, which the TPM
/// is told of, where `orderly`, or after a power cut. The emulator on the
/// TPM's state, as the machine starts.
fn started_again(emulator: Emulator, orderly: bool) -> Emulator {
    if orderly {
        emulator.tool("tpm2_shutdown", &["-c"]);
    }
    Emulator::on(emulator.lost_power())
}

/// A day, in seconds: what the daemon's clock moves on at each start in
/// [`each_person_s_wrong_tries_stop_at_their_share_across_starts_and_only_the_tpm_s_healing_forgives`],
/// past every wait and past the day after which a line forgets its run.
const DAY: u64 = 86_400;

/// Verifies: REQ-VAULT-356, REQ-VAULT-98. Technique: state-transition, scenario. Oracle: the TPM's own count, read by `tpm2_getcap`.
///
/// On a TPM set as atomos sets a machine's -- 32 tries, one healed every
/// 900 s, its lockout's authorization set --, two persons whose passwords
/// were changed elsewhere try, in turn, with a start of the machine before
/// every try -- after a shutdown and after a power cut, by turns -- and
/// the daemon's clock a day on at each, so that every wait has run out
/// and each line has forgotten its run (the brief of personledger, item
/// 6). Each person's wrong tries reach the TPM, one failure each, until
/// five of theirs stand in its count; from then on every try of theirs is
/// held by their share, without the TPM asked, start after start, while
/// the other's go on -- whatever the clock says, as the TPM, started
/// before each try, forgives nothing. The failures the cuts add, where
/// the TPM counts them, are nobody's: they hold no person, and lie among
/// the persons' in their place, so that the share's wait is an interval
/// for each failure ahead of the person's oldest, a cut's too (the review
/// of personledger, finding 1, as ruled). Each start is signed as the TPM
/// signs it.
/// Once the TPM's count falls -- its lockout's holder clears it --, the
/// ledger forgives as much, and each person's password before opens their
/// record.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn each_person_s_wrong_tries_stop_at_their_share_across_starts_and_only_the_tpm_s_healing_forgives()
{
    let directory = atomos_testkit::shallow::directory("login-share").expect("a directory");
    let tpm = directory.path().join("tpm");
    let (mut emulator, machine) = tpm_atomos_set(&tpm);
    let keys = daemon(directory.path(), machine);
    let mut sealed = Vec::new();
    for uid in [1000, 1001] {
        let made = keys
            .opened(uid, &account(uid), &typed("before"), 1)
            .expect("made");
        sealed.push(opened_key(made).expect("a key"));
    }
    drop(keys);
    let mut now = 1;
    let mut held = [0, 0];
    // Whose each failure in the TPM's count is, by the TPM's own count
    // before and after each start and try, the oldest first: a person's,
    // or none, a cut's.
    let mut failures: Vec<Option<usize>> = Vec::new();
    for round in 0..8_u64 {
        for (person, uid) in [1000, 1001].into_iter().enumerate() {
            let orderly = (round + u64::try_from(person).expect("small")) % 2 == 0;
            let before = counted_failures(&emulator);
            emulator = started_again(emulator, orderly);
            assert_eq!(started_orderly(&emulator), orderly, "the start signed");
            now += DAY;
            let keys = daemon_at(directory.path(), daemon_s_tpm(&emulator), now);
            let counted = counted_failures(&emulator);
            assert!(orderly || counted >= before, "round {round}, {uid}");
            assert!(!orderly || counted == before, "round {round}, {uid}");
            failures.extend((before..counted).map(|_| None));
            let wrong = if round == 0 {
                // The password PAM took: the one changed elsewhere.
                match keys.opened(uid, &account(uid), &typed("after"), now) {
                    Ok(Opened::Changed) => true,
                    other => panic!("{other:?}"),
                }
            } else {
                // Held, the share's wait an interval for each failure
                // up to the person's oldest, a cut's or the other's.
                let oldest = failures
                    .iter()
                    .position(|whose| *whose == Some(person))
                    .expect("one of theirs");
                let wait = 900 * (u64::try_from(oldest).expect("small") + 1);
                match guessed(&keys, uid, &format!("guess {round}"), now) {
                    Resealed::Wrong => true,
                    Resealed::Held(Held {
                        person: None,
                        share: Some(seconds),
                        machine: None,
                    }) if seconds == wait => false,
                    other => panic!("{other:?}"),
                }
            };
            assert_eq!(
                counted_failures(&emulator),
                counted + u32::from(wrong),
                "round {round}, {uid}"
            );
            if wrong {
                failures.push(Some(person));
            } else {
                held[person] += 1;
            }
            // Five of each person's tries reach the TPM, the rest held.
            assert_eq!(
                held[person],
                (round + 1).saturating_sub(5),
                "round {round}, {uid}"
            );
        }
    }
    let read = daemon_s_tpm(&emulator).lockout().expect("the figures");
    assert!(read.authorization_set);
    assert!(read.counter < gate(&read), "{read:?}");
    // The count cleared by the lockout's holder: a fall of all of it,
    // which forgives every failure on the ledger.
    emulator.tool("tpm2_dictionarylockout", &["-c", "-p", LOCKOUT]);
    assert_eq!(counted_failures(&emulator), 0);
    let keys = daemon_at(directory.path(), daemon_s_tpm(&emulator), now);
    for (uid, key) in [1000, 1001].into_iter().zip(sealed) {
        match guessed(&keys, uid, "before", now) {
            Resealed::Kept(opened) => assert_eq!(*opened.expose_secret(), key),
            other => panic!("{uid}: {other:?}"),
        }
    }
    assert_eq!(counted_failures(&emulator), 0);
}

/// Whether the TPM on `emulator` says its last start followed a shutdown.
fn started_orderly(emulator: &Emulator) -> bool {
    orderly(&daemon_s_tpm(emulator))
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
        matches!(held, Opened::Held(Held { person: None, share: None, machine: Some(at) }) if at.counter == 4),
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

/// Verifies: REQ-VAULT-363. Technique: scenario -- a new installation on
/// the same TPM. Oracle: observation -- the daemon's refusal, the new
/// installation's records' directory, and the TPM's own reading of the
/// persons' records' anchor.
///
/// A machine installed anew on the TPM an earlier installation laid and
/// counted the persons' records' anchor on: its first start finds the
/// anchors and lays nothing over them, and the new installation's first
/// login, over no records at all, is refused as records behind their
/// anchor (`login-records-unanchored`): no record and no manifest is
/// written -- the naming key alone, its own --, and the anchor stays at the
/// earlier installation's count --
/// until installing renews the anchors under the TPM's owner authorization
/// (REQ-VAULT-374; 06-tpmownerauth turns this test, the coordinator's
/// ruling 2 on review2 of 03-ledgergeneration, decision 1).
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_new_installation_on_the_same_tpm_refuses_its_first_login_until_the_anchors_are_renewed() {
    let directory = atomos_testkit::shallow::directory("login-anew").expect("a directory");
    let (emulator, machine) = tpm_of_a_machine(&directory.path().join("tpm"));
    let earlier = directory.path().join("earlier");
    let keys = daemon(&earlier, machine);
    opened_key(
        keys.opened(1000, &account(1000), &typed("before"), 1)
            .expect("made"),
    )
    .expect("a key");
    drop(keys);
    let mut anchor = OnDevice {
        device: daemon_s_tpm(&emulator).device,
        anchor: Anchor::PERSONS,
    };
    let counted = anchor.read().expect("read");
    assert!(matches!(counted, Reading::Counted(_)), "{counted:?}");
    let installed = daemon_s_tpm(&emulator);
    let first =
        atomos_tpm::nv::first_start(installed.device, 1, &atomos_monotonic::Moved::default())
            .expect("asked");
    assert!(
        matches!(first, atomos_tpm::nv::FirstStart::Found(_)),
        "{first:?}"
    );
    let anew = directory.path().join("anew");
    let keys = daemon(&anew, installed);
    for now in [2, 3] {
        let refused = keys
            .opened(1000, &account(1000), &typed("before"), now)
            .expect_err("refused");
        assert!(matches!(refused, Error::Unanchored { .. }), "{refused:?}");
    }
    drop(keys);
    // Nothing of the records written: no record made for the first login,
    // no manifest -- the naming key alone, the new installation's own,
    // sealed to its TPM, which names a record before it is looked for.
    let written = match std::fs::read_dir(anew.join("persons")) {
        Ok(entries) => entries
            .map(|entry| {
                let name = entry.expect("an entry").file_name();
                name.into_string().expect("a name")
            })
            .collect::<Vec<_>>(),
        Err(error) => {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::NotFound,
                "{}",
                atomos_error::said(&error)
            );
            Vec::new()
        }
    };
    assert!(
        written.iter().all(|name| name == NAMES),
        "nothing but the naming key written: {written:?}"
    );
    assert_eq!(
        anchor.read().expect("read"),
        counted,
        "the anchor as it was"
    );
}

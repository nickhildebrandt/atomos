// SPDX-License-Identifier: Apache-2.0

//! The ledger per machine held to roadmap M16.2 and update-compatibility
//! §2.5: each entry in its one form, the path a machine took in its order,
//! and the log of the one engine read back after a restart, refusing what
//! its path does not take.

use atomos_ledger::key::Composite;
use atomos_ledger::log::Log;
use atomos_ledger::store::Directory;
use atomos_secret::Key;
use proptest::prelude::*;

use super::{
    Conversion, Ended, Entry, Error, Event, Generation, Hop, Ledger, Malformed, Misnamed, Name,
    OutOfOrder, Outcome, Snapshot, Version, isolated_windows, origin, path, read,
};

/// The versions a machine takes.
const OLD: &str = "20261212T0800Z";
const NEW: &str = "20261226T1200Z";

/// A manifest's digest.
const MANIFEST: [u8; 32] = [0xab; 32];

/// The version `text`.
fn version(text: &str) -> Version {
    Version::new(text).expect("a version")
}

/// The entry of `event` at `at`.
fn at(at: u64, event: Event) -> Entry {
    Entry { at, event }
}

/// `version` written.
fn written(version: &str) -> Event {
    Event::Written {
        version: self::version(version),
        manifest: MANIFEST,
    }
}

/// A conversion of PostgreSQL's state, ended `outcome`.
fn conversion(outcome: Outcome) -> Conversion {
    Conversion {
        component: Name::new("postgresql").expect("a name"),
        from: Generation::new(&[17]).expect("a generation"),
        to: Generation::new(&[18]).expect("a generation"),
        migration: Name::new("major-upgrade").expect("a name"),
        snapshot: Snapshot::new("pool/data@before-18").expect("a snapshot"),
        outcome,
    }
}

/// A hop to NEW from 100: written, isolated at 200, on trial at 290,
/// blessed at 1100.
fn a_hop() -> Vec<Entry> {
    vec![
        at(100, written(NEW)),
        at(
            200,
            Event::Isolated {
                version: version(NEW),
            },
        ),
        at(
            290,
            Event::Trial {
                version: version(NEW),
            },
        ),
        at(
            1100,
            Event::Blessed {
                version: version(NEW),
            },
        ),
    ]
}

/// Verifies: REQ-MIGRATIONS-71. Technique: partition. Oracle: specification.
#[test]
fn every_kind_of_entry_is_one_line_and_reads_back_as_it_was_written() {
    let digest = "ab".repeat(32);
    let entries = [
        (at(100, written(NEW)), format!("100 written {NEW} {digest}")),
        (
            at(
                200,
                Event::Isolated {
                    version: version(NEW),
                },
            ),
            format!("200 isolated {NEW}"),
        ),
        (
            at(
                290,
                Event::Trial {
                    version: version(NEW),
                },
            ),
            format!("290 trial {NEW}"),
        ),
        (
            at(
                1100,
                Event::Blessed {
                    version: version(NEW),
                },
            ),
            format!("1100 blessed {NEW}"),
        ),
        (
            at(
                1100,
                Event::FellBack {
                    version: version(NEW),
                    to: version(OLD),
                },
            ),
            format!("1100 fell-back {NEW} {OLD}"),
        ),
        (
            at(2000, Event::Converted(conversion(Outcome::Done))),
            "2000 converted postgresql 17 18 major-upgrade pool/data@before-18 done".to_owned(),
        ),
        (
            at(0, Event::Converted(conversion(Outcome::Failed))),
            "0 converted postgresql 17 18 major-upgrade pool/data@before-18 failed".to_owned(),
        ),
    ];
    for (entry, text) in entries {
        assert_eq!(entry.text(), text);
        assert_eq!(read(text.as_bytes()), Ok(entry), "{text}");
    }
}

/// Verifies: REQ-MIGRATIONS-71. Technique: boundary. Oracle: specification.
#[test]
fn every_field_is_read_only_in_its_one_form() {
    let digest = "ab".repeat(32);
    let refused = |text: &str| match read(text.as_bytes()) {
        Err(Malformed { field, .. }) => field,
        Ok(entry) => panic!("{text:?} read as {entry:?}"),
    };
    // The seconds: decimal, no leading zero, no sign.
    assert_eq!(refused(&format!("0100 trial {NEW}")), 1);
    assert_eq!(refused(&format!("+1 trial {NEW}")), 1);
    assert_eq!(refused(&format!("x trial {NEW}")), 1);
    assert_eq!(refused(""), 1);
    // What happened.
    assert_eq!(refused("1"), 2);
    assert_eq!(refused(&format!("1 rebooted {NEW}")), 2);
    // A version: at least one of its letters, none outside them.
    assert_eq!(refused("1 trial"), 3);
    assert_eq!(refused("1 trial "), 3);
    assert_eq!(refused("1 blessed a\tb"), 3);
    assert_eq!(refused(&format!("1 trial {}", "v".repeat(256))), 3);
    assert!(read(format!("1 trial {}", "v".repeat(255)).as_bytes()).is_ok());
    assert_eq!(refused(&format!("1 fell-back {NEW}")), 4);
    // The digest: 64 lowercase hexadecimal digits.
    assert_eq!(refused(&format!("1 written {NEW} {}", "AB".repeat(32))), 4);
    assert_eq!(refused(&format!("1 written {NEW} {}", "ab".repeat(31))), 4);
    assert_eq!(refused(&format!("1 written {NEW} {}g", "ab".repeat(31))), 4);
    assert_eq!(
        refused(&format!("1 written {NEW} {}\u{e9}", "ab".repeat(31))),
        4
    );
    assert_eq!(refused(&format!("1 written {NEW}")), 4);
    assert_eq!(refused(&format!("1 written \t {digest}")), 3);
    // A conversion's fields, each in its form.
    let conversion = "converted postgresql 17 18 major-upgrade pool/data@x done";
    let changed = |from: &str, to: &str| {
        let text = format!("1 {conversion}").replacen(from, to, 1);
        refused(&text)
    };
    assert_eq!(changed("postgresql", "PostgreSQL"), 3);
    assert_eq!(changed("postgresql", "postgresql-"), 3);
    assert_eq!(changed("postgresql", "post--gresql"), 3);
    assert_eq!(changed("postgresql", "9postgresql"), 3);
    assert_eq!(changed("postgresql", &"p".repeat(64)), 3);
    assert_eq!(changed(" 17 ", " 017 "), 4);
    assert_eq!(changed(" 17 ", " 1.2.3.4 "), 4);
    assert_eq!(changed(" 18 ", " 18. "), 5);
    assert_eq!(changed("major-upgrade", "major_upgrade"), 6);
    assert_eq!(changed("pool/data@x", "pool,data"), 7);
    assert_eq!(changed(" done", " maybe"), 8);
    assert_eq!(
        refused("1 converted postgresql 17 18 major-upgrade pool"),
        8
    );
    // Boundary: three numbers are a generation.
    let three = format!("1 {conversion}").replacen(" 17 ", " 17.1.2 ", 1);
    assert!(read(three.as_bytes()).is_ok());
    // Nothing after the last field.
    assert_eq!(refused(&format!("1 trial {NEW} more")), 4);
    assert_eq!(refused(&format!("1 written {NEW} {digest} ")), 5);
    assert_eq!(refused(&format!("1 {conversion} ")), 9);
    // Not text.
    assert_eq!(
        read(&[0xff]),
        Err(Malformed {
            field: 1,
            expected: "text"
        })
    );
    assert_eq!(
        read(b"x").expect_err("no seconds").to_string(),
        "field 1 of the machine's ledger entry is not the seconds since the epoch, in \
         decimal without a leading zero"
    );
}

/// Verifies: REQ-MIGRATIONS-71. Technique: state-transition. Oracle: specification.
#[test]
fn a_hop_goes_from_written_to_its_trial_and_ends_blessed_or_fallen_back() {
    let hops = path(&a_hop()).expect("a path");
    assert_eq!(
        hops,
        [Hop {
            version: version(NEW),
            manifest: MANIFEST,
            written: 100,
            isolated: Some(200),
            trial: Some(290),
            ended: Ended::Blessed(1100),
            conversions: Vec::new(),
        }]
    );
    // Fallen back, then the next version: two hops.
    let fell = vec![
        at(10, written(OLD)),
        at(
            20,
            Event::Trial {
                version: version(OLD),
            },
        ),
        at(
            30,
            Event::FellBack {
                version: version(OLD),
                to: version("20261201T0000Z"),
            },
        ),
    ];
    let hops = path(&[fell, a_hop()].concat()).expect("a path");
    assert_eq!(
        hops[0].ended,
        Ended::FellBack {
            to: version("20261201T0000Z"),
            at: 30
        }
    );
    assert_eq!(hops[0].isolated, None, "leaving service is not always said");
    assert_eq!(hops[1].ended, Ended::Blessed(1100));
    // A version staged and never started is written over: one hop, the
    // newer.
    let over = vec![at(1, written(OLD)), at(2, written(NEW))];
    let hops = path(&over).expect("a path");
    assert_eq!(
        hops.iter()
            .map(|hop| hop.version.as_str())
            .collect::<Vec<_>>(),
        [NEW]
    );
    assert_eq!(hops[0].ended, Ended::Open);
    // A conversion follows the newest blessing, done or failed.
    let mut converted = a_hop();
    converted.push(at(1200, Event::Converted(conversion(Outcome::Done))));
    converted.push(at(1300, written(OLD)));
    converted.push(at(1400, Event::Converted(conversion(Outcome::Failed))));
    let hops = path(&converted).expect("a path");
    assert_eq!(
        hops[0].conversions,
        [conversion(Outcome::Done), conversion(Outcome::Failed)]
    );
    assert_eq!(hops[1].ended, Ended::Open);
    assert_eq!(path(&[]), Ok(Vec::new()));
}

/// Verifies: REQ-MIGRATIONS-71. Technique: state-transition. Oracle: specification.
#[test]
fn a_step_out_of_its_order_is_named_with_its_place() {
    let trial = |version: &str| Event::Trial {
        version: self::version(version),
    };
    let isolated = |version: &str| Event::Isolated {
        version: self::version(version),
    };
    let blessed = |version: &str| Event::Blessed {
        version: self::version(version),
    };
    let out_of_order = |entries: Vec<Event>| {
        let entries: Vec<Entry> = entries.into_iter().map(|event| at(1, event)).collect();
        path(&entries).expect_err("out of order")
    };
    let step = "its version written, and that step not taken yet";
    let trial_end = "its version's trial, not yet ended";
    // A trial of a version not written.
    assert_eq!(
        out_of_order(vec![trial(NEW)]),
        OutOfOrder {
            index: 0,
            expected: step
        }
    );
    // Of another version than the one written.
    assert_eq!(out_of_order(vec![written(NEW), trial(OLD)]).index, 1);
    // Isolated twice, or after its trial.
    assert_eq!(
        out_of_order(vec![written(NEW), isolated(NEW), isolated(NEW)]).expected,
        step
    );
    assert_eq!(
        out_of_order(vec![written(NEW), trial(NEW), isolated(NEW)]).index,
        2
    );
    // A second trial.
    assert_eq!(
        out_of_order(vec![written(NEW), trial(NEW), trial(NEW)]).index,
        2
    );
    // Blessed before its trial, or twice.
    assert_eq!(
        out_of_order(vec![written(NEW), blessed(NEW)]),
        OutOfOrder {
            index: 1,
            expected: trial_end
        }
    );
    assert_eq!(
        out_of_order(vec![written(NEW), trial(NEW), blessed(NEW), blessed(NEW)]).index,
        3
    );
    assert_eq!(
        out_of_order(vec![
            written(NEW),
            Event::FellBack {
                version: version(NEW),
                to: version(OLD)
            }
        ])
        .expected,
        trial_end
    );
    // Written while a version is on trial.
    assert_eq!(
        out_of_order(vec![written(NEW), trial(NEW), written(OLD)]),
        OutOfOrder {
            index: 2,
            expected: "the trial's end before a version is written"
        }
    );
    // A conversion before any blessing.
    let error = out_of_order(vec![
        written(NEW),
        Event::Converted(conversion(Outcome::Done)),
    ]);
    assert_eq!(
        error.to_string(),
        "entry 1 of the machine's ledger does not follow: expected a blessed version before \
         a conversion"
    );
}

/// Verifies: REQ-MIGRATIONS-71. Technique: state-transition. Oracle: specification.
#[test]
fn a_conversion_waits_for_the_trial_s_end_and_a_fall_back_goes_to_the_version_before() {
    let trial = |version: &str| Event::Trial {
        version: self::version(version),
    };
    let blessed = |version: &str| Event::Blessed {
        version: self::version(version),
    };
    let out_of_order = |entries: Vec<Event>| {
        let entries: Vec<Entry> = entries.into_iter().map(|event| at(1, event)).collect();
        path(&entries).expect_err("out of order")
    };
    // A conversion while a version is on trial: it runs after a blessing.
    let fell_back = |to: &str| Event::FellBack {
        version: version(NEW),
        to: self::version(to),
    };
    let blessed_old = [written(OLD), trial(OLD), blessed(OLD)];
    let mut converted_on_trial = blessed_old.to_vec();
    converted_on_trial.extend([
        written(NEW),
        trial(NEW),
        Event::Converted(conversion(Outcome::Done)),
    ]);
    assert_eq!(
        out_of_order(converted_on_trial),
        OutOfOrder {
            index: 5,
            expected: "the trial's end before a conversion"
        }
    );
    // A fall-back to another version than the one blessed before; to it,
    // the path follows.
    let mut elsewhere = blessed_old.to_vec();
    elsewhere.extend([written(NEW), trial(NEW), fell_back("20261201T0000Z")]);
    assert_eq!(
        out_of_order(elsewhere),
        OutOfOrder {
            index: 5,
            expected: "a fall-back to the version blessed before"
        }
    );
    let mut back = blessed_old.to_vec();
    back.extend([written(NEW), trial(NEW), fell_back(OLD)]);
    let entries: Vec<Entry> = back.into_iter().map(|event| at(1, event)).collect();
    assert_eq!(path(&entries).map(|hops| hops.len()), Ok(2));
}

/// Verifies: REQ-MIGRATIONS-71. Technique: partition. Oracle: specification.
#[test]
fn the_isolated_windows_a_machine_took_are_its_measured_range() {
    // Two blessed hops with their isolation: 900 s and 1500 s; one fallen
    // back and one not isolated are no window.
    let mut entries = a_hop();
    entries.extend([
        at(2000, written(OLD)),
        at(
            2100,
            Event::Isolated {
                version: version(OLD),
            },
        ),
        at(
            2200,
            Event::Trial {
                version: version(OLD),
            },
        ),
        at(
            3600,
            Event::Blessed {
                version: version(OLD),
            },
        ),
        at(4000, written("a")),
        at(
            4100,
            Event::Isolated {
                version: version("a"),
            },
        ),
        at(
            4200,
            Event::Trial {
                version: version("a"),
            },
        ),
        at(
            4300,
            Event::FellBack {
                version: version("a"),
                to: version(OLD),
            },
        ),
        at(5000, written("b")),
        at(
            5100,
            Event::Trial {
                version: version("b"),
            },
        ),
        at(
            5200,
            Event::Blessed {
                version: version("b"),
            },
        ),
    ]);
    let hops = path(&entries).expect("a path");
    assert_eq!(isolated_windows(&hops), [900, 1500]);
    assert_eq!(isolated_windows(&hops[2..]), Vec::<u64>::new());
}

/// A signer for a test's ledger.
fn signer() -> Composite {
    Composite::new("machine-gw", &Key::new(Box::new([7; 32]))).expect("a key")
}

/// Verifies: REQ-MIGRATIONS-71. Technique: state-transition. Oracle: specification.
#[test]
fn a_ledger_appended_to_and_opened_again_reads_what_was_written() {
    let directory = tempfile::tempdir().expect("a directory");
    let store = || Directory::open(directory.path()).expect("a store");
    let mut ledger = Ledger::open(store(), signer(), "gw").expect("a ledger");
    assert_eq!(format!("{ledger:?}"), "Ledger { size: 0, .. }");
    for (index, entry) in a_hop().iter().enumerate() {
        let place = ledger.record(entry).expect("appended");
        assert_eq!(place, u64::try_from(index).expect("a place"));
    }
    assert_eq!(ledger.entries().expect("entries"), a_hop());
    drop(ledger);
    // A restart: the ledger opened again reads every entry, and goes on.
    let mut again = Ledger::open(store(), signer(), "gw").expect("opened again");
    assert_eq!(again.entries().expect("entries"), a_hop());
    let converted = at(1200, Event::Converted(conversion(Outcome::Done)));
    assert_eq!(again.record(&converted).expect("appended"), 4);
    let entries = again.entries().expect("entries");
    assert_eq!(entries.len(), 5);
    assert_eq!(path(&entries).expect("a path")[0].conversions.len(), 1);
    assert_eq!(origin("gw"), "atomos-machine-ledger/gw");
    // A reader beside the writer -- the plane, the planner -- reads the
    // same, held to the machine's key.
    let reader = atomos_ledger::log::Reader::open(
        Directory::read_only(directory.path()).expect("a store to read"),
        &origin("gw"),
        &[atomos_ledger::key::Verifier::of(&signer()).expect("a verifier")],
    )
    .expect("a reader");
    assert_eq!(super::entries(&reader).expect("entries"), entries);
    drop(again);
    // Another machine's key does not open it.
    let other = Composite::new("machine-gw", &Key::new(Box::new([8; 32]))).expect("a key");
    let refused = Ledger::open(store(), other, "gw").expect_err("another key");
    assert!(matches!(refused, Error::Log(_)), "{refused:?}");
    assert_eq!(refused.to_string(), "the machine's ledger failed");
}

/// Verifies: REQ-MIGRATIONS-71. Technique: partition. Oracle: specification.
#[test]
fn an_entry_that_does_not_read_is_named_by_its_place() {
    let directory = tempfile::tempdir().expect("a directory");
    let store = || Directory::open(directory.path()).expect("a store");
    // Whatever else wrote into the log under its key.
    let mut log = Log::open(store(), signer(), &origin("gw")).expect("a log");
    log.append(&[a_hop()[0].text().as_bytes(), b"1 rebooted"], None)
        .expect("appended");
    let error = super::entries(log.reader()).expect_err("entry 1 does not read");
    drop(log);
    assert!(
        matches!(
            error,
            Error::Entry {
                index: 1,
                cause: Malformed { field: 2, .. }
            }
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        atomos_error::said(&error),
        "entry 1 of the machine's ledger does not read: field 2 of the machine's ledger \
         entry is not what happened"
    );
    // Its writer does not open on it.
    let refused = Ledger::open(store(), signer(), "gw").expect_err("entry 1 does not read");
    assert!(
        matches!(refused, Error::Entry { index: 1, .. }),
        "{refused:?}"
    );
}

/// Verifies: REQ-MIGRATIONS-71. Technique: state-transition. Oracle: specification.
#[test]
fn an_entry_its_path_does_not_take_is_never_written_and_the_ledger_reads_on() {
    // The review's case: a second trial of one version, after a retry the
    // boot counted, would make the path refuse the log for good.
    let directory = tempfile::tempdir().expect("a directory");
    let store = || Directory::open(directory.path()).expect("a store");
    let mut ledger = Ledger::open(store(), signer(), "gw").expect("a ledger");
    let trial = at(
        300,
        Event::Trial {
            version: version(NEW),
        },
    );
    for entry in &a_hop()[..3] {
        ledger.record(entry).expect("appended");
    }
    let refused = ledger.record(&trial).expect_err("a second trial");
    assert!(
        matches!(
            refused,
            Error::OutOfOrder(OutOfOrder {
                index: 3,
                expected: "its version written, and that step not taken yet"
            })
        ),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the machine's ledger refuses the entry: entry 3 of the machine's ledger does not \
         follow: expected its version written, and that step not taken yet"
    );
    // Nothing was written: the ledger reads as before, and goes on.
    assert_eq!(ledger.entries().expect("entries"), a_hop()[..3]);
    assert_eq!(format!("{ledger:?}"), "Ledger { size: 3, .. }");
    assert_eq!(ledger.record(&a_hop()[3]).expect("appended"), 3);
    drop(ledger);
    let again = Ledger::open(store(), signer(), "gw").expect("opened again");
    assert_eq!(again.entries().expect("entries"), a_hop());
    // A log another writer left out of order: this writer does not open
    // on it.
    let other = tempfile::tempdir().expect("a directory");
    let mut log = Log::open(
        Directory::open(other.path()).expect("a store"),
        signer(),
        &origin("gw"),
    )
    .expect("a log");
    log.append(&[trial.text().as_bytes()], None)
        .expect("appended");
    drop(log);
    let refused = Ledger::open(
        Directory::open(other.path()).expect("a store"),
        signer(),
        "gw",
    )
    .expect_err("out of order");
    assert!(matches!(refused, Error::OutOfOrder(_)), "{refused:?}");
}

/// Verifies: REQ-MIGRATIONS-71. Technique: boundary. Oracle: specification.
#[test]
fn a_field_is_made_only_in_its_form() {
    // A version or a snapshot: one to 255 of its letters.
    assert_eq!(
        Version::new(""),
        Err(Misnamed {
            expected: "letters, digits and -._:@/+, one to 255"
        })
    );
    assert!(Version::new("a b").is_err());
    assert!(Version::new(&"v".repeat(256)).is_err());
    assert_eq!(version(&"v".repeat(255)).as_str().len(), 255);
    assert!(Snapshot::new("pool data").is_err());
    assert_eq!(
        Snapshot::new("pool/data@x")
            .expect("a snapshot")
            .to_string(),
        "pool/data@x"
    );
    // A name: kebab case.
    assert_eq!(
        Name::new("Major").expect_err("not kebab case").to_string(),
        "not a name in kebab case"
    );
    assert_eq!(Name::new("major-1").expect("a name").to_string(), "major-1");
    // A generation: one to three numbers.
    assert!(Generation::new(&[]).is_err());
    assert!(Generation::new(&[1, 2, 3, 4]).is_err());
    let three = Generation::new(&[17, 1, 2]).expect("a generation");
    assert_eq!(three.to_string(), "17.1.2");
    assert_eq!(three.numbers(), [17, 1, 2]);
    assert_eq!(Generation::read("17.1.2"), Ok(three));
    assert!(Generation::read("17.01").is_err());
    assert!(Generation::read("").is_err());
    assert!(Generation::read("1.2.3.4").is_err());
}

/// Any entry the ledger writes.
fn entries() -> impl Strategy<Value = Entry> {
    let version = "[A-Za-z0-9._:@/+-]{1,40}";
    let event = prop_oneof![
        (version, any::<[u8; 32]>()).prop_map(|(text, manifest)| Event::Written {
            version: self::version(&text),
            manifest
        }),
        version.prop_map(|text| Event::Isolated {
            version: self::version(&text)
        }),
        version.prop_map(|text| Event::Trial {
            version: self::version(&text)
        }),
        version.prop_map(|text| Event::Blessed {
            version: self::version(&text)
        }),
        (version, version).prop_map(|(text, to)| Event::FellBack {
            version: self::version(&text),
            to: self::version(&to)
        }),
        (
            "[a-z]([a-z0-9]|-[a-z0-9]){0,20}",
            proptest::collection::vec(0..100_000u32, 1..=3),
            proptest::collection::vec(0..100_000u32, 1..=3),
            "[a-z]([a-z0-9]|-[a-z0-9]){0,20}",
            version,
            any::<bool>(),
        )
            .prop_map(|(component, from, to, migration, snapshot, done)| {
                Event::Converted(Conversion {
                    component: Name::new(&component).expect("a name"),
                    from: Generation::new(&from).expect("a generation"),
                    to: Generation::new(&to).expect("a generation"),
                    migration: Name::new(&migration).expect("a name"),
                    snapshot: Snapshot::new(&snapshot).expect("a snapshot"),
                    outcome: if done { Outcome::Done } else { Outcome::Failed },
                })
            }),
    ];
    (any::<u64>(), event).prop_map(|(at, event)| Entry { at, event })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-MIGRATIONS-71. Technique: property. Oracle: specification.
    #[test]
    fn any_bytes_read_as_an_entry_or_are_refused(bytes: Vec<u8>) {
        // §7: a reader of what a store hands it panics on nothing, and what
        // it reads is written as those very bytes.
        if let Ok(entry) = read(&bytes) {
            let text = entry.text();
            prop_assert_eq!(text.as_bytes(), bytes.as_slice());
        }
    }

    /// Verifies: REQ-MIGRATIONS-71. Technique: property. Oracle: specification.
    #[test]
    fn what_reads_is_what_was_written(entry in entries()) {
        prop_assert_eq!(read(entry.text().as_bytes()), Ok(entry));
    }
}

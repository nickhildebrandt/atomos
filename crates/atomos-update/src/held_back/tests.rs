// SPDX-License-Identifier: Apache-2.0

//! The tests of [`super::held_back`]: the decision table of the pin, the
//! floor and the release's days, the transitions of a version out of tries
//! and of the refused list, the older version chosen at the menu beside
//! M9.84's unstarted one, each state's catalogue entry, and facts that do
//! not read -- in a file of their own, as the module's code is long enough
//! alone (C-TESTCODE-2).

use std::path::{Path, PathBuf};

use atomos_vault::administrator::Day;

use super::{Facts, HeldBack, Unread, held_back};
use crate::esp::{Esp, Pin, Pinner};
use crate::floor::Clock;
use crate::machine::{self, Machine};

/// The version that runs on every machine of these tests.
const RUNNING: &str = "20261201t0800z";

/// The day [`RUNNING`] was built on.
fn built() -> Day {
    crate::floor::day_of(RUNNING).expect("a day")
}

/// A machine's root under `root`: [`RUNNING`] its verified root's version,
/// its system entry on the ESP under its own name, marked good, and the
/// firmware's variables there.
fn machine_at(root: &Path) -> Machine {
    write(
        root,
        crate::release::FILE,
        format!("IMAGE_VERSION={RUNNING}\n").as_bytes(),
    );
    write(
        root,
        &format!("{}/loader/entries/atomos_{RUNNING}.conf", machine::ESP),
        b"title atomos\n",
    );
    std::fs::create_dir_all(efivars(root)).expect("made");
    Machine::under(root)
}

/// Where the firmware's variables of the machine under `root` are.
fn efivars(root: &Path) -> PathBuf {
    atomos_uefi_variables::Variables::under(root)
        .place()
        .to_path_buf()
}

/// `bytes` written at `relative` under `root`, its directories made.
fn write(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
    std::fs::write(path, bytes).expect("written");
}

/// `text` as efivarfs gives a variable of systemd-boot's holding it.
fn variable(text: &str) -> Vec<u8> {
    let mut out = vec![7, 0, 0, 0];
    for unit in text.encode_utf16().chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// The minimum of the day `day`, and the record of the last version marked
/// good `proven` beside it, as the unit that reads the TPM leaves them.
fn floored(root: &Path, day: Day, proven: Option<Day>) {
    let directory = atomos_version_floor::DIRECTORY.trim_start_matches('/');
    let count = atomos_version_floor::count(day.number());
    write(
        root,
        &format!("{directory}/{}", atomos_version_floor::COUNT),
        &count.to_be_bytes(),
    );
    match proven {
        Some(day) => write(
            root,
            &format!("{directory}/{}", atomos_version_floor::proven::VALUE),
            &atomos_version_floor::count(day.number()).to_be_bytes(),
        ),
        None => write(
            root,
            &format!("{directory}/{}", atomos_version_floor::proven::ABSENT),
            b"",
        ),
    }
}

/// Where a pin is said, in the decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Nowhere,
    In(Pinner),
}

/// What a pin names, in the decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    /// atomos's own pattern, every version's system entry and no Setup
    /// entry: no pin.
    EveryVersion,
    /// One version's system entry, the one before the version that runs.
    OneVersion,
}

/// The pin said where `said` says, naming what `named` says, under `root`.
fn pinned(root: &Path, said: Said, named: Named) {
    let entry = match named {
        Named::EveryVersion => atomos_image::entries::DEFAULT,
        Named::OneVersion => "atomos_20261101t0800z.conf",
    };
    let variables = efivars(root);
    match said {
        Said::Nowhere => {}
        Said::In(Pinner::OneShot) => std::fs::write(
            variables.join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_ONE_SHOT.file_name()),
            variable(entry),
        )
        .expect("written"),
        Said::In(Pinner::Default) => std::fs::write(
            variables.join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_DEFAULT.file_name()),
            variable(entry),
        )
        .expect("written"),
        Said::In(Pinner::LoaderConf) => write(
            root,
            &format!("{}/loader/loader.conf", machine::ESP),
            format!("timeout 3\ndefault {entry}\n").as_bytes(),
        ),
    }
}

#[test]
fn a_pin_the_floor_and_the_release_s_days_are_said_as_decision_0067_and_q_383_have_them() {
    // The decision table: where the pin is said, what it names, the
    // version that runs at its floor or below it, and within its
    // release's thirty days or past them. Oracle: decision 0067's pin
    // paragraph (a pin is whatever names anything but every version, read
    // from either variable or loader.conf), decision 0078 (a version below
    // the minimum is said) and Q-383 (the device reports an expired
    // release), each state with its cause.
    for said in [
        Said::Nowhere,
        Said::In(Pinner::OneShot),
        Said::In(Pinner::Default),
        Said::In(Pinner::LoaderConf),
    ] {
        for named in [Named::EveryVersion, Named::OneVersion] {
            for below in [false, true] {
                for past in [false, true] {
                    let temporary = tempfile::tempdir().expect("a directory");
                    let root = temporary.path();
                    let machine = machine_at(root);
                    pinned(root, said, named);
                    let minimum = if below {
                        built().days_later(5)
                    } else {
                        built()
                    };
                    floored(root, minimum, below.then_some(minimum));
                    let today = built().days_later(if past { 31 } else { 10 });
                    let facts = Facts::read(&machine, Clock::Synchronised(today)).expect("read");
                    let case = format!("{said:?} {named:?} below {below} past {past}");
                    let mut expected = Vec::new();
                    if let (Said::In(by), Named::OneVersion) = (said, named) {
                        expected.push(HeldBack::Pinned {
                            pin: Pin {
                                by,
                                entry: "atomos_20261101t0800z.conf".to_owned(),
                            },
                            running: RUNNING.to_owned(),
                        });
                    }
                    if below {
                        expected.push(HeldBack::BelowFloor(crate::floor::Error::BelowProven {
                            version: RUNNING.to_owned(),
                            proven: minimum,
                        }));
                    }
                    if past {
                        expected.push(HeldBack::Expired {
                            running: RUNNING.to_owned(),
                            expired: built().days_later(crate::manifest::VALID_DAYS),
                            today,
                        });
                    }
                    assert_eq!(held_back(&facts), expected, "{case}");
                }
            }
        }
    }
}

#[test]
fn below_the_minimum_alone_and_with_no_clock_set_the_floor_is_said_and_no_release_expires() {
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let minimum = built().days_later(5);
    // No record of the last version marked good: the minimum in force alone.
    floored(root, minimum, None);
    let today = built().days_later(40);
    let held = held_back(&Facts::read(&machine, Clock::Synchronised(today)).expect("read"));
    assert_eq!(
        held,
        [
            HeldBack::BelowFloor(crate::floor::Error::Below {
                version: RUNNING.to_owned(),
                floor: minimum,
            }),
            HeldBack::Expired {
                running: RUNNING.to_owned(),
                expired: built().days_later(30),
                today,
            }
        ]
    );
    assert_eq!(held[0].priority(), atomos_journal::Priority::Error);
    // No clock its keeper set: the floor held closed, as its check holds
    // it, and no release judged expired by a clock anybody may set back.
    let held = held_back(&Facts::read(&machine, Clock::Unsynchronised).expect("read"));
    assert_eq!(
        held,
        [HeldBack::BelowFloor(crate::floor::Error::Unsynchronised {
            version: RUNNING.to_owned(),
            floor: minimum,
        })]
    );
    // The last day of its days is still within them.
    let held = held_back(
        &Facts::read(&machine, Clock::Synchronised(built().days_later(30))).expect("read"),
    );
    assert!(
        !held
            .iter()
            .any(|held| matches!(held, HeldBack::Expired { .. })),
        "{held:?}"
    );
}

#[test]
fn a_floor_its_unit_left_unread_judges_nothing_and_a_minimum_ahead_holds_by_the_record() {
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let today = built().days_later(3);
    // Nothing left: the minimum's own unit says why, nothing here.
    assert_eq!(
        held_back(&Facts::read(&machine, Clock::Synchronised(today)).expect("read")),
        []
    );
    // A minimum ahead of the clock is not enforced, and a version of the
    // last thirty days by its moment passes where no record holds.
    floored(root, today.days_later(400), None);
    assert_eq!(
        held_back(&Facts::read(&machine, Clock::Synchronised(today)).expect("read")),
        []
    );
    // One older than thirty days by its moment is held closed.
    let late = built().days_later(45);
    floored(root, late.days_later(400), None);
    let held = held_back(&Facts::read(&machine, Clock::Synchronised(late)).expect("read"));
    assert!(
        matches!(
            held.as_slice(),
            [
                HeldBack::BelowFloor(crate::floor::Error::Unrecorded { .. }),
                HeldBack::Expired { .. }
            ]
        ),
        "{held:?}"
    );
    // A version of no day -- a thirteenth month -- is no floor's to
    // judge: the floor's check says so, and no release of it expires.
    write(
        root,
        crate::release::FILE,
        b"IMAGE_VERSION=20261399t0800z\n",
    );
    let held = held_back(&Facts::read(&machine, Clock::Synchronised(late)).expect("read"));
    assert_eq!(held, []);
}

#[test]
fn a_version_that_did_not_start_and_a_refused_line_are_said_while_they_are_there() {
    // Oracle: item 2's texts -- each its cause and its one next step.
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let today = Clock::Synchronised(built().days_later(1));
    let esp = Esp::at(&root.join(machine::ESP));
    // A version whose three tries ran out.
    let spent = root.join(format!(
        "{}/loader/entries/atomos_20261210t0800z+0-3.conf",
        machine::ESP
    ));
    std::fs::write(&spent, b"title atomos\n").expect("written");
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(
        held,
        [HeldBack::OutOfTries {
            version: "20261210t0800z".to_owned()
        }]
    );
    assert_eq!(
        held[0].to_string(),
        "20261210t0800z did not start here three times, and is never written again: the \
         machine stays on the version before it until a newer one is published -- the journal \
         of its starts says why it did not start"
    );
    // Gone from the ESP, as the next write takes it away: said no more.
    std::fs::remove_file(&spent).expect("taken away");
    assert_eq!(held_back(&Facts::read(&machine, today).expect("read")), []);
    // A version the writer noted, as a write whose bytes were not the
    // manifest's notes it.
    esp.refuse("20261211t0800z").expect("noted");
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(
        held,
        [HeldBack::Refused {
            version: "20261211t0800z".to_owned()
        }]
    );
    assert_eq!(
        held[0].to_string(),
        "the ESP's list of versions not taken again (EFI/ATOMOS/update-refused) names \
         20261211t0800z, which is never written: a write of it whose bytes were not what it \
         was signed as left the line, or whoever held the disk wrote it -- where no such write \
         is in this machine's journal, take the line out"
    );
    // A line planted by whoever held the disk, naming a version to come
    // and with a control character in it: said, the character escaped.
    write(
        root,
        &format!("{}/{}", machine::ESP, crate::esp::REFUSED),
        b"20261211t0800z\n20270101t0000z\x1b[2J\n",
    );
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(held.len(), 2, "{held:?}");
    assert!(
        held[1]
            .to_string()
            .contains("names 20270101t0000z\\u{1b}[2J, which is never written"),
        "{}",
        held[1]
    );
    assert!(
        held.iter()
            .all(|held| held.priority() == atomos_journal::Priority::Warning)
    );
}

#[test]
fn an_older_version_than_one_marked_good_is_said_and_one_written_and_never_started_is_not() {
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let today = Clock::Synchronised(built().days_later(1));
    let listed = root.join(format!("{}/loader/entries", machine::ESP));
    // The version that runs the newest marked good, an older one marked
    // good beside it: nothing.
    std::fs::write(listed.join("atomos_20261101t0800z.conf"), b"title atomos\n").expect("written");
    assert_eq!(held_back(&Facts::read(&machine, today).expect("read")), []);
    // A newer version written and never started -- all its tries left --
    // the version that runs counting none (M9.84, `Newest::Unstarted`):
    // nothing either; the writer starts the machine into it.
    let unstarted = listed.join("atomos_20261215t0800z+3-0.conf");
    std::fs::write(&unstarted, b"title atomos\n").expect("written");
    assert_eq!(held_back(&Facts::read(&machine, today).expect("read")), []);
    // Marked good, and an older one started at the menu: the newest
    // version marked good is named, and what the machine does next.
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&unstarted),
        atomos_syscall_process::replacement::Name::path(&listed.join("atomos_20261215t0800z.conf")),
        atomos_syscall_process::replacement::Existing::Refused,
    )
    .expect("marked");
    std::fs::write(listed.join("atomos_20261210t0800z.conf"), b"title atomos\n").expect("written");
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(
        held,
        [HeldBack::ChosenOlder {
            running: RUNNING.to_owned(),
            good: "20261215t0800z".to_owned(),
        }]
    );
    assert_eq!(
        held[0].to_string(),
        "20261201t0800z runs, chosen at the boot loader's menu, and 20261215t0800z, newer and \
         marked good, is on the ESP: no version is written over it while 20261201t0800z runs, \
         and the machine starts 20261215t0800z at its next start, whatever its cause -- a \
         restart when nobody's work is in the way"
    );
    // Pinned to the version that runs: its next start is the pin's entry's,
    // so the pin alone is said -- the newest version marked good would not
    // start next, as the state's text says it does.
    let conf = root.join(format!("{}/loader/loader.conf", machine::ESP));
    std::fs::create_dir_all(conf.parent().expect("a directory")).expect("made");
    std::fs::write(&conf, "default atomos_20261201t0800z.conf\n").expect("written");
    assert_eq!(
        held_back(&Facts::read(&machine, today).expect("read")),
        [HeldBack::Pinned {
            pin: Pin {
                by: Pinner::LoaderConf,
                entry: "atomos_20261201t0800z.conf".to_owned(),
            },
            running: RUNNING.to_owned(),
        }]
    );
}

#[test]
fn a_refused_list_longer_than_the_writer_keeps_is_read_no_further_and_said_once() {
    // Oracle: the review of 2026-12-30 (finding 4): at most the lines the
    // writer keeps, each said, and a longer list once -- by lines, and by
    // bytes for one long line.
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let today = Clock::Synchronised(built().days_later(1));
    let list = format!("{}/{}", machine::ESP, crate::esp::REFUSED);
    let lines = (0..10_000)
        .map(|line| format!("20270101t{line:04}z\n"))
        .collect::<Vec<_>>()
        .concat();
    write(root, &list, lines.as_bytes());
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(held.len(), crate::esp::REFUSED_KEPT + 1, "{held:?}");
    assert_eq!(
        held[0],
        HeldBack::Refused {
            version: "20270101t0000z".to_owned()
        }
    );
    assert_eq!(held.last(), Some(&HeldBack::RefusedOverlong));
    // The writer's own list, sixteen lines: no more than they.
    let kept = (0..crate::esp::REFUSED_KEPT)
        .map(|line| format!("20270101t{line:04}z\n"))
        .collect::<Vec<_>>()
        .concat();
    write(root, &list, kept.as_bytes());
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(held.len(), crate::esp::REFUSED_KEPT, "{held:?}");
    assert!(!held.contains(&HeldBack::RefusedOverlong));
    // One line past the bytes so many versions take.
    let long = "x".repeat(usize::try_from(crate::esp::REFUSED_READ).expect("small") + 1);
    write(root, &list, long.as_bytes());
    let held = held_back(&Facts::read(&machine, today).expect("read"));
    assert_eq!(held.last(), Some(&HeldBack::RefusedOverlong), "{held:?}");
}

#[test]
fn an_entry_started_under_another_version_s_name_is_said_and_no_older_choice_beside_it() {
    // Oracle: the coordinator's ruling of 2026-12-30 20:45 on the review's
    // finding 5 (b): a state of its own where the entry the boot loader
    // started names another version than the one that runs; the older
    // version chosen at the menu, read from the ESP, is not said beside it,
    // as the next start is that entry's again.
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = machine_at(root);
    let today = Clock::Synchronised(built().days_later(1));
    let selected =
        efivars(root).join(atomos_uefi_identifiers::Variable::LOADER_ENTRY_SELECTED.file_name());
    // Started under its own name: nothing.
    std::fs::write(&selected, variable(&format!("atomos_{RUNNING}.conf"))).expect("written");
    assert_eq!(held_back(&Facts::read(&machine, today).expect("read")), []);
    // An entry of the version that runs under a later version's name, which the
    // boot loader starts first: said, and the name read as marked good
    // says no choice at the menu.
    write(
        root,
        &format!("{}/loader/entries/atomos_20991231t0000z.conf", machine::ESP),
        b"title atomos\n",
    );
    std::fs::write(&selected, variable("atomos_20991231t0000z.conf")).expect("written");
    assert_eq!(
        held_back(&Facts::read(&machine, today).expect("read")),
        [HeldBack::Misnamed {
            selected: super::Selected {
                entry: "atomos_20991231t0000z.conf".to_owned(),
                version: Some("20991231t0000z".to_owned()),
            },
            running: RUNNING.to_owned(),
        }]
    );
    // A name that begins as a version's and is none exactly.
    std::fs::write(&selected, variable("atomos_20991231t0000z+x.conf")).expect("written");
    assert!(matches!(
        held_back(&Facts::read(&machine, today).expect("read")).as_slice(),
        [HeldBack::Misnamed {
            selected: super::Selected { version: None, .. },
            ..
        }]
    ));
    // Another system's entry: no version's, nothing of this.
    std::fs::write(&selected, variable("auto-windows")).expect("written");
    assert!(matches!(
        held_back(&Facts::read(&machine, today).expect("read")).as_slice(),
        [HeldBack::ChosenOlder { .. }]
    ));
}

#[test]
fn each_state_is_said_with_its_one_entry_of_the_catalogue_and_its_cause() {
    use atomos_journal::message::update;
    let pin = Pin {
        by: Pinner::Default,
        entry: "atomos_20261101t0800z.conf".to_owned(),
    };
    let states = [
        (
            HeldBack::Pinned {
                pin,
                running: RUNNING.to_owned(),
            },
            &update::HELD_BACK_PINNED,
            "the firmware's variable LoaderEntryDefault tells the boot loader to start \
             atomos_20261101t0800z.conf, not the newest version: no version is written while it \
             does, as one written would not be started, or not kept, and the machine stays on \
             20261201t0800z -- where it was not set on purpose, `bootctl set-default ''` lifts \
             it",
        ),
        (
            HeldBack::Expired {
                running: RUNNING.to_owned(),
                expired: built().days_later(30),
                today: built().days_later(31),
            },
            &update::HELD_BACK_EXPIRED,
            "20261201t0800z runs, and the newest of the inputs it was built from -- its \
             version's moment -- is more than 30 days, as many as a release is signed for, \
             before today, 2027-01-01, the last of them 2026-12-31: no newer inputs were \
             locked for this machine, or no version built from them runs here -- lock newer \
             inputs (`atomos lock update`) and publish the version built from them",
        ),
        (
            HeldBack::BelowFloor(crate::floor::Error::Below {
                version: RUNNING.to_owned(),
                floor: built().days_later(5),
            }),
            &update::HELD_BACK_BELOW_FLOOR,
            "20261201t0800z runs, and this machine's TPM holds a minimum version of 2026-12-06: \
             a version marked good here is never gone back from -- one started on trial falls \
             back, and one started by hand from the boot menu, or by an ESP changed, is said so \
             here -- the next version written and marked good lifts it, and so does a start of \
             the newest version marked good",
        ),
        (
            HeldBack::OutOfTries {
                version: RUNNING.to_owned(),
            },
            &update::HELD_BACK_OUT_OF_TRIES,
            "",
        ),
        (
            HeldBack::Refused {
                version: RUNNING.to_owned(),
            },
            &update::HELD_BACK_REFUSED,
            "",
        ),
        (
            HeldBack::ChosenOlder {
                running: RUNNING.to_owned(),
                good: RUNNING.to_owned(),
            },
            &update::HELD_BACK_CHOSEN_OLDER,
            "",
        ),
        (
            HeldBack::RefusedOverlong,
            &update::HELD_BACK_REFUSED,
            "the ESP's list of versions not taken again (EFI/ATOMOS/update-refused) holds more \
             than the 16 lines the writer keeps: the writer did not write it, whoever held the \
             disk did -- the versions of its first 16 lines, each said, are never written, and \
             the rest is not read; take the list away",
        ),
        (
            HeldBack::Misnamed {
                selected: super::Selected {
                    entry: "atomos_20991231t0000z.conf".to_owned(),
                    version: Some("20991231t0000z".to_owned()),
                },
                running: RUNNING.to_owned(),
            },
            &update::HELD_BACK_MISNAMED,
            "the boot loader started atomos_20991231t0000z.conf, the name of 20991231t0000z, and \
             the version that runs is 20261201t0800z: an entry is on the ESP under a name the \
             writer never gives it, which the boot loader starts before any version written -- \
             so none is written while it stands; whoever held the disk put it there -- take the \
             file of that name off the ESP",
        ),
    ];
    for (state, message, said) in states {
        assert!(std::ptr::eq(state.message(), message), "{state:?}");
        if !said.is_empty() {
            assert_eq!(state.to_string(), said);
        }
        // Every state fails the claim but an expired release, which is
        // said alone (the coordinator, 2026-12-30 20:45).
        assert_eq!(
            state.fails_the_claim(),
            !matches!(state, HeldBack::Expired { .. }),
            "{state:?}"
        );
    }
}

#[test]
fn each_state_s_entry_is_one_of_the_catalogue() {
    use atomos_journal::message::update;
    // Each with its own entry: one a state.
    for each in [
        &update::HELD_BACK_PINNED,
        &update::HELD_BACK_OUT_OF_TRIES,
        &update::HELD_BACK_REFUSED,
        &update::HELD_BACK_BELOW_FLOOR,
        &update::HELD_BACK_EXPIRED,
        &update::HELD_BACK_CHOSEN_OLDER,
        &update::HELD_BACK_MISNAMED,
    ] {
        assert!(
            update::MESSAGES
                .iter()
                .any(|listed| std::ptr::eq(*listed, each))
        );
    }
}

#[test]
fn a_machine_whose_version_or_esp_does_not_read_is_unread() {
    let temporary = tempfile::tempdir().expect("a directory");
    let root = temporary.path();
    let machine = Machine::under(root);
    let unread = Facts::read(&machine, Clock::Unsynchronised).expect_err("no version");
    assert!(matches!(unread, Unread::Machine(_)), "{unread:?}");
    let machine = machine_at(root);
    // A list of refused versions that is a directory does not read.
    std::fs::create_dir_all(root.join(machine::ESP).join(crate::esp::REFUSED)).expect("made");
    let unread = Facts::read(&machine, Clock::Unsynchronised).expect_err("no list");
    assert!(matches!(unread, Unread::Esp(_)), "{unread:?}");
    let said = atomos_error::said(&unread);
    assert!(said.contains("update-refused"), "{said}");
}

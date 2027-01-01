// SPDX-License-Identifier: Apache-2.0

//! A full file system under the person's preferences (the coordinator's
//! condition (a) of 2026-12-26): the old file stays, the change stays in
//! force and is said, and the next write once there is room puts it on the
//! disk.
//!
//! **Why this binary has no libtest harness.** The file system is a small
//! tmpfs of the test's own, mounted in a user and a mount namespace the
//! process enters first thing in its `main`: the kernel refuses a user
//! namespace to a process with more than one thread, and libtest starts its
//! threads before any test runs. Nothing of the machine's is filled.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;

use atomos_gettext::Message;
use atomos_journal::{Recorded, Sending};
use atomos_preferences::{Change, Error, Places, Preferences};
use atomos_preferences_model::{
    Admission, Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Preference,
    Serves, Source, Travels, Way,
};
use atomos_syscall::mount::{MountFlags, mount};
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::{Failed, Threads, Trial};

/// A person's setting of `kind`, starting at `initial`.
const fn person(name: &'static str, kind: Kind, initial: Constant) -> Definition {
    Definition {
        name,
        kind,
        summary: Message::new("A fixture's setting"),
        decided_by: DecidedBy::Person(Person {
            initial,
            source: Evidence::gnome("50"),
            travels: Travels::Yes,
            serves: Serves::Way(Way::Work),
            admitted_by: Admission::Record("0410"),
            private: false,
            executes: false,
            command_only: None,
            offer: None,
        }),
        applies: Applies::Live,
    }
}

/// The fixture's settings.
static DEFINITIONS: [Definition; 2] = [
    person(
        "greeting",
        Kind::Text { length: 4096 },
        Constant::Text("hello"),
    ),
    person("dark", Kind::Boolean, Constant::Boolean(false)),
];

/// The greeting.
const GREETING: Preference<String> = Preference::new(&DEFINITIONS[0]);
/// The dark appearance.
const DARK: Preference<bool> = Preference::new(&DEFINITIONS[1]);

/// The process given a user and a mount namespace of its own, its user
/// and group mapped to themselves, and a tmpfs of 64 KiB mounted at
/// `at`.
fn entered(at: &Path) -> Result<(), String> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS).map_err(|errno| {
        format!(
            "a user and a mount namespace: {}",
            atomos_error::said(&errno)
        )
    })?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written)
            .map_err(|error| format!("{file}: {}", atomos_error::said(&error)))?;
    }
    mount(
        "atomos-preferences",
        at,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        "size=64k,mode=0700",
    )
    .map_err(|errno| {
        format!(
            "a tmpfs at {}: {}",
            at.display(),
            atomos_error::said(&errno)
        )
    })
}

/// A full file system leaves the old file and keeps the change in force;
/// the next write, with room, puts it on the disk.
///
/// Verifies: REQ-PREFERENCES-13. Technique: fault injection, a full tmpfs of the test's own. Oracle: specification.
fn a_full_file_system_leaves_the_old_file_and_keeps_the_change(at: &Path) -> Result<(), Failed> {
    let places = Places::at(at.join("config"), at.join("image"));
    let (sender, journal) = mpsc::channel::<Recorded>();
    let mut preferences = Preferences::open(
        "de.ts13.atomos.Fixture",
        &DEFINITIONS,
        &places,
        Box::new(Sending(sender)),
    )
    .map_err(|error| Failed::from(atomos_error::said(&error)))?
    .preferences;
    assert_eq!(
        preferences.set(GREETING, "first".into()).ok(),
        Some(Change::Written)
    );
    let filler_path = at.join("filler");
    let mut filler = std::fs::File::create(&filler_path)
        .map_err(|error| Failed::from(atomos_error::said(&error)))?;
    let block = [0_u8; 4096];
    while filler.write_all(&block).is_ok() {}
    drop(filler);
    let refused = preferences.set(GREETING, "x".repeat(4096));
    assert!(
        matches!(refused, Err(Error::Unwritten { .. })),
        "{refused:?}"
    );
    assert_eq!(
        preferences.get(GREETING.setting()).ok(),
        Some(("x".repeat(4096), Source::Person))
    );
    let said: Vec<&str> = journal
        .try_iter()
        .filter_map(|entry| entry.message.map(|message| message.id))
        .collect();
    assert_eq!(said, ["preferences-not-written"]);
    let reopened = Preferences::open(
        "de.ts13.atomos.Fixture",
        &DEFINITIONS,
        &places,
        Box::new(atomos_journal::Recording::default()),
    )
    .map_err(|error| Failed::from(atomos_error::said(&error)))?
    .preferences;
    assert_eq!(
        reopened.get(GREETING.setting()).ok(),
        Some(("first".into(), Source::Person))
    );
    std::fs::remove_file(&filler_path).map_err(|error| Failed::from(atomos_error::said(&error)))?;
    assert_eq!(preferences.set(DARK, true).ok(), Some(Change::Written));
    let written = Preferences::open(
        "de.ts13.atomos.Fixture",
        &DEFINITIONS,
        &places,
        Box::new(atomos_journal::Recording::default()),
    )
    .map_err(|error| Failed::from(atomos_error::said(&error)))?
    .preferences;
    assert_eq!(
        written.get(GREETING.setting()).ok(),
        Some(("x".repeat(4096), Source::Person))
    );
    assert_eq!(
        written.get(DARK.setting()).ok(),
        Some((true, Source::Person))
    );
    Ok(())
}

fn main() -> ExitCode {
    // The namespace is entered before the harness starts a thread; where it
    // cannot be, the one test fails saying why.
    let entered = tempfile::tempdir()
        .map_err(|error| format!("a test's directory: {}", atomos_error::said(&error)))
        .and_then(|directory| entered(directory.path()).map(|()| directory));
    atomos_test_harness::main(Threads::Main, move |_| {
        vec![Trial::test(
            "a_full_file_system_leaves_the_old_file_and_keeps_the_change",
            move || {
                let directory = entered.map_err(Failed::from)?;
                a_full_file_system_leaves_the_old_file_and_keeps_the_change(directory.path())
            },
        )]
    })
}

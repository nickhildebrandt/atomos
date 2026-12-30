// SPDX-License-Identifier: Apache-2.0

//! The documentation in the image is documentation somebody can read.
//!
//! The half that would go unnoticed is the reader: manual pages that are in the
//! image and cannot be opened cost what both halves cost and give what neither
//! does. So what is asserted here is that the reader is installed, that nothing
//! rebuilds an index nightly that nothing changes, and that the index built
//! inside the sandbox does not travel.

mod common;

use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};

use common::build;

/// A sandbox that leaves behind what `man-db` leaves behind: the reader, the
/// index its trigger builds, and the record of its debconf answer that has
/// every later install's trigger build it again.
#[derive(Default)]
struct Installing {
    asked: Mutex<Vec<String>>,
    /// `/var/lib/man-db` left a file, not the directory man-db makes: a
    /// tree no path below it is reached through.
    unreachable: bool,
}

impl Sandbox for Installing {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        let mut asked = Mutex::lock(&self.asked).expect("nothing else holds it");
        let installing = common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "man-db");
        asked.extend(common::sandboxes::handed(commands));

        let mut entries = image.entries().clone();
        if installing {
            for directory in [
                "etc",
                "var",
                "var/cache",
                "var/cache/man",
                "var/lib",
                "usr",
                "usr/bin",
            ] {
                entries
                    .entry(directory.to_owned())
                    .or_insert_with(|| Entry::directory(0o755));
            }
            entries.insert(
                "var/lib/man-db".to_owned(),
                if self.unreachable {
                    Entry::file("no directory", 0o644)
                } else {
                    Entry::directory(0o755)
                },
            );
            entries.insert("usr/bin/man".to_owned(), Entry::file("ELF", 0o755));
            entries.insert(
                "var/cache/man/index.db".to_owned(),
                Entry::file("an index of a tree that will not exist again", 0o644),
            );
            if !self.unreachable {
                entries.insert(
                    "var/lib/man-db/auto-update".to_owned(),
                    Entry::file("", 0o644),
                );
            }
        }
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

#[test]
fn every_machine_can_read_its_own_documentation() {
    // Not a field and not conditional (§11b): a machine where `man nft` does not
    // work is not one this project builds, and an option for it is an option
    // somebody turns off to save four megabytes.
    let sandbox = Installing::default();
    let image = build("", &sandbox);

    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|name| name == "man-db"),
        "the reader is installed by the module that wants the pages readable"
    );
    assert!(image.exists("/usr/bin/man"));
}

#[test]
fn nothing_rebuilds_an_index_that_nothing_changes() {
    // The pages in a read-only image are the same at every boot, so a nightly
    // run can only write a fresh copy of the same index into a RAM overlay:
    // dpkg does not unpack the timer, nor the service it starts.
    let image = build("", &Installing::default());
    let dpkg = String::from_utf8(
        image
            .read("/etc/dpkg/dpkg.cfg.d/99-atomos")
            .expect("the package facility's answer")
            .to_vec(),
    )
    .expect("text");
    for unit in ["man-db.timer", "man-db.service"] {
        assert!(
            dpkg.contains(&format!("\npath-exclude /usr/lib/systemd/system/{unit}\n")),
            "{unit} would be unpacked\n{dpkg}"
        );
    }
}

#[test]
fn the_index_built_in_the_sandbox_does_not_travel() {
    // It is a database of inode numbers and timestamps of a tree that will not
    // exist again -- the same shape as ldconfig's cache, which made every image
    // differ from the last one. The directory is man-db's own, so it stays
    // (§12a).
    let image = build("", &Installing::default());
    assert!(!image.exists("/var/cache/man/index.db"));
    assert!(image.exists("/var/cache/man"));
}

#[test]
fn the_switch_that_has_later_installs_build_the_index_is_taken_out() {
    // man-db's trigger rebuilds the index after every install that brings a
    // page while its record of the debconf answer `man-db/auto-update` is
    // there -- thirteen times in a desktop's build, each emptied again. The
    // reader is installed, the record is not, and man-db's own directory
    // stays (§12a).
    let image = build("", &Installing::default());
    assert!(image.exists("/usr/bin/man"));
    assert!(!image.exists("/var/lib/man-db/auto-update"));
    assert!(image.exists("/var/lib/man-db"));
}

#[test]
fn a_switch_the_tree_cannot_reach_is_refused_by_the_module_and_the_path() {
    // A tree the module's own path cannot be reached in is the module's
    // mistake to mend, said as what it was doing (the tree's refusal).
    let sandbox = Installing {
        unreachable: true,
        ..Installing::default()
    };
    let why = common::try_build_into(
        &mut common::image(),
        &common::projects::alone("").expect("the fixture parses"),
        &sandbox,
    )
    .expect_err("no path below a file is reached");
    assert!(
        why.contains("manuals: taking /var/lib/man-db/auto-update out"),
        "{why}"
    );
}

#[test]
fn the_step_says_what_it_is_for() {
    let config = common::projects::alone("").expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let summaries: Vec<&str> = plan::steps_of(&plan, atomos_modules::manuals::ID)
        .iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(summaries, ["Install manual page viewer (man-db)"]);
}

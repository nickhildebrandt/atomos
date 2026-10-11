// SPDX-License-Identifier: Apache-2.0

//! The documentation in the image is documentation somebody can read.
//!
//! The half that would go unnoticed is the reader: manual pages that are in the
//! image and cannot be opened cost what both halves cost and give what neither
//! does. So what is asserted here is that the reader is installed, that nothing
//! rebuilds an index nightly that nothing changes, and that the index built
//! inside the sandbox does not travel.

mod base;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_config::parse;
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Entry;
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::{Rootfs, Sources};

/// A sandbox that leaves behind what `man-db` leaves behind: the timer its
/// package enables, and the index its trigger builds.
#[derive(Default)]
struct Installing {
    asked: Mutex<Vec<String>>,
}

impl Sandbox for Installing {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        _: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        let installing = commands.iter().flatten().any(|word| word == "man-db");
        for command in commands {
            asked.extend(command.iter().cloned());
        }

        let mut entries = image.entries().clone();
        if installing {
            for directory in [
                "etc",
                "etc/systemd",
                "etc/systemd/system",
                "etc/systemd/system/timers.target.wants",
                "var",
                "var/cache",
                "var/cache/man",
                "usr",
                "usr/bin",
            ] {
                entries
                    .entry(directory.to_owned())
                    .or_insert_with(|| Entry::directory(0o755));
            }
            entries.insert("usr/bin/man".to_owned(), Entry::file("ELF", 0o755));
            entries.insert(
                "var/cache/man/index.db".to_owned(),
                Entry::file("an index of a tree that will not exist again", 0o644),
            );
            entries.insert(
                "etc/systemd/system/timers.target.wants/man-db.timer".to_owned(),
                Entry {
                    content: atomos_modulekit::rootfs::Content::Symlink(
                        "/usr/lib/systemd/system/man-db.timer".to_owned(),
                    ),
                    mode: 0o777,
                    owner: atomos_modulekit::rootfs::Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            );
        }
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

fn build(sandbox: &Installing) -> Rootfs {
    let config = parse("gw.yaml", "name: gw\n").expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

    let mut image = base::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    image
}

#[test]
fn every_machine_can_read_its_own_documentation() {
    // Not a field and not conditional (§11b): a machine where `man nft` does not
    // work is not one this project builds, and an option for it is an option
    // somebody turns off to save four megabytes.
    let sandbox = Installing::default();
    let image = build(&sandbox);

    assert!(
        sandbox
            .asked
            .lock()
            .expect("nothing else holds it")
            .iter()
            .any(|word| word == "man-db"),
        "the reader is installed by the module that wants the pages readable"
    );
    assert!(image.exists("/usr/bin/man"));
}

#[test]
fn nothing_rebuilds_an_index_that_nothing_changes() {
    // The pages in a read-only image are the same at every boot, so a nightly
    // run can only write a fresh copy of the same index into a RAM overlay.
    let image = build(&Installing::default());
    assert!(
        !image.exists("/etc/systemd/system/timers.target.wants/man-db.timer"),
        "the timer the package enabled is off"
    );
}

#[test]
fn the_index_built_in_the_sandbox_does_not_travel() {
    // It is a database of inode numbers and timestamps of a tree that will not
    // exist again -- the same shape as ldconfig's cache, which made every image
    // differ from the last one. The directory is man-db's own, so it stays
    // (§12a).
    let image = build(&Installing::default());
    assert!(!image.exists("/var/cache/man/index.db"));
    assert!(image.exists("/var/cache/man"));
}

#[test]
fn the_step_says_what_it_is_for() {
    let config = parse("gw.yaml", "name: gw\n").expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let summaries: Vec<&str> = plan::steps_of(&plan, "manuals")
        .iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(summaries, ["Install manual page viewer (man-db)"]);
}

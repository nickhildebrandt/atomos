// SPDX-License-Identifier: Apache-2.0

//! One build in every image a run builds (decision 0318): each image the
//! acceptance tests build themselves -- through `built_by` (an update's two
//! versions, a router's pair, every machine a test builds and boots), the
//! test of `atomos build --test`, the slot-reads measurement and the
//! examples' warm builds -- joined to every other such image of its run, in
//! whatever process, each thing it shares with them one build
//! ([`atomos_engine::carried`]). A package atomos built is held to one
//! build among the images of its project's key, and among every project's
//! to its origin alone (0318 records what that misses); everything else to
//! one build among the images of every project.
//!
//! **What is not joined:** the images `atomos test` builds of a
//! configuration itself -- the release tier's pairwise variants and the
//! project test's machines among them -- which it builds into its cache and
//! takes away when it passes, leaving no record to read (roadmap M15.130).
//!
//! A run that measures the machines' coverage builds its images from the
//! programs built for measuring (0318 point 5): its images are its own, and
//! join a concordance of its own, in the measurement's directory
//! ([`atomos_testkit::measured::measurement`]) -- in the same run of the CI
//! driver as the effect stage's images, which carry the release's programs.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atomos_concordance::{Carried, Concordance, RUN_DIRECTORY};

/// The images this process built, where neither a measurement nor a run of
/// the CI driver names a directory -- a test run by hand: the run is then
/// the process.
static BUILT_HERE: Mutex<Vec<Carried>> = Mutex::new(Vec::new());

/// The directory the images of this test's run are entered into, under
/// [`RUN_DIRECTORY`]: the measurement's in a measured run, the CI driver's
/// run's in any other run of it, and none outside one.
fn its_run() -> Option<PathBuf> {
    atomos_testkit::measured::measurement()
        .or_else(atomos_testkit::driver_run::directory)
        .map(|run| run.join(RUN_DIRECTORY))
}

/// That the image whose record is `record`, built in `at` and signed with the
/// db key in `keys`, carries one build of every thing it shares with the
/// other images of its run: entered into the run's directory before it reads
/// what the others entered, so that of two builds of one thing the later
/// fails, naming the image that carries the other. Each image named by its
/// configuration, its version and the directory it was built in -- under
/// its test's workspace, which names the test beside it -- never by its
/// thread, which a test that builds two machines at once starts unnamed.
pub(crate) fn joined_to_its_run(at: &Path, keys: &Path, record: &str) {
    let key = atomos_engine::carried::project_key(&super::building::db_certificate(keys));
    let mut image = atomos_engine::carried::read(record, &key)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let head = atomos_engine::recorded::Head::read(record)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let version = head
        .version()
        .unwrap_or_else(|| panic!("the record in {} names no version", at.display()));
    image.image = format!("{} {version}, built in {}", image.image, at.display());
    let joined = if let Some(directory) = its_run() {
        atomos_engine::carried::entered(&directory, &image)
            .map_err(|unjoined| atomos_error::said(&unjoined))
    } else {
        let mut built = BUILT_HERE.lock().expect("no build panics holding the list");
        built.push(image.clone());
        Concordance::joined(&image, &built).map_err(|diverged| atomos_error::said(&diverged))
    };
    if let Err(why) = joined {
        panic!(
            "{} is not one build with the other images of its run:\n{why}",
            image.image
        );
    }
}

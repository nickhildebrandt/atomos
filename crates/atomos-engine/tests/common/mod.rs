// SPDX-License-Identifier: Apache-2.0

//! What the engine's tests share: a directory of a test's own, the cache on
//! it, the configuration and the registry a plan is derived from, the moments
//! the fixtures were current at, the fixtures themselves, and a digest as an
//! index names one.
//!
//! The stand-in modules a plan is made of are in [`modules`]; Debian's
//! archive, as the fixtures hold it, in [`archive`].

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod archive;
pub(crate) mod modules;

use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_config::schema::Config;
use atomos_engine::store::Cache;
use atomos_modulekit::module::Module;
use atomos_modulekit::registry::Registry;

/// A directory of the test's own, under the target's directory for tests and
/// gone when the test is.
///
/// Its name says the test binary and what the test called it, and ends in
/// letters of chance, so that two runs of the suite at once never share one.
/// A name holds no separator: one directory whatever it says -- "/sys" in one
/// made two, and the outer one stayed behind.
pub(crate) fn directory(name: &str) -> tempfile::TempDir {
    let name: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect();
    tempfile::Builder::new()
        .prefix(&format!("atomos-{}-{name}-", env!("CARGO_CRATE_NAME")))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// A cache on a directory, for steps built on a stand-in base image.
pub(crate) fn cache(directory: &Path) -> Cache {
    Cache::at(directory)
        .expect("a usable cache")
        .on("sha256:the-stand-in-base")
}

/// A machine's configuration, from its text.
pub(crate) fn config(source: &str) -> Config {
    atomos_config::read("gw.yaml", source).expect("the fixture parses")
}

/// A registry of the modules given, in their order.
pub(crate) fn registry(modules: Vec<Box<dyn Module>>) -> Registry {
    let mut registry = Registry::new();
    for module in modules {
        registry.add(module).expect("registers");
    }
    registry
}

/// A moment, as the seconds since 1970 that OpenPGP and Debian count in.
pub(crate) fn moment(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A moment the fixtures were current at, 2026-10-08: a day after the newest
/// of them, Debian's release files among them.
pub(crate) fn then() -> SystemTime {
    moment(1_791_450_000)
}

/// Debian's archive keyring, as the archive publishes it: kept in the crate's
/// `data/`, since another crate's tests verify Debian's archive against it too
/// (§5d rule 7).
pub(crate) fn debian_keyring() -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("data/debian-archive-keyring.pgp"))
        .expect("Debian's keyring")
}

/// One of the fixtures of a topic, `tests/fixtures/<topic>/<name>`.
pub(crate) fn fixture(topic: &str, name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(topic)
            .join(name),
    )
    .expect("a fixture")
}

/// The SHA-256 of `bytes`, in hex, as an index or a release file names one.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    hex::encode(openssl::sha::sha256(bytes))
}

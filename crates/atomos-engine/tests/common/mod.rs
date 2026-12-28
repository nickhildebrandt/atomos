// SPDX-License-Identifier: Apache-2.0

//! What the engine's tests share: a directory of a test's own, the cache on
//! it, the configuration and the registry a plan is derived from, the moments
//! the fixtures were current at, the fixtures themselves, and a digest as an
//! index names one.
//!
//! The stand-in modules a plan is made of are in [`modules`]; Debian's
//! archive, as the fixtures hold it, in [`archive`]; a whole build that
//! reaches no network, in [`offline`]; a bootable image and its UKI, in
//! [`bootable`]; a release's tar written by hand, in [`tar`]; an OpenPGP
//! signer of the tests' own, in [`signer`]. The log, listened to, is the
//! testkit's, `atomos_testkit::heard`. A target's tests run on atomos's one
//! test harness, as [`trials`] makes them.

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]
#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

pub(crate) mod archive;
pub(crate) mod bootable;
pub(crate) mod modules;
pub(crate) mod offline;
pub(crate) mod signer;
pub(crate) mod tar;

use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_config::expectations::Claimed;
use atomos_config::schema::Config;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::material::Material;
use atomos_engine::store::Cache;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Asking, Module};
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::sources::Sources;
use atomos_test_harness::{Failed, Trial};

/// The signer every build of a test here asks (Q-405, decision 0065,
/// roadmap M15.155): keys of a test run's own -- a db key and a PCR policy
/// key -- made once for the run and held on a thread of its own, answering
/// over the signer's protocol as the signer beside a build does. So every
/// build of one test binary signs alike and two builds of the same inputs
/// are the same bytes, and no test here holds a key: it asks.
pub(crate) fn signing() -> &'static atomos_engine::signing::Signing {
    static SIGNING: std::sync::OnceLock<atomos_engine::signing::Signing> =
        std::sync::OnceLock::new();
    SIGNING.get_or_init(|| {
        signing_by(atomos_build_signer::Keys::of_a_test_run().expect("keys of the run's own"))
    })
}

/// A signer of its own, holding a run's own keys and keeping the pairs it
/// makes in its memory: a build's on a computer of its own, which no other
/// build shares.
pub(crate) fn a_signer_of_its_own() -> atomos_engine::signing::Signing {
    signing_by(atomos_build_signer::Keys::of_a_test_run().expect("keys of the run's own"))
}

/// A signer holding `keys` alone, on a thread of its own.
pub(crate) fn signing_by(keys: atomos_build_signer::Keys) -> atomos_engine::signing::Signing {
    atomos_engine::signing::Signing::new(keys.on_a_thread().expect("a thread of its own"))
}

/// A signer holding the db key `key` and its certificate `certificate`,
/// both PEM, and no PCR policy key.
pub(crate) fn signing_with(key: &str, certificate: &str) -> atomos_engine::signing::Signing {
    let db = atomos_build_signer::secure_boot::DbKey::new(key, certificate).expect("a db key");
    signing_by(atomos_build_signer::Keys::new(
        Ok(db),
        Err("no PCR policy key: the test holds none".to_owned()),
    ))
}

/// A signer of `keys` on a thread of its own that answers `operation` with
/// `answer` -- a refusal, an answer of another kind, a signature of another
/// key's -- and every other request as `keys` do: a fault of the signer's
/// for the build to find.
pub(crate) fn answering_falsely(
    keys: atomos_build_signer::Keys,
    (operation, answer): (
        atomos_signer::protocol::Operation,
        atomos_signer::protocol::Answer,
    ),
) -> atomos_engine::signing::Signing {
    use atomos_syscall::net::{AddressFamily, SocketType};
    let (build, signer) =
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a pair of sockets");
    std::thread::spawn(move || {
        let _served = atomos_signer::session::serve(signer, |request, handed| {
            if request.operation() == operation {
                answer.clone()
            } else {
                keys.answer_handed(request, handed)
            }
        });
    });
    atomos_engine::signing::Signing::new(atomos_signer::session::Session::new(build))
}

/// A signer gone before the build asks it anything: its end of the
/// connection closed.
pub(crate) fn gone() -> atomos_engine::signing::Signing {
    use atomos_syscall::net::{AddressFamily, SocketType};
    let (build, signer) =
        atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
            .expect("a pair of sockets");
    drop(signer);
    atomos_engine::signing::Signing::new(atomos_signer::session::Session::new(build))
}

/// A test of a target: its name, and its body, handed its directory.
pub(crate) type Named = (&'static str, fn(&Path));

/// Each of `tests`, a name and its body, as a test of atomos's one test
/// harness (`atomos-test-harness`, roadmap M3.224), so that the target reads
/// libtest's words -- a filter, `--exact`, `--list` -- as every target does:
/// run in a [`directory`] of its own named for it, or in a `work` directory
/// within that one where `in_work` (what is kept beside the work then goes
/// with the test), its log heard and said where it failed.
pub(crate) fn trials(tests: &'static [Named], in_work: bool) -> Vec<Trial> {
    tests
        .iter()
        .map(|&(name, test)| {
            Trial::test(name, move || {
                let temporary = directory(name);
                let work = if in_work {
                    temporary.path().join("work")
                } else {
                    temporary.path().to_owned()
                };
                std::fs::create_dir_all(&work).expect("the test's directory");
                let log = atomos_testkit::heard::listen();
                std::panic::catch_unwind(|| test(&work))
                    .map_err(|_panicked| Failed::from(format!("its log:\n{log}")))
            })
        })
        .collect()
}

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

/// A cache on a directory.
pub(crate) fn cache(directory: &Path) -> Cache {
    Cache::at(directory).expect("a usable cache")
}

/// What the tests' machine is called.
pub(crate) const NAME: &str = "gw";

/// The machine `gw`, from its file's text `source`: the one machine of a
/// project that declares nothing else.
pub(crate) fn config(source: &str) -> Config {
    atomos_config::recommended::alone("gw.atomos.yaml", NAME, source).expect("the fixture reads")
}

/// The machine `gw`, from its file's text `source`, in a project whose file
/// is `blocks` -- its networks, its domain, its sites -- followed by its
/// name and its one machine, `gw`.
pub(crate) fn on(blocks: &str, source: &str) -> Config {
    atomos_config::recommended::on(blocks, source).expect("the machine assembles")
}

/// What `registry`'s modules answer `config`
/// ([`atomos_engine::plan::Answers`]), asked as a command of its own asks:
/// its claims derived of it once, no proof of its ruleset made before.
pub(crate) fn answers(
    config: &Config,
    registry: &Registry,
    generated: &Generated,
) -> Result<atomos_engine::plan::Answers, atomos_engine::plan::Error> {
    let (claimed, proofs) = (Claimed::new(config.clone()), Kept::new());
    atomos_engine::plan::Answers::of(&Asking::new(&claimed, &proofs), registry, generated)
}

/// `config` prepared for its build ([`atomos_engine::build::prepare`]) of
/// `registry`'s modules, `sources` and `material`, as a command of its own
/// prepares it; a test that has it refused fails there, with why.
pub(crate) fn prepared(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    material: Material,
) -> atomos_engine::build::Prepared {
    prepared_fetching(
        config,
        registry,
        sources,
        material,
        atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority)),
    )
}

/// As [`prepared`], its downloads fetched by `fetcher`.
pub(crate) fn prepared_fetching(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    material: Material,
    fetcher: atomos_oci::fetch::Fetcher,
) -> atomos_engine::build::Prepared {
    let (claimed, proofs) = (Claimed::new(config.clone()), Kept::new());
    atomos_engine::build::prepare(
        &Asking::new(&claimed, &proofs),
        registry,
        sources,
        material,
        None,
        fetcher,
    )
    .unwrap_or_else(|error| panic!("prepared: {}", atomos_error::said(&error)))
}

/// A registry of the modules given, those `installing` names taken to
/// install packages, every one of the same epoch.
pub(crate) fn registry(
    modules: Vec<Box<dyn Module>>,
    installing: &'static [&'static str],
) -> Registry {
    Registry::new(modules, |id| {
        Derived::new([1; 32], installing.contains(&id.word()))
    })
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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

/// A patience with snapshot.debian.org a test waits out: a millisecond
/// first, `most` in all.
pub(crate) fn patience(most: Duration) -> atomos_engine::snapshot::Patience {
    atomos_engine::snapshot::Patience::new(Duration::from_millis(1), most)
}

/// Debian's archive keyring, as the archive publishes it: the one copy, in
/// atomos-modules' `data/`, which the apt module compiles in (§5d rule 7).
pub(crate) fn debian_keyring() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-modules/data/debian-archive-keyring.pgp"),
    )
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

/// A fetch that must not happen: what a download the lock list pins is
/// resolved without.
pub(crate) fn unasked(url: &str, _: u64) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
    panic!("{url} was asked for")
}

/// The SHA-256 of `bytes`, in hex, as an index or a release file names one.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// The digest of `bytes`, as a registry, an image and a saved image name one.
pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256(bytes))
}

/// An init that needs nothing: a program for x86-64 linked statically, as
/// the one writer of a test's ELF files makes one.
pub(crate) fn init() -> Vec<u8> {
    atomos_testkit::elf::Builder::new()
        .statically_linked()
        .bytes()
}

/// A PE32+ file with room for section headers and one section, the stub's
/// `.sdmagic` naming systemd 257's as Debian's does: enough of one for the
/// assembler, which is tested on its own in `atomos-image`, and for the
/// signed PCR policy, which is worked out for systemd 257's stub alone
/// (decision 0065) -- the test kit's, which a signer's tests lay UKIs on
/// too.
pub(crate) fn stub() -> Vec<u8> {
    atomos_testkit::uki::systemd_stub()
}

/// [`stub`], its `.sdmagic` holding `magic`: a stub of another release.
pub(crate) fn stub_naming(magic: &[u8]) -> Vec<u8> {
    atomos_testkit::uki::stub_naming(magic)
}

/// The inside half of a test binary that is both halves of a sandbox: what
/// the shipped binary does under its hidden argument. `arguments` are the
/// binary's own, the sentinel first after its name.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
pub(crate) fn sandbox_inside(arguments: &[String]) -> std::process::ExitCode {
    let work = std::path::PathBuf::from(&arguments[2]);
    match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", atomos_error::said(&error));
            std::process::ExitCode::FAILURE
        }
    }
}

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
//! testkit's, `atomos_testkit_programs::heard`. A target's tests run on
//! atomos's one test harness, as [`trials`] makes them.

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

/// The db key every build of a test here signs with (Q-405): a key of a test
/// run's own, made once for the run, so that every build of one test
/// binary signs alike and two builds of the same inputs are the same bytes.
pub(crate) fn db_signer() -> &'static atomos_engine::secure_boot::Signer {
    static SIGNER: std::sync::OnceLock<atomos_engine::secure_boot::Signer> =
        std::sync::OnceLock::new();
    SIGNER.get_or_init(|| {
        atomos_engine::secure_boot::Signer::of_a_test_run().expect("a key of the run's own")
    })
}

/// The PCR policy keys of the test binary's own (decision 0065), made once:
/// RSA-2048 takes a moment, and every image a test makes signs its policy,
/// alike in every build of one test binary.
pub(crate) fn policy_keys() -> &'static atomos_engine::pcr_policy::PolicyKeys {
    static KEY: std::sync::OnceLock<atomos_engine::pcr_policy::PolicyKeys> =
        std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        atomos_engine::pcr_policy::PolicyKeys::generate().expect("keys of the run's own")
    })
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
                let log = atomos_testkit_programs::heard::listen();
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

/// An init that needs nothing: a program for x86-64 linked statically, as
/// the one writer of a test's ELF files makes one.
pub(crate) fn init() -> Vec<u8> {
    atomos_testkit_programs::elf::Builder::new()
        .statically_linked()
        .bytes()
}

/// A PE32+ file with room for section headers and one section, the stub's
/// `.sdmagic` naming systemd 257's as Debian's does: enough of one for the
/// assembler, which is tested on its own in `atomos-image`, and for the
/// signed PCR policy, which is worked out for systemd 257's stub alone
/// (decision 0065).
pub(crate) fn stub() -> Vec<u8> {
    stub_naming(b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####")
}

/// [`stub`], its `.sdmagic` holding `magic`: a stub of another release.
pub(crate) fn stub_naming(magic: &[u8]) -> Vec<u8> {
    // The assembler is exercised in full by atomos-image's own tests; what
    // this needs is a file it accepts, so the smallest real one is built by
    // borrowing the shape from there.
    // Its headers end where Debian 13's stub's do, at 0x600: room for the
    // section headers of every image's UKI, its profiles' among them.
    let mut pe = vec![0u8; 0x800];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    // Machine x86-64, one section, optional header size, characteristics.
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header: PE32+ magic, then the alignments and sizes the
    // assembler reads.
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0x98 + 8..0x98 + 12].copy_from_slice(&0x200u32.to_le_bytes()); // initialised data
    pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section alignment
    pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file alignment
    pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x600u32.to_le_bytes()); // size of headers
    // Every data directory, the certificate table among them: what a
    // signature hangs from, as every build signs (Q-405).
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
    // The one section: its name, its size loaded, where it is loaded, what
    // the file holds of it and where.
    let entry = 0x98 + 240;
    pe[entry..entry + 8].copy_from_slice(b".sdmagic");
    let loaded = u32::try_from(magic.len()).expect("short");
    pe[entry + 8..entry + 12].copy_from_slice(&loaded.to_le_bytes());
    pe[entry + 12..entry + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[entry + 16..entry + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[entry + 20..entry + 24].copy_from_slice(&0x600u32.to_le_bytes());
    pe[0x600..0x600 + magic.len()].copy_from_slice(magic);
    pe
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

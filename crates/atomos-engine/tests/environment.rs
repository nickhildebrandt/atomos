// SPDX-License-Identifier: Apache-2.0

//! A Debian environment ([`atomos_engine::environment`]) laid from the test
//! archive on the loopback, verified against its own key, by dpkg in the
//! build sandbox with the subordinate ids mapped as in production, reaching
//! no network: the same root twice, byte for byte, and from the store the
//! second time; each variant holding what its fields choose, as dpkg's own
//! database says; a signature, a hash or a file that does not hold refused
//! by what it names; and a run cut off leaving nothing under the key.
//!
//! The test archive's dpkg is busybox's, so the oracle is the database it
//! writes; that Debian's own dpkg verifies a real environment
//! (`dpkg --verify`) is `atomos-modules`' `environment_laid`, behind the
//! network.
//!
//! This test binary is both halves of the sandbox, as `tests/offline.rs` is:
//! run with the sentinel it is the inside, and without it the test.

mod common;

use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::environment::{self, Environment, Means, Wanted};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::mirror::Mirrors;
use atomos_engine::sandbox::Sandbox;
use atomos_engine::upstream::Unfetched;
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::Made;
use atomos_modulekit::packages::Variant;
use atomos_test_harness::Threads;
use atomos_testkit::served::Served;

use common::offline::{GREETING, Installs, LIMIT, ROOM, ROOT, Seen, fixtures};

/// The name the environments' lock list pins their packages under.
const IMAGE: &str = "environment";

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// What the environments are given besides their root: the package with a
/// maintainer script.
const NAMES: [&str; 1] = [GREETING.name];

/// Every test, by what it shows.
const TESTS: &[common::Named] = &[
    (
        "the same environment twice is the same root byte for byte, and from the store the \
         second time in the same store",
        the_same_twice,
    ),
    (
        "each variant holds the packages its fields choose and the names, as dpkg's database says",
        each_variant,
    ),
    (
        "a release whose signature does not hold is refused by its file's name",
        a_broken_signature,
    ),
    (
        "a package whose hash or whose file does not hold is refused by its address",
        a_broken_package,
    ),
    (
        "a laying that fails keeps nothing under the key, and the next lays it whole",
        a_failed_laying,
    ),
    (
        "what a keep cut off leaves under the key is never taken: the next run lays the root \
         whole and keeps it",
        a_run_cut_off,
    ),
    (
        "a name no index names is refused by its name and the variant",
        an_unknown_name,
    ),
    (
        "a root that holds more or less than its list, or a database that does not read, is \
         refused and never kept",
        a_root_not_its_list,
    ),
    (
        "an environment from the store a held lock list does not pin is refused by the package",
        a_lock_list_held,
    ),
    (
        "a held lock list that names no state of the archive is refused before anything is \
         laid",
        a_lock_list_held_without_a_state,
    ),
    (
        "the grounds of a run are the environment of the toolchain's packages held to its \
         releases' asks and described, and the official LLVM had by its pin and unpacked",
        the_grounds_of_a_run,
    ),
];

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }
    atomos_test_harness::main(Threads::Main, |_| common::trials(TESTS, false))
}

/// How a test changes what the archive answers: a release file's bytes, or
/// a package's address and bytes.
#[derive(Clone, Copy, Default)]
struct Breaking {
    /// The release file's signed text, one byte of it flipped.
    signature: bool,
    /// A package's bytes, one of them flipped.
    package: bool,
    /// A package asked for where the archive has none.
    missing: bool,
}

/// The test archive's packages are `.deb` files under `pool/`.
fn a_package(url: &str) -> bool {
    url.contains("/pool/main/")
        && Path::new(url)
            .extension()
            .is_some_and(|extension| extension == "deb")
}

/// `url`, of at most `most` bytes, from the test archive -- broken as
/// `breaking` says.
fn answered(url: &str, most: u64, breaking: Breaking) -> Result<Vec<u8>, Unfetched> {
    let url = if breaking.missing && a_package(url) {
        format!("{url}.gone")
    } else {
        url.to_owned()
    };
    let mut bytes = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority))
        .bytes(&url, most)
        .map_err(Unfetched::from)?;
    let flipped = if breaking.signature && url.ends_with("/InRelease") {
        // A byte of the text the signature is over: the suite's name.
        let text = String::from_utf8_lossy(&bytes).into_owned();
        text.find("\nSuite: ").map(|at| at + 9)
    } else if breaking.package && a_package(&url) {
        bytes.len().checked_sub(1)
    } else {
        None
    };
    if let Some(at) = flipped {
        bytes[at] ^= 0x01;
    }
    Ok(bytes)
}

/// What laying an environment in `work` from the test archive `served`
/// takes, through `lay`, the archive broken as `breaking` says, handed to
/// `then` with the sandbox it runs in.
fn with_means<R>(
    work: &Path,
    served_from: &Served,
    breaking: Breaking,
    lay: &atomos_modulekit::facility::Lay<'_>,
    then: impl FnOnce(&Means<'_>, &Sandbox) -> R,
) -> R {
    let registry = common::registry(
        vec![Box::new(Installs {
            components: &["main"],
            names: &[],
            reference: false,
            seen: Seen::default(),
            room: ROOM,
            limit: LIMIT,
        })],
        &["installs"],
    );
    let cache = common::cache(&work.join("cache"));
    let sandbox = Sandbox::with_helper(
        work.join("sandbox"),
        work.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let download = |url: &str, most: u64| answered(url, most, breaking);
    // The build machine's mirror of the archive: the test archive.
    let mirrors = Mirrors::network().named("debian", &served_from.root());
    let means = Means {
        registry: &registry,
        cache: &cache,
        sandbox: &sandbox,
        download: &download,
        mirrors: &mirrors,
        packages: &download,
        lay,
        room: ROOM,
    };
    assert!(
        format!("{means:?}").starts_with("Means"),
        "said without what it holds"
    );
    then(&means, &sandbox)
}

/// The environment of `variant` with [`NAMES`] laid in `work` from the test
/// archive `served`, as `locking` says, through `lay`, the archive broken as
/// `breaking` says.
fn environment_in(
    work: &Path,
    served_from: &Served,
    (variant, locking): (Variant, &Locking),
    breaking: Breaking,
    lay: &atomos_modulekit::facility::Lay<'_>,
) -> Result<Environment, environment::Error> {
    let names: Vec<String> = NAMES.iter().map(|name| (*name).to_owned()).collect();
    with_means(work, served_from, breaking, lay, |means, _| {
        environment::laid(
            &Wanted {
                variant,
                names: &names,
                locking,
            },
            means,
            &atomos_engine::progress::Silent,
        )
    })
}

/// The test archive's environment, as `atomos_modules::apt::lay_environment`
/// lays Debian's: the root of the variant, then the names.
fn the_test_archive_s(
    build: &mut Build<'_>,
    variant: Variant,
    names: &[String],
) -> Result<(), atomos_modulekit::module::Error> {
    common::offline::lay(build, variant, false)?;
    common::offline::install(build, names)
}

/// What an attempt came to, said whole (§5d rule 39).
fn came_to(laid: &Result<Environment, environment::Error>) -> String {
    laid.as_ref()
        .map_or_else(|error| atomos_error::said(error), |_| "laid".to_owned())
}

/// Every path of a root and what is there, as the store keeps it.
fn bytes(environment: &Environment) -> Vec<u8> {
    let every = environment.root.entries().keys().cloned().collect();
    atomos_engine::layer::encode(
        &environment.root,
        &every,
        &std::collections::BTreeSet::new(),
    )
}

fn the_same_twice(work: &Path) {
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    let lay = &the_test_archive_s;
    let first = environment_in(
        &work.join("one"),
        &served,
        (Variant::Required, &locking),
        Breaking::default(),
        lay,
    );
    let first = first.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(first.made, Made::Built);
    // A store of its own: laid again from nothing.
    let other = environment_in(
        &work.join("two"),
        &served,
        (Variant::Required, &locking),
        Breaking::default(),
        lay,
    );
    let other = other.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(other.made, Made::Built);
    assert_eq!(other.digest, first.digest);
    assert_eq!(other.packages, first.packages);
    assert_eq!(bytes(&other), bytes(&first), "the same root, byte for byte");
    // The first store again: taken from it, never laid -- a lay that is
    // asked fails the test.
    let refused = |_: &mut Build<'_>, _: Variant, _: &[String]| -> Result<(), _> {
        panic!("an environment kept under its key is laid again")
    };
    let again = environment_in(
        &work.join("one"),
        &served,
        (Variant::Required, &locking),
        Breaking::default(),
        &refused,
    );
    let again = again.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(again.made, Made::Kept);
    assert_eq!(again.digest, first.digest);
    assert_eq!(bytes(&again), bytes(&first));
    // Its lock list names what it holds, and the environment's moment is
    // the archive's (Thu, 01 Oct 2026 00:00:00 UTC).
    let lock = first.lock.expect("a lock list kept");
    assert_eq!(lock, again.lock.expect("a lock list kept"));
    assert_eq!(first.epoch, Some(1_790_812_800));
}

fn each_variant(work: &Path) {
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    let names = |variant: Variant| -> Vec<String> {
        let at = work.join(variant.word());
        let environment = environment_in(
            &at,
            &served,
            (variant, &locking),
            Breaking::default(),
            &the_test_archive_s,
        )
        .unwrap_or_else(|error| panic!("{variant:?}: {}", atomos_error::said(&error)));
        // The oracle: dpkg's own database, against the list it is kept
        // under -- each package at its version, nothing else.
        let installed: Vec<(String, String)> = environment
            .installed
            .iter()
            .map(|package| (package.name.clone(), package.version.clone()))
            .collect();
        let listed: Vec<(String, String)> = environment
            .packages
            .iter()
            .map(|package| (package.name.clone(), package.version.clone()))
            .collect();
        assert_eq!(installed, listed, "{variant:?}");
        // What the greeting's maintainer script wrote: it ran.
        assert_eq!(
            environment.root.read("/var/lib/greeting/state"),
            Some(&b"configured\n"[..]),
            "{variant:?}"
        );
        listed.into_iter().map(|(name, _)| name).collect()
    };
    // The required variant: every package of the archive's root, and the
    // name; the essential one the same less the one only `Priority:
    // required` names.
    let required = names(Variant::Required);
    let mut expected: Vec<String> = ROOT
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .chain([GREETING.name.to_owned()])
        .collect();
    expected.sort();
    assert_eq!(required, expected);
    let essential = names(Variant::Essential);
    expected.retain(|name| name != "atomos-test-boot");
    assert_eq!(essential, expected);
}

fn a_broken_signature(work: &Path) {
    let served = Served::start(&fixtures());
    let broken = environment_in(
        work,
        &served,
        (
            Variant::Essential,
            &common::offline::kept(Lock::default(), IMAGE),
        ),
        Breaking {
            signature: true,
            ..Breaking::default()
        },
        &the_test_archive_s,
    );
    let said = came_to(&broken);
    assert!(
        matches!(broken, Err(environment::Error::Unasked { .. })),
        "{said}"
    );
    assert!(said.contains("/dists/trixie/InRelease"), "{said}");
    assert!(said.contains("no answer that verified"), "{said}");
    assert!(said.contains("signature"), "{said}");
}

fn a_broken_package(work: &Path) {
    let served = Served::start(&fixtures());
    for (case, breaking) in [
        (
            "hash",
            Breaking {
                package: true,
                ..Breaking::default()
            },
        ),
        (
            "file",
            Breaking {
                missing: true,
                ..Breaking::default()
            },
        ),
    ] {
        let broken = environment_in(
            &work.join(case),
            &served,
            (
                Variant::Essential,
                &common::offline::kept(Lock::default(), IMAGE),
            ),
            breaking,
            &the_test_archive_s,
        );
        let said = came_to(&broken);
        assert!(
            matches!(broken, Err(environment::Error::Unlaid(_))),
            "{case}: {said}"
        );
        assert!(said.contains("/pool/main/"), "{case}: {said}");
        assert!(said.contains(".deb"), "{case}: {said}");
    }
}

fn a_failed_laying(work: &Path) {
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    // Laid whole, then failed before it is handed back: what a laying that
    // fails after dpkg leaves.
    let cut = AtomicBool::new(false);
    let cut_off = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        the_test_archive_s(build, variant, names)?;
        cut.store(true, Ordering::SeqCst);
        Err(atomos_modulekit::module::Error::Unsupported {
            module: atomos_modulekit::module::ModuleId::new("a-test"),
            problem: "the laying failed".to_owned(),
        })
    };
    let first = environment_in(
        work,
        &served,
        (Variant::Essential, &locking),
        Breaking::default(),
        &cut_off,
    );
    assert!(cut.load(Ordering::SeqCst), "the lay ran to its end");
    let said = came_to(&first);
    assert!(said.contains("the laying failed"), "{said}");
    // The next run in the same store finds nothing under the key: it lays
    // the environment whole.
    let next = environment_in(
        work,
        &served,
        (Variant::Essential, &locking),
        Breaking::default(),
        &the_test_archive_s,
    );
    let next = next.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(next.made, Made::Built);
}

/// Every file the store at `cache` keeps under a final name: its entries,
/// not what is written aside.
fn kept_under_names(cache: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut folders = vec![cache.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder of the store") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "staging") {
                    folders.push(path);
                }
            } else {
                found.push(path);
            }
        }
    }
    found
}

fn a_run_cut_off(work: &Path) {
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    let laid = |at: &Path, lay: &atomos_modulekit::facility::Lay<'_>| {
        environment_in(
            at,
            &served,
            (Variant::Essential, &locking),
            Breaking::default(),
            lay,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    // The entry a whole run keeps, in a store of its own.
    let whole = laid(&work.join("whole"), &the_test_archive_s);
    let recipes = |at: &str| work.join(at).join("cache/recipes");
    assert!(!recipes("cut").exists(), "a store of its own");
    let kept = kept_under_names(&recipes("whole"));
    let [entry] = kept.as_slice() else {
        panic!("one entry kept: {kept:?}");
    };
    // What a keep cut off leaves at its worst: the entry under its final
    // name with half its bytes -- renamed into place, then the machine gone
    // before the disk had the rest (the store syncs nothing,
    // `atomos_cache::Store::put`) -- and a file aside, written half.
    let written = std::fs::read(entry).expect("the entry");
    let cut = recipes("cut").join(
        entry
            .strip_prefix(recipes("whole"))
            .expect("below the store"),
    );
    std::fs::create_dir_all(cut.parent().expect("a folder")).expect("the folder");
    std::fs::write(&cut, &written[..written.len() / 2]).expect("half of it");
    std::fs::create_dir_all(recipes("cut").join("staging")).expect("the staging folder");
    std::fs::write(
        recipes("cut").join("staging/cut-off"),
        &written[..written.len() / 3],
    )
    .expect("a third of it aside");
    // Never taken: laid again, whole, and the same root.
    let lays = AtomicUsize::new(0);
    let counted = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        lays.fetch_add(1, Ordering::SeqCst);
        the_test_archive_s(build, variant, names)
    };
    let next = laid(&work.join("cut"), &counted);
    assert_eq!((next.made, lays.load(Ordering::SeqCst)), (Made::Built, 1));
    assert_eq!(next.digest, whole.digest);
    assert_eq!(bytes(&next), bytes(&whole), "the same root, byte for byte");
    // And kept whole now: the run after takes it.
    let refused = |_: &mut Build<'_>, _: Variant, _: &[String]| -> Result<(), _> {
        panic!("an environment kept whole under its key is laid again")
    };
    let again = laid(&work.join("cut"), &refused);
    assert_eq!(again.made, Made::Kept);
    assert_eq!(
        kept_under_names(&recipes("cut")),
        [cut],
        "one entry, kept whole again"
    );
}

fn an_unknown_name(work: &Path) {
    let served = Served::start(&fixtures());
    let registry = Installs {
        components: &["main"],
        names: &[],
        reference: false,
        seen: Seen::default(),
        room: ROOM,
        limit: LIMIT,
    };
    let laid = with_names(
        work,
        &served,
        (registry, &["emacs".to_owned()]),
        Variant::Essential,
    );
    let said = came_to(&laid);
    assert!(
        matches!(laid, Err(environment::Error::Unresolved { .. })),
        "{said}"
    );
    assert!(
        said.starts_with("the essential environment of emacs: "),
        "{said}"
    );
    assert!(said.contains("emacs"), "{said}");
}

/// The environment of `variant` with `names` laid in `work` from the test
/// archive `served`, the package module `installs` naming its components,
/// laid as the test archive's is.
fn with_names(
    work: &Path,
    served: &Served,
    (installs, names): (Installs, &[String]),
    variant: Variant,
) -> Result<Environment, environment::Error> {
    let registry = common::registry(vec![Box::new(installs)], &["installs"]);
    let cache = common::cache(&work.join("cache"));
    let sandbox = Sandbox::with_helper(
        work.join("sandbox"),
        work.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let download = |url: &str, most: u64| answered(url, most, Breaking::default());
    environment::laid(
        &Wanted {
            variant,
            names,
            locking: &common::offline::kept(Lock::default(), IMAGE),
        },
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &download,
            mirrors: &Mirrors::network().named("debian", &served.root()),
            packages: &download,
            lay: &the_test_archive_s,
            room: ROOM,
        },
        &atomos_engine::progress::Silent,
    )
}

fn a_root_not_its_list(work: &Path) {
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    // Laid of the other variant than asked: one package more, or one less.
    let other = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        let other = match variant {
            Variant::Essential => Variant::Required,
            Variant::Required => Variant::Essential,
        };
        the_test_archive_s(build, other, names)
    };
    // Laid whole, and its database then unreadable: a paragraph with no
    // status.
    let unreadable = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        the_test_archive_s(build, variant, names)?;
        build
            .image
            .write("/var/lib/dpkg/status", b"Package: busybox\n", 0o644)
            .map_err(|error| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("a-test"),
                    "the database",
                    error,
                )
            })
    };
    let at = work.join("store");
    let cases: [(Variant, &atomos_modulekit::facility::Lay<'_>, &str); 3] = [
        (
            Variant::Essential,
            &other,
            "holds atomos-test-boot 1 (amd64), which the list",
        ),
        (
            Variant::Required,
            &other,
            "lacks atomos-test-boot 1 (amd64), which the list",
        ),
        (
            Variant::Essential,
            &unreadable,
            "the environment's dpkg database",
        ),
    ];
    for (variant, lay, refused) in cases {
        let laid = environment_in(&at, &served, (variant, &locking), Breaking::default(), lay);
        let said = came_to(&laid);
        assert!(said.contains(refused), "{variant:?}: {said}");
    }
    // Nothing of them was kept: each variant is laid anew from the store.
    for variant in [Variant::Essential, Variant::Required] {
        let whole = environment_in(
            &at,
            &served,
            (variant, &locking),
            Breaking::default(),
            &the_test_archive_s,
        );
        let whole = whole.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(whole.made, Made::Built, "{variant:?}");
    }
}

fn a_lock_list_held(work: &Path) {
    let served = Served::start(&fixtures());
    let at = work.join("store");
    // The required environment kept in the store; the essential one's lock
    // list, which does not pin what only the required one holds.
    let lays = AtomicUsize::new(0);
    let counted = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        lays.fetch_add(1, Ordering::SeqCst);
        the_test_archive_s(build, variant, names)
    };
    let laid_as = |variant: Variant, locking: &Locking| {
        environment_in(
            &at,
            &served,
            (variant, locking),
            Breaking::default(),
            &counted,
        )
    };
    let required = laid_as(
        Variant::Required,
        &common::offline::kept(Lock::default(), IMAGE),
    );
    required.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let essential = laid_as(
        Variant::Essential,
        &common::offline::kept(Lock::default(), IMAGE),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let held = Locking {
        at: None,
        lock: essential.lock.expect("a lock list kept"),
        image: IMAGE.to_owned(),
        mode: Mode::Held,
    };
    let refused = laid_as(Variant::Required, &held);
    // Taken from the store, not laid again, and held to the lock list all
    // the same.
    assert_eq!(lays.load(Ordering::SeqCst), 2);
    let said = came_to(&refused);
    assert!(
        matches!(refused, Err(environment::Error::Unlocked(_))),
        "{said}"
    );
    assert!(said.contains("atomos-test-boot"), "{said}");
}

fn a_lock_list_held_without_a_state(work: &Path) {
    let served = Served::start(&fixtures());
    let lays = AtomicUsize::new(0);
    let counted = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        lays.fetch_add(1, Ordering::SeqCst);
        the_test_archive_s(build, variant, names)
    };
    let held = Locking {
        lock: Lock::default(),
        at: None,
        image: IMAGE.to_owned(),
        mode: Mode::Held,
    };
    let refused = environment_in(
        &work.join("store"),
        &served,
        (Variant::Essential, &held),
        Breaking::default(),
        &counted,
    );
    let said = came_to(&refused);
    assert!(
        matches!(refused, Err(environment::Error::Archive(_))),
        "{said}"
    );
    assert!(
        said.contains("the lock list names no state of the archive"),
        "{said}"
    );
    assert_eq!(lays.load(Ordering::SeqCst), 0, "nothing laid");
}

/// The official LLVM's archive the grounds are given: one program and a
/// link to it below the release's one top directory, compressed by
/// Zstandard as LLVM's own archive is.
fn llvm_archive(top: &str) -> Vec<u8> {
    use atomos_archive::tar::{Format, Header, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    let mut put = |name: &str, header: Header<'_>, mut data: &[u8]| {
        let header = Header {
            name: name.as_bytes(),
            ..header
        };
        writer.put(&header, &mut data).expect("a member");
    };
    put(&format!("{top}/"), Header::directory(b""), b"");
    put(&format!("{top}/bin/"), Header::directory(b""), b"");
    let compiler = b"a compiler";
    put(
        &format!("{top}/bin/clang-23"),
        Header {
            mode: 0o755,
            ..Header::file(b"", compiler.len() as u64)
        },
        compiler,
    );
    put(
        &format!("{top}/bin/clang"),
        Header::symlink(b"", b"clang-23"),
        b"",
    );
    let tar = writer.finish().expect("the tar");
    let mut zstd = Encoder::new(Encoding::Zstd(atomos_archive_methods::Zstd(3)), Vec::new())
        .expect("an encoder");
    std::io::Write::write_all(&mut zstd, &tar).expect("compressed");
    zstd.finish().expect("the stream")
}

/// The line's toolchain, its environment the test archive's package alone,
/// one release asking `at_least` of it, and its compiler the archive
/// `archive`, pinned.
fn toolchain_asking(
    line: &atomos_recipe::toolchain::Toolchain,
    archive: &[u8],
    at_least: &str,
) -> atomos_recipe::toolchain::Toolchain {
    use atomos_recipe::value::{Sha256, Word};
    let named = |text: &str| Word::try_from(text.to_owned()).expect("a word");
    let mut toolchain = line.clone();
    toolchain.environment.packages = vec![named(GREETING.name)];
    let first = toolchain.environment.requires[0].clone();
    toolchain.environment.requires = vec![atomos_recipe::toolchain::Requirement {
        tool: named("greet"),
        package: named(GREETING.name),
        at_least: named(at_least),
        ..first
    }];
    toolchain.compiler.source.pin = atomos_recipe::source::Pin::File {
        sha256: Sha256::of(archive),
        size: archive.len() as u64,
    };
    toolchain
}

/// Verifies: buildpath's hand-over 2 item 2 (roadmap M24.2). Technique:
/// the requirement's own scenario -- the line's toolchain, its environment
/// the test archive's package and its compiler an archive served for it,
/// assembled -- and its breaker, a release that asks more of the package
/// than the archive has. Oracle: the environment holds the package, its
/// digests are those of its root and of the sandbox's own description,
/// the LLVM tree is the archive's below its top directory and its identity
/// the archive's SHA-256; an ask not met is refused by the package and
/// both versions before the compiler is fetched.
fn the_grounds_of_a_run(work: &Path) {
    use atomos_engine::grounds::{self, Unassembled};
    use atomos_recipe::value::Sha256;
    let served = Served::start(&fixtures());
    let locking = common::offline::kept(Lock::default(), IMAGE);
    let line = atomos_base_line::toolchain().expect("the line's toolchain");
    let file = line.compiler.source.url.file().to_owned();
    let top = file
        .split_once(".tar.")
        .map_or(file.as_str(), |(top, _)| top);
    let archive = llvm_archive(top);
    let asking = |at_least: &str| toolchain_asking(&line, &archive, at_least);
    let fetched = AtomicUsize::new(0);
    let release = |url: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        fetched.fetch_add(1, Ordering::SeqCst);
        assert_eq!(url, line.compiler.source.url.to_string());
        Ok(archive.clone())
    };
    let nothing = |_: &str, _: u64| -> Result<Vec<u8>, Unfetched> {
        panic!("the official LLVM's release has no evidence beside it")
    };
    let carried = atomos_engine::facility::Carried {
        keys: |_| None,
        tags: |_| None,
        holders: |_| None,
    };
    let tokens = tempfile::tempdir().expect("a directory");
    let pool = atomos_engine::jobs::Pool::own(tokens.path(), 1).expect("a job server");
    let assembled = |toolchain: &atomos_recipe::toolchain::Toolchain| {
        with_means(
            work,
            &served,
            Breaking::default(),
            &the_test_archive_s,
            |means, sandbox| {
                let assembling = grounds::Means {
                    environment: means,
                    locking: &locking,
                    progress: &atomos_engine::progress::Silent,
                    sandbox,
                    pool: &pool,
                    fetching: (&nothing, &release),
                    carried,
                    now: std::time::SystemTime::now(),
                };
                assert!(format!("{assembling:?}").starts_with("Means"));
                grounds::assembled(toolchain, &assembling).map(|assembled| {
                    let described = sandbox.describe_plans(&assembled.environment.root, &pool);
                    (assembled, described)
                })
            },
        )
    };
    // Asked more than the archive's 2.0-1: refused by the package, before
    // the compiler is fetched.
    match assembled(&asking("2.1")) {
        Err(refused @ Unassembled::Unmet(_)) => {
            let said = atomos_error::said(&refused);
            assert!(
                said.contains(GREETING.name) && said.contains("2.0-1") && said.contains("2.1"),
                "{said}"
            );
        }
        other => panic!("{:?}", other.map(|_| "assembled")),
    }
    assert_eq!(fetched.load(Ordering::SeqCst), 0, "nothing fetched");
    let (grounds, described) =
        assembled(&asking("2.0")).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(fetched.load(Ordering::SeqCst), 1, "fetched once");
    assert!(
        (grounds.environment.packages.iter()).any(|package| package.name == GREETING.name),
        "the toolchain's package laid"
    );
    let described = described.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        grounds.digests.description, described.digest,
        "described by the sandbox's probe"
    );
    assert_eq!(
        grounds.digests.output,
        atomos_engine::line::artefact_of(&grounds.environment.root)
            .digests()
            .output
    );
    assert_eq!(grounds.clang, *Sha256::of(&archive).bytes());
    assert_eq!(grounds.llvm.read("/bin/clang-23"), Some(&b"a compiler"[..]));
    let packages = grounds.packages();
    let lent = grounds.grounds(&packages, [1; 32], &pool, None);
    assert_eq!(lent.clang, grounds.clang);
    assert!(
        (lent.packages.iter()).any(|(name, _)| *name == GREETING.name),
        "its packages lent, by name and version"
    );
    assert!(lent.rust.is_none(), "no Rust release yet (01-linerust)");
    // Had again from the store it was kept in, never fetched twice.
    let (again, _) =
        assembled(&asking("2.0")).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(fetched.load(Ordering::SeqCst), 1, "kept, not fetched again");
    assert_eq!(again.digests, grounds.digests);
}

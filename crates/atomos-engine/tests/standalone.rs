// SPDX-License-Identifier: Apache-2.0

//! A recipe of the build facility built outside any image
//! ([`atomos_engine::standalone`], roadmap M24.8), reaching no network: the
//! environment laid from the test archive on the loopback, verified against
//! its own key, by dpkg in the build sandbox, as an image's step lays one.
//!
//! - **Kept** (a lock list made): every result built anew, none taken from
//!   the store; the lock list written from the environment laid, pinning the
//!   archive's state and every package of it; and a recipe that lays no
//!   environment refused, there being nothing to write it from.
//! - **Held** (to that lock list): a result kept from before taken as it
//!   is, and an environment laid anew held to the list.
//! - **No key here:** a module is never signed, and a recipe's refusal is
//!   the build's, said whole; an environment of a package the archive lacks
//!   is refused by the build, a laying's refusal stays the laying's own, and
//!   the facility's door asks in the build sandbox.
//!
//! This test binary is both halves of the sandbox: run with the sentinel it
//! is the inside, and without it the test.

mod common;

use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::mirror::Mirrors;
use atomos_engine::sandbox::Sandbox;
use atomos_engine::standalone::{self, Error, Made, Means};
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::module::{Error as Refused, ModuleId};
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::Rootfs;
use atomos_testkit::served::Served;

use common::offline::{Installs, LIMIT, ROOM, Seen, fixtures};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// What the lock list names the environment.
const IMAGE: &str = "sysroot";

/// The key the test's recipe keeps its result under.
const KEY: [u8; 32] = [7; 32];

/// The module the recipe's refusals name.
const RECIPE: ModuleId = ModuleId::new("recipe");

/// A test, given the directory it may work in.
type Test = fn(&Path);

/// Every test of this binary, by name.
const TESTS: &[(&str, Test)] = &[
    (
        "a_lock_list_is_made_from_the_environment_laid_and_held_to_after",
        made_and_held,
    ),
    (
        "a_recipe_outside_an_image_signs_nothing_and_its_refusal_is_said",
        refusals,
    ),
];

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        return common::sandbox_inside(&arguments);
    }
    let mut failed = 0;
    let mut passed = 0;
    for (name, test) in TESTS {
        let temporary = common::directory(name);
        let outcome = std::panic::catch_unwind(|| test(temporary.path()));
        if outcome.is_ok() {
            println!("ok: {name}");
            passed += 1;
        } else {
            println!("FAILED: {name}");
            failed += 1;
        }
    }
    let verdict = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {verdict}. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What a recipe of the test does with the facility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    /// Takes its result from the store where it is there; else lays its
    /// environment, holds it, and keeps a result.
    Builds,
    /// Lays nothing and keeps nothing.
    Nothing,
}

/// The recipe: whether its result was taken from the store.
fn recipe(facility: &dyn Facility, does: Behaviour) -> Result<bool, Refused> {
    if does == Behaviour::Nothing {
        return Ok(false);
    }
    let (_, made) = facility.recipe(("the test's recipe", &KEY), &mut || {
        let laying = |into: &mut Build<'_>, variant: Variant, _: &[String]| {
            common::offline::lay(into, variant, false)
        };
        facility.kept_environment((&[], &[(RECIPE, [1; 32])]), &laying)?;
        let mut result = Rootfs::new();
        result
            .write(
                "/usr/lib/x86_64-linux-gnu/libmade.so.1",
                b"\x7fELF made",
                0o755,
            )
            .map_err(|source| Refused::tree(RECIPE, "the result", source))?;
        Ok(result)
    })?;
    Ok(made == atomos_modulekit::facility::Made::Kept)
}

/// The recipe built in `work`, with the test archive `served`, as
/// `locking` takes it.
fn made_alone(
    work: &Path,
    served: &Served,
    locking: &Locking,
    does: Behaviour,
) -> Result<Made<bool>, Error> {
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
    let fetcher = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority));
    // The build machine's mirror of the archive: the test archive.
    let mirrors = Mirrors::network().named("debian", &served.root());
    let download = |url: &str, most: u64| {
        fetcher
            .bytes(url, most)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    standalone::build(
        locking,
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &download,
            mirrors: &mirrors,
            files: &fetcher,
            room: ROOM,
        },
        |facility| recipe(facility, does),
    )
}

/// `lock` taken as `mode` says.
fn locked_as(lock: Lock, mode: Mode) -> Locking {
    Locking {
        lock,
        at: None,
        image: IMAGE.to_owned(),
        mode,
        current: None,
    }
}

fn made_and_held(work: &Path) {
    let served = Served::start(&fixtures());
    let kept = made_alone(
        work,
        &served,
        &locked_as(Lock::default(), Mode::Kept),
        Behaviour::Builds,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!kept.made, "built anew, never taken from the store");
    assert!(kept.warnings.is_empty(), "{:?}", kept.warnings);
    let lock = kept.lock.expect("a lock list written");
    assert!(lock.state().is_some(), "the archive's state");
    let pinned: Vec<&str> = lock
        .pinned_for(IMAGE)
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(
        pinned,
        [
            "atomos-test-boot",
            "base-files",
            "base-passwd",
            "busybox",
            "init-system-helpers"
        ],
        "every package of the environment laid"
    );

    // Held to it, in the same store: the result kept is taken, and nothing
    // is written back.
    let held = made_alone(
        work,
        &served,
        &locked_as(lock.clone(), Mode::Held),
        Behaviour::Builds,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(held.made, "taken from the store");
    assert!(held.lock.is_none());

    // Held to it, in a store of its own: laid anew and held to the list.
    let again = made_alone(
        &work.join("again"),
        &served,
        &locked_as(lock, Mode::Held),
        Behaviour::Builds,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!again.made, "built");
    assert!(again.lock.is_none(), "held, and written back nowhere");
}

fn refusals(work: &Path) {
    let served = Served::start(&fixtures());
    // A lock list to keep, and nothing laid to write it from.
    let unlaid = made_alone(
        work,
        &served,
        &locked_as(Lock::default(), Mode::Kept),
        Behaviour::Nothing,
    )
    .expect_err("refused");
    assert_eq!(
        unlaid.to_string(),
        "the recipe laid no environment to hold to the lock list for sysroot"
    );
    // The recipe's refusal, its own.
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
    let fetcher = atomos_oci::fetch::Fetcher::alone(Checked::Not(Unchecked::TestAuthority));
    // The build machine's mirror of the archive: the test archive.
    let mirrors = Mirrors::network().named("debian", &served.root());
    let download = |url: &str, most: u64| {
        fetcher
            .bytes(url, most)
            .map_err(atomos_engine::upstream::Unfetched::from)
    };
    let means = Means {
        registry: &registry,
        cache: &cache,
        sandbox: &sandbox,
        download: &download,
        mirrors: &mirrors,
        files: &fetcher,
        room: ROOM,
    };
    assert!(format!("{means:?}").starts_with("Means"));
    let refused = standalone::build(
        &locked_as(Lock::default(), Mode::Kept),
        &means,
        |facility| {
            let signed = facility.sign_module(b"\x7fELF module");
            let refusal = signed.expect_err("no key here");
            assert!(refusal.0.contains("signs no module"), "{}", refusal.0);
            // A source whose key the base line does not carry: refused by
            // the line before anything is fetched, as an image's build
            // refuses it.
            let uncarried: atomos_recipe::source::Source = atomos_yaml::read(&format!(
                "url: https://example.org/nothing.tar.gz\nsha256: {zeros}\nsize: 1\n\
                 checksums:\n  url: https://example.org/nothing.sha256.asc\n  key:\n    \
                 file: nothing.asc\n    sha256: {zeros}\n",
                zeros = "00".repeat(32)
            ))
            .expect("a source");
            let released =
                atomos_recipe::value::Moment::try_from("2026-12-03T21:12:12Z".to_owned())
                    .expect("a moment");
            let unpinned = facility
                .source(&uncarried, ("nothing-1", &released))
                .expect_err("a source the line holds no key of is refused");
            assert!(
                unpinned.0.contains(
                    "https://example.org/nothing.tar.gz: the line carries no key nothing.asc"
                ),
                "{}",
                unpinned.0
            );
            environments_refused(facility);
            Err::<(), _>(Refused::sandboxed(RECIPE, "building", refusal))
        },
    )
    .expect_err("the recipe's refusal");
    assert!(
        atomos_error::said(&refused)
            .contains("building: a recipe built outside an image signs no module"),
        "{}",
        atomos_error::said(&refused)
    );
    // A lock list to hold to that names no state of the archive.
    let unheard = standalone::build(&locked_as(Lock::default(), Mode::Held), &means, |_| Ok(()))
        .expect_err("no state to hold to");
    assert!(
        matches!(unheard, Error::Archive(_))
            && atomos_error::said(&unheard).contains("names no state of the archive"),
        "{}",
        atomos_error::said(&unheard)
    );
}

/// Inside a recipe: an environment of a package the archive lacks is the
/// build's refusal, and a laying's refusal stays the laying's own.
fn environments_refused(facility: &dyn Facility) {
    let laying = |into: &mut Build<'_>, variant: Variant, _: &[String]| {
        common::offline::lay(into, variant, false)
    };
    let unresolved = facility
        .kept_environment(
            (&["no-such-package".to_owned()], &[(RECIPE, [1; 32])]),
            &laying,
        )
        .expect_err("a package the archive lacks");
    assert!(
        atomos_error::said(&unresolved).contains("the environment a recipe builds in"),
        "{}",
        atomos_error::said(&unresolved)
    );
    let refusing = |_: &mut Build<'_>, _: Variant, _: &[String]| {
        Err(Refused::sandboxed(
            RECIPE,
            "laying",
            atomos_modulekit::sandbox::Refusal("no archive here".to_owned()),
        ))
    };
    let unlaid = facility
        .kept_environment((&[], &[(RECIPE, [2; 32])]), &refusing)
        .expect_err("the laying's refusal");
    assert!(
        atomos_error::said(&unlaid).contains("laying: no archive here"),
        "the laying's refusal, its own: {}",
        atomos_error::said(&unlaid)
    );
}

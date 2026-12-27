// SPDX-License-Identifier: Apache-2.0

//! The image programs built in an environment of their own
//! ([`atomos_engine::programs`], decision 0045), reaching no network: the
//! environment laid from the test archive on the loopback, verified against
//! its own key, by dpkg in the build sandbox with the subordinate ids mapped
//! as in production; a toolchain project of the test's own, whose release is
//! signed by a key the test pins and whose `cargo` stands in for Rust's; and
//! a crate served as crates.io serves one; and a workspace of one crate,
//! whose revision the test states as the tooling would
//! (`tests/fixtures/programs/`, made by its `make-fixtures.sh`).
//!
//! The stand-in cargo compiles nothing: it writes what it was given after
//! every program it makes. So what is asked is what the compile is given,
//! which a real compile's bytes follow -- that it ran in a namespace of its
//! own, never as the machine's root; given the processor's flags of the
//! workspace's `.cargo/config.toml` through cargo's home, and nothing else of
//! that file nor of what a build does not read; given the archive's date as
//! `SOURCE_DATE_EPOCH` and the revision stated, for every program to say;
//! every path
//! where a release is built; every program out, with what it links found in
//! the environment (that everything else is taken away is the command the
//! build ends with, which the unit tests hold); and given the same
//! again from the lock list the first build leaves. That a real compile of
//! the same inputs is the same bytes is `atomos-modules`' `programs_built`,
//! behind the network. And that a program needing a library the environment
//! lacks is refused, and a workspace that cannot be built is said before
//! anything is fetched.
//!
//! This test binary is both halves of the sandbox, as `tests/offline.rs` is:
//! run with the sentinel it is the inside, and without it the test.

mod common;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;

use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::programs::{self, Built, Inputs, Means, STAGES};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::sandbox::Sandbox;
use atomos_engine::upstream::Unfetched;
use atomos_modulekit::build::Build;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::{Content, Entry};
use atomos_testkit::served::Served;

use common::offline::{Installs, ROOM, Seen, fixtures};

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// Where the test's toolchain project releases.
const RELEASES: &str = "https://rust.test/dist";

/// Where the test's crates are served.
const CRATES: &str = "https://crates.test/crates";

/// The busybox applets the stand-in cargo and the build's own commands run,
/// beside the shell and dpkg the test archive's busybox links.
const APPLETS: [&str; 4] = ["cat", "install", "mkdir", "rm"];

/// What the stand-in cargo writes after every program, before what it was
/// given.
const GIVEN: &[u8] = b"\n-- given to cargo --\n";

/// The archive's state, as the test archive's `InRelease` dates it
/// (Thu, 01 Oct 2026 00:00:00 UTC): what every program in the sandbox is
/// given as `SOURCE_DATE_EPOCH` (Q-277).
const EPOCH: &str = "1790812800";

/// The revision the test states the workspace is, as `ci/revision.py`
/// states a clean one.
const COMMIT: &str = "7d6ca9a5fba5136ca01cf9e01841ccc61f334bbf";

/// The day the test states it was committed.
const COMMIT_DATE: &str = "2026-11-27";

/// A test, given the directory it may work in.
type Test = fn(&Path);

/// Every test, by what it shows.
const TESTS: &[(&str, Test)] = &[
    (
        "the compile runs in a namespace of its own, is given the processor's flags and the \
         archive's date, and is given the same again from the lock list",
        built_and_built_again,
    ),
    (
        "a program needing a library the environment lacks is refused",
        linked_from_elsewhere,
    ),
    (
        "a workspace without its lock file is refused before anything is fetched",
        without_a_lock_file,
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
    // The line the pipeline counts, in the shape the harness would have
    // printed it.
    let verdict = if failed == 0 { "ok" } else { "FAILED" };
    println!("test result: {verdict}. {passed} passed; {failed} failed;");
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Whoever watches the stages, writing down each as it begins and ends.
#[derive(Default)]
struct Told(Mutex<Vec<String>>);

impl Progress for Told {
    fn began(&self, stage: usize) {
        self.0.lock().expect("held").push(format!("began {stage}"));
    }
    fn ended(&self, stage: usize, how: Ended) {
        assert_eq!(how, Ended::Done, "a stage of the programs' build runs");
        self.0.lock().expect("held").push(format!("ended {stage}"));
    }
}

/// A file of the test's toolchain project or its crates, by its address;
/// anything else from the network -- the loopback, where the archive is.
fn fetched_or_served(url: &str, most: u64) -> Result<Vec<u8>, Unfetched> {
    let fixture = url
        .strip_prefix("https://rust.test/")
        .or_else(|| url.strip_prefix("https://crates.test/"));
    match fixture {
        Some(path) => {
            let at = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/programs")
                .join(path);
            std::fs::read(at).map_err(|why| Unfetched::Unkept {
                url: url.to_owned(),
                why,
            })
        }
        // At most `most` bytes, as a build fetches a package of its size.
        None => atomos_oci::fetch::Fetcher::default()
            .bytes(url, most)
            .map_err(Unfetched::from),
    }
}

/// What the environment is given besides the test archive's root, in place
/// of the compiler and the libraries' development files: the package with a
/// maintainer script.
const ENVIRONMENT: [&str; 1] = ["greeting"];

/// The environment, as `atomos_modules::apt::lay_environment` lays it, of the
/// test archive's: its root and [`ENVIRONMENT`], the applets the commands
/// run, and `stand_in`, the program the stand-in cargo makes every program
/// of, where there is one.
fn laid(
    build: &mut Build<'_>,
    names: &[String],
    stand_in: Option<&[u8]>,
) -> Result<(), atomos_modulekit::module::Error> {
    assert_eq!(names, ENVIRONMENT, "what the environment is given");
    common::offline::lay(build, programs::VARIANT, false)?;
    common::offline::install(build, names)?;
    let tree = |error| {
        atomos_modulekit::module::Error::tree(
            atomos_modulekit::module::ModuleId::new("programs"),
            "the stand-ins",
            error,
        )
    };
    for applet in APPLETS {
        let link = Entry {
            content: Content::Symlink("busybox".to_owned()),
            ..Entry::file("", 0o777)
        };
        build
            .image
            .put(&format!("/usr/bin/{applet}"), link)
            .map_err(tree)?;
    }
    if let Some(program) = stand_in {
        build
            .image
            .write("/etc/stand-in/program", program, 0o755)
            .map_err(tree)?;
    }
    Ok(())
}

/// The programs of the workspace at `workspace`, built in `work` with the
/// test archive `served` laid as `locking` says, `stand_in` the program every
/// one is made of where it is not busybox; and what was said of the stages.
fn compiled(
    (work, workspace): (&Path, &Path),
    served: &Served,
    locking: &Locking,
    stand_in: Option<&[u8]>,
) -> (Result<Built, programs::Error>, Vec<String>) {
    let registry = common::registry(
        vec![Box::new(Installs {
            components: &["main"],
            names: &[],
            reference: false,
            seen: Seen::default(),
            room: ROOM,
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
    let pin = String::from_utf8(common::fixture("programs", "release-key.pin")).expect("text");
    let key = common::fixture("programs", "release-key.asc");
    let project = programs::toolchain::Project {
        releases: RELEASES,
        key: &key,
        pin: pin.trim(),
    };
    let told = Told::default();
    let lay = |build: &mut Build<'_>, variant: Variant, names: &[String]| {
        assert_eq!(variant, programs::VARIANT, "the variant laid");
        laid(build, names, stand_in)
    };
    let revision = stated();
    let built = programs::build(
        &Inputs {
            workspace,
            locking,
            toolchain: &project,
            crates: CRATES,
            environment: &ENVIRONMENT,
            revision: Some(&revision),
            uncommitted: programs::workspace::Uncommitted::Refused,
        },
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &fetched_or_served,
            // The build machine's mirror of the archive: the test archive.
            mirrors: &atomos_engine::mirror::Mirrors::network().named("debian", &served.root()),
            packages: &atomos_oci::fetch::Fetcher::default(),
            lay: &lay,
            progress: &told,
        },
    );
    let told = told.0.into_inner().expect("held");
    (built, told)
}

/// The revision the test states, as the tooling states a clean one.
fn stated() -> programs::workspace::Revision {
    programs::workspace::Revision {
        commit: COMMIT.to_owned(),
        date: COMMIT_DATE.to_owned(),
    }
}

/// The fixtures' workspace, unpacked into `at` -- without its lock file,
/// where `locked` says so.
fn workspace(at: &Path, locked: bool) -> std::path::PathBuf {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/programs");
    let root = at.join("workspace");
    let archive = std::fs::File::open(fixtures.join("workspace.tar")).expect("the work tree");
    let mut tar = atomos_archive_read::tar::Reader::new(archive);
    while let Some(member) = tar.next_member().expect("a member") {
        let path = root.join(String::from_utf8(member.name).expect("a name"));
        match member.kind {
            atomos_archive::tar::Kind::Directory => {
                std::fs::create_dir_all(&path).expect("a folder");
            }
            atomos_archive::tar::Kind::Regular => {
                let bytes = tar.contents(member.size).expect("its bytes");
                std::fs::write(&path, bytes).expect("written");
            }
            other => panic!("{other:?} in the workspace"),
        }
    }
    if !locked {
        std::fs::remove_file(root.join("Cargo.lock")).expect("removed");
    }
    root
}

/// What the stand-in cargo was given, as it wrote it after `program`.
fn given(program: &[u8]) -> String {
    let at = program
        .windows(GIVEN.len())
        .rposition(|window| window == GIVEN)
        .expect("what the stand-in was given");
    String::from_utf8(program[at + GIVEN.len()..].to_vec()).expect("text")
}

/// What a build came to, said whole (§5d rule 39): its error with every
/// cause, or that it built.
fn outcome(built: &Result<Built, programs::Error>) -> String {
    built
        .as_ref()
        .map_or_else(|error| atomos_error::said(error), |_| "built".to_owned())
}

fn built_and_built_again(work: &Path) {
    let served = Served::start(&fixtures());
    let first = work.join("first");
    let workspace = workspace(work, true);
    let (built, told) = compiled(
        (&first, &workspace),
        &served,
        &common::offline::kept(Lock::default(), programs::LOCKED_AS),
        None,
    );
    let built = built.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let every: Vec<String> = (0..STAGES.len())
        .flat_map(|stage| [format!("began {stage}"), format!("ended {stage}")])
        .collect();
    assert_eq!(told, every, "every stage began and ended, in order");

    in_a_namespace_of_its_own(&built, work);
    given_what_a_release_is_built_with(&built);

    assert_eq!(
        built
            .programs
            .iter()
            .map(|program| program.name)
            .collect::<Vec<_>>(),
        programs::shipped()
    );
    for program in &built.programs {
        // What the stand-in made them of: the environment's static busybox,
        // and what it was given.
        assert_eq!(program.bytes, built.programs[0].bytes, "{}", program.name);
        let read = atomos_image::elf::read(&program.bytes).expect("a program");
        assert_eq!(read.interpreter, None, "{}: static", program.name);
        assert!(program.links.is_empty(), "{}: static", program.name);
    }
    assert_eq!(built.toolchain.0, "1.100.1");
    assert_eq!(
        built.toolchain.1,
        common::sha256(&common::fixture(
            "programs",
            "dist/channel-rust-1.100.1.toml"
        ))
    );
    assert_eq!(built.crates, 1);
    assert_eq!(built.source.digest.len(), 64);
    of_the_revision_stated(&built);
    let names: Vec<&str> = built
        .environment
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "atomos-test-boot",
            "base-files",
            "base-passwd",
            "busybox",
            "greeting",
            "init-system-helpers"
        ]
    );
    assert!(built.warnings.is_empty(), "{:?}", built.warnings);

    // The lock list it leaves pins the archive's state and the environment,
    // and a second build held to it -- in a store and a sandbox of its own --
    // makes the same programs, byte for byte, and leaves it as it was.
    let lock = built.lock.clone().expect("a lock list kept");
    assert!(lock.state().is_some(), "the archive's state");
    let pinned: Vec<&str> = lock
        .pinned_for(programs::LOCKED_AS)
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(pinned, names);
    let held = Locking {
        mode: Mode::Held,
        ..common::offline::kept(lock, programs::LOCKED_AS)
    };
    let (again, _) = compiled((&work.join("second"), &workspace), &served, &held, None);
    let again = again.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        again.programs, built.programs,
        "the same inputs given to the compile, and the same programs made of them"
    );
    assert_eq!(again.source, built.source);
    assert_eq!(again.environment, built.environment);
    assert!(
        again.lock.is_none(),
        "a build held to its lock list writes none back"
    );
}

/// That `built` was compiled as root of a namespace of its own: the person
/// building, `work`'s owner, whom the namespace maps to its root, is not the
/// machine's.
fn in_a_namespace_of_its_own(built: &Built, work: &Path) {
    let ours = std::fs::metadata(work).expect("this test's directory");
    for (map, id) in [
        (&built.mapped.uid_map, ours.uid()),
        (&built.mapped.gid_map, ours.gid()),
    ] {
        let first: Vec<&str> = map.split_whitespace().take(2).collect();
        assert_eq!(first, ["0", id.to_string().as_str()], "{map}");
        assert!(
            map.lines()
                .all(|line| line.split_whitespace().nth(1) != Some("0")),
            "never the machine's root: {map}"
        );
    }
}

/// That the compile of `built` was given the processor's flags of the
/// workspace's .cargo/config.toml, through cargo's home, beside the crates
/// where cargo unpacks crates.io's; the archive's date; the paths a release
/// is built at.
fn given_what_a_release_is_built_with(built: &Built) {
    let given = given(&built.programs[0].bytes);
    for said in [
        format!("SOURCE_DATE_EPOCH: {EPOCH}"),
        format!("ATOMOS_COMMIT: {COMMIT}\nATOMOS_COMMIT_DATE: {COMMIT_DATE}\n"),
        "--locked --offline --manifest-path /atomos/Cargo.toml".to_owned(),
        "directory = \"/cargo/registry/src/index.crates.io-1949cf8c6b5b557f\"".to_owned(),
        format!(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu={}\"]",
            atomos_hardware::level::BASELINE.word()
        ),
        format!(
            "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march={}\"",
            atomos_hardware::level::BASELINE.word()
        ),
        "[net]\noffline = true".to_owned(),
    ] {
        assert!(given.contains(&said), "{said}, in:\n{given}");
    }
}

/// That `built` records the revision stated, beside the digest of what was
/// read.
fn of_the_revision_stated(built: &Built) {
    assert_eq!(built.source.revision, Some(stated()));
    assert_eq!(built.source.digest.len(), 64);
}

fn linked_from_elsewhere(work: &Path) {
    let served = Served::start(&fixtures());
    // A program of this machine's, linked against its C library: what a
    // compile that reached the machine's libraries would have made.
    let dynamic = std::fs::read(std::env::current_exe().expect("this binary")).expect("read");
    let (built, _) = compiled(
        (work, &workspace(work, true)),
        &served,
        &common::offline::kept(Lock::default(), programs::LOCKED_AS),
        Some(&dynamic),
    );
    let Err(programs::Error::Unloadable {
        program,
        why: atomos_image::elf::Unmet::Interpreter { interpreter, .. },
    }) = built
    else {
        panic!("refused otherwise: {}", outcome(&built));
    };
    assert_eq!(program, "atomos-connection-table");
    assert_eq!(
        interpreter, "/lib64/ld-linux-x86-64.so.2",
        "its loader, first"
    );
}

fn without_a_lock_file(work: &Path) {
    let served = Served::start(&fixtures());
    let copied = workspace(work, false);
    let (built, told) = compiled(
        (work, &copied),
        &served,
        &common::offline::kept(Lock::default(), programs::LOCKED_AS),
        None,
    );
    let Err(programs::Error::Workspace { path, .. }) = built else {
        panic!("refused otherwise: {}", outcome(&built));
    };
    assert_eq!(path, copied.join("Cargo.lock"));
    assert_eq!(told, ["began 0"], "nothing after the workspace");
    assert_eq!(
        served.fetched("dists/trixie/InRelease"),
        0,
        "nothing fetched"
    );
}

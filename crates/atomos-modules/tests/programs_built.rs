// SPDX-License-Identifier: Apache-2.0

//! The image programs built for real ([`atomos_engine::programs`], decision
//! 0045): this workspace's `atomos-dyndns`, `atomos-init`, `atomos-keyring`,
//! `atomos-pools` and `atomos-testd`, compiled by the Rust project's own
//! toolchain -- the release `rust-toolchain.toml` names, held to its release
//! key -- against the crates `Cargo.lock` pins, in a Debian trixie
//! environment the package module lays in the real build sandbox, in a user
//! namespace.
//!
//! - **In a namespace of its own**: the compile ran as root of a namespace
//!   that maps the person running this test, never the machine's root, in
//!   its `uid_map` and its `gid_map` alike.
//! - **For the processor of §5**: every program holds instructions only
//!   x86-64-v3 has (BMI2's), as `objdump` reads them: the flags of the
//!   workspace's `.cargo/config.toml` reached the compile.
//! - **Built where a release is**: no program names this checkout's place
//!   or this machine's home; each names its crates where cargo unpacks
//!   crates.io's, below the neutral `/cargo` of `data/release-paths`.
//! - **Nothing of this machine's linked**: every library a program needs,
//!   as `readelf` says them, is one the environment holds, found where the
//!   loader looks; none carries a search path of its own; each starts by
//!   Debian's loader.
//! - **Reproducible**: a second build, held to the lock list the first one
//!   left, in a store, a sandbox and a pool of packages of its own, makes
//!   every program again, byte for byte.
//!
//! Behind the `network` feature: it fetches Debian's packages, Rust's
//! toolchain and every crate `Cargo.lock` pins, and each build compiles for
//! minutes. Like the apt test, this binary is **both halves** -- run with the
//! sentinel it is the inside of a sandbox -- so it has a `main` rather than
//! the usual harness; and it asks `readelf` and `objdump`.
//!
//! - **Saying the revision stated**: every program carries the revision the
//!   tooling stated in `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`
//!   (`ci/revision.py`, decision 0068), or `unknown` where none was.
//!
//! The work tree is built as it is, stated clean or not, so that the test
//! runs before a change is committed; what it built is said beside the
//! revision stated.

use std::path::Path;
use std::process::ExitCode;

use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::programs::{self, Built, Inputs, Means, Program};
use atomos_engine::store::Cache;
use atomos_engine::upstream::Unfetched;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// The loader every program starts by: Debian's, for x86-64.
const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

/// The workspace's manifest: the workspace is this repository, the folder
/// it is in.
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");

/// What else of the repository a build of the programs reads: named one by
/// one, so that a change to any of them is one this test is run for.
const READ: [&str; 4] = [
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../rust-toolchain.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../.cargo/config.toml"),
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"),
];

/// The workspace: the folder of [`MANIFEST`], which holds what [`READ`]
/// names.
fn workspace() -> std::path::PathBuf {
    for path in READ {
        assert!(Path::new(path).exists(), "the workspace holds {path}");
    }
    Path::new(MANIFEST)
        .parent()
        .expect("the workspace's folder")
        .to_owned()
}

/// The revision the tooling stated for this run, where it stated one:
/// `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, as `ci/revision.py` writes them.
fn stated() -> Option<programs::workspace::Revision> {
    Some(programs::workspace::Revision {
        commit: std::env::var("ATOMOS_COMMIT").ok()?,
        date: std::env::var("ATOMOS_COMMIT_DATE").ok()?,
    })
}

/// What every program says after its version: the revision stated, as
/// `atomos-version` says it -- the commit and its time, whole -- or
/// `unknown`.
fn says() -> String {
    stated().map_or_else(
        || "(unknown)".to_owned(),
        |revision| format!("({} {})", revision.commit, revision.date),
    )
}

/// A file from the network, of at most `most` bytes, as a build fetches one.
fn downloaded(url: &str, most: u64) -> Result<Vec<u8>, Unfetched> {
    atomos_oci::fetch::Fetcher::default()
        .bytes(url, most)
        .map_err(Unfetched::from)
}

/// The programs, built in a store, a sandbox and a pool of packages under
/// `at`, taking the lock list as `locking` says.
fn built_into(at: &Path, locking: &Locking) -> Built {
    std::fs::create_dir_all(at).expect("a place");
    let registry = atomos_modules::registry().expect("the standard library");
    let cache = Cache::at(at).expect("a store");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        at.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    let workspace = workspace();
    programs::build(
        &Inputs {
            workspace: &workspace,
            locking,
            toolchain: &programs::toolchain::RUST,
            crates: programs::vendored::CRATES,
            revision: stated().as_ref(),
            uncommitted: programs::workspace::Uncommitted::Allowed,
        },
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &downloaded,
            packages: &atomos_oci::fetch::Fetcher::default(),
            lay: &atomos_modules::apt::lay_environment,
            progress: &atomos_engine::progress::Silent,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    the_image_programs_are_built_in_trixie_in_a_namespace_linking_nothing_else_the_same_twice();
    println!(
        "ok: the image programs are built in trixie, in a namespace, linking nothing else, the \
         same twice"
    );
    // libtest's summary, which the stages count a run's tests by: a run
    // that says none counts as one that ran nothing.
    println!("test result: ok. 1 passed; 0 failed;");
    ExitCode::SUCCESS
}

/// The claims, each an assertion: a failed one ends the test with what it
/// found.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn the_image_programs_are_built_in_trixie_in_a_namespace_linking_nothing_else_the_same_twice() {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let kept = Locking {
        lock: Lock::default(),
        image: programs::LOCKED_AS.to_owned(),
        mode: Mode::Kept,
        current: None,
    };
    let started = std::time::Instant::now();
    let first = built_into(&root.path().join("first"), &kept);
    println!("built once: {:.1?}", started.elapsed());
    assert_eq!(
        first
            .programs
            .iter()
            .map(|program| program.name)
            .collect::<Vec<_>>(),
        programs::shipped()
    );
    assert!(first.warnings.is_empty(), "{:?}", first.warnings);

    // In trixie: the environment's base-files is Debian 13's.
    let base_files = first
        .environment
        .iter()
        .find(|package| package.name == "base-files")
        .expect("the environment holds base-files");
    assert!(
        base_files.version.starts_with("13"),
        "{}",
        base_files.version
    );

    in_a_namespace_of_its_own(&first, root.path());

    // Each program for the processor, built where a release is, linking
    // only what the environment holds.
    let checkout = workspace().canonicalize().expect("the checkout");
    let home = std::env::var("HOME").expect("a home");
    let mut named = 0;
    let says = says();
    for program in &first.programs {
        assert!(
            program
                .bytes
                .windows(says.len())
                .any(|window| window == says.as_bytes()),
            "{} says {says}",
            program.name
        );
        let file = root.path().join(program.name);
        std::fs::write(&file, &program.bytes).expect("written");
        for_x86_64_v3(program, &file);
        named += built_where_a_release_is(program, &checkout, &home);
        linking_only_the_environment(program, &file);
    }

    assert!(
        named > 0,
        "no program names a crate: the paths are not read"
    );

    // A second build, held to the lock list the first left, in a store of
    // its own: the same programs.
    let held = Locking {
        lock: first.lock.clone().expect("the lock list it left"),
        image: programs::LOCKED_AS.to_owned(),
        mode: Mode::Held,
        current: None,
    };
    let started = std::time::Instant::now();
    let second = built_into(&root.path().join("second"), &held);
    println!(
        "built again, held to the lock list: {:.1?}",
        started.elapsed()
    );
    for (once, twice) in first.programs.iter().zip(&second.programs) {
        assert!(
            once.bytes == twice.bytes,
            "{} differs between two builds",
            once.name
        );
    }
    assert_eq!(first.toolchain, second.toolchain);
    assert_eq!(first.environment, second.environment);
    assert_eq!(first.source, second.source);
    println!(
        "toolchain {} ({}), {} crates, {} packages, source {}, stated {}",
        first.toolchain.0,
        first.toolchain.1,
        first.crates,
        first.environment.len(),
        first.source.digest,
        says,
    );
}

/// That `built` was compiled in a namespace of its own: root inside is the
/// person running this, `work`'s owner, in both maps, and no range outside
/// holds the machine's root.
fn in_a_namespace_of_its_own(built: &Built, work: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let owner = std::fs::metadata(work).expect("this test's directory");
    assert_ne!(owner.uid(), 0, "run as a person, as a build runs");
    for (map, id) in [
        (&built.mapped.uid_map, owner.uid()),
        (&built.mapped.gid_map, owner.gid()),
    ] {
        assert!(
            map.lines()
                .all(|line| line.split_whitespace().nth(1) != Some("0")),
            "never the machine's root: {map}"
        );
        let mapped: Vec<&str> = map.split_whitespace().collect();
        assert_eq!(
            mapped.get(..2),
            Some(&["0", id.to_string().as_str()][..]),
            "{map}"
        );
    }
}

/// That `program`, written to `file`, is built for x86-64-v3: it holds
/// BMI2's shifts and rotations, which a compile for the baseline never
/// emits.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn for_x86_64_v3(program: &Program, file: &Path) {
    // For x86-64-v3: BMI2's shifts and rotations, which a compile for
    // the baseline never emits.
    let disassembled = objdump(file);
    let bmi2 = disassembled
        .lines()
        .filter(|line| {
            [
                "shlx", "shrx", "sarx", "rorx", "bzhi", "pdep", "pext", "mulx",
            ]
            .iter()
            .any(|instruction| line.split_whitespace().any(|word| word == *instruction))
        })
        .count();
    println!("{}: {bmi2} instructions only x86-64-v3 has", program.name);
    assert!(bmi2 > 0, "{} is built for the baseline", program.name);
}

/// How many crates `program` names, each by the path a release is built
/// at; and that it names no place of this machine's, `checkout` and `home`.
fn built_where_a_release_is(program: &Program, checkout: &Path, home: &str) -> usize {
    let text = String::from_utf8_lossy(&program.bytes);
    for local in [checkout.to_string_lossy().as_ref(), home] {
        assert!(!text.contains(local), "{} names {local}", program.name);
    }
    // Each crate it names, by the path a release is built at.
    let crates = text.matches("/registry/src/").count();
    assert_eq!(
        text.matches("/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/")
            .count(),
        crates,
        "{} names a crate elsewhere than where cargo unpacks crates.io's",
        program.name
    );
    crates
}

/// That what `program`, written to `file`, links, as readelf says it, the
/// environment holds: each name among the libraries the build found where
/// the loader looks, Debian's loader first, and no search path of its own.
fn linking_only_the_environment(program: &Program, file: &Path) {
    let dynamic = readelf(&["-d"], file);
    assert!(
        !dynamic.contains("(RPATH)") && !dynamic.contains("(RUNPATH)"),
        "{}: a search path of its own\n{dynamic}",
        program.name
    );
    let interpreter = readelf(&["-l"], file);
    assert!(
        interpreter.contains(&format!("[Requesting program interpreter: {LOADER}]")),
        "{}: {interpreter}",
        program.name
    );
    assert!(
        program
            .links
            .iter()
            .any(|link| link.ends_with("ld-linux-x86-64.so.2")),
        "{}: {:?}",
        program.name,
        program.links
    );
    for needed in dynamic
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .filter_map(|line| line.split('[').nth(1)?.strip_suffix(']'))
    {
        assert!(
            program
                .links
                .iter()
                .any(|link| link.rsplit('/').next() == Some(needed)),
            "{} needs {needed}, which the environment does not hold: {:?}",
            program.name,
            program.links
        );
    }
}

/// What `readelf` says of `file`, asked with `flags`.
fn readelf(flags: &[&str], file: &Path) -> String {
    let output = atomos_testkit::run::command("readelf")
        .args(flags)
        .arg("-W")
        .arg(file)
        .output()
        .expect("readelf runs");
    assert!(output.status.success(), "readelf {flags:?}");
    String::from_utf8(output.stdout).expect("text")
}

/// What `objdump` disassembles of `file`'s code.
fn objdump(file: &Path) -> String {
    let output = atomos_testkit::run::command("objdump")
        .args(["-d", "--no-show-raw-insn", "-M", "att"])
        .arg(file)
        .output()
        .expect("objdump runs");
    assert!(output.status.success(), "objdump -d");
    String::from_utf8(output.stdout).expect("text")
}

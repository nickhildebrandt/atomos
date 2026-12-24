// SPDX-License-Identifier: Apache-2.0

//! Every example project built again from its cache runs no step (roadmap
//! M15.90): where it was built, and from a fresh checkout of it more than
//! an hour later, its records gone, as a CI's job builds it with a cache
//! it keeps (measurement 0204).
//!
//! The oracle is the build's own record, independent of any bench: each
//! step of every machine says whether it came from the cache, and the
//! summary says how many ran. A step key that is not stable between two
//! builds of unchanged input runs its step again and every step after it;
//! a cache that takes what a later machine of the command asks for runs
//! that machine's steps again (measurement 0204's cause).
//!
//! Beside the steps, two more count gates of `ci/budgets.tsv` (decision
//! 0279 section 4, STD-BUILD-01): what a warm build fetches, a machine --
//! the signed indexes of the archive's suites, asked on every build so
//! that a security update reaches it (docs/build/cache.md), and nothing
//! else (rows warm-fetches-*); and what the cache keeps of its steps once
//! the project is built from the fresh checkout -- the set its records
//! reach, and nothing beside it (BT-6, rows warm-store-*).

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::{Path, PathBuf};

use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::shared_with_every_test;
use crate::acceptance::building::{every_program, signing_keys};
use crate::acceptance::vaulted::ADMINISTRATOR_KEY;
use crate::common::summary::report_line;

/// The examples, `examples/` of the checkout.
const EXAMPLES: &str = "../../examples";

/// How an example is built from a checkout of it: the project, every
/// machine in one command; or a machine whose image keeps no state, with
/// the settings that bind its networks (docs/cli.md, `--settings`).
#[derive(Debug, Clone, Copy)]
enum Invocation {
    /// `atomos build` of the project: every machine of it, one after
    /// another, the cache collected after the last.
    Project,
    /// `atomos build <machine> --settings <file>`.
    Machine {
        /// The machine, by its name.
        name: &'static str,
        /// The settings file's text.
        settings: &'static str,
    },
}

/// Every example and how it is built from a checkout -- each directory of
/// [`EXAMPLES`] once, which [`every_example_is_built_or_said_why_not`]
/// holds to the checkout.
const BUILT: [(&str, Invocation); 4] = [
    ("ci", Invocation::Project),
    ("laptop-desktop", Invocation::Project),
    (
        "lobby",
        Invocation::Machine {
            name: "kiosk01",
            settings: "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
                       52:54:00:00:10:01\n    tagged: false\n",
        },
    ),
    ("office", Invocation::Project),
];

/// The examples a checkout does not build, and why: each a defect of the
/// example's own, with the roadmap row that mends it.
const NOT_FROM_A_CHECKOUT: [(&str, &str); 1] = [(
    "studio",
    "its router names the public half of a key the project's vault makes, which needs an \
     administrator, and with one admitted its files leave `updates.reachable_from` unwritten \
     (research performance-2026-12 section 12.9): roadmap M15.91",
)];

#[test]
fn every_example_is_built_or_said_why_not() {
    // Technique: a registry held to what it registers. Oracle: the
    // checkout's `examples/`, each directory a project.
    let mut named: Vec<&str> = BUILT
        .iter()
        .map(|(example, _)| *example)
        .chain(NOT_FROM_A_CHECKOUT.iter().map(|(example, _)| *example))
        .collect();
    named.sort_unstable();
    assert_eq!(named, examples());
}

#[test]
fn every_example_built_again_runs_no_step_where_it_was_built_and_from_a_fresh_checkout() {
    // Technique: state transition -- built, built again in place, built
    // again from a fresh checkout an hour later under a cap. Oracle: §13,
    // the same configuration's steps have the same keys, and the cache
    // serves every one a record or a build of the command reaches, or a
    // root of the project the command builds (docs/build/cache.md; the
    // coordinator's decision of 2026-12-22: the warm build stays warm with
    // a cap set and a checkout older than an hour).
    // The release tier's alone (ci/legacy.sh, RELEASE_TIER_TESTS): 352 s on
    // atomos-build8, most of it the examples' first builds (measurement
    // 0204).
    let at = workspace();
    for (example, built) in BUILT {
        let cache = at.join(example).join("cache");
        shared_with_every_test(&cache);
        let first = checked_out(&at.join(example).join("first"), example, None);
        let said = checkout_built(&first, (built, None), &cache);
        assert!(
            said.lines()
                .any(|line| line.contains("│ Steps") && !line.contains(" 0 run")),
            "{example}: the first build ran its steps:\n{said}"
        );
        // Again, where it was built: every root lives.
        let again = checkout_built(&first.checkout, (example, None), &first.cache);
        every_step_from_the_cache(example.name, &first.checkout, &again);
        fetched_within_the_bound(example.name, &again);
        every_machine_joined(&first.checkout);
        // A fresh checkout elsewhere, the first one gone with its records,
        // and more than the cache's hour since anything of it was used: the
        // project's files, its lock list and the keys a CI holds. Under a
        // cap, which has room made as the command's first build begins:
        // what no live root reaches goes then, but for what the project's
        // earlier checkout reached.
        let fresh = checked_out(
            &at.join(example.name).join("checkout"),
            &first.repository,
            Some(&first.checkout),
        );
        std::fs::remove_dir_all(&first.checkout).expect("the first checkout taken away");
        aged(&first.cache);
        let fresh_built = checkout_built(&fresh, (example, Some(CAP)), &first.cache);
        every_step_from_the_cache(example.name, &fresh, &fresh_built);
        fetched_within_the_bound(example.name, &fresh_built);
        kept_within_the_bound(example.name, &cache_shown(&first.cache));
        every_machine_joined(&fresh);
    }
}

/// An example's first build ([`built_once`]): where its files are as its
/// repository holds them, the checkout it was built in, the cache it was
/// built into, what it said, and whether any machine's record says a step
/// ran.
struct FirstBuild {
    /// The example's files as its repository holds them.
    repository: PathBuf,
    /// The checkout it was built in.
    checkout: PathBuf,
    /// The cache it was built into.
    cache: PathBuf,
    /// What the build said.
    said: String,
    /// Whether a record says a step of its machine ran, rather than came
    /// from the cache.
    steps_ran: bool,
}

/// The example `example` built once under `at`: checked out of its
/// repository ([`repository`]) with keys of the test's own
/// ([`checked_out`]), and built as its row says into a cache of its own --
/// which is not refused ([`checkout_built`]), and records each machine it
/// builds, by its name, with every file the record names beside it, the
/// one it names, and no other machine ([`every_machine_recorded`]).
fn built_once(at: &Path, example: Example) -> FirstBuild {
    let at = at.join(example.name);
    let cache = at.join("cache");
    shared_with_every_test(&cache);
    let repository = repository(&at, example);
    let checkout = checked_out(&at.join("first"), &repository, None);
    let said = checkout_built(&checkout, (example, None), &cache);
    every_machine_recorded(example, &checkout, &said);
    let steps_ran = build_records(&checkout)
        .iter()
        .flat_map(|record| recorded_steps(record))
        .any(|step| step["from_cache"] != true);
    FirstBuild {
        repository,
        checkout,
        cache,
        said,
        steps_ran,
    }
}

/// Every machine the build of the checkout at `project` wrote a record of
/// -- `<machine>.manifest.json` beside its file -- joined to the other
/// images of the run, signed with the db key the project keeps for it
/// ([`KEYS`]): every example machine built from the release's programs is
/// one build of what it shares with them (decision 0318).
fn every_machine_joined(project: &Path) {
    let mut joined = 0;
    for entry in std::fs::read_dir(project).expect("the checkout") {
        let path = entry.expect("an entry").path();
        let Some(machine) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".manifest.json"))
        else {
            continue;
        };
        crate::acceptance::concordance::joined_to_its_run(
            project,
            &project.join(KEYS).join(machine),
            &std::fs::read_to_string(&path).expect("the record"),
        );
        joined += 1;
    }
    assert!(joined > 0, "{}: no record of a machine", project.display());
}

#[test]
#[should_panic(expected = "beyond the bound")]
fn a_warm_build_that_fetched_more_than_the_archive_s_indexes_fails_the_gate() {
    // Technique: fault injection, the breaker of the warm build's fetch
    // gate (ci/budgets.tsv, its rows warm-fetches-*): a summary of a
    // machine that fetched nothing and one of a machine that fetched a
    // file more than the bound. Oracle: the gate's bound, the archive's
    // signed indexes alone.
    fetched_within_the_bound(
        "office",
        "\u{2502} Fetched          nothing, every file at hand                \u{2502}\n\
         \u{2502} Fetched          4 files, 151.2 KiB in 0.3 s, at most 3 connections at once \u{2502}\n",
    );
}

#[test]
#[should_panic(expected = "beyond the bound")]
fn a_cache_keeping_a_step_no_record_reaches_fails_the_gate() {
    // Technique: fault injection, the breaker of the store's count gate
    // (ci/budgets.tsv, its rows warm-store-*: = 0 entries, BT-6): the
    // place of the steps keeping an entry used lately that no root
    // reaches. Oracle: the gate's bound, the store the set the project's
    // records reach.
    let width = 120;
    let line = |text: &str| format!("\u{2502} {text:<inner$} \u{2502}\n", inner = width - 4);
    let rule =
        |(left, right): (char, char)| format!("{left}{}{right}\n", "\u{2500}".repeat(width - 2));
    let shown = [
        rule(('\u{250c}', '\u{2510}')),
        line("Cache  /var/cache/atomos"),
        rule(('\u{251c}', '\u{2524}')),
        line("files  nothing kept, nothing used lately, nothing the next collection takes"),
        line(
            "steps  31 entries, 4.0 MiB kept, 1 entry, 4.0 KiB used lately, nothing the next \
             collection takes",
        ),
        rule(('\u{2514}', '\u{2518}')),
    ]
    .concat();
    kept_within_the_bound("office", &shown);
}

#[test]
#[should_panic(expected = "steps ran again")]
fn a_warm_build_of_which_one_step_ran_fails_the_gate() {
    // Technique: fault injection, the breaker of the warm build's count
    // gate (ci/budgets.tsv, its rows warm-steps-*: = 0 steps): a record
    // whose one step did not come from the cache, and a summary that says
    // one ran. Oracle: the gate's bound, no step runs (decision 0279
    // section 4).
    let at = tempfile::tempdir().expect("a directory");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a machine");
    let held = atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32], [2; 16])
        .expect("held");
    let version = "20261224T1200Z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let record = atomos_engine::manifest::Manifest {
        steps: vec![atomos_engine::manifest::Step {
            module: "packages",
            summary: "Install packages".to_owned(),
            key: "a key".to_owned(),
            outcome: atomos_engine::miss::Outcome::Ran(atomos_engine::miss::Miss::Absent),
        }],
        ..atomos_engine::manifest::Manifest::of(
            &config,
            (moment, version),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        )
    };
    std::fs::write(at.path().join("gw.manifest.json"), record.json()).expect("a record");
    every_step_from_the_cache("office", at.path(), "│ Steps │ 1 run, 0 from the cache │\n");
}

/// Every entry of [`EXAMPLES`], by its name, sorted; each one a project.
fn examples() -> Vec<String> {
    let mut found: Vec<String> =
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(EXAMPLES))
            .expect("the examples")
            .map(|entry| entry.expect("an entry"))
            .map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    entry.path().join(atomos_config::project::FILE).is_file(),
                    "{name} in {EXAMPLES} is a project"
                );
                name
            })
            .collect();
    found.sort_unstable();
    found
}

/// The example `example` checked out into `at`: its files, and from
/// `kept` -- an earlier checkout -- the lock list a build wrote and the
/// keys every machine signs with, as a repository and a CI keep them; or,
/// with none, keys of the test's own for every machine.
fn checked_out(at: &Path, example: &str, kept: Option<&Path>) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(EXAMPLES)
        .join(example);
    copied_with_permissions(&source, at);
    match kept {
        Some(kept) => {
            std::fs::copy(kept.join(LOCK), at.join(LOCK)).expect("the lock list, kept");
            copied_with_permissions(&kept.join(KEYS), &at.join(KEYS));
        }
        None => {
            for entry in std::fs::read_dir(at).expect("the checkout") {
                let name = entry.expect("an entry").file_name();
                if let Some(machine) = name.to_string_lossy().strip_suffix(".atomos.yaml") {
                    signing_keys(&at.join(KEYS).join(machine));
                }
            }
        }
    }
    at.to_owned()
}

/// The cap the build from a fresh checkout is under: far above what an
/// example takes, so that only what no root reaches would go.
const CAP: &str = "1024GiB";

/// The project's lock list, beside its file (docs/cli.md, "Taken from the
/// lock list").
const LOCK: &str = "atomos.project.lock";

/// The project's keys, a directory a machine beside its file.
const KEYS: &str = "atomos.project.keys";

/// The directory `from` copied to `to`, a directory made for it: every
/// file and directory under it, each with its permissions -- a keys
/// directory stays its owner's alone.
fn copied_with_permissions(from: &Path, to: &Path) {
    let mut directories = vec![(from.to_owned(), to.to_owned())];
    while let Some((from, to)) = directories.pop() {
        std::fs::create_dir_all(&to).expect("a directory for the copy");
        for entry in std::fs::read_dir(&from).expect("a directory to copy") {
            let entry = entry.expect("an entry");
            let into = to.join(entry.file_name());
            if entry.file_type().expect("its kind").is_dir() {
                directories.push((entry.path(), into));
            } else {
                std::fs::copy(entry.path(), &into).expect("a file copied");
            }
        }
        let permissions = std::fs::metadata(&from)
            .expect("the directory")
            .permissions();
        std::fs::set_permissions(&to, permissions).expect("its permissions");
    }
}

/// `atomos build` of the checkout at `project`, as `built` says, under the
/// cap `capped` says where it says one, into `cache`, with the atomos
/// Manual and the atomos Desktop the effect stage lays beside the release
/// programs -- the laptop's desktop session takes both -- within
/// [`Timeout::Build`]: what it said, which is a success.
fn checkout_built(
    project: &Path,
    (built, capped): (Invocation, Option<&str>),
    cache: &Path,
) -> String {
    // The cap `capped` says, never that of whoever runs the tests.
    let release = atomos_testkit::measured::programs();
    let (manual, desktop) = (release.join("manual"), release.join("desktop"));
    assert!(
        manual.join("index.html").is_file()
            && desktop.join("usr/lib/atomos/atomos-compositor").is_file(),
        "{} and {} are the effect stage's to build; by hand: {}",
        manual.display(),
        desktop.display(),
        crate::common::released::LAY
    );
    let run = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", ADMINISTRATOR_KEY)
        .env_remove("ATOMOS_CACHE_SIZE")
        .current_dir(project)
        .args(["build", "--yes"])
        .args(every_program("build"))
        .args([
            "--manual".as_ref(),
            manual.as_os_str(),
            "--desktop".as_ref(),
            desktop.as_os_str(),
            "--cache".as_ref(),
            cache.as_os_str(),
        ])
        .args(
            capped
                .map(|cap| ["--cache-size", cap])
                .into_iter()
                .flatten(),
        );
    let run = match built {
        Invocation::Project => run,
        Invocation::Machine { name, settings } => {
            let file = project.join(format!("{name}.settings.yaml"));
            std::fs::write(&file, settings).expect("the settings written");
            run.args([
                format!("{name}.atomos.yaml").as_ref(),
                "--settings".as_ref(),
                file.as_os_str(),
            ])
        }
    };
    let out = run
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "{}: the build failed:\n{said}",
        project.display()
    );
    said
}

/// That the build at `project` of `example`, which said `said`, took every
/// step of every machine from the cache: each machine's record says so of
/// each, and its summary that none ran.
fn every_step_from_the_cache(example: &str, project: &Path, said: &str) {
    let records: Vec<PathBuf> = std::fs::read_dir(project)
        .expect("the checkout")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.to_string_lossy().ends_with(".manifest.json"))
        .collect();
    assert!(!records.is_empty(), "{example}: no record:\n{said}");
    for record in &records {
        let read: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(record).expect("a record"))
                .expect("the record is JSON");
        let steps = read["steps"].as_array().expect("a list of steps");
        let ran: Vec<&serde_json::Value> = steps
            .iter()
            .filter(|step| step["from_cache"] != true)
            .collect();
        assert!(
            !steps.is_empty() && ran.is_empty(),
            "{example}, {}: steps ran again: {ran:?}\n{said}",
            record.display()
        );
    }
    let summaries: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("│ Steps"))
        .collect();
    assert_eq!(
        summaries.len(),
        records.len(),
        "{example}: a summary a machine:\n{said}"
    );
    assert!(
        summaries.iter().all(|line| line.contains(" 0 run, ")),
        "{example}: {}\n{said}",
        report_line(said, "Steps")
    );
}

/// The files each machine's build fetched, as its summary's `Fetched`
/// row, which `said` holds a machine, begins: `nothing`, or how many.
fn fetched(said: &str) -> Vec<u64> {
    said.lines()
        .filter_map(|line| line.split_once("\u{2502} Fetched"))
        .map(|(_, after)| {
            let first = after.split_whitespace().next().unwrap_or_default();
            if first.trim_end_matches(',') == "nothing" {
                0
            } else {
                first
                    .parse()
                    .unwrap_or_else(|_| panic!("a count of files: {after}"))
            }
        })
        .collect()
}

/// That no machine of the warm build of `example`, which said `said`,
/// fetched more files than the bound of its row warm-fetches-<example>
/// of ci/budgets.tsv.
fn fetched_within_the_bound(example: &str, said: &str) {
    let row = format!("warm-fetches-{example}");
    let bound = crate::common::budgets::bound(&row);
    let fetched = fetched(said);
    assert!(!fetched.is_empty(), "{example}: no Fetched row:\n{said}");
    eprintln!("{example}: its machines fetched {fetched:?} files ({row}: at most {bound})");
    assert!(
        fetched
            .iter()
            .all(|&files| u32::try_from(files).is_ok_and(|files| f64::from(files) <= bound)),
        "{example}: its machines fetched {fetched:?} files, beyond the bound of {bound} of \
         ci/budgets.tsv's row {row}:\n{said}"
    );
}

/// What `atomos cache show` says of the cache at `cache`.
fn cache_shown(cache: &Path) -> String {
    let out = crate::common::atomos()
        .args([
            "cache".as_ref(),
            "show".as_ref(),
            "--cache".as_ref(),
            cache.as_os_str(),
        ])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "atomos cache show:\n{said}");
    said
}

/// The entries `amount` says, as `atomos cache show` writes one:
/// `nothing`, or `<n> entries, <size>`.
fn entries(amount: &str) -> u64 {
    let first = amount.split_whitespace().next().unwrap_or_default();
    if first == "nothing" {
        0
    } else {
        first
            .parse()
            .unwrap_or_else(|_| panic!("a count of entries: {amount}"))
    }
}

/// That the cache `example` was built with, which `atomos cache show`
/// said as `shown`, keeps of its steps -- its own place, which the tests
/// share with no other -- no entry beyond the bound of its row
/// warm-store-<example> of ci/budgets.tsv that no record reaches: none
/// used lately, none the next collection takes.
fn kept_within_the_bound(example: &str, shown: &str) {
    let row = format!("warm-store-{example}");
    let bound = crate::common::budgets::bound(&row);
    let steps = report_line(shown, "steps");
    let unreached: Option<u64> = steps.split_once(" kept, ").and_then(|(_, rest)| {
        let (recent, rest) = rest.split_once(" used lately, ")?;
        let taken = rest.strip_suffix(" the next collection takes")?;
        Some(entries(recent) + entries(taken))
    });
    let unreached = unreached.unwrap_or_else(|| panic!("{example}: no row of the steps:\n{shown}"));
    eprintln!("{example}: the cache's steps: {steps} ({row}: at most {bound} no record reaches)");
    assert!(
        u32::try_from(unreached).is_ok_and(|count| f64::from(count) <= bound),
        "{example}: the cache keeps {unreached} entries of its steps no record reaches, beyond \
         the bound of {bound} of ci/budgets.tsv's row {row}:\n{shown}"
    );
}

/// Every step's result in the cache at `cache` last used longer ago than
/// the cache's hour (`atomos_cache::collection::GRACE`), as `atomos
/// cache`'s own tests age an entry: by its time of change, which is what
/// marks it used. The steps are the one place of a test's cache that is
/// its own: the downloads and the recipes' results are linked from the
/// places every test shares ([`shared_with_every_test`]), which no
/// collection of it walks.
fn aged(cache: &Path) {
    let steps = cache.join("steps");
    assert!(
        std::fs::symlink_metadata(&steps).is_ok_and(|found| found.is_dir()),
        "{} is the cache's own",
        steps.display()
    );
    let mut directories = vec![steps];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory of the cache") {
            let entry = entry.expect("an entry");
            if entry.file_type().expect("its kind").is_dir() {
                directories.push(entry.path());
            } else {
                std::fs::File::open(entry.path())
                    .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
                    .unwrap_or_else(|error| {
                        panic!("{}: {}", entry.path().display(), atomos_error::said(&error))
                    });
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Every example project built from a checkout of it as a person builds it
//! (roadmap M15.116), and built again from its cache, running no step
//! (roadmap M15.90).
//!
//! Each example is built by a test of its own, which the effect stage runs
//! at every landing: what a change breaks of an example -- a file the
//! image's audit refuses, a recipe, a module, the example's own files --
//! fails there, by the build's exit and its records, and not first at the
//! release. A lane's stage 2 builds no example: the landing's effect stage
//! is the first to. An example that builds only with an administrator is
//! founded first by the one data the bench operates it by
//! (`atomos-example-operation`). The release tier adds what is its own:
//! every example built again where it was built, and from a fresh checkout
//! of it more than an hour later, its records gone, as a CI's job builds it
//! with a cache it keeps (measurement 0204) -- each example built first by
//! that test itself, from the same one table, so that in the release tier
//! each example is built first twice.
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

use atomos_example_operation::Operation;
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::shared_with_every_test;
use crate::acceptance::building::{its_vault_opens, signing_keys};
use crate::acceptance::record::every_file_beside_the_record_is_the_one_it_names;
use crate::acceptance::vaulted::{ADMINISTRATOR_KEY, PASSPHRASE, atomos_typed};
use crate::common::administrator::admitted_at;
use crate::common::summary::report_line;

/// The examples, `examples/` of the checkout.
const EXAMPLES: &str = "../../examples";

/// How an example is built from a checkout of it: the project, every
/// machine in one command; or a machine whose image keeps no state, with
/// the settings that bind its networks (`atomos build --settings`).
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

/// An example of [`EXAMPLES`], and how a person builds it from a checkout.
#[derive(Debug, Clone, Copy)]
struct Example {
    /// Its directory under [`EXAMPLES`].
    name: &'static str,
    /// The command that builds it.
    invocation: Invocation,
}

impl Example {
    /// How it is operated before its first build, where it builds only with
    /// an administrator: the one data the bench operates it by. None where
    /// its files alone are built, as they are checked out.
    fn operation(self) -> Option<&'static Operation> {
        atomos_example_operation::of(self.name)
    }
}

/// The one table of the examples built from a checkout: [`BUILT`], which
/// the release tier's test builds again, and for each row a test of its
/// own that builds the example once ([`built_once`]) -- so that the effect
/// stage runs them beside each other, and a red names its example. Every
/// directory of [`EXAMPLES`] is a row, and each test is named after its
/// row's example, which [`every_example_is_built_from_a_checkout`] holds to
/// the checkout.
macro_rules! built_from_a_checkout {
    ($($(#[$attribute:meta])* $test:ident => $example:expr,)+) => {
        /// Every example built from a checkout, and how: each with the name
        /// of its own test.
        const BUILT: &[(&str, Example)] = &[$((stringify!($test), $example)),+];

        $(
            $(#[$attribute])*
            #[test]
            fn $test() {
                // Technique: scenario -- the example checked out as a
                // person checks it out, operated where its build needs an
                // administrator, and built as its row says. Oracle: the
                // build's exit, and every machine it builds recorded with
                // every file the record names (the command reference, `atomos
                // build`).
                built_once(&workspace(), $example);
            }
        )+
    };
}

built_from_a_checkout! {
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_ci_is_built_from_a_checkout => Example {
        name: "ci",
        invocation: Invocation::Project,
    },
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_laptop_desktop_is_built_from_a_checkout => Example {
        name: "laptop-desktop",
        invocation: Invocation::Project,
    },
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_lobby_is_built_from_a_checkout => Example {
        name: "lobby",
        invocation: Invocation::Machine {
            name: "kiosk01",
            settings: "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
                       52:54:00:00:10:01\n    tagged: false\n",
        },
    },
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_office_is_built_from_a_checkout => Example {
        name: "office",
        invocation: Invocation::Project,
    },
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_studio_is_built_from_a_checkout => Example {
        name: "studio",
        invocation: Invocation::Project,
    },
}

/// The examples a checkout does not build, and why: each a defect of the
/// example's own, with the roadmap row that mends it.
const NOT_FROM_A_CHECKOUT: [(&str, &str); 1] = [(
    "company",
    "each end of its gateways' links takes its key from the project's vault \
     (`wireguard_<link>_<end>`), which `atomos vault wireguard` makes and which needs an \
     administrator, and with one admitted each of its machines is on no network a pushed \
     version may arrive on, so `updates.reachable_from` stays unwritten: roadmap M15.91",
)];

/// Verifies: REQ-CI-671. Technique: exhaustive. Oracle: specification.
#[test]
fn every_example_is_built_from_a_checkout() {
    // Technique: a registry held to what it registers, every directory of
    // the checkout's `examples/`. Oracle: each directory a project, named
    // once, by a test named after it; and an example is operated before its
    // first build exactly where a machine its build builds opens a vault of
    // its own at boot, which its build makes from the project's (the command reference,
    // `atomos build`).
    let mut named: Vec<&str> = BUILT
        .iter()
        .map(|(_, example)| example.name)
        .chain(NOT_FROM_A_CHECKOUT.iter().map(|(example, _)| *example))
        .collect();
    named.sort_unstable();
    assert_eq!(named, examples());
    for (test, example) in BUILT {
        assert_eq!(
            *test,
            format!(
                "the_example_{}_is_built_from_a_checkout",
                example.name.replace('-', "_")
            ),
            "a test is named after its row's example"
        );
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(EXAMPLES)
            .join(example.name);
        let vaulted: Vec<String> = built_machines(*example, &source)
            .into_iter()
            .filter(|(_, file)| its_vault_opens(file).is_some())
            .map(|(machine, _)| machine)
            .collect();
        assert_eq!(
            example.operation().is_some(),
            !vaulted.is_empty(),
            "{}: operated before its first build where a machine opens a vault of its own: {}",
            example.name,
            vaulted.join(", ")
        );
    }
}

/// Verifies: REQ-BUILD-14. Technique: state-transition. Oracle: specification.
#[test]
fn every_example_built_again_runs_no_step_where_it_was_built_and_from_a_fresh_checkout() {
    // Technique: state transition -- built, built again in place, built
    // again from a fresh checkout an hour later under a cap. Oracle: §13,
    // the same configuration's steps have the same keys, and the cache
    // serves every one a record or a build of the command reaches, or a
    // root of the project the command builds (docs/build/cache.md; the
    // coordinator's decision of 2026-12-22: the warm build stays warm with
    // a cap set and a checkout older than an hour).
    // The release tier's alone (ci/legacy.sh, RELEASE_TIER_TESTS), most of
    // its time the examples' first builds (measurement 0204), which it makes
    // itself, as each example's own test does at every landing.
    let at = workspace();
    for &(_, example) in BUILT {
        let first = built_once(&at, example);
        every_machine_joined(&first.checkout);
        assert!(
            first.steps_ran,
            "{}: the first build ran its steps:\n{}",
            example.name, first.said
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
    let held =
        atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
    let version = "20261224t1200z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let record = atomos_engine::manifest::Manifest {
        steps: vec![atomos_engine::manifest::Step {
            module: "packages",
            summary: "Install packages".to_owned(),
            key: "a key".to_owned(),
            outcome: atomos_engine::miss::Outcome::Ran(atomos_engine::miss::Miss::Absent),
            cost: Some(atomos_engine::accounting::Cost::default()),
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

/// Every machine the project at `project` lists, in its order: its name,
/// and its file (the command reference, `atomos init`: `<name>.atomos.yaml` unless
/// the project names another).
fn machines(project: &Path) -> Vec<(String, PathBuf)> {
    let file = project.join(atomos_config::project::FILE);
    let text = std::fs::read_to_string(&file)
        .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
    atomos_config::project::read(&file.display().to_string(), &text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .machines
        .iter()
        .map(|machine| (machine.name.value.to_string(), project.join(machine.file())))
        .collect()
}

/// The machines of the project at `project` that `example`'s build
/// builds: every one it lists, or the one machine its row names -- each by
/// its name and its file.
fn built_machines(example: Example, project: &Path) -> Vec<(String, PathBuf)> {
    let listed = machines(project);
    match example.invocation {
        Invocation::Project => listed,
        Invocation::Machine { name, .. } => {
            let one: Vec<(String, PathBuf)> = listed
                .into_iter()
                .filter(|(machine, _)| machine == name)
                .collect();
            assert_eq!(
                one.len(),
                1,
                "{name} is a machine {} lists",
                project.display()
            );
            one
        }
    }
}

/// The example's files as its repository holds them: those of
/// [`EXAMPLES`]; or, for an example that builds only with an administrator
/// ([`Example::operation`]), a copy of them under `at` operated as its
/// people operate it the first time and commit it ([`operated`]).
fn repository(at: &Path, example: Example) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(EXAMPLES)
        .join(example.name);
    let Some(operation) = example.operation() else {
        return source;
    };
    let project = at.join("repository");
    operated(&source, &project, operation);
    project
}

/// The project at `source` copied to `project` and operated as `operation`
/// says, every write and entry of it -- each of which the bench holds
/// `atomos` to ask for: its administrator admitted, by the test's key
/// (`atomos admin init`, which makes the project's vault), each write made
/// in its file, and each vault entry generated (`atomos vault set
/// --generate`).
fn operated(source: &Path, project: &Path, operation: &Operation) {
    copied_with_permissions(source, project);
    admitted_at(
        Path::new(ADMINISTRATOR_KEY),
        project.as_os_str(),
        PASSPHRASE,
    );
    for write in operation.writes {
        let file = project.join(write.file);
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let written = write.change.applied(&text).unwrap_or_else(|| {
            panic!(
                "{} does not say, once, what is replaced: {:?}",
                file.display(),
                write.change
            )
        });
        std::fs::write(&file, written).expect("the write made");
    }
    for entry in operation.entries {
        atomos_typed(
            &[
                "--yes".as_ref(),
                "vault".as_ref(),
                "set".as_ref(),
                project.as_os_str(),
                entry.as_ref(),
                "--generate".as_ref(),
            ],
            &[PASSPHRASE],
        );
    }
}

/// The example whose repository holds its files at `repository` checked
/// out into `at`: its files, and from `kept` -- an earlier checkout -- what
/// a repository and a CI keep of a build: the lock list it wrote, the
/// project's vault where it has one, into which the build put each
/// machine's own vault's passphrase, and the keys every machine signs
/// with; or, with none, keys of the test's own for every machine.
fn checked_out(at: &Path, repository: &Path, kept: Option<&Path>) -> PathBuf {
    copied_with_permissions(repository, at);
    match kept {
        Some(kept) => {
            atomos_testkit::mode::copied(kept.join(LOCK), at.join(LOCK))
                .expect("the lock list, kept");
            if kept.join(VAULT).is_file() {
                atomos_testkit::mode::copied(kept.join(VAULT), at.join(VAULT))
                    .expect("the vault, kept");
            }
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

/// The project's lock list, beside its file (the manual's "Debian
/// underneath", "The lock list").
const LOCK: &str = "atomos.project.lock";

/// The project's vault, beside its file (the command reference, `atomos vault`).
const VAULT: &str = "atomos.project.vault";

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
                atomos_testkit::mode::copied(entry.path(), &into).expect("a file copied");
            }
        }
        let permissions = std::fs::metadata(&from)
            .expect("the directory")
            .permissions();
        std::fs::set_permissions(&to, permissions).expect("its permissions");
    }
}

/// `atomos build` of the checkout at `project` of `example`, as its row
/// says, under the cap `capped` says where it says one, into `cache`, with
/// atomos's programs where the effect stage builds them and lays the atomos
/// Manual and the atomos Desktop beside them -- the laptop's desktop
/// session takes both -- within [`Timeout::Build`]; for a project operated
/// before its first build, which admits an administrator, the passphrase
/// of their key typed as a person types it, which opens the project's
/// vault and signs what the build proves: what it said, which is a success.
fn checkout_built(
    project: &Path,
    (example, capped): (Example, Option<&str>),
    cache: &Path,
) -> String {
    // The cap `capped` says, never that of whoever runs the tests.
    let run = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", ADMINISTRATOR_KEY)
        .env_remove("ATOMOS_CACHE_SIZE")
        .current_dir(project)
        .args(["build", "--yes"])
        .args(crate::common::released::programs())
        .args(["--cache".as_ref(), cache.as_os_str()])
        .args(
            capped
                .map(|cap| ["--cache-size", cap])
                .into_iter()
                .flatten(),
        );
    let run = match example.invocation {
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
    let run = match example.operation() {
        Some(_) => run.stdin(format!("{PASSPHRASE}\n")),
        None => run,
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

/// That the build of `example` at `checkout`, which said `said`, recorded
/// each machine it built ([`built_machines`]) and no other: each machine's
/// record beside its files, named after it, every file it names the one it
/// names ([`every_file_beside_the_record_is_the_one_it_names`]).
fn every_machine_recorded(example: Example, checkout: &Path, said: &str) {
    let mut built: Vec<String> = built_machines(example, checkout)
        .into_iter()
        .map(|(machine, _)| machine)
        .collect();
    built.sort_unstable();
    let mut recorded: Vec<String> = build_records(checkout)
        .iter()
        .map(|record| {
            record
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".manifest.json"))
                .expect("a record's name")
                .to_owned()
        })
        .collect();
    recorded.sort_unstable();
    assert_eq!(
        recorded, built,
        "{}: a record each machine it builds:\n{said}",
        example.name
    );
    for machine in &built {
        every_file_beside_the_record_is_the_one_it_names(&checkout.join(machine), machine);
    }
}

/// Every build record in the checkout at `checkout`.
fn build_records(checkout: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(checkout)
        .expect("the checkout")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.to_string_lossy().ends_with(".manifest.json"))
        .collect()
}

/// The steps the record at `record` lists.
fn recorded_steps(record: &Path) -> Vec<atomos_json::Value> {
    let read: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(record).expect("a record"))
            .expect("the record is JSON");
    read["steps"].as_array().expect("a list of steps").clone()
}

/// That the build at `project` of `example`, which said `said`, took every
/// step of every machine from the cache: each machine's record says so of
/// each, and its summary that none ran.
fn every_step_from_the_cache(example: &str, project: &Path, said: &str) {
    let records = build_records(project);
    assert!(!records.is_empty(), "{example}: no record:\n{said}");
    for record in &records {
        let steps = recorded_steps(record);
        let ran: Vec<&atomos_json::Value> = steps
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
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

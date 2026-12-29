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
//! founded first by the one data and the one loop the bench operates it by
//! (`atomos-example-operation`), strictly: a write of the data that `atomos`
//! no longer asks for fails here. Every step from a checkout to the build is
//! one a person takes as the example's README says it -- the administrator
//! admitted, each write and vault entry the loop made, the keys made with
//! `atomos key create`, the project validated and built -- and the README
//! says each of them, in the test's order, word for word, but for the
//! administrator: the README's person is ada, the test's its own, whose key
//! every test shares. The release tier adds what is its own:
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
//! reach, and nothing beside it (BT-6, rows warm-store-*). And at every
//! first build, each image's components (decision 0279, question 12.4):
//! no more than its row components-<example>-<machine> holds, so that a
//! component an image did not have stands only with the reason its change
//! cites in that row; its bytes are said beside them, never gated.
//!
//! And the website's start page shows what one such build printed (roadmap
//! M14.57): the office's gateway, in a checkout taken through its README's
//! steps, built by a reader on an atomos installed as a release installs
//! it, with the command the page shows -- the build's output written as the
//! page's transcript under `ATOMOS_BLESS=1`, and held to it otherwise.

#![expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_example_operation::Operation;
use atomos_example_operation::operator::{self, Answer, Atomos, Said};
use atomos_testkit::qemu::workspace;
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{
    its_steps_are_its_own, its_tables_and_blocks_are_its_own, shared_with_every_test,
};
use crate::acceptance::building::its_vault_opens;
use crate::acceptance::record::every_file_beside_the_record_is_the_one_it_names;
use crate::acceptance::vaulted::{PASSPHRASE, administrator_key_file};
use crate::common::administrator::admitted_at;
use crate::common::summary::report_line;
use crate::common::transcript;

/// The examples, `examples/` of the checkout.
pub(crate) const EXAMPLES: &str = "../../examples";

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
                // build's exit, every machine it builds recorded with
                // every file the record names (the command reference, `atomos
                // build`), and every source its records name an entry of
                // the base line's recipe list (C-RECIPES-4).
                let example = $example;
                // Held to the test's end: the checkout lives in it.
                let at = workspace();
                let first = built_once(&at, example);
                every_source_listed(example, &first.checkout);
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
    /// Verifies: REQ-CI-671, REQ-BUILD-555. Technique: scenario. Oracle: specification.
    the_example_company_is_built_from_a_checkout => Example {
        name: "company",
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
            // Its name alone, as the installer writes it: the kiosk binds
            // its one network itself, and one bound in both is refused.
            settings: "hostname: kiosk01\n",
        },
    },
    /// Verifies: REQ-CI-671. Technique: scenario. Oracle: specification.
    the_example_office_is_built_from_a_checkout => Example {
        name: "office",
        invocation: Invocation::Project,
    },
    /// Verifies: REQ-CI-671, REQ-BUILD-555. Technique: scenario. Oracle: specification.
    the_example_studio_is_built_from_a_checkout => Example {
        name: "studio",
        invocation: Invocation::Project,
    },
}

/// Verifies: REQ-CI-671. Technique: exhaustive. Oracle: specification.
#[test]
fn every_example_is_built_from_a_checkout() {
    // Technique: a registry held to what it registers, every directory of
    // the checkout's `examples/`. Oracle: each directory a project, named
    // once, by a test named after it; and an example is operated before its
    // first build exactly where a machine its build builds opens a vault of
    // its own at boot, which its build makes from the project's (the command reference,
    // `atomos build`).
    let mut named: Vec<&str> = BUILT.iter().map(|(_, example)| example.name).collect();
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

/// Verifies: REQ-CI-6100. Technique: exhaustive. Oracle: specification.
#[test]
fn every_example_s_readme_says_the_steps_its_test_takes() {
    // Technique: each example's README held to the steps its test takes,
    // every one of them, an operated example operated for it as its test
    // founds it. Oracle: what a person does in the example's directory --
    // each `$ ` line of the README and each write it shows under the name
    // of its file, in its order -- is what the test does
    // ([`steps_its_test_takes`]): its commands word for word, and each write as
    // the operation made it, in the order the one loop made them; where
    // each write goes in its file is `atomos-example-operation`'s own test.
    let at = workspace();
    for (_, example) in BUILT {
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(EXAMPLES)
            .join(example.name);
        let answers = example.operation().map_or_else(Vec::new, |operation| {
            operated(&source, &at.join(example.name), (*example, operation))
        });
        let readme = source.join(README);
        let text = std::fs::read_to_string(&readme)
            .unwrap_or_else(|error| panic!("{}: {}", readme.display(), atomos_error::said(&error)));
        assert_eq!(
            readme_steps(&text),
            steps_its_test_takes(*example, &source, &answers),
            "{}: the steps, in order",
            readme.display()
        );
        if let Invocation::Machine { name, settings } = example.invocation {
            assert!(
                text.contains(&format!(
                    "`{}`:\n\n```yaml\n{settings}```\n",
                    settings_file(name)
                )),
                "{}: the settings {name} is built with, as its file",
                readme.display()
            );
        }
    }
}

/// Each example's guide, beside its project file: what it shows, which file
/// to read first, and the steps from a checkout of it to its build.
const README: &str = "README.md";

/// The person the READMEs admit as the example's first administrator, by
/// name and mail -- a domain reserved for examples (RFC 2606), no person's:
/// the reader writes their own. The test admits its own administrator, whose
/// key every test shares ([`admitted_at`]).
const PERSON: (&str, &str) = ("ada", "ada@example.org");

/// One step a person takes in the directory of a checkout of an example, on
/// the way to its build, as its README says it and its test takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CheckoutStep {
    /// `atomos admin init <name> --mail <mail>`: the person admitted as
    /// the project's first administrator, which makes its vault.
    Admitted,
    /// `atomos <words>`, the passphrase of the administrator's key typed
    /// where `typed` says.
    Atomos {
        /// The words after `atomos`.
        words: Vec<String>,
        /// Whether it asks the passphrase of the administrator's key.
        typed: bool,
    },
}

impl CheckoutStep {
    /// `atomos` with `words`, typed the passphrase where `typed` says.
    fn atomos(words: &[&str], typed: bool) -> Self {
        Self::Atomos {
            words: words.iter().map(|word| (*word).to_owned()).collect(),
            typed,
        }
    }

    /// The command line as the README shows it.
    fn line(&self) -> String {
        match self {
            Self::Admitted => format!("atomos admin init {} --mail {}", PERSON.0, PERSON.1),
            Self::Atomos { words, .. } => format!("atomos {}", words.join(" ")),
        }
    }

    /// The step taken in the directory `at`, as the test's administrator
    /// ([`administrator_key_file`]), who confirms every question with `--yes`
    /// and types the passphrase of their key where the step asks it.
    fn taken(&self, at: &Path) {
        match self {
            Self::Admitted => {
                admitted_at(&administrator_key_file(), at.as_os_str(), PASSPHRASE);
            }
            Self::Atomos { words, typed } => {
                let out = crate::common::atomos()
                    .env("ATOMOS_ADMIN_KEY", administrator_key_file())
                    .current_dir(at)
                    .args(["--yes"])
                    .args(words)
                    .stdin(if *typed {
                        format!("{PASSPHRASE}\n")
                    } else {
                        String::new()
                    })
                    .timeout(Timeout::Start)
                    .output()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                assert!(
                    out.status.success(),
                    "{}: `{}` failed:\n{}{}",
                    at.display(),
                    self.line(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}

/// One step a README shows: a command typed, or a write made in a machine's
/// file.
#[derive(Debug, PartialEq, Eq)]
enum ReadmeStep {
    /// The command, without its `$ `.
    Typed(String),
    /// The text written in the file, as the README shows it.
    Written {
        /// The machine's file, by its name.
        file: String,
        /// What is written.
        text: String,
    },
}

/// The steps the README `text` shows, in its order: each `$ ` line, and
/// each YAML block under the name of the machine's file it is written in.
fn readme_steps(text: &str) -> Vec<ReadmeStep> {
    let lines: Vec<&str> = text.lines().collect();
    let mut shown = Vec::new();
    let mut at = 0;
    while let Some(line) = lines.get(at) {
        if let Some(typed) = line.strip_prefix("$ ") {
            shown.push(ReadmeStep::Typed(typed.to_owned()));
        } else if let Some((_, file)) = line
            .strip_suffix(".atomos.yaml`:")
            .and_then(|head| head.rsplit_once('`'))
            && lines.get(at + 1..at + 3) == Some(&["", "```yaml"][..])
        {
            let written: Vec<&str> = lines[at + 3..]
                .iter()
                .take_while(|line| **line != "```")
                .copied()
                .collect();
            at += 3 + written.len();
            shown.push(ReadmeStep::Written {
                file: format!("{file}.atomos.yaml"),
                text: written.join("\n"),
            });
        }
        at += 1;
    }
    shown
}

/// Every step from a checkout of `example`, whose files are at `source`, to
/// its build, in order, as its README shows them: where it is operated
/// ([`Example::operation`]), its first administrator admitted and then
/// `answers`, what the one loop made ([`operated`]); the steps that give
/// its machines their keys ([`keys_made`]); and its validation and build
/// ([`checked`]).
fn steps_its_test_takes(example: Example, source: &Path, answers: &[Answer]) -> Vec<ReadmeStep> {
    let mut shown: Vec<ReadmeStep> = example
        .operation()
        .map(|_| ReadmeStep::Typed(CheckoutStep::Admitted.line()))
        .into_iter()
        .collect();
    shown.extend(answers.iter().map(|answer| match answer {
        Answer::Written(write) => ReadmeStep::Written {
            file: write.file.to_owned(),
            text: write.change.written().to_owned(),
        },
        Answer::Generated(entry) => {
            ReadmeStep::Typed(CheckoutStep::atomos(&operator::generating(entry), true).line())
        }
    }));
    shown.extend(
        keys_made(example, source)
            .into_iter()
            .chain(checked(example))
            .map(|step| ReadmeStep::Typed(step.line())),
    );
    shown
}

/// The steps that give the build of `example`, whose files are at
/// `source`, its keys -- as a checkout holds none: the project's one Secure
/// Boot db key, made once in its keys (REQ-SIGN-62), and the two PCR policy
/// keys of each machine it builds.
fn keys_made(example: Example, source: &Path) -> Vec<CheckoutStep> {
    let mut steps = vec![CheckoutStep::atomos(
        &["key", "create", "secure-boot-db"],
        false,
    )];
    for (machine, _) in built_machines(example, source) {
        steps.push(CheckoutStep::atomos(
            &["key", "create", "pcr-policy", "--machine", &machine],
            false,
        ));
    }
    steps
}

/// The two steps that check and build `example`: `atomos validate` of the
/// project, then `atomos build` as its row says -- which asks the
/// passphrase of the administrator's key where the example is operated, to
/// open the project's vault.
fn checked(example: Example) -> [CheckoutStep; 2] {
    let built = match example.invocation {
        Invocation::Project => CheckoutStep::atomos(&["build"], example.operation().is_some()),
        Invocation::Machine { name, .. } => CheckoutStep::atomos(
            &[
                "build",
                &format!("{name}.atomos.yaml"),
                "--settings",
                &settings_file(name),
            ],
            example.operation().is_some(),
        ),
    };
    [CheckoutStep::atomos(&["validate"], false), built]
}

/// The file of `machine`'s settings, beside its own.
fn settings_file(machine: &str) -> String {
    format!("{machine}.settings.yaml")
}

/// The page the website's start page cuts its terminals from.
const TERMINALS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../site/terminals.md");

/// The build the start page shows: the office's gateway alone, its files
/// named `gw` -- the image `atomos test gw.efi` tests on the same page --
/// typed in a checkout of the example ([`GATEWAY_EXAMPLE`]) once its
/// README's steps up to its build are taken.
const GATEWAY_BUILT: &str = "$ atomos build gw01.atomos.yaml --output gw.efi";

/// The example whose gateway [`GATEWAY_BUILT`] builds.
const GATEWAY_EXAMPLE: &str = "office";

/// Where the page's transcript of [`GATEWAY_BUILT`] leaves the rest out:
/// after the summary's row of the steps that ran. What follows it -- the
/// least time the steps could take, what was fetched, how large the system
/// and the boot image are, how long the build took -- moves with every run
/// and with every change of a program the image carries, and a row whose
/// value is longer or shorter wraps onto more or fewer lines of the box;
/// the decisions it says are the ones the start page's `atomos validate`
/// shows, held there.
const GATEWAY_SHOWN_THROUGH: &str = "\u{2502} Steps ";

/// Verifies: REQ-DOCS-272. Technique: scenario. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_start_page_s_build_is_what_the_office_gateway_s_build_printed() {
    // Technique: scenario -- the office example checked out and taken
    // through its README's steps up to its build, as its own test takes
    // them, and its gateway then built by a reader on an atomos installed
    // as a release installs it, with the command the start page's page of
    // terminals shows, typing the passphrase the build asks. Oracle: what
    // the build printed, held to the page's transcript by the transcripts'
    // one rule, and written as the page's under ATOMOS_BLESS=1 (the
    // testkit's compare-or-bless); and the build's record, every file it
    // names beside it.
    let at = workspace();
    let &(_, office) = BUILT
        .iter()
        .find(|(_, example)| example.name == GATEWAY_EXAMPLE)
        .expect("the office is an example built from a checkout");
    let repository = repository(&at, office);
    let checkout = checked_out(&at.join("checkout"), (office, &repository), None);
    let [validated, _] = checked(office);
    validated.taken(&checkout);
    let computer = crate::acceptance::manual::Computer::installed(&at.join("computer"));
    administrator_s_key_at_home(computer.home());

    let page = std::fs::read_to_string(TERMINALS)
        .unwrap_or_else(|error| panic!("{TERMINALS}: {}", atomos_error::said(&error)));
    let block = transcript::block_of(Path::new(TERMINALS), &page, GATEWAY_BUILT)
        .unwrap_or_else(|| panic!("{TERMINALS} shows no transcript of `{GATEWAY_BUILT}`"));
    let [shown] = <[transcript::Shown; 1]>::try_from(block.shown())
        .unwrap_or_else(|shown| panic!("`{GATEWAY_BUILT}` is one command: {shown:?}"));
    // A computer that keeps UTC, which is no country's time zone: the build
    // takes Debian's archive from Debian's network alone, the one candidate
    // of its mirror race (decision 0357), and its summary names that mirror
    // whatever zone the machine the test runs on keeps.
    // And no mirror named by whoever runs the test (`ATOMOS_MIRROR`), which
    // a reader's computer names none of.
    let ran = computer
        .atomos_in(&checkout)
        .env("TZ", "UTC")
        .env_remove(atomos_engine::mirror::race::VARIABLE)
        .args(&shown.command[1..])
        .stdin(format!("{PASSPHRASE}\n"))
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout).into_owned();
    assert!(
        ran.status.success(),
        "{}: `{GATEWAY_BUILT}` failed:\n{said}",
        checkout.display()
    );
    every_file_beside_the_record_is_the_one_it_names(&checkout.join("gw"), "gw01");

    let written = transcript::with_output(
        &page,
        &block,
        &transcript::as_a_page_shows(&said, &[&at], Some(GATEWAY_SHOWN_THROUGH)),
    )
    .unwrap_or_else(|| panic!("{TERMINALS}: `{GATEWAY_BUILT}` is a block of its own, unindented"));
    let held = atomos_testkit::golden::held_by(TERMINALS, &written, |golden| {
        Some(page_judged(golden, written.as_bytes(), &said))
    });
    eprintln!("{TERMINALS}: {held}");
}

/// Whether the page of terminals `golden` -- as it is, before `written`,
/// what a blessing writes -- shows what the build of [`GATEWAY_BUILT`]
/// printed, `said`, by the transcripts' one rule: alike where its
/// transcript holds, though its bytes are not those `written` has.
fn page_judged(golden: &[u8], written: &[u8], said: &str) -> atomos_testkit::golden::Judged {
    use atomos_testkit::golden::{Judged, difference};

    let page = String::from_utf8_lossy(golden);
    let shown = transcript::block_of(Path::new(TERMINALS), &page, GATEWAY_BUILT)
        .and_then(|block| block.shown().into_iter().next());
    let held = shown.map_or_else(
        || Err(format!("it shows no transcript of `{GATEWAY_BUILT}`")),
        |shown| {
            atomos_testkit::transcript::holds(&shown.output, said)
                .map_err(|mismatch| atomos_error::said(&mismatch))
        },
    );
    match held {
        Ok(()) => Judged::Alike(format!(
            "its transcript of `{GATEWAY_BUILT}` holds of what the build printed"
        )),
        Err(why) => Judged::Differs(format!(
            "{why}\n{}",
            difference(Path::new(TERMINALS), golden, written)
        )),
    }
}

/// The tests' administrator key ([`administrator_key_file`]), and its public
/// half, where a reader's is, in their home `home`: `~/.ssh/id_atomos`
/// (the command reference, `atomos admin init`), a directory of their own
/// alone. The key the example's administrator was admitted with, which
/// opens its project's vault.
fn administrator_s_key_at_home(home: &Path) {
    use std::os::unix::fs::DirBuilderExt as _;

    let ssh = home.join(".ssh");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&ssh)
        .expect("the reader's ~/.ssh");
    let key = administrator_key_file();
    for (from, to) in [
        (key.clone(), "id_atomos"),
        (key.with_extension("pub"), "id_atomos.pub"),
    ] {
        // A copy keeps the file's mode: the key stays its owner's alone.
        std::fs::copy(&from, ssh.join(to))
            .unwrap_or_else(|error| panic!("{}: {}", from.display(), atomos_error::said(&error)));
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
            (example, &first.repository),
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
/// repository ([`repository`]), its machines given their keys by its steps
/// ([`checked_out`]), validated, and built as its row says into a cache of
/// its own --
/// which is not refused ([`checkout_built`]), and records each machine it
/// builds, by its name, with every file the record names beside it, the
/// one it names, and no other machine ([`every_machine_recorded`]).
fn built_once(at: &Path, example: Example) -> FirstBuild {
    let at = at.join(example.name);
    let cache = at.join("cache");
    shared_with_every_test(&cache);
    let repository = repository(&at, example);
    let checkout = checked_out(&at.join("first"), (example, &repository), None);
    let [validated, _] = checked(example);
    validated.taken(&checkout);
    let said = checkout_built(&checkout, (example, None), &cache);
    // Its own alone, whatever the run shares (D-20261229-1656,
    // D-20261230-1927-17): the steps the first build holds to have run ran
    // here, and its tables and blocks were made here.
    assert!(
        its_steps_are_its_own(&cache),
        "{}: the first build's cache is its own alone",
        example.name
    );
    every_machine_recorded(example, &checkout, &said);
    composed_within_the_bound(example.name, &checkout);
    let records: Vec<atomos_json::Value> = build_records(&checkout)
        .iter()
        .map(|record| {
            atomos_json::from_str(&std::fs::read_to_string(record).expect("a record"))
                .expect("the record is JSON")
        })
        .collect();
    its_tables_and_blocks_are_its_own(&cache, &records, example.name);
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
/// images of the run, signed with the db key the project keeps in its keys
/// ([`KEYS`]): every example machine built from the release's programs is
/// one build of what it shares with them (decision 0318).
fn every_machine_joined(project: &Path) {
    let mut joined = 0;
    for entry in std::fs::read_dir(project).expect("the checkout") {
        let path = entry.expect("an entry").path();
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.ends_with(".manifest.json"))
        {
            continue;
        }
        crate::acceptance::concordance::joined_to_its_run(
            project,
            &project.join(KEYS),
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
fn an_image_of_a_component_more_than_its_row_fails_the_gate() {
    // Technique: fault injection, the breaker of the components' count gate
    // (ci/budgets.tsv, its rows components-*): the office's gateway recorded
    // as a build records it, its packages those counted and thirty more,
    // and nothing laid -- a component more than its row's bound. Oracle:
    // the gate's bound, which a component more passes only with the reason
    // its change cites in the row (decision 0279, question 12.4), and the
    // coordinator's ruling of 2026-12-26: the refusal names what came in
    // and what went out since the count, against the composition counted.
    // The record read as the gate reads it, and judged against the list by
    // the gate's own judgement, which no run's mode changes -- a blessing
    // run writes no list of the repository's.
    let counted = std::fs::read_to_string(counted_lists().join("office-gw01"))
        .expect("the composition counted");
    let config =
        atomos_config::recommended::alone("gw01.atomos.yaml", "gw01", "").expect("a machine");
    let held =
        atomos_image::verity::write(&[7; atomos_image::verity::BLOCK], [1; 32]).expect("held");
    let version = "20261226t1200z";
    let moment = atomos_engine::moment::of_version(version).expect("a version");
    let package = |name: &str| atomos_engine::manifest::Package {
        name: name.to_owned(),
        version: "1".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: None,
        path: None,
        built_from: None,
        source: None,
        built_using: Vec::new(),
        static_built_using: Vec::new(),
    };
    let more = (1..=30).map(|number| format!("came-in-{number:02}"));
    let record = atomos_engine::manifest::Manifest {
        packages: counted
            .lines()
            .filter_map(|line| line.strip_prefix("package "))
            .map(str::to_owned)
            .chain(more)
            .map(|name| package(&name))
            .collect(),
        laid: Vec::new(),
        ..atomos_engine::manifest::Manifest::of(
            &config,
            (moment, version),
            (b"MZ, the UKI", &held.verity),
            Vec::new(),
        )
    };
    let at = tempfile::tempdir().expect("a directory");
    let written = at.path().join("gw01.manifest.json");
    std::fs::write(&written, record.json()).expect("a record");
    let made = composed(&written);
    let judged = held_to_the_count(
        ("office", "gw01", "components-office-gw01"),
        &made.names,
        counted.as_bytes(),
    );
    let Some(atomos_testkit::golden::Judged::Differs(said)) = judged else {
        panic!("not refused: {judged:?}");
    };
    assert!(said.contains("beyond the bound"), "{said}");
    assert!(
        said.contains("came in: package came-in-01, package came-in-02,"),
        "{said}"
    );
    assert!(
        said.contains("package came-in-30; went out: laid "),
        "{said}"
    );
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
            outcome: atomos_engine::miss::Outcome::Ran(atomos_engine::miss::Miss::FirstBuild),
            cost: Some(atomos_engine::accounting::Cost::default()),
            recipes: Vec::new(),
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
pub(crate) fn examples() -> Vec<String> {
    projects_in(&Path::new(env!("CARGO_MANIFEST_DIR")).join(EXAMPLES))
}

/// Every entry of `directory`, by its name, sorted; each one a project:
/// one that is none is refused, naming it, never passed over.
pub(crate) fn projects_in(directory: &Path) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(directory)
        .expect("the examples")
        .map(|entry| entry.expect("an entry"))
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                entry.path().join(atomos_config::project::FILE).is_file(),
                "{name} in {} is a project",
                directory.display()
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
    operated(&source, &project, (example, operation));
    project
}

/// The project at `source` copied to `project` and operated as `operation`,
/// `example`'s, says: its administrator admitted, by the test's key
/// (`atomos admin init`, which makes the project's vault), then the one
/// loop the bench operates it by too (`atomos-example-operation`), strictly
/// -- each refusal of `atomos` answered by its write or its vault entry,
/// and every write and entry of the data asked for, so that data `atomos`
/// no longer asks for fails here, at every landing: the answers made, in
/// their order.
fn operated(
    source: &Path,
    project: &Path,
    (example, operation): (Example, &'static Operation),
) -> Vec<Answer> {
    copied_with_permissions(source, project);
    CheckoutStep::Admitted.taken(project);
    operator::operated(&mut AsAdministrator(project), project, operation, true)
        .unwrap_or_else(|why| panic!("{}: {}", example.name, atomos_error::said(&why)))
}

/// `atomos` asked in the project at its path as the test's administrator
/// ([`administrator_key_file`]), who confirms every question with `--yes` and
/// types the passphrase of their key: how the test asks the one loop's
/// questions ([`operated`]).
struct AsAdministrator<'a>(&'a Path);

impl AsAdministrator<'_> {
    /// `atomos` with `words`, as the administrator, in the project.
    fn atomos(&self, words: &[&str]) -> atomos_testkit::run::Run {
        crate::common::atomos()
            .env("ATOMOS_ADMIN_KEY", administrator_key_file())
            .current_dir(self.0)
            .args(["--yes"])
            .args(words)
            .stdin(format!("{PASSPHRASE}\n"))
    }

    /// `run` to its end, within [`Timeout::Start`]: what it said, both
    /// streams.
    fn said(run: atomos_testkit::run::Run) -> Result<Said, Box<atomos_testkit::run::Error>> {
        let out = run.timeout(Timeout::Start).output().map_err(Box::new)?;
        Ok(Said {
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            succeeded: out.status.success(),
        })
    }
}

/// The proxy a build asked only for its refusals is given: a port nothing
/// serves, so that a build that is not refused fetches nothing and ends.
const NO_ARCHIVE: &str = "http://127.0.0.1:1";

impl Atomos for AsAdministrator<'_> {
    /// A run's error is large: boxed, as every large error of a result.
    type Fault = Box<atomos_testkit::run::Error>;

    fn asked(&mut self, words: &[&str]) -> Result<Said, Self::Fault> {
        Self::said(self.atomos(words))
    }

    fn probed(&mut self, words: &[&str]) -> Result<Said, Self::Fault> {
        Self::said(
            self.atomos(words)
                .args(crate::common::released::programs())
                .env("http_proxy", NO_ARCHIVE),
        )
    }
}

/// The example `example` whose repository holds its files at `repository`
/// checked out into `at`: its files, the settings its row binds a machine
/// with where it names one, and from `kept` -- an earlier checkout -- what
/// a repository and a CI keep of a build: the lock list it wrote, the
/// project's vault where it has one, into which the build put each
/// machine's own vault's passphrase, and the keys every machine signs
/// with; or, with none, the keys its steps make ([`keys_made`]).
fn checked_out(at: &Path, (example, repository): (Example, &Path), kept: Option<&Path>) -> PathBuf {
    copied_with_permissions(repository, at);
    if let Invocation::Machine { name, settings } = example.invocation {
        std::fs::write(at.join(settings_file(name)), settings).expect("the settings written");
    }
    match kept {
        Some(kept) => {
            std::fs::copy(kept.join(LOCK), at.join(LOCK)).expect("the lock list, kept");
            if kept.join(VAULT).is_file() {
                std::fs::copy(kept.join(VAULT), at.join(VAULT)).expect("the vault, kept");
            }
            copied_with_permissions(&kept.join(KEYS), &at.join(KEYS));
        }
        None => {
            for step in keys_made(example, at) {
                step.taken(at);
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
                std::fs::copy(entry.path(), &into).expect("a file copied");
            }
        }
        let permissions = std::fs::metadata(&from)
            .expect("the directory")
            .permissions();
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the copy it just made the original's permissions"
        )]
        std::fs::set_permissions(&to, permissions).expect("its permissions");
    }
}

/// `atomos build` of the checkout at `project` of `example`, its last step
/// ([`checked`]), under the cap `capped` says where it says one, into
/// `cache`, with atomos's programs where the effect stage builds them and
/// lays the atomos Manual and the atomos Desktop beside them -- the
/// laptop's desktop session takes both -- within [`Timeout::Build`]; for a
/// project operated before its first build, which admits an administrator,
/// the passphrase of their key typed as a person types it, which opens the
/// project's vault and signs what the build proves: what it said, which is
/// a success.
fn checkout_built(
    project: &Path,
    (example, capped): (Example, Option<&str>),
    cache: &Path,
) -> String {
    let [_, CheckoutStep::Atomos { words, typed }] = checked(example) else {
        panic!("{}: the build is a command of atomos", example.name);
    };
    // The cap `capped` says, never that of whoever runs the tests.
    let run = crate::common::atomos()
        .env("ATOMOS_ADMIN_KEY", administrator_key_file())
        .env_remove("ATOMOS_CACHE_SIZE")
        .current_dir(project)
        .args(["--yes"])
        .args(&words)
        .args(crate::common::released::programs())
        .args(["--cache".as_ref(), cache.as_os_str()])
        .args(
            capped
                .map(|cap| ["--cache-size", cap])
                .into_iter()
                .flatten(),
        );
    let run = if typed {
        run.stdin(format!("{PASSPHRASE}\n"))
    } else {
        run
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
        .map(|record| machine_of(record).to_owned())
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

/// That every source the build of `example` at `checkout` recorded of any
/// machine -- each package's source, read by the build's own reader of its
/// records ([`atomos_engine::recorded::Recorded::sources`]) -- has its entry
/// in the base line's recipe list (rule C-RECIPES-4, class P; roadmap
/// M24.8): what becomes of it, by a recipe of the line, a plan, a
/// replacement, a module's recipe, a finished release, the build hosts or a
/// reason it is left out, each the list's reader holds to its evidence. A
/// source an example image carries that the list does not name is one the
/// exit from Debian (decision 0300 point 9) has not decided: the build is
/// red, naming each source and the machines that carry it. And no entry
/// reads as settled while the example contradicts it (the coordinator's
/// ruling of 2026-12-29): a package a machine's file asks for by name --
/// its `packages`, its services' `package` -- whose source the list leaves
/// out or replaces is red, unless the entry names the example among those
/// that still ask, with the brief that changes them; and an entry that
/// names the example where it no longer asks is red as well.
fn every_source_listed(example: Example, checkout: &Path) {
    let list =
        atomos_base_line::list().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut unlisted: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unoffered: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut asked: BTreeSet<String> = BTreeSet::new();
    for record in build_records(checkout) {
        let text = std::fs::read_to_string(&record).expect("a record");
        let Some(recorded) = atomos_engine::recorded::Recorded::earlier(&text) else {
            panic!("{}: no record this atomos reads", record.display());
        };
        let machine = machine_of(&record);
        for source in list.unlisted(recorded.sources()) {
            unlisted
                .entry(source.to_owned())
                .or_default()
                .push(machine.to_owned());
        }
        let file = checkout.join(format!("{machine}.atomos.yaml"));
        let sources = asked_sources(&recorded, &file);
        for source in list.unoffered(example.name, sources.iter().map(String::as_str)) {
            unoffered
                .entry(source.to_owned())
                .or_default()
                .push(machine.to_owned());
        }
        asked.extend(sources);
    }
    let said = |by: &BTreeMap<String, Vec<String>>| -> String {
        by.iter()
            .map(|(source, machines)| format!("  {source}: {}", machines.join(", ")))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(
        unlisted.is_empty(),
        "{}: the images carry sources the recipe list (crates/atomos-base-line/data/list.yaml) \
         says nothing of; an entry for each says what becomes of it:\n{}",
        example.name,
        said(&unlisted)
    );
    assert!(
        unoffered.is_empty(),
        "{}: the machines ask by name for packages of sources the recipe list \
         (crates/atomos-base-line/data/list.yaml) leaves out or replaces; the example names \
         what atomos offers in their place, or the entry names it among those that still ask, \
         with the brief that changes it:\n{}",
        example.name,
        said(&unoffered)
    );
    let stale = list.no_longer_asked(example.name, asked.iter().map(String::as_str));
    assert!(
        stale.is_empty(),
        "{}: the recipe list (crates/atomos-base-line/data/list.yaml) says the example still \
         asks for {stale:?}, and none of its machines does: the entry's asked goes",
        example.name
    );
}

/// The sources of the packages the image file at `file` asks for by name --
/// its `packages`, and each service's `package` -- as the build record
/// `recorded` of its image names them: a package the image does not hold
/// by that name, by its own name.
fn asked_sources(recorded: &atomos_engine::recorded::Recorded, file: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(file)
        .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
    let image = atomos_config::project::image(&file.to_string_lossy(), &text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    image
        .packages
        .iter()
        .map(|package| package.value.as_str())
        .chain(
            image
                .services
                .iter()
                .filter_map(|service| service.package.as_ref())
                .map(|package| package.value.as_str()),
        )
        .map(|package| recorded.source_of(package).unwrap_or(package).to_owned())
        .collect()
}

/// The machine the build record at `record` is of: its file's name,
/// `<machine>.manifest.json`.
fn machine_of(record: &Path) -> &str {
    record
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".manifest.json"))
        .expect("a record's name")
}

/// That every machine whose record the build of `example` left in the
/// checkout at `checkout` is composed of no more components than the bound
/// of its row components-<example>-<machine> of ci/budgets.tsv (decision
/// 0279, question 12.4): Debian's packages and what atomos laid itself, as
/// its record names them ([`composed`]). Its bytes are said beside them,
/// measured and never gated (the owner, 2026-12-22: every codec ships). A
/// refusal names what came in and what went out since the count was taken,
/// against the composition counted then, its list in [`counted_lists`],
/// which holds as many as the row's bound and `ATOMOS_BLESS=1` writes where
/// the build holds more or it is missing; so that a component Debian's
/// archive brought -- a point release, a security update, while no lock
/// list is committed -- is read off the message.
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn composed_within_the_bound(example: &str, checkout: &Path) {
    let records = build_records(checkout);
    assert!(!records.is_empty(), "{example}: no record of a machine");
    let made: Vec<(String, Composed)> = records
        .iter()
        .map(|record| (machine_of(record).to_owned(), composed(record)))
        .collect();
    // Every machine said before a bound is read: the measurement a row is
    // set by, whole even where a row is missing.
    for (machine, made) in &made {
        eprintln!(
            "{example}/{machine}: {} components -- {} of Debian's packages, {} laid by atomos; \
             its files {} bytes (said, never gated)",
            made.names.len(),
            made.packages,
            made.names.len() - made.packages,
            made.bytes
        );
    }
    for (machine, made) in made {
        let row = format!("components-{example}-{machine}");
        let counted_at = counted_lists().join(format!("{example}-{machine}"));
        // The list held by its count ([`held_to_the_count`]), so that a
        // blessing writes it where the build holds more, or where there is
        // none.
        atomos_testkit::golden::held_by(&counted_at, made.names.join("\n") + "\n", |golden| {
            held_to_the_count((example, &machine, &row), &made.names, golden)
        });
        let bound = crate::common::budgets::bound(&row);
        let counted = std::fs::read_to_string(&counted_at)
            .expect("the composition counted")
            .lines()
            .count();
        assert!(
            u32::try_from(counted).is_ok_and(|count| f64::from(count).total_cmp(&bound).is_eq()),
            "{}: {counted} components, and its row {row} holds {bound}: the list and the row are \
             written together",
            counted_at.display()
        );
    }
}

/// Where the composition each example machine's row was counted of is
/// kept, a list a machine: `tests/golden/components/<example>-<machine>`.
fn counted_lists() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/components")
}

/// How the components `names` of the machine `machine` of `example`, its
/// row `row`, hold to the composition counted, the list `golden`: alike
/// where they are no more than it -- a component swapped for another among
/// them, as the row holds the number alone --, and otherwise other than
/// it, naming what came in and what went out since the count (decision
/// 0279, question 12.4); none, where the list is no text.
fn held_to_the_count(
    (example, machine, row): (&str, &str, &str),
    names: &[String],
    golden: &[u8],
) -> Option<atomos_testkit::golden::Judged> {
    let counted: Vec<&str> = std::str::from_utf8(golden).ok()?.lines().collect();
    if names.len() <= counted.len() {
        return Some(atomos_testkit::golden::Judged::Alike(format!(
            "{} components, within the {} counted",
            names.len(),
            counted.len()
        )));
    }
    let came: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| !counted.contains(name))
        .collect();
    let went: Vec<&str> = counted
        .iter()
        .copied()
        .filter(|name| !names.iter().any(|made| made == name))
        .collect();
    Some(atomos_testkit::golden::Judged::Differs(format!(
        "{example}/{machine}: {} components, beyond the bound of the {} counted, ci/budgets.tsv's \
         row {row}; since the count, came in: {}; went out: {}. A component the image did not \
         have stands with the reason its change cites in the row -- one Debian's archive \
         brought, with the archive's reason -- and the list is written again with \
         ATOMOS_BLESS=1",
        names.len(),
        counted.len(),
        in_turn(&came),
        in_turn(&went)
    )))
}

/// `names`, as a refusal says them: none, or each in turn.
fn in_turn(names: &[&str]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
}

/// What a machine's image is made of, as its record names it.
struct Composed {
    /// Debian's packages installed in it, by their number.
    packages: usize,
    /// Every component, sorted: `package <name>` for each of Debian's
    /// packages, `laid <name>` for what atomos laid into it itself -- its
    /// programs, objects and trees.
    names: Vec<String>,
    /// The bytes of every file the build wrote of it.
    bytes: u64,
}

/// What the record at `record` says its image is made of.
fn composed(record: &Path) -> Composed {
    let read: atomos_json::Value =
        atomos_json::from_str(&std::fs::read_to_string(record).expect("a record"))
            .expect("the record is JSON");
    let listed = |field: &str| {
        read[field]
            .as_array()
            .unwrap_or_else(|| panic!("{}: a list of {field}", record.display()))
            .clone()
    };
    let named = |field: &str, kind: &str| -> Vec<String> {
        listed(field)
            .iter()
            .map(|entry| {
                format!(
                    "{kind} {}",
                    entry["name"]
                        .as_str()
                        .unwrap_or_else(|| panic!("{}: a name in {field}", record.display()))
                )
            })
            .collect()
    };
    let mut components = named("packages", "package");
    let count = components.len();
    components.extend(named("laid", "laid"));
    components.sort();
    Composed {
        packages: count,
        names: components,
        bytes: listed("outputs")
            .iter()
            .map(|output| output["bytes"].as_u64().expect("an output's bytes"))
            .sum(),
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

/// The count of entries `amount` says, as `atomos cache show` writes one:
/// `nothing`, or `<n> entries, <size>`.
fn entries_counted(amount: &str) -> u64 {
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
        Some(entries_counted(recent) + entries_counted(taken))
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

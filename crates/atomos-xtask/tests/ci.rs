// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask` end to end: the driver's program run on repositories of
//! the tests' own, whose pipeline is a shell script of the test's that does
//! what each test asks of it -- passes, skips, fails, or sleeps until it is
//! ended -- and whose list of the host's tools names what the test needs
//! (decision 0200). Each run's exit code is the one CONTRIBUTING.md §10
//! promises, its times are kept where the run is told, under the tier that
//! ran, and a signal to the driver ends every job's process group.
//!
//! `ATOMOS_BLESS=1 cargo test -p atomos-xtask --test ci` writes the golden
//! plan under `tests/golden/plan/` again.

mod common;
mod conformant_fixture;
mod deps_fixture;
#[path = "ci/judging.rs"]
mod judging;
#[path = "ci/listing.rs"]
mod listing;
#[path = "ci/tasks.rs"]
mod tasks;

use std::fmt::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_ci::history::HEADER;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;
use conformant_fixture::CONFORMANT;

/// `SIGTERM`'s number, as signal(7) gives it on Linux.
const SIGTERM: u32 = 15;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The pipeline of the tests' repositories: each stage says what it was
/// handed, then does what the test asked of it in `ci/told`
/// ([`Fixture::told`]).
const LEGACY: &str = r#"#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
if [ -z "$ATOMOS_CI_DRIVER" ]; then echo "legacy: run through cargo xtask ci" >&2; exit 3; fi
# What the test asks of its stages, in a file of the repository's: a job
# is handed none of the caller's ATOMOS_* variables but the run's inputs.
told="$(dirname "${BASH_SOURCE[0]}")/told"
if [ -f "$told" ]; then . "$told"; fi
stage=$1; shift
echo "== $stage$([ $# -gt 0 ] && printf ' %s' "$@") tier=$ATOMOS_CI_TIER kept=$ATOMOS_CI_KEPT strict=$ATOMOS_CI_STRICT revision=${ATOMOS_FIXTURE_REVISION:-none}"
printf 'a line not ended yet'; sleep 0.1; echo ', and ended'
[ -z "$ATOMOS_CI_PART" ] || echo "part=$ATOMOS_CI_PART division=$ATOMOS_CI_DIVISION"
[ -z "$FIXTURE_RESTAGE" ] || { echo '// staged anew' > restaged.rs && git add restaged.rs; }
case " $FIXTURE_SLEEP " in *" $stage "*)
    [ -n "$FIXTURE_DEAF" ] && trap '' TERM
    sleep 600 &
    # The mask the job's program runs with, read once it is sleep: the
    # forked shell before its exec holds bash's own for a moment.
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    grep '^SigBlk:' "/proc/$!/status" > "$FIXTURE_PIDS.blocked"
    # Told through the named pipe the test made, which waits for its read.
    echo "$$ $!" > "$FIXTURE_PIDS"
    wait; wait; exit 0 ;;
esac
case " $FIXTURE_LEAK " in *" $stage "*)
    # A daemon: a session of its own, which the job's group does not hold
    # -- once setsid made it, which the job waits for: sleep runs then.
    setsid sleep 600 </dev/null >/dev/null 2>&1 &
    for _ in $(seq 1000); do [ "$(cat "/proc/$!/comm")" = sleep ] && break; sleep 0.01; done
    echo "$!" > "$FIXTURE_PIDS" ;;
esac
case " $FIXTURE_BUS " in *" $stage "*)
    # Both buses as the job is told them: the address each variable names,
    # which libdbus would connect to.
    echo "system bus: [${DBUS_SYSTEM_BUS_ADDRESS-unset}]"
    echo "session bus: [${DBUS_SESSION_BUS_ADDRESS-unset}]"
    # And the journal's stream, which a program of atomos's under test would
    # upgrade to journald's socket.
    echo "journal stream: [${JOURNAL_STREAM-unset}]" ;;
esac
case " $FIXTURE_KEEPS " in *" $stage "*)
    # Times of its own kept as ci/legacy.sh keeps an acceptance test's,
    # its directory made at the mask the job runs with where it is not yet.
    mkdir -p "$ATOMOS_CI_HISTORY" && printf '1\tcommit\ta\t1.0\tok\t%s\n' "$stage" >> "$ATOMOS_CI_HISTORY/acceptance-commit.tsv" ;;
esac
if [ "$stage" = clippy ] && [ -n "$FIXTURE_FAIL_AFTER" ]; then
    # Failed once the file named is there, within a minute: 3000 looks of
    # 20 ms, and 3 where it never came.
    for _ in $(seq 3000); do
        [ -e "$FIXTURE_FAIL_AFTER" ] && { echo "  FAIL  clippy: as the test asked"; exit 1; }
        sleep 0.02
    done
    exit 3
fi
case " $FIXTURE_RUN " in *" $stage "*)
    # What a job keeps in its run's directory, as a window test keeps the
    # pictures of a failed comparison there.
    mkdir -p "$ATOMOS_CI_RUN/atomos-pictures" && echo "$stage" > "$ATOMOS_CI_RUN/atomos-pictures/$stage" ;;
esac
case " $FIXTURE_JUDGES " in *" $stage "*)
    # A test held to its golden, blessing as the most lenient of the
    # workspace's readers of ATOMOS_BLESS did: on any value, the empty one
    # too; and the coverage stage's writer of its list.
    golden="$(dirname "${BASH_SOURCE[0]}")/golden.txt"
    if [ -n "${ATOMOS_BLESS+set}" ] || [ "${ATOMOS_COVERAGE_GAPS:-}" = write ]; then
        echo made > "$golden"; echo "wrote $golden"; exit 0
    fi
    [ "$(cat "$golden")" = made ] || { echo "  FAIL  $stage: the golden differs"; exit 1; } ;;
esac
case " $FIXTURE_LISTS " in *" $stage "*)
    echo "the job's own: $(env | sed -n 's/^\(ATOMOS_[A-Z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')" ;;
esac
case " $FIXTURE_FAIL " in *" $stage "*) echo "  FAIL  $stage: as the test asked"; exit 1 ;; esac
case " $FIXTURE_SKIP " in *" $stage "*) echo "no tool for $stage" >> "$ATOMOS_CI_SKIPS"; exit 2 ;; esac
exit 0
"#;

/// The decisions' index at its least: its Shape, and no record.
const DECISIONS: &str = "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | \
                         superseded in part | superseded | absorbed | withdrawn\n\n## Index\n\n\
                         | Document | Decision |\n| --- | --- |\n";

/// The record of the decision the release set's header names, which the
/// driver writes into every fixture's tree.
const ONE_BUILD: &str = "0318-one-build-for-every-image.md";

/// What the test asks of its stand-ins written in Python, read from
/// `ci/told` beside them ([`Fixture::told`]): the driver hands no program
/// of the caller's `ATOMOS_*` variables but the run's inputs.
const TOLD: &str = r#"import os, sys, time
told = {}
path = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "told")
if os.path.exists(path):
    for line in open(path):
        name, _, value = line.rstrip("\n").partition("=")
        told[name] = value.strip("'")
"#;

/// The revision a run builds, stated as two variables.
const REVISION: &str = r#"if told.get("FIXTURE_NO_REVISION"):
    print("no commit to state", file=sys.stderr)
    sys.exit(1)
print("ATOMOS_FIXTURE_REVISION=0123abc")
print("ATOMOS_FIXTURE_DIRTY=0")
"#;

/// A list of the host's tools every machine has: `/dev/null`, declared as
/// every list of `ci/` is (CONTRIBUTING §10, C-LISTS-1).
const TOOLS: &str = "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
                     device\t/dev/null\t-\tall\tthe tests' one need\n";

/// The pin of a repository the contract stage passes: a concrete stable
/// release, which the deps stage's one reader of it takes.
const PINNED: &str = "1.99.0";

/// The register of technology choices in `docs/planning/performance.md`
/// (C-TECHNOLOGY-1): a row for each of its layers, chosen by the fixture's
/// settled question, looked at on `day`.
fn register(day: &str) -> String {
    let mut rows = String::new();
    for layer in [
        "Kernel interfaces",
        "Storage and compression",
        "TLS and HTTP",
        "Network",
        "Journal and logs",
        "Image format and updates",
        "Start of the machine",
        "Build",
        "Test",
        "Databases",
        "Rendering",
        "Input",
        "Codecs",
        "Power",
    ] {
        rows.push_str("| ");
        rows.push_str(layer);
        rows.push_str(" | the fixture's | Q-1 | another | none | ");
        rows.push_str(day);
        rows.push_str(" |\n");
    }
    format!(
        "# Performance\n\n## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
         compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
         {rows}"
    )
}

/// A repository of a test's own, its history and its build directory
/// beside it, in a directory removed when the test ends.
struct Fixture {
    directory: tempfile::TempDir,
}

/// The table of budgets of a fixture, its one row stage 1's bound of
/// `seconds` of the processor: its instrument the fixture's program, its
/// breaker the one test a conformant fixture holds ([`CONFORMANT`]).
fn budgets(seconds: &str) -> String {
    format!(
        "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
         instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n\
         stage-one\tprocessor time of the commit tier\tprocessor-seconds\tstage:commit\t\
         cpu-gate\t<= {seconds}\tthe fixture's\tcrates/atomos-xtask/src/main.rs::main\t0220\t\
         STD-BUILD-09\tcrates/atomos-modules/tests/golden.rs::each_module_writes_its_cases\t\
         the fixture's\n"
    )
}

impl Fixture {
    /// A repository whose list of tools is `tools`, its files staged: with
    /// the workspace and fuzz targets' project the deps fixture writes, which
    /// the contract stage's job of the test targets asks cargo for, and the
    /// character database and width table the lint stage's rule of \u{a7}6b
    /// reads.
    fn new(tools: &str) -> Self {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let fixture = Self { directory };
        for (path, text) in [
            ("ci/legacy.sh", LEGACY),
            ("ci/revision.py", &format!("{TOLD}{REVISION}")),
            ("ci/tools.tsv", tools),
            ("ci/budgets.tsv", budgets("900").as_str()),
            ("crates/atomos-xtask/src/main.rs", "fn main() {}\n"),
            // The records the rules read (§8), each at its least.
            ("CONTRIBUTING.md", "# Contributing\n"),
            ("docs/QUESTIONS.md", "| Q-1 | a question |\n"),
            ("ci/oracles/packages.lock", "# The oracles' lock list.\n"),
            // The oracle groups, none, and the packages pinned for them.
            (
                "ci/oracles.tsv",
                "# No oracle group.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
            ),
            ("ci/oracles/packages", "# The packages it is pinned from.\n"),
            ("docs/planning/roadmap.md", "# Roadmap\n"),
            // The decision the release set's header names (C-RECORDS-1),
            // its row added once the deps fixture's has been.
            ("docs/decisions/README.md", DECISIONS),
            (
                &format!("docs/decisions/{ONE_BUILD}"),
                "# 0318 -- One build for every image\n\n**Status:** accepted\n",
            ),
            (
                "docs/measurements/README.md",
                "# Measurements\n\n[0220](0220-the-fixture-s-bound.md)\n",
            ),
            // The measurement stage 1's bound stands on (C-BUDGETS-1).
            (
                "docs/measurements/0220-the-fixture-s-bound.md",
                "# 0220 -- The fixture's bound\n",
            ),
            // The tests on their way out, none: a run reads the list before
            // its jobs, and one not in the index is never taken as empty.
            (
                "ci/obsolete.tsv",
                "# Nothing on its way out.\n# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n",
            ),
            // What the repository's rules ask of every tree besides: the
            // registry of generated files, naming the two locks the deps
            // fixture writes and the release set its driver writes, and the
            // documentation's two entries, every
            // page of the brain linked from its own.
            (
                "ci/generated.tsv",
                "# kind: data\n\
                 # columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
                 Cargo.lock\tcargo update\tCargo.toml\theld: cargo --locked\tthe lock\n\
                 fuzz/Cargo.lock\tcargo update --manifest-path fuzz/Cargo.toml\t\
                 fuzz/Cargo.toml\theld: cargo --locked\tthe fuzz targets' lock\n\
                 crates/atomos-epoch/data/release-set.tsv\tcargo xtask features regenerate\t\
                 every member's manifest\theld: cargo xtask features check\tthe release set\n",
            ),
            (
                "docs/README.md",
                "# The brain\n\n[The questions](QUESTIONS.md), [the roadmap](planning/roadmap.md), \
                 [the decisions](decisions/README.md), [the measurements](measurements/README.md), \
                 [the modules](modules/README.md), [the test kinds](test-kinds.md), \
                 [performance](planning/performance.md)\n",
            ),
            ("manual/src/SUMMARY.md", "# Summary\n"),
            // The format table, which the formats' rules read (C-FORMATS-1
            // and C-FORMATS-2): no format owned.
            (
                "ci/formats.tsv",
                "# No format owned.\n# kind: data\n\
                 # columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\t[standard:]\t[versions:]\twhy\n",
            ),
            // The table of test kinds, which the deps fixture adds its
            // crates' rows to (\u{a7}7 test kinds).
            (
                "docs/test-kinds.md",
                "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n",
            ),
        ] {
            fixture.write(path, text);
        }
        // A character database of no line, and the width table it makes.
        let database = atomos_conformance::character_database::FILES.map(|file| {
            let header = if file == "emoji-data.txt" {
                "# emoji-data.txt\n# Version: 18.0\n".to_owned()
            } else {
                format!("# {}-18.0.0.txt\n", file.trim_end_matches(".txt"))
            };
            fixture.write(
                &format!(
                    "{}{file}",
                    atomos_conformance::character_database::DIRECTORY
                ),
                &header,
            );
            header
        });
        let table = atomos_conformance::character_database::generated(
            database.each_ref().map(String::as_str),
        )
        .expect("a table");
        fixture.write(atomos_conformance::character_database::TABLE, &table);
        let said = Run::new("date")
            .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
            .output()
            .expect("date ran");
        // The register of technology choices, a row for each layer, each
        // looked at on the day of the run, UTC's: a row a change writes is
        // looked at within 60 days of it (C-TECHNOLOGY-2).
        let today = String::from_utf8_lossy(said.stdout.get(..10).expect("a day"));
        fixture.write("docs/planning/performance.md", &register(&today));
        // A repository first, on develop, which the change's base is read
        // against: the deps fixture writes its resolved features with the
        // driver, which asks Git for the repository's root.
        fixture.git(&["init", "-q", "-b", "develop"]);
        deps_fixture::workspace(&fixture.root());
        // The release set's decision's row after the deps fixture's 0159:
        // the index's rows go in the order of their numbers.
        let index = fixture.root().join("docs/decisions/README.md");
        let mut text = std::fs::read_to_string(&index).expect("the index read");
        let _ = writeln!(text, "| [0318]({ONE_BUILD}) | One build for every image |");
        std::fs::write(index, text).expect("written");
        fixture.git(&["add", "."]);
        fixture
    }

    /// The fixture's own `RUSTUP_HOME`, which holds the machine's
    /// toolchains linked and nothing else: a run of the driver here never
    /// reads the machine's toolchain snapshot.
    fn rustup(&self) -> PathBuf {
        self.directory.path().join("rustup")
    }

    /// The environment that points the driver at the fixture's own
    /// `RUSTUP_HOME`, where the toolchain snapshot's place is; and a home
    /// with no toolchain leaves rustup's proxy nothing to run, so the
    /// compiler Cargo asks of the target is named
    /// too -- the one beside the cargo that runs the tests.
    fn toolchain(&self) -> [(&'static str, PathBuf); 2] {
        self.installed();
        let rustc = std::env::var_os("CARGO").map_or_else(
            || PathBuf::from("rustc"),
            |cargo| PathBuf::from(cargo).with_file_name("rustc"),
        );
        [("RUSTUP_HOME", self.rustup()), ("RUSTC", rustc)]
    }

    /// The machine's installed toolchains, each linked into the fixture's
    /// home under its name: a proxy of rustup's that a run of the driver
    /// starts -- `cargo fmt`, cargo under the checkout's pin -- finds its
    /// toolchain installed, and never asks the network for one, which a
    /// test has none of (§7).
    fn installed(&self) {
        let machine = std::env::var_os("RUSTUP_HOME").map_or_else(
            || PathBuf::from(std::env::var_os("HOME").expect("a home")).join(".rustup"),
            PathBuf::from,
        );
        let linked = self.rustup().join("toolchains");
        std::fs::create_dir_all(&linked).expect("made");
        for entry in
            std::fs::read_dir(machine.join("toolchains")).expect("the machine's toolchains")
        {
            let entry = entry.expect("an entry");
            let link = linked.join(entry.file_name());
            if !link.exists() {
                std::os::unix::fs::symlink(entry.path(), link).expect("linked");
            }
        }
    }

    /// The repository.
    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    /// Where its times are kept.
    fn history(&self) -> PathBuf {
        self.directory.path().join("history")
    }

    /// `text` written to `path` in the repository.
    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    /// Git asked in the repository.
    fn git(&self, arguments: &[&str]) {
        let said = Run::new("git")
            .args(arguments)
            .current_dir(self.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
    }

    /// The repository made one every job of stage 1 passes: its workspace's
    /// program in form, the lists the rules read, the documents the docs
    /// rules read, the manual's style configuration, committed in form; and
    /// a Vale of the test's own that finds nothing, first on the `PATH`
    /// returned.
    fn conformant(&self) -> String {
        for (path, text) in CONFORMANT {
            self.write(path, text);
        }
        // Its deny.toml, the deps fixture's: the licence rule's list is
        // §11's table, which the graph job holds it to.
        self.write("deny.toml", &deps_fixture::deny());
        let bin = self.directory.path().join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        atomos_testkit::executable::write(bin.join("vale"), "#!/bin/sh\nexit 0\n", 0o755);
        // Two commits: the secrets scan reads the history since the last
        // but one, which a lone root commit has not.
        for message in ["chore: the start", "feat: the fixture"] {
            self.git(&["add", "."]);
            self.git(&[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "--no-verify",
                "-m",
                message,
            ]);
        }
        format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    /// The repository made one the contract stage's jobs of the driver's
    /// own beside the stage's script pass: the tree stage 1 passes and a
    /// workspace Cargo resolves joined to it, the cryptography audit's
    /// tables, and a concrete stable release pinned, staged.
    fn audited(&self) {
        // The tree stage 1 passes, which the workspace's crates join: its
        // table of test kinds and its records' index gain their rows.
        for (path, text) in CONFORMANT {
            self.write(path, text);
        }
        deps_fixture::audited(&self.root());
        self.write(
            "rust-toolchain.toml",
            &format!("[toolchain]\nchannel = \"{PINNED}\"\n"),
        );
        self.git(&["add", "."]);
    }

    /// The repository made one every job of stage 1 passes
    /// ([`Self::conformant`]), the deps stage's workspace and tools beside
    /// it: the `PATH` and the `CARGO_HOME` a run is to be given.
    fn passing(&self) -> [String; 2] {
        // The deps stage's jobs judge the workspace the fixture was made
        // with ([`Fixture::new`]): one each passes.
        let conformant = self.conformant();
        let cargo_home = self.directory.path().join("cargo-home");
        let tools = deps_fixture::tools(&self.directory.path().join("tools"), &cargo_home);
        [
            format!("{}:{conformant}", tools.display()),
            cargo_home.display().to_string(),
        ]
    }

    /// What the test asks of its stand-ins -- the pipeline's stages and
    /// its sweep, the holder and the revision's statement: each variable
    /// `FIXTURE_<name>` set as `told` says, in `ci/told`, which each reads.
    fn told(&self, told: &[(&str, &str)]) {
        let mut written = String::new();
        for (name, value) in told {
            assert!(!value.contains('\''), "{value}");
            let _ = writeln!(written, "FIXTURE_{name}='{value}'");
        }
        self.write("ci/told", &written);
    }

    /// The driver run in the repository with `arguments` and `environment`.
    fn xtask(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
        let mut run = self.command(arguments).current_dir(self.root());
        for (name, value) in environment {
            run = run.env(name, value);
        }
        Said::from(run.output().expect("the driver ran"))
    }

    /// The driver's command, told where to keep what it keeps, and handed
    /// none of the test's own variables of the project's -- a driver started
    /// by a gate's job finds the gate's, which its plan would say, and the
    /// base of the test's own run, a commit of the gate's tree, is not in
    /// the fixture's repository -- nor the testkit's mark of the buses it
    /// gave ([`atomos_testkit::bus::GIVEN`]): the driver closes its jobs'
    /// buses itself. A test names a variable of its own over it.
    fn command(&self, arguments: &[&str]) -> Run {
        let [(home, rustup), (compiler, rustc)] = self.toolchain();
        std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.as_encoded_bytes().starts_with(b"ATOMOS_"))
            .fold(
                Run::new(PROGRAM).env_remove(atomos_testkit::bus::GIVEN),
                Run::env_remove,
            )
            .args(arguments)
            .env(home, rustup)
            .env(compiler, rustc)
            .env("ATOMOS_CI_HISTORY", self.history())
            .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .timeout(Timeout::Start)
    }

    /// The rows kept in the history's `stages.tsv`: tier, result, name --
    /// each of the ten fields its header names ([`Fixture::rows`]).
    fn kept(&self) -> Vec<(String, String, String)> {
        self.rows()
            .iter()
            .map(|fields| (fields[1].clone(), fields[4].clone(), fields[5].clone()))
            .collect()
    }

    /// The work each row of the history's `stages.tsv` that says it kept:
    /// its stage's name and its count (roadmap M0.440).
    fn worked(&self) -> Vec<(String, u64)> {
        self.rows()
            .iter()
            .filter_map(|fields| Some((fields[5].clone(), fields[7].parse().ok()?)))
            .collect()
    }

    /// The fields of each row of the history's `stages.tsv`, its header
    /// first and passed over, held to its one form: ten fields, the
    /// processor time a number of seconds; a stage's work `-`, or a whole
    /// number where it counts it, its load `-` both; a whole run's work
    /// `-`, its processor time and load numbers never below nought.
    fn rows(&self) -> Vec<Vec<String>> {
        let text = std::fs::read_to_string(self.history().join("stages.tsv")).unwrap_or_default();
        let mut lines = text.lines();
        if let Some(first) = lines.next() {
            assert_eq!(first, atomos_ci::history::HEADER, "{text}");
        }
        lines
            .map(|line| {
                let fields: Vec<String> = line.split('\t').map(str::to_owned).collect();
                assert_eq!(fields.len(), 10, "{line}");
                let number = |field: &String| field.parse::<f64>().is_ok_and(|value| value >= 0.0);
                let whole = fields[5].starts_with("the ") && fields[5].ends_with(" tier");
                if whole {
                    assert!(
                        number(&fields[6]) && fields[7] == "-" && fields[8..].iter().all(number),
                        "{line}"
                    );
                    return fields;
                }
                assert!(number(&fields[6]), "{line}");
                assert_eq!(fields[8..], ["-", "-"], "{line}");
                assert!(
                    fields[7] == "-"
                        || (["commit", "secrets"].contains(&fields[5].as_str())
                            && fields[7].parse::<u64>().is_ok()),
                    "{line}"
                );
                fields
            })
            .collect()
    }
}

/// A row of the history: tier, result, name.
fn row(tier: &str, result: &str, name: &str) -> (String, String, String) {
    (tier.to_owned(), result.to_owned(), name.to_owned())
}

#[test]
fn a_job_reaches_no_bus_and_no_journal_of_the_machine_or_the_person() {
    let fixture = Fixture::new(TOOLS);
    // The machine's system bus and the person's session bus, each stood in
    // for by a socket that listens, and named to the driver as a desktop's
    // shell names the real ones.
    let machine = atomos_testkit::shallow::directory("buses").expect("a directory");
    let listening = |name: &str| {
        let socket = machine.path().join(name);
        let listening = UnixListener::bind(&socket).expect("bound");
        listening.set_nonblocking(true).expect("set");
        (listening, format!("unix:path={}", socket.display()))
    };
    let (system, system_address) = listening("system");
    let (session, session_address) = listening("session");
    fixture.told(&[("BUS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", &system_address),
            ("DBUS_SESSION_BUS_ADDRESS", &session_address),
            // A stream the shell's standard error would be, were it the
            // journal's.
            ("JOURNAL_STREAM", "8:1234"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    // Each bus the job is told is the one that is none: a socket's path
    // beneath a file, which a connection is refused at as libdbus would be.
    for bus in ["system", "session"] {
        assert!(
            all.contains(&format!("{bus} bus: [{}]", atomos_ci::task::NO_BUS)),
            "{all}"
        );
    }
    let none = atomos_ci::task::NO_BUS
        .strip_prefix("unix:path=")
        .expect("a socket's path");
    assert_eq!(
        UnixStream::connect(none)
            .map(|_| ())
            .map_err(|error| error.kind()),
        Err(std::io::ErrorKind::NotADirectory)
    );
    // Nothing came to either bus.
    for (bus, listening) in [("system", system), ("session", session)] {
        assert_eq!(
            listening.accept().map(|_| ()).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "{bus}"
        );
    }
    // No stream is the journal's for what the job runs (decision 0256).
    assert!(
        all.contains(&format!(
            "journal stream: [{}]",
            atomos_ci::task::NO_JOURNAL_STREAM
        )),
        "{all}"
    );
}

#[test]
fn stages_that_pass_end_in_nought_and_are_kept_under_the_tier_that_runs_them() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(all.contains("every job ran and passed"), "{all}");
    // Nothing the driver started is left to the reaper.
    assert!(!said.errors.contains("process(es)"), "{said:?}");
    assert!(
        all.contains("== clippy tier=commit kept=feature strict=0 revision=0123abc"),
        "the stage is handed the run's tier and revision: {all}"
    );
    assert!(all.contains("a line not ended yet, and ended"), "{all}");
    assert_eq!(
        fixture.kept(),
        [
            row("feature", "ok", "clippy"),
            row("feature", "ok", "contract")
        ]
    );
    // Each run leaves its plan, its events and each job's log.
    let runs: Vec<PathBuf> = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(runs.len(), 1);
    for file in [
        "plan.txt",
        "events.jsonl",
        "clippy-wayland-panics.log",
        "clippy-legacy.log",
        "contract-legacy.log",
        "contract-cryptography.log",
        "contract-suites.log",
        "contract-obsolete.log",
    ] {
        assert!(runs[0].join(file).is_file(), "{file}");
    }
    // Six jobs, each started and ended: clippy's two -- the compositor's
    // protocol code held to no reachable panic, and the shell script's
    // checks -- and the contract stage's four -- the shell script's checks,
    // the cryptography audit, the test targets' suites and the tests on
    // their way out. The fixture's list is empty: no line says a test left
    // out.
    let events = std::fs::read_to_string(runs[0].join("events.jsonl")).expect("read");
    assert_eq!(events.lines().count(), 12, "{events}");
    assert!(!events.contains(r#""event":"left out""#), "{events}");
    assert!(events.contains(r#""outcome":"passed""#), "{events}");
    // Each job's end says what it spent of the processor.
    for ended in events
        .lines()
        .filter(|line| line.contains(r#""event":"ended""#))
    {
        assert!(ended.contains(r#""processor":"#), "{ended}");
    }
}

/// A job is given its run's directory, `target/ci/<run>/`, as
/// `ATOMOS_CI_RUN`: what it keeps there -- a window test's pictures of a
/// failed comparison, `atomos-pictures/` (CONTRIBUTING §5d rule 32) -- is
/// kept with the run's plan and logs, which a gate brings home.
#[test]
fn a_job_keeps_what_it_leaves_in_its_run_s_directory() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("RUN", "clippy")]);
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let runs: Vec<PathBuf> = std::fs::read_dir(fixture.directory.path().join("target/ci"))
        .expect("the runs' directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(runs[0].join("plan.txt").is_file(), "{runs:?}");
    assert_eq!(
        std::fs::read_to_string(runs[0].join("atomos-pictures/clippy")).ok(),
        Some("clippy\n".to_owned())
    );
}

#[test]
fn on_a_fresh_home_the_times_are_kept_in_the_ci_s_own_state_directory_and_never_in_atomos_s() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new(TOOLS);
    let home = fixture.directory.path().join("home");
    std::fs::create_dir(&home).expect("a fresh home");
    fixture.told(&[("KEEPS", "clippy")]);
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env_remove("ATOMOS_CI_HISTORY")
            .env_remove("XDG_STATE_HOME")
            .env("HOME", &home)
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    // The state directory holds the CI's directory alone: atomos's own,
    // `atomos`, is left for atomos to make at 0700 (decision 0101), which
    // it refuses where it finds it of any other mode.
    let state = home.join(".local/state");
    let names: Vec<_> = std::fs::read_dir(&state)
        .expect("the state directory")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert_eq!(names, ["atomos-ci"]);
    let machines: Vec<PathBuf> = std::fs::read_dir(state.join("atomos-ci"))
        .expect("the CI's directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    assert_eq!(machines.len(), 1, "one machine: {machines:?}");
    let kept = std::fs::read_to_string(machines[0].join("stages.tsv")).expect("the stages' times");
    let mut lines = kept.lines();
    assert_eq!(lines.next(), Some(atomos_ci::history::HEADER), "{kept}");
    let row: Vec<&str> = lines.next().expect("its row").split('\t').collect();
    assert_eq!((row[4], row[5]), ("ok", "clippy"), "{kept}");
    assert!(row[6].parse::<f64>().is_ok(), "its processor time: {kept}");
    // The stage's own times went where the driver made the directory before
    // it ran: every directory at 0700, none at the jobs' mask.
    let its_own = std::fs::read_to_string(machines[0].join("acceptance-commit.tsv"))
        .expect("the stage's own times");
    assert_eq!(its_own, "1\tcommit\ta\t1.0\tok\tclippy\n");
    for made in [
        &home.join(".local"),
        &state,
        &state.join("atomos-ci"),
        &machines[0],
    ] {
        let mode = std::fs::symlink_metadata(made)
            .expect("there")
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700, "{}", made.display());
    }
}

#[test]
fn a_run_s_times_name_the_commit_it_ran_on() {
    let fixture = Fixture::new(TOOLS);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "a fixture",
    ]);
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
    let stages = std::fs::read_to_string(fixture.history().join("stages.tsv")).expect("kept");
    // Its first row's, after the header.
    let commit = stages
        .lines()
        .nth(1)
        .and_then(|row| row.split('\t').nth(2))
        .expect("a commit");
    assert!(
        commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit()),
        "{stages}"
    );
}

// Requirement: M0.306, a run of a part opens its events with what it is
// -- its part, the revision, the index Git names and whether the working
// tree is it, the tier, its jobs -- and tells the stage its part; a tree
// whose working files are not its index says so. Technique: state, a run
// on a staged tree and one with an untracked file. Oracle: the brief's
// evidence, and `git ls-files --stage -z | git hash-object --stdin` asked
// of the fixture by the test itself.
#[test]
fn a_part_of_the_effect_stage_opens_its_events_with_its_part_and_its_tree() {
    let fixture = Fixture::new(TOOLS);
    fixture.write(
        "ci/revision.py",
        "print('ATOMOS_COMMIT=0123abc-dirty')\nprint('ATOMOS_COMMIT_DATE=2026-12-24')\n",
    );
    // The build directory ignored, as the repository's own: the run's lock
    // is made there before the run reads its tree.
    fixture.write(".gitignore", "/target/\n");
    fixture.git(&["add", "."]);
    let listed = Run::new("git")
        .args(["ls-files", "--stage", "-z"])
        .current_dir(fixture.root())
        .output()
        .expect("git ran");
    let index = Run::new("git")
        .args(["hash-object", "--stdin"])
        .current_dir(fixture.root())
        .stdin(listed.stdout)
        .output()
        .expect("git ran");
    let index = String::from_utf8_lossy(&index.stdout).trim().to_owned();
    // The newest run's events: runs are named `<seconds>-<process>`,
    // ordered as numbers -- by their names' text, a run of process 100000
    // sorts before one of 99999 of the same second.
    let events = |said: &common::Said| -> Vec<atomos_json::Value> {
        assert_eq!(said.code, Some(0), "{said:?}");
        let newest = std::fs::read_dir(fixture.directory.path().join("target/ci"))
            .expect("the runs' directory")
            .map(|entry| entry.expect("an entry").path())
            .filter_map(|run| {
                let name = run.file_name()?.to_str()?.to_owned();
                let (seconds, process) = name.split_once('-')?;
                Some((
                    (seconds.parse::<u64>().ok()?, process.parse::<u64>().ok()?),
                    run,
                ))
            })
            .max()
            .expect("a run")
            .1;
        std::fs::read_to_string(newest.join("events.jsonl"))
            .expect("read")
            .lines()
            .map(|line| atomos_json::from_str(line).expect("JSON"))
            .collect()
    };
    let opening = |said: &common::Said| events(said).swap_remove(0);
    let closing = |said: &common::Said| events(said).pop().expect("a last line");
    let said = fixture.xtask(&["ci", "--part", "2/3", "effect"], &[]);
    assert!(said.all().contains("part=2/3 division="), "{said:?}");
    assert_eq!(
        opening(&said),
        atomos_json::json!({
            "event": "part",
            "part": 2,
            "of": 3,
            "revision": "0123abc-dirty",
            "index": index,
            "staged": true,
            "tier": "commit",
            "strict": false,
            "jobs": ["effect/legacy"],
        })
    );
    // Closed with its tree read again: the same index, still staged.
    assert_eq!(
        closing(&said),
        atomos_json::json!({"event": "closed", "index": index, "staged": true})
    );
    // A stage that stages anew beneath the part: the run's close names the
    // new index, which the verdict holds to the opening's.
    let said = fixture.xtask(
        &["ci", "--part", "2/3", "effect"],
        &[("FIXTURE_RESTAGE", "1")],
    );
    let (opened, closed) = (opening(&said), closing(&said));
    assert_eq!(opened["index"], index.as_str());
    assert_eq!(closed["event"], "closed");
    assert_ne!(closed["index"], opened["index"], "{closed}");
    fixture.git(&["rm", "--cached", "--quiet", "restaged.rs"]);
    std::fs::remove_file(fixture.root().join("restaged.rs")).expect("removed");
    // Strict, as asked; and a whole run never a part, whatever the caller's
    // environment holds.
    let said = fixture.xtask(&["ci", "--strict", "--part", "2/3", "effect"], &[]);
    assert_eq!(opening(&said)["strict"], true);
    let said = fixture.xtask(&["ci", "effect"], &[("ATOMOS_CI_PART", "1/2")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(!said.all().contains("part="), "{said:?}");
    fixture.write("untracked.rs", "fn main() {}\n");
    let said = fixture.xtask(&["ci", "--part", "1/3", "effect"], &[]);
    assert_eq!(opening(&said)["staged"], false);
    // A run whose revision is not stated has nothing to name its tree by.
    fixture.write(
        "ci/revision.py",
        "print('ATOMOS_COMMIT_DATE=2026-12-24')\nprint('X=1')\n",
    );
    let said = fixture.xtask(&["ci", "--part", "1/3", "effect"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("stated no ATOMOS_COMMIT, which a part's evidence names"),
        "{said:?}"
    );
}

#[test]
fn a_stage_of_stage_2_named_alone_is_kept_under_stage_2() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = fixture.xtask(&["ci", "contract"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains("== contract tier=commit kept=feature"),
        "{said:?}"
    );
    assert_eq!(fixture.kept(), [row("feature", "ok", "contract")]);
}

#[test]
fn a_whole_tier_sweeps_first_runs_the_driver_s_own_jobs_and_keeps_its_own_time() {
    let fixture = Fixture::new(TOOLS);
    let [path, cargo_home] = fixture.passing();
    // A build directory for the sweep to say.
    std::fs::create_dir_all(fixture.root().join("target")).expect("made");
    let said = fixture.xtask(
        &["ci"],
        &[("PATH", path.as_str()), ("CARGO_HOME", cargo_home.as_str())],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("target: 0.0 GB, after removing 0.0 GB"),
        "{all}"
    );
    for job in [
        "commit/messages",
        "format/rustfmt",
        "lint/rules",
        "unsafe/rules",
        "deps/rules",
        "deps/graph",
        "deps/shipped",
        "deps/deny",
        "deps/deny-fuzz",
        "deps/audit",
        "deps/machete",
        "deps/features",
        "deps/binding",
        "secrets/scan",
        "docs/rules",
        "docs/style",
    ] {
        assert!(all.contains(job), "{job}: {all}");
    }
    assert!(all.contains("0 finding(s)"), "{all}");
    assert!(
        all.contains("every page of the manual reads in its style"),
        "{all}"
    );
    // The rules over the change against its base, the budgets' among
    // them, which hold stage 1's bound (C-BUDGETS-2).
    assert!(
        all.contains("rule(s) over the change, commit by commit from the base ")
            && all.contains("C-BUDGETS-2, §5d rule 45 (B): "),
        "{all}"
    );
    let kept = fixture.kept();
    assert_eq!(kept.len(), 8, "{kept:?}");
    assert!(
        kept.iter()
            .all(|(tier, result, _)| tier == "commit" && result == "ok")
    );
    assert_eq!(kept.last(), Some(&row("commit", "ok", "the commit tier")));
    // The stages whose work is the change's size keep how much they did,
    // as their jobs said it (roadmap M0.440): the one commit since the
    // block's base -- HEAD's parent, as the one resolver gives it for a
    // clean HEAD on develop (REQ-CI-654) -- and the files the secrets stage
    // said it read.
    let read: u64 = all
        .lines()
        .find_map(|line| line.trim().split_once(" file(s) and version(s) since "))
        .and_then(|(count, _)| count.parse().ok())
        .unwrap_or_else(|| panic!("the secrets stage says what it read: {all}"));
    assert!(all.contains("1 commit(s) of the block, since "), "{all}");
    assert_eq!(
        fixture.worked(),
        [("commit".to_owned(), 1), ("secrets".to_owned(), read)]
    );
    // Its processor time against stage 1's bound, the clock's beside it
    // (decision 0279 section 4, the coordinator's 12.2 of 2026-12-22).
    assert!(
        all.contains("the commit tier spent ")
            && all.contains(" s of the processor, its bound 900 s, in "),
        "{all}"
    );
    // Each job's row of the summary says what it spent of the processor.
    assert!(
        all.lines()
            .any(|line| line.contains("lint/rules") && line.contains(" of the processor")),
        "{all}"
    );
}

/// Verifies: stage 1's bound fails a whole run of the commit tier above it
/// and is read before any job (the coordinator's decision 12.2 and ruling
/// of 2026-12-23: a gate, never only said). Technique: boundary
/// value (a bound of nought, which any run is above) and a partition by the
/// bound's file (in the index, not). Oracle: the ruling's "the gate fails
/// above a bound".
#[test]
fn a_whole_commit_tier_above_its_bound_fails_and_one_without_a_bound_never_starts() {
    let fixture = Fixture::new(TOOLS);
    let [path, cargo_home] = fixture.passing();
    let environment = [("PATH", path.as_str()), ("CARGO_HOME", cargo_home.as_str())];
    fixture.write("ci/budgets.tsv", &budgets("0"));
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("its bound 0 s, in ") && all.contains(": above its bound"),
        "{all}"
    );
    assert!(all.contains("the run's time fails it"), "{all}");
    assert_eq!(
        fixture.kept().last(),
        Some(&row("commit", "slow", "the commit tier"))
    );
    // No bound in the index: refused before any job runs.
    fixture.git(&["rm", "-q", "--cached", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["ci"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("stage 1's bound, the row stage-one of ci/budgets.tsv, is not in the index"),
        "{all}"
    );
    assert!(!all.contains("format/rustfmt"), "{all}");
}

/// A `cargo` that spends the processor -- a loop of the shell's, some
/// seconds long -- before it runs the fixture's own, `@CARGO@`: each time
/// where `FIXTURE_ONCE` names no file, and with `FIXTURE_ONCE_MADE` set
/// it makes that file, so that only its first run spends.
const SPENDING: &str = "#!/bin/bash\n\
    if [ ! -e \"$FIXTURE_ONCE\" ]; then\n\
        i=0; while [ \"$i\" -lt 1500000 ]; do i=$((i + 1)); done\n\
        if [ -n \"${FIXTURE_ONCE_MADE:-}\" ]; then : >\"$FIXTURE_ONCE\"; fi\n\
    fi\n\
    exec @CARGO@ \"$@\"\n";

/// Verifies: REQ-CI-780. Technique: state transition of a stage that
/// compiles nothing, run by the driver: more than twice its level, then
/// run again at once on the same tree -- slow again (the run fails), or
/// at its level (it passes) -- each run kept. Oracle: decision 0358 and
/// the coordinator's ruling of 2026-12-25 -- the driver repeats a slow
/// stage once at once on the same tree, and says both times.
#[test]
fn a_stage_slow_once_is_run_again_at_once_on_the_same_tree() {
    for once in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let [path, cargo_home] = fixture.passing();
        // The driver starts the cargo `CARGO` names, which a test is given.
        let fixture_cargo = format!("{}/cargo", path.split(':').next().expect("the tools"));
        let environment = [
            ("PATH", path.as_str()),
            ("CARGO_HOME", cargo_home.as_str()),
            ("CARGO", fixture_cargo.as_str()),
        ];
        // Its level here: what a run of it spends, kept five times more
        // on another tree.
        let said = fixture.xtask(&["ci", "format"], &environment);
        assert_eq!(said.code, Some(0), "{said:?}");
        let stages = fixture.history().join("stages.tsv");
        let kept = std::fs::read_to_string(&stages).expect("kept");
        // Its first row, after the header.
        let first = kept.lines().nth(1).expect("a row").to_owned();
        let mut fields: Vec<&str> = first.split('\t').collect();
        fields[2] = "another";
        let level = fields.join("\t");
        std::fs::write(
            &stages,
            format!(
                "{}\n{}",
                atomos_ci::history::HEADER,
                format!("{level}\n").repeat(6)
            ),
        )
        .expect("written");
        // A cargo that spends seconds before the fixture's own.
        let spending = fixture.directory.path().join("spending");
        std::fs::create_dir_all(&spending).expect("made");
        let cargo = spending.join("cargo");
        atomos_testkit::executable::write(
            &cargo,
            SPENDING.replace("@CARGO@", &fixture_cargo),
            0o755,
        );
        let cargo = cargo.display().to_string();
        let marker = fixture.directory.path().join("once");
        let path = format!("{}:{path}", spending.display());
        let marker = marker.display().to_string();
        let mut environment = vec![
            ("PATH", path.as_str()),
            ("CARGO_HOME", cargo_home.as_str()),
            ("CARGO", cargo.as_str()),
            ("FIXTURE_ONCE", marker.as_str()),
        ];
        if once {
            environment.push(("FIXTURE_ONCE_MADE", "1"));
        }
        let said = fixture.xtask(&["ci", "format"], &environment);
        let all = said.all();
        assert!(
            all.contains("format: run again at once on the same tree, as it took more than twice its level (decision 0358): first "),
            "{all}"
        );
        let kept = fixture.kept();
        assert_eq!(kept.len(), 8, "{kept:?}");
        assert_eq!(kept[6], row("commit", "slow", "format"));
        if once {
            assert_eq!(said.code, Some(0), "{said:?}");
            assert!(["ok", "high"].contains(&kept[7].1.as_str()), "{kept:?}");
        } else {
            assert_eq!(said.code, Some(1), "{said:?}");
            assert_eq!(kept[7], row("commit", "slow-again", "format"));
            assert!(
                all.contains("in two runs of this tree on this machine"),
                "{all}"
            );
        }
    }
}

/// The fuzz workspace of a repository the replay is run in: one target,
/// which waits on the input `wait` -- and says that it does, where
/// `FIXTURE_WAITING` names a file -- and passes every other.
const FUZZ: [(&str, &str); 4] = [
    (
        "fuzz/Cargo.toml",
        "[package]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\
         publish = false\n\n[workspace]\n\n[[bin]]\nname = \"waits\"\npath = \"targets/waits.rs\"\n",
    ),
    (
        "fuzz/Cargo.lock",
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
         editing.\nversion = 4\n\n[[package]]\nname = \"fixture-fuzz\"\nversion = \"0.0.0\"\n",
    ),
    (
        "fuzz/targets/waits.rs",
        "fn main() {\n    use std::io::Read as _;\n    \
         use std::os::unix::process::CommandExt as _;\n    let mut data = Vec::new();\n    \
         std::io::stdin().read_to_end(&mut data).ok();\n    if data == b\"wait\" {\n        \
         let error = std::process::Command::new(\"bash\")\n            \
         .args([\"-c\", \"trap '' TERM; echo $$ > \\\"$FIXTURE_WAITING\\\"; exec sleep 600\"])\n            \
         .exec();\n        panic!(\"{error}\");\n    }\n}\n",
    ),
    ("fuzz/corpus/waits/seed", "a seed"),
];

/// Verifies: REQ-CI-12. Technique: state transition of a run. Oracle:
/// decision 0200 -- the replay is a job of the driver's own, which a run
/// plans, runs and ends as it does every job: it passes in a run, as a
/// program of the driver's own whose processor time is kept, and another
/// job's failure ends it, and what it runs, rather than waiting it out.
#[test]
fn the_replay_is_a_program_of_the_driver_s_own_that_another_job_s_failure_ends() {
    let fixture = Fixture::new(TOOLS);
    for (path, text) in FUZZ {
        fixture.write(path, text);
    }
    fixture.git(&["add", "."]);
    let waiting = fixture.directory.path().join("waiting");
    let waiting_said = waiting.display().to_string();
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of.
    let environment = [
        ("RUSTC_WRAPPER", ""),
        ("RUSTC_WORKSPACE_WRAPPER", ""),
        ("RUSTFLAGS", ""),
        ("CARGO_ENCODED_RUSTFLAGS", ""),
        ("FIXTURE_WAITING", waiting_said.as_str()),
    ];
    let said = fixture.xtask(&["ci", "replay"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("1 fuzz target(s) built, 1 input(s) of their corpora replayed"),
        "{said:?}"
    );
    assert_eq!(fixture.kept(), [row("feature", "ok", "replay")]);
    // An input it waits on, and a stage that fails once it waits.
    fixture.write("fuzz/corpus/waits/forever", "wait");
    fixture.git(&["add", "."]);
    fixture.told(&[("FAIL_AFTER", waiting_said.as_str())]);
    let said = fixture.xtask(&["ci", "clippy", "replay"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("the pipeline failed at clippy/legacy"),
        "{all}"
    );
    assert!(waiting.exists(), "the target waited: {all}");
    let replay = all
        .lines()
        .find(|line| line.contains("replay/corpus"))
        .expect("the replay in the summary");
    assert!(replay.contains("cancelled"), "{all}");
}

/// Verifies: REQ-CI-12. Technique: state transition of the driver's own
/// program asked to end, with no run and no reaper around it; error
/// guessing (a target deaf to `SIGTERM`). Oracle: decision 0200 -- the
/// replay ends what it runs, its group of its own, and itself with 128 and
/// the signal's number -- and `crate::process::RELAYED`: the deaf target
/// is ended well within the run's grace to the replay, never left behind.
#[test]
fn a_replay_asked_to_end_ends_its_deaf_target_at_once_and_ends_with_the_signal() {
    let fixture = Fixture::new(TOOLS);
    for (path, text) in FUZZ {
        fixture.write(path, text);
    }
    fixture.write("fuzz/corpus/waits/forever", "wait");
    fixture.git(&["add", "."]);
    let waiting = fixture.directory.path().join("waiting");
    let said = fixture.directory.path().join("said");
    // The fixture's build, never instrumented by a coverage run the test
    // may be part of.
    // The job as a run starts it, told the run it is a job of.
    let run = fixture.directory.path().join("run");
    atomos_testkit::told::pipe(&waiting);
    let replay = signalled(
        &fixture,
        &["job", "replay/corpus"],
        &[
            ("ATOMOS_CI_TIER", "feature".as_ref()),
            ("ATOMOS_CI_STRICT", "0".as_ref()),
            ("ATOMOS_CI_RUN", run.as_os_str()),
            ("ATOMOS_CI_HISTORY", fixture.history().as_os_str()),
            ("ATOMOS_CI_DRIVER", PROGRAM.as_ref()),
            ("RUSTC_WRAPPER", "".as_ref()),
            ("RUSTC_WORKSPACE_WRAPPER", "".as_ref()),
            ("RUSTFLAGS", "".as_ref()),
            ("CARGO_ENCODED_RUSTFLAGS", "".as_ref()),
            ("FIXTURE_WAITING", waiting.as_os_str()),
        ],
        &said,
    );
    let target = atomos_testkit::told::told("the target waits", &waiting, Timeout::Start);
    let target = target.trim();
    let asked = Instant::now();
    send("-TERM", &replay.id().to_string());
    let status = status_of(replay);
    let took = asked.elapsed();
    let all = std::fs::read_to_string(&said).unwrap_or_default();
    assert_eq!(status.code(), Some(128 + 15), "{status:?}: {all}");
    // Ended by the replay, a grace shorter than its own, and reaped.
    assert!(
        took < atomos_ci::process::GRACE,
        "{took:?}: the deaf target was given the whole grace"
    );
    assert!(
        !std::path::Path::new(&format!("/proc/{target}")).exists(),
        "the target {target} outlived the replay: {all}"
    );
}

#[test]
fn the_repository_s_rules_fail_a_staged_file_that_breaks_them_and_an_index_with_none() {
    let fixture = Fixture::new(TOOLS);
    // Every rule reads its places, so that a finding is said, not that a
    // rule read nothing.
    fixture.conformant();
    fixture.write(
        "crates/atomos-xtask/src/lib.rs",
        "pub fn f() -> &'static str {\n    \"StartTransientUnit\"\n}\n",
    );
    // A module, where the modules' rules read.
    fixture.write(
        "crates/atomos-modules/src/ssh.rs",
        "pub const ID: ModuleId = ModuleId::new(\"ssh\");\n",
    );
    fixture.git(&["add", "."]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains(
            "crates/atomos-xtask/src/lib.rs:2:5: names the service manager's StartTransientUnit"
        ),
        "{all}"
    );
    // The summary names what failed, as the rules said it (decision 0154).
    assert!(
        all.lines().any(|line| {
            line.starts_with("error: the pipeline failed at lint/rules: it ended with status 1: ")
                && line.contains(" finding(s) of the repository's rules")
        }),
        "{all}"
    );
    // Nothing under a rule's places: no pass, though the others read the
    // files left.
    fixture.git(&["rm", "-q", "--cached", "-r", "crates", "fuzz"]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "the rule (C-PROCESS-2, \u{a7}3 starters) read no file: none of crates/, fuzz/ is in \
             the index"
        ),
        "{said:?}"
    );
}

/// Verifies: REQ-OUT-4. Technique: scenario, fault injection (the
/// Unicode Character Database's files fetched as published, one of them
/// not, and no directory named). Oracle: reference (each file's SHA-256 as
/// published computed apart), and specification (the exit codes of §10).
#[test]
fn the_unicode_task_takes_in_the_files_published_and_refuses_another() {
    let fixture = Fixture::new(TOOLS);
    let published = [
        (
            "DerivedGeneralCategory.txt",
            "e7ad384f5372545c476607113ccfdfb571138c3afcf12cfe2b776d657127b355",
        ),
        (
            "EastAsianWidth.txt",
            "6f23975a40fff969436716226adb44cab06cf0d58b2f6843b98c5a717a3bf9a7",
        ),
        (
            "emoji-data.txt",
            "97a8e90c76e4f5524ea3169718cea2773d25704a346785454650a87a1c087d2b",
        ),
        (
            "HangulSyllableType.txt",
            "8cf21479e5697bf1728aef490837d6f4186ce60d2fe4e06dd2a18271211374f0",
        ),
        (
            "DerivedCoreProperties.txt",
            "118bc71874a665d9223ce7d5e5d4c0f87615bfcc274e562fe9e51c06fd315ee6",
        ),
    ];
    let directory = atomos_conformance::character_database::DIRECTORY;
    let fetched = fixture.directory.path().join("fetched");
    std::fs::create_dir_all(&fetched).expect("made");
    let mut record = String::new();
    for (file, digest) in published {
        let _ = writeln!(
            record,
            "{file}\thttps://www.unicode.org/Public/18.0.0/ucd/{file}\t{digest}\tstale"
        );
        std::fs::copy(
            fixture.root().join(directory).join(file),
            fetched.join(file),
        )
        .expect("fetched");
    }
    fixture.write(&format!("{directory}sources.tsv"), &record);
    let fetched_path = fetched.to_str().expect("a UTF-8 path");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("written {directory}sources.tsv")),
        "{said:?}"
    );
    let held = std::fs::read_to_string(fixture.root().join(directory).join("sources.tsv"))
        .expect("the record");
    assert!(
        !held.contains("stale"),
        "every held digest recorded: {held}"
    );
    std::fs::write(
        fetched.join("EastAsianWidth.txt"),
        "# EastAsianWidth-17.0.0.txt\n",
    )
    .expect("written");
    let said = fixture.xtask(&["unicode", fetched_path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("EastAsianWidth.txt is not the file Unicode published"),
        "{said:?}"
    );
    let said = fixture.xtask(&["unicode"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.all()
            .contains("usage: cargo xtask unicode <directory>"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-28. Technique: state-transition, fault-injection. Oracle:
/// specification.
/// §5d rules 24 and 25: `ci --fix` puts the working tree's Rust in order and
/// then runs rustfmt over it; what it cannot mend, a rustfmt that fails or is
/// not there, and a file it cannot read each end in one (§10's exit codes).
#[test]
fn the_fix_puts_the_order_right_runs_rustfmt_and_says_what_it_could_not() {
    let fixture = Fixture::new(TOOLS);
    let path = fixture.conformant();
    let main = "crates/atomos-xtask/src/main.rs";
    fixture.write(
        main,
        "#![forbid(unsafe_code)]\n\n#[derive(Clone, Debug)]\nstruct A;\n\nfn main() {}\n",
    );
    let environment = [("PATH", path.as_str())];
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains(&format!("fixed {main}")), "{said:?}");
    assert!(
        said.all()
            .contains("1 file(s) put in order, then cargo fmt"),
        "{said:?}"
    );
    let fixed = std::fs::read_to_string(fixture.root().join(main)).expect("read");
    assert!(fixed.contains("#[derive(Debug, Clone)]"), "{fixed}");
    // A file no rule can read, which rustfmt does not reach: said, and one.
    let broken = "crates/atomos-xtask/src/broken.rs";
    fixture.write(broken, "fn (\n");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains(&format!("{broken}:0:0: ")), "{said:?}");
    assert!(said.all().contains("move it by hand"), "{said:?}");
    // One rustfmt reaches, and refuses.
    fixture.write(main, "fn main( {\n");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("cargo fmt failed: "), "{said:?}");
    std::fs::remove_file(fixture.root().join(broken)).expect("removed");
    fixture.write(main, "fn main() {}\n");
    // A machine whose PATH has Git and no cargo.
    let only_git = fixture.directory.path().join("only-git");
    std::fs::create_dir_all(&only_git).expect("made");
    let git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("git"))
        .find(|candidate| candidate.is_file())
        .expect("git on the PATH");
    std::os::unix::fs::symlink(git, only_git.join("git")).expect("linked");
    let said = fixture.xtask(
        &["ci", "--fix"],
        &[("PATH", &only_git.display().to_string())],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("cargo"), "{said:?}");
    // A Rust file that is no text the fix can read.
    std::fs::write(
        fixture.root().join("crates/atomos-xtask/src/latin1.rs"),
        b"// caf\xe9\n",
    )
    .expect("written");
    let said = fixture.xtask(&["ci", "--fix"], &environment);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("latin1.rs"), "{said:?}");
}

#[test]
fn a_skip_ends_in_two_and_in_one_where_the_run_is_strict() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    fixture.told(&[("SKIP", "contract")]);
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(2), "{said:?}");
    let all = said.all();
    assert!(all.contains("1 check(s) did not run"), "{all}");
    assert!(all.contains("contract: no tool for contract"), "{all}");
    assert!(all.contains("rerun with --strict"), "{all}");
    let said = fixture.xtask(&["ci", "--strict", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("strict=1"), "{said:?}");
    assert!(
        said.all()
            .contains("the run is strict, and 1 check(s) did not run"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-601. Technique: partition (each writer mode, the empty
/// value at its boundary). Oracle: specification (CONTRIBUTING §5d rule 32:
/// a golden is blessed by a person's command, never by a gate).
/// A stage that would write what it judges under a caller's writer mode
/// still fails on a planted difference, and the golden stays as planted.
#[test]
fn a_writer_mode_of_the_caller_s_reaches_no_job_and_a_planted_difference_still_fails() {
    for (name, value) in [
        ("ATOMOS_BLESS", "1"),
        ("ATOMOS_BLESS", ""),
        ("ATOMOS_COVERAGE_GAPS", "write"),
    ] {
        let fixture = Fixture::new(TOOLS);
        fixture.write("ci/golden.txt", "kept\n");
        fixture.told(&[("JUDGES", "clippy")]);
        let said = fixture.xtask(&["ci", "clippy"], &[(name, value)]);
        assert_eq!(said.code, Some(1), "{name}={value:?}: {said:?}");
        let all = said.all();
        assert!(all.contains("FAIL  clippy: the golden differs"), "{all}");
        assert!(
            all.contains(&format!("{name}  handed to no job: ")),
            "{all}"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
            "kept\n",
            "{name}={value:?}"
        );
    }
}

/// Verifies: REQ-CI-601. Technique: partition (an input, a writer mode,
/// another variable of the project's own). Oracle: specification (the
/// driver's list of inputs, `atomos_ci::inputs::INPUTS`).
/// A job's variables of the project's own are exactly the caller's inputs
/// and what the driver hands every job itself; the plan says each of the
/// caller's.
#[test]
fn a_job_is_handed_the_caller_s_inputs_and_the_driver_s_own_and_nothing_else() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("LISTS", "clippy")]);
    let said = fixture.xtask(
        &["ci", "clippy"],
        &[
            ("ATOMOS_PROPTEST_CASES", "16"),
            ("ATOMOS_CACHE_SIZE", "80GB"),
            ("ATOMOS_BLESS", "1"),
        ],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    // The advisories' copy is the driver's own too, handed where the
    // machine holds a current one (`atomos_ci::snapshot`, whose own tests
    // hold it): left out here, as a machine has it or not.
    let own: Vec<&str> = all
        .lines()
        .find_map(|line| line.strip_prefix("the job's own: "))
        .unwrap_or_else(|| panic!("the job's own variables said: {all}"))
        .split_whitespace()
        .filter(|name| *name != "ATOMOS_CI_ADVISORY_DB")
        .collect();
    assert_eq!(
        own,
        [
            "ATOMOS_CI_DIVISION",
            "ATOMOS_CI_DRIVER",
            "ATOMOS_CI_HISTORY",
            "ATOMOS_CI_JOB_CORES",
            "ATOMOS_CI_KEPT",
            "ATOMOS_CI_LEFT_OUT",
            "ATOMOS_CI_LEFT_OUT_ROWS",
            "ATOMOS_CI_PART",
            "ATOMOS_CI_RECORDS",
            "ATOMOS_CI_RUN",
            "ATOMOS_CI_SKIPS",
            "ATOMOS_CI_STRICT",
            "ATOMOS_CI_TIER",
            "ATOMOS_CI_TREE",
            "ATOMOS_FIXTURE_DIRTY",
            "ATOMOS_FIXTURE_REVISION",
            "ATOMOS_PROPTEST_CASES"
        ],
        "{all}"
    );
    for line in [
        "ATOMOS_PROPTEST_CASES=16  how many cases each property test tries in a stage of \
         ci/legacy.sh (default: 256)",
        "set for a machine given more time, or less, for the property tests",
        "ATOMOS_BLESS  handed to no job: a test it reaches would write its golden and pass",
        "ATOMOS_CACHE_SIZE  handed to no job: no input of a run's",
    ] {
        assert!(all.contains(line), "{line}: {all}");
    }
}

/// Verifies: REQ-CI-601. Technique: state transition (the list of gaps
/// written by the one command that writes it, refused with anything a gate
/// runs). Oracle: specification (the brief's "a person's explicit command
/// outside the gate").
#[test]
fn the_list_of_gaps_is_written_by_the_coverage_stage_named_alone_and_by_no_gate() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("ci/golden.txt", "kept\n");
    fixture.told(&[("JUDGES", "coverage")]);
    let plan = fixture.xtask(&["ci", "--plan", "coverage", "--write-gaps"], &[]);
    assert_eq!(plan.code, Some(0), "{plan:?}");
    assert!(
        plan.output
            .contains("ATOMOS_COVERAGE_GAPS=write bash ci/legacy.sh coverage"),
        "{plan:?}"
    );
    let said = fixture.xtask(&["ci", "coverage", "--write-gaps"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        std::fs::read_to_string(fixture.root().join("ci/golden.txt")).expect("read"),
        "made\n"
    );
    for refused in [
        &["ci", "--write-gaps", "--tier", "feature"][..],
        &["ci", "--write-gaps", "--tier", "feature", "coverage"],
        &["ci", "--write-gaps", "coverage", "deps"],
        &["ci", "--write-gaps"],
        &["ci", "commit", "message", "--write-gaps"],
    ] {
        let said = fixture.xtask(refused, &[]);
        assert_eq!(said.code, Some(3), "{refused:?}: {said:?}");
        assert!(
            said.errors.contains(
                "--write-gaps writes the list of gaps from the coverage stage named alone"
            ),
            "{said:?}"
        );
    }
}

#[test]
fn a_failure_ends_in_one_and_names_how_to_run_it_again_alone() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    fixture.told(&[("FAIL", "clippy")]);
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(all.contains("FAIL  clippy: as the test asked"), "{all}");
    assert!(
        all.contains("the pipeline failed at clippy/legacy: it ended with status 1"),
        "{all}"
    );
    assert!(
        all.contains("rerun it alone with: cargo xtask ci clippy"),
        "{all}"
    );
    assert!(fixture.kept().contains(&row("feature", "failed", "clippy")));
}

/// Verifies: REQ-CI-23. Technique: partition. Oracle: specification.
/// §9: the commit-msg hook judges the message it is handed, in form and out of
/// it, and the run states no revision, which a commit not yet made has none of
/// (decision 0068).
#[test]
fn the_commit_hook_s_message_is_the_commit_stage_s_and_no_revision_is_stated() {
    let fixture = Fixture::new(TOOLS);
    fixture.told(&[("NO_REVISION", "1")]);
    fixture.write("message", "feat(ci): a message in form\n\nWhy it is.\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("message", "Added a thing\n");
    let said = fixture.xtask(&["ci", "commit", "message"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("message: subject is not a Conventional Commit (\u{a7}9)"),
        "{said:?}"
    );
    assert!(
        said.all()
            .contains("the pipeline failed at commit/messages"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-26, REQ-CI-654. Technique: partition. Oracle:
/// specification. The invalid class, a base that names no commit, given to
/// the run reaches each of the driver's jobs that judge a block -- the
/// commit messages, the secrets scan -- which fails on it, rather than
/// compare with a base of its own; the run says so once as it starts.
#[test]
fn the_base_a_run_is_given_reaches_the_jobs_that_judge_a_block() {
    let fixture = Fixture::new(TOOLS);
    // Two commits, the history both jobs read.
    fixture.conformant();
    let nowhere = [(atomos_ci::base::VARIABLE, "nowhere")];
    let unknown = "ATOMOS_AFFECTED_BASE names nowhere, which is no commit of the repository";
    let said = fixture.xtask(&["ci", "commit"], &nowhere);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("the block has no base to compare with: {unknown}")),
        "{said:?}"
    );
    assert!(
        said.all().contains(&format!(
            "error: the change has no base to compare with: {unknown}; "
        )),
        "{said:?}"
    );
    let said = fixture.xtask(&["ci", "secrets"], &nowhere);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(&format!(
            "secrets: the change has no base to compare with: {unknown}"
        )),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-654, C-LISTS-2. Technique: state transition of the
/// fixture's repository -- develop as committed, a block's commit on a
/// branch that adds an exception, develop gone, the base given. Oracle:
/// specification -- a run says its base once, in full and what it is, and
/// its lint finds the block's row against that base; without develop and
/// a base named the lint is red and says how to give one, never judging
/// the last commit alone, which would find nothing new (three folds'
/// "lint 0" of 2026-12-24).
#[test]
fn the_run_says_its_base_once_and_the_lint_is_red_without_one() {
    let fixture = Fixture::new(TOOLS);
    fixture.conformant();
    let (start, develop) = (
        common::commit_of(&fixture.root(), "HEAD~1"),
        common::commit_of(&fixture.root(), "develop"),
    );
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let all = said.all();
    assert_eq!(all.matches("the change's base: ").count(), 1, "{all}");
    // On develop, no tracked file changed -- the run's lock under target/,
    // a file Git does not track, changes nothing: the last commit's change.
    let last = format!(
        "{start}, HEAD's parent: HEAD a commit of develop, no tracked file changed, the last \
         commit's change"
    );
    assert!(all.contains(&format!("the change's base: {last}")), "{all}");
    // What `cargo xtask base` says: the object, a tab, and the same base.
    let said = fixture.xtask(&["base"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, format!("{start}\t{last}\n"), "{said:?}");
    // The repository named, as the script names its own: the same.
    let named = fixture.xtask(&["base", &fixture.root().display().to_string()], &[]);
    assert_eq!(named.code, Some(0), "{named:?}");
    assert_eq!(named.output, said.output, "{named:?}");
    // A block's two commits on a branch: an exception added, then
    // something else, so that the last commit alone holds no new row.
    fixture.git(&["checkout", "-q", "-b", "block"]);
    fixture.write(
        "ci/long-files.tsv",
        "# The Rust sources longer than 3,000 lines.\n# kind: exceptions\n# columns:\tpath\twhy\n\
         crates/atomos-xtask/src/lib.rs\tuntil: 2027-01-01\trow: M0.8\tlong\n",
    );
    fixture.git(&["add", "ci/long-files.tsv"]);
    for message in ["feat: an exception", "feat: more"] {
        fixture.git(&[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "--no-verify",
            "-m",
            message,
        ]);
    }
    let breach = "ci/long-files.tsv:4:0: crates/atomos-xtask/src/lib.rs is a breach the list \
                  before had not";
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains(&format!(
            "the change's base: {develop}, where HEAD parts from develop"
        )),
        "{all}"
    );
    assert!(all.contains(breach), "{all}");
    // The job compared with the commit the run handed it, not one of its
    // own: its line names the base as the variable holds it, claiming
    // nothing of who gave it.
    assert!(
        all.contains(&format!(
            "; the base: {develop}, as ATOMOS_AFFECTED_BASE holds it"
        )),
        "{all}"
    );
    assert!(!all.contains("given in ATOMOS_AFFECTED_BASE"), "{all}");
    // Develop gone and no base named: red, and how to give one.
    fixture.git(&["branch", "-q", "-m", "develop", "elsewhere"]);
    let said = fixture.xtask(&["ci", "lint"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(!all.contains("the change's base: "), "{all}");
    let undeveloped = "the change has no base to compare with: ATOMOS_AFFECTED_BASE is not set, \
                       and the repository has no branch develop to part from";
    // Said once as the run starts, and by the job that compares.
    assert_eq!(
        all.matches(&format!("error: {undeveloped}; ")).count(),
        1,
        "{all}"
    );
    assert!(all.contains(&format!("FAIL  {undeveloped}")), "{all}");
    assert!(all.contains("git fetch <remote> develop:develop"), "{all}");
    let said = fixture.xtask(&["base"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains(undeveloped), "{said:?}");
    assert_eq!(said.output, "", "{said:?}");
    // The base given: said, and the row found against it.
    let said = fixture.xtask(
        &["ci", "lint"],
        &[(atomos_ci::base::VARIABLE, develop.as_str())],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains(&format!(
            "the change's base: {develop}, as ATOMOS_AFFECTED_BASE holds it"
        )),
        "{all}"
    );
    assert!(all.contains(breach), "{all}");
}

#[test]
fn a_misused_command_line_ends_in_three() {
    let fixture = Fixture::new(TOOLS);
    for arguments in [
        &["ci", "lnt"][..],
        &["ci", "--fast"],
        &["ci", "format", "secrts"],
        &["ci", "--tier"],
        &[],
        &["deploy"],
        &["judge"],
        &["conservation", "run", "lcov"],
        &["shares", "shares"],
        &["withhold", "output.log"],
        &["setup", "--now"],
        &["job"],
        &["job", "lint/legacy"],
        &["job", "lint"],
        &["stage-one"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("usage: cargo xtask <task>"),
            "{said:?}"
        );
    }
    // A task's own misuse, said by the task.
    let said = fixture.xtask(&["base", ".", "develop"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    assert!(
        said.errors
            .contains("base takes the repository at most: cargo xtask base [<root>]"),
        "{said:?}"
    );
    let said = fixture.xtask(&["help"], &[]);
    assert_eq!(said.code, Some(0));
    assert!(
        said.output.contains("exit: 0 all ran and passed"),
        "{said:?}"
    );
}

#[test]
fn a_file_withhold_cannot_read_is_said_by_its_path_and_ends_in_one() {
    // Technique: error guessing (the runner's log gone before it is kept).
    // Oracle: the path in the driver's line, and status 1.
    let fixture = Fixture::new(TOOLS);
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let missing = directory.path().join("missing.log");
    let said = fixture.xtask(
        &[
            "withhold",
            &missing.display().to_string(),
            &directory.path().join("output.log").display().to_string(),
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains(&format!("{} could not be read", missing.display())),
        "{said:?}"
    );
}

#[test]
fn the_list_says_each_stage_and_its_tiers() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(&["ci", "--list"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .starts_with("stages, in execution order, and the tiers that run them:\n")
    );
    assert!(
        said.output.contains("  contract     feature release\n"),
        "{}",
        said.output
    );
    assert!(
        said.output
            .contains("  fuzz         none: the router's VM runs it, by its name\n")
    );
}

#[test]
fn the_plan_is_said_and_nothing_started() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.xtask(
        &["ci", "--plan", "--strict", "--tier", "feature"],
        &[("ATOMOS_CI_CORES", "8")],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    // The memory is the machine's that runs the test: said, and left out
    // of the golden file, in the first line and in a job that takes the
    // whole machine. The planner's own tests hold the sizes on 8 and 64
    // cores (crates/atomos-ci/tests/plan.rs).
    let mut lines: Vec<String> = said.output.lines().map(str::to_owned).collect();
    let memory = lines[1]
        .strip_prefix("on 8 cores and ")
        .and_then(|rest| rest.split_once(" of memory, "))
        .filter(|(_, kept)| kept.ends_with(" kept for the machine"))
        .map(|(memory, _)| format!("8 cores, {memory},"));
    let Some(memory) = memory else {
        panic!("{}", lines[1]);
    };
    lines[1] = "on 8 cores and the machine's memory".to_owned();
    for line in &mut lines[2..] {
        *line = line.replace(&memory, "8 cores, the machine's memory,");
    }
    let said = lines.join("\n") + "\n";
    atomos_testkit::golden::held(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plan/feature-strict.txt"),
        said,
    );
    assert!(
        !fixture.directory.path().join("target/ci").exists(),
        "nothing ran"
    );
    assert_eq!(fixture.kept(), []);
}

#[test]
fn a_machine_that_lacks_a_tool_starts_no_job_and_names_it() {
    let fixture = Fixture::new(&format!(
        "{TOOLS}cargo\tatomos-no-such-tool\t1.0.0\tcontract\tnothing\n"
    ));
    let said = fixture.xtask(&["ci", "clippy", "contract"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    assert!(
        all.contains("this machine lacks 1 thing(s) the run needs, so it starts no job"),
        "{all}"
    );
    assert!(
        all.contains("cargo atomos-no-such-tool 1.0.0: not found along PATH"),
        "{all}"
    );
    assert!(all.contains("cargo xtask setup"), "{all}");
    assert!(!all.contains("== "), "no stage ran: {all}");
    // A stage that needs nothing of it runs.
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
    // The setup says the same, and with --check installs nothing.
    let said = fixture.xtask(&["setup", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("atomos-no-such-tool"), "{said:?}");
    let ready = Fixture::new(TOOLS);
    for arguments in [&["setup", "--check"][..], &["setup"]] {
        let said = ready.xtask(arguments, &[]);
        assert_eq!(said.code, Some(0), "{said:?}");
        assert!(
            said.all()
                .contains("this machine has everything of ci/tools.tsv a setup can give"),
            "{said:?}"
        );
    }
}

/// Verifies: REQ-CI-787. Technique: partition (a run of the mechanism
/// stage, the setup). Oracle: specification (the need named, no job run).
#[test]
fn a_program_an_oracle_group_runs_that_the_list_does_not_declare_starts_no_job() {
    let fixture = Fixture::new(TOOLS);
    fixture.write(
        "ci/oracles.tsv",
        "# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\
         atomos-a\tatomos-no-such-program\tfilter: a_\twhy\n",
    );
    let said = fixture.xtask(&["ci", "mechanism"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    for said in [
        "1 thing(s) the oracle groups of ci/oracles.tsv run are not declared in ci/tools.tsv, \
         so the run starts no job:",
        "atomos-no-such-program: not on this machine; needed by atomos-a (a_)",
    ] {
        assert!(all.contains(said), "{all}");
    }
    assert!(!all.contains("== "), "no stage ran: {all}");
    // The setup says the same, and fails, whatever it can install.
    let said = fixture.xtask(&["setup", "--check", "--for", "mechanism"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("atomos-no-such-program: not on this machine"),
        "{said:?}"
    );
    // A stage that runs no oracle group is not held to them.
    assert_eq!(fixture.xtask(&["ci", "clippy"], &[]).code, Some(0));
}

/// A case of a run that cannot start: what the stand-ins are told, what
/// the driver's environment says, and why the run ends before any job.
type Unstarted<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)], &'a str);

#[test]
fn what_the_run_cannot_stand_on_ends_it_before_any_job() {
    let fixture = Fixture::new(TOOLS);
    let cases: [Unstarted<'_>; 4] = [
        (
            &[("NO_REVISION", "1")],
            &[],
            "could not be stated (decision 0068): no commit to state",
        ),
        (
            &[],
            &[("ATOMOS_CI_CORES", "none")],
            "ATOMOS_CI_CORES=none is no number of cores",
        ),
        (
            &[],
            &[("ATOMOS_CI_CORES", "0")],
            "ATOMOS_CI_CORES=0 is no number of cores",
        ),
        (
            &[],
            &[("ATOMOS_CI_HISTORY", "/dev/null/history")],
            "the history /dev/null/history could not be written",
        ),
    ];
    for (told, environment, why) in cases {
        fixture.told(told);
        let said = fixture.xtask(&["ci", "clippy"], environment);
        assert_eq!(said.code, Some(1), "{environment:?}: {said:?}");
        assert!(said.errors.contains(why), "{environment:?}: {said:?}");
        assert!(!said.all().contains("== "), "no stage ran: {said:?}");
    }
    let said = fixture.xtask(&["ci", "--plan"], &[("ATOMOS_CI_CORES", "x")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    // No history named, and no home to keep it in.
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env_remove("ATOMOS_CI_HISTORY")
            .env_remove("XDG_STATE_HOME")
            .env_remove("HOME")
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    // A build directory that is a file: no run's directory in it.
    let file = fixture.directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let said = Said::from(
        fixture
            .command(&["ci", "clippy"])
            .current_dir(fixture.root())
            .env("CARGO_TARGET_DIR", &file)
            .output()
            .expect("ran"),
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("Not a directory"), "{said:?}");
    // A run lock that is no file: the build directories cannot be held
    // against a sweep (REQ-CI-36).
    let lock = fixture.root().join("target/.atomos-run-lock");
    std::fs::remove_file(&lock).expect("a run made it");
    std::fs::create_dir(&lock).expect("made");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "the build directories could not be held for the run: target/.atomos-run-lock could not be opened and locked: "
        ),
        "{said:?}"
    );
    std::fs::remove_dir(&lock).expect("removed");
    // A list of tools out of its form.
    fixture.write("ci/tools.tsv", "package\tgit\n");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("ci/tools.tsv, line 1"), "{said:?}");
}

/// Verifies: REQ-CI-590. Technique: scenario. Oracle: specification -- the
/// release tier's job of the toolchain's currency, started as a run starts
/// it, holds the index's pin to the stable release the machine's snapshot
/// says and the day it came out, and says what it found.
#[test]
fn the_release_tier_s_toolchain_job_holds_the_pin_to_the_snapshot() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    let snapshot = fixture.rustup().join("atomos-toolchain-snapshot");
    std::fs::create_dir_all(&snapshot).expect("made");
    std::fs::write(snapshot.join(atomos_ci::snapshot::STAMP), &said.stdout).expect("stamped");
    let run = fixture.directory.path().join("run");
    let job = |stable: &str| {
        std::fs::write(snapshot.join(atomos_ci::snapshot::STABLE), stable).expect("written");
        fixture.xtask(
            &["job", "contract/toolchain"],
            &[
                ("ATOMOS_CI_TIER", "release"),
                ("ATOMOS_CI_STRICT", "1"),
                ("ATOMOS_CI_RUN", run.to_str().expect("a UTF-8 path")),
                ("ATOMOS_CI_DRIVER", PROGRAM),
            ],
        )
    };
    let current = job(&format!("1.98.0 2026-08-20\n{PINNED} 2026-12-11\n"));
    assert_eq!(current.code, Some(0), "{current:?}");
    assert!(
        current
            .output
            .contains(&format!("the pin, {PINNED}, is the current stable release")),
        "{current:?}"
    );
    // A release after it, out long ago: due, and the job fails.
    let behind = job("1.99.0 2025-12-11\n1.100.0 2026-01-01\n");
    assert_eq!(behind.code, Some(1), "{behind:?}");
    assert!(
        behind.output.contains(
            "pinned to 1.99.0 but Rust 1.100.0 came out on 2026-01-01, the current stable \
             release 1.100.0: taken, due since 2026-01-08"
        ),
        "{behind:?}"
    );
}

/// Verifies: REQ-CI-15. Technique: scenario -- the candidate stage's job
/// as a run starts it, `cargo xtask job candidate/tree`, over a current
/// toolchain snapshot of the fixture's own, which records no candidate,
/// and over it once it is not current. Oracle: specification -- roadmap
/// M0.279 and its review (finding 7): the job skips, and where the
/// snapshot is not current it says so, not that no candidate is recorded.
#[test]
fn the_candidate_job_skips_naming_why_it_takes_no_candidate() {
    let fixture = Fixture::new(TOOLS);
    // A current toolchain snapshot of the fixture's own, which records
    // the stable releases and no candidate.
    let said = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    let snapshot = fixture.rustup().join("atomos-toolchain-snapshot");
    std::fs::create_dir_all(&snapshot).expect("made");
    std::fs::write(snapshot.join(atomos_ci::snapshot::STAMP), &said.stdout).expect("stamped");
    std::fs::write(
        snapshot.join(atomos_ci::snapshot::STABLE),
        format!("{PINNED} 2026-12-11\n"),
    )
    .expect("written");
    let run = fixture.directory.path().join("run");
    let skips = fixture.directory.path().join("skips");
    let history = fixture.history();
    let job = || {
        let said = fixture.xtask(
            &["job", "candidate/tree"],
            &[
                ("ATOMOS_CI_TIER", "feature"),
                ("ATOMOS_CI_STRICT", "0"),
                ("ATOMOS_CI_RUN", &run.display().to_string()),
                ("ATOMOS_CI_HISTORY", &history.display().to_string()),
                ("ATOMOS_CI_DRIVER", PROGRAM),
                ("ATOMOS_CI_SKIPS", &skips.display().to_string()),
            ],
        );
        assert_eq!(said.code, Some(2), "{said:?}");
        std::fs::read_to_string(&skips).expect("its skips said")
    };
    assert_eq!(
        job(),
        "no candidate of Rust's next release is recorded: the toolchain snapshot records one \
         once dev-static.rust-lang.org publishes it\n"
    );
    std::fs::remove_file(
        fixture
            .rustup()
            .join("atomos-toolchain-snapshot")
            .join(atomos_ci::snapshot::STAMP),
    )
    .expect("removed");
    let stale = job();
    assert!(
        stale.starts_with("no candidate is taken from a toolchain snapshot that is not current: "),
        "{stale}"
    );
}

#[test]
fn outside_a_repository_nothing_is_planned() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    for arguments in [
        &["ci", "clippy"][..],
        &["ci", "--plan"],
        &["ci", "--fix"],
        &["setup", "--check"],
        &["job", "lint/rules"],
        &["job", "replay/corpus"],
        &["job", "mechanism/password-lists"],
    ] {
        let said = Said::from(
            Run::new(PROGRAM)
                .args(arguments)
                .current_dir(directory.path())
                .env("ATOMOS_CI_HISTORY", directory.path().join("history"))
                // A job of the driver's own told the run it is a job of.
                .env("ATOMOS_CI_TIER", "commit")
                .env("ATOMOS_CI_STRICT", "0")
                .env("ATOMOS_CI_RUN", directory.path().join("run"))
                .env("ATOMOS_CI_DRIVER", PROGRAM)
                .timeout(Timeout::Start)
                .output()
                .expect("ran"),
        );
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert!(
            said.errors.contains("Git could not be asked") || said.errors.contains("failed"),
            "{said:?}"
        );
    }
}

// Requirement: decision 0144's point 4 held by one rule (decision 0200):
// the shell script's test steps and acceptance tests ask the driver for
// their deadlines, a line a name, as `deadlines_of` printed them.
// Technique: partition (measured, never measured, a misused command line,
// a history and names that cannot be read). Oracle: the decision's text
// and the script's form of the answer.
#[test]
fn the_script_s_deadlines_are_drawn_by_the_driver_s_one_rule() {
    let fixture = Fixture::new(TOOLS);
    let history = fixture.directory.path().join("steps.tsv");
    let rows: &[u8] = b"1\tfeature\tc1\t200.0\tok\tt\t-\t-\t-\t-\n\
                        2\tfeature\tc2\t900.0\tfailed\tt\t-\t-\t-\t-\n\
                        3\tfeature\tc3\t100.0\tok\t\xff\t-\t-\t-\t-\n\
                        4\tfeature\tc4\t400.0\tok\t\xfe\t-\t-\t-\t-\n";
    std::fs::write(
        &history,
        [format!("{}\n", atomos_ci::history::HEADER).as_bytes(), rows].concat(),
    )
    .expect("written");
    let path = history.display().to_string();
    let answered = |arguments: &[&str], names: &[u8]| {
        fixture
            .command(&[&["deadlines"], arguments].concat())
            .current_dir(fixture.root())
            .stdin(names)
            .output()
            .expect("ran")
    };
    let asked = |arguments: &[&str], names: &[u8]| Said::from(answered(arguments, names));
    let said = asked(
        &[&path, "feature", "300", "1800", "ok hung"],
        b"t\nnever measured\n",
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(said.output, "600\tt\n1800\tnever measured\n");
    for misused in [
        &[path.as_str(), "feature", "300"][..],
        &[path.as_str(), "feature", "five minutes", "1800", "ok"][..],
    ] {
        let said = asked(misused, b"t\n");
        assert_eq!(said.code, Some(3), "{misused:?}: {said:?}");
        assert!(said.output.is_empty(), "{said:?}");
    }
    let directory = fixture.directory.path().display().to_string();
    let said = asked(&[&directory, "feature", "300", "1800", "ok"], b"t\n");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
    // A name that is no UTF-8 is matched and answered by its bytes, as
    // awk matched and printed it: two such names stay two, each drawn
    // from its own runs and said as it was asked.
    let raw = answered(
        &[&path, "feature", "300", "1800", "ok"],
        b"\xff\n\xfe\n\xfd\n",
    );
    assert_eq!(raw.status.code(), Some(0), "{raw:?}");
    assert_eq!(raw.stdout, b"300\t\xff\n1200\t\xfe\n1800\t\xfd\n");
    // Names that cannot be read: a directory for standard input.
    let unread = atomos_testkit::run::command(PROGRAM)
        .args(["deadlines", &path, "feature", "300", "1800", "ok"])
        .current_dir(fixture.root())
        .stdin(std::fs::File::open(fixture.directory.path()).expect("opened"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    assert!(
        atomos_testkit::run::ended(&unread, Timeout::Answer).expect("waited"),
        "it never ended"
    );
    let said = Said::from(unread.wait_with_output().expect("reaped"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("the names could not be read"),
        "{said:?}"
    );
}

// Requirement: measurement 0194's replay a command (roadmap): a
// machine's stage history replayed against the deadlines the driver holds
// its jobs to, failing where one would have ended a run that passed.
// Technique: partition (bounds that hold, a passing run they would have
// ended, no history named, one that cannot be read). Oracle: the rule
// worked by hand, and the exit codes the task documents.
#[test]
fn a_stage_history_is_replayed_against_the_jobs_deadlines() {
    let fixture = Fixture::new(TOOLS);
    let healthy = fixture.directory.path().join("healthy.tsv");
    let slowed = fixture.directory.path().join("slowed.tsv");
    let fast = format!(
        "{}\n{}",
        atomos_ci::history::HEADER,
        "1\tcommit\tc1\t10.0\tok\tlint\t-\t-\t-\t-\n".repeat(5)
    );
    std::fs::write(&healthy, &fast).expect("written");
    std::fs::write(
        &slowed,
        format!("{fast}2\tcommit\tc2\t400.0\tok\tlint\t-\t-\t-\t-\n"),
    )
    .expect("written");
    let (healthy, slowed) = (healthy.display().to_string(), slowed.display().to_string());
    let said = fixture.xtask(&["deadlines", "--replay", &healthy], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        said.output,
        format!(
            "{healthy}\n5 stage runs replayed, 0 past their deadline, 0 of them passed\n\
             room\tlint\t30.00\n"
        )
    );
    let said = fixture.xtask(&["deadlines", "--replay", &healthy, &slowed], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.output
            .contains("ended\tcommit\tlint\t400.0 s\t300 s\tok\n"),
        "{said:?}"
    );
    assert!(
        said.errors
            .contains("would have ended 1 run(s) that passed"),
        "{said:?}"
    );
    let said = fixture.xtask(&["deadlines", "--replay"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["deadlines", "--replay", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

// Requirement: stage 1's processor figure from the machines' kept
// histories (the coordinator's brief rulescost, archreview-r65's addendum):
// the median level and three robust spreads over every whole run of the
// commit tier since the bound last stepped, with their count by machine,
// against the bound in force, and again in each band of the load a core
// the runs started under (the coordinator's rulings 2 and 8 on the
// rulescost review). Technique: partition (no bound in the index, one no
// commit wrote, runs before and after the step, a later commit of the
// comment alone, rows of another tier, stage or without a processor time,
// a history not there, one named twice, one in no machine's directory,
// one that cannot be read, no run since; a run in each band and one that
// keeps no load). Oracle: the median and spread worked by hand, the exit
// codes the task documents.
#[test]
fn stage_one_s_figure_is_drawn_from_the_runs_kept_since_its_bound_stepped() {
    let fixture = Fixture::new(TOOLS);
    let committed = |message: &str, at: &str| {
        let said = Run::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                message,
            ])
            .env("GIT_COMMITTER_DATE", at)
            .current_dir(fixture.root())
            .output()
            .expect("git ran");
        assert!(said.status.success(), "{said:?}");
    };
    // Each machine's history in a directory of its name, as the driver
    // keeps them; one in none is named by its path.
    let machines = fixture.directory.path();
    std::fs::create_dir_all(machines.join("build1")).expect("made");
    let place = |history: &str| machines.join(history).display().to_string();
    let (kept, unkept) = (place("build1/stages.tsv"), place("build3/stages.tsv"));
    // Before the bound's step, and the rows the figure is not drawn from.
    let before = "1500000000\tcommit\tc0\t60.0\tok\tthe commit tier\t500.0\t-\t-\t-\n";
    let others = "4000000000\tfeature\tc1\t900.0\tok\tthe feature tier\t500.0\t-\t-\t-\n\
                  4000000000\tcommit\tc1\t30.0\tok\tlint\t20.0\t-\t-\t-\n\
                  4000000000\tcommit\tc1\t30.0\tok\tthe commit tier\t-\t-\t-\t-\n";
    std::fs::write(&kept, format!("{HEADER}\n{before}{others}")).expect("written");
    // No bound in the index.
    fixture.git(&["rm", "-q", "--cached", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["stage-one", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("is not in the index"), "{said:?}");
    // The bound in the index, and no commit that wrote it.
    committed("the start", "@1000000000 +0000");
    fixture.git(&["add", "ci/budgets.tsv"]);
    let said = fixture.xtask(&["stage-one", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains(
            "no commit up to HEAD wrote stage 1's bound, the row stage-one of ci/budgets.tsv"
        ),
        "{said:?}"
    );
    committed("the bound", "@2000000000 +0000");
    let said = fixture.xtask(&["stage-one", &kept, &unkept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("no whole run of the commit tier that says its processor time"),
        "{said:?}"
    );
    // A commit of the comment alone is no step: the run between the two
    // counts.
    let bound = std::fs::read_to_string(fixture.root().join("ci/budgets.tsv")).expect("read");
    fixture.write(
        "ci/budgets.tsv",
        &bound.replacen("# kind: data\n", "# kind: data\n# A comment more.\n", 1),
    );
    fixture.git(&["add", "ci/budgets.tsv"]);
    committed("a comment", "@3000000000 +0000");
    // Two runs kept with the machine's load a core at their start and end,
    // one whose load is unsaid.
    let runs = "2500000000\tcommit\tc2\t140.0\tok\tthe commit tier\t100.0\t-\t0.20\t1.30\n\
                4000000001\tcommit\tc3\t150.0\tslow\tthe commit tier\t120.0\t-\t1.50\t0.40\n\
                4000000002\tcommit\tc4\t145.0\tok\tthe commit tier\t110.0\t-\t-\t-\n";
    std::fs::write(&kept, format!("{HEADER}\n{before}{others}{runs}")).expect("written");
    let said = fixture.xtask(&["stage-one", &kept, &unkept, &kept, "stages.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.output.ends_with('\n'), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert!(
        lines[0].starts_with(
            "stage 1's bound: 900 s, stepped down by M0.213; the row stage-one of ci/budgets.tsv"
        ),
        "{said:?}"
    );
    // The level 110, the distances 10, 0 and 10 whose median is 10: one
    // spread 14.826 s, the figure 154.478 s, of 900 s 82.8 % left; and
    // each band's one run its own level, no spread about it.
    let figured = |least: &str, most: &str, level: &str, spread: &str, figure: &str, room: &str| {
        format!(
            "processor: least {least} s, most {most} s; level {level} s, spread {spread} s; the \
             level and three spreads: {figure} s, {room} % of the bound left as room"
        )
    };
    assert_eq!(
        lines[1..],
        [
            "whole runs of the commit tier kept since: 3, by machine".to_owned(),
            "  build1: 3".to_owned(),
            "  build3: 0".to_owned(),
            "  stages.tsv: 0".to_owned(),
            figured("100.0", "120.0", "110.0", "14.8", "154.5", "82.8"),
            "by the machine's load a core as the run started:".to_owned(),
            format!(
                "  below 0.5 a core: 1 run(s); {}",
                figured("100.0", "100.0", "100.0", "0.0", "100.0", "88.9")
            ),
            format!(
                "  above 1 a core: 1 run(s); {}",
                figured("120.0", "120.0", "120.0", "0.0", "120.0", "86.7")
            ),
            format!(
                "  not kept: 1 run(s); {}",
                figured("110.0", "110.0", "110.0", "0.0", "110.0", "87.8")
            ),
        ],
        "{said:?}"
    );
    let directory = fixture.directory.path().display().to_string();
    let said = fixture.xtask(&["stage-one", &directory], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be read"), "{said:?}");
}

/// Until the process `pid` has ended -- a zombie, reaped, or gone before
/// it was asked -- within [`Timeout::Start`], as its pidfd says it
/// (`atomos_testkit::processes::ended_within`).
fn gone(what: &str, pid: &str) {
    let pid: u32 = pid
        .parse()
        .unwrap_or_else(|_| panic!("{what}: no process ID: {pid}"));
    assert_eq!(
        atomos_testkit::processes::ended_within(pid, Timeout::Start.duration()),
        Ok(true),
        "{what}, not within Timeout::Start"
    );
}

/// Whether `holds` holds within [`Timeout::Start`], looked at every 20 ms:
/// `what` said where it does not.
fn until(what: &str, holds: impl Fn() -> bool) {
    let deadline = Instant::now() + Timeout::Start.duration();
    while !holds() {
        assert!(
            Instant::now() < deadline,
            "{what}, not within Timeout::Start"
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a state looked at every 20 ms -- the driver's own jobs' logs written, the lock held, the run's history made; the event it should wait on instead: each one's own -- the logs' IN_CLOSE_WRITE in the run's directory, the lock taken by the test itself, the history's IN_CREATE"
        )]
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`, what it says written to
/// `said`: the reaper started, once the stage runs, and the stage's
/// process and its child.
fn sleeping(
    fixture: &Fixture,
    deaf: bool,
    said: &std::path::Path,
) -> (std::process::Child, [String; 2]) {
    fixture.audited();
    let pids = fixture.directory.path().join("pids");
    let history = fixture.history();
    let environment: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("ATOMOS_CI_HISTORY", history.as_os_str()),
        ("ATOMOS_CI_CORES", "4".as_ref()),
    ];
    let pids_said = pids.display().to_string();
    let deafness = if deaf { "1" } else { "" };
    fixture.told(&[
        ("SLEEP", "contract"),
        ("PIDS", &pids_said),
        ("DEAF", deafness),
    ]);
    atomos_testkit::told::pipe(&pids);
    let driver = signalled(fixture, &["ci", "clippy", "contract"], &environment, said);
    let read = atomos_testkit::told::told("the stage sleeps", &pids, Timeout::Start);
    // The stage's jobs of the driver's own beside it ended, each log
    // written whole as its job ends: a stage is kept only once each of its
    // jobs ended, and one asked to end is not.
    let runs = fixture.directory.path().join("target/ci");
    until("the driver's own jobs ended", || {
        std::fs::read_dir(&runs)
            .into_iter()
            .flatten()
            .flatten()
            .any(|run| {
                ["contract-cryptography.log", "contract-suites.log"]
                    .iter()
                    .all(|log| {
                        std::fs::metadata(run.path().join(log)).is_ok_and(|log| log.len() > 0)
                    })
            })
    });
    let [stage, child]: [String; 2] = read
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .try_into()
        .expect("two process IDs");
    // The job's program has no signal blocked that the driver noted: a
    // blocked signal is passed on to every child, and `SIGTERM` would
    // never reach the job.
    let blocked = std::fs::read_to_string(format!("{}.blocked", pids.display())).expect("read");
    let mask =
        u64::from_str_radix(blocked.trim_start_matches("SigBlk:").trim(), 16).expect("a mask");
    assert_eq!(mask & (1 << (SIGTERM - 1)), 0, "{blocked}");
    (driver, [stage, child])
}

/// The driver started on `fixture` with `arguments` and `environment`, its
/// build directory the fixture's, what it says written to `said` -- a
/// program to be sent a signal, in a group of its own, as a shell's job
/// has: what a test sends that group reaches nothing of the test's. Waited
/// for by [`status_of`].
fn signalled(
    fixture: &Fixture,
    arguments: &[&str],
    environment: &[(&str, &std::ffi::OsStr)],
    said: &std::path::Path,
) -> std::process::Child {
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .args(arguments)
        .current_dir(fixture.root())
        .env_remove(atomos_ci::base::VARIABLE)
        .envs(fixture.toolchain())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(said).expect("made"))
        .stderr(std::fs::File::create(said.with_extension("errors")).expect("made"));
    for (name, value) in environment {
        command.env(name, value);
    }
    command.spawn().expect("the driver started")
}

/// `signal` sent to the process `pid`.
fn send(signal: &str, pid: &str) {
    let killed = atomos_testkit::run::command("kill")
        .args([signal, pid])
        .status()
        .expect("kill ran");
    assert!(killed.success(), "kill {signal} {pid}");
}

/// The reaper's status, its end waited for on its own time and it killed
/// where it overran (§5d rule 35): driven while it runs, so no Run.
fn status_of(mut reaper: std::process::Child) -> std::process::ExitStatus {
    let ended = atomos_testkit::run::ended(&reaper, Timeout::Answer).expect("waited for");
    assert!(ended, "the reaper did not end within Timeout::Answer");
    reaper.wait().expect("its status")
}

/// The driver started on `fixture` with a stage that sleeps until it is
/// ended, deaf to `SIGTERM` where `deaf`; ended by `SIGTERM` to the process
/// a person started once the stage runs. Its status, and the stage's
/// process and its child.
fn ended_while_running(fixture: &Fixture, deaf: bool) -> (std::process::ExitStatus, [String; 2]) {
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(fixture, deaf, &said);
    send("-TERM", &reaper.id().to_string());
    (status_of(reaper), pids)
}

/// The children of the process `pid`, as the kernel lists them.
fn children(pid: u32) -> Vec<String> {
    std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_driver_killed_outright_leaves_no_job_behind() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, &said);
        // The reaper's one child is the driver.
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        send("-KILL", &driver[0]);
        let status = status_of(reaper);
        assert_eq!(status.code(), Some(128 + 9), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        // The stage's shell at least.
        assert!(
            errors.contains("the driver was ended by signal 9; ")
                && errors.contains(" process(es) it left were ended")
                && !errors.contains("; 0 process(es)"),
            "deaf: {deaf}: {errors}"
        );
    }
}

#[test]
fn a_reaper_killed_outright_ends_the_run_through_its_driver() {
    let fixture = Fixture::new(TOOLS);
    let said = fixture.directory.path().join("said");
    let (reaper, pids) = sleeping(&fixture, false, &said);
    let driver = children(reaper.id());
    assert_eq!(driver.len(), 1, "{driver:?}");
    send("-KILL", &reaper.id().to_string());
    assert_eq!(status_of(reaper).code(), None, "killed");
    // The driver heard its reaper's end as SIGTERM, and ended its jobs
    // and itself.
    for pid in pids.iter().chain(&driver) {
        gone("the run is gone", pid);
    }
}

#[test]
fn what_a_passing_run_left_is_ended_and_said() {
    let fixture = Fixture::new(TOOLS);
    let pids = fixture.directory.path().join("pids");
    let pids_said = pids.display().to_string();
    fixture.told(&[("LEAK", "clippy"), ("PIDS", &pids_said)]);
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors
            .contains("1 process(es) the driver left were ended: sleep ("),
        "{said:?}"
    );
    let daemon = std::fs::read_to_string(&pids).expect("read");
    assert!(
        said.errors
            .contains(&format!("sleep ({}: sleep 600)", daemon.trim())),
        "named by its ID: {said:?}"
    );
    gone("the daemon is gone", daemon.trim());
}

#[test]
fn a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, pids) = sleeping(&fixture, deaf, &said);
        let driver = children(reaper.id());
        assert_eq!(driver.len(), 1, "{driver:?}");
        // As `timeout -k` or a shell's `kill -9 -<group>` ends a run: the
        // reaper's whole group at once.
        let group = format!("-{}", reaper.id());
        let killed = atomos_testkit::run::command("kill")
            .args(["-KILL", "--", &group])
            .status()
            .expect("kill ran");
        assert!(killed.success(), "kill -KILL -- {group}");
        assert_eq!(status_of(reaper).code(), None, "killed");
        // The driver leads a group of its own, which the signal did not
        // reach: it heard its reaper's end, and ended its jobs and itself.
        for pid in pids.iter().chain(&driver) {
            gone("the run is gone", pid);
        }
    }
}

#[test]
fn a_job_ended_by_a_signal_the_driver_did_not_send_fails_the_run() {
    for signal in ["-KILL", "-TERM"] {
        let fixture = Fixture::new(TOOLS);
        let said = fixture.directory.path().join("said");
        let (reaper, [stage, _]) = sleeping(&fixture, false, &said);
        send(signal, &stage);
        assert_eq!(status_of(reaper).code(), Some(1), "{signal}");
        let errors = std::fs::read_to_string(said.with_extension("errors")).expect("read");
        let number = if signal == "-KILL" { 9 } else { 15 };
        assert!(
            errors.contains(&format!(
                "the pipeline failed at contract/legacy: it was ended by signal {number}, which the driver did not send"
            )),
            "{signal}: {errors}"
        );
        assert!(
            fixture
                .kept()
                .contains(&row("feature", "failed", "contract")),
            "{signal}: {:?}",
            fixture.kept()
        );
    }
}

/// Verifies: REQ-CI-36. Technique: state-transition. Oracle: specification.
/// A signal while the sweep waits for a build's lock, or while the run waits
/// for a sweep's hold of the run lock, ends the run at once.
#[test]
fn a_signal_in_the_sweep_or_the_hold_ends_the_run_at_once() {
    for (stages, held) in [
        (&[][..], "target/debug/.cargo-lock"),
        (&["clippy"][..], "target/.atomos-run-lock"),
    ] {
        let fixture = Fixture::new(TOOLS);
        // A build holds the profile directory, a sweep the run lock: each
        // by flock(1), until the test ends it -- flock turned into the
        // program that holds the lock (`--no-fork`), so that the end the
        // test gives the holder ends what holds the lock, and nothing of it
        // outlives the test.
        let lock = fixture.root().join(held);
        std::fs::create_dir_all(lock.parent().expect("a directory")).expect("made");
        std::fs::write(&lock, "").expect("written");
        let mut holder = atomos_testkit::run::command("flock")
            .args(["--exclusive", "--no-fork"])
            .arg(&lock)
            .args(["sleep", "600"])
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("the holder started");
        until("the lock is held", || {
            std::fs::read_to_string("/proc/locks").is_ok_and(|locks| {
                let inode =
                    std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&lock).expect("there"));
                locks
                    .lines()
                    .any(|line| line.contains(&format!(":{inode} ")))
            })
        });
        let mut command = atomos_testkit::run::command(PROGRAM);
        command
            .arg("ci")
            .args(stages)
            .current_dir(fixture.root())
            .env("ATOMOS_CI_HISTORY", fixture.history())
            .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
            .env("ATOMOS_CI_CORES", "4")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        let mut reaper = command.spawn().expect("the driver started");
        // The history is made before the sweep and the hold, which then
        // wait on the lock held.
        until("the run has begun", || fixture.history().is_dir());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the sweep or the hold given 300 ms to try the lock the test's holder holds; the event it should wait on instead: the driver's open of the lock for each try, IN_OPEN on the lock file, which atomos-syscall's watch flags do not name yet"
        )]
        std::thread::sleep(Duration::from_millis(300));
        let asked = Instant::now();
        send("-TERM", &reaper.id().to_string());
        let errors = reaper.stderr.take().expect("its errors");
        let status = status_of(reaper);
        let _ = holder.kill();
        let _ = holder.wait();
        assert_eq!(status.code(), Some(128 + 15), "{held}");
        // At once: within the grace a program of the driver's own is given,
        // not after the minute a sweep waits for a build, nor the twelve a
        // run waits for a sweep.
        assert!(
            asked.elapsed() < atomos_ci::process::GRACE,
            "{held}: {:?}",
            asked.elapsed()
        );
        let mut said = String::new();
        std::io::Read::read_to_string(&mut { errors }, &mut said).expect("read");
        assert!(said.contains("signal 15"), "{held}: {said}");
    }
}

#[test]
fn a_signal_to_the_driver_ends_every_job_s_group_and_its_status_says_it() {
    for deaf in [false, true] {
        let fixture = Fixture::new(TOOLS);
        let began = Instant::now();
        let (status, pids) = ended_while_running(&fixture, deaf);
        assert_eq!(status.code(), Some(128 + 15), "deaf: {deaf}");
        for pid in &pids {
            gone("the stage's group is gone", pid);
        }
        assert!(
            began.elapsed() < Timeout::Start.duration(),
            "{:?}",
            began.elapsed()
        );
        // A stage that was ended is no time to keep; one that had passed
        // before the signal is.
        let kept = fixture.kept();
        assert!(
            kept.is_empty() || kept == [row("feature", "ok", "clippy")],
            "deaf: {deaf}: {kept:?}"
        );
    }
}

#[test]
fn a_driver_not_beneath_the_reaper_it_is_told_of_does_not_run() {
    let fixture = Fixture::new(TOOLS);
    // The init process is no driver's reaper.
    let said = fixture.xtask(&["ci", "clippy"], &[("ATOMOS_CI_REAPER", "1")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the run's reaper 1 ended before its driver started; it is not run"),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_reaper_that_cannot_find_its_own_program_says_so() {
    let fixture = Fixture::new(TOOLS);
    // In a mount namespace of the test's own, /proc covered: the reaper
    // cannot read which program it is, and so which to start as the driver.
    let said: Said = Run::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "sh",
            "-c",
            "mount -t tmpfs none /proc && exec \"$0\" ci clippy",
            PROGRAM,
        ])
        .current_dir(fixture.root())
        .env("ATOMOS_CI_HISTORY", fixture.history())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran")
        .into();
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("the driver's own program could not be found: "),
        "{said:?}"
    );
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

#[test]
fn a_run_whose_directory_cannot_be_made_starts_no_job() {
    let fixture = Fixture::new(TOOLS);
    let target = fixture.directory.path().join("target");
    std::fs::create_dir_all(&target).expect("made");
    // The runs' directory a link to nothing: no run in it to prune, and
    // none to be made in it.
    std::os::unix::fs::symlink(fixture.directory.path().join("nowhere"), target.join("ci"))
        .expect("linked");
    let said = fixture.xtask(&["ci", "clippy"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("could not be made"), "{said:?}");
    assert!(!said.output.contains("== clippy"), "no job ran: {said:?}");
}

/// The order the effect stage starts its acceptance tests in, by the awk of
/// `acceptance_tests` in the repository's own `ci/legacy.sh`: a test that
/// named the case it ran is kept as `<test>[<case>]`, and placed by the
/// runs of every case of it, as the driver's deadline draws from them
/// (`atomos_ci::history::without_case`), never by another test's.
///
/// Verifies: REQ-CI-777. Technique: partition. Oracle: specification.
#[test]
fn a_test_is_ordered_by_the_runs_of_every_case_it_ran() {
    let script =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh"))
            .expect("ci/legacy.sh read");
    let opening = "| awk -F '\\t' -v tier=\"$KEPT\" -v header=\"$HISTORY_HEADER\" '\n";
    let start = script
        .find(opening)
        .expect("acceptance_tests orders its tests by awk")
        + opening.len();
    let order = &script[start..start + script[start..].find('\'').expect("its end")];
    let runs = [
        ("t", 100.0),
        ("t[v1]", 200.0),
        ("t[v2]", 300.0),
        ("u[v1]", 900.0),
        ("tt[v1]", 900.0),
        ("t[]", 900.0),
        ("t[v1]x", 900.0),
    ];
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let history = directory.path().join("acceptance.tsv");
    std::fs::write(
        &history,
        runs.iter().fold(
            format!("{}\n", atomos_ci::history::HEADER),
            |mut rows, (name, seconds)| {
                let _ = writeln!(rows, "1\tfeature\tc\t{seconds}\tok\t{name}\t-\t-\t-\t-");
                rows
            },
        ),
    )
    .expect("written");
    // The header the script compares a history's first line with, named
    // to it as the script names it.
    let header = format!("header={}", atomos_ci::history::HEADER);
    let said: Said = Run::new("awk")
        .args(["-F", "\t", "-v", "tier=feature", "-v", &header, order])
        .args([&history])
        .args(["-"])
        .stdin(b"t\nu\nw\n".to_vec())
        .timeout(Timeout::Start)
        .output()
        .expect("awk ran")
        .into();
    assert_eq!(said.code, Some(0), "{said:?}");
    // Each test's median by the driver's own reading of a name, a test not
    // timed yet before all.
    let median = |test: &str| {
        let mut taken: Vec<f64> = runs
            .iter()
            .filter(|(name, _)| {
                atomos_ci::history::without_case(name.as_bytes()) == test.as_bytes()
            })
            .map(|(_, seconds)| *seconds)
            .collect();
        taken.sort_by(f64::total_cmp);
        taken
            .get(taken.len() / 2)
            .map_or_else(|| "1000000000".to_owned(), ToString::to_string)
    };
    assert_eq!(
        said.output,
        format!(
            "{}\tt\n{}\tu\n{}\tw\n",
            median("t"),
            median("u"),
            median("w")
        )
    );
    assert_eq!(said.output, "200\tt\n900\tu\n1000000000\tw\n");
}

/// `cargo xtask continuous` end to end (decision 0059, archreview r6): a
/// campaign recorded in a results directory, the results imported into a
/// checkout by its targets built with the `cargo` the environment names --
/// a find said by status 4, and nothing found the second time -- and a
/// command line out of its form refused with 3, a record that cannot be
/// written with 1.
#[test]
fn the_router_s_finds_are_imported_and_its_campaigns_recorded() {
    let fixture = Fixture::new(TOOLS);
    fixture.write("fuzz/targets/edit.rs", "");
    fixture.write("fuzz/corpus/edit/a", "seed");
    fixture.git(&["add", "."]);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "a fixture",
    ]);
    let results = fixture.directory.path().join("results");
    std::fs::create_dir_all(results.join("crashes/edit")).expect("made");
    std::fs::write(results.join("crashes/edit/c1"), "crash one").expect("written");
    let cargo = fixture.directory.path().join("cargo");
    atomos_testkit::executable::write(
        &cargo,
        "#!/bin/sh\n\
         mkdir -p \"$7/debug\"\n\
         printf '#!/bin/sh\\ncase \"$(cat)\" in *crash*) echo \"panicked at edit.rs:1:1: boom\" >&2; exit 101 ;; esac\\n' > \"$7/debug/edit\"\n\
         chmod +x \"$7/debug/edit\"\n",
        0o755,
    );
    let results = results.to_str().expect("a path in UTF-8");
    let cargo = cargo.to_str().expect("a path in UTF-8");

    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            results,
            "edit",
            "0123abcd",
            "completed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let record =
        std::fs::read_to_string(PathBuf::from(results).join("fuzzing.tsv")).expect("recorded");
    assert!(
        record.ends_with("Z\t0123abcd\tedit\tcompleted\n"),
        "{record}"
    );

    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(4), "{said:?}");
    assert!(said.errors.contains("crashes/edit/c1, at "), "{said:?}");
    let crashes =
        std::fs::read_to_string(fixture.root().join("ci/fuzz-crashes.tsv")).expect("written");
    assert!(crashes.contains("\tcrashes/edit/c1\t"), "{crashes}");
    let jobs =
        std::fs::read_to_string(fixture.root().join("ci/continuous-jobs.tsv")).expect("written");
    assert!(jobs.contains("edit: ran its campaign"), "{jobs}");
    let said = fixture.xtask(&["continuous", "import", results], &[("CARGO", cargo)]);
    assert_eq!(said.code, Some(0), "{said:?}");

    for arguments in [
        &["continuous"][..],
        &["continuous", "record", results, "edit", "HEAD", "completed"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
    let said = fixture.xtask(
        &[
            "continuous",
            "record",
            "/nonexistent/results",
            "edit",
            "0123abcd",
            "failed",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("/nonexistent/results/fuzzing.tsv could not be written"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-652, C-CONTINUOUS-1. Technique: scenario through the program, end to
/// end -- `cargo xtask continuous watch` at a commit whose table holds a
/// fresh good run of fuzzing and mutation's last good run of eleven days
/// before; then at a revision of no commit, and with command lines out of
/// its form, without a revision among them. Oracle: rule C-CONTINUOUS-1
/// and the module's account of the statuses -- the old job warned of by
/// name, status 4; 1; 3.
#[test]
fn the_long_running_jobs_are_watched_at_a_commit() {
    let fixture = Fixture::new(TOOLS);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    // A time `seconds` before now as the table writes it, said by date(1).
    let written = |seconds: u64| {
        let said = Run::new("date")
            .args([
                "-u".to_owned(),
                "-d".to_owned(),
                format!("@{}", now - seconds),
                "+%Y-%m-%dT%H:%M:%SZ".to_owned(),
            ])
            .output()
            .expect("date ran");
        assert!(said.status.success(), "{said:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    };
    fixture.write(
        "ci/continuous-jobs.tsv",
        &format!(
            "{}fuzzing\t{}\t0123abcd\tedit: ran its campaign\t{}\tedit: ran its campaign\n\
             mutation\t{}\t669a2bc2\tshard 27\t{}\tshard 0: its baseline failed (Failure)\n",
            atomos_ci::continuous::tables::jobs::HEADER,
            written(60),
            written(60),
            written(11 * 86_400),
            written(3_600),
        ),
    );
    fixture.git(&["add", "."]);
    fixture.git(&[
        "-c",
        "user.name=atomos",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "-m",
        "the jobs' table",
    ]);
    let root = fixture.root();
    let root = root.to_str().expect("a path in UTF-8");
    let said = fixture.xtask(&["continuous", "watch", root, "HEAD"], &[]);
    assert_eq!(said.code, Some(4), "{said:?}");
    let lines: Vec<&str> = said.output.lines().collect();
    assert_eq!(lines.len(), 2, "{said:?}");
    assert!(
        lines[0].starts_with("fuzzing: its last good run ended "),
        "{said:?}"
    );
    assert!(
        lines[1].starts_with(
            "warning: mutation: no good run for 11 d 0 h, past the bound of 24 hours; "
        ) && lines[1].ends_with(" (C-CONTINUOUS-1)"),
        "{said:?}"
    );
    let said = fixture.xtask(&["continuous", "watch", root, "no-such-revision"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors
            .contains("no-such-revision names no commit of the repository"),
        "{said:?}"
    );
    for arguments in [
        &["continuous", "watch"][..],
        &["continuous", "watch", root],
        &["continuous", "watch", root, "--all"],
    ] {
        let said = fixture.xtask(arguments, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The mutation stage and the continuous mutation job end to end: the
//! driver's program run on a workspace of one crate, cargo-mutants the
//! tests' own -- a survivor of a commit's change named, a commit's verdict
//! taken from the gate's record while its key holds, the continuous job's
//! parts run once
//! at their key and frozen while a gate claims the machine.

use atomos_testkit::run::Run;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// cargo-mutants, as the tests' `systemd-run` stands in for it: every call
/// noted, refused where the gate's record reached it, which no program a
/// mutant runs may write to; the program it was handed is not run, and the
/// results it would
/// write under `--output` are written as `FIXTURE_MUTANTS_RUN` asks
/// -- every mutant caught (the default), one missed, a baseline that
/// failed, no mutant to test, a run cut short, or the job asked to end
/// while it runs (its driver, which started it, sent TERM) -- refused, as
/// cargo-mutants is, where the directory it is handed has no parent. It
/// runs in the copy its shard is tested in, where the crate's program must
/// have kept its mode; the one mutant falls to the first copy's shard, the
/// others' hold none.
const MUTANTS_RUN: &str = r#"#!/bin/bash
printf 'systemd-run %s\n' "$*" >> "$FIXTURE_CALLS"
[ -z "${ATOMOS_MUTATION_RECORD+set}" ] || { echo "the gate's record reached cargo-mutants" >&2; exit 66; }
output=""
while [ $# -gt 0 ]; do [ "$1" = --output ] && output="$2"; shift; done
[ -n "$output" ] || exit 64
[ -x crates/a/tests/tool ] || { echo "the copy lost crates/a/tests/tool's mode" >&2; exit 65; }
# As cargo-mutants: the directory it is handed is made, never its parent.
[ -d "${output%/*}" ] || { echo "create output parent directory \"$output\": No such file or directory" >&2; exit 1; }
[ "${PWD##*/}" = 0 ] || exit 0
out="$output/mutants.out"
mkdir -p "$out"
summary=Success
case "$FIXTURE_MUTANTS_RUN" in
    nothing) rm -rf "$out"; exit 0 ;;
    cut) exit 1 ;;
    ended) kill -TERM "$PPID"; sleep 60; exit 1 ;;
    baseline) summary=Failure ;;
esac
printf '{"outcomes":[{"scenario":"Baseline","summary":"%s"}],"end_time":"2026-12-23T08:00:00Z"}' "$summary" > "$out/outcomes.json"
[ "$summary" = Failure ] && exit 4
printf 'crates/a/src/lib.rs:1:24: replace one -> u8 with 0\n' > "$out/caught.txt"
if [ "$FIXTURE_MUTANTS_RUN" = missed ]; then
    printf 'crates/a/src/lib.rs:1:24: replace one -> u8 with 1\n' > "$out/missed.txt"
    exit 2
fi
exit 0
"#;

/// cargo-mutants as its tools' row asks it for its version: the one the
/// fixture's list pins.
const MUTANTS_VERSION: &str = "#!/bin/sh\necho 'cargo-mutants 27.1.0'\n";

/// df, as the tests' own: the room `FIXTURE_ROOM` says, a tebibyte
/// where it says none, or no figure at all.
const DF: &str = r#"#!/bin/bash
[ "$FIXTURE_ROOM" = unsaid ] && { echo "df: no file systems processed" >&2; exit 1; }
printf '   Avail\n%s\n' "${FIXTURE_ROOM:-1099511627776}"
"#;

/// Cargo, as the tests' own: `cargo mutants --list` lists
/// `FIXTURE_LISTED` mutants, one where it says none; every other
/// command is the real cargo's.
const MUTANTS_CARGO: &str = r#"#!/bin/bash
if [ "$1" = --locked ]; then shift; fi
if [ "$1" = mutants ] && [ "$2" = --list ]; then
    for _ in $(seq "${FIXTURE_LISTED:-1}"); do
        echo "crates/a/src/lib.rs:1:24: replace one -> u8 with 0"
    done
    exit 0
fi
exec "$FIXTURE_CARGO" --locked "$@"
"#;

impl Fixture {
    /// The repository made a workspace of one crate, `a`, whose one file is
    /// the core, read by a fuzz target's crate, its list of tools pinning
    /// cargo-mutants, committed twice -- the second commit a change of the
    /// core -- with the tests' cargo-mutants, df, systemctl and cargo: the
    /// environment the driver is given, and the first commit.
    fn mutable(&self) -> (Vec<(String, String)>, String) {
        let tools = format!(
            "{TOOLS}cargo\tcargo-mutants\t27.1.0\tmutation\tcrates/a/src/lib.rs\tthe test's mutants\n"
        );
        for (path, text) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"3\"\n",
            ),
            (
                "crates/a/Cargo.toml",
                "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("crates/a/src/lib.rs", "pub fn one() -> u8 { 1 }\n"),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"fuzz\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [dependencies]\na = { path = \"../crates/a\" }\n\n[workspace]\n",
            ),
            ("fuzz/src/lib.rs", ""),
            (".gitignore", "/target/\n"),
            (
                "ci/core-paths.tsv",
                "# path\twhy\ncrates/a/src/lib.rs\tthe test's core\n",
            ),
            // The version every verdict is written with and taken at.
            ("ci/tools.tsv", tools.as_str()),
        ] {
            self.write(path, text);
        }
        // A program its tests start, whose mode a copy must keep.
        std::fs::create_dir_all(self.root().join("crates/a/tests")).expect("made");
        atomos_testkit::executable::write(
            self.root().join("crates/a/tests/tool"),
            "#!/bin/sh\n",
            0o755,
        );
        let cargo = std::env::var("CARGO").expect("cargo runs the tests");
        for directory in [self.root(), self.root().join("fuzz")] {
            let said = Run::new(&cargo)
                .args(["generate-lockfile", "--offline"])
                .current_dir(directory)
                .env("CARGO_TARGET_DIR", self.directory.path().join("target"))
                .output()
                .expect("cargo ran");
            assert!(said.status.success(), "{said:?}");
        }
        let commit = |message: &str| {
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
                "--no-verify",
                "-m",
                message,
            ]);
        };
        commit("feat: the crate");
        let said = Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(self.root())
            .output()
            .expect("git ran");
        let first = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        self.write("crates/a/src/lib.rs", "pub fn one() -> u8 { 2 - 1 }\n");
        commit("fix: the crate's one");
        let bin = self.directory.path().join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        for (name, text) in [
            ("systemd-run", MUTANTS_RUN),
            ("systemctl", "#!/bin/sh\nexit 0\n"),
            ("df", DF),
            ("cargo", MUTANTS_CARGO),
            ("cargo-mutants", MUTANTS_VERSION),
        ] {
            atomos_testkit::executable::write(bin.join(name), text, 0o755);
        }
        let environment = [
            (
                "PATH".to_owned(),
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
            ("CARGO".to_owned(), bin.join("cargo").display().to_string()),
            ("FIXTURE_CARGO".to_owned(), cargo),
            (
                "FIXTURE_CALLS".to_owned(),
                self.directory.path().join("calls").display().to_string(),
            ),
        ];
        (environment.to_vec(), first)
    }

    /// The driver run as [`Fixture::xtask`], with `environment` and `more`.
    fn asked(
        &self,
        arguments: &[&str],
        environment: &[(String, String)],
        more: &[(&str, &str)],
    ) -> Said {
        let mut all: Vec<(&str, &str)> = environment
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        all.extend_from_slice(more);
        self.xtask(arguments, &all)
    }
}

/// Verifies: REQ-CI-6101. Technique: scenario test of a commit's verdict --
/// written to the gate's record, taken from it; a record of other keys,
/// lines out of its form, a verdict in the commit's message, no record
/// named -- end to end in the driver, cargo-mutants the test's. Oracle:
/// the coordinator's rulings of 2026-12-24 and 2026-12-27 -- a verdict
/// counts only where the gate's own record holds it at the key the
/// commit's tree gives, no key is ever said, and any doubt runs the commit
/// again.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_commit_s_verdict_is_taken_from_the_gate_s_record_alone() {
    let fixture = Fixture::new(TOOLS);
    let (environment, first) = fixture.mutable();
    let record = fixture.directory.path().join("record");
    let record_named = record.display().to_string();
    let ask = |more: &[(&str, &str)]| {
        let mut all = vec![("ATOMOS_AFFECTED_BASE", first.as_str())];
        all.extend_from_slice(more);
        let said = fixture.asked(&["ci", "--tier", "feature", "mutation"], &environment, &all);
        (said.code, format!("{}{}", said.output, said.errors))
    };
    let calls = || std::fs::read_to_string(fixture.directory.path().join("calls")).expect("noted");
    // No record named: every unit run, none kept, and so said.
    let (code, all) = ask(&[]);
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("the gate named no record of verdicts (ATOMOS_MUTATION_RECORD)"),
        "{all}"
    );
    assert!(!record.exists());
    // Every mutant caught: its verdict written to the record, its key said
    // nowhere.
    let (code, all) = ask(&[("ATOMOS_MUTATION_RECORD", &record_named)]);
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains(
            "fix: the crate's one: every mutant caught; its verdict is kept in the gate's record"
        ),
        "{all}"
    );
    let kept = std::fs::read_to_string(&record).expect("the record written");
    let line = kept.lines().next().expect("a verdict");
    assert!(
        line.contains(" 1 caught, 0 timed out, 0 unviable, cargo-mutants 27.1.0, run "),
        "{kept}"
    );
    let key = line.split(' ').next().expect("its key");
    assert!(!all.contains(key), "the key said: {all}");
    // Taken from the record: no run, though one would fail.
    let before = calls();
    let (code, all) = ask(&[
        ("ATOMOS_MUTATION_RECORD", &record_named),
        ("FIXTURE_MUTANTS_RUN", "missed"),
    ]);
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains(
            "fix: the crate's one: the gate's record holds its verdict at the key its tree \
             gives: 1 caught"
        ),
        "{all}"
    );
    assert!(!all.contains(key), "the key said: {all}");
    assert_eq!(
        calls().matches("systemd-run").count(),
        before.matches("systemd-run").count()
    );
    // The verdict in the commit's message, and a record of another key and
    // of lines out of its form: nothing taken, the change run again -- here
    // to its survivor -- and no key said.
    fixture.git(&[
        "-c",
        "user.name=fixture",
        "-c",
        "user.email=",
        "commit",
        "-q",
        "--amend",
        "--no-verify",
        "-m",
        &format!("fix: the crate's one\n\nWhy.\n\nMutation-Verdict: {line}"),
    ]);
    std::fs::write(
        &record,
        format!(
            "{} 1 caught, 0 timed out, 0 unviable\n{key} all caught\n{key}\n",
            "0".repeat(40)
        ),
    )
    .expect("written");
    let (code, all) = ask(&[
        ("ATOMOS_MUTATION_RECORD", &record_named),
        ("FIXTURE_MUTANTS_RUN", "missed"),
    ]);
    assert_eq!(code, Some(1), "{all}");
    assert!(
        all.contains("a mutant survived its crate's tests") && !all.contains(key),
        "{all}"
    );
    // A record that cannot be written: every mutant caught, and the job
    // failed all the same, the verdict not kept.
    std::fs::set_permissions(&record, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .expect("closed");
    let (code, all) = ask(&[("ATOMOS_MUTATION_RECORD", &record_named)]);
    assert_eq!(code, Some(1), "{all}");
    assert!(all.contains("could not be read or written"), "{all}");
}

/// Verifies: REQ-CI-265, REQ-CI-6101. Technique: scenario test of a block
/// of commits -- one whose verdict the gate's record holds, a mend after
/// it, a commit whose file of the core is in no crate -- end to end in the
/// driver, cargo-mutants the test's. Oracle: the coordinator's ruling of
/// 2026-12-24 -- each commit is a unit judged at its own tree, a verdict
/// taken and kept only where its key can be told.
#[test]
fn each_commit_is_judged_on_its_own_and_its_verdict_taken_where_it_holds() {
    let fixture = Fixture::new(TOOLS);
    let (environment, first) = fixture.mutable();
    let record = fixture.directory.path().join("record");
    let record_named = record.display().to_string();
    let ask = || {
        let said = fixture.asked(
            &["ci", "--tier", "feature", "mutation"],
            &environment,
            &[
                ("ATOMOS_AFFECTED_BASE", &first),
                ("ATOMOS_MUTATION_RECORD", &record_named),
            ],
        );
        (said.code, format!("{}{}", said.output, said.errors))
    };
    let (code, all) = ask();
    assert_eq!(code, Some(0), "{all}");
    // A mend after it: the first commit's verdict taken, the mend alone
    // run, at its own tree, and its verdict kept beside the first's.
    let committed = |message: &str| {
        fixture.git(&["add", "."]);
        fixture.git(&[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            message,
        ]);
    };
    fixture.write("crates/a/src/lib.rs", "pub fn one() -> u8 { 3 - 2 }\n");
    committed("fix: the crate's one, mended");
    let before = std::fs::read_to_string(fixture.directory.path().join("calls")).expect("noted");
    let (code, all) = ask();
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("fix: the crate's one: the gate's record holds its verdict")
            && all.contains(
                "fix: the crate's one, mended: every mutant caught; its verdict is kept in the \
                 gate's record"
            ),
        "{all}"
    );
    let after = std::fs::read_to_string(fixture.directory.path().join("calls")).expect("noted");
    assert!(
        after.matches("systemd-run").count() > before.matches("systemd-run").count(),
        "{after}"
    );
    let kept = std::fs::read_to_string(&record).expect("the record");
    assert_eq!(kept.lines().count(), 2, "{kept}");
    // A file of the core in no crate: what decides its mutants cannot be
    // told, so its unit runs and no verdict is kept for it.
    fixture.write("tools/core.rs", "pub fn two() -> u8 { 2 }\n");
    fixture.write(
        "ci/core-paths.tsv",
        "# path\twhy\ncrates/a/src/lib.rs\tthe test's core\ntools/core.rs\tbeside it\n",
    );
    committed("feat: a file of the core beside the crates");
    let (code, all) = ask();
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains(
            "feat: a file of the core beside the crates: tools/core.rs is in no crate of the \
             workspace at the commit"
        ) && !all.contains(
            "feat: a file of the core beside the crates: every mutant caught; its verdict is kept"
        ),
        "{all}"
    );
    assert_eq!(
        std::fs::read_to_string(&record)
            .expect("the record")
            .lines()
            .count(),
        2
    );
}

/// Verifies: REQ-CI-265, REQ-CI-266. Technique: scenario tests over the
/// mutation stage's scopes and its run's endings -- the core's change in
/// the feature tier with a survivor, none changed, the whole core in the
/// release tier caught, holding no mutant, cut short, a baseline that
/// failed, no room on the disk, a disk that says none -- end to end in the
/// driver, cargo-mutants the test's. Oracle: decision 0059 as amended
/// 2026-12-23: a survivor fails the stage named by its place and change;
/// a run that tested nothing, or could not, fails; nothing to mutate
/// passes.
#[test]
fn the_mutation_stage_fails_a_survivor_of_the_core_and_nothing_else() {
    let fixture = Fixture::new(TOOLS);
    let (environment, first) = fixture.mutable();
    let ask = |arguments: &[&str], more: &[(&str, &str)]| {
        let said = fixture.asked(arguments, &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };

    let (code, all) = ask(
        &["ci", "--tier", "feature", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", &first),
            ("FIXTURE_MUTANTS_RUN", "missed"),
        ],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(
        all.contains(
            "a mutant survived its crate's tests (\u{a7}7, decision 0059): \
             crates/a/src/lib.rs:1:24: replace one -> u8 with 1"
        ),
        "{all}"
    );
    let calls = std::fs::read_to_string(fixture.directory.path().join("calls")).expect("noted");
    assert!(
        calls.contains("--in-place")
            && calls.contains("--in-diff")
            && calls.contains("--shard 0/")
            && calls.contains("--sharding round-robin")
            && calls.contains("MemoryHigh=4G"),
        "{calls}"
    );
    // The copies go with the run; the results stay, gathered by unit.
    let root = fixture.root();
    assert!(!root.join("target/mutation-copies").exists());
    let missed = std::fs::read_to_string(root.join("target/mutants/0/missed.txt")).expect("kept");
    assert_eq!(
        missed,
        "crates/a/src/lib.rs:1:24: replace one -> u8 with 1\n"
    );

    // A change that holds no mutant passes, saying so; one that holds more
    // than the stage's most can test fails, naming how many.
    for (listed, expected, said) in [
        ("0", Some(0), "no mutant to test"),
        ("100000", Some(1), "100000 mutants, which at"),
    ] {
        let (code, all) = ask(
            &["ci", "--tier", "feature", "mutation"],
            &[("ATOMOS_AFFECTED_BASE", &first), ("FIXTURE_LISTED", listed)],
        );
        assert_eq!(code, expected, "{listed}: {all}");
        assert!(all.contains(said), "{listed}: {all}");
    }

    for (run, expected) in [("caught", Some(0)), ("nothing", Some(0)), ("cut", Some(1))] {
        let (code, all) = ask(
            &["ci", "--tier", "release", "mutation"],
            &[("FIXTURE_MUTANTS_RUN", run)],
        );
        assert_eq!(code, expected, "{run}: {all}");
    }
    let (code, all) = ask(
        &["ci", "--tier", "release", "mutation"],
        &[("FIXTURE_MUTANTS_RUN", "baseline")],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(all.contains("did not build or pass its tests"), "{all}");
    for (room, said) in [
        ("4096", "no copy fits"),
        ("unsaid", "df could not say the room"),
    ] {
        let (code, all) = ask(
            &["ci", "--tier", "release", "mutation"],
            &[("FIXTURE_ROOM", room)],
        );
        assert_eq!(code, Some(1), "{room}: {all}");
        assert!(all.contains(said), "{room}: {all}");
    }
}

/// Verifies: REQ-CI-328. Technique: scenario test of the continuous job's
/// steps over its record -- a crate counted and its one part run and
/// recorded, everything done at its key, a share that holds no crate, a
/// crate with no mutant, a baseline that failed, no room, a run cut short,
/// a command line out of its form. Oracle: docs/ci.md, "Mutation": a part
/// run is a line of `mutation.tsv` and a directory of its lists; status 5
/// where nothing is left; 1 where the crate's baseline failed or no part
/// could run; 3 for a usage.
#[test]
fn the_continuous_job_runs_each_crate_s_parts_once_at_its_key() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    let results = fixture.directory.path().join("results");
    let at = results.to_str().expect("a path in UTF-8");
    let step = |results: &str, more: &[(&str, &str)]| {
        let said = fixture.asked(&["continuous", "mutate", results], &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };

    let (code, all) = step(at, &[]);
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("a part 0/1: 1 caught, 0 by running out of time, 0 unviable, 0 survived"),
        "{all}"
    );
    let record = std::fs::read_to_string(results.join("mutation.tsv")).expect("recorded");
    assert!(
        record.contains("\ta\t")
            && record.contains("\t0/1\t")
            && record.ends_with("\ttested\t1\t0\t0\t0\n"),
        "{record}"
    );
    let kept: Vec<String> = std::fs::read_dir(results.join("mutants"))
        .expect("its parts")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        kept.len() == 1 && kept[0].starts_with("a.0of1-"),
        "{kept:?}"
    );
    let (code, all) = step(at, &[]);
    assert_eq!(code, Some(5), "{all}");
    assert!(all.contains("nothing to mutate"), "{all}");
    let said = fixture.asked(&["continuous", "mutate", at, "1/2"], &environment, &[]);
    assert_eq!(said.code, Some(5), "{said:?}");

    let others = fixture.directory.path().join("others");
    let others = others.to_str().expect("a path in UTF-8");
    let (code, all) = step(others, &[("FIXTURE_LISTED", "0")]);
    assert_eq!(code, Some(0), "{all}");
    assert!(all.contains("a: no mutant to test, recorded"), "{all}");

    // A crate of more mutants than a part holds: its parts one a step, the
    // first counted, the next asked of the record.
    let parts = fixture.directory.path().join("parts");
    let parts = parts.to_str().expect("a path in UTF-8");
    for said in ["a part 0/2: 1 caught", "a part 1/2: 1 caught"] {
        let (code, all) = step(parts, &[("FIXTURE_LISTED", "150")]);
        assert_eq!(code, Some(0), "{all}");
        assert!(all.contains(said), "{said}: {all}");
    }
    // A part that holds no mutant after all is done, saying so.
    let none = fixture.directory.path().join("none");
    let (code, all) = step(
        none.to_str().expect("a path in UTF-8"),
        &[("FIXTURE_MUTANTS_RUN", "nothing")],
    );
    assert_eq!(code, Some(0), "{all}");
    assert!(all.contains("a part 0/1: no mutant to test"), "{all}");

    for (results, more, said) in [
        (
            "failed",
            ("FIXTURE_MUTANTS_RUN", "baseline"),
            "did not build or pass its tests",
        ),
        (
            "cut",
            ("FIXTURE_MUTANTS_RUN", "cut"),
            "cargo-mutants exited with status 1",
        ),
        ("full", ("FIXTURE_ROOM", "4096"), "no copy fits"),
    ] {
        let path = fixture.directory.path().join(results);
        let (code, all) = step(path.to_str().expect("a path in UTF-8"), &[more]);
        assert_eq!(code, Some(1), "{results}: {all}");
        assert!(all.contains(said), "{results}: {all}");
    }
    // A part cut short is recorded, and the crate passed over at its key:
    // the next step finds nothing left, rather than lose the part again.
    let cut = fixture.directory.path().join("cut");
    let record = std::fs::read_to_string(cut.join("mutation.tsv")).expect("recorded");
    assert!(record.ends_with("\tunfinished\t0\t0\t0\t0\n"), "{record}");
    let (code, all) = step(cut.to_str().expect("a path in UTF-8"), &[]);
    assert_eq!(code, Some(5), "{all}");
    // A part the job was asked to end is not recorded: the next start runs
    // it again.
    let ended = fixture.directory.path().join("ended");
    let (code, all) = step(
        ended.to_str().expect("a path in UTF-8"),
        &[("FIXTURE_MUTANTS_RUN", "ended")],
    );
    assert_eq!(code, Some(1), "{all}");
    assert!(all.contains("the job was asked to end"), "{all}");
    assert!(!ended.join("mutation.tsv").exists(), "{all}");

    for arguments in [
        &["continuous", "mutate"][..],
        &["continuous", "mutate", at, "2/2"],
    ] {
        let said = fixture.asked(arguments, &environment, &[]);
        assert_eq!(said.code, Some(3), "{arguments:?}: {said:?}");
    }
}

/// Verifies: REQ-CI-328. Technique: scenario test of a run's claim on a
/// machine the continuous job shares -- a directory of claims named, one
/// that cannot be written. Oracle: the coordinator's ruling of 2026-12-23:
/// a gate claims the machine while it runs, so that the job yields, and
/// leaves no claim behind; a claim that cannot be written never stops the
/// gate.
#[test]
fn a_run_claims_the_machine_while_it_runs_and_leaves_no_claim() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    let ask = |arguments: &[&str], more: &[(&str, &str)]| {
        let said = fixture.asked(arguments, &environment, more);
        (said.code, format!("{}{}", said.output, said.errors))
    };
    // A run claims the machine while it runs, where the claims' directory
    // is named, and leaves no claim behind; one it cannot claim is said,
    // and the run goes on.
    let claims = fixture.directory.path().join("claims");
    std::fs::create_dir_all(&claims).expect("made");
    let (code, all) = ask(
        &["ci", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", "HEAD"),
            (
                "ATOMOS_CI_CLAIMS",
                claims.to_str().expect("a path in UTF-8"),
            ),
        ],
    );
    assert_eq!(code, Some(0), "{all}");
    assert_eq!(
        std::fs::read_dir(&claims).expect("read").count(),
        0,
        "{all}"
    );
    let (code, all) = ask(
        &["ci", "mutation"],
        &[
            ("ATOMOS_AFFECTED_BASE", "HEAD"),
            ("ATOMOS_CI_CLAIMS", "/nonexistent/claims"),
        ],
    );
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains("the run's claim on the machine could not be written in /nonexistent/claims"),
        "{all}"
    );
}

/// Verifies: REQ-CI-328. Technique: scenario test of the job's yield --
/// claims that can be read, claims that cannot. Oracle: the coordinator's
/// ruling of 2026-12-23 (docs/ci.md, "Mutation"): the job's running units
/// frozen while a claim is held, thawed once none is; a yield that cannot
/// read the claims fails.
#[test]
fn the_continuous_job_yields_to_the_gates_claims() {
    let fixture = Fixture::new(TOOLS);
    let (environment, _) = fixture.mutable();
    // The job yields to the gates' claims: nothing of it runs here, so
    // nothing is frozen; claims that cannot be read fail the yield.
    let claims = fixture.directory.path().join("claims");
    std::fs::create_dir_all(&claims).expect("made");
    let said = fixture.asked(
        &[
            "continuous",
            "yield",
            claims.to_str().expect("a path in UTF-8"),
        ],
        &environment,
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.output
            .contains("0 claim(s) held: thaw nothing running")
            || said
                .errors
                .contains("0 claim(s) held: thaw nothing running"),
        "{said:?}"
    );
    let said = fixture.asked(&["continuous", "yield", "/nonexistent"], &environment, &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
}

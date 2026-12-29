// SPDX-License-Identifier: Apache-2.0

//! The selection of tests by the functions they ran (roadmap M0.614), end
//! to end through the driver's own program, `cargo xtask __selection`: a
//! planted crate's tests, built as the coverage stage builds them, each
//! run alone and read back by LLVM's own tools into the per-test function
//! map; then a change of one function's body, handed as a lane hands one,
//! selected by the map and by crate-level `affected` and held against the
//! reds its gate recorded. Beside it, every way a run is not whole is said
//! by its kind, and what the task cannot measure or replay is refused.

mod common;

use std::path::{Path, PathBuf};

use atomos_ci::process::Program;
use atomos_ci::selection::map::Map;
use atomos_testkit::timeout::Timeout;

use common::{directory, git};

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// The planted crate's one file: two functions, a test that runs each, a
/// test that names proptest's runner, a test that fails, and three that do
/// what a run's environment asks of them -- wait past any bound, leave a
/// profile where no test's pattern sends one, as a process that cleared its
/// environment does, or write a file that is no profile among their
/// profiles.
const PLANTED: &str = "\
pub fn first(x: u32) -> u32 {
    x + 1
}

pub fn second(x: u32) -> u32 {
    x * 2
}

#[cfg(test)]
mod tests {
    struct TestRunner;

    #[test]
    fn runs_first() {
        assert_eq!(super::first(1), 2);
    }

    #[test]
    fn runs_second() {
        assert_eq!(super::second(2), 4);
    }

    #[test]
    fn draws() {
        let _runner = TestRunner;
        assert_eq!(super::second(1), 2);
    }

    #[test]
    fn fails() {
        assert_eq!(super::second(1), 3);
    }

    #[test]
    fn waits() {
        if std::env::var_os(\"PLANTED_WAITS\").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[test]
    fn strays() {
        if std::env::var_os(\"PLANTED_STRAYS\").is_some() {
            std::fs::write(\"default_1.profraw\", b\"\").expect(\"written\");
        }
    }

    #[test]
    fn scribbles() {
        if std::env::var_os(\"PLANTED_SCRIBBLES\").is_some() {
            let pattern = std::env::var_os(\"LLVM_PROFILE_FILE\").expect(\"a pattern\");
            let directory = std::path::Path::new(&pattern).parent().expect(\"its directory\");
            std::fs::write(directory.join(\"junk.profraw\"), b\"junk\").expect(\"written\");
        }
    }
}
";

/// The planted crate's file, from the repository's root.
const PATH: &str = "crates/a/src/lib.rs";

/// Lines put before the planted crate's file in a working tree measured
/// unstaged: its functions four lines further down than the index holds
/// them.
const SHIFT: &str = "// The planted crate,\n// its functions\n// four lines\n// further down.\n";

/// The header of a list of the tests bound to the machine, and its one
/// row: the planted crate asks no network of its own.
const MACHINE_BOUND: &str = "# The test's own.\n# kind: data\n\
    # columns:\tcrate\ttarget\ttest\twhy\n\
    a\tlib/a\t*\tthe planted crate asks no network\n";

/// What `program` printed; it must end well.
fn printed(program: &Program) -> String {
    let said = program.output(Timeout::Start.duration()).expect("ran");
    assert!(
        said.exit.success(),
        "{}: {}{}",
        program.said(),
        String::from_utf8_lossy(&said.output),
        String::from_utf8_lossy(&said.errors)
    );
    String::from_utf8_lossy(&said.output).into_owned()
}

/// The change of `root`'s tree committed, as no one, with `message`.
fn committed_as_no_one(root: &Path, message: &str) {
    git(root, &["add", "."]);
    git(
        root,
        &[
            "-c",
            "user.name=the test",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            message,
        ],
    );
}

/// LLVM's tools of the toolchain that builds this workspace, in its
/// `llvm-tools-preview` component (rust-toolchain.toml).
fn tools_directory() -> PathBuf {
    let sysroot = printed(&Program::new("rustc").args(["--print", "sysroot"]));
    let host = printed(&Program::new("rustc").args(["--print", "host-tuple"]));
    Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host.trim())
        .join("bin")
}

/// The planted repository in `directory`, its crate committed as the
/// base: a workspace of the one crate, its lock written as cargo writes
/// it for a crate of no dependency, a file that is no Rust, two files
/// of Rust no crate builds, and profiles ignored, as the workspace's own
/// `.gitignore` ignores them.
fn planted(directory: &Path) -> PathBuf {
    let root = directory.join("repository");
    std::fs::create_dir_all(root.join("crates/a/src")).expect("made");
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"3\"\n",
        ),
        (
            "Cargo.lock",
            "# This file is automatically @generated by Cargo.\n\
             # It is not intended for manual editing.\n\
             version = 4\n\n\
             [[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        ("crates/a/README.md", "The planted crate.\n"),
        (".gitignore", "*.profraw\n"),
        // Rust of no crate, and Rust no reader reads: functions of neither.
        ("crates/loose.rs", "fn loose() {}\n"),
        ("crates/a/src/broken.rs", "fn (\n"),
        (PATH, PLANTED),
    ] {
        std::fs::write(root.join(path), text).expect("written");
    }
    git(&root, &["init", "-q"]);
    committed_as_no_one(&root, "chore: the base");
    root
}

/// The planted crate's tests in `directory`, built in `root` under the name
/// `name` of cargo's form: for coverage, as the coverage stage builds them
/// -- continuous mode, its counters relocated -- where `measured` says so.
fn built(root: &Path, directory: &Path, name: &str, measured: bool) -> PathBuf {
    let program = directory.join(format!("{name}-0123456789abcdef"));
    let mut rustc =
        Program::new("rustc").args(["--edition", "2024", "--test", "--crate-name", "a"]);
    if measured {
        rustc = rustc
            .args(["-C", "instrument-coverage"])
            .args(["-C", "llvm-args=-runtime-counter-relocation"]);
    }
    printed(&rustc.arg("-o").arg(&program).arg(PATH).current_dir(root));
    program
}

/// A program of the planted crate run whole, built in `directory`: one
/// whose listing is not libtest's, as a `harness = false` target's is.
fn whole(directory: &Path) -> PathBuf {
    let source = directory.join("whole.rs");
    std::fs::write(
        &source,
        "fn main() {\n    println!(\"ok: a whole run\");\n}\n",
    )
    .expect("written");
    let program = directory.join("whole-0123456789abcdef");
    printed(
        &Program::new("rustc")
            .args(["--edition", "2024", "-o"])
            .arg(&program)
            .arg(&source),
    );
    program
}

/// A line of a recording, as cargo's runner makes it: `program`, started in
/// the planted crate's directory of `root` with `environment`'s variables
/// beside its crate's name, built of the target `target` where one is said.
fn recording(root: &Path, program: &Path, target: Option<&str>, environment: &str) -> String {
    let target = target.map_or_else(String::new, |target| format!(",\"target\":\"{target}\""));
    format!(
        "{{\"program\":{:?},\"arguments\":[],\"directory\":{:?},\
         \"environment\":{{\"CARGO_PKG_NAME\":\"a\"{environment}}}{target}}}\n",
        program.display().to_string(),
        root.join("crates/a").display().to_string(),
    )
}

/// The driver's `__selection` command with `arguments`, in `root`:
/// whether it ended well, and what it answered and noted.
fn selection(root: &Path, arguments: &[&str]) -> (bool, String) {
    let program = Program::new(PROGRAM)
        .arg("__selection")
        .args(arguments)
        .current_dir(root);
    let said = program.output(Timeout::Start.duration()).expect("ran");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&said.output),
        String::from_utf8_lossy(&said.errors)
    );
    (said.exit.success(), all)
}

/// The files of a measurement in `directory`, by their names there.
struct Measuring<'a> {
    /// The repository measured.
    root: &'a Path,
    /// Where the files are.
    directory: &'a Path,
}

impl Measuring<'_> {
    /// The file `name`'s path, as text.
    fn path(&self, name: &str) -> String {
        self.directory.join(name).display().to_string()
    }

    /// `selection measure` of the recording `recorded` and the programs'
    /// list `programs`, LLVM's tools in `tools`, each test bound to
    /// `bound` seconds, the run in `run` and the map written to `map`.
    fn measured(&self, [recorded, programs, tools, bound, run, map]: [&str; 6]) -> (bool, String) {
        selection(
            self.root,
            &[
                "measure",
                "--recording",
                &self.path(recorded),
                "--targets",
                &self.path(programs),
                "--machine-bound",
                &self.path("machine-bound.tsv"),
                "--run",
                &self.path(run),
                "--tools",
                tools,
                "--jobs",
                "2",
                "--within",
                bound,
                "--map",
                map,
            ],
        )
    }
}

/// A change inside `first`'s body and of the file that is no Rust, handed
/// in `root`, and replayed with the map `measuring` wrote: the selection
/// and crate-level `affected` held against the reds its gate recorded.
fn handed_and_replayed(root: &Path, measuring: &Measuring<'_>) {
    let path = |name: &str| measuring.path(name);
    let root = root.to_owned();
    let base = git(&root, &["rev-parse", "HEAD"]);
    let older = git(&root, &["rev-parse", "HEAD~1"]);
    std::fs::write(
        root.join(PATH),
        format!("{SHIFT}{PLANTED}").replace("x + 1", "x + 1 + 0"),
    )
    .expect("written");
    std::fs::write(
        root.join("crates/a/README.md"),
        "The planted crate, changed.\n",
    )
    .expect("written");
    committed_as_no_one(&root, "fix: first");
    let handed = git(&root, &["rev-parse", "HEAD"]);
    std::fs::write(
        path("blocks.tsv"),
        format!(
            "lane\t{base}\t{handed}\nunknown\t{base}\t{}\nolder\t{older}\t{handed}\n",
            "0".repeat(40)
        ),
    )
    .expect("written");
    std::fs::write(
        path("reach.tsv"),
        format!("{PATH}\ta\t-\ncrates/a/README.md\t-\t-\nCargo.lock\t*\t*\n"),
    )
    .expect("written");
    std::fs::write(path("unreached.tsv"), format!("{PATH}\ta\t-\n")).expect("written");
    // Its gate saw `runs_first` and `runs_second` fail: the first is the
    // change's, the second's run the selection leaves out.
    std::fs::write(
        path("reds.tsv"),
        "lane\ta\ta\ttests::runs_first\nlane\ta\ta\ttests::runs_second\n",
    )
    .expect("written");
    let backtest = |reach: &str, reds: &str| {
        selection(
            &root,
            &[
                "backtest",
                "--map",
                &path("map.json"),
                "--blocks",
                &path("blocks.tsv"),
                "--reach",
                &path(reach),
                "--reds",
                &path(reds),
            ],
        )
    };
    let (ended, said) = backtest("reach.tsv", "reds.tsv");
    assert!(ended, "{said}");
    // Two files, one change in a body; crate-level runs all seven tests, the
    // map the one that ran `first`, the one that draws, and the one whose
    // run was not whole. A block of a commit Git does not hold is said and
    // left out.
    let line = said
        .lines()
        .find(|line| line.starts_with("lane\t2\t"))
        .unwrap_or_else(|| panic!("no line of the block: {said}"));
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(
        fields[..7],
        ["lane", "2", "1", "7", "3", "1", "1"],
        "{said}"
    );
    assert_eq!(fields[9..], ["2", "1"], "{said}");
    assert!(
        said.contains("lane\ta/a/tests::runs_second\tmapped"),
        "{said}"
    );
    assert!(said.contains("unknown: not backtested"), "{said}");
    // A block of another base than the map's tree is said and left out:
    // what its tests ran there, the map does not say.
    assert!(
        said.contains("older: not backtested: the map is of the tree"),
        "{said}"
    );
    // A path the reach table does not hold leaves its block out, said.
    let (ended, said) = backtest("unreached.tsv", "reds.tsv");
    assert!(ended && said.contains("lane: not backtested"), "{said}");
    // A table out of its form is refused, by its name.
    std::fs::write(path("misfit.tsv"), "a\tb\tc\n").expect("written");
    let (ended, said) = backtest("reach.tsv", "misfit.tsv");
    assert!(!ended && said.contains("the reds"), "{said}");
    std::fs::write(path("short.tsv"), "a\tb\n").expect("written");
    let (ended, said) = backtest("short.tsv", "reds.tsv");
    assert!(!ended && said.contains("the reach table"), "{said}");
}

/// Verifies: M0.614. Technique: scenario -- a crate's tests measured
/// alone into the map, then a change inside one function's body handed and
/// selected. Oracle: the planted crate's own calls -- which test calls
/// which function, which draws, which fails -- and the red its gate
/// recorded, which crate-level `affected` runs and the selection must run.
#[test]
fn a_change_inside_a_body_selects_the_tests_that_ran_it_and_no_other() {
    let directory = directory();
    let root = planted(directory.path());
    // The working tree measured as it is, its change not staged: the
    // functions lie four lines further down than the index holds them.
    std::fs::write(root.join(PATH), format!("{SHIFT}{PLANTED}")).expect("written");
    let program = built(&root, directory.path(), "a", true);
    // The same tests built a second time, as another program of the map.
    let again = built(&root, directory.path(), "again", true);
    let whole = whole(directory.path());
    let measuring = Measuring {
        root: &root,
        directory: directory.path(),
    };
    let path = |name: &str| measuring.path(name);
    // The recording -- its listing's profiles kept out of the tree, as the
    // build's pattern keeps them -- with a program whose tests cannot be
    // listed, and the programs' list.
    let listing = format!(",\"LLVM_PROFILE_FILE\":{:?}", path("listing-%p.profraw"));
    let recorded = recording(&root, &program, Some("lib/a"), &listing)
        + &recording(&root, &whole, Some("test/whole"), "");
    std::fs::write(path("recorded.jsonl"), recorded).expect("written");
    std::fs::write(
        path("programs"),
        format!("{}\n{}\n", program.display(), again.display()),
    )
    .expect("written");
    std::fs::write(path("machine-bound.tsv"), MACHINE_BOUND).expect("written");
    // A profile where no test's pattern sent one, as a process that
    // cleared its environment leaves it.
    std::fs::write(root.join("crates/a/default.profraw"), b"").expect("written");
    let tools = tools_directory().display().to_string();
    let map = path("map.json");
    let (ended, said) =
        measuring.measured(["recorded.jsonl", "programs", &tools, "60", "run", &map]);
    assert!(ended, "{said}");
    assert!(said.contains("7 test(s), 6 of them run whole"), "{said}");
    assert!(
        said.contains("1 profile(s) where no test's pattern sent them were there before"),
        "{said}"
    );
    let map = Map::read(&std::fs::read(&map).expect("read")).expect("a map");
    assert_eq!(map.unlisted, ["a/test/whole"]);
    let test = |name: &str| {
        map.tests
            .iter()
            .find(|found| found.identity.ends_with(name))
            .unwrap_or_else(|| panic!("{name} is not mapped: {map:?}"))
    };
    let names = |name: &str| -> Vec<&str> {
        test(name)
            .ran
            .iter()
            .map(|at| map.functions[*at as usize].name.as_str())
            .filter(|function| !function.starts_with("tests::"))
            .collect()
    };
    assert_eq!(names("tests::runs_first"), ["first"]);
    assert_eq!(names("tests::runs_second"), ["second"]);
    assert!(test("tests::draws").property);
    assert!(!test("tests::runs_second").property);
    assert!(!test("tests::fails").whole);
    // The tree measured, committed: the base of the change handed.
    committed_as_no_one(&root, "chore: the measured tree");
    assert_eq!(git(&root, &["rev-parse", "HEAD^{tree}"]), map.tree);
    handed_and_replayed(&root, &measuring);
}

/// Verifies: M0.614. Technique: error guessing -- each way a test's run is
/// cut short, torn, unnamed or of no program of the map. Oracle: the
/// measurement's own notes, by kind.
#[test]
fn every_run_that_is_not_whole_is_said_by_its_kind() {
    let directory = directory();
    let root = planted(directory.path());
    let program = built(&root, directory.path(), "a", true);
    let plain = built(&root, directory.path(), "plain", false);
    let measuring = Measuring {
        root: &root,
        directory: directory.path(),
    };
    let path = |name: &str| measuring.path(name);
    std::fs::write(path("machine-bound.tsv"), MACHINE_BOUND).expect("written");
    std::fs::write(path("programs"), format!("{}\n", program.display())).expect("written");
    let none = path("none");
    std::fs::create_dir_all(&none).expect("made");
    let tools = tools_directory().display().to_string();
    // Its tests asked to wait past their bound and to scribble among their
    // profiles, with no tools to name what they ran: each said by its kind,
    // and the export the tools would make refused.
    let asking = format!(
        ",\"PLANTED_WAITS\":\"1\",\"PLANTED_SCRIBBLES\":\"1\",\"LLVM_PROFILE_FILE\":{:?}",
        path("listing-%p.profraw")
    );
    std::fs::write(
        path("asking.jsonl"),
        recording(&root, &program, Some("lib/a"), &asking),
    )
    .expect("written");
    let (ended, said) = measuring.measured([
        "asking.jsonl",
        "programs",
        &none,
        "5",
        "asking",
        &path("a.json"),
    ]);
    assert!(!ended, "{said}");
    for kind in [
        "tests that failed: 1",
        "tests that did not end by themselves: 1",
        "profiles that could not be read: 1",
        "programs whose names could not be read: 1",
    ] {
        assert!(said.contains(kind), "{kind}: {said}");
    }
    // A program no list names, and one built for no coverage: each test's
    // profiles of no program of the map, or none; and no program's profile
    // kept, the export LLVM refuses.
    let others = recording(&root, &program, Some("lib/a"), "")
        + &recording(&root, &plain, Some("test/plain"), "");
    std::fs::write(path("others.jsonl"), others).expect("written");
    std::fs::write(path("plain"), format!("{}\n", plain.display())).expect("written");
    let (ended, said) = measuring.measured([
        "others.jsonl",
        "plain",
        &tools,
        "60",
        "others",
        &path("b.json"),
    ]);
    assert!(!ended, "{said}");
    for kind in [
        "profiles of no program of the map: 7",
        "tests that left no profile: 7",
        "refused",
    ] {
        assert!(said.contains(kind), "{kind}: {said}");
    }
    // A test whose process leaves a profile where no test's pattern sent
    // it: every test started where it lies may have run what it holds, and
    // none of them is whole.
    let straying = format!(
        ",\"PLANTED_STRAYS\":\"1\",\"LLVM_PROFILE_FILE\":{:?}",
        path("listing-%p.profraw")
    );
    std::fs::write(
        path("strays.jsonl"),
        recording(&root, &program, Some("lib/a"), &straying),
    )
    .expect("written");
    let (ended, said) = measuring.measured([
        "strays.jsonl",
        "programs",
        &tools,
        "60",
        "strays",
        &path("g.json"),
    ]);
    assert!(ended, "{said}");
    assert!(said.contains("7 test(s), 0 of them run whole"), "{said}");
    assert!(
        said.contains("so no test started where they lie runs whole"),
        "{said}"
    );
}

/// Verifies: M0.614. Technique: error guessing -- each input the task
/// cannot measure or replay by. Oracle: the task's refusals, by what they
/// name.
#[test]
fn what_the_task_cannot_measure_or_replay_by_is_refused() {
    let directory = directory();
    let root = planted(directory.path());
    let program = built(&root, directory.path(), "a", true);
    let measuring = Measuring {
        root: &root,
        directory: directory.path(),
    };
    let path = |name: &str| measuring.path(name);
    std::fs::write(path("machine-bound.tsv"), MACHINE_BOUND).expect("written");
    std::fs::write(path("programs"), format!("{}\n", program.display())).expect("written");
    std::fs::create_dir_all(path("none")).expect("made");
    let tools = tools_directory().display().to_string();
    // A program recorded before cargo said its target; a run's directory
    // already there; a map that cannot be written; a count of none; and no
    // part of the task at all.
    std::fs::write(
        path("untargeted.jsonl"),
        recording(&root, &program, None, ""),
    )
    .expect("written");
    let (ended, said) = measuring.measured([
        "untargeted.jsonl",
        "programs",
        &tools,
        "60",
        "u",
        &path("c.json"),
    ]);
    assert!(!ended && said.contains("without the target"), "{said}");
    std::fs::write(
        path("one.jsonl"),
        recording(&root, &program, Some("lib/a"), ""),
    )
    .expect("written");
    let (ended, said) = measuring.measured([
        "one.jsonl",
        "programs",
        &tools,
        "60",
        "none",
        &path("d.json"),
    ]);
    assert!(!ended && said.contains("made, new"), "{said}");
    let unwritable = path("none/missing/map.json");
    let (ended, said) =
        measuring.measured(["one.jsonl", "programs", &tools, "60", "one", &unwritable]);
    assert!(!ended && said.contains("could not be written"), "{said}");
    let (ended, said) = measuring.measured([
        "one.jsonl",
        "programs",
        &tools,
        "0",
        "zero",
        &path("e.json"),
    ]);
    assert!(!ended && said.contains("--within"), "{said}");
    let (ended, said) = measuring.measured([
        "missing.jsonl",
        "programs",
        &tools,
        "60",
        "m",
        &path("f.json"),
    ]);
    assert!(!ended, "{said}");
    let (ended, said) = selection(&root, &["backtest", "--map", &path("missing.json")]);
    assert!(!ended && said.contains("--blocks"), "{said}");
    let (ended, said) = selection(&root, &["nothing"]);
    assert!(!ended && said.contains("nothing"), "{said}");
    let (ended, said) = selection(
        &root,
        &[
            "backtest",
            "--map",
            &path("missing.json"),
            "--blocks",
            &path("blocks.tsv"),
            "--reach",
            &path("reach.tsv"),
            "--reds",
            &path("reds.tsv"),
        ],
    );
    assert!(!ended && said.contains("could not be read"), "{said}");
}

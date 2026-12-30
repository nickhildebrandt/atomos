// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).

//! fish's own checks, which the atomos Shell keeps as its oracle
//! (`crates/atomos-aosh/data/littlecheck/checks/`), each a test
//! of its own, run
//! against the Shell built from this tree as littlecheck, fish's runner,
//! runs them: each `REQUIRES` and `RUN` line by the shell, `/bin/sh`, in a
//! home of the check's own, with the Shell, the check's file and the test
//! helper named by their `%` names, and what each stream said held to its
//! `CHECK` and `CHECKERR` lines in littlecheck's notation (the kit's
//! `littlecheck`). A check
//! the Shell keeps is run in every run: one whose `REQUIRES` does not hold
//! here fails, naming it, never passed over. The one exception is a check
//! `KEPT_OUT` names with its cause, which no run starts and none counts as
//! passed until the block that cause names brings it back.
//!
//! The checks are found in the Shell's tree as the target starts, each a
//! test of its own, which libtest's harness cannot list: so the target is
//! `harness = false`, on the one harness of such targets.
//!
//! The test helper the checks start, `%fish_test_helper`, is fish's own,
//! built by the C compiler as fish's driver builds it: a program that says
//! the descriptors and signals it was given must be started with nothing
//! of its own done before it looks, and a program of Rust's opens
//! `/dev/null` on a closed standard descriptor and ignores `SIGPIPE`
//! before its `main` runs -- what the checks of `fds.fish` and `sigint.fish`
//! ask the helper of.
//!
//! Verifies: REQ-SHELL-446.
//! Technique: scenario -- each check fish wrote of the behaviour the Shell
//! keeps, run whole against the built program.
//! Oracle: reference -- fish's own checks, its expectations of that
//! behaviour, read in littlecheck's notation.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Output};
use std::sync::OnceLock;

use atomos_aosh_testkit::built;
use atomos_aosh_testkit::home::{Home, LOCALE_CATEGORIES, UNSET};
use atomos_aosh_testkit::littlecheck::{Checks, Unmet, checked, decoded, substituted};
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::timeout::Timeout;

/// Where the Shell keeps fish's checks and what they read, as fish's
/// `tests/` lays them, from this crate's directory: in the Shell's `data/`,
/// where what another crate reads of a crate's lies (CONTRIBUTING §5d
/// rule 7).
const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-aosh/data/littlecheck"
);

/// The Shell's package and its program, as cargo names them.
const PACKAGE: &str = "atomos-aosh";

/// The Shell's program.
const PROGRAM: &str = "aosh";

/// The shell a check's command lines are given to, as littlecheck gives
/// them: POSIX's, by its path.
const COMMAND_SHELL: &str = "/bin/sh";

/// The C compiler fish's test helper is built by, as fish's driver builds
/// it: the build machine's, which links every program of the workspace.
const COMPILER: &str = "cc";

/// The terminal multiplexer fish's interactive checks start, by its name.
const TMUX: &str = "tmux";

/// The test helper's name, by which the checks start it.
const HELPER: &str = "fish_test_helper";

/// How much of a stream a failure says, from its end.
const SAID_AT_MOST: usize = 4000;

/// Where the Shell is built for the checks: a target directory of their
/// own, never the one of the workspace that runs them, whose build a stage
/// may have made with flags of its own.
const BUILT: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/aosh-checks-build");

/// What a stage's environment could have the compiler do beyond what the
/// workspace's configuration says -- a measurement's flags, a sanitizer's,
/// a profile's place -- which the Shell's build for the checks never
/// inherits: the checks judge the Shell as it is built, not measured.
const UNINHERITED: [&str; 6] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "RUSTDOCFLAGS",
    "CARGO_ENCODED_RUSTDOCFLAGS",
    "LLVM_PROFILE_FILE",
];

/// The tmux servers a check started in its home, ended through their own
/// sockets as the check ends -- passed, failed or past its deadline, when
/// the Shell that would have ended them at its `fish_exit` was killed with
/// the check's command line and the server, a daemon of its own session,
/// was not: by its socket, never by a name or a pattern.
struct Servers<'home>(&'home Home);

impl Drop for Servers<'_> {
    fn drop(&mut self) {
        for socket in self.0.tmux_sockets() {
            // A server already ended answers that it is gone: nothing is
            // left to end, and the check's verdict stands as it was.
            let _ = atomos_testkit::run::Run::new(TMUX)
                .args([
                    OsStr::new("-S"),
                    socket.as_os_str(),
                    OsStr::new("kill-server"),
                ])
                .timeout(Timeout::Answer)
                .output();
        }
    }
}

/// What every check is run with, made once for the run: the Shell built,
/// the name of its configuration, and the helper built.
struct Prepared {
    /// The built Shell.
    shell: PathBuf,
    /// The name the Shell gives its configuration within
    /// `XDG_CONFIG_HOME`, as it says it.
    configuration: String,
    /// fish's test helper, built.
    helper: PathBuf,
}

/// The run's own directory, where the helper is built: made as the run
/// starts, and removed with what is in it when it ends.
static RUN_DIRECTORY: OnceLock<PathBuf> = OnceLock::new();

fn main() -> ExitCode {
    let directory = tempfile::Builder::new()
        .prefix("aosh-checks-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|why| panic!("the run's directory could not be made: {why}"));
    RUN_DIRECTORY.get_or_init(|| directory.path().to_path_buf());
    let ended = atomos_test_harness::main(Threads::Asked, |_| trials());
    drop(directory);
    ended
}

/// The checks and what they read, by their path without `..` in it: a
/// check names files by their place beside its own, and the Shell says a
/// file in its home by its path from it, which the check's path must begin
/// with.
fn fixtures() -> PathBuf {
    std::fs::canonicalize(FIXTURES).unwrap_or_else(|why| panic!("{FIXTURES}: {why}"))
}

/// The checks the Shell keeps but no run starts, each by its file and its
/// cause: those fish's own CI passes over as well (`REQUIRES: test -z
/// "$CI"`) for a race no wait can end, kept as fish wrote them and never
/// counted as passed -- no test is made of them, so a run says nothing of
/// them -- until the block its cause names brings each back
/// (REQ-SHELL-446, the Shell's `ATTRIBUTION.md`).
const KEPT_OUT: &[(&str, &str)] = &[(
    "tmux-history-pager.fish",
    "the history pager's search answers after the screen shows the state the next key is \
     sent on, so a key can be taken against a search still running and a step is lost; no \
     screen shows it (1 round in 7 of the flakes stage, 2026-12-29); the block \
     pagersearchevent, the search's answer said in the pager's own line, brings it back",
)];

/// The checks in the Shell's tree, by their paths, sorted.
fn check_files() -> Vec<PathBuf> {
    let directory = fixtures().join("checks");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&directory)
        .unwrap_or_else(|why| panic!("{}: {why}", directory.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "fish")
        })
        .collect();
    files.sort();
    files
}

/// A check's name: its file's.
fn check_name(file: &Path) -> String {
    file.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// One test of each check of the Shell's but those kept out, named by its
/// file, and the test that every check kept out is one of the Shell's.
fn trials() -> Vec<Trial> {
    let files = check_files();
    let names: Vec<String> = files.iter().map(|file| check_name(file)).collect();
    let mut trials: Vec<Trial> = files
        .into_iter()
        .filter(|file| {
            let name = check_name(file);
            !KEPT_OUT.iter().any(|(kept_out, _)| *kept_out == name)
        })
        .map(|file| Trial::test(check_name(&file), move || run_check(&file)))
        .collect();
    trials.push(Trial::test(
        "every_check_kept_out_is_a_check_of_the_shell_with_its_cause",
        move || kept_out_named(&names, KEPT_OUT),
    ));
    trials.push(Trial::test(
        "a_check_kept_out_that_is_no_check_of_the_shell_is_refused",
        || refused(&[("gone.fish", "a cause")]),
    ));
    trials.push(Trial::test(
        "a_check_kept_out_with_no_cause_is_refused",
        || refused(&[("kept.fish", " ")]),
    ));
    trials
}

/// Whether the checks kept out given are refused against a tree whose one
/// check is `kept.fish`, the refusal naming the first of them.
fn refused(kept_out: &[(&str, &str)]) -> Result<(), Failed> {
    let names = ["kept.fish".to_owned()];
    match kept_out_named(&names, kept_out) {
        Err(failed)
            if kept_out
                .first()
                .is_some_and(|(name, _)| failed.message().contains(name)) =>
        {
            Ok(())
        }
        Err(failed) => Err(Failed::from(format!(
            "refused without naming the check: {}",
            failed.message()
        ))),
        Ok(()) => Err(Failed::from("kept out, though it should have been refused")),
    }
}

/// Whether each check kept out is one of the Shell's checks and says its
/// cause: a name that is no check's would keep nothing out, and one with
/// no cause would keep it out for none.
fn kept_out_named(names: &[String], kept_out: &[(&str, &str)]) -> Result<(), Failed> {
    let unnamed: Vec<String> = kept_out
        .iter()
        .filter(|(name, cause)| !names.iter().any(|check| check == name) || cause.trim().is_empty())
        .map(|(name, _)| (*name).to_owned())
        .collect();
    if unnamed.is_empty() {
        Ok(())
    } else {
        Err(Failed::from(format!(
            "checks kept out that are no check of the Shell's or say no cause: {}",
            unnamed.join(", ")
        )))
    }
}

/// What the run needs, made by the first check that asks and shared.
fn prepared() -> Result<&'static Prepared, Failed> {
    static PREPARED: OnceLock<Result<Prepared, String>> = OnceLock::new();
    PREPARED
        .get_or_init(prepare)
        .as_ref()
        .map_err(|why| Failed::from(why.clone()))
}

/// The Shell built by cargo from this tree, the name of its
/// configuration asked of it, and the helper built.
fn prepare() -> Result<Prepared, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
    let mut build = atomos_testkit::run::Run::new(cargo)
        .args([
            "build",
            "--locked",
            "--offline",
            "--package",
            PACKAGE,
            "--bin",
            PROGRAM,
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_TARGET_DIR", BUILT)
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .timeout(Timeout::Build);
    for name in UNINHERITED {
        build = build.env_remove(name);
    }
    let made = build
        .output()
        .map_err(|why| format!("the Shell could not be built: {why}"))?;
    if !made.status.success() {
        return Err(format!(
            "the Shell could not be built, {}:\n{}",
            made.status,
            decoded(&made.stderr)
        ));
    }
    let shell = built::executable(&decoded(&made.stdout), PROGRAM)
        .ok_or_else(|| format!("cargo named no program {PROGRAM} it built"))?;
    let directory = RUN_DIRECTORY
        .get()
        .ok_or("the run's directory was not made")?;
    let helper = directory.join(HELPER);
    let source = fixtures().join(format!("{HELPER}.c"));
    let compiled = atomos_testkit::run::Run::new(COMPILER)
        .args([source.as_os_str(), OsStr::new("-o"), helper.as_os_str()])
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .map_err(|why| format!("fish's test helper could not be built: {why}"))?;
    if !compiled.status.success() {
        return Err(format!(
            "fish's test helper could not be built, {}:\n{}",
            compiled.status,
            decoded(&compiled.stdout)
        ));
    }
    let configuration = configuration(&shell, directory)?;
    Ok(Prepared {
        shell,
        configuration,
        helper,
    })
}

/// The name the Shell gives its configuration within `XDG_CONFIG_HOME`,
/// as it says it: its `$__fish_config_dir` with a configuration home of
/// `directory`.
fn configuration(shell: &Path, directory: &Path) -> Result<String, String> {
    let said = atomos_testkit::run::Run::new(shell)
        .args(["--no-config", "--command", "printf %s $__fish_config_dir"])
        .env("XDG_CONFIG_HOME", directory)
        .env("HOME", directory)
        .timeout(Timeout::Start)
        .output()
        .map_err(|why| format!("the Shell asked its configuration: {why}"))?;
    let said = decoded(&said.stdout);
    Path::new(&said)
        .strip_prefix(directory)
        .ok()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "the Shell's configuration, `{said}`, is no directory of {}",
                directory.display()
            )
        })
}

/// The check in `file`, run whole: refused where it is no check, failed
/// where a `REQUIRES` line does not hold here or a stream does not hold of
/// its checks.
fn run_check(file: &Path) -> Result<(), Failed> {
    let prepared = prepared()?;
    let text = std::fs::read_to_string(file).map_err(|why| format!("{}: {why}", file.display()))?;
    let checks = Checks::read(&text)
        .map_err(|refused| format!("{}: {}", file.display(), atomos_error::said(&refused)))?;
    let root = tempfile::Builder::new()
        .prefix("check-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|why| format!("a home: {why}"))?;
    let home = laid(root.path(), &prepared.configuration)?;
    let _servers = Servers(&home);
    let source = file.to_string_lossy();
    let shell = prepared.shell.to_string_lossy();
    let helper = prepared.helper.to_string_lossy();
    let names = [
        ("fish", shell.as_ref()),
        ("fish_indent", "fish_indent"),
        ("fish_test_helper", helper.as_ref()),
        ("s", source.as_ref()),
    ];
    for required in &checks.requires {
        let command = substituted(&required.text, &names);
        let ran = ran(&command, &home, &prepared.helper)?;
        if !ran.status.success() {
            return Err(format!(
                "its line {}, `# REQUIRES: {}`, does not hold here ({}): a check the Shell keeps \
                 runs in every run, so what it requires is installed (ci/tools.tsv); `{command}` \
                 said:\n{}",
                required.line,
                required.text,
                ran.status,
                tail(&ran.stderr)
            )
            .into());
        }
    }
    for run in &checks.runs {
        let command = substituted(&run.text, &names);
        let ran = ran(&command, &home, &prepared.helper)?;
        for (stream, held, said) in [
            ("standard output", &checks.stdout, &ran.stdout),
            ("standard error", &checks.stderr, &ran.stderr),
        ] {
            if let Err(unmet) = checked(held, said) {
                return Err(unheld(&command, &ran, stream, &unmet).into());
            }
        }
    }
    Ok(())
}

/// A check's home beneath `root`, with the checks' functions and the
/// interactive configuration of the Shell's tests in it.
fn laid(root: &Path, configuration: &str) -> Result<Home, Failed> {
    let fixtures = fixtures();
    let mut functions: Vec<PathBuf> = std::fs::read_dir(fixtures.join("test_functions"))
        .map_err(|why| format!("the checks' functions: {why}"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "fish")
        })
        .collect();
    functions.sort();
    Home::lay(
        root,
        configuration,
        &functions,
        Some(&fixtures.join("interactive.config")),
    )
    .map_err(|why| format!("a check's home: {why}").into())
}

/// `command` run by the shell in `home`, with the environment a check
/// runs in.
fn ran(command: &str, home: &Home, helper: &Path) -> Result<Output, Failed> {
    let mut run = atomos_testkit::run::Run::new(COMMAND_SHELL)
        .args(["-c", command])
        .current_dir(home.root())
        .timeout(Timeout::Start);
    for (name, _) in std::env::vars_os() {
        let unset = name
            .to_str()
            .is_some_and(|name| UNSET.contains(&name) || name.starts_with(LOCALE_CATEGORIES));
        if unset {
            run = run.env_remove(name);
        }
    }
    for (name, value) in home.environment(helper) {
        run = run.env(name, value);
    }
    run.output()
        .map_err(|why| format!("`{command}`: {why}").into())
}

/// What a failed stream says: the command, how it ended, which check did
/// not hold, and the end of both streams.
fn unheld(command: &str, ran: &Output, stream: &str, unmet: &Unmet) -> String {
    format!(
        "`{command}` ended {}, and its {stream} does not hold: {unmet}\n\
         --- standard output, its end:\n{}\n--- standard error, its end:\n{}",
        ran.status,
        tail(&ran.stdout),
        tail(&ran.stderr)
    )
}

/// The last [`SAID_AT_MOST`] bytes of `said`, as text.
fn tail(said: &[u8]) -> String {
    decoded(&said[said.len().saturating_sub(SAID_AT_MOST)..])
}

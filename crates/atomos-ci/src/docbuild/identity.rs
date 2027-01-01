// SPDX-License-Identifier: Apache-2.0

//! Decision 0068: every atomos program says the exact version and commit it
//! was built from, and a release is held to one pattern,
//! `ci/release-identity.ere`, which the release step reads too -- one
//! pattern in one place. Every program a release ships that answers
//! `--version` -- the command line and the programs beside it, the release
//! set ([`crate::release::set`]) -- is built and asked, and what each says
//! is held to the revision the run stated (the driver, by
//! `ci/revision.py`), and that revision held to Git: `ci/revision.py`,
//! asked again now, states the same -- the tree did not change under the
//! run -- its commit is `git rev-parse HEAD`, its day the commit's at UTC,
//! and it is `-dirty` exactly where `git status` sees anything, Git reading
//! the repository's own configuration alone. Then the pattern itself: the
//! line a clean build of each says matches it, and neither a dirty build's
//! nor an unknown one's does. And what the build script of
//! `atomos-version` tells Cargo it depends on: the revision's two variables
//! and the compiler's, and no file of the working tree, so that an edit to
//! one builds no program anew -- read from the output Cargo keeps of its
//! last run.
//!
//! Ported from the script's `check_version_identity`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::{ANSWERED_WITHIN, BUILT_WITHIN, Said, Setting};

/// The release's pattern of a program's version line, from the root.
const PATTERN: &str = "ci/release-identity.ere";

/// What the build script of `atomos-version` tells Cargo it depends on, its
/// lines sorted and joined: the statement's three variables -- the
/// revision's two and the compiler's (Q-328) -- and no file.
const WATCHED: &str = "cargo:rerun-if-env-changed=ATOMOS_COMMIT \
                       cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE \
                       cargo:rerun-if-env-changed=ATOMOS_TOOLCHAIN";

/// The programs `shipped` -- each a package and a program -- a release
/// ships and are asked, in their order, each package once: all but those
/// `unasked` names, the programs [`crate::release::repeated::UNASKED`]
/// leaves unasked, each with why -- the one list both askers read; or the
/// first of `unasked` no release ships, with why it is unasked.
fn asked<'u>(
    shipped: &[(String, String)],
    unasked: &'u [(String, String)],
) -> Result<Vec<(String, String)>, &'u (String, String)> {
    if let Some(unshipped) = unasked
        .iter()
        .find(|(program, _)| !shipped.iter().any(|(_, shipped)| shipped == program))
    {
        return Err(unshipped);
    }
    Ok(shipped
        .iter()
        .filter(|(_, program)| !unasked.iter().any(|(unasked, _)| unasked == program))
        .cloned()
        .collect())
}

/// The revision as Git says it: the commit, `-dirty` where the tree is not
/// it, and the commit's day at UTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// The commit, `-dirty` after it where the tree is not it.
    pub commit: String,
    /// The commit's day at UTC.
    pub day: String,
}

/// The executables a cargo build said it built, in its JSON messages
/// `messages`, by name; and the file of the output Cargo kept of the last
/// run of `atomos-version`'s build script, beside its out directory, as
/// cargo 1.100 lays a unit out (`run/stdout`), where it named one.
#[must_use]
pub fn built(messages: &str) -> (BTreeMap<String, PathBuf>, Option<PathBuf>) {
    let mut executables = BTreeMap::new();
    let mut output = None;
    for line in messages.lines().filter(|line| line.starts_with('{')) {
        let Ok(message) = atomos_json::from_str::<atomos_json::Value>(line) else {
            continue;
        };
        let text = |key: &str| message.get(key).and_then(atomos_json::Value::as_str);
        match text("reason") {
            Some("compiler-artifact") => {
                let name = message
                    .get("target")
                    .and_then(|target| target.get("name"))
                    .and_then(atomos_json::Value::as_str);
                if let (Some(name), Some(executable)) = (name, text("executable")) {
                    executables.insert(name.to_owned(), PathBuf::from(executable));
                }
            }
            Some("build-script-executed")
                if text("package_id").is_some_and(|id| id.contains("/crates/atomos-version#")) =>
            {
                output = text("out_dir")
                    .and_then(|directory| Path::new(directory).parent())
                    .map(|unit| unit.join("run/stdout"));
            }
            _ => {}
        }
    }
    (executables, output)
}

/// What the build script's kept output `text` tells Cargo it depends on:
/// its `cargo:rerun-if` and `cargo::rerun-if` lines, sorted, joined by a
/// space.
#[must_use]
pub fn watched(text: &str) -> String {
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("cargo:rerun-if") || line.starts_with("cargo::rerun-if"))
        .collect();
    lines.sort_unstable();
    lines.join(" ")
}

/// The job.
pub fn run(setting: &Setting, said: &mut Said) {
    let Some(programs) = shipped(setting, said) else {
        return;
    };
    let (Some(commit), Some(date)) = (
        setting.variable("ATOMOS_COMMIT"),
        setting.variable("ATOMOS_COMMIT_DATE"),
    ) else {
        said.fail(
            "version identity: the run stated no revision (the driver states it by \
             ci/revision.py, decision 0068)",
        );
        return;
    };
    identified(setting, said, &programs, (commit, date), restated);
}

/// The job's builds alone, as a run that builds alone asks them: every
/// program a release ships that says its version built as the job builds
/// it, with the revision the run states, and none asked.
pub fn built_alone(setting: &Setting, said: &mut Said) {
    let Some(programs) = shipped(setting, said) else {
        return;
    };
    if built_programs(setting, said, &programs).is_none() {
        return;
    }
    // Each built again as the job's `cargo run` builds it, its package
    // alone, whose features may be fewer than the packages' together.
    let mut built = 0;
    for (package, program) in &programs {
        let cargo = setting.cargo(["build", "--quiet", "--package", package, "--bin", program]);
        if let Some(done) = said.ran(&format!("{program}: its run's build"), &cargo, BUILT_WITHIN) {
            if done.exit.success() {
                built += 1;
            } else {
                said.shown(&done);
                said.fail(&format!(
                    "version identity: {program} did not build as its run builds it"
                ));
            }
        }
    }
    if built == programs.len() {
        said.note(&format!(
            "version identity: {built} program(s) built, none asked its version"
        ));
    }
}

/// Whether `ci/revision.py`, asked again in the repository at `root`,
/// states what the run's environment says was stated: it refuses where the
/// tree no longer is what was stated.
fn restated(root: &Path) -> bool {
    crate::task::revision(root).is_ok()
}

/// `programs`, each a package and a program, built and asked their version,
/// held to `commit` of `date`, the revision the run stated, once Git and
/// `restated` -- whether `ci/revision.py`, asked again, still states it --
/// hold that revision; then the release's pattern held to each line, and
/// the build script's watches to the revision's variables.
fn identified(
    setting: &Setting,
    said: &mut Said,
    programs: &[(String, String)],
    (commit, date): (&str, &str),
    restated: fn(&Path) -> bool,
) {
    let Some(messages) = built_programs(setting, said, programs) else {
        return;
    };
    let Some((git, version)) = held_to_git(setting, said, (commit, date), restated) else {
        return;
    };
    let clean = git.commit.trim_end_matches("-dirty");
    let (executables, output) = built(&messages);
    let mut wrong = false;
    for (package, program) in programs {
        let expected = format!("{program} {version} ({commit} {date})");
        // Run as Cargo runs what it built: with the libraries a build
        // script links from within the target directory -- atomos-pools',
        // OpenZFS's of the project's sysroot -- where the loader finds them.
        // A cargo's bound, not an answer's: it waits on the target
        // directory's lock while the stage's other cargos hold it.
        let line = executables
            .get(program)
            .and_then(|_| {
                said.ran(
                    &format!("{program} --version"),
                    &setting.cargo([
                        "run",
                        "--quiet",
                        "--package",
                        package,
                        "--bin",
                        program,
                        "--",
                        "--version",
                    ]),
                    BUILT_WITHIN,
                )
            })
            .map_or_else(String::new, |answer| {
                String::from_utf8_lossy(&answer.output)
                    .trim_end_matches('\n')
                    .to_owned()
            });
        if line != expected {
            said.fail(&format!(
                "{program} --version says another revision than the run stated (decision 0068)"
            ));
            said.note(&format!("  said:     {line}"));
            said.note(&format!("  expected: {expected}"));
            said.action(&format!(
                "the build script of atomos-version says ATOMOS_COMMIT and ATOMOS_COMMIT_DATE as \
                 stated; find what built {program} without them"
            ));
            wrong = true;
            continue;
        }
        wrong |= !pattern_holds(
            setting,
            said,
            &format!("{program} {version}"),
            (clean, date),
        );
    }
    if !wrong {
        said.note(&format!(
            "{} programs name {commit} of {date}, as Git does, and the release pattern takes only \
             a clean build's",
            programs.len()
        ));
    }
    script_watches(output.as_deref(), said);
}

/// The programs a release ships that are asked, each with its package, as
/// the release set says them: none, said as a failure, where the set cannot
/// be read or an unasked program is shipped by no release.
fn shipped(setting: &Setting, said: &mut Said) -> Option<Vec<(String, String)>> {
    let set = match crate::release::set::files(&setting.root)
        .and_then(|tree| crate::release::set::of(&tree))
    {
        Ok(set) => set,
        Err(error) => {
            said.fail(&format!(
                "version identity: the programs a release ships could not be read from the \
                 release set: {}",
                atomos_error::said(&error)
            ));
            return None;
        }
    };
    let shipped: Vec<(String, String)> = set
        .iter()
        .filter(|program| program.kind.packaged())
        .map(|program| (program.package.clone(), program.program.clone()))
        .collect();
    let list = crate::release::repeated::UNASKED;
    let unasked = match std::fs::read_to_string(setting.root.join(list))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|text| {
            crate::release::repeated::unasked(&text).map_err(|error| atomos_error::said(&error))
        }) {
        Ok(unasked) => unasked,
        Err(why) => {
            said.fail(&format!(
                "version identity: the programs left unasked could not be read from {list}: {why}"
            ));
            return None;
        }
    };
    chosen(said, &shipped, &unasked)
}

/// The programs of `shipped` that are asked ([`asked`]) by the list
/// `unasked`: none, said as a failure, where an unasked program is shipped
/// by no release.
fn chosen(
    said: &mut Said,
    shipped: &[(String, String)],
    unasked: &[(String, String)],
) -> Option<Vec<(String, String)>> {
    match asked(shipped, unasked) {
        Ok(programs) => Some(programs),
        Err((program, why)) => {
            said.fail(&format!(
                "version identity: {program} is left unasked ({why}), and no release ships it"
            ));
            said.action(&format!(
                "take it out of {}",
                crate::release::repeated::UNASKED
            ));
            None
        }
    }
}

/// The packages of `programs` built, each once, cargo's JSON messages
/// kept: what cargo said on its output, or none, said as a failure with the
/// last twenty lines of what it said that are no message, where the build
/// failed.
fn built_programs(
    setting: &Setting,
    said: &mut Said,
    programs: &[(String, String)],
) -> Option<String> {
    let mut packages: Vec<&str> = Vec::new();
    for (package, _) in programs {
        if !packages.contains(&package.as_str()) {
            packages.push(package);
        }
    }
    let cargo = setting
        .cargo(["build", "--quiet", "--message-format=json"])
        .args(packages.iter().flat_map(|package| ["-p", package]));
    let done = said.ran("version identity: the build", &cargo, BUILT_WITHIN)?;
    let messages = String::from_utf8_lossy(&done.output).into_owned();
    if done.exit.success() {
        return Some(messages);
    }
    said.fail("version identity: the programs that say their version did not build");
    let errors = String::from_utf8_lossy(&done.errors);
    let lines: Vec<&str> = messages
        .lines()
        .chain(errors.lines())
        .filter(|line| !line.starts_with('{'))
        .collect();
    for line in &lines[lines.len().saturating_sub(20)..] {
        said.note(line);
    }
    None
}

/// The revision the run stated, `commit` of `date`, held to Git:
/// `ci/revision.py`, asked again, states it still (`restated`), and Git
/// says the same. What Git says and the workspace's version, or none, said
/// as a failure.
fn held_to_git(
    setting: &Setting,
    said: &mut Said,
    (commit, date): (&str, &str),
    restated: fn(&Path) -> bool,
) -> Option<(Stated, String)> {
    if !restated(&setting.root) {
        said.fail(&format!(
            "version identity: ci/revision.py, asked again, does not state {commit} of {date}"
        ));
        said.action("the tree changed under the run: run it again on a tree nobody writes to");
        return None;
    }
    let git = stated(setting, said)?;
    let version = version(&setting.root, said)?;
    if (commit, date) != (git.commit.as_str(), git.day.as_str()) {
        said.fail("ci/revision.py states what Git does not (decision 0068)");
        said.note(&format!("  stated: {commit} {date}"));
        said.note(&format!(
            "  Git:    {} {} (git rev-parse HEAD, git status --porcelain, the commit's day at UTC)",
            git.commit, git.day
        ));
        said.action(
            "find where ci/revision.py and Git part; its breakers (ci/revision.py check) show each \
             case it is held to",
        );
        return None;
    }
    Some((git, version))
}

/// Whether the release's pattern takes the line a clean build of the
/// program `named` -- its name and version -- says of `clean` of `date`,
/// and neither a dirty build's nor an unknown one's; each that does not
/// hold said as a failure.
fn pattern_holds(
    setting: &Setting,
    said: &mut Said,
    named: &str,
    (clean, date): (&str, &str),
) -> bool {
    let mut holds = true;
    match matched(setting, said, &format!("{named} ({clean} {date})")) {
        Some(true) => {}
        Some(false) => {
            said.fail(&format!(
                "{PATTERN} refuses the line a clean build of {named} says (decision 0068)"
            ));
            holds = false;
        }
        None => holds = false,
    }
    for line in [
        format!("{named} ({clean}-dirty {date})"),
        format!("{named} (unknown)"),
    ] {
        match matched(setting, said, &line) {
            Some(false) => {}
            Some(true) => {
                said.fail(&format!(
                    "{PATTERN} takes a line no release may say (decision 0068)"
                ));
                said.note(&format!("  {line}"));
                holds = false;
            }
            None => holds = false,
        }
    }
    holds
}

/// What the build script of `atomos-version` tells Cargo it depends on,
/// from its kept `output`, held to [`WATCHED`].
fn script_watches(output: Option<&Path>, said: &mut Said) {
    let Some(text) = output.and_then(|output| std::fs::read_to_string(output).ok()) else {
        said.fail("version identity: Cargo named no output of atomos-version's build script");
        return;
    };
    let watched = watched(&text);
    if watched == WATCHED {
        said.note(
            "the build script of atomos-version depends on ATOMOS_COMMIT, ATOMOS_COMMIT_DATE and \
             ATOMOS_TOOLCHAIN alone",
        );
    } else {
        said.fail(
            "the build script of atomos-version depends on more than the revision and the \
             compiler stated (decision 0068)",
        );
        said.note(&format!("  {watched}"));
        said.action(
            "it reads ATOMOS_COMMIT, ATOMOS_COMMIT_DATE and ATOMOS_TOOLCHAIN, and watches no file: \
             an edit to one would build every program anew",
        );
    }
}

/// Whether the release's pattern takes `line` whole, as `grep -E -x -f`
/// reads it: none, said as a failure, where grep could not read it.
fn matched(setting: &Setting, said: &mut Said, line: &str) -> Option<bool> {
    let grep = setting
        .program("grep")
        .args(["-E", "-x", "-q", "-f"])
        .arg(setting.root.join(PATTERN))
        .input(format!("{line}\n"));
    let answer = said.ran(
        &format!("{PATTERN} asked of a line"),
        &grep,
        ANSWERED_WITHIN,
    )?;
    match answer.exit.status() {
        0 => Some(true),
        1 => Some(false),
        status => {
            said.fail(&format!(
                "{PATTERN} could not be read by grep (status {status}): {}",
                String::from_utf8_lossy(&answer.errors).trim()
            ));
            None
        }
    }
}

/// What Git says one thing as, `arguments` asked in the root with the
/// repository's own configuration alone: none, said as a failure, where it
/// could not.
fn git(setting: &Setting, said: &mut Said, arguments: &[&str]) -> Option<String> {
    let asked = setting
        .program("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(arguments);
    let answer = said.ran(
        &format!("version identity: {}", asked.said()),
        &asked,
        ANSWERED_WITHIN,
    )?;
    if answer.exit.success() {
        return Some(
            String::from_utf8_lossy(&answer.output)
                .trim_end()
                .to_owned(),
        );
    }
    said.fail(&format!(
        "version identity: {} failed: {}",
        asked.said(),
        String::from_utf8_lossy(&answer.errors).trim()
    ));
    None
}

/// The revision as Git says it: none, said as a failure, where Git could
/// not say it. Without writing the index: what is read here is only read.
fn stated(setting: &Setting, said: &mut Said) -> Option<Stated> {
    let commit = git(setting, said, &["rev-parse", "--verify", "--quiet", "HEAD"])?;
    let day = git(
        setting,
        said,
        &[
            "log",
            "-1",
            "--no-show-signature",
            "--format=%cd",
            "--date=format-local:%Y-%m-%d",
            "HEAD",
        ],
    )?;
    let status = git(
        setting,
        said,
        &[
            "-c",
            "core.excludesFile=/dev/null",
            "--no-optional-locks",
            "status",
            "--porcelain",
        ],
    )?;
    let dirty = if status.is_empty() { "" } else { "-dirty" };
    Some(Stated {
        commit: format!("{commit}{dirty}"),
        day,
    })
}

/// The workspace's version, as its manifest at `root` says it: none, said
/// as a failure, where it says none.
fn version(root: &Path, said: &mut Said) -> Option<String> {
    let read = std::fs::read_to_string(root.join("Cargo.toml"))
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok());
    let version = read.as_ref().and_then(|manifest| {
        manifest
            .get("workspace")?
            .get("package")?
            .get("version")?
            .as_str()
            .map(str::to_owned)
    });
    if version.is_none() {
        said.fail("version identity: Cargo.toml names no workspace.package.version");
    }
    version
}

#[cfg(test)]
mod tests {
    mod reading {
        use std::path::PathBuf;

        use super::super::{WATCHED, asked, built, watched};

        /// Verifies: REQ-CI-6161. Technique: partition of the release
        /// set's programs -- the unasked one shipped, and not. Oracle: the
        /// script's `check_version_identity`: every program shipped is
        /// asked but PID 1, each package built once; an unasked program no
        /// release ships fails, naming why it is unasked.
        #[test]
        fn every_program_shipped_is_asked_but_pid_1() {
            let row = |package: &str, program: &str| (package.to_owned(), program.to_owned());
            let shipped = [
                row("atomos-cli", "atomos"),
                row("atomos-init", "atomos-init"),
                row("atomos-time", "atomos-time"),
            ];
            let unasked = [row(
                "atomos-init",
                "PID 1, whose arguments are the kernel's",
            )];
            assert_eq!(
                asked(&shipped, &unasked),
                Ok(vec![
                    row("atomos-cli", "atomos"),
                    row("atomos-time", "atomos-time")
                ])
            );
            assert_eq!(
                asked(&[row("atomos-cli", "atomos")], &unasked),
                Err(&unasked[0])
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of cargo's messages
        /// and of a build script's kept output. Oracle: the script's
        /// Python over cargo's JSON (`build-script-executed` of
        /// `atomos-version`, `run/stdout` beside its out directory) and its
        /// `grep -E '^cargo::?rerun-if' | sort | paste -sd' '`.
        #[test]
        fn the_build_says_its_programs_and_the_script_s_kept_output() {
            let messages = "\
   Compiling atomos-cli
{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"atomos\"},\"executable\":\"/t/debug/atomos\"}
{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"atomos_version\"},\"executable\":null}
{\"reason\":\"build-script-executed\",\"package_id\":\"path+file:///r/crates/atomos-version#0.1.0\",\"out_dir\":\"/t/debug/build/atomos-version-1/out\"}
{\"reason\":\"build-script-executed\",\"package_id\":\"path+file:///r/crates/atomos-other#0.1.0\",\"out_dir\":\"/t/x/out\"}
{ not json
";
            let (executables, output) = built(messages);
            assert_eq!(
                executables.into_iter().collect::<Vec<_>>(),
                [("atomos".to_owned(), PathBuf::from("/t/debug/atomos"))]
            );
            assert_eq!(
                output,
                Some(PathBuf::from("/t/debug/build/atomos-version-1/run/stdout"))
            );
            assert_eq!(built("").1, None);
            assert_eq!(
                watched(
                    "cargo:rerun-if-env-changed=ATOMOS_TOOLCHAIN\ncargo:rustc-env=X=1\n\
                     cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE\n\
                     cargo:rerun-if-env-changed=ATOMOS_COMMIT\n"
                ),
                WATCHED
            );
            assert_eq!(
                watched("cargo::rerun-if-changed=src/lib.rs\n"),
                "cargo::rerun-if-changed=src/lib.rs"
            );
        }
    }

    mod verdicts {
        use super::super::super::Said;
        use super::super::super::tests::{ended, setting};
        use super::super::{matched, pattern_holds, script_watches};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of what the build
        /// script watches and of the release's pattern. Oracle: the
        /// script's `check_version_identity`: the three variables alone a
        /// note, a file watched a failure, no kept output a failure; a line
        /// the pattern takes is taken, one it refuses refused, and a
        /// pattern grep cannot read a failure, never a refusal.
        #[test]
        fn the_script_watches_and_the_pattern_are_held() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let kept = root.join("stdout");
            std::fs::write(
                &kept,
                "cargo:rerun-if-env-changed=ATOMOS_COMMIT\ncargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE\n\
                 cargo:rerun-if-env-changed=ATOMOS_TOOLCHAIN\n",
            )
            .expect("written");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            script_watches(Some(&kept), &mut said);
            assert_eq!(ended(said, root, &log).0, Outcome::Passed);
            std::fs::write(&kept, "cargo:rerun-if-changed=src/lib.rs\n").expect("written");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            script_watches(Some(&kept), &mut said);
            let (outcome, text) = ended(said, root, &log);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the build script of atomos-version depends on more"))
            );
            assert!(
                text.contains("  cargo:rerun-if-changed=src/lib.rs"),
                "{text}"
            );
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            script_watches(None, &mut said);
            assert!(matches!(ended(said, root, &log).0, Outcome::Failed(_)));
            // The pattern, as the repository's.
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::write(
                root.join("ci/release-identity.ere"),
                include_str!("../../../../ci/release-identity.ere"),
            )
            .expect("written");
            let setting = setting(root, &root.join("cargo"), &[]);
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            let commit = "0123456789abcdef0123456789abcdef01234567";
            assert_eq!(
                matched(
                    &setting,
                    &mut said,
                    &format!("atomos 0.1.0 ({commit} 2026-12-29)")
                ),
                Some(true)
            );
            assert_eq!(
                matched(
                    &setting,
                    &mut said,
                    &format!("atomos 0.1.0 ({commit}-dirty 2026-12-29)")
                ),
                Some(false)
            );
            assert_eq!(
                matched(&setting, &mut said, "atomos 0.1.0 (unknown)"),
                Some(false)
            );
            assert!(pattern_holds(
                &setting,
                &mut said,
                "atomos 0.1.0",
                (commit, "2026-12-29")
            ));
            // A pattern that takes everything takes a dirty build's line.
            std::fs::write(root.join("ci/release-identity.ere"), ".*\n").expect("written");
            assert!(!pattern_holds(
                &setting,
                &mut said,
                "atomos 0.1.0",
                (commit, "2026-12-29")
            ));
            std::fs::remove_file(root.join("ci/release-identity.ere")).expect("removed");
            assert_eq!(matched(&setting, &mut said, "atomos 0.1.0 (unknown)"), None);
            assert!(matches!(ended(said, root, &log).0, Outcome::Failed(_)));
        }
    }

    mod revision {
        use std::path::Path;

        use super::super::super::Said;
        use super::super::super::tests::{ended, program, setting};
        use super::super::{WATCHED, chosen, identified, restated};
        use crate::process::Program;
        use crate::run::Outcome;

        /// Git asked in `root`: what it said.
        fn git(root: &Path, arguments: &[&str]) -> String {
            let said = Program::new("git")
                .args(arguments)
                .current_dir(root)
                .output(atomos_testkit::timeout::Timeout::Answer.duration())
                .expect("git ran");
            assert!(said.exit.success(), "git {arguments:?}: {said:?}");
            String::from_utf8_lossy(&said.output).trim().to_owned()
        }

        /// Everything in `root` committed: the commit, and its day as the
        /// job reads it.
        fn committed(root: &Path) -> (String, String) {
            git(root, &["add", "-A"]);
            git(
                root,
                &[
                    "-c",
                    "user.name=atomos",
                    "-c",
                    "user.email=",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    "a fixture",
                ],
            );
            let day = git(
                root,
                &[
                    "log",
                    "-1",
                    "--no-show-signature",
                    "--format=%cd",
                    "--date=format-local:%Y-%m-%d",
                    "HEAD",
                ],
            );
            (git(root, &["rev-parse", "HEAD"]), day)
        }

        /// A repository of the test's own, of one commit, and what the
        /// job asks beside it: its cargo, which says it built the program
        /// `atomos-time` and `atomos-version`'s build script, whose kept
        /// output watches the revision alone; the program; and the log.
        struct Fixture {
            /// The directory all of it is in.
            _directory: tempfile::TempDir,
            /// The directory beside the repository.
            outside: std::path::PathBuf,
            /// The repository.
            root: std::path::PathBuf,
            /// Its cargo.
            cargo: std::path::PathBuf,
            /// The program built.
            executable: std::path::PathBuf,
            /// The log the job writes.
            log: std::path::PathBuf,
        }

        impl Fixture {
            fn new() -> Self {
                let directory = tempfile::tempdir().expect("a directory of the test's own");
                let outside = directory.path().to_owned();
                let root = outside.join("repository");
                std::fs::create_dir_all(root.join("ci")).expect("made");
                let manifest = "[workspace]\n\n[workspace.package]\nversion = \"0.1.0\"\n";
                std::fs::write(root.join("Cargo.toml"), manifest).expect("written");
                std::fs::write(
                    root.join("ci/release-identity.ere"),
                    include_str!("../../../../ci/release-identity.ere"),
                )
                .expect("written");
                atomos_testkit::repository::made(&root, &[]);
                let unit = outside.join("unit");
                std::fs::create_dir_all(unit.join("run")).expect("made");
                std::fs::write(
                    unit.join("run/stdout"),
                    "cargo:rerun-if-env-changed=ATOMOS_COMMIT\n\
                     cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE\n\
                     cargo:rerun-if-env-changed=ATOMOS_TOOLCHAIN\n",
                )
                .expect("written");
                let executable = outside.join("atomos-time");
                let cargo = outside.join("cargo");
                // Its build says the messages; its run, as cargo runs
                // what it built, starts the program.
                atomos_testkit::executable::write(
                    &cargo,
                    format!(
                        "#!/bin/sh\nif [ \"$1\" = run ]; then exec '{}' --version; fi\n\
                         cat <<'END'\n{{\"reason\":\"compiler-artifact\",\"target\":{{\"name\":\
                         \"atomos-time\"}},\"executable\":\"{}\"}}\n{{\"reason\":\
                         \"build-script-executed\",\"package_id\":\
                         \"path+file:///r/crates/atomos-version#0.1.0\",\
                         \"out_dir\":\"{}\"}}\nEND\n",
                        executable.display(),
                        executable.display(),
                        unit.join("out").display()
                    ),
                    0o755,
                );
                Self {
                    _directory: directory,
                    log: outside.join("log"),
                    outside,
                    root,
                    cargo,
                    executable,
                }
            }

            /// The program made to say `line`.
            fn says(&self, line: &str) {
                program(&self.executable, &format!("{line}\n"), "", 0);
            }

            /// Everything committed, and the program made to say the
            /// revision Git says: the commit, and its day.
            fn committed(&self) -> (String, String) {
                let (commit, date) = committed(&self.root);
                self.says(&format!("atomos-time 0.1.0 ({commit} {date})"));
                (commit, date)
            }

            /// The job's part from the build on, over `programs` in the
            /// repository at `root` with cargo `cargo`, `ci/revision.py`
            /// asked again answering `again`, the run having stated
            /// `commit` of `date`: how it came out, and its log.
            fn identify(
                &self,
                (root, cargo): (&Path, &Path),
                programs: &[(String, String)],
                again: fn(&Path) -> bool,
                (commit, date): (&str, &str),
            ) -> (Outcome, String) {
                let mut said = Said::new(std::fs::File::create(&self.log).expect("made"));
                identified(
                    &setting(root, cargo, &[]),
                    &mut said,
                    programs,
                    (commit, date),
                    again,
                );
                ended(said, root, &self.log)
            }

            /// [`Fixture::identify`] of its own repository, cargo and
            /// program.
            fn identified(
                &self,
                again: fn(&Path) -> bool,
                stated: (&str, &str),
            ) -> (Outcome, String) {
                let programs = [("atomos-time".to_owned(), "atomos-time".to_owned())];
                self.identify((&self.root, &self.cargo), &programs, again, stated)
            }
        }

        /// `ci/revision.py`, asked again, stating what the run stated.
        fn held(_: &Path) -> bool {
            true
        }

        /// Verifies: REQ-CI-6161. Technique: partition of the revision's
        /// paths over a repository of the test's own -- every program
        /// saying the revision Git says, of a clean tree and of a dirty
        /// one; `ci/revision.py` asked again stating another; the run
        /// having stated another than Git; a program saying another.
        /// Oracle: the script's `check_version_identity`: a pass says the
        /// count of programs and the build script's watches; each other
        /// path a failure in its words, said before anything after it is
        /// asked.
        #[test]
        fn each_program_says_the_revision_git_says() {
            let fixture = Fixture::new();
            let (commit, date) = fixture.committed();
            let (outcome, text) = fixture.identified(held, (&commit, &date));
            assert_eq!(outcome, Outcome::Passed, "{text}");
            assert!(
                text.contains(&format!(
                    "        1 programs name {commit} of {date}, as Git does, and the release \
                     pattern takes only a clean build's\n"
                )) && text.contains("ATOMOS_TOOLCHAIN alone"),
                "{text}"
            );
            assert_eq!(WATCHED.split(' ').count(), 3);
            // The tree changed under the run.
            let (outcome, _) = fixture.identified(|_| false, (&commit, &date));
            assert_eq!(
                outcome,
                Outcome::Failed(format!(
                    "version identity: ci/revision.py, asked again, does not state {commit} of {date}"
                ))
            );
            // A run that stated another day than Git says.
            let (outcome, text) = fixture.identified(held, (&commit, "1999-01-01"));
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "ci/revision.py states what Git does not (decision 0068)".to_owned()
                )
            );
            assert!(
                text.contains(&format!("  Git:    {commit} {date}")),
                "{text}"
            );
            // A program that says another.
            fixture.says("atomos-time 0.1.0 (unknown)");
            let (outcome, text) = fixture.identified(held, (&commit, &date));
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "atomos-time --version says another revision than the run stated (decision \
                     0068)"
                        .to_owned()
                )
            );
            assert!(
                text.contains("  said:     atomos-time 0.1.0 (unknown)"),
                "{text}"
            );
            // A dirty tree's revision, said by its program, and taken.
            std::fs::write(fixture.root.join("untracked"), "").expect("written");
            fixture.says(&format!("atomos-time 0.1.0 ({commit}-dirty {date})"));
            let dirty = format!("{commit}-dirty");
            let (outcome, text) = fixture.identified(held, (&dirty, &date));
            assert_eq!(outcome, Outcome::Passed, "{text}");
        }

        /// Verifies: REQ-CI-6161. Technique: partition of what the
        /// revision is held to beside Git -- a pattern refusing a clean
        /// build's line, and none to read; no workspace version; a
        /// repository of no commit; a build that fails, and no cargo, of
        /// two programs of one package. Oracle: the script's
        /// `check_version_identity`: each a failure in its words; a pattern
        /// grep cannot read fails each line asked of it; the build's
        /// failure says the last of what it said that is no message, each
        /// package built once.
        #[test]
        fn what_the_revision_is_held_to_fails_where_it_does_not_hold() {
            let fixture = Fixture::new();
            let pattern = fixture.root.join("ci/release-identity.ere");
            std::fs::write(&pattern, "nothing\n").expect("written");
            let (commit, date) = fixture.committed();
            assert_eq!(
                fixture.identified(held, (&commit, &date)).0,
                Outcome::Failed(
                    "ci/release-identity.ere refuses the line a clean build of atomos-time 0.1.0 \
                     says (decision 0068)"
                        .to_owned()
                )
            );
            std::fs::remove_file(&pattern).expect("removed");
            let (commit, date) = fixture.committed();
            assert_eq!(
                fixture.identified(held, (&commit, &date)).0,
                Outcome::Failed("3 finding(s)".to_owned())
            );
            std::fs::write(fixture.root.join("Cargo.toml"), "[workspace]\n").expect("written");
            let (commit, date) = fixture.committed();
            assert_eq!(
                fixture.identified(held, (&commit, &date)).0,
                Outcome::Failed(
                    "version identity: Cargo.toml names no workspace.package.version".to_owned()
                )
            );
            // A build of two programs of one package that fails.
            program(
                &fixture.cargo,
                "{\"reason\":\"x\"}\nwarning: one\n",
                "error: two\n",
                101,
            );
            let twins = [
                ("atomos-time".to_owned(), "atomos-time".to_owned()),
                ("atomos-time".to_owned(), "atomos-timed".to_owned()),
            ];
            let (outcome, text) = fixture.identify(
                (&fixture.root, &fixture.cargo),
                &twins,
                held,
                (&commit, &date),
            );
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "version identity: the programs that say their version did not build"
                        .to_owned()
                )
            );
            assert!(
                text.ends_with("        warning: one\n        error: two\n"),
                "{text}"
            );
            // A repository of no commit: Git cannot say the revision.
            let elsewhere = fixture.outside.join("elsewhere");
            std::fs::create_dir_all(&elsewhere).expect("made");
            atomos_testkit::repository::made(&elsewhere, &[]);
            program(&fixture.cargo, "", "", 0);
            let (outcome, _) =
                fixture.identify((&elsewhere, &fixture.cargo), &twins, held, (&commit, &date));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("version identity: git ") && why.contains(" failed: ")),
                "{outcome:?}"
            );
            let (outcome, _) = fixture.identify(
                (&fixture.root, &fixture.outside.join("none")),
                &twins,
                held,
                (&commit, &date),
            );
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("version identity: the build: ")),
                "{outcome:?}"
            );
            // Asked again where nothing states it, the revision is not
            // stated.
            assert!(!restated(&elsewhere));
        }

        /// Verifies: REQ-CI-6161. Technique: breaker -- a release set
        /// that ships no PID 1, which the job leaves unasked. Oracle: the
        /// script's `check_version_identity`: an unasked program no release
        /// ships fails, naming why it is unasked, with its action.
        #[test]
        fn an_unasked_program_no_release_ships_fails_the_job() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            assert_eq!(
                chosen(
                    &mut said,
                    &[("atomos-cli".to_owned(), "atomos".to_owned())],
                    &[(
                        "atomos-init".to_owned(),
                        "PID 1, whose arguments are the kernel's".to_owned()
                    )]
                ),
                None
            );
            let (outcome, text) = ended(said, root, &log);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "version identity: atomos-init is left unasked (PID 1, whose arguments are \
                     the kernel's), and no release ships it"
                        .to_owned()
                )
            );
            assert!(text.contains("take it out of ci/unasked-versions.tsv"));
        }
    }

    mod job {
        use super::super::super::Job;
        use super::super::super::tests::{ran, setting};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: partition of the job's early
        /// ends -- no release set, a run that stated no revision. Oracle:
        /// the script's `check_version_identity`: each a failure, said
        /// before anything is built.
        #[test]
        fn the_job_fails_without_a_release_set_or_a_stated_revision() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            let (outcome, _) = ran(Job::Identity, &setting(root, &cargo, &[]));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("version identity: the programs a release ships could not be read")),
                "{outcome:?}"
            );
            // A release set of the command line and PID 1 beside it, without
            // a revision stated: their manifests and the table of programs.
            let released = tempfile::tempdir().expect("a directory of the test's own");
            let checkout = released.path().to_owned();
            for (path, text) in [
                (
                    crate::release::set::CLI,
                    "[package]\nname = \"atomos-cli\"\n\n[[bin]]\nname = \"atomos\"\n\n\
                     [package.metadata.deb]\nassets = [[\"target/release/atomos\", \
                     \"usr/lib/atomos/\", \"755\"], [\"target/release/atomos-init\", \
                     \"usr/lib/atomos/\", \"755\"]]\n",
                ),
                (
                    "crates/atomos-init/Cargo.toml",
                    "[package]\nname = \"atomos-init\"\n",
                ),
                ("crates/atomos-init/src/main.rs", "fn main() {}\n"),
                (
                    crate::release::set::TABLE,
                    "# <program>\t<package>\t<directory>\t<profile>\t<set>\n\
                     atomos-init\tatomos-init\tusr/lib/atomos\trelease\tbeside\n",
                ),
                (
                    crate::release::repeated::UNASKED,
                    "# columns:\tprogram\twhy\natomos-init\tPID 1, whose arguments are the kernel's\n",
                ),
            ] {
                let path = checkout.join(path);
                std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
                std::fs::write(path, text).expect("written");
            }
            let (outcome, _) = ran(
                Job::Identity,
                &super::super::super::Setting {
                    root: checkout.clone(),
                    ..setting(root, &cargo, &[])
                },
            );
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "version identity: the run stated no revision (the driver states it by \
                     ci/revision.py, decision 0068)"
                        .to_owned()
                )
            );
            // With a revision stated, its programs are built: by no cargo
            // here.
            let (outcome, _) = ran(
                Job::Identity,
                &super::super::super::Setting {
                    root: checkout,
                    ..setting(
                        root,
                        &cargo,
                        &[
                            ("ATOMOS_COMMIT", "0123456789abcdef0123456789abcdef01234567"),
                            ("ATOMOS_COMMIT_DATE", "2026-12-29"),
                        ],
                    )
                },
            );
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("version identity: the build: ")),
                "{outcome:?}"
            );
        }
    }
}

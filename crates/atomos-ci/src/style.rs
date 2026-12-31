// SPDX-License-Identifier: Apache-2.0

//! The docs stage's job of the manual's style (CONTRIBUTING §8a): Vale over
//! the manual's pages, with the configuration `manual/.vale.ini` adapts the
//! Google developer documentation style by and the terminology
//! `manual/terminology.yaml` generates, every warning a finding.
//!
//! Vale is the one `ci/tools.tsv` pins, at the version the preflight has
//! asked it for before any job of the run started ([`crate::tools`]): a
//! run on a machine without it, or with another version, never reaches
//! this job. Vale reads the working tree, where the manual's
//! configuration and its styles are, as it always did.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::process::Program;
use crate::run::Outcome;

/// The manual's configuration, from the repository's root.
pub const CONFIGURATION: &str = "manual/.vale.ini";

/// How long Vale may take over the manual: it took 0.2 s over its 179
/// pages on the workstation (2026-12-22), so ten minutes is a hung
/// program's, never a slow one's.
pub const DEADLINE: Duration = Duration::from_mins(10);

/// Vale over the manual's pages in the repository at `root`, what it found
/// written to `log`, and how the job came out: cancelled where Vale was
/// ended because `stop` was set, the job asked to end.
#[must_use]
pub fn run(root: &Path, log: File, stop: Arc<AtomicBool>) -> Outcome {
    let (lines, outcome) = styled(root, "vale", stop);
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out, with `vale` the program
/// asked, ended once `stop` is set.
fn styled(root: &Path, vale: &str, stop: Arc<AtomicBool>) -> (Vec<String>, Outcome) {
    styled_in(
        root,
        (vale, Path::new("src")),
        "every page of the manual reads in its style",
        stop,
    )
}

/// Vale over the pages the manual's build generated into `directory` --
/// the command reference from the program's help, the glossary from the
/// terminology, the manual's prose as much as its sources are -- as [`run`]
/// reads the manual's sources: what it found, and how it came out
/// (§8a, the docbuild stage's, [`crate::docbuild`]).
#[must_use]
pub fn generated(root: &Path, directory: &Path, stop: Arc<AtomicBool>) -> (Vec<String>, Outcome) {
    styled_in(
        root,
        ("vale", directory),
        "every page the manual's build generates reads in its style",
        stop,
    )
}

/// Vale, the program `vale`, over `directory` -- from `manual/`, where its
/// configuration is -- of the repository at `root`, `clean` said where it
/// finds nothing: what it found, and how it came out, ended once `stop` is
/// set.
fn styled_in(
    root: &Path,
    (vale, directory): (&str, &Path),
    clean: &str,
    stop: Arc<AtomicBool>,
) -> (Vec<String>, Outcome) {
    if !root.join(CONFIGURATION).is_file() {
        let why = format!(
            "{CONFIGURATION} is not there, and the manual style's check reads it: a check with \
             nothing to read holds nothing (\u{a7}10)"
        );
        return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
    }
    let said = Program::new(vale)
        .args([
            "--config",
            ".vale.ini",
            "--minAlertLevel=warning",
            "--output",
            "line",
            "--no-exit",
        ])
        .arg(directory)
        .current_dir(root.join("manual"))
        .until(stop)
        .output(DEADLINE);
    let said = match said {
        Ok(said) if said.exit.success() => said,
        Ok(said) => {
            let why = format!(
                "the manual's style: Vale did not run: it ended with {}: {} (\u{a7}8a)",
                said.exit.status(),
                String::from_utf8_lossy(&said.errors).trim()
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
        // Asked to end: by the job's stop, or by the driver's signal
        // ([`crate::process::Error::asked`]).
        Err(error) if error.asked() => {
            return (
                vec!["        Vale was ended: the job was asked to end".to_owned()],
                Outcome::Cancelled,
            );
        }
        Err(error) => {
            let why = format!(
                "the manual's style: Vale did not run: {} (\u{a7}8a)",
                atomos_error::said(&error)
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    // A warning on a page, and what Vale says of its own beside them -- a
    // style it could not load, a file it could not read: nothing said is
    // left unread (the legacy read both as one).
    let found: Vec<String> = String::from_utf8_lossy(&said.output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| format!("  FAIL  manual/{line} (\u{a7}8a)"))
        .chain(
            String::from_utf8_lossy(&said.errors)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| format!("  FAIL  the manual's style: Vale said: {line} (\u{a7}8a)")),
        )
        .collect();
    if found.is_empty() {
        return (vec![format!("        {clean}")], Outcome::Passed);
    }
    let outcome = Outcome::Failed(format!("{} finding(s) of the manual's style", found.len()));
    let mut lines = found;
    lines.push(
        "        \u{2192} write it as the rule asks -- in the help of the command, where the page \
         is generated from it -- or, where the rule is wrong for the manual, change \
         manual/.vale.ini or manual/terminology.yaml and say why there"
            .to_owned(),
    );
    (lines, outcome)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{CONFIGURATION, run, styled};
    use crate::run::Outcome;

    /// A flag no one sets: the job is not asked to end.
    fn running() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// A program at `path` that says `output`, and `errors` on its
    /// standard error, and ends with `status`, written by a process of its
    /// own (§5d rule 36).
    fn program(path: &Path, output: &str, errors: &str, status: i32) {
        atomos_testkit_programs::executable::write(
            path,
            format!(
                "#!/bin/sh\ncat <<'END'\n{output}END\ncat >&2 <<'END'\n{errors}END\nexit {status}\n"
            ),
            0o755,
        );
    }

    /// Verifies: REQ-CI-27. Technique: partition. Oracle: specification.
    /// §8a: every warning Vale gives is a finding; D8: a configuration that is
    /// not there is no pass -- Vale's answers (none, warnings, an error of its
    /// own, not started) and the tree with and without the configuration.
    #[test]
    fn every_line_vale_says_is_a_finding_and_nothing_to_read_is_no_pass() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let (lines, outcome) = styled(root, "vale", running());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("manual/.vale.ini is not there")),
            "{outcome:?}"
        );
        assert_eq!(lines.len(), 1);
        let log = root.join("log");
        assert!(matches!(
            run(root, std::fs::File::create(&log).expect("made"), running()),
            Outcome::Failed(_)
        ));
        assert!(
            std::fs::read_to_string(&log)
                .expect("written")
                .starts_with("  FAIL  manual/.vale.ini is not there")
        );
        std::fs::create_dir_all(root.join("manual/src")).expect("made");
        std::fs::write(root.join(CONFIGURATION), "").expect("written");
        let vale = root.join("vale");
        program(&vale, "", "", 0);
        let vale = vale.to_string_lossy().into_owned();
        assert_eq!(
            styled(root, &vale, running()),
            (
                vec!["        every page of the manual reads in its style".to_owned()],
                Outcome::Passed
            )
        );
        program(
            Path::new(&vale),
            "src/a.md:3:1:Google.We:Try to avoid using first-person plural like 'we'.\n\n",
            "",
            0,
        );
        let (lines, outcome) = styled(root, &vale, running());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the manual's style".to_owned())
        );
        assert_eq!(
            lines[0],
            "  FAIL  manual/src/a.md:3:1:Google.We:Try to avoid using first-person plural like \
             'we'. (\u{a7}8a)"
        );
        assert!(lines[1].contains("manual/terminology.yaml"));
        // What Vale says of its own on its standard error is a finding,
        // though it ended well.
        program(
            Path::new(&vale),
            "",
            "E100 [loadStyles] no style Google\n",
            0,
        );
        assert_eq!(
            styled(root, &vale, running()).0[0],
            "  FAIL  the manual's style: Vale said: E100 [loadStyles] no style Google (\u{a7}8a)"
        );
        program(Path::new(&vale), "", "complaint\n", 2);
        assert_eq!(
            styled(root, &vale, running()).1,
            Outcome::Failed(
                "the manual's style: Vale did not run: it ended with 2: complaint (\u{a7}8a)"
                    .to_owned()
            )
        );
        let (_, outcome) = styled(root, &root.join("no-vale").to_string_lossy(), running());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the manual's style: Vale did not run: ")),
            "{outcome:?}"
        );
    }

    /// Verifies: REQ-CI-12. Technique: state-transition. Oracle: specification.
    /// The job ends what it started once it is asked to end, as every job of
    /// the driver's own does (decision 0200), the flag set before Vale ends,
    /// and says so as a cancellation, never a pass or a finding.
    #[test]
    fn vale_is_ended_once_the_job_is_asked_to_end() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("manual/src")).expect("made");
        std::fs::write(root.join(CONFIGURATION), "").expect("written");
        let vale = root.join("vale");
        // A Vale that would run for a minute, were it not ended.
        atomos_testkit_programs::executable::write(&vale, "#!/bin/sh\nexec sleep 60\n", 0o755);
        let asked = Arc::new(AtomicBool::new(true));
        let began = std::time::Instant::now();
        let (lines, outcome) = styled(root, &vale.to_string_lossy(), asked);
        assert_eq!(outcome, Outcome::Cancelled, "{lines:?}");
        assert_eq!(lines, ["        Vale was ended: the job was asked to end"]);
        // Ended at once, not after the minute: within what a program
        // already running takes to answer.
        assert!(began.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration());
    }
}

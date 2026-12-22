// SPDX-License-Identifier: Apache-2.0

//! What two builders disagree on, kept (decision 0115, §3): a mismatch
//! stops the release, and its first difference, as `diffoscope` reports it,
//! is a finding to be fixed in a block of its own.
//!
//! Kept on the release VM, by the release lane's own unit
//! (`ci/jobs/atomos-release-evidence@.service`): on a refusal, the lane
//! fetches the one artefact named of the rebuild, beside its own build, and
//! `release compare --evidence <builds>/<commit>.evidence` writes the
//! refusal there first and then `diffoscope`'s report -- bounded in time
//! ([`WITHIN`]), in size ([`LONGEST_REPORT`]) and, by its unit, in memory.
//! Never on the signing machine, and never where the key is: `diffoscope`
//! reads whatever an archive holds. The refusal itself does not wait for
//! the report: a release that differs is not signed whatever `diffoscope`
//! answers; but the refused build is kept out of its builder's rotation
//! until the report is there ([`awaited`]). Where `diffoscope` is not
//! installed, the report says it could not be started.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::process::Program;

/// The program asked: Debian's `diffoscope`, or `diffoscope-minimal`,
/// which reads a Debian package and its archives and programs alike.
pub const DIFFOSCOPE: &str = "diffoscope";

/// The longest `diffoscope` is given: a bound, not a measurement -- a
/// package of a few hundred megabytes, unpacked member by member and every
/// program in it disassembled, within an hour on any machine that builds
/// atomos.
pub const WITHIN: Duration = Duration::from_hours(1);

/// The longest report kept: `diffoscope`'s `--max-report-size`, beyond
/// which it says the report was cut short. A first difference needs no
/// more to be found.
pub const LONGEST_REPORT: u64 = 16 << 20;

/// The refusal, as the evidence's directory keeps it.
pub const REFUSAL: &str = "refusal.txt";

/// The end of a report's file name, after the artefact's.
pub const REPORT: &str = ".diffoscope.txt";

/// Whether the evidence in `directory` waits for its report: a refusal is
/// there, and no report of `diffoscope`'s.
#[must_use]
pub fn awaited(directory: &Path) -> bool {
    directory.join(REFUSAL).is_file()
        && !fs::read_dir(directory).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().ends_with(REPORT))
        })
}

/// The refusal `said`, of `artefact`, kept in `into`, and then
/// `diffoscope`'s report on `artefact` of `first` and `second` beside it.
#[must_use]
pub fn kept(first: &Path, second: &Path, (artefact, said): (&str, &str), into: &Path) -> Report {
    let refusal = into.join(REFUSAL);
    if let Err(error) =
        fs::create_dir_all(into).and_then(|()| fs::write(&refusal, format!("{said}\n")))
    {
        return Report::Unmade(format!(
            "{} could not be written: {}",
            refusal.display(),
            atomos_error::said(&error)
        ));
    }
    report(first, second, artefact, into)
}

/// What became of the report on one artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// Kept, there.
    Kept(PathBuf),
    /// `diffoscope` finds no difference between two files whose sums
    /// differ: kept all the same, and said.
    Same(PathBuf),
    /// One side holds no such file: nothing to compare it with.
    Missing(PathBuf),
    /// No report, and why: `diffoscope` could not run here, or failed.
    Unmade(String),
}

impl Report {
    /// What it is, in a sentence.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Kept(path) => format!("diffoscope's report is kept in {}", path.display()),
            Self::Same(path) => format!(
                "diffoscope finds no difference though the sums differ; its answer is kept in {}",
                path.display()
            ),
            Self::Missing(path) => format!(
                "{} is not there, so diffoscope has nothing to compare",
                path.display()
            ),
            Self::Unmade(why) => format!("no report of diffoscope's: {why}"),
        }
    }
}

/// `artefact` of the first builder's directory `first` and of the second's
/// `second` compared by `diffoscope`, its report kept in `into`, which is
/// there.
fn report(first: &Path, second: &Path, artefact: &str, into: &Path) -> Report {
    for side in [first, second] {
        let file = side.join(artefact);
        if !file.is_file() {
            return Report::Missing(file);
        }
    }
    let kept = into.join(format!("{artefact}{REPORT}"));
    let asked = Program::new(DIFFOSCOPE)
        .arg("--max-report-size")
        .arg(LONGEST_REPORT.to_string())
        .arg("--text")
        .arg(&kept)
        .arg(first.join(artefact))
        .arg(second.join(artefact))
        .output(WITHIN);
    // diffoscope's own statuses: 0 the same, 1 different, 2 an error.
    match asked {
        Ok(said) if said.exit.status() == 1 && kept.is_file() => Report::Kept(kept),
        Ok(said) if said.exit.success() => Report::Same(kept),
        Ok(said) => Report::Unmade(format!(
            "diffoscope ended with status {}: {}",
            said.exit.status(),
            String::from_utf8_lossy(&said.errors).trim()
        )),
        Err(error) => Report::Unmade(atomos_error::said(&error)),
    }
}

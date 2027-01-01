// SPDX-License-Identifier: Apache-2.0

//! The QEMU part of the one record (archreview-r41; decision 0277 §6 as
//! amended 2026-12-26): a QEMU test's evidence, kept whether it passed or
//! failed (roadmap M0.268), in one directory a test -- [`Evidence`]:
//!
//! - [`TIMELINE`]: the test's phases, in the Trace Event Format, each span
//!   of its time a complete event of the [`Activity`] it was spent on, and
//!   where it ran and the load it met: a metadata event, [`RECORD`], and
//!   counter events, [`HOST_WAITED`], [`TEST_WAITED`] and [`BESIDE`];
//! - [`PROGRAMS`]`/<n>.json`: the timeline of the `n`th program the test
//!   ran to its end, where it wrote one;
//! - [`KEPT_CONSOLES`]`/<n>-<name>.gz`: each console of its machines;
//! - [`KEPT_TRANSCRIPTS`]: what each machine's test daemon said, its
//!   transcript, a file a machine;
//! - [`KEPT_JOURNALS`]: the journals of a failed test's machines;
//! - [`STARTS`]: where each start of its machines begins -- which machine,
//!   which of its starts, how it began, when by the host's clock, and the
//!   console and transcript it is in -- a [`Start`] a line;
//! - [`CLAIMS`]: every answer its machines' daemons and probers said, each
//!   placed into the start it was said in, a [`Claim`] a line;
//! - [`LEFT_OUT`]: what the record does not keep, a line each, and why;
//! - [`KEPT_VERSION`]: the record's [`VERSION`], what its layout and the
//!   form of each of its files are.
//!
//! atomos-testkit's harness writes it, where the CI's driver names the
//! directory of its run's records in [`RECORDS`], and the driver's time
//! judge and effect stage read it: one definition for the writer and the
//! readers, so that neither holds a copy of the other's names. Its starts
//! and claims are written by their types' one writer and read by [`Kept`],
//! the one reader, which hands each start its claims.
//!
//! A machine's consoles are shared by its starts -- a reset or a restart
//! of its own goes on in the console it was in -- and its daemon's
//! transcript by all of them, appended to from each: a line of either is
//! placed into a boot only by where its start began. The harness alone
//! knows that, as it starts the machine, and says it in [`STARTS`]; a
//! reader never counts a kernel's restarts to guess it.

mod kept;
mod started;

use std::path::{Path, PathBuf};

pub use kept::{Claim, Kept, Place, Unread};
pub use started::{Began, Start, Unwritten};

/// What the CI's driver names the directory of its run's records in,
/// where a test's evidence is kept as the run's: the one place the driver,
/// its judge and the effect stage take it from.
pub const RECORDS: &str = "ATOMOS_CI_RECORDS";

/// What names the directory a program keeps its machines' consoles in:
/// `atomos test` copies there every console of its run, passed or failed
/// (docs/cli.md "Its machines' consoles"), where the evidence finds them.
pub const CONSOLES: &str = "ATOMOS_TEST_CONSOLES";

/// The test's own timeline, in its evidence: what the CI's time judge
/// reads.
pub const TIMELINE: &str = "timeline.json";

/// The programs' timelines, in its evidence: `programs/<n>.json`, which
/// the CI's effect stage sums by phase.
pub const PROGRAMS: &str = "programs";

/// The consoles, in its evidence; and the directory of the workspace the
/// programs keep their machines' consoles in, `<n>` for the `n`th.
pub const KEPT_CONSOLES: &str = "consoles";

/// The test daemons' transcripts, in its evidence (docs/boot/testd.md,
/// "Its transcript"), which the CI's driver counts the claims of a run by.
pub const KEPT_TRANSCRIPTS: &str = "transcripts";

/// The journals of a failed test's machines, in its evidence.
pub const KEPT_JOURNALS: &str = "journals";

/// What the evidence does not keep, and why.
pub const LEFT_OUT: &str = "left-out";

/// Where each start of its machines begins, in its evidence: a [`Start`]
/// a line.
pub const STARTS: &str = "starts";

/// Every answer its machines' daemons and probers said, in its evidence: a
/// [`Claim`] a line.
pub const CLAIMS: &str = "claims";

/// The record's version, in its evidence: [`VERSION`] and a line feed.
pub const KEPT_VERSION: &str = "version";

/// The version of the record's layout and of its files' forms, moved with
/// every change of either: 2 since each start of a machine is said in
/// [`STARTS`] and each claim placed into its start. A reader reads its own
/// version alone, and refuses every other (decision 0082): the first form,
/// which said no version and kept a machine's claims unplaced, is read by
/// none.
pub const VERSION: u32 = 2;

/// How the line a kept console holds where the evidence cut it begins:
/// what stands before it is the console's head, what after it its tail.
pub const CONSOLE_CUT: &str = "[the record leaves out ";

/// The metadata event of a test's [`TIMELINE`] that says where it ran:
/// `host`, the host's name; `package`, the package whose test it is;
/// `processors`, those the test could run on; and `workspace`, its path.
pub const RECORD: &str = "record";

/// The counter event of how long the host's tasks waited since the
/// reading before, in microseconds: `processors`, `disks` and `memory`,
/// each where the kernel said it.
pub const HOST_WAITED: &str = "the host's tasks waited";

/// The counter event of how long the test and its machines waited, in a
/// run, as [`HOST_WAITED`] says the host's.
pub const TEST_WAITED: &str = "the test's tasks waited";

/// The counter event of the run's other tests and their builds beside the
/// test: `tests` and `builds`.
pub const BESIDE: &str = "beside the test";

/// A QEMU test's evidence: the directory it is kept in, and where in it
/// each part is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    directory: PathBuf,
}

impl Evidence {
    /// The evidence kept in `directory`.
    #[must_use]
    pub fn in_directory(directory: &Path) -> Self {
        Self {
            directory: directory.to_path_buf(),
        }
    }

    /// The directory it is kept in.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// The test's own timeline.
    #[must_use]
    pub fn timeline(&self) -> PathBuf {
        self.directory.join(TIMELINE)
    }

    /// The directory of the programs' timelines.
    #[must_use]
    pub fn programs(&self) -> PathBuf {
        self.directory.join(PROGRAMS)
    }

    /// The timeline of the `number`th program the test ran to its end,
    /// counted from 1.
    #[must_use]
    pub fn program(&self, number: usize) -> PathBuf {
        self.programs().join(format!("{number}.json"))
    }

    /// The directory of its machines' consoles.
    #[must_use]
    pub fn consoles(&self) -> PathBuf {
        self.directory.join(KEPT_CONSOLES)
    }

    /// The directory of the test daemons' transcripts.
    #[must_use]
    pub fn transcripts(&self) -> PathBuf {
        self.directory.join(KEPT_TRANSCRIPTS)
    }

    /// The directory of a failed test's journals.
    #[must_use]
    pub fn journals(&self) -> PathBuf {
        self.directory.join(KEPT_JOURNALS)
    }

    /// What it does not keep, and why.
    #[must_use]
    pub fn left_out(&self) -> PathBuf {
        self.directory.join(LEFT_OUT)
    }

    /// Where each start of its machines begins.
    #[must_use]
    pub fn starts(&self) -> PathBuf {
        self.directory.join(STARTS)
    }

    /// Its machines' claims, each placed into its start.
    #[must_use]
    pub fn claims(&self) -> PathBuf {
        self.directory.join(CLAIMS)
    }

    /// Its version.
    #[must_use]
    pub fn version(&self) -> PathBuf {
        self.directory.join(KEPT_VERSION)
    }
}

/// What a record's [`KEPT_VERSION`] holds: its [`VERSION`] and a line
/// feed.
#[must_use]
pub fn version_kept() -> String {
    format!("{VERSION}\n")
}

/// What a span of a QEMU test's time was spent on: the phase its event
/// says in the test's timeline, what the CI's time judge sums a test by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Activity {
    /// An image built: `atomos build`.
    Build,
    /// An image laid on its disks: `atomos install`, or a test laying a
    /// disk out around an image itself.
    Install,
    /// A machine started, until it is up or its claims begin.
    Start,
    /// A machine asked: its claims answered on it, and what a test waits to
    /// hear from it once it is up -- the word `atomos test`'s own timeline
    /// says it by.
    AskedInside,
    /// A machine shut down.
    Shutdown,
    /// An `atomos test`, whose own timeline says its phases.
    Tested,
    /// Any other program run to its end.
    Program,
    /// The test's own work: no phase named.
    Other,
}

impl Activity {
    /// Every activity, in the order a test's time passes through them.
    pub const ALL: [Self; 8] = [
        Self::Build,
        Self::Install,
        Self::Start,
        Self::AskedInside,
        Self::Shutdown,
        Self::Tested,
        Self::Program,
        Self::Other,
    ];

    /// The activity as its timeline says it: lower-case words joined by
    /// hyphens, as every phase of a timeline is.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Install => "install",
            Self::Start => "start",
            Self::AskedInside => "asked-inside",
            Self::Shutdown => "shutdown",
            Self::Tested => "atomos-test",
            Self::Program => "program",
            Self::Other => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{Activity, Evidence};

    #[test]
    fn every_part_of_the_evidence_is_where_its_layout_says() {
        // Requirement: archreview-r41 -- the QEMU evidence's layout is one
        // definition its writer and its readers share. Technique: example.
        // Oracle: the layout as M0.268 and docs/testing say it.
        let evidence = Evidence::in_directory(Path::new("/r/qemu/a_test"));
        assert_eq!(evidence.directory(), Path::new("/r/qemu/a_test"));
        assert_eq!(
            evidence.timeline(),
            Path::new("/r/qemu/a_test/timeline.json")
        );
        assert_eq!(evidence.programs(), Path::new("/r/qemu/a_test/programs"));
        assert_eq!(
            evidence.program(2),
            Path::new("/r/qemu/a_test/programs/2.json")
        );
        assert_eq!(evidence.consoles(), Path::new("/r/qemu/a_test/consoles"));
        assert_eq!(
            evidence.transcripts(),
            Path::new("/r/qemu/a_test/transcripts")
        );
        assert_eq!(evidence.journals(), Path::new("/r/qemu/a_test/journals"));
        assert_eq!(evidence.left_out(), Path::new("/r/qemu/a_test/left-out"));
        assert_eq!(evidence.starts(), Path::new("/r/qemu/a_test/starts"));
        assert_eq!(evidence.claims(), Path::new("/r/qemu/a_test/claims"));
        assert_eq!(evidence.version(), Path::new("/r/qemu/a_test/version"));
        assert_eq!(super::version_kept(), "2\n");
    }

    #[test]
    fn every_activity_has_a_word_of_its_own_as_a_timeline_s_phases_are() {
        // Technique: exhaustive. Oracle: the Trace Event Format's
        // categories as atomos's timelines write them -- lower-case words
        // joined by hyphens, one an activity.
        let words: BTreeSet<&str> = Activity::ALL
            .iter()
            .map(|activity| activity.word())
            .collect();
        assert_eq!(words.len(), Activity::ALL.len());
        for word in words {
            assert!(
                word.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                "{word}"
            );
        }
        assert_eq!(Activity::AskedInside.word(), "asked-inside");
        assert_eq!(Activity::Tested.word(), "atomos-test");
    }
}

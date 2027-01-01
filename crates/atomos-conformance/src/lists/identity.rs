// SPDX-License-Identifier: Apache-2.0

//! One identity of a test, which every list of `ci/` that names a test
//! reads (archreview-r48, R48-6): its crate, its program's target -- the
//! target's kind and the name cargo gives it -- and its full name as
//! libtest lists it, written `<crate>/<lib|bin|test>/<target>/<full name>`.
//! One form, read by one reader, never a pattern: `ci/obsolete.tsv`'s and
//! `ci/quarantine.tsv`'s rows name a test by it, and the driver's judging
//! knows a failed test by it, the target's kind as cargo's artifact
//! messages said it when the test programs' runner recorded the program
//! (archreview-r50 R50-9(a)). A landed row of `ci/quarantine.tsv` may name
//! a job of the driver's instead, whose red is no test's
//! ([`JobIdentity`], `<stage>/<job>[/<crate>]`): what a row names is an
//! [`Identity`], a test being one kind of it.

/// What kind of target cargo builds a test program from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetKind {
    /// The crate's library.
    Lib,
    /// A binary.
    Bin,
    /// An integration test of `tests/`.
    Test,
}

impl TargetKind {
    /// The word cargo names the kind by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lib => "lib",
            Self::Bin => "bin",
            Self::Test => "test",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        match word {
            "lib" => Some(Self::Lib),
            "bin" => Some(Self::Bin),
            "test" => Some(Self::Test),
            _ => None,
        }
    }
}

/// A target of a crate: its kind and its name, said `<kind>/<name>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    /// Its kind.
    pub kind: TargetKind,
    /// Its name, as cargo names it: the library's the crate's with `_` for
    /// `-`, a binary's or a test's its file's.
    pub name: String,
}

impl Target {
    /// The target `written` names as [`Target`]'s display writes it,
    /// `<lib|bin|test>/<name>`, and none for any other text.
    #[must_use]
    pub fn of(written: &str) -> Option<Self> {
        let mut parts = written.split('/');
        let target = named(parts.next()?, parts.next()?)?;
        parts.next().is_none().then_some(target)
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.kind.word(), self.name)
    }
}

/// One test of the workspace, as the driver knows it: its crate, its
/// program's target and its full name as libtest lists it, written
/// `<crate>/<lib|bin|test>/<target>/<full name>` -- the one identity of a
/// test every list of `ci/` that names one reads (archreview-r48, R48-6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TestIdentity {
    /// Its crate.
    pub crate_name: String,
    /// Its program's target.
    pub target: Target,
    /// Its full name, as libtest knows it.
    pub test: String,
}

impl TestIdentity {
    /// The test `written` names in its exact form, and none for any
    /// other text: no pattern, no wildcard.
    #[must_use]
    pub fn of(written: &str) -> Option<Self> {
        let mut parts = written.splitn(4, '/');
        let (crate_name, target) = program(&mut parts)?;
        let test = parts.next().filter(|test| is_path(test))?;
        Some(Self {
            crate_name,
            target,
            test: test.to_owned(),
        })
    }
}

impl std::fmt::Display for TestIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}/{}/{}",
            self.crate_name, self.target, self.test
        )
    }
}

/// A job of the CI driver's run whose red is no test's -- a coverage
/// floor, a stage's own check, a release measurement -- as a landed row of
/// `ci/quarantine.tsv` names it (decision 0424 point 5; 01-redcourse's
/// R117-7 addendum): its stage's word and its name within the stage, as
/// the driver names the job (`coverage/measured`), and where the job's red
/// is of one crate's program, that crate, written
/// `<stage>/<job>[/<crate>]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JobIdentity {
    /// Its stage's word: lower-case letters.
    pub stage: String,
    /// Its name within the stage.
    pub job: String,
    /// The crate whose program the job's red is of; none where the job
    /// measures the whole workspace.
    pub crate_name: Option<String>,
}

impl JobIdentity {
    /// The job `written` names in its exact form, `<stage>/<job>` or
    /// `<stage>/<job>/<crate>`, and none for any other text.
    #[must_use]
    pub fn of(written: &str) -> Option<Self> {
        let mut parts = written.split('/');
        let stage = parts.next().filter(|stage| {
            !stage.is_empty() && stage.bytes().all(|byte| byte.is_ascii_lowercase())
        })?;
        let job = parts.next().filter(|job| {
            job.starts_with(|first: char| first.is_ascii_lowercase())
                && job
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })?;
        let crate_name = match parts.next() {
            None => None,
            Some(name) => Some(crate_named(name)?.to_owned()),
        };
        parts.next().is_none().then(|| Self {
            stage: stage.to_owned(),
            job: job.to_owned(),
            crate_name,
        })
    }
}

impl std::fmt::Display for JobIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.stage, self.job)?;
        match &self.crate_name {
            Some(crate_name) => write!(formatter, "/{crate_name}"),
            None => Ok(()),
        }
    }
}

/// What a row of the known reds names as failing: a test, by the lists'
/// one identity, or a job of the driver's whose red is no test's -- a test
/// being one kind of a row's key (decision 0424 point 5). Each is read by
/// one reader, and no text is both: a test's identity has four parts, a
/// job's two or three.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Identity {
    /// A test.
    Test(TestIdentity),
    /// A job of the driver's.
    Job(JobIdentity),
}

impl Identity {
    /// What `written` names, a test or a job, in its exact form, and none
    /// for any other text.
    #[must_use]
    pub fn of(written: &str) -> Option<Self> {
        TestIdentity::of(written)
            .map(Self::Test)
            .or_else(|| JobIdentity::of(written).map(Self::Job))
    }

    /// The crate whose program fails: a test's crate, or the crate a job's
    /// red is of; none for a job of the whole workspace.
    #[must_use]
    pub fn crate_name(&self) -> Option<&str> {
        match self {
            Self::Test(test) => Some(&test.crate_name),
            Self::Job(job) => job.crate_name.as_deref(),
        }
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Test(test) => test.fmt(formatter),
            Self::Job(job) => job.fmt(formatter),
        }
    }
}

/// `name` where it is a crate's name: a lower-case letter first, then
/// lower-case letters, digits and `-`.
fn crate_named(name: &str) -> Option<&str> {
    Some(name).filter(|name| {
        name.starts_with(|first: char| first.is_ascii_lowercase())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// A crate and a target, the first three of `parts`.
pub(crate) fn program<'a>(parts: &mut impl Iterator<Item = &'a str>) -> Option<(String, Target)> {
    let crate_name = parts.next().and_then(crate_named)?;
    Some((crate_name.to_owned(), named(parts.next()?, parts.next()?)?))
}

/// The target of the kind `kind` names and the name `name`: letters,
/// digits, `_` and `-`, one or more.
fn named(kind: &str, name: &str) -> Option<Target> {
    let kind = TargetKind::of(kind)?;
    (!name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'))
    .then(|| Target {
        kind,
        name: name.to_owned(),
    })
}

/// Whether `text` is a test's full name: identifiers, `::` between.
fn is_path(text: &str) -> bool {
    text.split("::").all(|part| {
        part.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::{Identity, JobIdentity, Target, TargetKind, TestIdentity};

    /// Verifies: REQ-CI-615, REQ-CI-674. Technique: equivalence partitioning
    /// over a target's two parts. Oracle: relation -- a target read back as
    /// [`Target`]'s display writes it, for each kind, and every other text
    /// refused.
    #[test]
    fn a_target_is_read_back_as_it_is_written_and_nothing_else() {
        for (kind, name) in [
            (TargetKind::Lib, "atomos_files"),
            (TargetKind::Bin, "atomos-files"),
            (TargetKind::Test, "window"),
        ] {
            let target = Target {
                kind,
                name: name.to_owned(),
            };
            assert_eq!(Target::of(&target.to_string()), Some(target));
        }
        for refused in [
            "",
            "lib",
            "lib/",
            "bench/window",
            "test/win dow",
            "test/window/closes",
            "/window",
        ] {
            assert_eq!(Target::of(refused), None, "{refused:?}");
        }
        // The same reader of a target within a test's identity.
        assert_eq!(TestIdentity::of("atomos-files/bench/window/closes"), None);
    }

    /// Verifies: REQ-CI-6231. Technique: equivalence partitioning over what
    /// a row names -- a test, a job of one crate, a job of the whole
    /// workspace, and texts of neither form. Oracle: relation -- each read
    /// back as its display writes it, of the one kind its parts say, its
    /// crate the test's or the job's named one, and every other text
    /// refused.
    #[test]
    fn a_row_names_a_test_or_a_job_each_read_back_as_written_and_nothing_else() {
        let test = "atomos-files/test/window/browser::a_window_opens";
        let read = Identity::of(test);
        assert!(matches!(read, Some(Identity::Test(_))), "{test} is a test");
        assert_eq!(
            read.as_ref().map(ToString::to_string).as_deref(),
            Some(test)
        );
        assert_eq!(
            Identity::of(test).as_ref().and_then(Identity::crate_name),
            Some("atomos-files")
        );
        for (written, crate_name) in [
            ("coverage/measured/atomos-tpm", Some("atomos-tpm")),
            ("measurements/legacy/atomos-cli", Some("atomos-cli")),
            ("readme/legacy", None),
            ("clippy/sanitizer-targets", None),
        ] {
            let identity = Identity::of(written).expect(written);
            assert!(matches!(identity, Identity::Job(_)), "{written}");
            assert_eq!(identity.to_string(), written);
            assert_eq!(identity.crate_name(), crate_name, "{written}");
        }
        assert_eq!(
            JobIdentity::of("coverage/measured/atomos-tpm"),
            Some(JobIdentity {
                stage: "coverage".to_owned(),
                job: "measured".to_owned(),
                crate_name: Some("atomos-tpm".to_owned()),
            })
        );
        for refused in [
            "",
            "coverage",
            "coverage/",
            "/measured",
            "Coverage/measured",
            "cover-age/measured",
            "coverage/Measured",
            "coverage/-measured",
            "coverage/measured/",
            "coverage/measured/Atomos-tpm",
            "coverage/measured/atomos-tpm/more",
            "readme/legacy: the README's step",
            "coverage/measured atomos-tpm",
        ] {
            assert_eq!(Identity::of(refused), None, "{refused:?}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! One identity of a test, which every list of `ci/` that names a test
//! reads (archreview-r48, R48-6): its crate, its program's target -- the
//! target's kind and the name cargo gives it -- and its full name as
//! libtest lists it, written `<crate>/<lib|bin|test>/<target>/<full name>`.
//! One form, read by one reader, never a pattern: `ci/obsolete.tsv`'s and
//! `ci/quarantine.tsv`'s rows name a test by it, and the driver's judging
//! knows a failed test by it, the target's kind as cargo's artifact
//! messages said it when the test programs' runner recorded the program
//! (archreview-r50 R50-9(a)).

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

/// A crate and a target, the first three of `parts`.
pub(crate) fn program<'a>(parts: &mut impl Iterator<Item = &'a str>) -> Option<(String, Target)> {
    let crate_name = parts.next().filter(|name| {
        name.starts_with(|first: char| first.is_ascii_lowercase())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })?;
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
    use super::{Target, TargetKind, TestIdentity};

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
}

// SPDX-License-Identifier: Apache-2.0

//! One identity of a test, which every list of `ci/` that names a test
//! reads (archreview-r48, R48-6): its crate, its program's target -- the
//! target's kind and the name cargo gives it -- and its full name as
//! libtest lists it, written `<crate>/<lib|bin|test>/<target>/<full name>`.
//! One form, read by one reader, never a pattern.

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
    let kind = TargetKind::of(parts.next()?)?;
    let name = parts.next().filter(|name| {
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    })?;
    Some((
        crate_name.to_owned(),
        Target {
            kind,
            name: name.to_owned(),
        },
    ))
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

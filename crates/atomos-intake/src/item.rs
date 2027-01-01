// SPDX-License-Identifier: Apache-2.0

//! The intake's work item: one release of one upstream for one line, and
//! what the rule made of it -- the record a bump is traced to (debianexit
//! item 4 (b)): the patch pipeline bumps from it, the release signer traces
//! every bump to it, and a dashboard or a log line is a view of it.
//!
//! An item is addressed by its content: its identity is what it is of --
//! the subject, the version pinned and the version released -- written
//! once, in one form ([`Item::id`]), so that the same release found again
//! is the same item, whatever is learnt of it later: an advisory it fixes
//! found a day after changes its verdict, not its identity. A release the
//! rule passes over is no item at all.

use std::collections::BTreeSet;
use std::fmt;

use crate::rule::{Finding, Intake};
use crate::version::Version;

/// The most bytes of a subject's name.
pub const MAX_NAME: usize = 64;

/// What kind of upstream a subject is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// A recipe atomos builds from its project's release (roadmap M24.2).
    Recipe,
    /// Code adopted into a crate of atomos's own (decision 0125).
    Adopted,
    /// The Rust toolchain the workspace is pinned to (CONTRIBUTING §2).
    Toolchain,
}

impl Source {
    /// The word an item's identity names it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Recipe => "recipe",
            Self::Adopted => "adopted",
            Self::Toolchain => "toolchain",
        }
    }
}

/// What an item is of: a kind of upstream, and its name there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject {
    source: Source,
    name: String,
}

atomos_error::error! {
    /// A name no subject has.
    #[error(
        "{0:?} is no subject's name: 1 to {MAX_NAME} letters, digits and '-', '_', '.', '/' or '+'"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unnamed(pub String);
}

impl Subject {
    /// `name` of `source`'s kind.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] where the name is empty, longer than [`MAX_NAME`], or
    /// holds a character an item's identity could not be read back by.
    pub fn new(source: Source, name: &str) -> Result<Self, Unnamed> {
        let allowed =
            |character: char| character.is_ascii_alphanumeric() || "-_./+".contains(character);
        if name.is_empty() || name.len() > MAX_NAME || !name.chars().all(allowed) {
            return Err(Unnamed(name.to_owned()));
        }
        Ok(Self {
            source,
            name: name.to_owned(),
        })
    }

    /// Its kind of upstream.
    #[must_use]
    pub const fn source(&self) -> Source {
        self.source
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A work item of the intake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    subject: Subject,
    from: Version,
    to: Version,
    intake: Intake,
    fixes: BTreeSet<String>,
}

impl Item {
    /// The item `subject`'s release `to` makes for its line pinned at
    /// `from`, as the rule decided it `intake`, with the advisories it
    /// fixes; none where the rule passed it over.
    #[must_use]
    pub fn new(
        subject: Subject,
        from: Version,
        to: Version,
        intake: Intake,
        fixes: &[&dyn Finding],
    ) -> Option<Self> {
        if matches!(intake, Intake::Passed(_)) {
            return None;
        }
        Some(Self {
            subject,
            from,
            to,
            intake,
            fixes: fixes
                .iter()
                .map(|finding| finding.id().to_owned())
                .collect(),
        })
    }

    /// Its identity, by its content: `<kind>:<name> <from> -> <to>`, each
    /// version in its canonical form ([`Version::canonical`]), so that two
    /// items equal by their versions -- `6.12` and `6.12.0` -- are one.
    #[must_use]
    pub fn id(&self) -> String {
        format!(
            "{}:{} {} -> {}",
            self.subject.source.word(),
            self.subject.name,
            self.from.canonical(),
            self.to.canonical()
        )
    }

    /// What it is of.
    #[must_use]
    pub const fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The version its line is pinned to.
    #[must_use]
    pub const fn from(&self) -> &Version {
        &self.from
    }

    /// The version released.
    #[must_use]
    pub const fn to(&self) -> &Version {
        &self.to
    }

    /// What the rule made of it.
    #[must_use]
    pub const fn intake(&self) -> &Intake {
        &self.intake
    }

    /// The advisories it fixes, by identifier.
    #[must_use]
    pub const fn fixes(&self) -> &BTreeSet<String> {
        &self.fixes
    }
}

impl fmt::Display for Item {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.id(), self.intake)?;
        if !self.fixes.is_empty() {
            let fixes: Vec<&str> = self.fixes.iter().map(String::as_str).collect();
            write!(formatter, "; fixes {}", fixes.join(", "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use jiff::civil::date;

    use super::{Item, MAX_NAME, Source, Subject, Unnamed};
    use crate::rule::{Cadence, Finding, Intake, Line, Passed, Rater, Release};
    use crate::version::{Depth, Version};

    struct Advisory(&'static str);

    impl Finding for Advisory {
        fn id(&self) -> &str {
            self.0
        }

        fn severe_by(&self) -> Vec<Rater> {
            vec![Rater::Kev]
        }
    }

    fn version(text: &str) -> Version {
        crate::version::read(text).expect(text)
    }

    /// Verifies: REQ-DEP-18. An item is addressed by its content -- subject, pinned
    /// and released versions -- and says the verdict and the advisories
    /// it fixes (debianexit item 4 (b)). Technique: partition. Oracle: the
    /// identity's one form.
    #[test]
    fn an_item_is_named_by_what_it_is_of_and_says_its_verdict() {
        let subject = Subject::new(Source::Recipe, "openssl").expect("named");
        let fixes: [&dyn Finding; 2] = [&Advisory("CVE-2026-2"), &Advisory("CVE-2026-1")];
        // The verdict is the rule's own of the finding's rating, not a
        // literal the test writes.
        let taken = crate::rule::due(
            &Line {
                cadence: Cadence::Point,
                pinned: version("3.5.10"),
                depth: Depth::TWO,
                odd_minors: false,
                ceiling: None,
                authorities: BTreeSet::new(),
            },
            &Release {
                version: version("3.5.11"),
                published: date(2026, 12, 1),
                series_opened: date(2025, 4, 8),
            },
            &fixes,
            date(2026, 12, 1),
        );
        let item = Item::new(
            subject.clone(),
            version("3.5.10"),
            version("3.5.11"),
            taken.clone(),
            &fixes,
        )
        .expect("an item");
        assert_eq!(item.id(), "recipe:openssl 3.5.10 -> 3.5.11");
        assert_eq!(
            item.to_string(),
            "recipe:openssl 3.5.10 -> 3.5.11: taken at once, a fix rated severe by CISA's KEV, due \
             since 2026-12-01; fixes CVE-2026-1, CVE-2026-2"
        );
        assert_eq!(
            (item.subject(), item.from(), item.to(), item.intake()),
            (&subject, &version("3.5.10"), &version("3.5.11"), &taken)
        );
        assert_eq!(item.fixes().len(), 2);
        assert_eq!(item.subject().source(), Source::Recipe);
        assert_eq!(item.subject().name(), "openssl");
        // Found again with nothing fixed: the same identity.
        let held = Item::new(
            subject,
            version("3.5.10"),
            version("3.5.11"),
            Intake::Hold {
                until: date(2026, 12, 8),
            },
            &[],
        )
        .expect("an item");
        assert_eq!(held.id(), item.id());
        assert_eq!(
            held.to_string(),
            "recipe:openssl 3.5.10 -> 3.5.11: held until 2026-12-08"
        );
    }

    /// Verifies: REQ-DEP-18. Two items equal by their versions, however
    /// each was written, have one identity, which a store of items is
    /// keyed by (archreview of onewatch, finding 9). Technique:
    /// equivalence partitioning of the forms of one release. Oracle: the
    /// order's equality.
    #[test]
    fn items_equal_by_their_versions_have_one_identity() {
        let subject = Subject::new(Source::Recipe, "linux").expect("named");
        let held = Intake::Hold {
            until: date(2026, 12, 8),
        };
        let item = |from: &str, to: &str| {
            Item::new(
                subject.clone(),
                version(from),
                version(to),
                held.clone(),
                &[],
            )
            .expect("an item")
        };
        let written = item("6.12.0", "6.13.0");
        for (from, to) in [("6.12", "6.13"), ("6.12.0+a", "6.13.0.0")] {
            let other = item(from, to);
            assert_eq!(other, written, "{from} -> {to}");
            assert_eq!(other.id(), written.id(), "{from} -> {to}");
        }
        assert_eq!(written.id(), "recipe:linux 6.12 -> 6.13");
        assert_eq!(
            item("1.0-RC1", "10.6p2").id(),
            item("1.0~rc.1", "10.6.0p2").id()
        );
    }

    /// Verifies: REQ-DEP-18. A release the rule passes over is no item. Technique:
    /// partition. Oracle: the rule's verdicts.
    #[test]
    fn a_release_passed_over_is_no_item() {
        for passed in [Passed::NotNewer, Passed::Development] {
            let subject = Subject::new(Source::Toolchain, "rust").expect("named");
            assert_eq!(
                Item::new(
                    subject,
                    version("1.100.1"),
                    version("1.100.1"),
                    Intake::Passed(passed),
                    &[]
                ),
                None
            );
        }
    }

    /// Verifies: REQ-DEP-18. A subject's name is one an identity can be read back
    /// by. Technique: boundary values and one breaker per class of
    /// character. Oracle: the allowed set.
    #[test]
    fn a_subject_s_name_is_one_an_identity_reads_back() {
        let longest = "a".repeat(MAX_NAME);
        for name in [
            "rust",
            "util-linux",
            "crates/atomos-syscall",
            "libc++",
            "a.b_c",
            &longest,
        ] {
            assert!(Subject::new(Source::Adopted, name).is_ok(), "{name}");
        }
        let longer = "a".repeat(MAX_NAME + 1);
        for name in ["", "two words", "a:b", "\u{fc}", &longer] {
            let refused = Subject::new(Source::Adopted, name).expect_err(name);
            assert_eq!(refused, Unnamed(name.to_owned()));
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "{name:?} is no subject's name: 1 to {MAX_NAME} letters, digits and '-', '_', \
                     '.', '/' or '+'"
                )
            );
        }
        assert_eq!(
            [Source::Recipe, Source::Adopted, Source::Toolchain].map(Source::word),
            ["recipe", "adopted", "toolchain"]
        );
    }
}

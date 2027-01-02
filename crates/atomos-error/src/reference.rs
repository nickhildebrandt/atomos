// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a text rests on, by reference (05-messagereferences' item 1, built
//! first here for the command line's help): a decision, a question, a
//! register row, a roadmap row, a requirement, a page of the manual. A
//! sentence a person reads says the rule in words and holds no identifier;
//! the identifier travels beside it as a [`Reference`], a field of the
//! message, which a developer's view may show and a person's never renders
//! in the sentence.
//!
//! A reference is built from its identifier's own form -- a decision's
//! number, a question's, a register row's minute -- by `const` functions
//! that refuse a malformed one when the item is built: a `static` naming
//! decision 0 or a page outside the manual is no constant, and no program
//! holding one compiles. They are its only makers: its parts are its own,
//! read by its writing ([`fmt::Display`]) and [`Reference::as_page`].
//!
//! A finding of the catalogue is no kind here: it is `atomos_catalogue`'s
//! one entry type, above this leaf, and 05-messagereferences gives it its
//! place.

use std::fmt;

/// What a text rests on: one of the kinds below, built only by its `const`
/// function, which holds the identifier to its form -- its representation
/// is its own, so that no reference is made past those checks. No variant
/// names one:
///
/// ```compile_fail,E0599
/// let _ = atomos_error::Reference::Decision(0);
/// ```
///
/// and none is taken apart, its field being its own:
///
/// ```compile_fail,E0532
/// let atomos_error::Reference(_) = atomos_error::Reference::decision(1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Reference(Kind);

/// The kinds of reference, each with its identifier's parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    /// A decision of the record, by its number: `decision 0057`.
    Decision(u16),
    /// A question of the questions' list, by its number: `Q-139`.
    Question(u32),
    /// A row of the decisions' register, by its minute and, where the
    /// minute holds several, its place: `D-20261223-0659-4`.
    Register {
        /// Its year.
        year: u16,
        /// Its month, from 1.
        month: u8,
        /// Its day of the month, from 1.
        day: u8,
        /// Its minute of the day, as `HHMM`.
        minute: u16,
        /// Its place among the rows of the minute, from 1; 0 where the
        /// minute holds one.
        place: u8,
    },
    /// A row of the roadmap, by its milestone and number: `M4.123`.
    Row {
        /// The milestone.
        milestone: u16,
        /// The row within it.
        number: u32,
    },
    /// A requirement of the specification, by its area and number:
    /// `REQ-ARG-9`.
    Requirement {
        /// The area, upper-case ASCII letters.
        area: &'static str,
        /// The requirement within it.
        number: u32,
    },
    /// A page of the manual.
    Page(Page),
}

/// A page of the manual: where it lies within the manual, and its title,
/// which is what a person's text names it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Page {
    path: &'static str,
    title: &'static str,
}

impl Reference {
    /// Decision `number`, from 1 to 9999.
    ///
    /// # Panics
    ///
    /// Where `number` is 0 or above 9999: when the item is built, for a
    /// `const` or a `static`.
    #[must_use]
    pub const fn decision(number: u16) -> Self {
        assert!(
            number >= 1 && number <= 9999,
            "a decision's number has four digits, from 0001"
        );
        Self(Kind::Decision(number))
    }

    /// Question `number`, from 1.
    ///
    /// # Panics
    ///
    /// Where `number` is 0.
    #[must_use]
    pub const fn question(number: u32) -> Self {
        assert!(number >= 1, "a question's number is counted from 1");
        Self(Kind::Question(number))
    }

    /// The register's row of the minute `minute` (`HHMM`) of the day
    /// `year`, `month`, `day`, the `place`-th of that minute, or 0 where it
    /// holds one.
    ///
    /// # Panics
    ///
    /// Where the day or the minute is none.
    #[must_use]
    pub const fn register(year: u16, month: u8, day: u8, minute: u16, place: u8) -> Self {
        // The bounds of a day's digits alone: whether the day is one of the
        // calendar is the one calendar's (jiff, decision 0107), which a
        // `const` leaf cannot ask, and the register's own, which wrote it.
        assert!(
            year >= 2000 && year <= 9999 && month >= 1 && month <= 12 && day >= 1 && day <= 31,
            "a register row's day is a day of the calendar"
        );
        assert!(
            minute / 100 < 24 && minute % 100 < 60,
            "a register row's minute is HHMM"
        );
        Self(Kind::Register {
            year,
            month,
            day,
            minute,
            place,
        })
    }

    /// Row `number` of milestone `milestone` of the roadmap.
    ///
    /// # Panics
    ///
    /// Where `number` is 0.
    #[must_use]
    pub const fn row(milestone: u16, number: u32) -> Self {
        assert!(number >= 1, "a roadmap row is counted from 1");
        Self(Kind::Row { milestone, number })
    }

    /// Requirement `number` of the specification's area `area`.
    ///
    /// # Panics
    ///
    /// Where the area is empty or not upper-case ASCII letters alone, or
    /// `number` is 0.
    #[must_use]
    pub const fn requirement(area: &'static str, number: u32) -> Self {
        let bytes = area.as_bytes();
        assert!(!bytes.is_empty(), "a requirement's area is named");
        let mut at = 0;
        while at < bytes.len() {
            assert!(
                bytes[at].is_ascii_uppercase(),
                "a requirement's area is upper-case ASCII letters"
            );
            at += 1;
        }
        assert!(number >= 1, "a requirement is counted from 1");
        Self(Kind::Requirement { area, number })
    }

    /// The manual's page at `path` with its `title`.
    ///
    /// # Panics
    ///
    /// As [`Page::new`].
    #[must_use]
    pub const fn page(path: &'static str, title: &'static str) -> Self {
        Self(Kind::Page(Page::new(path, title)))
    }

    /// The page of the manual it is, where it is one: what a text names by
    /// its title.
    #[must_use]
    pub const fn as_page(&self) -> Option<Page> {
        match self.0 {
            Kind::Page(page) => Some(page),
            _ => None,
        }
    }
}

impl Page {
    /// The manual's page at `path` -- relative to the manual's sources, its
    /// Markdown file, `reference/commands.md` -- with its `title`.
    ///
    /// # Panics
    ///
    /// Where the path is empty, begins with `/`, holds an empty, a `.` or a
    /// `..` part, a backslash or a space, or does not end in `.md`, or the
    /// title is empty.
    #[must_use]
    pub const fn new(path: &'static str, title: &'static str) -> Self {
        let bytes = path.as_bytes();
        assert!(
            bytes.len() > 3 && bytes[0] != b'/',
            "a page's path is relative to the manual"
        );
        let (mut start, mut at) = (0, 0);
        while at <= bytes.len() {
            if at == bytes.len() || bytes[at] == b'/' {
                let part = at - start;
                assert!(part > 0, "a page's path names no empty part");
                assert!(
                    !(bytes[start] == b'.'
                        && (part == 1 || (part == 2 && bytes[start + 1] == b'.'))),
                    "a page's path stays within the manual"
                );
                start = at + 1;
            } else {
                assert!(
                    bytes[at].is_ascii_graphic() && bytes[at] != b'\\',
                    "a page's path is plain ASCII"
                );
            }
            at += 1;
        }
        let end = bytes.len();
        assert!(
            bytes[end - 3] == b'.' && bytes[end - 2] == b'm' && bytes[end - 1] == b'd',
            "a page is a Markdown file of the manual"
        );
        assert!(!title.is_empty(), "a page has a title");
        Self { path, title }
    }

    /// Where it lies within the manual.
    #[must_use]
    pub const fn path(&self) -> &'static str {
        self.path
    }

    /// Its title, what a person's text names it by.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title
    }
}

/// A reference as the record writes it: `decision 0057`, `Q-139`,
/// `D-20261223-0659-4`, `M4.123`, `REQ-ARG-9`, and a page by its path.
impl fmt::Display for Reference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Kind::Decision(number) => write!(formatter, "decision {number:04}"),
            Kind::Question(number) => write!(formatter, "Q-{number}"),
            Kind::Register {
                year,
                month,
                day,
                minute,
                place,
            } => {
                write!(formatter, "D-{year:04}{month:02}{day:02}-{minute:04}")?;
                if place > 0 {
                    write!(formatter, "-{place}")?;
                }
                Ok(())
            }
            Kind::Row { milestone, number } => write!(formatter, "M{milestone}.{number}"),
            Kind::Requirement { area, number } => write!(formatter, "REQ-{area}-{number}"),
            Kind::Page(page) => formatter.write_str(page.path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Page, Reference};

    /// Verifies: REQ-ARG-9. Technique: partition (each kind, a register
    /// row with and without its place). Oracle: specification (the record's
    /// own spelling of each identifier).
    #[test]
    fn every_reference_is_written_as_the_record_writes_it() {
        const PAGE: Page = Page::new("concepts/how-atomos-speaks.md", "How atomos speaks");
        const CASES: [(Reference, &str); 7] = [
            (Reference::decision(57), "decision 0057"),
            (Reference::question(139), "Q-139"),
            (
                Reference::register(2026, 12, 23, 659, 4),
                "D-20261223-0659-4",
            ),
            (
                Reference::register(2026, 12, 29, 2331, 0),
                "D-20261229-2331",
            ),
            (Reference::row(4, 123), "M4.123"),
            (Reference::requirement("ARG", 9), "REQ-ARG-9"),
            (
                Reference::page("reference/commands.md", "Commands"),
                "reference/commands.md",
            ),
        ];
        for (reference, written) in CASES {
            assert_eq!(reference.to_string(), written);
        }
        assert_eq!(
            (PAGE.path(), PAGE.title()),
            ("concepts/how-atomos-speaks.md", "How atomos speaks")
        );
        assert_eq!(
            Reference::page("a.md", "A").as_page(),
            Some(Page::new("a.md", "A"))
        );
        assert_eq!(Reference::decision(57).as_page(), None);
    }

    /// Verifies: REQ-ARG-9. Technique: boundary (each bound of each form,
    /// on either side). Oracle: specification (a malformed identifier is
    /// no reference: the `const` function refuses it).
    #[test]
    fn a_malformed_identifier_is_refused_where_the_reference_is_built() {
        let refused = |build: fn()| std::panic::catch_unwind(build).is_err();
        assert!(refused(|| {
            let _built = Reference::decision(0);
        }));
        assert!(refused(|| {
            let _built = Reference::decision(10_000);
        }));
        assert!(!refused(|| {
            let _built = Reference::decision(9999);
        }));
        assert!(refused(|| {
            let _built = Reference::question(0);
        }));
        assert!(!refused(|| {
            let _built = Reference::question(1);
        }));
        assert!(refused(|| {
            let _built = Reference::row(3, 0);
        }));
        assert!(!refused(|| {
            let _built = Reference::row(3, 1);
        }));
        assert!(refused(|| {
            let _built = Reference::requirement("", 1);
        }));
        assert!(refused(|| {
            let _built = Reference::requirement("Arg", 1);
        }));
        assert!(refused(|| {
            let _built = Reference::requirement("ARG", 0);
        }));
        assert!(!refused(|| {
            let _built = Reference::requirement("ARG", 1);
        }));
    }

    /// Verifies: REQ-ARG-9. Technique: boundary (each bound of a register
    /// row's day and minute, and each part of a page's path, on either
    /// side). Oracle: specification (a date's and a minute's digits; a page
    /// a relative path within the manual to a Markdown file).
    #[test]
    fn a_malformed_register_row_or_page_is_refused_where_it_is_built() {
        let refused = |build: fn()| std::panic::catch_unwind(build).is_err();
        assert!(refused(|| {
            let _built = Reference::register(2026, 13, 1, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(2026, 0, 1, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(2026, 12, 0, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(2026, 12, 32, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(1999, 12, 31, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(10_000, 1, 1, 0, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(2026, 12, 31, 2400, 0);
        }));
        assert!(refused(|| {
            let _built = Reference::register(2026, 12, 31, 1260, 0);
        }));
        assert!(!refused(|| {
            let _built = Reference::register(2026, 12, 31, 2359, 9);
        }));
        assert!(refused(|| {
            let _built = Page::new("", "Empty");
        }));
        assert!(refused(|| {
            let _built = Page::new("/etc/passwd.md", "Root");
        }));
        assert!(refused(|| {
            let _built = Page::new("../outside.md", "Outside");
        }));
        assert!(refused(|| {
            let _built = Page::new("a/../b.md", "Up");
        }));
        assert!(refused(|| {
            let _built = Page::new("a b.md", "Space");
        }));
        assert!(refused(|| {
            let _built = Page::new("a\\b.md", "Backslash");
        }));
        assert!(refused(|| {
            let _built = Page::new("page.html", "Not Markdown");
        }));
        assert!(refused(|| {
            let _built = Page::new("page.md", "");
        }));
        assert!(!refused(|| {
            let _built = Page::new("a/b..c.md", "Dots in a name");
        }));
        assert!(!refused(|| {
            let _built = Page::new("a/..b.md", "Dots beginning a name");
        }));
        assert!(refused(|| {
            let _built = Page::new("a//b.md", "An empty part");
        }));
        assert!(refused(|| {
            let _built = Page::new("a/./b.md", "The same directory");
        }));
    }
}

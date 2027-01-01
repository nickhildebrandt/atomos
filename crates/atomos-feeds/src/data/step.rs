// SPDX-License-Identifier: Apache-2.0

//! What turns a program's lists into what it reads, and what holds each
//! list before.
//!
//! **Each list** is held, as it arrives, to the checks every list is held
//! to ([`checked`]): it is the form its kind is published in -- a filter
//! list in Adblock Plus's syntax, a list of dangerous sites names one a
//! line, 99 in 100 of them names or addresses -- never an error page
//! answered with a 200; it lists something;
//! and its count of entries stays within its row's bounds and does not
//! grow or vanish at once against the version kept
//! ([`crate::kept::within`]). A list that fails keeps its last good
//! version.
//!
//! **Each kind** has its steps ([`of`]): a typed compile step that turns
//! the set's lists of the kind into the files the program reads, and its
//! gate, which judges what was compiled against the set read now. They are
//! the blocks' that bring them -- the filter's by the block of the adopted
//! filter engine, the dangerous sites' by the block of the browser's
//! safety -- each registered in [`of`] by one line. A step that is red
//! keeps the last good set, and its word and its reason are said: nothing
//! is left out silently. Each step runs in the run of the machine that
//! reads the set -- in the fetcher's confined unit once the browser's
//! module (05-webmodule) makes it: no list is compiled anywhere else.

use std::path::Path;

use crate::data::catalogue::{Kind, Row};
use crate::kept::{self, Refusal};

/// A list of the set, as a step reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct List<'a> {
    /// Its row of the catalogue.
    pub row: &'static Row,
    /// Its text, as published.
    pub text: &'a str,
}

/// A file a step compiled, which the set holds beside the lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    /// Its name in the set: one component, as [`crate::data::set`] names
    /// them.
    pub name: String,
    /// What it holds.
    pub bytes: Vec<u8>,
}

atomos_error::error! {
    /// Why a step refuses the lists it was given, as the step says it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Failure {
        /// The lists do not compile: an engine that does not load them, a
        /// machine short of what compiling takes.
        #[error("they do not compile: {why}")]
        Uncompiled {
            /// Why, as a person reads it.
            why: String,
        },
        /// The gate refuses what was compiled against the set read now.
        #[error("its gate refuses what they compile to: {why}")]
        Refused {
            /// Why, as a person reads it.
            why: String,
        },
    }
}

atomos_error::error! {
    /// A step that refused the set it was given, named by the run by its
    /// [`Step::word`]: the step gives its failure alone.
    #[error("the step {step} is red: {failure}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Red {
        /// The step's word.
        pub step: &'static str,
        /// What failed.
        pub failure: Failure,
    }
}

/// A step of a kind's lists: what it compiles them to, and its gate.
pub trait Step: Sync {
    /// The word the log names it by.
    fn word(&self) -> &'static str;

    /// The lists of its kind, `lists`, compiled into the files the program
    /// reads.
    ///
    /// # Errors
    ///
    /// [`Failure::Uncompiled`] where they do not compile.
    fn compiled(&self, lists: &[List<'_>]) -> Result<Vec<Compiled>, Failure>;

    /// Whether `compiled` may take the place of the set read now, `before`
    /// -- none where no set is read yet: the gate.
    ///
    /// # Errors
    ///
    /// [`Failure::Refused`] where it may not.
    fn gated(&self, compiled: &[Compiled], before: Option<&Path>) -> Result<(), Failure>;
}

/// The steps of `kind`, in the order they run: each the block's that
/// brings it, registered here by one line. None yet: the set holds the
/// lists as published until a kind's first step is registered.
#[must_use]
pub fn of(kind: Kind) -> &'static [&'static dyn Step] {
    match kind {
        // The filter engine's compile and gate (the block 04-webfilter),
        // and the dangerous sites' set and its gate (05-websafety), each
        // its own arm once registered. A signed changeset is compiled by
        // its own kind's run ([`crate::data::signed`]), its attachments
        // beside its text: no step of lists of text reads it.
        Kind::Filter | Kind::DangerousSites | Kind::Changeset => &[],
    }
}

/// Where a run finds each kind's steps: [`of`] on a machine, a test's
/// stand-ins in a test.
pub type Register = fn(Kind) -> &'static [&'static dyn Step];

atomos_error::error! {
    /// Why a list is refused before any step reads it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unfit {
        /// Not in the form its kind is published in: an error page, another
        /// file.
        #[error("it is no {form}: it begins {begins:?}")]
        Form {
            /// The form its kind is published in.
            form: &'static str,
            /// Its first line, cut to 40 characters.
            begins: String,
        },
        /// No entry at all: a list cut to its header, or an empty answer.
        #[error("it lists nothing")]
        Empty,
        /// A list of names of which too many entries are neither a name nor
        /// an address: another file, a page of text.
        #[error("{named} of its {entries} entries are names or addresses, fewer than 99 in 100")]
        Unnamed {
            /// Its entries that are names or addresses.
            named: usize,
            /// Its entries.
            entries: usize,
        },

        /// More, or fewer, entries than its bounds allow.
        #[error(transparent)]
        Bounds(#[from] Refusal),
    }
}

/// How many entries `text`, a list of `row`'s, lists, held to the checks
/// every list is held to against `before`, the entries of the version
/// kept -- none where none is.
///
/// # Errors
///
/// [`Unfit`] where it is not its kind's form, lists nothing, or leaves its
/// bounds.
pub fn checked(row: &Row, text: &str, before: Option<usize>) -> Result<usize, Unfit> {
    let first = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    let formed = match row.kind {
        Kind::Filter => first.starts_with("[Adblock") || first.starts_with('!'),
        Kind::DangerousSites => !first.trim_start().starts_with('<'),
        Kind::Changeset => first.trim_start().starts_with('{'),
    };
    if !formed {
        return Err(Unfit::Form {
            form: row.kind.form(),
            begins: first.chars().take(40).collect(),
        });
    }
    let entries = entries(row.kind, text);
    if entries == 0 {
        return Err(Unfit::Empty);
    }
    if row.kind == Kind::DangerousSites {
        // A publisher's list holds a few entries no resolver reads -- an
        // address with a path, a name cut short -- which its step leaves
        // out; a file of something else holds hardly any name.
        let named = lines(row.kind, text).filter(|line| named(line)).count();
        if named.saturating_mul(100) < entries.saturating_mul(99) {
            return Err(Unfit::Unnamed { named, entries });
        }
    }
    kept::within(row.bounds(), before, entries)?;
    Ok(entries)
}

/// Whether `line`, an entry of a list of names, is a name or an address --
/// in a hosts file's form too, an address before the name.
fn named(line: &str) -> bool {
    let name = match line.split_once(char::is_whitespace) {
        Some((address, name)) if address.parse::<std::net::IpAddr>().is_ok() => name.trim(),
        _ => line,
    };
    crate::name::read(name).is_ok() || name.parse::<std::net::IpAddr>().is_ok()
}

/// How many entries `text`, a list of `kind`, lists: its lines that are
/// neither empty nor comments -- `!` and Adblock Plus's `[...]` header for
/// a filter list, `#` for a list of names.
#[must_use]
pub fn entries(kind: Kind, text: &str) -> usize {
    lines(kind, text).count()
}

/// The entries of `text`, a list of `kind`, each trimmed.
fn lines(kind: Kind, text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(move |line| match kind {
            Kind::Filter => !line.starts_with('!') && !line.starts_with('['),
            Kind::DangerousSites => !line.starts_with('#'),
            Kind::Changeset => true,
        })
}

#[cfg(test)]
mod tests {
    use super::{Kind, Unfit, checked, entries, of};
    use crate::data::catalogue::{self, Program};
    use crate::kept::Refusal;

    fn row(kind: Kind) -> &'static catalogue::Row {
        catalogue::ROWS
            .iter()
            .find(|row| row.kind == kind && row.program == Program::Web)
            .expect("a row of the kind")
    }

    /// Verifies: REQ-PROGDATA-3. Technique: partition. Oracle: specification.
    /// A list is counted by its entries, its comments and its header left out,
    /// in each kind's syntax. Inputs: equivalence classes. Judged by: Adblock
    /// Plus's filter syntax (`!` comments, the `[...]` header) and the hosts
    /// and domains lists' `#` comments.
    #[test]
    fn a_list_counts_its_entries_and_not_its_comments() {
        let filter = "[Adblock Plus 2.0]\n! Title: EasyList\n\n||ads.example^\n##.banner\n";
        assert_eq!(entries(Kind::Filter, filter), 2);
        let names = "# Phishing\n\nexample.test\n0.0.0.0 bad.test\n";
        assert_eq!(entries(Kind::DangerousSites, names), 2);
    }

    /// Verifies: REQ-PROGDATA-3. Technique: partition, boundary. Oracle: specification.
    /// An error page answered with a 200, a list cut to its header, a list of
    /// names that holds hardly any, and one that floods, grows or vanishes at
    /// once are each refused with their reason; a list in its form within its
    /// bounds is counted. Inputs: the classes of what is no list, and boundary
    /// values. Judged by: the module's checks, and [`crate::kept::within`]'s
    /// bounds.
    #[test]
    fn a_list_outside_its_form_or_its_bounds_is_refused() {
        let filter = row(Kind::Filter);
        assert_eq!(
            checked(filter, "<!DOCTYPE html>\n<p>Not found</p>\n", None),
            Err(Unfit::Form {
                form: "filter list in Adblock Plus's syntax",
                begins: "<!DOCTYPE html>".to_owned()
            })
        );
        assert_eq!(
            checked(filter, "[Adblock Plus 2.0]\n! Title: cut\n", None),
            Err(Unfit::Empty)
        );
        assert_eq!(checked(filter, "! a\n||ads.example^\n", None), Ok(1));
        let sites = row(Kind::DangerousSites);
        assert!(matches!(
            checked(sites, "  <html>", None),
            Err(Unfit::Form { .. })
        ));
        assert_eq!(checked(sites, "", None), Err(Unfit::Empty));
        let many = "a.test\n".repeat(sites.bounds().most + 1);
        assert!(matches!(
            checked(sites, &many, None),
            Err(Unfit::Bounds(Refusal::Flooded { .. }))
        ));
        let large = sites.bounds().usual * 2;
        let half = "a.test\n".repeat(large / 2);
        assert!(matches!(
            checked(sites, &half, Some(large)),
            Err(Unfit::Bounds(Refusal::Vanished { .. }))
        ));
        assert_eq!(checked(sites, &half, Some(large / 2 + 1)), Ok(large / 2));
        assert_eq!(Unfit::Empty.to_string(), "it lists nothing");
        // A list of names is names and addresses, but for a few entries no
        // resolver reads (Phishing.Database's, recorded 2026-12-28: 100 of
        // 393 387); a page of text is not.
        let mut names = "a.test\n192.0.2.1\n0.0.0.0 bad.test\n".repeat(33);
        names.push_str("2001:db8::1 http://a.test/index.php?id=1\n");
        assert_eq!(checked(sites, &names, None), Ok(100));
        names.push_str("%20a.test\n");
        assert_eq!(
            checked(sites, &names, None),
            Err(Unfit::Unnamed {
                named: 99,
                entries: 101
            })
        );
        let page = "Service Unavailable\nThe server is temporarily busy.\n";
        assert_eq!(
            checked(sites, page, None).map_err(|unfit| unfit.to_string()),
            Err("0 of its 2 entries are names or addresses, fewer than 99 in 100".to_owned())
        );
    }

    /// Verifies: REQ-PROGDATA-3, REQ-REVOCATION-15. Technique: partition. Oracle: specification.
    /// A signed changeset is no list of text: no step of lists compiles it,
    /// its own kind's run does, and its text is a JSON object or no
    /// changeset at all -- an error page is refused as one before its
    /// signature is asked. Inputs: the changeset kind's row, an error page
    /// and a changeset's first line. Judged by: Remote Settings' changeset,
    /// one JSON object.
    #[test]
    fn a_signed_changeset_is_compiled_by_no_step_of_lists() {
        assert!(of(Kind::Changeset).is_empty());
        let onecrl = catalogue::row(Program::Revocation, "onecrl").expect("a row");
        assert_eq!(onecrl.kind, Kind::Changeset);
        assert_eq!(
            checked(onecrl, "<html><body>Bad gateway</body></html>", None),
            Err(Unfit::Form {
                form: "changeset of Remote Settings, signed, with its attachments",
                begins: "<html><body>Bad gateway</body></html>".to_owned()
            })
        );
        assert_eq!(
            checked(onecrl, "{\"changes\": [], \"timestamp\": 1}\n", None),
            Ok(1)
        );
        assert_eq!(entries(Kind::Changeset, "{}\n\n{}\n"), 2);
    }
}

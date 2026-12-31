// SPDX-License-Identifier: Apache-2.0

//! The watch's date trigger (decision 0412 point 3): a dated fact -- an
//! expiry, a renew-before day, a series' end, a departure's day, a
//! contract's end, a look or a check that lasts a while -- opens a work
//! item at its lead before the day it lapses, due then, and its deadline is
//! the day before it lapses: overdue on that day.
//!
//! Each fact's class has one lead ([`Fact::lead`]), the brief's and the
//! owner's numbers: a departure 14 days, the toolchain's rule made general
//! (decision 0412 point 6); a certificate 60 days (Q-162); a trust anchor's
//! transition six months; a series' end twelve months; a contract 60 days;
//! the release index's expiry 7 days (the brief watchall item 6, its 30
//! days the owner's, D-20261227-2253-10); and a look or a check that
//! lasts a while 14 days, as a departure.
//!
//! The facts the watch reads itself are here: each row of the register of
//! technology choices, looked at again within
//! [`technology_register::LOOK_DAYS`] days (D-20261224-0545-5), and each
//! module's page that says how it is cut to atomos, checked again within
//! half a year (§12e, C-DOCS-7): no gate refuses either for its age. The
//! register of parts gives the others
//! (the blocks watchall2 and lifetimes), and the published release index
//! its expiry once one is published (the block releaseindex).

use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::documents::{self, Checked};
use atomos_conformance::technology_register::{self, Look};
use jiff::Span;
use jiff::civil::Date;

use super::items::{Found, Key, Part, Trigger, Urgency};
use super::upstreams::Unread;

/// The class of a dated fact: what its lead is, and the kind of part it is
/// a fact of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fact {
    /// A dated exception's day (`until:` of a list's row).
    Departure,
    /// A certificate's expiry or renew-before day.
    Certificate,
    /// A trust anchor's transition: a root, a Secure Boot key, a release
    /// key's successor taking over.
    TrustAnchor,
    /// The day an upstream series stops being fixed.
    SeriesEnd,
    /// A contract's end: a rented machine, the web space, the domain.
    Contract,
    /// The release index's expiry: the owner signs it again before.
    IndexExpiry,
    /// A row of the register of technology choices, looked at again.
    Look,
    /// A module's page, its cut to atomos checked again (§12e).
    Recheck,
}

impl Fact {
    /// How long before the day the fact lapses its item opens.
    #[must_use]
    pub fn lead(self) -> Span {
        match self {
            Self::Departure | Self::Look | Self::Recheck => Span::new().days(14),
            Self::Certificate | Self::Contract => Span::new().days(60),
            Self::TrustAnchor => Span::new().months(6),
            Self::SeriesEnd => Span::new().months(12),
            Self::IndexExpiry => Span::new().days(7),
        }
    }

    /// The kind of part it is a fact of (`docs/upkeep/README.md`, "The
    /// seven kinds"): a technology chosen and a module's cut are sources'.
    #[must_use]
    pub const fn part(self) -> Part {
        match self {
            Self::Departure => Part::Departure,
            Self::Certificate | Self::TrustAnchor | Self::IndexExpiry => Part::Credential,
            Self::SeriesEnd | Self::Look | Self::Recheck => Part::Source,
            Self::Contract => Part::Service,
        }
    }
}

/// A dated fact: its class, where it stands and what it names, the first
/// day it has lapsed, and the work it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dated {
    /// Its class.
    pub fact: Fact,
    /// Where it stands: a file of the checkout, or a part's place.
    pub place: String,
    /// What it names there.
    pub subject: String,
    /// The first day it has lapsed.
    pub lapses: Date,
    /// The work, in a line.
    pub what: String,
}

impl Dated {
    /// The day its item is due: its lead before it lapses.
    #[must_use]
    pub fn due(&self) -> Date {
        self.lapses
            .checked_sub(self.fact.lead())
            .unwrap_or(Date::MIN)
    }

    /// Its item on `today`: none before its lead.
    #[must_use]
    pub fn found(&self, today: Date) -> Option<Found> {
        let due = self.due();
        (due <= today).then(|| Found {
            key: Key::new(&self.place, &self.subject, &self.lapses.to_string()),
            part: self.fact.part(),
            trigger: Trigger::Date {
                lapses: self.lapses,
            },
            urgency: Urgency::Routine,
            due,
            what: self.what.clone(),
        })
    }
}

/// The source the watch names the register by, in the days it was read.
pub const LOOKS: &str = "the register of technology choices";

/// The source the watch names the modules' pages by.
pub const CHECKS: &str = "the modules' pages cut to atomos";

/// Each row of the register of technology choices the checkout at `root`
/// holds, as a dated fact: looked at again before
/// [`technology_register::LOOK_DAYS`] days have passed.
///
/// # Errors
///
/// [`Unread`]: the page could not be read, or its register is out of its
/// form -- which every gate refuses, so that only a checkout never gated
/// meets it.
pub fn looks(root: &Path) -> Result<Vec<Dated>, Unread> {
    let register = technology_register::REGISTER;
    let page = match std::fs::read(root.join(register)) {
        Ok(page) => Some(page),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(Unread::new(LOOKS, atomos_error::said(&error))),
    };
    let looks = technology_register::looks(page.as_deref())
        .map_err(|unread| Unread::new(LOOKS, atomos_error::said(&unread)))?;
    Ok(looks.iter().map(look).collect())
}

/// A row's look, as a dated fact.
fn look(look: &Look) -> Dated {
    Dated {
        fact: Fact::Look,
        place: technology_register::REGISTER.to_owned(),
        subject: format!("{}: {}", look.layer, look.choice),
        lapses: look.lapses().date(),
        what: format!(
            "{}:{}: {}, \"{}\", last looked at on {}: look at it again against the newest \
             stable state of the art and write the day (D-20261224-0545-5)",
            technology_register::REGISTER,
            look.line,
            look.layer,
            look.choice,
            look.looked
        ),
    }
}

/// Each module's page in scope of §12e the checkout at `root` holds, as a
/// dated fact: checked against its sources again within half a year. The
/// pages and the modules' sources are read as the rule C-DOCS-7 reads them
/// ([`documents::checked`]); a page the rule cannot read has no day, and
/// is the docs stage's to refuse.
///
/// # Errors
///
/// [`Unread`]: a file beneath the modules' sources or pages could not be
/// read, or the rule can read neither -- none there, or a source that is no
/// Rust.
pub fn checks(root: &Path) -> Result<Vec<Dated>, Unread> {
    let unread = |error: std::io::Error| Unread::new(CHECKS, atomos_error::said(&error));
    let mut tree = Tree::new();
    for place in documents::CUT_PLACES {
        let mut paths = Vec::new();
        walked(&root.join(place), place, &mut paths)?;
        for path in paths {
            let bytes = std::fs::read(root.join(&path)).map_err(unread)?;
            tree.insert(path, bytes);
        }
    }
    let checked = documents::checked(&tree).map_err(|findings| {
        let said = findings
            .iter()
            .map(|finding| format!("{}: {}", finding.path, finding.message))
            .collect::<Vec<_>>()
            .join("; ");
        Unread::new(CHECKS, said)
    })?;
    Ok(checked.iter().map(check).collect())
}

/// Every regular file beneath `directory`, which is `prefix` from the
/// checkout's root, by its path from there, into `paths`; none where the
/// directory is not there.
fn walked(directory: &Path, prefix: &str, paths: &mut Vec<String>) -> Result<(), Unread> {
    let unread = |error: std::io::Error| Unread::new(CHECKS, atomos_error::said(&error));
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(unread(error)),
    };
    for entry in entries {
        let entry = entry.map_err(unread)?;
        let kind = entry.file_type().map_err(unread)?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let path = format!("{}/{name}", prefix.trim_end_matches('/'));
        if kind.is_dir() {
            walked(&entry.path(), &path, paths)?;
        } else if kind.is_file() {
            paths.push(path);
        }
    }
    Ok(())
}

/// A page's check, as a dated fact.
fn check(checked: &Checked) -> Dated {
    Dated {
        fact: Fact::Recheck,
        place: checked.page.clone(),
        subject: "Cut to atomos".to_owned(),
        lapses: checked.lapses().date(),
        what: format!(
            "{} was last checked against its sources on {}: check it again against its sources, \
             its distribution and the recognised guides, measure it, and write the day (\u{a7}12e)",
            checked.page, checked.checked
        ),
    }
}

#[cfg(test)]
mod tests {
    //! Each fact's lead at its boundaries -- the day before its item opens,
    //! the day it opens, and the days about the day it lapses -- through
    //! the day handed in, the watch's clock; and the facts the watch reads
    //! itself, from a checkout of the test's own. The oracle is the brief
    //! watchall's leads and decision 0412 point 3.

    use std::path::Path;

    use jiff::civil::{Date, date};

    use super::{CHECKS, Dated, Fact, LOOKS, checks, looks};
    use crate::watch::items::{Part, Trigger};

    fn dated(fact: Fact, lapses: Date) -> Dated {
        Dated {
            fact,
            place: "p".to_owned(),
            subject: "s".to_owned(),
            lapses,
            what: "w".to_owned(),
        }
    }

    /// Verifies: REQ-DEP-291.
    /// Technique: boundary -- each class's item none the day before its
    /// lead, open on the day its lead begins and the day after, due on
    /// that day, its deadline the day before the fact lapses; the kind of
    /// part each is of.
    #[test]
    fn a_dated_fact_opens_its_item_at_its_lead_and_is_due_the_day_before_it_lapses() {
        let lapses = date(2100, 7, 1);
        for (fact, opens, part) in [
            (Fact::Departure, date(2100, 6, 17), Part::Departure),
            (Fact::Look, date(2100, 6, 17), Part::Source),
            (Fact::Recheck, date(2100, 6, 17), Part::Source),
            (Fact::Certificate, date(2100, 5, 2), Part::Credential),
            (Fact::Contract, date(2100, 5, 2), Part::Service),
            (Fact::TrustAnchor, date(2100, 1, 1), Part::Credential),
            (Fact::SeriesEnd, date(2099, 7, 1), Part::Source),
            (Fact::IndexExpiry, date(2100, 6, 24), Part::Credential),
        ] {
            let fact = dated(fact, lapses);
            assert_eq!(fact.due(), opens, "{fact:?}");
            let before = opens.yesterday().expect("a day");
            assert_eq!(fact.found(before), None, "{fact:?}");
            for day in [opens, opens.tomorrow().expect("a day"), lapses] {
                let found = fact.found(day).expect("open");
                assert_eq!(
                    (found.due, found.part, found.trigger),
                    (opens, part, Trigger::Date { lapses }),
                    "{fact:?}"
                );
                assert_eq!(found.key.release, "2100-07-01");
            }
        }
        // A fact whose lead reaches before the calendar is due from its
        // first day.
        assert_eq!(dated(Fact::SeriesEnd, Date::MIN).due(), Date::MIN);
    }

    fn written(root: &Path, files: &[(&str, &str)]) {
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
    }

    /// Verifies: REQ-DEP-291.
    /// Technique: scenario -- a checkout's register of technology choices
    /// and a module's page cut to atomos, each read as a dated fact lapsing
    /// the day after its look or check has lasted (60 days, 183 days); a
    /// register or modules not there, a register out of its form, and a
    /// place of pages that is a file, unread.
    #[test]
    fn the_register_s_looks_and_the_pages_checks_are_dated_facts() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        // No register is no register read, and no modules' sources or
        // pages none read: never read as nothing due.
        assert_eq!(looks(root).expect_err("not there").what, LOOKS);
        assert_eq!(checks(root).expect_err("not there").what, CHECKS);
        written(
            root,
            &[
                (
                    "docs/planning/performance.md",
                    "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
                     compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | \
                     --- | --- |\n| Build | rust-lld | Q-1 | GNU ld | none | 2026-12-24 |\n",
                ),
                (
                    "crates/atomos-modules/src/kiosk.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
                ),
                (
                    "docs/modules/kiosk.md",
                    "## Cut to atomos\n\nRead [the guide](https://example.org/guide), measured \
                     in [0001](../measurements/0001-kiosk.md).\n\n**Checked:** 2026-10-17\n",
                ),
            ],
        );
        let looked = looks(root).expect("read");
        assert_eq!(looked.len(), 1);
        assert_eq!(
            (
                looked[0].fact,
                looked[0].place.as_str(),
                looked[0].subject.as_str(),
                looked[0].lapses
            ),
            (
                Fact::Look,
                "docs/planning/performance.md",
                "Build: rust-lld",
                date(2027, 2, 23)
            )
        );
        assert!(
            looked[0].what.starts_with(
                "docs/planning/performance.md:5: Build, \"rust-lld\", last looked at on 2026-12-24"
            ),
            "{}",
            looked[0].what
        );
        let checked = checks(root).expect("read");
        assert_eq!(
            checked
                .iter()
                .map(|one| (one.fact, one.place.as_str(), one.lapses))
                .collect::<Vec<_>>(),
            [(Fact::Recheck, "docs/modules/kiosk.md", date(2027, 4, 19))]
        );
        written(root, &[("docs/planning/performance.md", "# Performance\n")]);
        let unread = looks(root).expect_err("out of its form");
        assert_eq!(unread.what, LOOKS);
        std::fs::remove_dir_all(root.join("docs/modules")).expect("removed");
        written(root, &[("docs/modules", "a file")]);
        assert_eq!(checks(root).expect_err("no place").what, CHECKS);
    }

    /// Verifies: REQ-DEP-291.
    /// Technique: partition -- beneath the modules' sources, a file in a
    /// directory below, a link, and a name that is no text: the first read,
    /// the others passed over, the page still read; a register that is a
    /// directory, unread.
    #[test]
    fn the_modules_are_walked_whole_and_a_register_not_a_file_is_unread() {
        use std::os::unix::ffi::OsStrExt as _;
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        written(
            root,
            &[
                (
                    "crates/atomos-modules/src/kiosk/mod.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
                ),
                (
                    "docs/modules/kiosk.md",
                    "## Cut to atomos\n\nRead [the guide](https://example.org/guide), measured \
                     in [0001](../measurements/0001-kiosk.md).\n\n**Checked:** 2026-10-17\n",
                ),
            ],
        );
        let sources = root.join("crates/atomos-modules/src");
        std::os::unix::fs::symlink("kiosk/mod.rs", sources.join("link.rs")).expect("linked");
        std::fs::write(
            sources.join(std::ffi::OsStr::from_bytes(b"\xff.rs")),
            "fn {\n",
        )
        .expect("written");
        // The module beneath a directory is the one source read, and its
        // page with it; the name of no text, which is no Rust either, is
        // passed over as the link is -- read, it would be refused.
        let checked = checks(root).expect("read");
        assert_eq!(
            checked
                .iter()
                .map(|one| one.place.as_str())
                .collect::<Vec<_>>(),
            ["docs/modules/kiosk.md"]
        );
        std::fs::create_dir_all(root.join(super::technology_register::REGISTER)).expect("made");
        assert_eq!(looks(root).expect_err("a directory").what, LOOKS);
    }
}

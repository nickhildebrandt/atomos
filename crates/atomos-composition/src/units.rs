// SPDX-License-Identifier: Apache-2.0

//! Units and drop-ins, written (decision 0275 points 1 to 3, amended
//! 2026-12-26; roadmap M3.142): the one writer of a unit's and a drop-in's
//! text, which the realisers of the kinds [`Unit`](crate::resource::Unit)
//! and [`DropIn`](crate::resource::DropIn) share, each in its own module
//! `realiser_<kind>` ([`crate::realisers`]). Both reach this module, so a
//! change to how a unit is written moves both their epochs, and the
//! enablement's realiser, which writes no text, reaches it not.
//!
//! | Kind | Entry | Where |
//! |---|---|---|
//! | [`Unit`](crate::resource::Unit) | its file | `/etc/systemd/system/<unit>` |
//! | [`DropIn`](crate::resource::DropIn) | its file | `<target's directory>/<name>.conf` |
//!
//! **One writer of a unit's text** ([`unit_text`]): its sections in one order --
//! `[Unit]` first, `[Install]` last, every other by name between --, each
//! directive `Name=value` in the order it was declared, an identifier a
//! value names ([`Piece::Uid`], [`Piece::Gid`]) the number the accounts'
//! owner gave it; its text said as it is, every `%` doubled -- systemd reads
//! `%n` as the unit's name when it loads it -- and every `$` of a command
//! line, which systemd expands when it starts it
//! ([`escaping::literal`](crate::escaping::literal), the builder's own
//! escaping). A value ending in a backslash, which systemd would join
//! to the next line (systemd.syntax(7)), cannot be declared: no
//! [`Line`](atomos_objects::Line) ends in one. What systemd would ignore is
//! refused, never written: a directive the shipped systemd does not read in
//! its section (`atomos_program_manifest::facts::systemd_knows`, its own
//! `--dump-configuration-items`), and a section the unit's type does not
//! read, which systemd ignores with a warning
//! (systemd.unit(5)): a unit's `[Unit]`, its type's own section
//! (`[Service]` for a service) and `[Install]`; a drop-in's the same but
//! `[Install]`, which `systemctl` reads from the unit's own file alone; a
//! udev link file's `[Match]`, `[Link]` and `[SR-IOV]` (systemd.link(5)).
//! A daemon's sections are its own, each named by its manual, and taken as
//! declared. What a drop-in may not say beyond that is its realiser's to
//! refuse, and an enablement, which writes no text, is its own realiser's
//! alone.
//!
//! **The baseline is the base module's** (decision 0275, amended
//! 2026-12-26: what a base module decides stays in the base module): the
//! systemd base module alone declares these kinds, so that a service's
//! walls are its program's manifest's (`atomos_program_manifest::Walls`),
//! compiled by its constructor into the sections its unit is declared with
//! -- a constructor roadmap M3.325 owes, units being written as text
//! until it: no unit is realised from these kinds yet --, and what a drop-in
//! may change of them is decided where the claims are derived: the unit
//! writes alone what its walls say, whom it runs as, the code it runs and
//! every widening list, said or not
//! ([`Resource::footprint`](crate::Resource::footprint)). A realiser
//! writes what was declared, so that a unit's bytes are a function of its
//! resource and the identifiers it names, and nothing else.
//!
//! No file is read here and nothing is written: a realiser returns the
//! [`Patch`](crate::realise::Patch), and the engine lays it.

use std::fmt::Write as _;

use atomos_objects::{DirectiveName, Name, SectionName};
use atomos_program_manifest::facts;

use crate::declaration::executed;
use crate::escaping;
use crate::realise::{Body, Entry, Refusal, View};
use crate::resource::{Mode, Piece, Sections, Value};

/// The section systemd reads first, written first.
pub(crate) const FIRST: &str = "Unit";

/// The section only `systemctl` reads, written last.
pub(crate) const INSTALL: &str = "Install";

/// Every section of `sections` that `reads` takes, or the first it does
/// not.
pub(crate) fn read(sections: &Sections, reads: impl Fn(&str) -> bool) -> Result<(), &SectionName> {
    sections
        .keys()
        .find(|section| !reads(section.text()))
        .map_or(Ok(()), Err)
}

/// Why a unit's or a drop-in's sections cannot be written as declared.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsayable {
    /// A directive the systemd every image ships does not read in its
    /// section: it would warn in the journal and run the unit without it.
    #[error(
        "{} reads no {directive}= in [{section}], and would run the unit without it (systemd \
         --dump-configuration-items)",
        facts::SYSTEMD
    )]
    Unread {
        /// The section.
        section: SectionName,
        /// The directive.
        directive: DirectiveName,
    },
    /// An account a value names whose identifier the composition has none
    /// of.
    #[error("no account {0} to name the user identifier of")]
    NoAccount(Name),
    /// A group a value names whose identifier the composition has none of.
    #[error("no group {0} to name the group identifier of")]
    NoGroup(Name),
}

/// Every directive of `sections` one the systemd every image ships reads
/// in its section ([`facts::systemd_knows`], its own
/// `--dump-configuration-items`): systemd reads a directive it does not
/// know as a warning in the journal and runs the unit without it, so that
/// a wall said by a directive newer than the shipped systemd would be
/// missing with no error at all.
///
/// # Errors
///
/// [`Unsayable::Unread`], naming the first directive it does not read.
pub(crate) fn known(sections: &Sections) -> Result<(), Unsayable> {
    for (section, directives) in sections {
        if let Some((directive, _)) = directives
            .iter()
            .find(|(directive, _)| !facts::systemd_knows(section.text(), directive.text()))
        {
            return Err(Unsayable::Unread {
                section: section.clone(),
                directive: directive.clone(),
            });
        }
    }
    Ok(())
}

/// The refusal of a section systemd ignores where `what` puts it.
pub(crate) fn ignored(what: &str, section: &SectionName) -> Refusal {
    let why = match section.text() {
        INSTALL => "; systemctl reads [Install] from the unit's own file alone",
        _ => "",
    };
    Refusal::Unmet(format!(
        "{what}: systemd ignores a section [{section}] there (systemd.unit(5)){why}"
    ))
}

/// The refusal `why` of `what`.
pub(crate) fn said(what: &str, why: &Unsayable) -> Refusal {
    Refusal::Unmet(format!("{what}: {why}"))
}

/// A file of the system's configuration holding `text`.
pub(crate) fn file(text: String) -> Entry {
    Entry {
        body: Body::File(text.into_bytes()),
        mode: Mode::READ_BY_ALL,
        uid: 0,
        gid: 0,
    }
}

/// The text of a unit's or a drop-in's `sections`: `[Unit]` first,
/// `[Install]` last and every other by name between, a blank line before
/// each but the first; each directive `Name=value` in its declared order,
/// each identifier a value names the number the composition gave it.
///
/// # Errors
///
/// [`Unsayable::NoAccount`] and [`Unsayable::NoGroup`]: a value names an
/// account or a group the composition has none of.
pub fn unit_text(sections: &Sections, view: &mut dyn View) -> Result<String, Unsayable> {
    let mut ordered: Vec<_> = sections.iter().collect();
    ordered.sort_by_key(|(section, _)| match section.text() {
        FIRST => (0, *section),
        INSTALL => (2, *section),
        _ => (1, *section),
    });
    let mut out = String::new();
    for (n, (section, directives)) in ordered.into_iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let _ = writeln!(out, "[{section}]");
        for (directive, value) in directives {
            let value = said_value(value, executed(section.text(), directive.text()), view)?;
            let _ = writeln!(out, "{directive}={value}");
        }
    }
    Ok(out)
}

/// `value` as a unit says it: its text said as it is
/// ([`escaping::literal`]: every `%` doubled, and every `$` of a command
/// line, `expanded`), and each identifier's number.
fn said_value(value: &Value, expanded: bool, view: &mut dyn View) -> Result<String, Unsayable> {
    let mut out = String::new();
    for piece in &value.0 {
        match piece {
            Piece::Text(line) => out.push_str(&escaping::literal(line.text(), expanded)),
            Piece::Uid(account) => {
                let ids = view
                    .account(account)
                    .ok_or_else(|| Unsayable::NoAccount(account.clone()))?;
                let _ = write!(out, "{}", ids.uid);
            }
            Piece::Gid(group) => {
                let gid = view
                    .group(group)
                    .ok_or_else(|| Unsayable::NoGroup(group.clone()))?;
                let _ = write!(out, "{gid}");
            }
        }
    }
    Ok(out)
}

// SPDX-License-Identifier: Apache-2.0

//! The unit's realiser (decision 0275 points 1 to 3; roadmap M3.142,
//! M3.325): a unit's file beside the units written for the machine,
//! `/etc/systemd/system/<unit>`, `0644`, `root`'s, said typed
//! ([`Body::Unit`]) -- its sections in one order, `[Unit]` first,
//! `[Install]` last and every other by name between, each directive in the
//! order it was declared, each identifier a value names the number the
//! accounts' owner gave it. It renders no text: the unit module of
//! `atomos-modules`, the base module that owns the kind, renders and writes
//! every unit (M3.340, the coordinator's ruling (c) of 2026-12-30 on
//! C-HARDENING-2), when what is realised is laid.
//!
//! **A value is systemd's own text** (the coordinator's ruling (B) of
//! 2026-12-30): what the unit module's one quoting says
//! (`atomos_unit_file::written`'s `literal`, `quoted`, `listed`,
//! `command_line`), a meant `%` already `%%` and a command line's meant `$`
//! already `$$`. This realiser doubles nothing, so that a value is quoted
//! once, by one compiler; it refuses what systemd would read otherwise
//! than declared, by the leaf's own readers: a specifier systemd does not
//! know ([`atomos_unit_file::unknown_specifier`]), a command line's word
//! systemd does not read as written -- a quote never closed, an escape it
//! does not decode ([`atomos_unit_file::command::word`]) --, and a value
//! the text cannot carry, a blank at an end among them
//! ([`atomos_unit_file::written::unsayable`]).
//!
//! What systemd would ignore is refused, never written: a section the
//! unit's type does not read, which systemd ignores with a warning
//! (systemd.unit(5)) -- a unit's `[Unit]`, its type's own section and
//! `[Install]` --, and a directive the shipped systemd does not read in its
//! section (`atomos_program_manifest::facts::systemd_knows`, its own
//! `--dump-configuration-items`). A scope, which its manager makes at run
//! time, has no file to write, and an instance of a template is written as
//! its template: the machine's units are written by their own names, which
//! an instance's enablement and drop-ins read, so that what one instance
//! needs of its own is a drop-in over it (the coordinator's ruling of
//! 2026-12-28 on the review of unitresources2, finding 3).

use std::fmt::Write as _;

use atomos_objects::{Name, SectionName, UnitType};
use atomos_program_manifest::facts;
use atomos_unit_file::command;
use atomos_unit_file::command::Unread;
use atomos_unit_file::written::{Part, Unsaid, unsayable};

use crate::declaration::executed;
use crate::realise::{Body, Entry, Patch, Refusal, View};
use crate::resource::{Mode, Piece, Sections, Unit, Value};

/// The section systemd reads first, written first.
const FIRST: &str = "Unit";

/// The section only `systemctl` reads, written last.
const INSTALL: &str = "Install";

/// Why a unit's text cannot say a directive as it was declared.
#[derive(Debug, thiserror::Error)]
enum Unsayable {
    /// The shipped systemd reads no such directive in that section.
    #[error(
        "{} reads no {directive}= in [{section}], and would run the unit without it \
         (systemd --dump-configuration-items)",
        facts::SYSTEMD
    )]
    Unknown {
        /// The section.
        section: SectionName,
        /// The directive.
        directive: String,
    },
    /// The composition has no account of that name.
    #[error("no account {0} to name the user identifier of")]
    NoAccount(Name),
    /// The composition has no group of that name.
    #[error("no group {0} to name the group identifier of")]
    NoGroup(Name),
    /// The value holds what the text cannot carry.
    #[error("{}, which a unit's text cannot carry as it is", atomos_error::said(.0))]
    Uncarried(Unsaid),
    /// The value holds a specifier systemd does not know.
    #[error(
        "{directive}={value} says {specifier}, which systemd reads as no specifier it knows and \
         refuses to load: a percent sign is said %% (systemd.unit(5), \"Specifiers\")"
    )]
    Specifier {
        /// The directive.
        directive: String,
        /// The value, as said.
        value: String,
        /// The specifier.
        specifier: String,
    },
    /// A word of the command line systemd reads otherwise than written.
    #[error(
        "{directive}={value}: {}, which systemd reads otherwise than written \
         (systemd.syntax(7), \"Quoting\")",
        atomos_error::said(.unread)
    )]
    Quoting {
        /// The directive.
        directive: String,
        /// The value, as said.
        value: String,
        /// What systemd reads otherwise.
        unread: Unread,
    },
}

/// The entry `unit` adds to the tree: its file, typed.
///
/// # Errors
///
/// [`Refusal::Unmet`], naming the unit, for a scope, an instance of a
/// template, a section its type does not read, a directive the shipped
/// systemd does not read in its section, an identifier the composition does
/// not have, and a value systemd would read otherwise than declared.
pub(crate) fn realise(unit: &Unit, view: &mut dyn View) -> Result<Patch, Refusal> {
    let refused = |why: String| Refusal::Unmet(format!("{}: {why}", unit.name));
    let kind = unit.name.kind();
    if kind == UnitType::Scope {
        return Err(refused(
            "a scope is made by its manager at run time and has no unit file (systemd.scope(5))"
                .to_owned(),
        ));
    }
    let template = unit.name.file();
    if template != unit.name {
        return Err(refused(format!(
            "an instance is made from its template's file, {template}, which the machine \
             writes; what this instance needs of its own is a drop-in over it"
        )));
    }
    if let Some(section) = unit.sections.keys().find(|section| {
        let section = section.text();
        section != FIRST && section != INSTALL && kind.section() != Some(section)
    }) {
        return Err(refused(format!(
            "systemd ignores a section [{section}] there (systemd.unit(5))"
        )));
    }
    let parts = typed(&unit.sections, view).map_err(|why| refused(why.to_string()))?;
    Patch::new().with(
        unit.path(),
        Entry {
            body: Body::Unit(parts),
            mode: Mode::READ_BY_ALL,
            uid: 0,
            gid: 0,
        },
    )
}

/// `sections` in the order a unit's file has them -- `[Unit]` first,
/// `[Install]` last, every other by name between --, each directive in its
/// declared order, its value said.
///
/// # Errors
///
/// [`Unsayable`]: a directive the shipped systemd does not read in its
/// section, an identifier the composition does not have, or a value
/// systemd would read otherwise ([`said`]).
fn typed(sections: &Sections, view: &mut dyn View) -> Result<Vec<Part>, Unsayable> {
    let mut ordered: Vec<(&SectionName, _)> = sections.iter().collect();
    ordered.sort_by_key(|(section, _)| match section.text() {
        FIRST => (0, *section),
        INSTALL => (2, *section),
        _ => (1, *section),
    });
    let mut parts = Vec::with_capacity(ordered.len());
    for (section, directives) in ordered {
        let mut part = Part::new(section.text());
        for (directive, value) in directives {
            if !facts::systemd_knows(section.text(), directive.text()) {
                return Err(Unsayable::Unknown {
                    section: (*section).clone(),
                    directive: directive.text().to_owned(),
                });
            }
            let text = said(section.text(), directive.text(), value, view)?;
            part.directive(directive.text(), text);
        }
        parts.push(part);
    }
    Ok(parts)
}

/// `value` of `directive` in `[section]` as the unit's text says it: its
/// text as declared, each identifier's number -- or why systemd would read
/// it otherwise than declared: a specifier it does not know, a command
/// line's word it does not read as written, a value the text cannot carry.
///
/// # Errors
///
/// [`Unsayable`], naming the directive.
fn said(
    section: &str,
    directive: &str,
    value: &Value,
    view: &mut dyn View,
) -> Result<String, Unsayable> {
    let mut out = String::new();
    for piece in &value.0 {
        match piece {
            Piece::Text(line) => out.push_str(line.text()),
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
    if let Some(unsaid) = unsayable(directive, &out) {
        return Err(Unsayable::Uncarried(unsaid));
    }
    if let Some(specifier) = atomos_unit_file::unknown_specifier(&out) {
        return Err(Unsayable::Specifier {
            directive: directive.to_owned(),
            value: out,
            specifier,
        });
    }
    if executed(section, directive) {
        let mut rest = out.as_str();
        loop {
            match command::word(&mut rest) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(unread) => {
                    return Err(Unsayable::Quoting {
                        directive: directive.to_owned(),
                        value: out.clone(),
                        unread,
                    });
                }
            }
        }
    }
    Ok(out)
}

// SPDX-License-Identifier: Apache-2.0

//! Units, drop-ins and enablements, realised (decision 0275 points 1 to 3,
//! amended 2026-12-26; roadmap M3.142): the realisers of the kinds
//! [`Unit`], [`DropIn`] and [`Enablement`], each a [`Realiser`] that reads
//! the composition through its [`View`] alone.
//!
//! | Kind | Entry | Where |
//! |---|---|---|
//! | [`Unit`] | its file | `/etc/systemd/system/<unit>` |
//! | [`DropIn`] | its file | `<target's directory>/<name>.conf` |
//! | [`Enablement`] | a link to the unit's file by its absolute path, as `systemctl enable`, `add-wants`, `add-requires` and `mask` make it | `<by>.wants/`, `<by>.requires/`, the alias, or the unit's own name to `/dev/null` |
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
//! [`Line`](crate::Line) ends in one. What systemd would ignore is refused,
//! never written: a directive the shipped systemd does not read in its
//! section (`atomos_program_manifest::facts::systemd_knows`, its own
//! `--dump-configuration-items`), and a section the unit's type does not
//! read, which systemd ignores with a warning
//! (systemd.unit(5)): a unit's `[Unit]`, its type's own section
//! (`[Service]` for a service) and `[Install]`; a drop-in's the same but
//! `[Install]`, which `systemctl` reads from the unit's own file alone; a
//! udev link file's `[Match]`, `[Link]` and `[SR-IOV]` (systemd.link(5)).
//! A daemon's sections are its own, each named by its manual, and taken as
//! declared.
//!
//! **A drop-in reaches no further than its claims** ([`DropInRealiser`]):
//! one over every unit whose name begins alike (`foo-.service.d`, which
//! systemd reads for `foo-bar.service` too) is refused, as is one over an
//! instance of a template the machine's own unit writes -- its claims name
//! the instance, and the template's unit claims under its own name --, and
//! one that empties a list whose entries narrow the unit
//! (`IPAddressDeny=`), which would undo every other resource's entries.
//! Over a unit another resource writes, a drop-in may set none of the
//! dynamic loader's variables (`Environment=LD_PRELOAD=`), which would run
//! code of its choosing inside the unit past every wall; and an entry of a
//! widening list two drop-ins over one unit say in two texts (`-/srv` and
//! `/srv`) is refused, each entry being one writer's.
//!
//! **The baseline is the base module's** (decision 0275, amended
//! 2026-12-26: what a base module decides stays in the base module): the
//! systemd base module alone declares these kinds, so that a service's
//! walls are its program's manifest's (`atomos_program_manifest::Walls`),
//! compiled by its constructor into the sections its unit is declared with
//! -- a constructor roadmap M3.142 still owes, units being written as text
//! until it: no unit is realised from these kinds yet --, and what a drop-in
//! may change of them is decided where the claims are derived: the unit
//! writes alone what its walls say, whom it runs as, the code it runs and
//! every widening list, said or not ([`Resource::footprint`]). The
//! realiser writes what was
//! declared, so that a unit's bytes are a function of its resource and the
//! identifiers it names, and nothing else.
//!
//! No file is read here and nothing is written: a realiser returns the
//! [`Patch`], and the engine lays it.

use std::fmt::Write as _;

use atomos_program_manifest::facts;

use crate::declaration::{EXECUTED, NARROWING, Resource, WIDENING, executing};
use crate::escaping;
use crate::name::{DirectiveName, Name, SectionName, UnitType};
use crate::node::ResourceKind;
use crate::object::{Aggregate, DropInTarget};
use crate::path::TreePath;
use crate::realise::{Body, Entry, Patch, Realiser, Refusal, View};
use crate::resource::{DropIn, Mode, Piece, Sections, Start, Value};

/// Where a package's units are, which an enablement of one links to by
/// their absolute path, as `systemctl enable` does.
const PACKAGED: &str = "/usr/lib/systemd/system";

/// Where the machine's own units are written, which an enablement of one
/// links to by their absolute path, as `systemctl enable` does.
const WRITTEN: &str = "/etc/systemd/system";

/// What a masked unit's link points to (`systemctl mask`).
const MASKED: &str = "/dev/null";

/// The section systemd reads first, written first.
const FIRST: &str = "Unit";

/// The section only `systemctl` reads, written last.
const INSTALL: &str = "Install";

/// The realiser of [`Unit`](crate::resource::Unit): its file beside the
/// units written for the machine, `0644`, `root`'s.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnitRealiser;

/// The realiser of [`DropIn`](crate::resource::DropIn): its file in its
/// target's directory, `0644`, `root`'s.
#[derive(Debug, Clone, Copy, Default)]
pub struct DropInRealiser;

/// The realiser of [`Enablement`](crate::resource::Enablement): its link.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnablementRealiser;

impl Realiser for UnitRealiser {
    fn kind(&self) -> ResourceKind {
        ResourceKind::Unit
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        let Resource::Unit(unit) = resource else {
            return Err(Refusal::Unrealised(resource.kind()));
        };
        let kind = unit.name.kind();
        if kind == UnitType::Scope {
            return Err(Refusal::Unmet(format!(
                "{}: a scope is made by its manager at run time and has no unit file \
                 (systemd.scope(5))",
                unit.name
            )));
        }
        read(&unit.sections, |section| {
            section == FIRST || section == INSTALL || kind.section() == Some(section)
        })
        .map_err(|section| ignored(&unit.name.to_string(), section))?;
        known(&unit.sections).map_err(|why| said(&unit.name.to_string(), &why))?;
        let text =
            unit_text(&unit.sections, view).map_err(|why| said(&unit.name.to_string(), &why))?;
        Patch::new().with(unit.path(), file(text))
    }
}

impl Realiser for DropInRealiser {
    fn kind(&self) -> ResourceKind {
        ResourceKind::DropIn
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        let Resource::DropIn(drop_in) = resource else {
            return Err(Refusal::Unrealised(resource.kind()));
        };
        let what = format!("the drop-in {} over {}", drop_in.name, drop_in.target);
        match &drop_in.target {
            DropInTarget::Unit(unit) => {
                let kind = unit.kind();
                read(&drop_in.sections, |section| {
                    section == FIRST || kind.section() == Some(section)
                })
                .map_err(|section| ignored(&what, section))?;
                known(&drop_in.sections).map_err(|why| said(&what, &why))?;
                if unit
                    .text()
                    .rsplit_once('.')
                    .is_some_and(|(stem, _)| stem.ends_with('-'))
                {
                    return Err(Refusal::Unmet(format!(
                        "{what}: systemd reads it over every unit whose name begins {unit}'s \
                         stem does (systemd.unit(5)), each of which its claims would miss; name \
                         the unit it is for"
                    )));
                }
                // Whether a resource writes the unit, and what the other
                // drop-ins over it say: both read whatever this one says.
                let written = drop_in.own().is_some_and(|own| !view.absent(&own));
                let beside: Vec<DropIn> = view
                    .contributions(&Aggregate::DropIns(drop_in.target.clone()))
                    .into_iter()
                    .filter_map(|other| match other {
                        Resource::DropIn(other) if other != *drop_in => Some(other),
                        _ => None,
                    })
                    .collect();
                if written && unit.file() != *unit {
                    return Err(Refusal::Unmet(format!(
                        "{what}: {unit} is an instance of {}, the machine's own unit, whose \
                         walls are decided where it is; say it in that unit",
                        unit.file()
                    )));
                }
                if written && let Some(variable) = loaded(&drop_in.target, &drop_in.sections) {
                    return Err(Refusal::Unmet(format!(
                        "{what}: {variable} is the dynamic loader's (ld.so(8)), which would run \
                         code of the drop-in's choosing inside a unit another resource writes, \
                         past every wall it was given; say it in that unit"
                    )));
                }
                if let Some((directive, entry, other)) =
                    said_otherwise(&drop_in.target, &drop_in.sections, &beside)
                {
                    return Err(Refusal::Unmet(format!(
                        "{what}: its {directive}= entry {entry} is said otherwise by {other} \
                         over the same unit; an entry of a list is one writer's"
                    )));
                }
                if let Some((section, directive)) = emptied(&drop_in.target, &drop_in.sections) {
                    return Err(Refusal::Unmet(format!(
                        "{what}: an empty {directive}= in [{section}] drops every entry before \
                         it (systemd.unit(5)), each of which narrowed the unit; say it in the \
                         unit"
                    )));
                }
            }
            DropInTarget::UdevLink(_) => read(&drop_in.sections, |section| {
                matches!(section, "Match" | "Link" | "SR-IOV")
            })
            .map_err(|section| ignored(&what, section))?,
            // A daemon's sections are its own (logind's `[Login]`,
            // journald's `[Journal]`), each named by its manual.
            DropInTarget::Daemon(_) => {}
        }
        let text = unit_text(&drop_in.sections, view).map_err(|why| said(&what, &why))?;
        Patch::new().with(drop_in.path(), file(text))
    }
}

impl Realiser for EnablementRealiser {
    fn kind(&self) -> ResourceKind {
        ResourceKind::Enablement
    }

    fn realise(&self, resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
        let Resource::Enablement(enablement) = resource else {
            return Err(Refusal::Unrealised(resource.kind()));
        };
        let unit = &enablement.unit;
        let target = match &enablement.start {
            Start::Masked => MASKED.to_owned(),
            start => {
                if let Start::Alias(alias) = start
                    && alias.kind() != unit.kind()
                {
                    return Err(Refusal::Unmet(format!(
                        "{unit}: an alias names a unit of its own type, and {alias} does not \
                         (systemd.unit(5), Alias=)"
                    )));
                }
                // The unit's file, the template's for an instance, where
                // it is: the machine's own, or a package's.
                let file = unit.file();
                if view.absent(&enablement.own()) {
                    format!("{PACKAGED}/{file}")
                } else {
                    format!("{WRITTEN}/{file}")
                }
            }
        };
        Patch::new().with(
            enablement.link(),
            Entry {
                body: Body::Link(TreePath::built(target)),
                mode: Mode::LINK,
                uid: 0,
                gid: 0,
            },
        )
    }
}

/// Every section of `sections` that `reads` takes, or the first it does
/// not.
fn read(sections: &Sections, reads: impl Fn(&str) -> bool) -> Result<(), &SectionName> {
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
fn known(sections: &Sections) -> Result<(), Unsayable> {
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
fn ignored(what: &str, section: &SectionName) -> Refusal {
    let why = match section.text() {
        INSTALL => "; systemctl reads [Install] from the unit's own file alone",
        _ => "",
    };
    Refusal::Unmet(format!(
        "{what}: systemd ignores a section [{section}] there (systemd.unit(5)){why}"
    ))
}

/// The first variable of the dynamic loader (`LD_*`, ld.so(8)) that
/// `sections` sets in the unit's executing section, by `Environment=`.
fn loaded(target: &DropInTarget, sections: &Sections) -> Option<String> {
    sections
        .iter()
        .filter(|(section, _)| executing(target, section))
        .flat_map(|(_, directives)| directives)
        .filter(|(directive, _)| directive.text() == "Environment")
        .flat_map(|(_, value)| {
            plain(value)
                .split_whitespace()
                .map(|assignment| assignment.trim_matches('"').to_owned())
                .collect::<Vec<_>>()
        })
        .find_map(|assignment| {
            let (variable, _) = assignment.split_once('=').unwrap_or((&assignment, ""));
            variable.starts_with("LD_").then(|| variable.to_owned())
        })
}

/// The entries of the widening lists `sections` adds to in the unit's
/// executing section, each by its key -- what it adds, its prefixes taken
/// away -- with the text it is said in ([`entries`]).
fn widening_entries(target: &DropInTarget, sections: &Sections) -> Vec<(String, String, String)> {
    sections
        .iter()
        .filter(|(section, _)| executing(target, section))
        .flat_map(|(_, directives)| directives)
        .filter(|(directive, _)| WIDENING.contains(&directive.text()))
        .flat_map(|(directive, value)| {
            entries(directive.text(), &plain(value))
                .into_iter()
                .map(|(key, text)| (directive.text().to_owned(), key, text))
        })
        .collect()
}

/// The first entry of a widening list `sections` adds to that another
/// drop-in of `beside` says otherwise: the same entry by its key, in
/// another text -- `-/srv` against `/srv`, `~@mount` against `@mount` --,
/// with the directive and the other drop-in's name.
fn said_otherwise(
    target: &DropInTarget,
    sections: &Sections,
    beside: &[DropIn],
) -> Option<(String, String, String)> {
    let own = widening_entries(target, sections);
    beside.iter().find_map(|other| {
        let theirs = widening_entries(target, &other.sections);
        own.iter().find_map(|(directive, key, text)| {
            theirs
                .iter()
                .any(|(of, their_key, their_text)| {
                    of == directive && their_key == key && their_text != text
                })
                .then(|| (directive.clone(), text.clone(), other.name.to_string()))
        })
    })
}

/// The entries one assignment of the list `directive` adds, each by its key
/// and its text: a command whole, keyed by its program, its prefixes taken
/// away (systemd.service(5), "Command lines"); any other list word by word,
/// keyed by what the word names -- its prefixes (`-`, `+`, `~`, `!`, `@`,
/// `:`) and what follows a `:` taken away, but a path bound in, keyed by
/// where it is bound to -- and a leading `~`, which turns
/// the whole assignment into what is refused, said before each word.
fn entries(directive: &str, text: &str) -> Vec<(String, String)> {
    // A path bound in is the entry where it is bound to; any other word
    // what it names before a `:` (a credential's name, a directory's).
    let bound = matches!(directive, "BindPaths" | "BindReadOnlyPaths");
    let key = |word: &str| {
        let word = word.trim_start_matches(['-', '+', '~', '!', '@', ':', '|']);
        let mut parts = word.split(':');
        let first = parts.next().unwrap_or(word);
        match parts.next() {
            Some(to) if bound => to.to_owned(),
            _ => first.to_owned(),
        }
    };
    if EXECUTED.contains(&directive) {
        let program = text.split_whitespace().next().unwrap_or_default();
        return vec![(key(program), text.trim().to_owned())];
    }
    let (inverted, words) = match text.trim().strip_prefix('~') {
        Some(rest) => ("~", rest),
        None => ("", text.trim()),
    };
    words
        .split_whitespace()
        .map(|word| (key(word), format!("{inverted}{word}")))
        .collect()
}

/// `value`'s text as it is declared, each identifier by its name.
fn plain(value: &Value) -> String {
    let mut out = String::new();
    for piece in &value.0 {
        match piece {
            Piece::Text(line) => out.push_str(line.text()),
            Piece::Uid(account) => {
                let _ = write!(out, "{{uid of {account}}}");
            }
            Piece::Gid(group) => {
                let _ = write!(out, "{{gid of {group}}}");
            }
        }
    }
    out
}

/// The first directive of a list whose entries narrow the unit
/// ([`NARROWING`]) that `sections` empties in the unit's executing section,
/// by its section.
fn emptied<'a>(
    target: &DropInTarget,
    sections: &'a Sections,
) -> Option<(&'a SectionName, &'a DirectiveName)> {
    sections
        .iter()
        .filter(|(section, _)| executing(target, section))
        .find_map(|(section, directives)| {
            directives
                .iter()
                .find(|(directive, value)| {
                    NARROWING.contains(&directive.text())
                        && value.0.iter().all(|piece| {
                            matches!(piece, Piece::Text(line) if line.text().trim().is_empty())
                        })
                })
                .map(|(directive, _)| (section, directive))
        })
}

/// The refusal `why` of `what`.
fn said(what: &str, why: &Unsayable) -> Refusal {
    Refusal::Unmet(format!("{what}: {why}"))
}

/// A file of the system's configuration holding `text`.
fn file(text: String) -> Entry {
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
            let value = said_value(value, EXECUTED.contains(&directive.text()), view)?;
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

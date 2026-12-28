// SPDX-License-Identifier: Apache-2.0

//! The drop-in's realiser (decision 0275 points 1 to 3; roadmap M3.142): a
//! drop-in's file in its target's directory,
//! `<target's directory>/<name>.conf`, `0644`, `root`'s, its text the one
//! writer's ([`crate::unit_text`]).
//!
//! **A drop-in reaches no further than its claims**: one over every unit
//! whose name begins alike (`foo-.service.d`, which systemd reads for
//! `foo-bar.service` too) is refused, as is one over an instance of a
//! template the machine's own unit writes -- its claims name the instance,
//! and the template's unit claims under its own name --, and one that
//! empties a list whose entries narrow the unit (`IPAddressDeny=`), which
//! would undo every other resource's entries. Over a unit another resource
//! writes, a drop-in may set none of the dynamic loader's variables
//! (`Environment=LD_PRELOAD=`), which would run code of its choosing inside
//! the unit past every wall; and an entry of a widening list two drop-ins
//! over one unit say in two texts (`-/srv` and `/srv`) is refused, each
//! entry being one writer's.

use std::fmt::Write as _;

use atomos_objects::{Aggregate, DirectiveName, DropInTarget, SectionName};

use crate::declaration::{NARROWING, Resource, executed, executing, widening};
use crate::escaping::{Unreadable, next_word};
use crate::realise::{Patch, Refusal, View};
use crate::resource::{DropIn, Piece, Sections, Value};
use crate::units::{FIRST, file, ignored, known, read, said, unit_text};

/// The entry `drop_in` adds to the tree: its file.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a section its target does not read, a directive
/// the shipped systemd does not read in its section, an identifier the
/// composition does not have, and a drop-in reaching further than its
/// claims.
pub(crate) fn realise(drop_in: &DropIn, view: &mut dyn View) -> Result<Patch, Refusal> {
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
                    "{what}: systemd reads it over every unit whose name begins {unit}'s stem \
                     does (systemd.unit(5)), each of which its claims would miss; name the unit \
                     it is for"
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
                    "{what}: {unit} is an instance of {}, the machine's own unit, whose walls \
                     are decided where it is; say it in that unit",
                    unit.file()
                )));
            }
            // An unreadable word is a reason of its own, with no cause
            // under it: its text is the whole of it.
            let unread = |whose: &str, why: Unreadable| {
                Refusal::Unmet(format!(
                    "{what}: {whose} says a word systemd reads otherwise than written: {why} \
                     (systemd.syntax(7))"
                ))
            };
            let loader =
                loaded(&drop_in.target, &drop_in.sections).map_err(|why| unread("it", why))?;
            if written && let Some(variable) = loader {
                return Err(Refusal::Unmet(format!(
                    "{what}: {variable} is the dynamic loader's (ld.so(8)), which would run code \
                     of the drop-in's choosing inside a unit another resource writes, past every \
                     wall it was given; say it in that unit"
                )));
            }
            let own = widening_entries(&drop_in.target, &drop_in.sections)
                .map_err(|why| unread("it", why))?;
            for other in &beside {
                let theirs = widening_entries(&drop_in.target, &other.sections)
                    .map_err(|why| unread(&format!("the drop-in {} beside it", other.name), why))?;
                if let Some((directive, entry)) = said_otherwise(&own, &theirs) {
                    return Err(Refusal::Unmet(format!(
                        "{what}: its {directive}= entry {entry} is said otherwise by {} over \
                         the same unit; an entry of a list is one writer's",
                        other.name
                    )));
                }
            }
            if let Some((section, directive)) = emptied(&drop_in.target, &drop_in.sections) {
                return Err(Refusal::Unmet(format!(
                    "{what}: an empty {directive}= in [{section}] drops every entry before it \
                     (systemd.unit(5)), each of which narrowed the unit; say it in the unit"
                )));
            }
        }
        DropInTarget::UdevLink(_) => read(&drop_in.sections, |section| {
            matches!(section, "Match" | "Link" | "SR-IOV")
        })
        .map_err(|section| ignored(&what, section))?,
        // A daemon's sections are its own (logind's `[Login]`, journald's
        // `[Journal]`), each named by its manual.
        DropInTarget::Daemon(_) => {}
    }
    let text = unit_text(&drop_in.sections, view).map_err(|why| said(&what, &why))?;
    Patch::new().with(drop_in.path(), file(text))
}

/// The words of `text` as systemd reads an assignment's or a command
/// line's ([`next_word`]: both quotes taken away, C escapes resolved). A
/// list systemd reads with its quotes taken away alone reads a backslash's
/// next character as it is; this reading refuses a backslash that is no
/// escape there, so that a word is never judged as other than systemd
/// reads it.
///
/// # Errors
///
/// [`Unreadable`]: a word systemd reads otherwise than written.
fn words(text: &str) -> Result<Vec<String>, Unreadable> {
    let mut rest = text;
    let mut words = Vec::new();
    while let Some(word) = next_word(&mut rest)? {
        words.push(word);
    }
    Ok(words)
}

/// The first variable of the dynamic loader (`LD_*`, ld.so(8)) that
/// `sections` sets in the unit's executing section, by `Environment=`, each
/// assignment read as systemd reads it -- `'LD_PRELOAD=x'` and
/// `L\x44_PRELOAD=x` are `LD_PRELOAD=x` (systemd.exec(5)).
///
/// # Errors
///
/// [`Unreadable`]: an assignment systemd reads otherwise than written.
fn loaded(target: &DropInTarget, sections: &Sections) -> Result<Option<String>, Unreadable> {
    for (_, value) in sections
        .iter()
        .filter(|(section, _)| executing(target, section))
        .flat_map(|(_, directives)| directives)
        .filter(|(directive, _)| directive.text() == "Environment")
    {
        for assignment in words(&plain(value))? {
            let (variable, _) = assignment.split_once('=').unwrap_or((&assignment, ""));
            if variable.starts_with("LD_") {
                return Ok(Some(variable.to_owned()));
            }
        }
    }
    Ok(None)
}

/// The entries of the widening lists `sections` adds to in the unit's
/// executing section, each its directive, its key -- what it adds, its
/// prefixes taken away -- and its words as systemd reads them
/// ([`entries`]).
///
/// # Errors
///
/// [`Unreadable`]: an entry systemd reads otherwise than written.
fn widening_entries(
    target: &DropInTarget,
    sections: &Sections,
) -> Result<Vec<(String, String, String)>, Unreadable> {
    let mut all = Vec::new();
    for (section, directives) in sections
        .iter()
        .filter(|(section, _)| executing(target, section))
    {
        for (directive, value) in directives
            .iter()
            .filter(|(directive, _)| widening(section.text(), directive.text()))
        {
            let command = executed(section.text(), directive.text());
            for (key, text) in entries(directive.text(), command, &plain(value))? {
                all.push((directive.text().to_owned(), key, text));
            }
        }
    }
    Ok(all)
}

/// The first of `own` entries that `theirs`, another drop-in's over the
/// same unit, says otherwise: the same entry by its directive and key, in
/// other words -- `-/srv` against `/srv`, `~@mount` against `@mount` --,
/// with the directive.
fn said_otherwise(
    own: &[(String, String, String)],
    theirs: &[(String, String, String)],
) -> Option<(String, String)> {
    own.iter().find_map(|(directive, key, text)| {
        theirs
            .iter()
            .any(|(of, their_key, their_text)| {
                of == directive && their_key == key && their_text != text
            })
            .then(|| (directive.clone(), text.clone()))
    })
}

/// The entries one assignment of the list `directive` adds, each by its key
/// and its words as systemd reads them ([`words`]): a command (`command`,
/// a command line systemd's table names, [`executed`]) whole, keyed
/// by its program, its prefixes taken away (systemd.service(5), "Command
/// lines"); any other list word by word, keyed by what the word names --
/// its prefixes (`-`, `+`, `~`, `!`, `@`, `:`) and what follows a `:` taken
/// away, but a path bound in, keyed by where it is bound to -- and a
/// leading `~`, which turns the whole assignment into what is refused,
/// said before each word.
///
/// # Errors
///
/// [`Unreadable`]: a word systemd reads otherwise than written.
fn entries(
    directive: &str,
    command: bool,
    text: &str,
) -> Result<Vec<(String, String)>, Unreadable> {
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
    if command {
        let command = words(text)?;
        let program = command.first().map_or("", String::as_str);
        return Ok(vec![(key(program), command.join(" "))]);
    }
    let (inverted, listed) = match text.trim().strip_prefix('~') {
        Some(rest) => ("~", rest),
        None => ("", text.trim()),
    };
    Ok(words(listed)?
        .into_iter()
        .map(|word| (key(&word), format!("{inverted}{word}")))
        .collect())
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

// SPDX-License-Identifier: Apache-2.0

//! The access record (permissionseverywhere section 7): every decision a
//! mediator makes -- an authority's check, a consent's answer, an
//! admission's refusal -- is one journal entry of one schema, collected
//! centrally as every diagnostic is:
//!
//! | Field | What it holds |
//! | --- | --- |
//! | `ATOMOS_ACCESS_SUBJECT` | who asked, as the mediator names the subject it judged |
//! | `ATOMOS_ACCESS_OBJECT` | what was asked for: a polkit action, a resource |
//! | `ATOMOS_ACCESS_VERB` | what the mediator was asked to do with it |
//! | `ATOMOS_ACCESS_VERDICT` | the [`Grade`]'s word |
//! | `ATOMOS_ACCESS_SOURCE` | where the verdict came from ([`Source`]) |
//! | `ATOMOS_ACCESS_PRESENT` | whether the person was present, `1` or `0` |
//! | `ATOMOS_ACCESS_PROGRAM` | where the subject is a program of the machine's, by its unit, that program ([`Program`]): its unit's name without `.service`; no field where it is none |
//!
//! A refusal of a program names what that program may do (decision 0411,
//! rule 12): its sentence ends with the listing the build laid beside the
//! program's unit (`atomos_programs::rights_listing`), which says
//! each grant with its reason -- the way forward a person reads.
//!
//! beside `MESSAGE`, the record said as a sentence, and the fields every
//! entry of atomos carries (decision 0256): `MESSAGE_ID`, the catalogue's
//! [`ACCESS_DECISION`], by which `journalctl MESSAGE_ID=...` lists every
//! record, a reader finds it (`atomos_journal::identity`, the one judge of
//! an entry's identity) and `journalctl -x` explains it, `PRIORITY`,
//! `SYSLOG_IDENTIFIER`, `CODE_FILE` and `CODE_LINE`. A record is an audit
//! record of the journal's standard ([`Entry::audited`]): no limit leaves
//! one out, however often a caller asks.
//!
//! Any process may write fields of these names. **Only an entry a
//! mediator's system unit wrote is a record** ([`read`]): journald's
//! trusted fields, which no client sets -- `_TRANSPORT=journal`, the native
//! protocol; `_SYSTEMD_UNIT`, the system unit whose group the writer was
//! in; `_UID`, the writer's user -- name one of the mediators the reader
//! is given, and no person's own unit (`_SYSTEMD_USER_UNIT`) wrote it.

use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::access::ACCESS_DECISION;
use atomos_journal::{Journal, Priority};

use crate::verdict::Grade;

/// The record's own fields, in the order they are written.
pub const FIELDS: [&str; 6] = [
    "ATOMOS_ACCESS_SUBJECT",
    "ATOMOS_ACCESS_OBJECT",
    "ATOMOS_ACCESS_VERB",
    "ATOMOS_ACCESS_VERDICT",
    "ATOMOS_ACCESS_SOURCE",
    "ATOMOS_ACCESS_PRESENT",
];

/// The record's field of the program that asked, where the subject is one
/// ([`Record::program`]): written only then.
pub const PROGRAM: &str = "ATOMOS_ACCESS_PROGRAM";

/// [`PROGRAM`] as the journal's name, proven one as the crate builds.
const PROGRAM_NAME: FieldName = FieldName::new(PROGRAM);

/// [`FIELDS`] as the journal's names, each proven one as the crate builds.
const NAMES: [FieldName; 6] = [
    FieldName::new(FIELDS[0]),
    FieldName::new(FIELDS[1]),
    FieldName::new(FIELDS[2]),
    FieldName::new(FIELDS[3]),
    FieldName::new(FIELDS[4]),
    FieldName::new(FIELDS[5]),
];

/// The most bytes of a field a record holds: a subject or an object a
/// caller names is cut there, on a character's boundary, so that an
/// outsider's long string cannot make the record large.
pub const LONGEST: usize = 512;

/// Where a verdict came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The object's own default: a polkit action's, a resource's.
    Default,
    /// The project's signed configuration: the administrator list, a rule
    /// decided for the image, a project's grant.
    Project,
    /// A rule an installed package ships, which the build translated.
    Package,
    /// The person: an answer in the protected dialog, a consent kept.
    Person,
    /// An authorisation kept from an earlier answer, within its time.
    Temporary,
    /// A failure, which refuses.
    Failure,
}

impl Source {
    /// Every source.
    pub const ALL: [Self; 6] = [
        Self::Default,
        Self::Project,
        Self::Package,
        Self::Person,
        Self::Temporary,
        Self::Failure,
    ];

    /// The word for it, as the record writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Project => "project",
            Self::Package => "package",
            Self::Person => "person",
            Self::Temporary => "temporary",
            Self::Failure => "failure",
        }
    }
}

/// One record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Who asked.
    pub subject: String,
    /// What for.
    pub object: String,
    /// To do what.
    pub verb: String,
    /// The answer.
    pub verdict: Grade,
    /// Where it came from.
    pub source: Source,
    /// Whether the person was present.
    pub present: bool,
    /// The program that asked, by its unit's name without `.service`,
    /// where the subject is a program of the machine's the mediator knows by
    /// its unit (`atomos-peer`, decision 0216): what a refusal names the
    /// listing of. `None` for a person, or a subject the mediator knows no
    /// unit of.
    pub program: Option<Program>,
}

/// The longest name of a program a record names: systemd's bound on a
/// unit's name, 255 bytes (systemd.unit(5)), less `.service`.
pub const PROGRAM_LONGEST: usize = 255 - ".service".len();

/// A program of the machine's, by its unit's name without `.service`: what
/// a refusal of it names the listing of. Only a name a unit can have --
/// letters, digits and `-_.:@`, and systemd's escape of any other byte
/// (`\xHH`, systemd.unit(5)), not led by a dot, at most
/// [`PROGRAM_LONGEST`] bytes -- so that the path it makes is the listing's
/// and the sentence says nothing but the name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Program(String);

impl Program {
    /// The program `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] of [`PROGRAM`] where `name` is no unit's name:
    /// empty, longer than [`PROGRAM_LONGEST`], led by a dot, or holding any
    /// other character, or a backslash that begins no escape.
    pub fn new(name: &str) -> Result<Self, Error> {
        let plain = |piece: &str| {
            piece
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:@".contains(&byte))
        };
        let mut pieces = name.split('\\');
        let named = !name.is_empty()
            && name.len() <= PROGRAM_LONGEST
            && !name.starts_with('.')
            && pieces.next().is_some_and(plain)
            && pieces.all(|piece| {
                piece
                    .strip_prefix('x')
                    .and_then(|rest| rest.get(..2).zip(rest.get(2..)))
                    .is_some_and(|(hex, after)| {
                        hex.bytes().all(|byte| byte.is_ascii_hexdigit()) && plain(after)
                    })
            });
        if named {
            Ok(Self(name.to_owned()))
        } else {
            Err(Error::Malformed(PROGRAM))
        }
    }

    /// Its name, as its unit's without `.service`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }

    /// Where the build laid what it may do (decision 0411 item 5): by its
    /// name, but for an instance a socket started for one connection
    /// (`Accept=yes`), which systemd names by the connection's number
    /// first (`<template>@<n>-...`, systemd.socket(5)), and the build
    /// lists once, by its template's name, for every connection's. No
    /// instance atomos names itself -- a network, a person, a pool -- is
    /// led by a number and a dash.
    #[must_use]
    pub fn listing(&self) -> String {
        let listed = match self.0.split_once('@') {
            Some((template, instance))
                if instance.split_once('-').is_some_and(|(number, _)| {
                    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                }) =>
            {
                template
            }
            Some(_) | None => self.0.as_str(),
        };
        atomos_programs::rights_listing(listed)
    }
}

/// A mediator whose records count: its system unit and its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mediator<'a> {
    /// Its system unit, as `atomos-authority.service`.
    pub unit: &'a str,
    /// The user it runs as.
    pub uid: u32,
}

/// Why an entry is no record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A field of the record's, or a trusted one, is missing.
    #[error("the entry has no {0}")]
    Missing(&'static str),
    /// A field is there twice.
    #[error("the entry has {0} twice")]
    Repeated(&'static str),
    /// A field's value is not one it takes.
    #[error("the entry's {0} is none of its values")]
    Malformed(&'static str),
    /// The entry did not come through the native protocol.
    #[error("the entry did not come through journald's native protocol")]
    Transport,
    /// A person's own unit wrote it.
    #[error("a person's own unit wrote the entry")]
    UserUnit,
    /// No mediator wrote it: another unit, or another user.
    #[error("no mediator's system unit wrote the entry")]
    Stranger,
}

impl Record {
    /// The record said as a sentence, its `MESSAGE`, at most [`LONGEST`]
    /// bytes: and, for a refusal of a program, where what that program may
    /// do is said (decision 0411, rule 12), whole, however long the rest
    /// -- what comes before it is cut to make room for it.
    #[must_use]
    pub fn message(&self) -> String {
        let said = format!(
            "access: {} {} {}: {} ({}{})",
            self.subject,
            self.verb,
            self.object,
            self.verdict.word(),
            self.source.word(),
            if self.present { ", present" } else { "" }
        );
        match &self.program {
            Some(program) if self.verdict == Grade::Refuse => {
                let listing = format!("; what the program may do: {}", program.listing());
                let room = LONGEST.saturating_sub(listing.len());
                format!("{}{listing}", &said[..said.floor_char_boundary(room)])
            }
            Some(_) | None => cut(&said).to_owned(),
        }
    }

    /// The journal's priority of the record: info for a grant, notice for
    /// a question or a refusal.
    #[must_use]
    pub fn priority(&self) -> Priority {
        if self.verdict >= Grade::Once {
            Priority::Info
        } else {
            Priority::Notice
        }
    }

    /// The record said to `journal`, from the line that calls it: an
    /// audited entry of the catalogue's [`ACCESS_DECISION`] at its
    /// [`priority`](Self::priority), its sentence as `MESSAGE` and
    /// [`FIELDS`] beside it, and [`PROGRAM`] where it names one, each value
    /// cut to [`LONGEST`].
    #[track_caller]
    pub fn say(&self, journal: &mut (impl Journal + ?Sized)) {
        let message = self.message();
        let [subject, object, verb, verdict, source, present] = self.values();
        // Who asked and what for name a person or a client; the rest is the
        // mediator's own words, and the program that asked its unit's name.
        let mut fields = vec![
            Field::new(NAMES[0].clone(), &Personal(subject)),
            Field::new(NAMES[1].clone(), &Personal(object)),
            Field::new(NAMES[2].clone(), &Technical(verb)),
            Field::new(NAMES[3].clone(), &Technical(verdict)),
            Field::new(NAMES[4].clone(), &Technical(source)),
            Field::new(NAMES[5].clone(), &Technical(present)),
        ];
        if let Some(program) = &self.program {
            fields.push(Field::new(PROGRAM_NAME, &Technical(program.name())));
        }
        journal.record(
            &Entry::new(self.priority(), &ACCESS_DECISION, cut(&message))
                .audited()
                .with(&fields),
        );
    }

    /// The values of [`FIELDS`], in their order, each cut to [`LONGEST`].
    fn values(&self) -> [&str; 6] {
        [
            cut(&self.subject),
            cut(&self.object),
            cut(&self.verb),
            self.verdict.word(),
            self.source.word(),
            if self.present { "1" } else { "0" },
        ]
    }
}

/// `text` cut to [`LONGEST`] bytes on a character's boundary.
fn cut(text: &str) -> &str {
    &text[..text.floor_char_boundary(LONGEST)]
}

/// The record `entry` is -- its fields, each a name and its value, as the
/// journal's reader gives them -- where one of `mediators` wrote it.
///
/// # Errors
///
/// [`Error`]: an entry no mediator's system unit wrote, or whose record's
/// fields are missing, repeated or malformed.
pub fn read(entry: &[(&str, &[u8])], mediators: &[Mediator<'_>]) -> Result<Record, Error> {
    if one(entry, "_TRANSPORT")? != "journal" {
        return Err(Error::Transport);
    }
    if entry.iter().any(|(name, _)| *name == "_SYSTEMD_USER_UNIT") {
        return Err(Error::UserUnit);
    }
    let unit = one(entry, "_SYSTEMD_UNIT")?;
    let uid = one(entry, "_UID")?;
    if !mediators
        .iter()
        .any(|mediator| mediator.unit == unit && mediator.uid.to_string() == uid)
    {
        return Err(Error::Stranger);
    }
    let [subject, object, verb, verdict, source, present] = FIELDS;
    Ok(Record {
        subject: one(entry, subject)?.to_owned(),
        object: one(entry, object)?.to_owned(),
        verb: one(entry, verb)?.to_owned(),
        verdict: one(entry, verdict)?
            .parse()
            .map_err(|_| Error::Malformed(verdict))?,
        source: {
            let word = one(entry, source)?;
            Source::ALL
                .into_iter()
                .find(|known| known.word() == word)
                .ok_or(Error::Malformed(source))?
        },
        present: match one(entry, present)? {
            "1" => true,
            "0" => false,
            _ => return Err(Error::Malformed(present)),
        },
        program: at_most_one(entry, PROGRAM)?.map(Program::new).transpose()?,
    })
}

/// The value of field `name` in `entry`, as UTF-8, where it is there: a
/// field the record writes only for some.
fn at_most_one<'e>(
    entry: &[(&str, &'e [u8])],
    name: &'static str,
) -> Result<Option<&'e str>, Error> {
    if entry.iter().any(|(field, _)| *field == name) {
        one(entry, name).map(Some)
    } else {
        Ok(None)
    }
}

/// The one value of field `name` in `entry`, as UTF-8.
fn one<'e>(entry: &[(&str, &'e [u8])], name: &'static str) -> Result<&'e str, Error> {
    let mut values = entry.iter().filter(|(field, _)| *field == name);
    let (_, value) = values.next().ok_or(Error::Missing(name))?;
    if values.next().is_some() {
        return Err(Error::Repeated(name));
    }
    std::str::from_utf8(value).map_err(|_| Error::Malformed(name))
}

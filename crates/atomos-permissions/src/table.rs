// SPDX-License-Identifier: Apache-2.0

//! A table of grants, the one format of the one store (decision 0274): the
//! project's, which the build writes into the signed image
//! ([`crate::PROJECT`]), and each person's, which only the permission
//! service writes, where no process of the person's may ([`crate::STATE`]).
//!
//! **The format.** One grant a line, its fields apart by one space:
//!
//! ```text
//! app:org.gnome.Maps location approximate
//! app:org.gnome.Maps camera denied
//! app:org.example.Mail secrets allowed app:org.example.Wallet
//! unit:backup.service location precise
//! ```
//!
//! - the subject, [`crate::subject`];
//! - the resource, [`crate::resource`];
//! - the answer: for the location `precise` or `approximate`, for every
//!   other resource `allowed`, and `denied` for any;
//! - for a resource per object alone ([`Resource::per_object`]), the
//!   object: for secrets the subject whose secrets -- an app or a unit of
//!   the person's --, for a file the document's id, for a device the
//!   device's.
//!
//! Each line ends in a line feed. The lines are in the order of their keys
//! -- the subject's kind (app, service, unit), its name, the
//! resource in the order [`Resource::ALL`] lists them, the object -- and no
//! key twice, so that a table has one text and a text read is written
//! again byte for byte. Nothing else is in it: no comment, no blank line.
//!
//! **Who may be granted what, and by whom** ([`Origin`]). The project
//! grants by identity and denies nothing -- it never sets, or presupposes,
//! a person's privacy (the owner, 2026-12-22, ~22:31) --, and what it may
//! grant depends on whether the configuration declares a person on the
//! machine ([`Machine`]): an account of the configuration's users that
//! logs in at the machine itself -- in a desktop session or at the
//! console --, not a service account. A remote shell is no person in front
//! of the sensor: an administrator's SSH login makes no machine one with a
//! person.
//! On a machine with a declared person the person at it alone allows an
//! app anything and anybody a sensor ([`Resource::senses`]), so the project
//! grants the image's services what is no sensor and nothing else
//! ([`Refused::Privacy`]): the build refuses the rest. On a machine without
//! one -- its accounts service accounts alone, a kiosk's among them -- the
//! project declares what its apps and services reach, as of any other
//! device. A person grants and denies apps and the person's own units,
//! and never a service, which the person's word does not reach, nor a
//! subject nothing names again -- a unit whose name systemd made up, a
//! session, a terminal's tab, an app told by a unit the image did not
//! install ([`Subject::remembered`]) --, which is asked "only this time"
//! alone and held in no table. So no remembered "allow" can reach a
//! session or a command in a terminal: no table can hold one.
//!
//! "Only this time" is never written: it lasts while the app's instance
//! runs, in the service's memory ([`crate::once`]).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::str::FromStr;

use crate::resource::{self, Access, Resource};
use crate::subject::{self, Kind, Subject};

/// Bytes a table reads at most.
pub const SIZE: usize = 4 << 20;

/// Bytes of an object's name at most.
pub const OBJECT: usize = 255;

/// Whether the configuration declares a person on a machine: what the
/// project may grant on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// The configuration declares an account of its users that logs in at
    /// the machine itself -- in a desktop session or at the console --, one
    /// that is no service account. The person at it alone allows an app
    /// anything and anybody a sensor.
    WithPersons,
    /// The configuration declares no such account: the machine's accounts
    /// are service accounts alone, a kiosk's among them, and whoever logs in
    /// over SSH -- an administrator's remote shell is no person in front of
    /// the sensor. The project declares what its programs reach.
    WithoutPerson,
}

/// Whose table it is, which says who may be granted what in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The project's, written by the build into the signed image for a
    /// machine with or without a declared person: grants alone, for apps
    /// and services, as the machine allows ([`Machine`]).
    Project(Machine),
    /// A person's, written by the permission service on the person's
    /// answer: grants and denials, for apps and units of the person's.
    Person,
}

/// A person's answer, or the project's grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Answer {
    /// The location, precise.
    Precise,
    /// The location, coarsened to a city's grid.
    Approximate,
    /// Any other resource, whole.
    Allowed,
    /// Nothing, and the subject is not asked again.
    Denied,
}

/// What a grant is of: who, what, and for a resource per object, which.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    subject: Subject,
    resource: Resource,
    object: Option<String>,
}

/// A key whose subject names itself again ([`Subject::remembered`]): the
/// one key a table holds an answer by, and the one it is asked, given and
/// told to forget by. Made by [`Lasting::new`] alone, so that no table can
/// hold, give or lift an answer of what nothing names again -- a session, a
/// terminal's tab, a transient unit, an app told by a unit the image did
/// not install --, whose answers last no longer than it does
/// ([`crate::once::Once`]; D-20261228-0320-3, decision 0274 as amended
/// 2026-12-28).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lasting(Key);

/// A key whose resource has an approximate form ([`Resource::coarsens`]):
/// the location's. A narrowing to approximate takes one
/// ([`crate::decision::Narrowing::Approximate`]), and so does what makes a
/// grant approximate in a table and in "only this time", so that none can
/// be written of a resource given whole or not at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coarsenable(Key);

atomos_error::error! {
    /// A grant's key or answer that cannot be.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A resource per object without one.
        #[error("{0} is granted per object, and none is named")]
        NoObject(Resource),
        /// An object for a resource granted whole.
        #[error("{0} is granted whole, and names no object")]
        Object(Resource),
        /// An object whose name cannot be.
        #[error(
            "{0:?} is no object: for secrets an app or a unit of the person's, else \
             letters, digits and `._:@+-`, 255 bytes at most"
        )]
        ObjectName(String),
        /// An answer the resource does not take.
        #[error("{resource} is never {answer}")]
        Answer {
            /// The resource.
            resource: Resource,
            /// The answer it does not take.
            answer: Answer,
        },
        /// A subject whose table it may not be in.
        #[error("{subject} is granted nothing in {origin}")]
        Subject {
            /// The subject.
            subject: Subject,
            /// Whose table.
            origin: Origin,
        },
        /// A subject nothing names again -- a unit whose name systemd made up,
        /// a session, a terminal's tab, an app told by a unit the image did not
        /// install --, in a table.
        #[error("{0} is named by nothing that names it again, and is asked only this time: never kept")]
        Unremembered(Subject),
        /// A person's privacy in the project's table of a machine with
        /// persons: anything of an app's, a sensor of anybody's.
        #[error(
            "{subject} {resource} is the person's privacy, which the person at the machine alone \
             allows: no project grants or denies it on a machine with persons"
        )]
        Privacy {
            /// The subject.
            subject: Subject,
            /// The resource.
            resource: Resource,
        },
        /// A denial in the project's table.
        #[error("{origin} grants, and denies nothing: what it does not grant is asked for")]
        Denial {
            /// Whose table.
            origin: Origin,
        },
    }
}

atomos_error::error! {
    /// A table that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Larger than [`SIZE`].
        #[error("the table is {0} bytes, more than the {SIZE} it may be")]
        Size(usize),
        /// Not UTF-8.
        #[error("the table is not UTF-8")]
        Encoding,
        /// The last line without its line feed.
        #[error("the last line ends without a line feed")]
        Unterminated,
        /// A line of too few or too many fields.
        #[error("line {line}: {fields} fields, where a grant has three, or four with its object")]
        Fields {
            /// The line, from 1.
            line: usize,
            /// How many it has.
            fields: usize,
        },
        /// A subject that does not read.
        #[error("line {line}")]
        Subject {
            /// The line, from 1.
            line: usize,
            /// Why.
            #[source]
            source: subject::Error,
        },
        /// A resource that does not read.
        #[error("line {line}")]
        Resource {
            /// The line, from 1.
            line: usize,
            /// Why.
            #[source]
            source: resource::Unknown,
        },
        /// An answer that does not read.
        #[error("line {line}: {word:?} is no answer: precise, approximate, allowed or denied")]
        Answer {
            /// The line, from 1.
            line: usize,
            /// The word.
            word: String,
        },
        /// A grant that cannot be.
        #[error("line {line}")]
        Refused {
            /// The line, from 1.
            line: usize,
            /// Why.
            #[source]
            source: Refused,
        },
        /// A key out of order, or twice.
        #[error("line {line}: {key} comes after the line before it, and only once")]
        Order {
            /// The line, from 1.
            line: usize,
            /// The key.
            key: Key,
        },
    }
}

/// A table of grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    origin: Origin,
    grants: BTreeMap<Key, Answer>,
}

impl Origin {
    /// Whether `subject` may be granted anything in its table.
    #[must_use]
    pub fn takes(self, subject: &Subject) -> bool {
        match self {
            Self::Project(_) => matches!(subject.kind(), Kind::App | Kind::Service),
            Self::Person => subject.kind() != Kind::Service,
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Project(Machine::WithPersons) => "the project's table of a machine with persons",
            Self::Project(Machine::WithoutPerson) => {
                "the project's table of a machine without a person"
            }
            Self::Person => "a person's table",
        })
    }
}

impl Answer {
    /// Every answer.
    pub const ALL: [Self; 4] = [
        Self::Precise,
        Self::Approximate,
        Self::Allowed,
        Self::Denied,
    ];

    /// The word the table writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Precise => "precise",
            Self::Approximate => "approximate",
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }

    /// What it gives: nothing for a denial.
    #[must_use]
    pub fn access(self) -> Option<Access> {
        match self {
            Self::Precise | Self::Allowed => Some(Access::Whole),
            Self::Approximate => Some(Access::Approximate),
            Self::Denied => None,
        }
    }

    /// The answer that gives `access` of `resource`.
    #[must_use]
    pub fn giving(resource: Resource, access: Access) -> Self {
        match (resource.coarsens(), access) {
            (true, Access::Whole) => Self::Precise,
            (true, Access::Approximate) => Self::Approximate,
            (false, _) => Self::Allowed,
        }
    }

    /// Whether `resource` takes it: the location is precise, approximate
    /// or denied, every other resource allowed or denied.
    #[must_use]
    pub fn fits(self, resource: Resource) -> bool {
        match self {
            Self::Precise | Self::Approximate => resource.coarsens(),
            Self::Allowed => !resource.coarsens(),
            Self::Denied => true,
        }
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl Key {
    /// The key of a grant of `resource` to `subject`, of `object` where the
    /// resource is granted per object.
    ///
    /// # Errors
    ///
    /// [`Refused`] for an object missing, an object where the resource has
    /// none, and an object's name that cannot be.
    pub fn new(
        subject: Subject,
        resource: Resource,
        object: Option<String>,
    ) -> Result<Self, Refused> {
        match (&object, resource.per_object()) {
            (None, true) => return Err(Refused::NoObject(resource)),
            (Some(_), false) => return Err(Refused::Object(resource)),
            (Some(name), true) if !is_object(resource, name) => {
                return Err(Refused::ObjectName(name.clone()));
            }
            _ => {}
        }
        Ok(Self {
            subject,
            resource,
            object,
        })
    }

    /// Who.
    #[must_use]
    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    /// What.
    #[must_use]
    pub fn resource(&self) -> Resource {
        self.resource
    }

    /// Which, for a resource per object.
    #[must_use]
    pub fn object(&self) -> Option<&str> {
        self.object.as_deref()
    }

    /// The key with its subject as its text names it
    /// ([`Subject::as_named`]): the history's.
    pub(crate) fn into_named(self) -> Self {
        Self {
            subject: self.subject.as_named(),
            ..self
        }
    }
}

impl Lasting {
    /// `key`, if its subject names itself again.
    ///
    /// # Errors
    ///
    /// [`Refused::Unremembered`] for a subject nothing names again.
    pub fn new(key: Key) -> Result<Self, Refused> {
        if key.subject.remembered() {
            Ok(Self(key))
        } else {
            Err(Refused::Unremembered(key.subject))
        }
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.0
    }

    /// The key, given back.
    #[must_use]
    pub fn into_key(self) -> Key {
        self.0
    }
}

impl Coarsenable {
    /// `key`, if its resource has an approximate form.
    ///
    /// # Errors
    ///
    /// [`Refused::Answer`] for a resource given whole or not at all, which
    /// is never approximate.
    pub fn new(key: Key) -> Result<Self, Refused> {
        if Answer::Approximate.fits(key.resource) {
            Ok(Self(key))
        } else {
            Err(Refused::Answer {
                resource: key.resource,
                answer: Answer::Approximate,
            })
        }
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.0
    }

    /// The key, given back.
    #[must_use]
    pub fn into_key(self) -> Key {
        self.0
    }
}

impl fmt::Display for Key {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.object {
            Some(object) => write!(formatter, "{} {} of {object}", self.subject, self.resource),
            None => write!(formatter, "{} {}", self.subject, self.resource),
        }
    }
}

impl Table {
    /// An empty table of `origin`.
    #[must_use]
    pub fn new(origin: Origin) -> Self {
        Self {
            origin,
            grants: BTreeMap::new(),
        }
    }

    /// Reads `input` as a table of `origin`.
    ///
    /// # Errors
    ///
    /// [`Error`] for anything but a table in its one form, every grant one
    /// `origin` may hold.
    pub fn read(input: &[u8], origin: Origin) -> Result<Self, Error> {
        if input.len() > SIZE {
            return Err(Error::Size(input.len()));
        }
        let text = std::str::from_utf8(input).map_err(|_| Error::Encoding)?;
        let body = match text.strip_suffix('\n') {
            Some(body) => body,
            None if text.is_empty() => return Ok(Self::new(origin)),
            None => return Err(Error::Unterminated),
        };
        let mut table = Self::new(origin);
        let mut last: Option<Key> = None;
        for (index, text) in body.split('\n').enumerate() {
            let line = index + 1;
            let (key, answer) = grant(line, text)?;
            if last.as_ref().is_some_and(|last| *last >= key) {
                return Err(Error::Order { line, key });
            }
            let refused = |source| Error::Refused { line, source };
            table.admits(&key, answer).map_err(refused)?;
            let lasting = Lasting::new(key.clone()).map_err(refused)?;
            table.set(lasting, answer).map_err(refused)?;
            last = Some(key);
        }
        Ok(table)
    }

    /// Its one text, which [`Table::read`] reads back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for (key, answer) in &self.grants {
            let _ = write!(text, "{} {} {answer}", key.subject, key.resource);
            if let Some(object) = &key.object {
                let _ = write!(text, " {object}");
            }
            text.push('\n');
        }
        text
    }

    /// Whose table it is.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.origin
    }

    /// The answer it holds for `key`, if any.
    #[must_use]
    pub fn answer(&self, key: &Lasting) -> Option<Answer> {
        self.grants.get(key.key()).copied()
    }

    /// Holds `answer` for `key`, in place of any before.
    ///
    /// # Errors
    ///
    /// [`Refused`] for an answer the resource does not take, a subject the
    /// table's origin grants nothing, a person's privacy in the project's
    /// table of a machine with persons, and a denial in the project's.
    pub fn set(&mut self, key: Lasting, answer: Answer) -> Result<(), Refused> {
        self.admits(key.key(), answer)?;
        let key = key.into_key();
        if self.origin == Origin::Project(Machine::WithPersons)
            && (key.subject.kind() == Kind::App || key.resource.senses())
        {
            return Err(Refused::Privacy {
                subject: key.subject,
                resource: key.resource,
            });
        }
        if matches!(self.origin, Origin::Project(_)) && answer == Answer::Denied {
            return Err(Refused::Denial {
                origin: self.origin,
            });
        }
        self.grants.insert(key, answer);
        Ok(())
    }

    /// Whether `answer` fits `key`'s resource and the table's origin grants
    /// `key`'s subject anything: what is refused before whether the subject
    /// names itself again is asked.
    fn admits(&self, key: &Key, answer: Answer) -> Result<(), Refused> {
        if !answer.fits(key.resource) {
            return Err(Refused::Answer {
                resource: key.resource,
                answer,
            });
        }
        if !self.origin.takes(&key.subject) {
            return Err(Refused::Subject {
                subject: key.subject.clone(),
                origin: self.origin,
            });
        }
        Ok(())
    }

    /// Forgets the answer for `key`, so that the subject is asked again;
    /// the answer it held, if any.
    pub fn remove(&mut self, key: &Lasting) -> Option<Answer> {
        self.grants.remove(key.key())
    }

    /// Makes a precise grant of `key` approximate: the person narrowed the
    /// location. Any other answer stays as it is, and none is added.
    pub(crate) fn coarsen(&mut self, key: &Coarsenable) {
        if let Some(answer) = self.grants.get_mut(key.key())
            && *answer == Answer::Precise
        {
            *answer = Answer::Approximate;
        }
    }

    /// Holds a denial of `key`, in place of any answer before: the person
    /// narrowed it to never. Its one caller, [`crate::decision::narrowed`],
    /// has found the table a person's and the subject one it takes and
    /// remembers, and a denial fits every resource, so that nothing
    /// [`Table::set`] refuses can be held by it.
    pub(crate) fn deny(&mut self, key: Lasting) {
        self.grants.insert(key.into_key(), Answer::Denied);
    }

    /// Forgets every answer for `subject` -- an app taken off the machine
    /// --; how many it held.
    pub fn forget(&mut self, subject: &Subject) -> usize {
        let before = self.grants.len();
        self.grants.retain(|key, _| key.subject != *subject);
        before - self.grants.len()
    }

    /// Every grant, in the table's order.
    pub fn grants(&self) -> impl Iterator<Item = (&Key, Answer)> {
        self.grants.iter().map(|(key, answer)| (key, *answer))
    }

    /// The grants of `subject`: its privacy page.
    pub fn of<'a>(&'a self, subject: &'a Subject) -> impl Iterator<Item = (&'a Key, Answer)> {
        self.grants()
            .filter(move |(key, _)| key.subject == *subject)
    }

    /// The grants of `resource`: the resource's privacy page.
    pub fn for_resource(&self, resource: Resource) -> impl Iterator<Item = (&Key, Answer)> {
        self.grants()
            .filter(move |(key, _)| key.resource == resource)
    }

    /// How many grants it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }
}

/// Reads line `line`, `text`, as a grant: its key and answer.
fn grant(line: usize, text: &str) -> Result<(Key, Answer), Error> {
    let fields: Vec<&str> = text.split(' ').collect();
    let (subject, resource, answer, object) = match fields[..] {
        [subject, resource, answer] => (subject, resource, answer, None),
        [subject, resource, answer, object] => (subject, resource, answer, Some(object)),
        _ => {
            return Err(Error::Fields {
                line,
                fields: fields.len(),
            });
        }
    };
    let subject = Subject::read(subject).map_err(|source| Error::Subject { line, source })?;
    let resource =
        Resource::from_str(resource).map_err(|source| Error::Resource { line, source })?;
    let answer = Answer::ALL
        .into_iter()
        .find(|known| known.word() == answer)
        .ok_or_else(|| Error::Answer {
            line,
            word: answer.to_owned(),
        })?;
    let key = Key::new(subject, resource, object.map(str::to_owned))
        .map_err(|source| Error::Refused { line, source })?;
    Ok((key, answer))
}

/// Whether `name` may name an object of `resource`: for secrets a subject
/// a person's table may hold, else 1 to [`OBJECT`] bytes of ASCII letters,
/// digits and `._:@+-`.
fn is_object(resource: Resource, name: &str) -> bool {
    if resource == Resource::Secrets {
        return Subject::read(name)
            .is_ok_and(|owner| Origin::Person.takes(&owner) && owner.remembered());
    }
    !name.is_empty()
        && name.len() <= OBJECT
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:@+-".contains(&byte))
}

#[cfg(test)]
mod tests {

    use super::{Answer, Coarsenable, Error, Key, Lasting, Machine, Origin, Refused, SIZE, Table};
    use crate::resource::{Access, Resource};
    use crate::subject::Subject;

    fn subject(text: &str) -> Subject {
        Subject::read(text).unwrap()
    }

    /// `key`, whose subject names itself again.
    fn lasting(key: &Key) -> Lasting {
        Lasting::new(key.clone()).unwrap()
    }

    fn key(text: &str, resource: Resource) -> Key {
        Key::new(subject(text), resource, None).unwrap()
    }

    const PERSON: &str = "app:org.example.Mail secrets allowed app:org.example.Wallet\n\
                          app:org.gnome.Maps location approximate\n\
                          app:org.gnome.Maps camera denied\n\
                          unit:backup.service location precise\n\
                          unit:recorder.service microphone allowed\n";

    #[test]
    fn a_person_s_table_reads_and_is_written_again_byte_for_byte() {
        let table = Table::read(PERSON.as_bytes(), Origin::Person).unwrap();
        assert_eq!(table.len(), 5);
        assert_eq!(table.written(), PERSON);
        assert_eq!(
            table.answer(&lasting(&key("app:org.gnome.Maps", Resource::Location))),
            Some(Answer::Approximate)
        );
        assert_eq!(
            table.answer(&lasting(&key("app:org.gnome.Maps", Resource::Microphone))),
            None
        );
    }

    #[test]
    fn an_empty_input_is_an_empty_table() {
        let attended = Origin::Project(Machine::WithPersons);
        let table = Table::read(b"", attended).unwrap();
        assert!(table.is_empty());
        assert_eq!(table.origin(), attended);
        assert_eq!(table.written(), "");
    }

    #[test]
    fn a_table_that_is_too_large_is_refused_unread() {
        let input = vec![b'x'; SIZE + 1];
        assert_eq!(
            Table::read(&input, Origin::Person),
            Err(Error::Size(SIZE + 1))
        );
    }

    #[test]
    fn a_table_s_form_is_its_one_form() {
        for (input, expected) in [
            (&b"\xff\n"[..], Error::Encoding),
            (b"app:a.b camera allowed", Error::Unterminated),
            (b"\n", Error::Fields { line: 1, fields: 1 }),
            (
                b"app:a.b  camera allowed\n",
                Error::Resource {
                    line: 1,
                    source: crate::resource::Unknown(String::new()),
                },
            ),
            (
                b"app:a.b camera allowed x y\n",
                Error::Fields { line: 1, fields: 5 },
            ),
            (
                b"app:a.b camera allowed\r\n",
                Error::Answer {
                    line: 1,
                    word: "allowed\r".to_owned(),
                },
            ),
        ] {
            assert_eq!(Table::read(input, Origin::Person), Err(expected));
        }
    }

    #[test]
    fn a_line_s_error_names_the_line_and_its_cause() {
        let input = b"app:a.b camera allowed\napp:a camera allowed\n";
        let error = Table::read(input, Origin::Person).unwrap_err();
        assert!(matches!(error, Error::Subject { line: 2, .. }));
        assert_eq!(
            atomos_error::said(&error),
            "line 2: \"a\" is no app's id: two or more elements of letters, digits, `_` and \
             `-`, joined by dots, none beginning with a digit, and every name of its unit 255 \
             bytes at most"
        );
        let error = Table::read(b"app:a.b contacts allowed\n", Origin::Person).unwrap_err();
        assert!(matches!(error, Error::Resource { line: 1, .. }));
        assert_eq!(
            Table::read(b"app:a.b camera yes\n", Origin::Person),
            Err(Error::Answer {
                line: 1,
                word: "yes".to_owned()
            })
        );
    }

    #[test]
    fn keys_are_in_order_and_once() {
        let twice = b"app:a.b camera allowed\napp:a.b camera denied\n";
        assert_eq!(
            Table::read(twice, Origin::Person),
            Err(Error::Order {
                line: 2,
                key: key("app:a.b", Resource::Camera)
            })
        );
        assert_eq!(
            Table::read(twice, Origin::Person).unwrap_err().to_string(),
            "line 2: app:a.b camera comes after the line before it, and only once"
        );
        let reversed = b"unit:a.service camera allowed\napp:a.b camera allowed\n";
        assert!(matches!(
            Table::read(reversed, Origin::Person),
            Err(Error::Order { line: 2, .. })
        ));
        let resources = b"app:a.b camera allowed\napp:a.b location precise\n";
        assert!(matches!(
            Table::read(resources, Origin::Person),
            Err(Error::Order { line: 2, .. })
        ));
    }

    #[test]
    fn a_resource_per_object_names_one_and_no_other_does() {
        assert_eq!(
            Table::read(b"app:a.b secrets allowed\n", Origin::Person),
            Err(Error::Refused {
                line: 1,
                source: Refused::NoObject(Resource::Secrets)
            })
        );
        assert_eq!(
            Table::read(b"app:a.b camera allowed c.d\n", Origin::Person),
            Err(Error::Refused {
                line: 1,
                source: Refused::Object(Resource::Camera)
            })
        );
        assert_eq!(
            Table::read(b"app:a.b secrets allowed wallet\n", Origin::Person),
            Err(Error::Refused {
                line: 1,
                source: Refused::ObjectName("wallet".to_owned())
            })
        );
        assert!(Table::read(b"app:a.b devices allowed usb:1d6b:0002\n", Origin::Person).is_ok());
        assert!(Table::read(b"app:a.b files allowed d/1\n", Origin::Person).is_err());
        let longest = format!("app:a.b files allowed {}\n", "f".repeat(255));
        assert!(Table::read(longest.as_bytes(), Origin::Person).is_ok());
        let longer = format!("app:a.b files allowed {}\n", "f".repeat(256));
        assert!(Table::read(longer.as_bytes(), Origin::Person).is_err());
    }

    #[test]
    fn secrets_are_named_by_an_owner_a_person_s_table_may_hold() {
        for owner in ["app:c.d", "unit:vault.service"] {
            let line = format!("app:a.b secrets allowed {owner}\n");
            assert!(
                Table::read(line.as_bytes(), Origin::Person).is_ok(),
                "{owner}"
            );
        }
        for owner in [
            "service:a.service",
            "transient:run-u1.service",
            "session:c1",
            "terminal:0123456789abcdef0123456789abcdef",
            "c.d",
        ] {
            let line = format!("app:a.b secrets allowed {owner}\n");
            assert_eq!(
                Table::read(line.as_bytes(), Origin::Person),
                Err(Error::Refused {
                    line: 1,
                    source: Refused::ObjectName(owner.to_owned())
                })
            );
        }
    }

    /// Verifies: REQ-PERM-284. Technique: partition. Oracle: specification.
    #[test]
    fn a_subject_nothing_names_again_is_never_kept() {
        let error = Table::read(
            b"transient:run-u42.service camera allowed\n",
            Origin::Person,
        )
        .unwrap_err();
        assert_eq!(
            atomos_error::said(&error),
            "line 1: transient:run-u42.service is named by nothing that names it again, and is \
             asked only this time: never kept"
        );
        // A session and a terminal's tab, whose IDs name nothing once they
        // end, keep no answer: no remembered "allow" reaches either
        // (permissionseverywhere section 3; decision 0274 as amended
        // 2026-12-28).
        for line in [
            "session:c4 microphone allowed\n",
            "session:c4 camera denied\n",
            "terminal:0123456789abcdef0123456789abcdef location precise\n",
        ] {
            assert!(
                matches!(
                    Table::read(line.as_bytes(), Origin::Person),
                    Err(Error::Refused {
                        source: Refused::Unremembered(_),
                        ..
                    })
                ),
                "{line}"
            );
        }
    }

    /// Verifies: R22.35. Technique: breaker. Oracle: specification --
    /// decision 0274: an app told by a transient unit of its name is held
    /// in no table, the project's of a machine without a person no more
    /// than a person's.
    #[test]
    fn an_app_told_by_a_transient_unit_is_kept_in_no_table() {
        let scope = atomos_systemd_client::unit::Unit {
            id: "app-org.example.Kiosk-1.scope".to_owned(),
            load_state: atomos_systemd_client::unit::LoadState::Loaded,
            active_state: atomos_systemd_client::unit::ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        };
        let key = Key::new(Subject::app(&scope).unwrap(), Resource::Location, None).unwrap();
        assert_eq!(
            Lasting::new(key.clone()),
            Err(Refused::Unremembered(key.subject().clone()))
        );
    }

    #[test]
    fn the_location_alone_is_precise_or_approximate() {
        assert_eq!(
            Table::read(b"app:a.b location allowed\n", Origin::Person),
            Err(Error::Refused {
                line: 1,
                source: Refused::Answer {
                    resource: Resource::Location,
                    answer: Answer::Allowed
                }
            })
        );
        assert!(Table::read(b"app:a.b camera approximate\n", Origin::Person).is_err());
        assert!(Table::read(b"app:a.b camera precise\n", Origin::Person).is_err());
        assert!(Table::read(b"app:a.b location denied\n", Origin::Person).is_ok());
    }

    #[test]
    fn a_person_grants_no_service() {
        let error =
            Table::read(b"service:a.service location precise\n", Origin::Person).unwrap_err();
        assert_eq!(
            error,
            Error::Refused {
                line: 1,
                source: Refused::Subject {
                    subject: subject("service:a.service"),
                    origin: Origin::Person
                }
            }
        );
        assert_eq!(
            atomos_error::said(&error),
            "line 1: service:a.service is granted nothing in a person's table"
        );
    }

    /// Verifies: REQ-PERM-283.
    ///
    /// Requirement: on a machine without a person the project declares what
    /// its apps and services reach, and denies nothing (decision 0274; the
    /// owner, 2026-12-22, ~22:29 and ~22:31) -- a doorbell, whose
    /// administrators reach it by SSH alone, a machine without a person
    /// (the coordinator, 2026-12-23: a remote shell is no person in front
    /// of the sensor), its service granted the camera. Technique: one grant
    /// of each subject kind the project may name, and each it may not.
    /// Oracle: the decision's text.
    #[test]
    fn the_project_declares_apps_and_services_of_a_machine_without_a_person() {
        let unattended = Origin::Project(Machine::WithoutPerson);
        let project = "app:org.example.Kiosk location approximate\n\
                       service:doorbell.service camera allowed\n";
        assert_eq!(
            Table::read(project.as_bytes(), unattended)
                .unwrap()
                .written(),
            project
        );
        for consent in [
            "unit:a.service camera allowed\n",
            "session:c1 camera allowed\n",
        ] {
            assert!(matches!(
                Table::read(consent.as_bytes(), unattended),
                Err(Error::Refused {
                    source: Refused::Subject { .. },
                    ..
                })
            ));
        }
        let error = Table::read(b"app:a.b camera denied\n", unattended).unwrap_err();
        assert_eq!(
            atomos_error::said(&error),
            "line 1: the project's table of a machine without a person grants, and denies \
             nothing: what it does not grant is asked for"
        );
    }

    /// Verifies: REQ-PERM-283.
    ///
    /// Requirement: on a machine with persons a project never sets a
    /// person's privacy -- no app's anything, nobody's sensor, granted or
    /// denied -- and the build refuses it saying why (the owner,
    /// 2026-12-22, ~22:29 and ~22:31). Technique: each resource for an app
    /// and for a service, granted and denied. Oracle: his words -- the
    /// person at the machine alone allows an app, and a sensor of anyone's.
    #[test]
    fn a_project_sets_no_person_s_privacy_on_a_machine_with_persons() {
        let attended = Origin::Project(Machine::WithPersons);
        for resource in Resource::ALL {
            let object = if resource == Resource::Secrets {
                " app:a.b"
            } else if resource.per_object() {
                " d1"
            } else {
                ""
            };
            for subject in ["app:org.example.Conference", "service:a.service"] {
                for answer in ["allowed", "denied"] {
                    let answer = if resource.coarsens() && answer == "allowed" {
                        "precise"
                    } else {
                        answer
                    };
                    let line = format!("{subject} {resource} {answer}{object}\n");
                    let read = Table::read(line.as_bytes(), attended);
                    let private = subject.starts_with("app:") || resource.senses();
                    let refused = matches!(
                        read,
                        Err(Error::Refused {
                            source: Refused::Privacy { .. },
                            ..
                        })
                    );
                    assert_eq!(refused, private, "{line}");
                    if !private {
                        assert_eq!(read.is_ok(), answer != "denied", "{line}");
                    }
                }
            }
        }
        let error =
            Table::read(b"app:org.example.Conference camera allowed\n", attended).unwrap_err();
        assert_eq!(
            atomos_error::said(&error),
            "line 1: app:org.example.Conference camera is the person's privacy, which the person \
             at the machine alone allows: no project grants or denies it on a machine with persons"
        );
        let services = "service:atomos-backup.service devices allowed usb:0781:5583\n";
        assert_eq!(
            Table::read(services.as_bytes(), attended)
                .unwrap()
                .written(),
            services
        );
    }

    #[test]
    fn an_answer_set_replaces_the_one_before_and_removed_is_asked_again() {
        let mut table = Table::new(Origin::Person);
        let maps = key("app:org.gnome.Maps", Resource::Location);
        table.set(lasting(&maps), Answer::Precise).unwrap();
        table.set(lasting(&maps), Answer::Approximate).unwrap();
        assert_eq!(table.answer(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(table.remove(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(table.remove(&lasting(&maps)), None);
        assert!(table.is_empty());
    }

    #[test]
    fn an_app_taken_off_is_forgotten_whole() {
        let mut table = Table::read(PERSON.as_bytes(), Origin::Person).unwrap();
        assert_eq!(table.forget(&subject("app:org.gnome.Maps")), 2);
        assert_eq!(table.forget(&subject("app:org.gnome.Maps")), 0);
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn a_privacy_page_lists_a_subject_s_or_a_resource_s_grants() {
        let table = Table::read(PERSON.as_bytes(), Origin::Person).unwrap();
        let maps = subject("app:org.gnome.Maps");
        let of_maps: Vec<(Resource, Answer)> = table
            .of(&maps)
            .map(|(key, answer)| (key.resource(), answer))
            .collect();
        assert_eq!(
            of_maps,
            [
                (Resource::Location, Answer::Approximate),
                (Resource::Camera, Answer::Denied)
            ]
        );
        let located: Vec<String> = table
            .for_resource(Resource::Location)
            .map(|(key, _)| key.subject().to_string())
            .collect();
        assert_eq!(located, ["app:org.gnome.Maps", "unit:backup.service"]);
        let secrets = table.for_resource(Resource::Secrets).next().unwrap().0;
        assert_eq!(secrets.object(), Some("app:org.example.Wallet"));
        assert_eq!(
            secrets.to_string(),
            "app:org.example.Mail secrets of app:org.example.Wallet"
        );
    }

    /// Requirement: "approximate" is said only of a resource that has an
    /// approximate form (narrowinghole). Technique: every resource, each
    /// key offered. Oracle: [`crate::resource::Resource::coarsens`].
    #[test]
    fn a_key_is_coarsenable_exactly_where_its_resource_coarsens() {
        for resource in Resource::ALL {
            let object = resource
                .per_object()
                .then(|| "app:org.example.Wallet".to_owned());
            let key = Key::new(subject("app:org.gnome.Maps"), resource, object).unwrap();
            match Coarsenable::new(key.clone()) {
                Ok(coarsenable) => {
                    assert!(resource.coarsens(), "{resource}");
                    assert_eq!(coarsenable.key(), &key);
                    assert_eq!(coarsenable.into_key(), key);
                }
                Err(refused) => {
                    assert!(!resource.coarsens(), "{resource}");
                    assert_eq!(
                        refused,
                        Refused::Answer {
                            resource,
                            answer: Answer::Approximate
                        }
                    );
                    assert_eq!(
                        refused.to_string(),
                        format!("{resource} is never approximate")
                    );
                }
            }
        }
    }

    #[test]
    fn a_precise_grant_coarsened_is_approximate_and_nothing_else_changes() {
        let mut table = Table::new(Origin::Person);
        let maps = key("app:org.gnome.Maps", Resource::Location);
        let chat = key("app:org.example.Chat", Resource::Location);
        let snapshot = key("app:org.gnome.Snapshot", Resource::Location);
        let absent = key("app:org.example.Absent", Resource::Location);
        table.set(lasting(&maps), Answer::Precise).unwrap();
        table.set(lasting(&chat), Answer::Approximate).unwrap();
        table.set(lasting(&snapshot), Answer::Denied).unwrap();
        for held in [&maps, &chat, &snapshot, &absent] {
            table.coarsen(&Coarsenable::new(held.clone()).unwrap());
        }
        assert_eq!(table.answer(&lasting(&maps)), Some(Answer::Approximate));
        assert_eq!(table.answer(&lasting(&chat)), Some(Answer::Approximate));
        assert_eq!(table.answer(&lasting(&snapshot)), Some(Answer::Denied));
        assert_eq!(table.answer(&lasting(&absent)), None);
        assert_eq!(table.len(), 3);
    }

    #[test]
    fn a_denial_held_replaces_the_answer_before_and_adds_one_where_none_was() {
        let mut table = Table::new(Origin::Person);
        let maps = key("app:org.gnome.Maps", Resource::Location);
        let snapshot = key("app:org.gnome.Snapshot", Resource::Camera);
        table.set(lasting(&maps), Answer::Precise).unwrap();
        table.deny(lasting(&maps));
        table.deny(lasting(&snapshot));
        assert_eq!(table.answer(&lasting(&maps)), Some(Answer::Denied));
        assert_eq!(table.answer(&lasting(&snapshot)), Some(Answer::Denied));
        assert_eq!(table.len(), 2);
        assert_eq!(
            Table::read(table.written().as_bytes(), Origin::Person),
            Ok(table)
        );
    }

    #[test]
    fn an_answer_gives_what_its_word_says() {
        assert_eq!(Answer::Precise.access(), Some(Access::Whole));
        assert_eq!(Answer::Allowed.access(), Some(Access::Whole));
        assert_eq!(Answer::Approximate.access(), Some(Access::Approximate));
        assert_eq!(Answer::Denied.access(), None);
        for resource in Resource::ALL {
            for access in [Access::Approximate, Access::Whole] {
                let answer = Answer::giving(resource, access);
                assert!(answer.fits(resource));
                let given = answer.access().unwrap();
                assert!(given == access || !resource.coarsens());
            }
        }
    }
}

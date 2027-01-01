// SPDX-License-Identifier: Apache-2.0

//! The portal on the session's bus: the name `org.freedesktop.portal.Desktop`,
//! its one object `/org/freedesktop/portal/desktop`, and every message that
//! comes, answered in order on one thread (decision 0227).
//!
//! **One thread, one connection, no executor.** Every portal of this slice
//! answers at once -- a setting read, a file moved -- and the one question
//! the portal asks while it answers, who the caller is, the bus answers
//! itself; the connection keeps what else comes meanwhile, in order
//! (`atomos-dbus`, decision 0150). A portal that waits for a person -- a
//! file chooser -- answers through a request object instead
//! ([`crate::request`]); none is served yet (roadmap M22.98, M22.175), so a
//! call of a request's or a session's own methods at its path finds no
//! object.
//!
//! **What it answers.** `org.freedesktop.portal.Settings` ([`settings`]) and
//! `org.freedesktop.portal.Trash` ([`trash`]), each with its `version`
//! property; `org.freedesktop.DBus.Properties` and
//! `org.freedesktop.DBus.Introspectable`, whose description names exactly
//! those -- GTK uses a portal whose `version` answers, and must not be told
//! of one the portal does not serve. Everything else is refused with the
//! error the D-Bus specification names for it ([`crate::call`]). Where
//! the schemas cannot be read, the Settings portal is not served at all: a
//! toolkit takes a key the portal's answer leaves out as its own default,
//! not the person's, so it is better told of no Settings portal and reads
//! the person's settings itself.
//!
//! **What it follows.** dconf's service says on the bus when it wrote the
//! person's database (`ca.desrt.dconf.Writer.Notify`); the portal then
//! reads the settings again and says each that changed
//! (`SettingChanged`). It heeds the notice of the holder of dconf's name
//! (`ca.desrt.dconf`) alone, which it follows by the bus's own word, with
//! atomos-dbus's follower of a name's owner
//! ([`atomos_dbus::owner::Followed`]): anybody else's, broadcast or sent to
//! it, is passed over. **Its one reaction to the name changing hands**: the
//! new holder's notices alone are heeded from then on, and nobody's while
//! nobody holds it; the settings are not read again then, as a write is
//! told by the holder that made it, before it leaves the name. Where
//! messages were let go while it waited for an answer, it asks who holds
//! the name and reads the settings again. dconf's own notices
//! come as often as anybody asks dconf to write, which the broker of
//! roadmap M22.37 limits (decision 0227).

use std::path::PathBuf;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Flags, Kind, Message};
use atomos_dbus::owner::{Followed, Heard};
use atomos_dbus::specified::{
    ACCESS_DENIED, PROPERTY_READ_ONLY, UNKNOWN_INTERFACE, UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
};
use atomos_dbus::value::{self, Array, Value};
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::portal::{
    PORTAL_FILE_NOT_TRASHED, PORTAL_FILE_TRASHED, PORTAL_MESSAGES_LET_GO,
    PORTAL_SETTINGS_DATABASE_UNREAD, PORTAL_SETTINGS_DEFAULTS, PORTAL_SETTINGS_NOT_SERVED,
    PORTAL_TRASH_CALLER_UNKNOWN,
};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_portal_interface::Direction;
use atomos_trash::Trash;

use crate::call::{self, Call, Method, PATH};
use crate::dconf::{self, Databases};
use crate::schemas::{self, Schema};
use crate::settings::{self, Snapshot};
use crate::{caller, trash};

/// The portal's name on the bus.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Desktop");

/// What introspection answers: the interfaces served.
pub const INTROSPECTION: &str = concat!(
    include_str!("../data/introspection/base.xml"),
    include_str!("../data/introspection/settings.xml"),
    include_str!("../data/introspection/trash.xml"),
);

/// What introspection answers where the Settings portal is not served.
pub const WITHOUT_SETTINGS: &str = concat!(
    include_str!("../data/introspection/base.xml"),
    include_str!("../data/introspection/trash.xml"),
);

/// dconf's service's interface, whose `Notify` says it wrote.
pub const DCONF_WRITER: &str = "ca.desrt.dconf.Writer";

/// dconf's service's name on the bus.
pub const DCONF: &str = "ca.desrt.dconf";

/// How long the bus is given to answer a question of the portal's, and to
/// take a message: it answers its own questions at once. Every D-Bus
/// library's patience by default ([`REPLY_TIMEOUT`]).
///
/// The portal makes no call to the compositor's privileged interfaces yet:
/// today their one caller is `busctl`, with the same default of its own.
/// Once the portal makes one (roadmap M22.42), that call waits this, of
/// which the compositor gives the judgment half
/// (`atomos_compositor::interfaces::JUDGED_WITHIN`, decision 0219).
pub const PATIENCE: Duration = REPLY_TIMEOUT;

/// How long one wait for a message lasts before the next.
const IDLE: Duration = Duration::from_secs(3600);

atomos_error::error! {
    /// Why the portal stopped answering.
    #[derive(Debug)]
    pub enum Error {
        /// The connection failed.
        #[error("the session's bus failed")]
        Connection(#[from] connection::Error),
        /// An answer made no message.
        #[error("an answer made no message")]
        Message(#[from] message::Error),
        /// Values made no array.
        #[error("an answer's values made no array")]
        Value(#[from] value::Error),
    }
}

/// Where the portal reads and writes the person's files.
#[derive(Debug, Clone)]
pub struct Places {
    /// The person's user.
    pub uid: u32,
    /// dconf's files.
    pub dconf: dconf::Places,
    /// The compiled schemas, `/usr/share/glib-2.0/schemas/gschemas.compiled`.
    pub schemas: PathBuf,
    /// The desktops `XDG_CURRENT_DESKTOP` names, in order.
    pub desktops: Vec<String>,
    /// The way the session's language is written, which side of a header
    /// bar is its right.
    pub direction: Direction,
    /// `$XDG_DATA_HOME`, whose `Trash` is the person's.
    pub data: PathBuf,
    /// The processes' files, `/proc`.
    pub processes: PathBuf,
    /// The kernel's mount table, the portal's own: the file systems whose
    /// trashes a file handed over may go in.
    pub mount_table: PathBuf,
}

/// The portal: where it reads, and the Settings portal's schemas and the
/// settings last read -- none where the schemas could not be read.
#[derive(Debug)]
pub struct Portal {
    places: Places,
    settings: Option<(Vec<Schema>, Snapshot)>,
    /// What was said of the person's settings' files when they were last
    /// read -- a database read as empty, a profile that did not read --:
    /// said again only once it changed.
    unread: Vec<Unread>,
}

impl Portal {
    /// The portal over `places`: the schemas read once -- an image's do
    /// not change while it runs -- and the person's settings read now.
    /// Where the schemas cannot be read, which is said, the Settings portal
    /// is not served.
    pub fn new(places: Places, journal: &mut dyn atomos_journal::Journal) -> Self {
        let read = std::fs::read(&places.schemas)
            .map_err(|error| {
                format!(
                    "{} could not be read: {}",
                    places.schemas.display(),
                    said(&error)
                )
            })
            .and_then(|bytes| {
                schemas::read(&bytes, &settings::SCHEMAS).map_err(|error| said(&error))
            });
        let schemas = match read {
            Ok(schemas) => Some(schemas),
            Err(why) => {
                journal.say(
                    Priority::Error,
                    &PORTAL_SETTINGS_NOT_SERVED,
                    format_args!("the Settings portal is not served: {why}"),
                );
                None
            }
        };
        let mut unread = Vec::new();
        let settings = schemas.map(|schemas| {
            let snapshot = taken(&places, &schemas, &mut unread, journal);
            (schemas, snapshot)
        });
        Self {
            places,
            settings,
            unread,
        }
    }

    /// The portal that serves, following dconf: the bus on `connection`
    /// asked for dconf's notices of writes and for each change of who holds
    /// dconf's name, then who holds it now, and the settings read again --
    /// a write since [`Portal::new`] read them, before the portal followed
    /// dconf, is not lost.
    ///
    /// # Errors
    ///
    /// What failed on the connection.
    pub fn follow(
        self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Serving, Error> {
        let notices = MatchRule::new()
            .kind(Kind::Signal)
            .sender(DCONF)
            .and_then(|rule| rule.interface(DCONF_WRITER))
            .and_then(|rule| rule.member("Notify"))
            .map_err(connection::Error::from)?;
        connection.add_match(&notices, PATIENCE)?;
        let mut serving = Serving {
            writer: Followed::follow(connection, DCONF, PATIENCE)?,
            portal: self,
        };
        serving.portal.reread(connection, journal)?;
        Ok(serving)
    }

    /// The settings read again, and each that changed said: nothing where
    /// the Settings portal is not served.
    fn reread(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let Some((schemas, snapshot)) = &mut self.settings else {
            return Ok(());
        };
        let newer = taken(&self.places, schemas, &mut self.unread, journal);
        for (namespace, key, value) in snapshot.changes(&newer) {
            let body = vec![namespace.into(), key.into(), variant(value)];
            let signal = Message::signal(PATH, settings::INTERFACE, "SettingChanged")
                .and_then(|signal| signal.with_body(body))?;
            connection.send(&signal, PATIENCE)?;
        }
        *snapshot = newer;
        Ok(())
    }

    /// The answer to the call `call`, as a message.
    fn answer(
        &self,
        connection: &mut Connection,
        call: &mut Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Message, Error> {
        Ok(match self.answered(connection, call, journal)? {
            Answer::Return(body) => {
                Message::method_return(call).and_then(|answer| answer.with_body(body))?
            }
            Answer::Refusal(name, text) => Message::error(call, name, &text)?,
        })
    }

    /// What the call `call` is answered: its return's values, or the error
    /// it is refused with.
    fn answered(
        &self,
        connection: &mut Connection,
        call: &mut Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Answer, Error> {
        let snapshot = self.settings.as_ref().map(|(_, snapshot)| snapshot);
        let unserved = |interface: &str| {
            Answer::Refusal(
                UNKNOWN_INTERFACE,
                format!("the portal serves no {interface}"),
            )
        };
        let method = match call::read(call) {
            Call::Portal(method) => method,
            // No asking portal is served yet, so no request or session
            // lives: its path finds no object.
            Call::Request(path, _) | Call::Session(path, _) => {
                return Ok(Answer::Refusal(UNKNOWN_OBJECT, call::absent(&path)));
            }
            Call::Refused(name, text) => return Ok(Answer::Refusal(name, text)),
        };
        Ok(match (method, snapshot) {
            (Method::Introspect, Some(_)) => Answer::Return(vec![INTROSPECTION.into()]),
            (Method::Introspect, None) => Answer::Return(vec![WITHOUT_SETTINGS.into()]),
            (
                Method::Get {
                    interface,
                    property,
                },
                _,
            ) => match self.version(&interface) {
                Some(version) if property == "version" => {
                    Answer::Return(vec![variant(Value::Uint32(version))])
                }
                Some(_) => Answer::Refusal(
                    UNKNOWN_PROPERTY,
                    format!("{interface} has no property {property}"),
                ),
                None => unserved(&interface),
            },
            (Method::GetAll { interface }, _) => match self.version(&interface) {
                Some(version) => Answer::Return(vec![properties(version)]),
                None => unserved(&interface),
            },
            (Method::Set, _) => Answer::Refusal(
                PROPERTY_READ_ONLY,
                "the portal's properties are read-only".to_owned(),
            ),
            (Method::ReadAll { patterns }, Some(snapshot)) => {
                let patterns: Vec<&str> = patterns.iter().map(String::as_str).collect();
                Answer::Return(vec![snapshot.read_all(&patterns)?])
            }
            (
                Method::ReadOne {
                    namespace,
                    key,
                    old,
                },
                Some(snapshot),
            ) => {
                match (snapshot.read_one(&namespace, &key), old) {
                    // `Read` answers in two variants, as xdg-desktop-portal
                    // always has (the specification says why).
                    (Some(found), true) => Answer::Return(vec![variant(variant(found.clone()))]),
                    (Some(found), false) => Answer::Return(vec![variant(found.clone())]),
                    (None, _) => Answer::Refusal(
                        settings::NOT_FOUND,
                        "Requested setting not found".to_owned(),
                    ),
                }
            }
            (Method::ReadAll { .. } | Method::ReadOne { .. }, None) => {
                unserved(settings::INTERFACE.word())
            }
            (Method::TrashFile { descriptor }, _) => {
                self.trash(connection, call, descriptor, journal)
            }
        })
    }

    /// The version of the interface `interface`, where it is served.
    fn version(&self, interface: &str) -> Option<u32> {
        if interface == settings::INTERFACE.word() {
            self.settings.as_ref().map(|_| settings::VERSION)
        } else if interface == trash::INTERFACE.word() {
            Some(trash::VERSION)
        } else {
            None
        }
    }

    /// `TrashFile`'s answer: 1 where the file was moved to the trash, 0
    /// where it was not -- each said, with the app that asked.
    fn trash(
        &self,
        connection: &mut Connection,
        call: &mut Message,
        descriptor: u32,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Answer {
        let fds = call.take_fds();
        let file = usize::try_from(descriptor)
            .ok()
            .and_then(|index| fds.get(index));
        let app = match caller::of(
            connection,
            call,
            self.places.uid,
            &self.places.processes,
            PATIENCE,
        ) {
            Ok(caller) => caller.app,
            Err(error) => {
                journal.say(
                    Priority::Warning,
                    &PORTAL_TRASH_CALLER_UNKNOWN,
                    format_args!("a file was not trashed: {}", said(&error)),
                );
                return Answer::Refusal(ACCESS_DENIED, "the caller could not be told".to_owned());
            }
        };
        // The person's trash, the other file systems' read from the mount
        // table.
        let person = Trash::new(&self.places.data, self.places.uid, &self.places.mount_table);
        let result = match trash::trashed(file, &app, &person) {
            // The app and the act, never the file's name: no document's
            // name enters the journal (D-20261230-0006-2).
            Ok(_) => {
                journal.say(
                    Priority::Info,
                    &PORTAL_FILE_TRASHED,
                    format_args!("{app} trashed a file"),
                );
                1_u32
            }
            // The cause by its kind, never the path the error names: no
            // document's name enters the journal (D-20261230-0006-2).
            Err(error) => {
                journal.say(
                    Priority::Notice,
                    &PORTAL_FILE_NOT_TRASHED,
                    format_args!(
                        "{app} asked to trash a file, and it was not: {}",
                        error.cause()
                    ),
                );
                0
            }
        };
        Answer::Return(vec![result.into()])
    }
}

/// What a call is answered.
enum Answer {
    /// A return of these values.
    Return(Vec<Value>),
    /// A refusal: the error's name, and its text.
    Refusal(ReverseDomainName, String),
}

/// The portal following who holds dconf's name: what answers on the bus,
/// made by [`Portal::follow`].
#[derive(Debug)]
pub struct Serving {
    portal: Portal,
    /// Who holds [`DCONF`], followed.
    writer: Followed,
}

impl Serving {
    /// Who holds dconf's name asked again, and the settings read again:
    /// where what the bus said may have been lost.
    fn resync(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        self.writer.ask_again(connection, PATIENCE)?;
        self.portal.reread(connection, journal)
    }

    /// Answers every message that comes on `connection` until the bus
    /// closes it, which ends the person's session.
    ///
    /// # Errors
    ///
    /// What failed on the connection but its close, and an answer that
    /// made no message.
    pub fn serve(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        loop {
            // More came while a call of the portal's waited than the
            // connection keeps -- a client can send that much --: what was
            // let go may have been dconf's name changing hands, or its
            // notice, so both are asked again.
            let lost = connection.let_go();
            if lost > 0 {
                journal.say(
                    Priority::Warning,
                    &PORTAL_MESSAGES_LET_GO,
                    format_args!(
                        "{lost} message(s) were let go while the portal waited for an answer; who holds dconf's name is asked again and the settings read again"
                    ),
                );
                self.resync(connection, journal)?;
            }
            // Nothing, where nothing came within IDLE: the loop waits again.
            let received = match connection.receive(IDLE) {
                Err(connection::Error::Closed) => return Ok(()),
                received => received?,
            };
            let handled = received.map(|message| self.handle(connection, message, journal));
            handled.transpose()?;
        }
    }

    /// One message: a call answered, a notice of dconf's followed, a change
    /// of who holds dconf's name noted, and anything else passed over.
    ///
    /// # Errors
    ///
    /// What failed on the connection.
    pub fn handle(
        &mut self,
        connection: &mut Connection,
        mut message: Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        // Every message heard, in order: the follower counts what came
        // before its answer.
        let heard = self.writer.heard(&message);
        match message.kind() {
            Kind::MethodCall => {
                let answer = self.portal.answer(connection, &mut message, journal)?;
                if !message.flags().contains(Flags::NO_REPLY_EXPECTED) {
                    connection.send(&answer, PATIENCE)?;
                }
                Ok(())
            }
            Kind::Signal => {
                let notice = message
                    .interface()
                    .is_some_and(|name| **name == *DCONF_WRITER)
                    && message.member().is_some_and(|name| **name == *"Notify");
                if notice && heard == Heard::FromOwner {
                    return self.portal.reread(connection, journal);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// `value` in a variant.
fn variant(value: Value) -> Value {
    Value::Variant(Box::new(value))
}

/// The properties of an interface of the version `version`: `a{sv}`.
fn properties(version: u32) -> Value {
    Value::Array(Array::variant_dictionary([(
        "version".to_owned(),
        Value::Uint32(version),
    )]))
}

/// What of the person's settings could not be read: the message it is
/// said as, and its text.
type Unread = (&'static atomos_journal::message::Message, String);

/// The person's settings under `places`, as `schemas` give them, read now:
/// from the schemas' defaults alone where the profile cannot be read, and
/// without a database that cannot -- each said where it was not when they
/// were last read (`before`, which this leaves what it says now).
fn taken(
    places: &Places,
    schemas: &[Schema],
    before: &mut Vec<Unread>,
    journal: &mut dyn atomos_journal::Journal,
) -> Snapshot {
    let mut now: Vec<Unread> = Vec::new();
    let databases = match places.dconf.profile() {
        Ok(profile) => {
            let (databases, unread) = Databases::read(&profile, &places.dconf);
            for error in &unread {
                now.push((
                    &PORTAL_SETTINGS_DATABASE_UNREAD,
                    format!("a dconf database is read as empty: {}", said(error)),
                ));
            }
            databases
        }
        Err(error) => {
            now.push((
                &PORTAL_SETTINGS_DEFAULTS,
                format!(
                    "the person's settings are served as the schemas' defaults: {}",
                    said(&error)
                ),
            ));
            Databases::default()
        }
    };
    for (message, text) in now.iter().filter(|unread| !before.contains(unread)) {
        journal.say(Priority::Warning, message, text);
    }
    *before = now;
    let desktops: Vec<&str> = places.desktops.iter().map(String::as_str).collect();
    Snapshot::of(schemas, &databases, &desktops, places.direction)
}

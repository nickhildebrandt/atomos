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
//! **What it answers.** `org.freedesktop.portal.Settings`
//! ([`crate::settings`]), `org.freedesktop.portal.Trash`
//! ([`crate::trash`]), and the four interfaces GLib takes from the portal
//! under `GIO_USE_PORTALS=1`, which decision 0298 sets in every
//! development environment: `NetworkMonitor` ([`network`]),
//! `ProxyResolver` ([`proxy`]), `MemoryMonitor` ([`memory`]) and
//! `PowerProfileMonitor` ([`power`]) -- each with its `version`
//! property; `org.freedesktop.DBus.Properties` and
//! `org.freedesktop.DBus.Introspectable`, whose description names exactly
//! those -- GTK uses a portal whose `version` answers, and must not be told
//! of one the portal does not serve. Everything else is refused with the
//! error the D-Bus specification names for it ([`crate::call`]). Where the
//! schemas cannot be read, the Settings portal is not served at all: a
//! toolkit takes a key the portal's answer leaves out as its own default,
//! not the person's, so it is better told of no Settings portal and reads
//! the person's settings itself. The network's and the monitors'
//! interfaces are served always: GLib takes them wherever the portal's
//! name has an owner, and one not served leaves a program offline, unable
//! to connect, never warned and never saving power (measured, the block
//! envportals). The network's and the proxies' methods answer every caller
//! the portal can tell by its unit ([`caller`]) -- an app, an environment,
//! the host: they tell what the machine's own state is, which every one of
//! them may read --, and refuse one it cannot, said (`AccessDenied`).
//!
//! **What it follows of the machine,** each on one descriptor of the same
//! loop as the bus (`atomos-event-loop`): the kernel's announcements of
//! links and routes, the pressure stall triggers of memory, and the power
//! service's state, each told as its interface says it (`changed`,
//! `LowMemoryWarning`, `PropertiesChanged`).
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

use std::convert::Infallible;
use std::fs::File;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection, REPLY_TIMEOUT};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{self, Flags, Kind, Message};
use atomos_dbus::owner::{Followed, Heard};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    ACCESS_DENIED, PROPERTIES, PROPERTY_READ_ONLY, UNKNOWN_INTERFACE, UNKNOWN_OBJECT,
    UNKNOWN_PROPERTY,
};
use atomos_dbus::value::{self, Array, Value};
use atomos_error::said;
use atomos_event_loop::{EventLoop, Generic, LoopHandle, PostAction, RegistrationToken};
use atomos_hardware::pressure::{Opener, Trigger};
use atomos_journal::Priority;
use atomos_journal::message::portal::{
    PORTAL_CALLER_REFUSED, PORTAL_FILE_NOT_TRASHED, PORTAL_FILE_TRASHED, PORTAL_MESSAGES_LET_GO,
    PORTAL_SETTINGS_DATABASE_UNREAD, PORTAL_SETTINGS_DEFAULTS, PORTAL_SETTINGS_NOT_SERVED,
    PORTAL_TRASH_CALLER_UNKNOWN,
};
use atomos_namespace::ReverseDomainName;
use atomos_portal_interface::Direction;
use atomos_portal_interface::desktop::{FAILED, INVALID_ARGUMENT, PATH};
use atomos_portal_interface::trash::Trashed;
use atomos_portal_interface::{settings, trash};
use atomos_trash::Trash;

use crate::call::{self, Call, Method, Question};
use crate::caller;
use crate::dconf::{self, Databases};
use crate::memory::{self, Level};
use crate::network::{self, Host, Kernel, Status};
use crate::power::{self, Subscription};
use crate::proxy;
use crate::schemas::{self, Schema};
use crate::settings::{SCHEMAS, Snapshot};
use crate::trash::trashed;

/// What introspection answers: the interfaces served.
pub const INTROSPECTION: &str = concat!(
    include_str!("../data/introspection/base.xml"),
    include_str!("../data/introspection/settings.xml"),
    include_str!("../data/introspection/network.xml"),
    include_str!("../data/introspection/proxy.xml"),
    include_str!("../data/introspection/memory.xml"),
    include_str!("../data/introspection/power.xml"),
    include_str!("../data/introspection/trash.xml"),
);

/// What introspection answers where the Settings portal is not served.
pub const WITHOUT_SETTINGS: &str = concat!(
    include_str!("../data/introspection/base.xml"),
    include_str!("../data/introspection/network.xml"),
    include_str!("../data/introspection/proxy.xml"),
    include_str!("../data/introspection/memory.xml"),
    include_str!("../data/introspection/power.xml"),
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

/// Why the portal stopped answering.
#[derive(Debug, thiserror::Error)]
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
    /// The loop the portal waits in failed.
    #[error("the portal's loop failed")]
    Loop(#[from] atomos_event_loop::Error),
    /// A descriptor could not be had for the loop.
    #[error("a descriptor could not be had for the portal's loop")]
    Descriptor(#[from] std::io::Error),
}

/// Where the portal reads and writes the person's files, and the
/// machine's files its unit handed it.
#[derive(Debug)]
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
    /// The machine's `/proc/pressure/memory`, opened by the unit's service
    /// manager once a level and handed by the level's name
    /// ([`memory::handed`]): one trigger an open file.
    pub pressure: Vec<(Level, File)>,
    /// Who opened them, which makes their triggers' kind ([`Opener`]).
    pub opener: Opener,
    /// The power service's socket ([`atomos_power_interface::SOCKET`]).
    pub power: PathBuf,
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
    /// The network's status, as the kernel last said it.
    status: Status,
    /// Whether the machine saves power, as the power service last said it.
    saving: bool,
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
            .and_then(|bytes| schemas::read(&bytes, &SCHEMAS).map_err(|error| said(&error)));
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
            status: Status::of(&atomos_netlink::route::Observed::default()),
            saving: false,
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
        mut self,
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
        let kernel = Kernel::followed()
            .inspect_err(|error| {
                crate::journal::network_unread(
                    journal,
                    format_args!("the network is told unavailable: {}", said(error)),
                );
            })
            .ok();
        let opener = self.places.opener;
        let triggers = std::mem::take(&mut self.places.pressure)
            .into_iter()
            .filter_map(|(level, file)| {
                memory::triggered(file, opener, level)
                    .inspect_err(|error| memory::unwatched(journal, level, said(error)))
                    .ok()
                    .map(|trigger| (level, trigger))
            })
            .collect();
        let power = subscribed(&self.places.power, journal);
        let mut serving = Serving {
            writer: Followed::follow(connection, DCONF, PATIENCE)?,
            portal: self,
            network_unread: kernel.is_none(),
            kernel,
            triggers,
            power,
            power_source: None,
        };
        serving.portal.reread(connection, journal)?;
        // Read before the portal takes its name: nobody has asked yet, and
        // nobody is told.
        if let Some(status) = serving.network_now(journal) {
            serving.portal.status = status;
        }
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
            let signal = Message::signal(PATH, settings::INTERFACE, settings::CHANGED)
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
        kernel: Option<&mut Kernel>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Message, Error> {
        Ok(match self.answered(connection, call, kernel, journal)? {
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
        kernel: Option<&mut Kernel>,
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
            ) => match self.properties(&interface) {
                Some(properties) => {
                    match properties.into_iter().find(|(name, _)| *name == property) {
                        Some((_, value)) => Answer::Return(vec![variant(value)]),
                        None => Answer::Refusal(
                            UNKNOWN_PROPERTY,
                            format!("{interface} has no property {property}"),
                        ),
                    }
                }
                None => unserved(&interface),
            },
            (Method::GetAll { interface }, _) => match self.properties(&interface) {
                Some(properties) => {
                    Answer::Return(vec![Value::Array(Array::variant_dictionary(properties))])
                }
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
            (Method::Network(question), _) => self
                .refused(connection, call, journal)
                .unwrap_or_else(|| self.network(question, kernel, journal)),
            (Method::Lookup { uri }, _) => match self.refused(connection, call, journal) {
                Some(refusal) => refusal,
                None => match proxy::proxies(&uri) {
                    Some(proxies) => Answer::Return(vec![Value::Array(Array::new(
                        Type::String,
                        proxies.into_iter().map(Value::from).collect(),
                    )?)]),
                    None => {
                        Answer::Refusal(INVALID_ARGUMENT, format!("{uri:?} is no absolute URI"))
                    }
                },
            },
        })
    }

    /// The refusal of `call`, said, where its caller cannot be told
    /// ([`caller::of`]); none where it can, whoever it is.
    fn refused(
        &self,
        connection: &mut Connection,
        call: &Message,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Option<Answer> {
        let error = caller::of(
            connection,
            call,
            self.places.uid,
            &self.places.processes,
            PATIENCE,
        )
        .err()?;
        let member = call.member().map_or_else(String::new, ToString::to_string);
        let interface = call
            .interface()
            .map_or_else(String::new, ToString::to_string);
        journal.say(
            Priority::Warning,
            &PORTAL_CALLER_REFUSED,
            format_args!("{interface}.{member} was refused: {}", said(&error)),
        );
        Some(Answer::Refusal(
            ACCESS_DENIED,
            "the caller could not be told".to_owned(),
        ))
    }

    /// The answer to `question` of the network's, the kernel at `kernel`
    /// asked where an address is to be reached.
    fn network(
        &self,
        question: Question,
        kernel: Option<&mut Kernel>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Answer {
        let status = self.status;
        let reached = match question {
            Question::Available => return Answer::Return(vec![Value::Boolean(status.available)]),
            Question::Metered => return Answer::Return(vec![Value::Boolean(status.metered)]),
            Question::Connectivity => {
                return Answer::Return(vec![Value::Uint32(status.connectivity.number())]);
            }
            Question::Status => return Answer::Return(vec![status.wire()]),
            Question::CanReach { port, .. } if u16::try_from(port).is_err() => {
                return Answer::Refusal(INVALID_ARGUMENT, format!("{port} is no port"));
            }
            Question::CanReach { host, .. } => match (Host::named(&host), kernel) {
                (None, _) => {
                    return Answer::Refusal(
                        INVALID_ARGUMENT,
                        format!("{host:?} is neither an address nor a host name"),
                    );
                }
                (Some(Host::Itself), _) => Ok(true),
                (Some(Host::Named), _) => Ok(status.available),
                (Some(Host::Address(address)), Some(kernel)) => kernel.reaches(address),
                (Some(Host::Address(_)), None) => {
                    return Answer::Refusal(
                        FAILED,
                        "the machine's routes are not followed".to_owned(),
                    );
                }
            },
        };
        match reached {
            Ok(reached) => Answer::Return(vec![Value::Boolean(reached)]),
            Err(error) => {
                let why = said(&error);
                crate::journal::network_unread(
                    journal,
                    format_args!("a route was not told: {why}"),
                );
                Answer::Refusal(FAILED, format!("the route was not told: {why}"))
            }
        }
    }

    /// The version of the interface `interface`, where it is served.
    fn version(&self, interface: &str) -> Option<u32> {
        if interface == settings::INTERFACE.word() {
            self.settings.as_ref().map(|_| settings::VERSION)
        } else {
            [
                (trash::INTERFACE, trash::VERSION),
                (network::INTERFACE, network::VERSION),
                (proxy::INTERFACE, proxy::VERSION),
                (memory::INTERFACE, memory::VERSION),
                (power::INTERFACE, power::VERSION),
            ]
            .into_iter()
            .find(|(name, _)| name.word() == interface)
            .map(|(_, version)| version)
        }
    }

    /// The properties of the interface `interface`, where it is served, by
    /// name: its `version`, and the Power Profile Monitor's
    /// `power-saver-enabled`.
    fn properties(&self, interface: &str) -> Option<Vec<(String, Value)>> {
        let mut properties = vec![(
            "version".to_owned(),
            Value::Uint32(self.version(interface)?),
        )];
        if interface == power::INTERFACE.word() {
            properties.push((power::PROPERTY.to_owned(), Value::Boolean(self.saving)));
        }
        Some(properties)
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
        let result = match trashed(file, &app, &person) {
            // The app and the act, never the file's name: no document's
            // name enters the journal (D-20261230-0006-2).
            Ok(_) => {
                journal.say(
                    Priority::Info,
                    &PORTAL_FILE_TRASHED,
                    format_args!("{app} trashed a file"),
                );
                Trashed::Moved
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
                Trashed::Kept
            }
        };
        Answer::Return(vec![result.code().into()])
    }
}

/// The network's status from what reading the kernel's links and routes
/// gave: none where it failed, which is said once, `unread` noting it,
/// until a reading succeeds again.
fn status_read(
    read: Result<atomos_netlink::route::Observed, network::Error>,
    unread: &mut bool,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<Status> {
    match read {
        Ok(observed) => {
            *unread = false;
            Some(Status::of(&observed))
        }
        Err(error) => {
            if !*unread {
                crate::journal::network_unread(
                    journal,
                    format_args!("the network is told as it was last read: {}", said(&error)),
                );
            }
            *unread = true;
            None
        }
    }
}

/// What a call is answered.
#[derive(Debug, PartialEq)]
enum Answer {
    /// A return of these values.
    Return(Vec<Value>),
    /// A refusal: the error's name, and its text.
    Refusal(ReverseDomainName, String),
}

/// The portal following who holds dconf's name, and the machine: what
/// answers on the bus, made by [`Portal::follow`].
#[derive(Debug)]
pub struct Serving {
    portal: Portal,
    /// Who holds [`DCONF`], followed.
    writer: Followed,
    /// The kernel's links and routes, followed; none where they cannot be.
    kernel: Option<Kernel>,
    /// Whether the network's reading failed and was said: said again only
    /// once a reading succeeded between.
    network_unread: bool,
    /// The memory pressure's triggers, until the loop holds them.
    triggers: Vec<(Level, Trigger)>,
    /// The power service's state, subscribed to; none where it cannot be.
    power: Option<Subscription>,
    /// The power subscription's place in the loop.
    power_source: Option<RegistrationToken>,
}

/// What woke the loop beside the bus, taken by the turn after it.
#[derive(Debug, PartialEq, Eq, Default)]
struct Woken {
    /// The kernel announced links or routes.
    routes: bool,
    /// The memory pressure's triggers that fired, in order.
    pressure: Vec<Level>,
    /// The power service said something.
    power: bool,
}

/// What a descriptor of the loop says when it is ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// The bus has messages, which the turn after reads.
    Bus,
    /// The kernel announced links or routes.
    Routes,
    /// A memory pressure trigger of this level fired.
    Pressure(Level),
    /// The power service said something.
    Power,
}

impl Woken {
    /// `wake` noted, for the turn after.
    fn take(&mut self, wake: Wake) {
        match wake {
            Wake::Bus => {}
            Wake::Routes => self.routes = true,
            Wake::Pressure(level) => self.pressure.push(level),
            Wake::Power => self.power = true,
        }
    }
}

/// The callback of a descriptor of the loop that says `wake`: whatever it
/// is ready for, `wake` noted.
fn woke(
    wake: Wake,
) -> impl FnMut(atomos_event_loop::Readiness, &mut Woken) -> Result<PostAction, Infallible> {
    move |_, woken: &mut Woken| {
        woken.take(wake);
        Ok(PostAction::Continue)
    }
}

/// The memory pressure's `trigger` of `level` as the loop's source, and
/// its callback: a wake-up noted where the trigger judges it -- each of a
/// privileged opener's trigger, none of the first four of an unprivileged
/// one's, which the kernel makes with no stall ([`Trigger::judged`]) --: a
/// machine at rest warns nobody. The loop holds the trigger, and the
/// callback asks the same one.
fn pressed(trigger: Trigger, level: Level) -> (Pressure, Pressed) {
    let trigger = Rc::new(trigger);
    let asked = Rc::clone(&trigger);
    (
        Trigger::into_source(trigger),
        Box::new(move |_, woken: &mut Woken| {
            if asked.judged() {
                woken.take(Wake::Pressure(level));
            }
            Ok(PostAction::Continue)
        }),
    )
}

/// A memory pressure trigger as the loop's source.
type Pressure = Generic<Rc<Trigger>, Infallible>;

/// What the loop calls when a memory pressure trigger wakes it.
type Pressed =
    Box<dyn FnMut(atomos_event_loop::Readiness, &mut Woken) -> Result<PostAction, Infallible>>;

/// The power service's state at `socket` subscribed to, its replies read
/// as they come; none where it cannot be, which is said.
fn subscribed(
    socket: &std::path::Path,
    journal: &mut dyn atomos_journal::Journal,
) -> Option<Subscription> {
    match Subscription::asked(socket) {
        Ok(subscription) => Some(subscription),
        Err(error) => {
            crate::journal::power_unfollowed(
                journal,
                format_args!(
                    "power is told not saved until the portal starts again: {}",
                    said(&error)
                ),
            );
            None
        }
    }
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

    /// Answers every message that comes on `connection`, and tells what it
    /// follows of the machine as it changes, until the bus closes it, which
    /// ends the person's session: one loop over the bus, the kernel's
    /// announcements, the memory's triggers and the power service.
    ///
    /// # Errors
    ///
    /// What failed on the connection but its close, an answer that made
    /// no message, and the loop's failure.
    pub fn serve(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let mut event_loop = EventLoop::<Woken>::new()?;
        let handle = event_loop.handle();
        // The bus's descriptor wakes the loop alone: its messages are read
        // in the turn after, those read already with an answer among them.
        let bus = Generic::<_, Infallible>::new(connection.as_fd().try_clone_to_owned()?);
        handle.insert_source(bus, woke(Wake::Bus))?;
        if let Some(kernel) = &self.kernel {
            let announced =
                Generic::<_, Infallible>::new(kernel.announcements().as_fd().try_clone_to_owned()?);
            handle.insert_source(announced, woke(Wake::Routes))?;
        }
        for (level, trigger) in std::mem::take(&mut self.triggers) {
            let (source, callback) = pressed(trigger, level);
            handle.insert_source(source, callback)?;
        }
        self.listen_to_power(&handle)?;
        let stop = event_loop.stop();
        let mut failed = Ok(());
        let mut woken = Woken::default();
        event_loop.run(&mut woken, |woken| {
            match self.turn(connection, woken, &handle, journal) {
                Ok(true) => {}
                Ok(false) => stop.stop(),
                Err(error) => {
                    failed = Err(error);
                    stop.stop();
                }
            }
            None
        })?;
        failed
    }

    /// The power subscription's socket put in the loop of `handle`, where
    /// there is one.
    fn listen_to_power(&mut self, handle: &LoopHandle<Woken>) -> Result<(), Error> {
        if let Some(power) = &self.power {
            let said = Generic::<_, Infallible>::new(OwnedFd::from(power.socket().try_clone()?));
            self.power_source = Some(handle.insert_source(said, woke(Wake::Power))?);
        }
        Ok(())
    }

    /// One turn of the loop: what woke it told, and every message that
    /// came answered; whether to go on -- not once the bus closed.
    fn turn(
        &mut self,
        connection: &mut Connection,
        woken: &mut Woken,
        handle: &LoopHandle<Woken>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<bool, Error> {
        // More came while a call of the portal's waited than the
        // connection keeps -- a client can send that much --: what was let
        // go may have been dconf's name changing hands, or its notice, so
        // both are asked again.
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
        if std::mem::take(&mut woken.routes) {
            self.renetwork(connection, journal)?;
        }
        for level in std::mem::take(&mut woken.pressure) {
            Self::warn(connection, level)?;
        }
        if std::mem::take(&mut woken.power) {
            self.repower(connection, handle, journal)?;
        }
        loop {
            let received = match connection.receive(Duration::ZERO) {
                Err(connection::Error::Closed) => return Ok(false),
                received => received?,
            };
            let Some(message) = received else {
                return Ok(true);
            };
            self.handle(connection, message, journal)?;
        }
    }

    /// `LowMemoryWarning` of `level` said on `connection`, to every
    /// program on the bus: what the loop says when the trigger of `level`
    /// fires.
    ///
    /// # Errors
    ///
    /// What failed on the connection.
    pub fn warn(connection: &mut Connection, level: Level) -> Result<(), Error> {
        let warning = Message::signal(PATH, memory::INTERFACE, "LowMemoryWarning")
            .and_then(|signal| signal.with_body(vec![Value::Byte(level.number())]))?;
        connection.send(&warning, PATIENCE)?;
        Ok(())
    }

    /// The kernel's links and routes read again -- what it announced taken
    /// first -- and `changed` said where the network's status is another.
    fn renetwork(
        &mut self,
        connection: &mut Connection,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let Some(status) = self.network_now(journal) else {
            return Ok(());
        };
        if status != self.portal.status {
            self.portal.status = status;
            let changed = Message::signal(PATH, network::INTERFACE, "changed")?;
            connection.send(&changed, PATIENCE)?;
        }
        Ok(())
    }

    /// The network's status as the kernel's links and routes say it now,
    /// what it announced taken first; none where they cannot be read,
    /// which is said once until a reading succeeds again.
    fn network_now(&mut self, journal: &mut dyn atomos_journal::Journal) -> Option<Status> {
        let kernel = self.kernel.as_mut()?;
        let read = kernel.announced().and_then(|_| kernel.observed());
        status_read(read, &mut self.network_unread, journal)
    }

    /// What the power service said read: its state taken, or its
    /// subscription's end said -- power then not saved -- and, where it
    /// had answered, subscribed to again at once, as its socket holds a
    /// connection until the service runs again; one that ended before a
    /// state of it was read is not asked again, which would end the same
    /// way without end.
    fn repower(
        &mut self,
        connection: &mut Connection,
        handle: &LoopHandle<Woken>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let Some(power) = &mut self.power else {
            return Ok(());
        };
        match power.saving() {
            Ok(None) => Ok(()),
            Ok(Some(saving)) => self.saves(connection, saving),
            Err(error) => {
                let again = power.answered();
                let why = said(&error);
                if again {
                    crate::journal::power_unfollowed(
                        journal,
                        format_args!("the subscription ended, and is made again: {why}"),
                    );
                } else {
                    crate::journal::power_unfollowed(
                        journal,
                        format_args!(
                            "the subscription ended before a state of it was read, and power is told not saved until the portal starts again: {why}"
                        ),
                    );
                }
                if let Some(source) = self.power_source.take() {
                    handle.remove(source)?;
                }
                self.power = if again {
                    subscribed(&self.portal.places.power, journal)
                } else {
                    None
                };
                self.listen_to_power(handle)?;
                self.saves(connection, false)
            }
        }
    }

    /// Power saved where `saving`, and the property's change said where it
    /// is one.
    fn saves(&mut self, connection: &mut Connection, saving: bool) -> Result<(), Error> {
        if saving == self.portal.saving {
            return Ok(());
        }
        self.portal.saving = saving;
        let body = vec![
            power::INTERFACE.word().into(),
            Value::Array(Array::variant_dictionary([(
                power::PROPERTY.to_owned(),
                Value::Boolean(saving),
            )])),
            Value::Array(Array::new(Type::String, Vec::new())?),
        ];
        let changed = Message::signal(PATH, PROPERTIES, "PropertiesChanged")
            .and_then(|signal| signal.with_body(body))?;
        connection.send(&changed, PATIENCE)?;
        Ok(())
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
                let answer =
                    self.portal
                        .answer(connection, &mut message, self.kernel.as_mut(), journal)?;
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

/// What of the person's settings could not be read: the message it is
/// said as, and its text.
type Unread = (&'static atomos_catalogue::Entry, String);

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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use atomos_event_loop::Readiness;
    use atomos_hardware::pressure::Opener;
    use atomos_journal::Recording;
    use atomos_journal::message::portal::PORTAL_NETWORK_UNREAD;
    use atomos_netlink::route::Observed;
    use atomos_portal_interface::desktop::FAILED;

    use super::{Answer, Places, Portal, Pressed, Wake, Woken, pressed, status_read};
    use crate::call::Question;
    use crate::memory::{self, Level};
    use crate::network;

    /// A portal over places of nothing: nothing of the person's read.
    fn portal(nowhere: &std::path::Path, journal: &mut Recording) -> Portal {
        let at = |name: &str| nowhere.join(name);
        Portal::new(
            Places {
                uid: atomos_syscall::process::getuid().as_raw(),
                dconf: crate::dconf::Places {
                    uid: atomos_syscall::process::getuid().as_raw(),
                    named: None,
                    mandatory: at("mandatory"),
                    system: at("system"),
                    data: Vec::new(),
                    runtime: None,
                    config: at("config"),
                },
                schemas: at("schemas"),
                desktops: Vec::new(),
                data: at("data"),
                direction: atomos_portal_interface::Direction::LeftToRight,
                processes: PathBuf::from("/proc"),
                mount_table: at("mountinfo"),
                pressure: Vec::new(),
                opener: Opener::Unprivileged,
                power: at("power"),
            },
            journal,
        )
    }

    /// Verifies: REQ-ENV-39. Technique: error guessing -- an address asked
    /// of a portal that follows no route. Oracle: specification -- the
    /// Network Monitor portal's `CanReach` answers or fails; it is never
    /// answered a guess.
    #[test]
    fn an_address_asked_where_no_route_is_followed_is_refused() {
        let nowhere = tempfile::tempdir().expect("a directory");
        let mut journal = Recording::default();
        let portal = portal(nowhere.path(), &mut journal);
        let answer = portal.network(
            Question::CanReach {
                host: "192.0.2.9".to_owned(),
                port: 80,
            },
            None,
            &mut journal,
        );
        assert_eq!(
            answer,
            Answer::Refusal(FAILED, "the machine's routes are not followed".to_owned())
        );
    }

    /// Verifies: REQ-ENV-39. Technique: state-transition -- readings that
    /// fail, one that succeeds, one that fails again. Oracle: specification
    /// -- decision 0256: a failure is said, and said once while it lasts.
    #[test]
    fn a_failed_reading_of_the_network_is_said_once_while_it_lasts() {
        let mut journal = Recording::default();
        let mut unread = false;
        assert_eq!(
            status_read(Err(network::Error::Cut), &mut unread, &mut journal),
            None
        );
        assert_eq!(
            status_read(Err(network::Error::Cut), &mut unread, &mut journal),
            None
        );
        assert_eq!(journal.of(&PORTAL_NETWORK_UNREAD).len(), 1);
        assert!(status_read(Ok(Observed::default()), &mut unread, &mut journal).is_some());
        assert!(!unread);
        assert_eq!(
            status_read(Err(network::Error::Cut), &mut unread, &mut journal),
            None
        );
        assert_eq!(journal.of(&PORTAL_NETWORK_UNREAD).len(), 2);
    }

    /// Verifies: REQ-ENV-39. Technique: partition -- each descriptor's
    /// word. Oracle: invariant -- no wake is lost before the turn after
    /// it: each is noted, the triggers' levels in the order they fired.
    #[test]
    fn each_wake_is_noted_for_the_turn_after() {
        let mut woken = Woken::default();
        woken.take(Wake::Bus);
        assert_eq!(woken, Woken::default());
        for wake in [
            Wake::Routes,
            Wake::Pressure(Level::Medium),
            Wake::Power,
            Wake::Pressure(Level::Low),
        ] {
            woken.take(wake);
        }
        assert_eq!(
            woken,
            Woken {
                routes: true,
                pressure: vec![Level::Medium, Level::Low],
                power: true,
            }
        );
    }

    /// A trigger of *critical* armed on a stand-in of the machine's
    /// pressure file handed by `opener`, as the loop is handed it.
    fn critical(opener: Opener) -> (tempfile::NamedTempFile, Pressed) {
        let laid = tempfile::NamedTempFile::new().expect("a file");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(laid.path())
            .expect("opened");
        let trigger = memory::triggered(file, opener, Level::Critical).expect("armed");
        let (_source, callback) = pressed(trigger, Level::Critical);
        (laid, callback)
    }

    /// Verifies: REQ-ENV-39. Technique: state-transition -- a trigger
    /// woken four times after its arming, then a fifth. Oracle:
    /// specification -- the trigger's measured rule (Linux 6.12 wakes a new
    /// unprivileged trigger up to four times with no stall; the
    /// coordinator's ruling of 2026-12-30): a session without a stall is
    /// sent nothing, a stall after them is.
    #[test]
    fn an_unprivileged_trigger_s_first_four_wake_ups_warn_nobody_and_a_later_one_does() {
        let (_laid, mut callback) = critical(Opener::Unprivileged);
        let mut woken = Woken::default();
        for _ in 0..4 {
            assert!(callback(Readiness::EMPTY, &mut woken).is_ok());
        }
        assert_eq!(woken, Woken::default());
        assert!(callback(Readiness::EMPTY, &mut woken).is_ok());
        assert_eq!(woken.pressure, [Level::Critical]);
    }

    /// Verifies: REQ-ENV-39. Technique: state-transition -- a trigger's
    /// first wake-up. Oracle: specification -- kernel/sched/psi.c of Linux
    /// 6.12.122 and the measurement of 2026-12-30 (a trigger whose file the
    /// system's service manager opened is privileged and wakes for its
    /// stall alone): its first wake-up warns.
    #[test]
    fn a_privileged_trigger_s_first_wake_up_warns() {
        let (_laid, mut callback) = critical(Opener::Privileged);
        let mut woken = Woken::default();
        assert!(callback(Readiness::EMPTY, &mut woken).is_ok());
        assert_eq!(woken.pressure, [Level::Critical]);
    }
}

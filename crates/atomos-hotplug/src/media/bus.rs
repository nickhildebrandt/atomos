// SPDX-License-Identifier: Apache-2.0

//! The media service on the system bus, and its run.
//!
//! Its name, its object and its interface are
//! [`atomos_media_interface::NAME`] and [`atomos_media_interface::PATH`]:
//!
//! - `Volumes() -> a(ssssss)`: every volume of a person's drive -- its
//!   name, its drive's disk, its label, its file system as libblkid names
//!   it, its state (`mounted`, `unmounted`, `not-mounted`) and where it is
//!   mounted or, for a file system atomos does not mount, the sentence
//!   that says so;
//! - `Mount(s volume) -> s place`, `MountReadOnly(s volume) -> s place`
//!   (nothing of the medium written, its journal not replayed: acts-r9
//!   item 1), `Unmount(s volume)` and `Eject(s disk)`,
//!   for the person present at the seat alone, the caller judged by
//!   atomos-peer's admission of the process and the account the bus names
//!   for its connection (`GetConnectionCredentials`' `ProcessFD` and
//!   `UnixUserID`; [`Media::judged`]);
//! - the signal `Changed()`, sent after anything listed changed;
//! - `Introspectable.Introspect` and `Peer.Ping`.
//!
//! **The run** waits on udev's announcements, logind and the bus at once,
//! a round due at the start, for block devices announced -- at most one
//! round each [`SPACING`], what comes meanwhile left unread until its end
//! -- and for anything logind says; logind's or the bus's connection lost is made
//! again every [`AGAIN`], and nobody counts as present meanwhile.

use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_dbus::connection::Connection;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{ACCESS_DENIED, FAILED, INTROSPECTABLE, INVALID_ARGS, UNKNOWN_METHOD};
use atomos_dbus::value::{Array, Value};
use atomos_error::said;
use atomos_journal::message::hotplug::MEDIA_REQUEST_REFUSED;
use atomos_journal::{Journal, Priority};
use atomos_media_interface::{NAME, PATH};
use atomos_peer::Roots;
use atomos_syscall::net::netlink::uevent::Spacing;

use super::decision::{Media, Refusal};
use super::hands::Hands;
use super::{Refused, Service};
use crate::presence::logind::Logind;
use crate::presence::{Heard, Latch, Present};
use crate::program::{Announcements, SPACING};

/// How long the service waits before it reaches for logind or the bus
/// again, where either could not be reached.
pub const AGAIN: Duration = Duration::from_secs(2);

/// How long the bus is waited on for one answer.
const PATIENCE: Duration = Duration::from_secs(2);

/// `RequestName`'s flag that refuses to queue behind an owner.
const DO_NOT_QUEUE: u32 = 4;

/// `RequestName`'s answer of the primary owner.
const PRIMARY_OWNER: u32 = 1;

/// The interface, as `Introspect` says it.
pub const DESCRIBED: &str = r#"<node>
 <interface name="de.ts13.atomos.Media">
  <method name="Volumes">
   <arg name="volumes" type="a(ssssss)" direction="out"/>
  </method>
  <method name="Mount">
   <arg name="volume" type="s" direction="in"/>
   <arg name="place" type="s" direction="out"/>
  </method>
  <method name="MountReadOnly">
   <arg name="volume" type="s" direction="in"/>
   <arg name="place" type="s" direction="out"/>
  </method>
  <method name="Unmount">
   <arg name="volume" type="s" direction="in"/>
  </method>
  <method name="Eject">
   <arg name="disk" type="s" direction="in"/>
  </method>
  <signal name="Changed"/>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect">
   <arg name="xml" type="s" direction="out"/>
  </method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
 </interface>
</node>
"#;

/// What a call of the service's interface asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// The volumes listed.
    Volumes,
    /// The volume mounted.
    Mount(String),
    /// The volume mounted read-only, its journal not replayed.
    MountReadOnly(String),
    /// The volume unmounted.
    Unmount(String),
    /// The drive ejected.
    Eject(String),
}

/// A call's error: its name and its text.
pub type Answered = Result<Vec<Value>, (atomos_namespace::ReverseDomainName, String)>;

/// What `call` asks of the service's interface; none where it asks for
/// none of its methods.
///
/// # Errors
///
/// [`INVALID_ARGS`] where a method's arguments are not its own.
pub fn asked(
    call: &Message,
) -> Result<Option<Asked>, (atomos_namespace::ReverseDomainName, String)> {
    let on_path = call.path().is_some_and(|path| *path == PATH);
    let interface = call.interface().map(ToString::to_string);
    let of_ours = interface
        .as_deref()
        .is_none_or(|interface| interface == NAME.word());
    if !on_path || !of_ours {
        return Ok(None);
    }
    let member = call.member().map_or_default(ToString::to_string);
    let named = || -> Result<String, (atomos_namespace::ReverseDomainName, String)> {
        match call.body() {
            Ok([Value::String(name)]) => Ok(name.clone()),
            _ => Err((
                INVALID_ARGS,
                format!("{member} takes one string, the name the kernel gives it"),
            )),
        }
    };
    Ok(match member.as_str() {
        "Volumes" => Some(Asked::Volumes),
        "Mount" => Some(Asked::Mount(named()?)),
        "MountReadOnly" => Some(Asked::MountReadOnly(named()?)),
        "Unmount" => Some(Asked::Unmount(named()?)),
        "Eject" => Some(Asked::Eject(named()?)),
        _ => None,
    })
}

/// A request's refusal, as its error says it.
fn refused(refused: &Refused) -> (atomos_namespace::ReverseDomainName, String) {
    let name = match refused {
        Refused::Refusal(
            Refusal::NotPresent | Refusal::Unadmitted { .. } | Refusal::Another(_),
        ) => ACCESS_DENIED,
        Refused::Refusal(Refusal::Unknown(_)) => INVALID_ARGS,
        Refused::Refusal(_) | Refused::Failure(_) => FAILED,
    };
    (name, said(refused))
}

/// The answer to what `asked`, from the account `caller`, `judged` the
/// person at the seat it was found to be ([`Media::judged`]) or why it is
/// none; whether anything listed changed beside it.
pub fn answer<H: Hands>(
    service: &mut Service<H>,
    asked: Asked,
    caller: u32,
    judged: Result<&Present, Refusal>,
    journal: &mut dyn Journal,
) -> (Answered, bool) {
    let done = match (asked, judged) {
        (Asked::Volumes, Ok(_)) => {
            // The list is the person's present alone: the labels and places
            // of their media are no other account's to read.
            let listed = volumes(service).map(|listed| vec![listed]);
            return (listed.map_err(|error| (FAILED, said(&error))), false);
        }
        (Asked::Volumes, Err(why)) => return (Err(refused(&Refused::Refusal(why))), false),
        (_, Err(why)) => Err(Refused::Refusal(why)),
        (Asked::Mount(name), Ok(present)) => service
            .mount(present, &name, false, journal)
            .map(|place| vec![place.into()]),
        (Asked::MountReadOnly(name), Ok(present)) => service
            .mount(present, &name, true, journal)
            .map(|place| vec![place.into()]),
        (Asked::Unmount(name), Ok(present)) => service
            .unmount(present, &name, journal)
            .map(|()| Vec::new()),
        (Asked::Eject(disk), Ok(present)) => {
            service.eject(present, &disk, journal).map(|()| Vec::new())
        }
    };
    match done {
        Ok(body) => (Ok(body), true),
        Err(refusal) => {
            if let Refused::Refusal(why) = &refusal {
                journal.say(
                    Priority::Notice,
                    &MEDIA_REQUEST_REFUSED,
                    format_args!("the account {caller} was refused: {}", said(why)),
                );
            }
            // A refusal is decided before anything is done, so nothing a
            // client lists changed -- and nobody makes the service list
            // again by asking what they may not --; a failure of the
            // machine's may come after an eject took some volumes down: a
            // client asks again.
            let touched = matches!(refusal, Refused::Failure(_));
            (Err(refused(&refusal)), touched)
        }
    }
}

/// The volumes, as `Volumes` answers them.
///
/// # Errors
///
/// None in practice: every item is of the array's element type.
fn volumes<H: Hands>(service: &Service<H>) -> Result<Value, atomos_dbus::value::Error> {
    let items = service
        .listed()
        .into_iter()
        .map(|listed| {
            Value::Struct(vec![
                listed.name.into(),
                listed.disk.into(),
                listed.label.into(),
                listed.signature.into(),
                listed.state.into(),
                listed.said.into(),
            ])
        })
        .collect();
    Array::new(Type::Struct(vec![Type::String; 6]), items).map(Value::Array)
}

/// Where the service finds what it acts on.
#[derive(Debug, Clone)]
pub struct Places {
    /// sysfs: `/sys`.
    pub sys: PathBuf,
    /// udev's records: `/run/udev/data`.
    pub records: PathBuf,
    /// The kernel's mount table: `/proc/self/mountinfo`.
    pub table: PathBuf,
    /// Where the people's media are mounted: `/run/media`.
    pub media: PathBuf,
    /// Its runtime directory, where the latch and the marked ports are
    /// kept and the journal of acts is read.
    pub runtime: PathBuf,
    /// The system bus's address.
    pub bus: String,
    /// What a caller is judged by: the control groups and logind's records
    /// ([`Media::judged`]).
    pub peers: Roots,
}

/// The service run at `places` for `seat`, woken by `announcements`, its
/// acts done by `hands`; `ready` told once the first round learned what
/// is there. It returns only where its announcements can no longer be
/// heard.
pub fn serve<H: Hands>(
    places: &Places,
    seat: &str,
    announcements: &impl Announcements,
    hands: H,
    ready: &mut dyn FnMut(),
    journal: &mut dyn Journal,
) {
    let (sys, records, runtime) = (&places.sys, &places.records, &places.runtime);
    let mut service = Service::new(hands, sys, records, runtime, &places.media);
    let presence = places.runtime.join(crate::program::PRESENCE);
    let mut latch = Latch::kept(&presence).unwrap_or_else(|_| {
        let mut latch = Latch::default();
        latch.hear(&Heard::Lost);
        latch
    });
    let mut logind: Option<Logind> = None;
    let mut bus: Option<Connection> = None;
    let mut due = true;
    let mut first = true;
    let mut spacing = Spacing::new(SPACING);
    loop {
        if logind.is_none() {
            logind = Logind::connect(&places.bus, seat)
                .inspect_err(|error| {
                    crate::journal::logind_unreachable(journal, said(error));
                })
                .ok();
            due |= logind.is_some();
        }
        if bus.is_none() {
            bus = owned(&places.bus, journal);
        }
        if due {
            let (present, sessions) = asked_logind(&mut logind, &mut latch, journal);
            let mounts = atomos_mounts::table_at(&places.table).unwrap_or_default();
            let changed = service.round(present.as_ref(), sessions.as_ref(), &mounts, journal);
            if first {
                ready();
                first = false;
            }
            if changed {
                tell_changed(&mut bus, journal);
            }
            if latch.keep(&presence).is_err() {
                crate::journal::latch_not_kept(
                    journal,
                    "the latch cannot be kept, so a restart of the media service would forget a \
                     lock it heard",
                );
            }
        }
        if logind.as_ref().is_some_and(Logind::pending)
            || bus.as_ref().is_some_and(Connection::pending)
        {
            due = answer_calls(
                &mut service,
                &mut bus,
                &mut logind,
                &mut latch,
                places,
                journal,
            );
            due |= logind.as_ref().is_some_and(Logind::pending);
            due |= logind.as_mut().is_some_and(Logind::anything_since);
            continue;
        }
        let Some(announced) = woken(
            announcements,
            logind.as_ref(),
            bus.as_ref(),
            &mut spacing,
            journal,
        ) else {
            return;
        };
        due = announced;
        if let Some(heard) = logind.as_mut().map(|logind| logind.hear(&mut latch)) {
            match heard {
                Ok(came) => due |= came,
                Err(error) => {
                    crate::journal::logind_lost(journal, said(&error));
                    logind = None;
                    due = true;
                }
            }
        }
        due |= answer_calls(
            &mut service,
            &mut bus,
            &mut logind,
            &mut latch,
            places,
            journal,
        );
        // What logind said while a call was answered -- a session ended
        // among it -- was read then, and is a round's to judge.
        due |= logind.as_mut().is_some_and(Logind::anything_since);
    }
}

/// Waits until udev's announcements, logind or the bus say something, or
/// for [`AGAIN`] at most where logind or the bus is to be reached again:
/// whether the announcements made a round due. Once they made one, they
/// are left unread for the program's spacing (`spacing`, [`SPACING`]):
/// what comes meanwhile is one round at its end, and logind and the bus
/// are heard throughout. `None` where the announcements can no longer be
/// heard, said.
fn woken(
    announcements: &impl Announcements,
    logind: Option<&Logind>,
    bus: Option<&Connection>,
    spacing: &mut Spacing,
    journal: &mut dyn Journal,
) -> Option<bool> {
    let held = spacing.held(Instant::now());
    let mut watched = Vec::with_capacity(3);
    if held.is_none() {
        watched.push(announcements.as_fd());
    }
    watched.extend(logind.map(AsFd::as_fd));
    watched.extend(bus.map(AsFd::as_fd));
    let again = (logind.is_none() || bus.is_none()).then_some(AGAIN);
    let timeout = [again, held].into_iter().flatten().min();
    // While they are held, the announcements are not read at all.
    let heard = super::waited(&watched, timeout)
        .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
        .and_then(|_| match held {
            Some(_) => Ok(false),
            None => announcements.drained().map_err(Box::from),
        });
    match heard {
        Ok(announced) => {
            if announced {
                spacing.kept(Instant::now());
            }
            Some(announced)
        }
        Err(error) => {
            crate::journal::announcements_unheard(journal, said(&*error));
            None
        }
    }
}

/// The person present and the sessions logind holds, as it says; nobody
/// present, and the sessions unknown, where it cannot be asked --
/// its connection then let go, to be made again.
fn asked_logind(
    logind: &mut Option<Logind>,
    latch: &mut Latch,
    journal: &mut dyn Journal,
) -> (Option<Present>, Option<BTreeSet<String>>) {
    let Some(connected) = logind.as_mut() else {
        return (None, None);
    };
    let asked = connected
        .person(latch)
        .and_then(|person| Ok((person, connected.sessions()?)));
    match asked {
        Ok((person, sessions)) => (person, Some(sessions)),
        Err(error) => {
            crate::journal::logind_lost(journal, said(&error));
            *logind = None;
            (None, None)
        }
    }
}

/// The system bus at `address`, the service's name owned on it; none,
/// said, where it cannot be.
fn owned(address: &str, journal: &mut dyn Journal) -> Option<Connection> {
    let mut connection = Connection::open(address, PATIENCE)
        .inspect_err(|error| crate::journal::media_bus_unusable(journal, said(error)))
        .ok()?;
    match connection.request_name(NAME, DO_NOT_QUEUE, PATIENCE) {
        Ok(PRIMARY_OWNER) => Some(connection),
        Ok(answer) => {
            crate::journal::media_bus_unusable(
                journal,
                format_args!(
                    "{} is not the service's to own (the bus answered {answer})",
                    NAME.word()
                ),
            );
            None
        }
        Err(error) => {
            crate::journal::media_bus_unusable(journal, said(&error));
            None
        }
    }
}

/// `Changed` sent, where the service is on the bus; a bus that fails is
/// let go, to be reached again.
fn tell_changed(bus: &mut Option<Connection>, journal: &mut dyn Journal) {
    let Some(connection) = bus.as_mut() else {
        return;
    };
    let sent = Message::signal(PATH, NAME, "Changed")
        .map_err(atomos_dbus::connection::Error::from)
        .and_then(|signal| connection.send(&signal, PATIENCE));
    if let Err(error) = sent {
        crate::journal::media_bus_unusable(journal, said(&error));
        *bus = None;
    }
}

/// Every call waiting on the bus answered, each caller judged by the files
/// of `places`; whether a round is due -- a request changed what is
/// listed.
fn answer_calls<H: Hands>(
    service: &mut Service<H>,
    bus: &mut Option<Connection>,
    logind: &mut Option<Logind>,
    latch: &mut Latch,
    places: &Places,
    journal: &mut dyn Journal,
) -> bool {
    let mut changed = false;
    // The answer to the call before, sent before the next is read: a bus
    // that fails either is let go alike.
    let mut made: Option<Result<Message, atomos_dbus::message::Error>> = None;
    loop {
        let Some(connection) = bus.as_mut() else {
            return changed;
        };
        let received = made
            .take()
            .map_or(Ok(()), |made| {
                let answer = made.map_err(atomos_dbus::connection::Error::from)?;
                connection.send(&answer, PATIENCE).map(drop)
            })
            .and_then(|()| connection.receive(Duration::ZERO));
        let call = match received {
            Ok(Some(call)) => call,
            Ok(None) => break,
            Err(error) => {
                crate::journal::media_bus_unusable(journal, said(&error));
                *bus = None;
                return changed;
            }
        };
        if call.kind() != Kind::MethodCall {
            continue;
        }
        let (answered, touched) = match asked(&call) {
            Err(refusal) => (Err(refusal), false),
            Ok(Some(asked)) => {
                let caller = call
                    .sender()
                    .map(ToString::to_string)
                    .and_then(|sender| connection.credentials(&sender, PATIENCE).ok());
                let present = asked_logind(logind, latch, journal).0;
                match caller {
                    Some(caller) => {
                        let judged = Media::judged(
                            &caller.process,
                            caller.uid,
                            &places.peers,
                            present.as_ref(),
                        );
                        answer(service, asked, caller.uid, judged, journal)
                    }
                    None => (
                        Err((ACCESS_DENIED, "the bus could not say who asks".to_owned())),
                        false,
                    ),
                }
            }
            Ok(None) => (other(&call), false),
        };
        changed |= touched;
        if call.flags().contains(Flags::NO_REPLY_EXPECTED) {
            continue;
        }
        made = Some(match answered {
            Ok(body) => Message::method_return(&call).and_then(|answer| answer.with_body(body)),
            Err((name, text)) => Message::error(&call, name, &text),
        });
    }
    if changed {
        tell_changed(bus, journal);
    }
    changed
}

/// The answer to a call of no method of the service's own interface.
fn other(call: &Message) -> Answered {
    let interface = call.interface().map(ToString::to_string);
    let member = call.member().map_or_default(ToString::to_string);
    match member.as_str() {
        "Introspect"
            if call.path().is_some_and(|path| *path == PATH)
                && interface
                    .as_deref()
                    .is_none_or(|interface| interface == INTROSPECTABLE.word()) =>
        {
            Ok(vec![DESCRIBED.into()])
        }
        _ => Err((
            UNKNOWN_METHOD,
            format!(
                "there is no method {:?} here",
                member.chars().take(64).collect::<String>()
            ),
        )),
    }
}

/// The places of the machine whose root is `root`, its bus at `bus`.
#[must_use]
pub fn places(root: &Path, bus: String) -> Places {
    Places {
        sys: root.join("sys"),
        records: root.join("run/udev/data"),
        table: root.join("proc/self/mountinfo"),
        media: root.join(atomos_media_interface::PLACE.trim_start_matches('/')),
        runtime: root.join(RUNTIME),
        bus,
        peers: Roots {
            groups: root.join("sys/fs/cgroup"),
            users: root.join("run/systemd/users"),
            sessions: root.join("run/systemd/sessions"),
        },
    }
}

/// The service's runtime directory below the root, which its unit keeps
/// until the machine stops.
pub const RUNTIME: &str = "run/atomos-media";

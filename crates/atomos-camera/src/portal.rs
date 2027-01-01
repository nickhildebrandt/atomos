// SPDX-License-Identifier: GPL-3.0-or-later

//! The Camera portal, `org.freedesktop.portal.Camera`: the one way the
//! Camera reaches a camera (the rulebook, R22.22). The program asks for
//! access -- which the portal grants from the person's stored permission or
//! asks them -- and opens the `PipeWire` remote the portal hands it, a
//! socket that shows the program the cameras and nothing else of the
//! session's graph (upstream reached it through `ashpd`,
//! `src/widgets/window.rs`). It does not ask `IsCameraPresent` first: a
//! camera plugged in later appears on the remote, which the device
//! provider follows, and an answer of "none" would leave the window on the
//! absent page for good.
//!
//! The interface is xdg-desktop-portal's, version 1, as freedesktop.org
//! specifies it; atomos's own portal front end (roadmap M22.42, the Camera
//! in M22.44) serves the same interface, so that the program does not
//! change when it replaces the portal Debian ships. The program speaks it
//! through GDBus on GLib's main context, as every GLib process of atomos
//! speaks D-Bus (decision 0150).
//!
//! An access request answers by a signal on a request object whose path
//! the caller can compute: the portal's documented
//! `/org/freedesktop/portal/desktop/request/SENDER/TOKEN`. The program
//! subscribes to it before it asks, so that an answer the portal sends at
//! once is not lost.
//!
//! A session bus without the portal is a state of the system, not a
//! failure: an image may carry no portal (roadmap M22.44, M22.92). The
//! bus says so by refusing the call -- `ServiceUnknown` from `dbus-daemon`
//! and atomos's broker, which start nothing for a name no service file
//! names, `NameHasNoOwner` from a bus asked not to start one -- and
//! `dbus-broker` refuses a name whose activation failed with
//! `NameHasNoOwner` too. So the program asks the bus itself
//! (`judged`): only a name no connection owns and the bus lists as no
//! activatable one is [`Error::Unserved`]; a portal that runs, or that
//! the bus can start, and still does not answer, fails. A program that
//! found none follows the bus's `NameOwnerChanged` for the name
//! ([`appearance`]) and asks the portal that comes, as a camera plugged
//! in later is shown (decision 0223, point 9). It does not use GIO's
//! watch of a name (`g_bus_watch_name_on_connection`): where the
//! connection closes -- as the person's session ends -- GIO hands its
//! callback no connection, which gio-rs takes for one, and the program
//! would abort.

use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use atomos_journal::Priority;
use gio::prelude::*;

/// The portal's bus name.
pub const BUS_NAME: &str = "org.freedesktop.portal.Desktop";
/// The portal's object.
pub const PATH: &str = "/org/freedesktop/portal/desktop";
/// The Camera portal's interface.
pub const INTERFACE: &str = "org.freedesktop.portal.Camera";
/// The interface of a request's answer.
pub const REQUEST: &str = "org.freedesktop.portal.Request";
/// The bus's own name, object and interface: its driver, which answers
/// who owns a name and which names it can start.
const DRIVER: &str = "org.freedesktop.DBus";
/// The driver's object.
const DRIVER_PATH: &str = "/org/freedesktop/DBus";
/// The prefix of a request's token; the program's requests are numbered
/// after it, so that each is unique among its own.
pub const TOKEN: &str = "atomos_camera";

thread_local! {
    /// The requests made, which number the next one's token.
    static REQUESTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

atomos_error::error! {
    /// Why the camera could not be reached.
    #[derive(Debug)]
    pub enum Error {
        /// The portal did not answer a call, or refused it.
        #[error("the Camera portal could not be asked")]
        Unreachable(#[source] glib::Error),
        /// The portal answered with a reply of another type.
        #[error("the Camera portal answered {reply}, which is no reply of its interface")]
        Malformed {
            /// The reply, written as a `GVariant`.
            reply: String,
        },
        /// The program has no session bus to ask the portal on.
        #[error("the program has no session bus to ask the Camera portal on")]
        Disconnected,
        /// The person or the stored permission refused the camera.
        #[error("the camera's use was refused ({response})")]
        Refused {
            /// The request's response: 1 cancelled by the person, 2 ended
            /// otherwise.
            response: u32,
        },
        /// The session bus has no Camera portal: no connection owns the
        /// portal's name, and the bus lists it as no name it can start.
        #[error(
            "the session bus has no Camera portal: no connection owns {BUS_NAME}, and the bus \
             can start none"
        )]
        Unserved(#[source] glib::Error),
    }
}

impl Error {
    /// The journal's priority of the error: a bus without the portal is a
    /// state of the system, said as a warning; every failure is an error.
    #[must_use]
    pub const fn priority(&self) -> Priority {
        match self {
            Self::Unserved(_) => Priority::Warning,
            Self::Unreachable(_)
            | Self::Malformed { .. }
            | Self::Disconnected
            | Self::Refused { .. } => Priority::Error,
        }
    }
}

/// What the portal answered.
pub type Answer = Result<OwnedFd, Error>;

/// The path of the request a connection of `unique_name` makes with
/// `token`: the sender's unique name without its leading `:`, every `.` an
/// `_`.
#[must_use]
pub fn request_path(unique_name: &str, token: &str) -> String {
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    format!("{PATH}/request/{sender}/{token}")
}

/// Asks the portal on `connection` for the camera and calls `answered` with
/// the `PipeWire` remote it opened, or why there is none. Returns at once;
/// the answer comes on GLib's main context.
pub fn access(connection: &gio::DBusConnection, answered: impl FnOnce(Answer) + 'static) {
    request(connection, Box::new(answered), true);
}

/// Asks for access, and opens the remote once it is granted. Where the bus
/// refused the call as one to a name nobody owns and a connection owns it
/// by the time the bus is asked -- the portal came between the two --, it
/// is asked `again`, once.
fn request(connection: &gio::DBusConnection, answered: Answering, again: bool) {
    let asked = Rc::new(Awaited::new(answered));
    let token = REQUESTS.with(|requests| {
        let number = requests.get();
        requests.set(number.wrapping_add(1));
        format!("{TOKEN}_{number}")
    });
    let path = request_path(
        connection.unique_name().as_deref().unwrap_or_default(),
        &token,
    );
    let subscribed = connection.subscribe_to_signal(
        Some(BUS_NAME),
        Some(REQUEST),
        Some("Response"),
        Some(&path),
        None,
        gio::DBusSignalFlags::NONE,
        {
            let asked = asked.clone();
            move |signal| {
                asked.settle(|answered| responded(signal.connection, signal.parameters, answered));
            }
        },
    );
    asked.subscription.replace(Some(subscribed));
    let options = glib::VariantDict::new(None);
    options.insert_value("handle_token", &token.to_variant());
    connection.call(
        Some(BUS_NAME),
        PATH,
        INTERFACE,
        "AccessCamera",
        Some(&glib::Variant::tuple_from_iter([options.end()])),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        {
            let connection = connection.clone();
            move |reply| {
                if let Err(error) = reply {
                    let driver = connection.clone();
                    judged(&driver, error, move |refusal, error| {
                        asked.settle(|answered| match refusal {
                            Refusal::Owned if again => request(&connection, answered, false),
                            Refusal::Unserved => answered(Err(Error::Unserved(error))),
                            Refusal::Owned | Refusal::Failed => {
                                answered(Err(Error::Unreachable(error)));
                            }
                        });
                    });
                }
            }
        },
    );
}

/// What the bus's refusal of a call to the portal means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The bus has no portal: no connection owns its name, and it can
    /// start none.
    Unserved,
    /// A connection owns the portal's name now.
    Owned,
    /// The portal failed: a refusal of its own, one the bus can start that
    /// did not start, or a bus that could not be asked.
    Failed,
}

/// Hands `then` what `error`, a call to the portal refused, means, with the
/// error: where the bus refused it as a name nobody owns
/// ([`refuses_the_name`]), the bus is asked whether a connection owns the
/// name now and whether it can start one ([`judgment`]); any other refusal
/// is the portal's failure.
fn judged(
    connection: &gio::DBusConnection,
    error: glib::Error,
    then: impl FnOnce(Refusal, glib::Error) + 'static,
) {
    if !refuses_the_name(&error) {
        then(Refusal::Failed, error);
        return;
    }
    let driver = connection.clone();
    asked_of_the_bus(
        connection,
        "NameHasOwner",
        Some(&(BUS_NAME,).to_variant()),
        move |owned| {
            let owned = owned
                .and_then(|reply| reply.get::<(bool,)>())
                .map(|(owned,)| owned);
            asked_of_the_bus(&driver, "ListActivatableNames", None, move |listed| {
                let activatable = listed
                    .and_then(|reply| reply.get::<(Vec<String>,)>())
                    .map(|(names,)| names.iter().any(|name| name == BUS_NAME));
                then(judgment(owned, activatable), error);
            });
        },
    );
}

/// Whether `error` is the bus's refusal of a call to a name no connection
/// owns: `ServiceUnknown`, or `NameHasNoOwner`.
fn refuses_the_name(error: &glib::Error) -> bool {
    error.matches(gio::DBusError::ServiceUnknown) || error.matches(gio::DBusError::NameHasNoOwner)
}

/// What the bus's refusal of a call to a name nobody owns means, where the
/// bus said whether a connection `owned` the portal's name and whether the
/// name is `activatable` (`None` where it could not be asked): no portal
/// only where it said no to both; one owned now came since the call; one
/// the bus can start, or that it could not be asked about, failed.
fn judgment(owned: Option<bool>, activatable: Option<bool>) -> Refusal {
    match (owned, activatable) {
        (Some(false), Some(false)) => Refusal::Unserved,
        (Some(true), _) => Refusal::Owned,
        _ => Refusal::Failed,
    }
}

/// Calls the bus's `method` with `parameters` and hands `answered` its
/// reply, `None` where the bus refused it.
fn asked_of_the_bus(
    connection: &gio::DBusConnection,
    method: &str,
    parameters: Option<&glib::Variant>,
    answered: impl FnOnce(Option<glib::Variant>) + 'static,
) {
    connection.call(
        Some(DRIVER),
        DRIVER_PATH,
        DRIVER,
        method,
        parameters,
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
        move |reply| answered(reply.ok()),
    );
}

/// The portal awaited on a bus that had none, for as long as it is held:
/// dropped, it calls nobody.
#[derive(Debug)]
#[must_use = "the portal is awaited only while the watch is held"]
pub struct Appearance(Rc<Awaited<Box<dyn FnOnce()>>>);

impl Drop for Appearance {
    fn drop(&mut self) {
        self.0.settle(drop);
    }
}

/// Calls `appeared`, once, when a connection owns the portal's name on
/// `connection`'s bus: at once where one does already, else as the bus
/// says the name's owner changed to one. The subscription to the bus's
/// `NameOwnerChanged` is made before the bus is asked who owns the name,
/// and the bus answers a connection's messages in order, so that an owner
/// that comes between the two is not missed.
pub fn appearance(
    connection: &gio::DBusConnection,
    appeared: impl FnOnce() + 'static,
) -> Appearance {
    let awaited: Rc<Awaited<Box<dyn FnOnce()>>> = Rc::new(Awaited::new(Box::new(appeared)));
    let subscribed = connection.subscribe_to_signal(
        Some(DRIVER),
        Some(DRIVER),
        Some("NameOwnerChanged"),
        Some(DRIVER_PATH),
        Some(BUS_NAME),
        gio::DBusSignalFlags::NONE,
        {
            let awaited = awaited.clone();
            move |signal| told_where_owned(&awaited, signal.parameters)
        },
    );
    awaited.subscription.replace(Some(subscribed));
    asked_of_the_bus(
        connection,
        "NameHasOwner",
        Some(&(BUS_NAME,).to_variant()),
        {
            let awaited = awaited.clone();
            move |owned| {
                if owned.and_then(|reply| reply.get::<(bool,)>()) == Some((true,)) {
                    awaited.settle(|appeared| appeared());
                }
            }
        },
    );
    Appearance(awaited)
}

/// Whether a `NameOwnerChanged`'s `parameters` -- the name, its owner
/// before, its owner now -- say that a connection owns the name now: one
/// that let it go, its new owner empty, is no portal that appeared, and
/// parameters of another shape say nothing.
fn owned_now(parameters: &glib::Variant) -> bool {
    matches!(parameters.try_child_get::<String>(2), Ok(Some(owner)) if !owner.is_empty())
}

/// What a watch of the portal's appearance does with a `NameOwnerChanged`
/// of its name, by its `parameters`: tells `awaited`'s caller where a
/// connection owns the name now ([`owned_now`]), and goes on waiting where
/// the name was let go.
fn told_where_owned(awaited: &Awaited<Box<dyn FnOnce()>>, parameters: &glib::Variant) {
    if owned_now(parameters) {
        awaited.settle(|appeared| appeared());
    }
}

/// Whom the portal's answer is handed to, once.
type Answering = Box<dyn FnOnce(Answer)>;

/// Something awaited of the bus by a subscription to a signal -- a
/// request's answer from the portal, the portal's appearance -- with whom
/// to tell, once.
struct Awaited<T> {
    /// Whom to tell, until told.
    told: RefCell<Option<T>>,
    /// The subscription to the signal awaited.
    subscription: RefCell<Option<gio::SignalSubscription>>,
}

impl<T> Awaited<T> {
    /// Awaits, to tell `told`, with no subscription yet.
    const fn new(told: T) -> Self {
        Self {
            told: RefCell::new(Some(told)),
            subscription: RefCell::new(None),
        }
    }

    /// Ends the wait -- the subscription ends with it -- and hands `then`
    /// whom to tell; nothing where it ended already, as a call that fails
    /// after its request's response, or a watch dropped after the portal
    /// came.
    fn settle(&self, then: impl FnOnce(T)) {
        drop(self.subscription.borrow_mut().take());
        let told = self.told.borrow_mut().take();
        if let Some(told) = told {
            then(told);
        }
    }
}

impl<T> std::fmt::Debug for Awaited<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Awaited")
            .field("awaited", &self.told.borrow().is_some())
            .finish_non_exhaustive()
    }
}

/// The request's response: the remote opened where access was granted.
fn responded(connection: &gio::DBusConnection, parameters: &glib::Variant, answered: Answering) {
    match parameters.try_child_get::<u32>(0) {
        Ok(Some(0)) => remote(connection, answered),
        Ok(Some(response)) => answered(Err(Error::Refused { response })),
        Ok(None) | Err(_) => answered(Err(Error::Malformed {
            reply: parameters.print(true).into(),
        })),
    }
}

/// Opens the `PipeWire` remote the portal grants.
fn remote(connection: &gio::DBusConnection, answered: Answering) {
    let options = glib::VariantDict::new(None);
    connection.call_with_unix_fd_list(
        Some(BUS_NAME),
        PATH,
        INTERFACE,
        "OpenPipeWireRemote",
        Some(&glib::Variant::tuple_from_iter([options.end()])),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::UnixFDList::NONE,
        gio::Cancellable::NONE,
        move |reply| answered(opened(reply)),
    );
}

/// The descriptor a reply of `OpenPipeWireRemote` hands over.
fn opened(reply: Result<(glib::Variant, Option<gio::UnixFDList>), glib::Error>) -> Answer {
    let (reply, descriptors) = reply.map_err(Error::Unreachable)?;
    let malformed = || Error::Malformed {
        reply: reply.print(true).into(),
    };
    let index = reply
        .try_child_value(0)
        .and_then(|handle| handle.get::<glib::variant::Handle>())
        .ok_or_else(malformed)?;
    descriptors
        .ok_or_else(malformed)?
        .get(index.0)
        .map_err(Error::Unreachable)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use atomos_journal::Priority;
    use glib::prelude::*;

    use super::{
        Awaited, BUS_NAME, Error, Refusal, judgment, owned_now, refuses_the_name, told_where_owned,
    };

    /// The bus's refusal of `error`, as GDBus hands it over.
    fn refusal(error: gio::DBusError) -> glib::Error {
        glib::Error::new(error, "the bus refuses")
    }

    #[test]
    fn the_bus_s_refusals_of_a_name_nobody_owns_are_told_from_the_portal_s_own() {
        assert!(refuses_the_name(&refusal(gio::DBusError::ServiceUnknown)));
        assert!(refuses_the_name(&refusal(gio::DBusError::NameHasNoOwner)));
        for other in [
            gio::DBusError::AccessDenied,
            gio::DBusError::NoReply,
            gio::DBusError::UnknownMethod,
            gio::DBusError::SpawnChildExited,
            gio::DBusError::Failed,
        ] {
            assert!(!refuses_the_name(&refusal(other)), "{other:?}");
        }
    }

    #[test]
    fn only_a_name_nobody_owns_and_no_service_provides_is_a_bus_without_the_portal() {
        // dbus-broker refuses a name whose activation failed with
        // NameHasNoOwner: the name is activatable, and that is the portal
        // failing to start. A name owned by the time the bus is asked is a
        // portal that came since the call.
        let rows = [
            (Some(false), Some(false), Refusal::Unserved),
            (Some(false), Some(true), Refusal::Failed),
            (Some(true), Some(false), Refusal::Owned),
            (Some(true), Some(true), Refusal::Owned),
            (Some(true), None, Refusal::Owned),
            (None, Some(false), Refusal::Failed),
            (Some(false), None, Refusal::Failed),
            (None, None, Refusal::Failed),
        ];
        for (owned, activatable, refusal) in rows {
            assert_eq!(
                judgment(owned, activatable),
                refusal,
                "{owned:?} {activatable:?}"
            );
        }
    }

    /// Technique: partition (an acquisition, a release, a change of
    /// owner) and an exhaustive sweep of owners before and now. Oracle:
    /// the bus's `NameOwnerChanged` (the D-Bus Specification): the new owner,
    /// the third string, is empty where the name was let go.
    #[test]
    fn a_name_has_an_owner_now_only_where_the_signal_names_a_new_one() {
        let changed = |before: &str, now: &str| (BUS_NAME, before, now).to_variant();
        assert!(owned_now(&changed("", ":1.7")), "acquired");
        assert!(!owned_now(&changed(":1.7", "")), "let go");
        assert!(owned_now(&changed(":1.7", ":1.8")), "handed on");
        for before in ["", ":1.7", "x"] {
            for now in ["", ":1.8", "x"] {
                assert_eq!(
                    owned_now(&changed(before, now)),
                    !now.is_empty(),
                    "{before:?} -> {now:?}"
                );
            }
        }
    }

    /// Technique: state transition (waiting, the name let go, the name
    /// owned, owned again). Oracle: the watch's contract -- told once, and
    /// only by an owner.
    #[test]
    fn a_watch_is_told_once_by_an_owner_and_never_by_a_name_let_go() {
        let told = Rc::new(Cell::new(0));
        let awaited: Awaited<Box<dyn FnOnce()>> = Awaited::new(Box::new({
            let told = told.clone();
            move || told.set(told.get() + 1)
        }));
        told_where_owned(&awaited, &(BUS_NAME, ":1.7", "").to_variant());
        assert_eq!(told.get(), 0, "a name let go is no portal that came");
        assert!(
            format!("{awaited:?}").contains("awaited: true"),
            "{awaited:?}"
        );
        told_where_owned(&awaited, &(BUS_NAME, "", ":1.8").to_variant());
        assert_eq!(told.get(), 1);
        told_where_owned(&awaited, &(BUS_NAME, ":1.8", ":1.9").to_variant());
        assert_eq!(told.get(), 1, "told once");
        assert!(
            format!("{awaited:?}").contains("awaited: false"),
            "{awaited:?}"
        );
    }

    /// Technique: error guessing (parameters of another shape). Oracle:
    /// the signal's signature `(sss)`: whatever else comes says no owner.
    #[test]
    fn parameters_of_another_shape_name_no_owner() {
        for shape in [
            (BUS_NAME, ":1.7").to_variant(),
            (BUS_NAME, ":1.7", 3_u32).to_variant(),
            (7_u32,).to_variant(),
            ":1.7".to_variant(),
            ().to_variant(),
        ] {
            assert!(!owned_now(&shape), "{shape}");
        }
    }

    #[test]
    fn a_bus_without_the_portal_is_said_as_a_warning_and_every_failure_as_an_error() {
        let refused = || refusal(gio::DBusError::ServiceUnknown);
        assert_eq!(Error::Unserved(refused()).priority(), Priority::Warning);
        for failure in [
            Error::Unreachable(refused()),
            Error::Malformed {
                reply: String::from("('granted',)"),
            },
            Error::Disconnected,
            Error::Refused { response: 2 },
        ] {
            assert_eq!(failure.priority(), Priority::Error, "{failure:?}");
        }
    }
}

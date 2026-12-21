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

use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::rc::Rc;

use gio::prelude::*;

/// The portal's bus name.
pub const BUS_NAME: &str = "org.freedesktop.portal.Desktop";
/// The portal's object.
pub const PATH: &str = "/org/freedesktop/portal/desktop";
/// The Camera portal's interface.
pub const INTERFACE: &str = "org.freedesktop.portal.Camera";
/// The interface of a request's answer.
pub const REQUEST: &str = "org.freedesktop.portal.Request";
/// The prefix of a request's token; the program's requests are numbered
/// after it, so that each is unique among its own.
pub const TOKEN: &str = "atomos_camera";

thread_local! {
    /// The requests made, which number the next one's token.
    static REQUESTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Why the camera could not be reached.
#[derive(Debug, thiserror::Error)]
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
    request(connection, Box::new(answered));
}

/// Asks for access, and opens the remote once it is granted.
fn request(connection: &gio::DBusConnection, answered: Answering) {
    let asked = Rc::new(Asked {
        answered: RefCell::new(Some(answered)),
        subscription: RefCell::new(None),
    });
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
        move |reply| {
            if let Err(error) = reply {
                asked.settle(|answered| answered(Err(Error::Unreachable(error))));
            }
        },
    );
}

/// Whom the portal's answer is handed to, once.
type Answering = Box<dyn FnOnce(Answer)>;

/// A request asked of the portal: whom to answer, once, and the
/// subscription to its answer.
struct Asked {
    /// Whom to answer, until answered.
    answered: RefCell<Option<Answering>>,
    /// The subscription to the request's `Response`.
    subscription: RefCell<Option<gio::SignalSubscription>>,
}

impl Asked {
    /// Ends the request -- one answer a request: the subscription ends with
    /// it -- and hands `then` whom to answer; nothing where the request is
    /// answered already, as a call that fails after its response is.
    fn settle(&self, then: impl FnOnce(Answering)) {
        drop(self.subscription.borrow_mut().take());
        if let Some(answered) = self.answered.borrow_mut().take() {
            then(answered);
        }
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

// SPDX-License-Identifier: GPL-3.0-or-later

//! A Camera portal of the tests' own on the harness's session bus, in
//! xdg-desktop-portal's place: it answers `AccessCamera` by the request's
//! `Response` signal on the path the portal's specification gives, made of
//! the caller's name and its `handle_token`, and `OpenPipeWireRemote` with a descriptor, as the
//! test chooses ([`Answers`]).

use std::cell::{Cell, RefCell};
use std::os::fd::OwnedFd;

use atomos_camera::portal::{BUS_NAME, INTERFACE, PATH, REQUEST, request_path};
use gio::prelude::*;

/// What the portal answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answers {
    /// Access is granted and the remote opened.
    Granted,
    /// Access is refused with the response: 1 cancelled, 2 otherwise.
    Refused(u32),
    /// `AccessCamera` fails with a D-Bus error.
    Failing,
    /// The response is no `(ua{sv})`.
    Malformed,
    /// `OpenPipeWireRemote` answers a handle without a descriptor.
    Undescribed,
    /// Access is refused by the response, and the call fails after it: the
    /// first answer stands.
    Contradicting,
    /// Access is granted, and the remote is a connection to the `PipeWire`
    /// daemon [`remote_at`] names, as the portal's is to the session's.
    Remote,
}

thread_local! {
    /// What the portal answers now.
    static ANSWERS: Cell<Answers> = const { Cell::new(Answers::Granted) };
    /// The socket of the daemon [`Answers::Remote`] connects to.
    static REMOTE: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
    /// The portal served, once a process.
    static SERVED: RefCell<Option<(gio::RegistrationId, gio::OwnerId)>> = const { RefCell::new(None) };
}

/// The portal's introspection.
const INTROSPECTION: &str = r#"<node>
  <interface name="org.freedesktop.portal.Camera">
    <method name="AccessCamera">
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="o" name="handle" direction="out"/>
    </method>
    <method name="OpenPipeWireRemote">
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="h" name="fd" direction="out"/>
    </method>
    <property name="version" type="u" access="read"/>
  </interface>
</node>"#;

/// Makes the portal answer `answers` from now on, serving it on the
/// session bus where it is not yet.
pub(crate) fn answer(answers: Answers) {
    ANSWERS.with(|current| current.set(answers));
    SERVED.with(|served| {
        if served.borrow().is_none() {
            served.replace(Some(serve(&bus())));
        }
    });
    super::super::settled();
}

/// Makes [`Answers::Remote`] connect to the daemon's `socket`.
pub(crate) fn remote_at(socket: &std::path::Path) {
    REMOTE.with(|remote| remote.replace(Some(socket.to_owned())));
}

/// The session bus.
pub(crate) fn bus() -> gio::DBusConnection {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

/// Serves the portal on `connection`, owning its name there.
fn serve(connection: &gio::DBusConnection) -> (gio::RegistrationId, gio::OwnerId) {
    let node = gio::DBusNodeInfo::for_xml(INTROSPECTION)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let info = node
        .lookup_interface(INTERFACE)
        .unwrap_or_else(|| panic!("the interface"));
    let registration = connection
        .register_object(PATH, &info)
        .method_call(|connection, sender, _, _, method, parameters, invocation| {
            let answers = ANSWERS.with(Cell::get);
            match method {
                "AccessCamera" => {
                    let token = parameters
                        .try_child_value(0)
                        .and_then(|options| {
                            glib::VariantDict::new(Some(&options))
                                .lookup::<String>("handle_token")
                                .ok()
                                .flatten()
                        })
                        .unwrap_or_else(|| panic!("AccessCamera without a handle_token"));
                    let request = Request {
                        sender: sender.unwrap_or_default(),
                        token: &token,
                    };
                    access(&connection, &request, answers, invocation);
                }
                _ => remote(answers, invocation),
            }
        })
        .property(|_, _, _, _, _| 1_u32.to_variant())
        .build()
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let owner = gio::bus_own_name_on_connection(
        connection,
        BUS_NAME,
        gio::BusNameOwnerFlags::NONE,
        |_, _| {},
        |_, _| {},
    );
    (registration, owner)
}

/// Who asked for access, and with which token.
struct Request<'a> {
    /// The caller's unique name.
    sender: &'a str,
    /// The `handle_token` of its options.
    token: &'a str,
}

/// Answers `AccessCamera` of `request`: the request's path, and then its
/// response.
fn access(
    connection: &gio::DBusConnection,
    request: &Request<'_>,
    answers: Answers,
    invocation: gio::DBusMethodInvocation,
) {
    if answers == Answers::Failing {
        invocation.return_dbus_error(
            "org.freedesktop.DBus.Error.AccessDenied",
            "the test refuses",
        );
        return;
    }
    let path = request_path(request.sender, request.token);
    let handle = glib::variant::ObjectPath::try_from(path.clone())
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    let results = glib::VariantDict::new(None).end();
    if answers == Answers::Contradicting {
        connection
            .emit_signal(
                Some(request.sender),
                &path,
                REQUEST,
                "Response",
                Some(&(2_u32, results).to_variant()),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        invocation.return_dbus_error("org.freedesktop.DBus.Error.Failed", "the test fails late");
        return;
    }
    invocation.return_value(Some(&(handle,).to_variant()));
    let response = match answers {
        Answers::Refused(response) => (response, results).to_variant(),
        Answers::Malformed => ("granted",).to_variant(),
        _ => (0_u32, results).to_variant(),
    };
    connection
        .emit_signal(
            Some(request.sender),
            &path,
            REQUEST,
            "Response",
            Some(&response),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
}

/// Answers `OpenPipeWireRemote`: a connection to the daemon of
/// [`Answers::Remote`], or else a descriptor of `/dev/null` standing for the
/// remote's socket.
fn remote(answers: Answers, invocation: gio::DBusMethodInvocation) {
    let descriptors = gio::UnixFDList::new();
    if answers != Answers::Undescribed {
        let remote: OwnedFd = if answers == Answers::Remote {
            let socket = REMOTE
                .with(|remote| remote.borrow().clone())
                .unwrap_or_else(|| panic!("Answers::Remote without remote_at"));
            std::os::unix::net::UnixStream::connect(socket)
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
                .into()
        } else {
            std::fs::File::open("/dev/null")
                .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
                .into()
        };
        descriptors
            .append(&remote)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    }
    let index = if answers == Answers::Undescribed {
        3
    } else {
        0
    };
    invocation.return_value_with_unix_fd_list(
        Some(&(glib::variant::Handle(index),).to_variant()),
        Some(&descriptors),
    );
}

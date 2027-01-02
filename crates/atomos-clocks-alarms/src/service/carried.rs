// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's interfaces served by atomos-dbus on `GApplication`'s
//! connection (decision 0393): each call GDBus hands over read from its
//! bytes and answered by [`served::answer`] from the interface's one
//! description, each answer and signal written by atomos-dbus and sent as
//! bytes. What the apps' kit carries for a window's app
//! (`atomos_desktop_kit::carried`), here for a service that links no GTK,
//! until the service leaves GLib's loop (roadmap M22.571).

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::rc::Rc;

use atomos_dbus::description::Object;
use atomos_dbus::message::Message;
use atomos_dbus::served::{self, Implementation};
use atomos_dbus::specified::FAILED;
use atomos_error::said;

/// The interfaces GDBus serves itself on every object it serves.
const STANDARD: &str = "org.freedesktop.DBus.";

/// `message` sent on `connection`, as its bytes.
///
/// # Errors
///
/// GLib's, where atomos-dbus could not write it or GDBus could not send
/// it.
pub(super) fn send(connection: &gio::DBusConnection, message: &Message) -> Result<(), glib::Error> {
    let blob = message.encode(NonZeroU32::MIN).map_err(failed)?;
    let carried = gio::DBusMessage::from_blob(&blob, gio::DBusCapabilityFlags::empty())?;
    connection.send_message(&carried, gio::DBusSendMessageFlags::NONE)?;
    Ok(())
}

/// `error`, one of atomos-dbus's, as GLib's error of the carrier: `Failed`,
/// saying it and its causes.
pub(super) fn failed(error: impl std::error::Error) -> glib::Error {
    glib::Error::new(gio::IOErrorEnum::Failed, &said(&error))
}

/// An object served on a connection while it is held.
#[derive(Debug)]
pub(super) struct Served {
    /// The connection.
    connection: gio::DBusConnection,
    /// GDBus's registration of each of its interfaces.
    registrations: Vec<gio::RegistrationId>,
}

impl Served {
    /// Withdraws the object.
    ///
    /// # Errors
    ///
    /// GDBus's, where an interface was served no more already.
    pub(super) fn withdraw(mut self) -> Result<(), glib::BoolError> {
        self.registrations
            .drain(..)
            .try_for_each(|registration| self.connection.unregister_object(registration))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            let _ = self.connection.unregister_object(registration);
        }
    }
}

/// The call GDBus carried as `invocation`, read by atomos-dbus.
fn read(invocation: &gio::DBusMethodInvocation) -> Result<Message, glib::Error> {
    let blob = invocation
        .message()
        .to_blob(gio::DBusCapabilityFlags::empty())?;
    Message::read(&blob).map_err(failed)
}

/// The answer to `call`, sent on `connection`.
///
/// # Errors
///
/// [`failed`] where no answer could be made of what the implementation
/// gave, and GDBus's where it could not be sent.
fn answered(
    connection: &gio::DBusConnection,
    object: &Object,
    implementation: &RefCell<dyn Implementation>,
    call: &Message,
) -> Result<(), glib::Error> {
    let answer = served::answer(object, &[], call, &mut *implementation.borrow_mut());
    let answered = answer.map_err(failed)?;
    for message in answered.reply.iter().chain(&answered.signal) {
        send(connection, message)?;
    }
    Ok(())
}

/// `invocation` refused by GDBus as `Failed`, saying why, where the call it
/// carried was `unanswered`; left to the message sent where it was
/// answered.
fn settled(invocation: gio::DBusMethodInvocation, unanswered: Result<(), glib::Error>) {
    let _ = unanswered.map_err(|error| invocation.return_dbus_error(FAILED.word(), &said(&error)));
}

/// `object` served at `path` on `connection` by `implementation`: each of
/// its own interfaces registered with GDBus by the object's document.
///
/// # Errors
///
/// GDBus's, where it does not take the document or the path.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the object and its implementation are the served object's: each registration GDBus keeps holds them while it is served"
)]
pub(super) fn serve(
    connection: &gio::DBusConnection,
    path: &str,
    object: Rc<Object>,
    implementation: Rc<RefCell<dyn Implementation>>,
) -> Result<Served, glib::Error> {
    atomos_dbus::names::ObjectPath::read(path).map_err(failed)?;
    let node = gio::DBusNodeInfo::for_xml(object.document())?;
    let mut served = Served {
        connection: connection.clone(),
        registrations: Vec::new(),
    };
    for interface in node.interfaces() {
        if interface.name().starts_with(STANDARD) {
            continue;
        }
        let (object, implementation) = (Rc::clone(&object), Rc::clone(&implementation));
        let registration = connection
            .register_object(path, interface)
            .method_call(move |connection, _, _, _, _, _, invocation| {
                // Answered by the message sent: the invocation, dropped,
                // answers nothing of GDBus's. A call atomos-dbus does not
                // read or answer is refused by GDBus, so that its caller
                // waits for nothing.
                let unanswered = read(&invocation)
                    .and_then(|call| answered(&connection, &object, &implementation, &call));
                settled(invocation, unanswered);
            })
            .build()?;
        served.registrations.push(registration);
    }
    Ok(served)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::specified::FAILED;
    use gio::prelude::*;

    use super::{failed, settled};

    /// The remote error GDBus's caller gets of a call whose invocation its
    /// peer settles as one not answered, `unanswered`, on a pair of
    /// connections of their own.
    fn refusal_of_gdbus(unanswered: glib::Error) -> Option<(String, String)> {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let stream = |end: std::os::unix::net::UnixStream| {
            gio::Socket::from_fd(OwnedFd::from(end))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .connection_factory_create_connection()
        };
        let (ours, theirs) = (stream(ours), stream(theirs));
        let context = glib::MainContext::new();
        let inner = context.clone();
        context.block_on(async move {
            let guid = gio::dbus_generate_guid();
            let serving = inner.spawn_local(gio::DBusConnection::new_future(
                &theirs,
                Some(&guid),
                gio::DBusConnectionFlags::AUTHENTICATION_SERVER,
                None,
            ));
            let asking = gio::DBusConnection::new_future(
                &ours,
                None,
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT,
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let served = serving
                .await
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let node = gio::DBusNodeInfo::for_xml(
                "<node><interface name='org.example.Unanswered'><method name='Ask'/></interface></node>",
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let interface = node
                .lookup_interface("org.example.Unanswered")
                .unwrap_or_else(|| panic!("the interface is described"));
            let unanswered = std::cell::RefCell::new(Some(unanswered));
            let _registration = served
                .register_object("/org/example/Unanswered", &interface)
                .method_call(move |_, _, _, _, _, _, invocation| {
                    let error = unanswered.borrow_mut().take();
                    settled(invocation, error.map_or(Ok(()), Err));
                })
                .build()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let answer = asking
                .call_future(
                    None,
                    "/org/example/Unanswered",
                    "org.example.Unanswered",
                    "Ask",
                    None,
                    None,
                    gio::DBusCallFlags::NONE,
                    -1,
                )
                .await;
            answer.err().map(|error| {
                (
                    gio::DBusError::remote_error(&error)
                        .as_deref()
                        .unwrap_or_default()
                        .to_owned(),
                    error.message().to_owned(),
                )
            })
        })
    }

    /// Verifies: R14.1. Technique: fault injection (a call the service did
    /// not answer: its answer not sent). Oracle: specification (the D-Bus
    /// Specification: every call is answered, a refusal by an error's name
    /// and text).
    #[test]
    fn a_call_not_answered_is_refused_as_failed_saying_why() {
        let unsent = glib::Error::new(gio::IOErrorEnum::Closed, "the connection is closed");
        let (name, text) =
            refusal_of_gdbus(unsent).unwrap_or_else(|| panic!("the call was refused"));
        assert_eq!(name, FAILED.word());
        assert!(text.contains("the connection is closed"), "{text}");
    }

    /// Equivalence: an error of atomos-dbus's is GLib's `Failed`, saying
    /// it.
    #[test]
    fn an_error_of_atomos_dbus_s_is_glib_s_failed_saying_it() {
        let refused = ObjectPath::read("no path")
            .map(|_| "read")
            .map_err(failed)
            .expect_err("no object path");
        assert!(refused.matches(gio::IOErrorEnum::Failed));
        assert!(
            refused.message().contains("no path"),
            "{}",
            refused.message()
        );
    }
}

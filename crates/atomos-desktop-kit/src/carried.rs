// SPDX-License-Identifier: Apache-2.0

//! atomos-dbus's messages carried by GDBus on a GTK app's connection to
//! the session bus, until the app leaves GLib's loop (decision 0393): an
//! interface described once ([`atomos_dbus::description`]) and its calls,
//! answers and signals made and read by atomos-dbus, GDBus only sending and
//! receiving their bytes -- as the console asks the service manager.
//!
//! - [`call`]: a call sent and its answer read, a refusal as
//!   [`Error::Refused`];
//! - [`send`]: a message sent, a signal or an answer owed;
//! - [`serve`]: an object served by an [`Implementation`] at a path, each
//!   call answered by [`served::answer`] from the object's one
//!   description, whose document GDBus introspects;
//! - [`subscribe`]: a signal heard as the message its sender sent;
//! - [`values`] and [`variant`]: a tuple of GDBus's as the values it is on
//!   the wire, and back, where GDBus hands one over or asks one.
//!
//! No value is read or written here as a `GVariant`: a call's message is
//! GDBus's bytes, read by atomos-dbus; a signal GDBus hands over as its
//! parameters is made the message it came in by GDBus's own writing, and
//! read by atomos-dbus.

use std::cell::RefCell;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::time::Duration;

use atomos_dbus::description::Object;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::served::{self, Implementation};
use atomos_dbus::specified::FAILED;
use atomos_dbus::value::Value;
use atomos_error::said;

/// The interfaces GDBus serves itself on every object it serves:
/// introspection, properties and the peer's.
const STANDARD: &str = "org.freedesktop.DBus.";

/// Why a message was not carried, or was refused.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// atomos-dbus could not write the message, or read what came.
    #[error("the message could not be written or read")]
    Message(#[from] atomos_dbus::message::Error),
    /// GDBus could not carry it.
    #[error("GDBus could not carry the message")]
    Carried(#[from] glib::Error),
    /// The callee refused the call: said by the error's name, as the
    /// journal says a refusal a peer answered over D-Bus; its text is held,
    /// never said: it is the callee's, and may name a file handed to it
    /// (CONTRIBUTING §12d).
    #[error("{name} (its text withheld)")]
    Refused {
        /// The error's name.
        name: String,
        /// What it says, for the caller to read.
        text: String,
    },
    /// The object's description could not be made.
    #[error("the object could not be described")]
    Described(#[from] atomos_dbus::description::Error),
    /// The path is no object path.
    #[error("{path} is no object path")]
    Path {
        /// The path.
        path: String,
        /// atomos-dbus's reason.
        #[source]
        source: atomos_dbus::names::Error,
    },
    /// The object could not be served: its document did not read, or
    /// GDBus refused an interface at the path.
    #[error("the object could not be served at {path}")]
    Unserved {
        /// The path.
        path: String,
        /// GDBus's reason.
        #[source]
        source: glib::Error,
    },
    /// What was read held no value.
    #[error("no value was read")]
    Unread,
}

/// `message` as GDBus carries it: its bytes, of a serial GDBus replaces
/// as it sends it.
fn carried(message: &Message) -> Result<gio::DBusMessage, Error> {
    let blob = message.encode(NonZeroU32::MIN)?;
    Ok(gio::DBusMessage::from_blob(
        &blob,
        gio::DBusCapabilityFlags::empty(),
    )?)
}

/// What GDBus carried, read by atomos-dbus.
fn read(message: &gio::DBusMessage) -> Result<Message, Error> {
    let blob = message.to_blob(gio::DBusCapabilityFlags::empty())?;
    Ok(Message::read(&blob)?)
}

/// `message` sent on `connection`.
///
/// # Errors
///
/// [`Error::Message`] or [`Error::Carried`] where it could not be written
/// or sent.
pub fn send(connection: &gio::DBusConnection, message: &Message) -> Result<(), Error> {
    connection.send_message(&carried(message)?, gio::DBusSendMessageFlags::NONE)?;
    Ok(())
}

/// `call` sent on `connection`, and its answer, waited for `within`.
///
/// # Errors
///
/// [`Error::Refused`] where the callee answered with an error;
/// [`Error::Message`] or [`Error::Carried`] where the call could not be
/// sent or its answer read, or none came `within`.
pub async fn call(
    connection: &gio::DBusConnection,
    call: &Message,
    within: Duration,
) -> Result<Message, Error> {
    let milliseconds = i32::try_from(within.as_millis()).unwrap_or(i32::MAX);
    let reply = connection
        .send_message_with_reply_future(
            &carried(call)?,
            gio::DBusSendMessageFlags::NONE,
            milliseconds,
        )
        .await?;
    let answer = read(&reply)?;
    if answer.kind() == Kind::Error {
        return Err(Error::Refused {
            name: answer
                .error_name()
                .map_or_else(String::new, ToString::to_string),
            text: answer.error_text().unwrap_or_default().to_owned(),
        });
    }
    Ok(answer)
}

/// An object served on a connection: served while it is held.
#[derive(Debug)]
pub struct Served {
    /// The connection it is served on.
    connection: gio::DBusConnection,
    /// GDBus's registration of each of its interfaces.
    registrations: Vec<gio::RegistrationId>,
}

impl Drop for Served {
    fn drop(&mut self) {
        for registration in self.registrations.drain(..) {
            let _ = self.connection.unregister_object(registration);
        }
    }
}

/// `call`'s answer as `object`'s description and `implementation` make it,
/// and the signal a property set sends, sent on `connection`; an answer
/// that could not be made refused as `Failed`.
fn answered(
    connection: &gio::DBusConnection,
    object: &Object,
    implementation: &RefCell<dyn Implementation>,
    call: &Message,
) -> Result<(), Error> {
    let answer = served::answer(object, &[], call, &mut *implementation.borrow_mut());
    match answer {
        Ok(answered) => {
            for message in answered.reply.iter().chain(&answered.signal) {
                send(connection, message)?;
            }
            Ok(())
        }
        Err(error) => send(connection, &Message::error(call, FAILED, &said(&error))?),
    }
}

/// `invocation` refused by GDBus as `Failed`, saying why, where the call it
/// carried was `unread`; left to the message sent where it was read.
fn settled<T>(invocation: gio::DBusMethodInvocation, unread: Result<T, Error>) {
    let _ = unread.map_err(|error| invocation.return_dbus_error(FAILED.word(), &said(&error)));
}

/// `object` served at `path` on `connection` by `implementation`: each of
/// its own interfaces registered with GDBus by the object's document, and
/// each call answered by atomos-dbus's [`served::answer`]. An answer the
/// implementation gives later is sent by [`send`].
///
/// # Errors
///
/// [`Error::Path`] where `path` is no object path -- checked here, as
/// GDBus's binding would take its refusal for a registration;
/// [`Error::Unserved`] where GDBus does not take the document, or refuses
/// an interface at the path.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the object and its implementation are the served object's: each registration GDBus keeps holds them while it is served"
)]
pub fn serve(
    connection: &gio::DBusConnection,
    path: &str,
    object: Rc<Object>,
    implementation: Rc<RefCell<dyn Implementation>>,
) -> Result<Served, Error> {
    atomos_dbus::names::ObjectPath::read(path).map_err(|source| Error::Path {
        path: path.to_owned(),
        source,
    })?;
    let unserved = |source| Error::Unserved {
        path: path.to_owned(),
        source,
    };
    let node = gio::DBusNodeInfo::for_xml(object.document()).map_err(unserved)?;
    let mut served = Served {
        connection: connection.clone(),
        registrations: Vec::new(),
    };
    for interface in node.interfaces() {
        if interface.name().starts_with(STANDARD) {
            continue;
        }
        let object = Rc::clone(&object);
        let implementation = Rc::clone(&implementation);
        let registration = connection
            .register_object(path, interface)
            .method_call(move |connection, _, _, _, _, _, invocation| {
                // The invocation is answered by the message sent, not by
                // GDBus's reply of a value: dropped, it answers nothing. A
                // call atomos-dbus does not read is refused by GDBus, so
                // that its caller waits for nothing.
                let unread = read(&invocation.message())
                    .map(|call| answered(&connection, &object, &implementation, &call));
                settled(invocation, unread);
            })
            .build()
            .map_err(unserved)?;
        served.registrations.push(registration);
    }
    Ok(served)
}

/// The values a tuple of GDBus's, `parameters` -- a call's, an answer's
/// or a signal's, as GDBus hands them over -- is on the wire: GDBus's own
/// writing of them, read by atomos-dbus.
///
/// # Errors
///
/// [`Error::Carried`] where `parameters` is no tuple, or GDBus could not
/// write it; [`Error::Message`] where atomos-dbus does not read it.
pub fn values(parameters: &glib::Variant) -> Result<Vec<Value>, Error> {
    let message = gio::DBusMessage::new_method_call(None, "/", None, "Carried");
    if !parameters.is_container() || !parameters.type_().is_tuple() {
        return Err(Error::Carried(glib::Error::new(
            gio::IOErrorEnum::InvalidArgument,
            &format!("{} is no tuple", parameters.type_()),
        )));
    }
    message.set_body(parameters);
    message.set_serial(1);
    Ok(read(&message)?.body()?.to_vec())
}

/// The value one of GDBus's, `value`, is on the wire, as [`values`] reads
/// a tuple of it alone.
///
/// # Errors
///
/// As [`values`].
pub fn value(value: &glib::Variant) -> Result<Value, Error> {
    let mut read = values(&glib::Variant::tuple_from_iter([value.clone()]))?;
    read.pop().ok_or(Error::Unread)
}

/// The tuple of GDBus's that `values` are on the wire: atomos-dbus's
/// writing of them, read by GDBus -- the parameters GDBus hands a method
/// or a signal of them, or what a GDBus answer carries; [`values`] the
/// other way.
///
/// # Errors
///
/// [`Error::Message`] where atomos-dbus does not write them, and
/// [`Error::Carried`] where GDBus does not read what it wrote.
pub fn variant(values: Vec<Value>) -> Result<glib::Variant, Error> {
    let message = carried(&Message::method_call("/", "Carried")?.with_body(values)?)?;
    Ok(message
        .body()
        .unwrap_or_else(|| glib::Variant::tuple_from_iter(std::iter::empty::<glib::Variant>())))
}

/// What a signal heard was, as [`subscribe`] hands it over.
pub type Heard = Result<Message, Error>;

/// The signals `member` of `interface` that `sender` sends -- a unique
/// name, or a well-known one GDBus follows the owner of, so that a
/// stranger's signal of the same interface is never heard -- from `path`
/// where one is given, each handed to `heard` as the message it came in.
#[must_use]
pub fn subscribe(
    connection: &gio::DBusConnection,
    sender: Option<&str>,
    path: Option<&str>,
    interface: &str,
    member: &str,
    heard: impl Fn(Heard) + 'static,
) -> gio::SignalSubscription {
    connection.subscribe_to_signal(
        sender,
        Some(interface),
        Some(member),
        path,
        None,
        gio::DBusSignalFlags::NONE,
        move |signal| heard(signalled(&signal)),
    )
}

/// The message `signal` came in: made again by GDBus's own writing of its
/// parameters, read by atomos-dbus.
fn signalled(signal: &gio::DBusSignalRef<'_>) -> Heard {
    let message = gio::DBusMessage::new_signal(
        signal.object_path,
        signal.interface_name,
        signal.signal_name,
    );
    message.set_sender(Some(signal.sender_name));
    message.set_body(signal.parameters);
    message.set_serial(1);
    read(&message)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_dbus::specified::FAILED;
    use gio::prelude::*;

    use super::{Error, settled};

    /// The remote error GDBus's caller gets of a call whose invocation its
    /// peer settles as one atomos-dbus did not read, on a pair of
    /// connections of their own.
    fn refused_by_gdbus() -> Option<(String, String)> {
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
                "<node><interface name='org.example.Settled'><method name='Ask'/></interface></node>",
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let interface = node
                .lookup_interface("org.example.Settled")
                .unwrap_or_else(|| panic!("the interface is described"));
            let _registration = served
                .register_object("/org/example/Settled", &interface)
                .method_call(|_, _, _, _, _, _, invocation| {
                    settled(invocation, Err::<(), _>(Error::Unread));
                })
                .build()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let answer = asking
                .call_future(
                    None,
                    "/org/example/Settled",
                    "org.example.Settled",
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

    /// Verifies: REQ-BUS-165. Technique: fault injection (a call GDBus
    /// carried that atomos-dbus did not read). Oracle: specification (the D-Bus
    /// Specification: every call is answered, a refusal by an error's
    /// name and text).
    #[test]
    fn a_call_atomos_dbus_did_not_read_is_refused_as_failed() {
        let (name, text) = refused_by_gdbus().unwrap_or_else(|| panic!("the call was refused"));
        assert_eq!(name, FAILED.word());
        assert!(text.contains("no value was read"), "{text}");
    }
}

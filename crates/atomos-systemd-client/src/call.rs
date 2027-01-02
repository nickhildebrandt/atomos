// SPDX-License-Identifier: Apache-2.0

//! A call of systemd's manager: its message, and the typed reading of its
//! answer, kept apart so that whatever carries the message -- a
//! synchronous connection ([`Call::on`]), an event loop, GDBus -- has the
//! answer read the one way ([`Answer::read`]); a property of a unit's
//! interface ([`Property`]); and systemd's refusals as errors.

use std::fmt;
use std::os::fd::OwnedFd;
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{self, Value};

use crate::interface::{ACCESS_DENIED, INTERACTIVE_AUTHORIZATION_REQUIRED, NO_SUCH_UNIT};
use crate::manager::Instance;
use crate::unit::UnitPath;

atomos_error::error! {
    /// Why systemd's manager did not do what it was asked, or could not be
    /// asked.
    #[derive(Debug)]
    pub enum Error {
        /// The manager has no unit of the name loaded, or found none
        /// (`org.freedesktop.systemd1.NoSuchUnit`).
        #[error("systemd's manager has no such unit: {text}")]
        NoSuchUnit {
            /// What the manager said, the unit's name in it.
            text: String,
        },
        /// The manager refused the call to its caller
        /// (`org.freedesktop.DBus.Error.AccessDenied`): its policy does not let
        /// the caller ask it.
        #[error("the call was denied to its caller: {text}")]
        AccessDenied {
            /// What the manager said.
            text: String,
        },
        /// The manager would have its caller authorised by asking a person,
        /// which the call did not allow
        /// (`org.freedesktop.DBus.Error.InteractiveAuthorizationRequired`).
        #[error("systemd's manager would have the call authorised by asking a person: {text}")]
        AuthorisationRequired {
            /// What the manager said.
            text: String,
        },
        /// The manager, or the bus for it, refused the call otherwise.
        #[error("the call was refused as {name}: {text}")]
        Refused {
            /// The error's name.
            name: String,
            /// What it said.
            text: String,
        },
        /// An answer of another shape than its method's.
        #[error("systemd's manager's answer to {method} is not of its method's shape")]
        Unexpected {
            /// The method.
            method: &'static str,
        },
        /// The manager could not be reached, or its connection failed.
        #[error("systemd's manager could not be asked")]
        Bus(#[source] connection::Error),
        /// A message to the manager could not be made, or its answer read.
        #[error("a message to or from systemd's manager broke the protocol")]
        Message(#[from] message::Error),
        /// A value of a call could not be made.
        #[error("a value of a call to systemd's manager could not be made")]
        Value(#[from] value::Error),
        /// A match rule of the manager's signals could not be made.
        #[error("a match rule of systemd's manager's signals could not be made")]
        Rule(#[from] matching::Error),
    }
}

impl From<connection::Error> for Error {
    /// A connection's error, a refusal read as systemd's own: the one way
    /// an answer that is an error is read, whoever carried it.
    fn from(error: connection::Error) -> Self {
        match error {
            connection::Error::Refused { name, text } => refused(&name, text),
            error => Self::Bus(error),
        }
    }
}

/// The error answered as `name`, saying `text`.
fn refused(name: &str, text: String) -> Error {
    match name {
        NO_SUCH_UNIT => Error::NoSuchUnit { text },
        ACCESS_DENIED => Error::AccessDenied { text },
        INTERACTIVE_AUTHORIZATION_REQUIRED => Error::AuthorisationRequired { text },
        _ => Error::Refused {
            name: name.to_owned(),
            text,
        },
    }
}

/// What carries a call and waits for its answer: one of `atomos-dbus`'s
/// synchronous transports.
pub trait Transport {
    /// `call` sent, and its answer, within `within`.
    ///
    /// # Errors
    ///
    /// [`connection::Error::Refused`] where the answer is an error, and
    /// what failed on the way.
    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, connection::Error>;
}

impl Transport for Connection {
    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, connection::Error> {
        Self::call(self, call, within)
    }
}

impl Transport for PeerConnection {
    fn call(&mut self, call: &Message, within: Duration) -> Result<Message, connection::Error> {
        Self::call(self, call, within)
    }
}

/// How the answer to a method is read: the method, and the reading of its
/// body.
pub struct Answer<A> {
    method: &'static str,
    reading: Reading<A>,
}

/// How an answer's body is read.
enum Reading<A> {
    /// Whole, by its method's reader.
    Body(fn(&[Value]) -> Option<A>),
    /// As a property's value: one variant, its value read by the
    /// property's reader.
    Variant(fn(&Value) -> Option<A>),
}

impl<A> fmt::Debug for Answer<A> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl<A> Answer<A> {
    /// The method answered.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        self.method
    }

    /// What `reply` answers: its body read as the method's, or the error it
    /// is.
    ///
    /// # Errors
    ///
    /// The [`Error`] systemd's refusal is, [`Error::Unexpected`] for a reply
    /// of another shape or kind, and [`Error::Message`] for a body that
    /// breaks the protocol.
    pub fn read(&self, reply: &Message) -> Result<A, Error> {
        match reply.kind() {
            Kind::MethodReturn => {
                let body = reply.body()?;
                match (&self.reading, body) {
                    (Reading::Body(read), _) => read(body),
                    (Reading::Variant(read), [value]) => value.variant().and_then(read),
                    (Reading::Variant(_), _) => None,
                }
                .ok_or(Error::Unexpected {
                    method: self.method,
                })
            }
            Kind::Error => Err(refused(
                reply.error_name().map_or("", |name| name),
                reply.error_text().unwrap_or_default().to_owned(),
            )),
            Kind::MethodCall | Kind::Signal => Err(Error::Unexpected {
                method: self.method,
            }),
        }
    }
}

/// A call of systemd's manager: its message, and how its answer is read.
#[derive(Debug)]
pub struct Call<A> {
    message: Message,
    answer: Answer<A>,
}

impl<A> Call<A> {
    /// The call of `method` that `message` is, its answer's body read by
    /// `read`.
    pub(crate) const fn new(
        message: Message,
        method: &'static str,
        read: fn(&[Value]) -> Option<A>,
    ) -> Self {
        Self {
            message,
            answer: Answer {
                method,
                reading: Reading::Body(read),
            },
        }
    }

    /// The call, its message carrying `fds`: the descriptors its `h`
    /// values index.
    pub(crate) fn carrying(self, fds: Vec<OwnedFd>) -> Self {
        Self {
            message: self.message.with_fds(fds),
            answer: self.answer,
        }
    }

    /// The message.
    #[must_use]
    pub const fn message(&self) -> &Message {
        &self.message
    }

    /// The message, to send, and how its answer is read: for a program
    /// that carries the message itself.
    #[must_use]
    pub fn into_parts(self) -> (Message, Answer<A>) {
        (self.message, self.answer)
    }

    /// The call made over `transport`, and its answer read, within
    /// `within`.
    ///
    /// # Errors
    ///
    /// The [`Error`] systemd's refusal is, [`Error::Bus`] where the
    /// transport failed, and [`Error::Unexpected`] for an answer of another
    /// shape.
    pub fn on(self, transport: &mut impl Transport, within: Duration) -> Result<A, Error> {
        let reply = transport.call(&self.message, within)?;
        self.answer.read(&reply)
    }
}

/// A property of an interface of every unit, or of every unit of a kind,
/// with how its value is read.
pub struct Property<T> {
    interface: &'static str,
    name: &'static str,
    read: fn(&Value) -> Option<T>,
}

impl<T> fmt::Debug for Property<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Property")
            .field("interface", &self.interface)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl<T> Property<T> {
    /// The property `name` of `interface`, its value read by `read`.
    pub(crate) const fn new(
        interface: &'static str,
        name: &'static str,
        read: fn(&Value) -> Option<T>,
    ) -> Self {
        Self {
            interface,
            name,
            read,
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The call that asks the unit at `unit` of the manager `to` for it
    /// (`org.freedesktop.DBus.Properties.Get`).
    ///
    /// # Errors
    ///
    /// [`Error::Message`] where the message cannot be made.
    pub fn of(&self, to: Instance<'_>, unit: &UnitPath) -> Result<Call<T>, Error> {
        get(to, unit.as_ref(), self.interface, self.name, self.read)
    }
}

/// The call that asks the object at `path` of the manager `to` for the
/// property `name` of `interface`, its value read by `read`.
pub(crate) fn get<T>(
    to: Instance<'_>,
    path: &str,
    interface: &str,
    name: &str,
    read: fn(&Value) -> Option<T>,
) -> Result<Call<T>, Error> {
    let message = Message::method_call(path, "Get")?
        .with_interface(PROPERTIES)?
        .with_destination(to.name())?
        .with_body(vec![interface.into(), name.into()])?;
    Ok(Call {
        message,
        answer: Answer {
            method: "Get",
            reading: Reading::Variant(read),
        },
    })
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;

    use super::Property;

    #[test]
    fn a_property_made_at_run_time_is_the_one_made_as_a_constant() {
        // Every property of the crate is a constant, made at compile time;
        // made at run time, it is the same.
        let property = Property::new("an.Interface", "Name", Value::uint32);
        assert_eq!(property.name(), "Name");
        assert_eq!(
            format!("{property:?}"),
            "Property { interface: \"an.Interface\", name: \"Name\", .. }"
        );
    }
}

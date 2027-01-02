// SPDX-License-Identifier: Apache-2.0

//! A D-Bus message: its header and its body ("Message Format" of the D-Bus
//! Specification 0.43).
//!
//! The header is twelve fixed bytes -- the byte order, the message's kind,
//! its flags, the protocol's version 1, the body's length and the serial
//! -- then an array of fields, `a(yv)`, each a code and a variant, and
//! padding to a multiple of eight. The body follows, its values as the
//! `SIGNATURE` field writes their types.
//!
//! A message read is held to the protocol whole before anything of it is
//! used, as the reference implementation holds it (`dbus-marshal-header.c`,
//! `_dbus_header_load`, and `dbus-marshal-validate.c`):
//!
//! - the byte order `l` or `B`, the version 1, a serial that is not 0;
//! - at most 128 MiB, header and body together, and exactly as long as the
//!   header says;
//! - every field of its own type, none twice, and the code 0 refused; a
//!   field of a code the spec does not name is passed over, as the spec
//!   asks, and not kept;
//! - each name and path its grammar;
//! - the fields each kind needs: a method call its `PATH` and `MEMBER`, a
//!   signal its `PATH`, `INTERFACE` and `MEMBER`, an error its `ERROR_NAME`
//!   and `REPLY_SERIAL`, a reply its `REPLY_SERIAL`;
//! - neither the interface nor the path the spec keeps for a connection's
//!   own use (`org.freedesktop.DBus.Local`, `/org/freedesktop/DBus/Local`);
//! - the body as long as the header says.
//!
//! **The body is read when it is asked for** ([`Message::body`]), and held
//! to its signature in full then ([`crate::marshalling`]), every descriptor
//! index below the `UNIX_FDS` it declares: a value takes some fifty times
//! the bytes it is written in, and a message nobody looks into -- a signal
//! of a stranger's, a body too large to want -- costs only its bytes. A
//! body that breaks the rules is refused when it is asked for, the message
//! itself, its header whole, kept: a bus forwards some such bodies (a
//! descriptor's index past those sent), and the message is the sender's
//! fault, not the connection's.
//!
//! A message of a kind the spec does not name is refused by
//! [`Message::read`], which the broker reads by; a client reads its stream
//! by [`Message::read_any`], which passes such a message over, its header
//! held to the protocol, as the specification has a reader ignore it -- but
//! the kind 0, which is no kind, and is refused by both.

use std::cell::OnceCell;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;

use atomos_namespace::ReverseDomainName;
use bitflags::bitflags;

use crate::marshalling::{
    self, Endianness, LONGEST_ARRAY, LONGEST_MESSAGE, Located, Reader, Writer,
};
use crate::names::{self, BusName, ErrorName, InterfaceName, MemberName, ObjectPath};
use crate::signature::{self, Signature, Type};
use crate::specified::{LOCAL, LOCAL_PATH};
use crate::value::{Array, Value};

/// The length of the header's fixed part, and of what [`Message::length`]
/// needs to read: the twelve fixed bytes and the fields' length.
pub const FIXED: usize = 16;

/// The protocol's version, the one there is.
const VERSION: u8 = 1;

/// Why a message could not be read or made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Fewer bytes than a message's header, or than it says it has.
    #[error("the message ends before its header or its body does")]
    Truncated,
    /// The first byte names no byte order.
    #[error("the first byte {byte:#04x} names no byte order")]
    Endianness {
        /// The byte.
        byte: u8,
    },
    /// A version other than 1.
    #[error("the message is of the protocol's version {version}, not 1")]
    Version {
        /// The version.
        version: u8,
    },
    /// A kind the spec does not name.
    #[error("the message is of kind {code}, which the spec does not name")]
    UnknownKind {
        /// The kind's code.
        code: u8,
    },
    /// More bytes than the header says.
    #[error("the header says {declared} bytes, and {actual} were handed over")]
    Length {
        /// What the header says.
        declared: usize,
        /// What was handed over.
        actual: usize,
    },
    /// Longer than a message may be.
    #[error("a message of {length} bytes is longer than the 128 MiB one may have")]
    TooLong {
        /// How long it is.
        length: usize,
    },
    /// A serial of 0.
    #[error("the message's serial is 0")]
    NoSerial,
    /// A header field that is not what its code says.
    #[error("the header field {field} is {why}")]
    Field {
        /// The field's name in the spec, or its code.
        field: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A field the message's kind needs, missing.
    #[error("a {kind} needs the header field {field}")]
    Missing {
        /// The message's kind.
        kind: Kind,
        /// The field's name in the spec.
        field: &'static str,
    },
    /// The interface or the path the spec keeps for a connection's own use.
    #[error("the interface and the path of org.freedesktop.DBus.Local are no message's")]
    Local,
    /// A reply asked of what is no method call, or of one never sent.
    #[error("only a method call that was sent is replied to")]
    NotACall,
    /// A number of descriptors other than the header declares.
    #[error("the header declares {declared} descriptors, and {attached} came")]
    Descriptors {
        /// What the header declares.
        declared: u32,
        /// What came.
        attached: usize,
    },
    /// A name or a path that breaks its grammar.
    #[error("a name of the message breaks its grammar")]
    Name(#[source] names::Error),
    /// A signature that breaks its grammar.
    #[error("the message's signature breaks the grammar")]
    Signature(#[source] signature::Error),
    /// The header's fields that break the wire's rules.
    #[error("the header's fields break the wire's rules")]
    Header(#[source] marshalling::Error),
    /// The body that breaks the wire's rules.
    #[error("the body breaks the wire's rules")]
    Body(#[source] marshalling::Error),
}

/// Why a message is no answer of the values a client asked for
/// ([`Message::returned`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreturned {
    /// The callee refused the call, by the error named, saying the text.
    #[error("the call was refused with {name}: {text}")]
    Refused {
        /// The error's name.
        name: String,
        /// What it says.
        text: String,
    },
    /// The message is no method's answer.
    #[error("the message is no method's answer")]
    NoAnswer,
    /// The answer's body is not of the signature asked for, or does not
    /// read.
    #[error("the answer is not of the signature ({expected})")]
    Body {
        /// The signature asked for.
        expected: String,
    },
}

/// A message's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A method called, `1`.
    MethodCall,
    /// A method's answer, `2`.
    MethodReturn,
    /// A method's refusal, `3`.
    Error,
    /// A signal, `4`.
    Signal,
}

impl Kind {
    /// Its code on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::MethodCall => 1,
            Self::MethodReturn => 2,
            Self::Error => 3,
            Self::Signal => 4,
        }
    }

    /// The kind of `code`, or `None` for a code the spec does not name.
    #[must_use]
    pub const fn of(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::MethodCall),
            2 => Some(Self::MethodReturn),
            3 => Some(Self::Error),
            4 => Some(Self::Signal),
            _ => None,
        }
    }

    /// The word a match rule's `type` writes it with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::MethodCall => "method_call",
            Self::MethodReturn => "method_return",
            Self::Error => "error",
            Self::Signal => "signal",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MethodCall => "method call",
            Self::MethodReturn => "method return",
            Self::Error => "error",
            Self::Signal => "signal",
        })
    }
}

bitflags! {
    /// A message's flags. One the spec does not name is passed over, as it
    /// asks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    pub struct Flags: u8 {
        /// The caller waits for no reply.
        const NO_REPLY_EXPECTED = 0x1;
        /// The bus starts no service for the destination's name.
        const NO_AUTO_START = 0x2;
        /// The callee may ask the person for an authorisation it lacks.
        const ALLOW_INTERACTIVE_AUTHORIZATION = 0x4;
    }
}

/// The header fields' codes.
mod field {
    /// The object a call is to or a signal is from.
    pub(super) const PATH: u8 = 1;
    /// The interface of the member.
    pub(super) const INTERFACE: u8 = 2;
    /// The method or signal.
    pub(super) const MEMBER: u8 = 3;
    /// An error's name.
    pub(super) const ERROR_NAME: u8 = 4;
    /// The serial of the call an answer is to.
    pub(super) const REPLY_SERIAL: u8 = 5;
    /// The connection the message is to.
    pub(super) const DESTINATION: u8 = 6;
    /// The connection the message is from, as the bus says it.
    pub(super) const SENDER: u8 = 7;
    /// The body's signature.
    pub(super) const SIGNATURE: u8 = 8;
    /// How many descriptors come with the message.
    pub(super) const UNIX_FDS: u8 = 9;

    /// A field's name in the spec.
    pub(super) const fn name(code: u8) -> &'static str {
        match code {
            PATH => "PATH",
            INTERFACE => "INTERFACE",
            MEMBER => "MEMBER",
            ERROR_NAME => "ERROR_NAME",
            REPLY_SERIAL => "REPLY_SERIAL",
            DESTINATION => "DESTINATION",
            SENDER => "SENDER",
            SIGNATURE => "SIGNATURE",
            _ => "UNIX_FDS",
        }
    }
}

/// A D-Bus message.
#[derive(Debug)]
pub struct Message {
    endianness: Endianness,
    kind: Kind,
    flags: Flags,
    serial: Option<NonZeroU32>,
    path: Option<ObjectPath>,
    interface: Option<InterfaceName>,
    member: Option<MemberName>,
    error_name: Option<ErrorName>,
    reply_serial: Option<NonZeroU32>,
    destination: Option<BusName>,
    sender: Option<BusName>,
    signature: Signature,
    body: Body,
    unix_fds: u32,
    fds: Vec<OwnedFd>,
}

/// A message's body: values made here, or the bytes read, decoded once
/// when first asked for.
#[derive(Debug)]
enum Body {
    /// The values a message made here carries.
    Values(Vec<Value>),
    /// The bytes a message read carries, in the byte order it was read in,
    /// the descriptors its header declared, their values once asked for,
    /// and once checked in place, where its first arguments are. The
    /// declared number is kept apart from the message's own, which taking
    /// its descriptors sets to none: an `h` read after they are taken is
    /// still within those that came.
    Read {
        bytes: Vec<u8>,
        endianness: Endianness,
        unix_fds: u32,
        decoded: OnceCell<Result<Vec<Value>, marshalling::Error>>,
        checked: OnceCell<Result<Vec<Located>, marshalling::Error>>,
    },
}

/// What a client reads off its stream: a message, or one of a kind no
/// version of the specification names, which it passes over
/// ([`Message::read_any`]).
#[derive(Debug)]
pub enum Read {
    /// A message of a kind the specification names, held apart from the
    /// enum, which it would make ten times the size of the other.
    Message(Box<Message>),
    /// One of a kind it does not name, to be passed over.
    Unknown {
        /// Its kind's code: never 0, and none of [`Kind`]'s.
        code: u8,
        /// The descriptors its header declares, to be closed.
        unix_fds: u32,
    },
}

/// One of a body's arguments, as a match rule reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argument<'a> {
    /// A `s`, its text.
    Text(&'a str),
    /// An `o`, its path.
    Path(&'a str),
    /// A value of any other type.
    Other,
}

impl Message {
    /// A message of `kind` with no field and no body.
    const fn empty(kind: Kind) -> Self {
        Self {
            endianness: Endianness::NATIVE,
            kind,
            flags: Flags::empty(),
            serial: None,
            path: None,
            interface: None,
            member: None,
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: Signature::empty(),
            body: Body::Values(Vec::new()),
            unix_fds: 0,
            fds: Vec::new(),
        }
    }

    /// A call of the method `member` on the object at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where a name breaks its grammar, [`Error::Local`]
    /// for the path kept for a connection's own use.
    pub fn method_call(path: &str, member: &str) -> Result<Self, Error> {
        let mut message = Self::empty(Kind::MethodCall);
        message.path = Some(object_path(path)?);
        message.member = Some(MemberName::read(member).map_err(Error::Name)?);
        Ok(message)
    }

    /// The signal `member` of `interface`, from the object at `path`:
    /// `interface` made within atomos's namespace or a named standard's
    /// (decision 0319), never a free text.
    ///
    /// ```compile_fail,E0308
    /// let _ = atomos_dbus::message::Message::signal("/a", "de.ts13.atomos.Power", "Changed");
    /// ```
    ///
    /// # Errors
    ///
    /// As [`Message::method_call`].
    pub fn signal(path: &str, interface: ReverseDomainName, member: &str) -> Result<Self, Error> {
        Self::method_call(path, member)
            .and_then(|message| message.with_interface(interface))
            .map(|mut message| {
                message.kind = Kind::Signal;
                message
            })
    }

    /// The answer to `call`, with no body yet, to its sender.
    ///
    /// # Errors
    ///
    /// [`Error::NotACall`] where `call` is no method call that was sent.
    pub fn method_return(call: &Self) -> Result<Self, Error> {
        let (Kind::MethodCall, Some(serial)) = (call.kind, call.serial) else {
            return Err(Error::NotACall);
        };
        let mut message = Self::empty(Kind::MethodReturn);
        message.reply_serial = Some(serial);
        message.destination.clone_from(&call.sender);
        Ok(message)
    }

    /// The refusal of the call `serial` of `destination` as the error
    /// `name`, saying `text`: what a bus answers a call by that it holds
    /// only the serial of -- one whose callee left without replying. `name`
    /// is made within atomos's namespace or a named standard's (decision
    /// 0319), never a free text.
    ///
    /// ```compile_fail,E0308
    /// let _ = atomos_dbus::message::Message::error_to(
    ///     ":1.4",
    ///     std::num::NonZeroU32::MIN,
    ///     "org.freedesktop.DBus.Error.NoReply",
    ///     "gone",
    /// );
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where `destination` breaks its grammar.
    pub fn error_to(
        destination: &str,
        serial: NonZeroU32,
        name: ReverseDomainName,
        text: &str,
    ) -> Result<Self, Error> {
        let mut message = Self::empty(Kind::Error);
        message.reply_serial = Some(serial);
        message.destination = Some(BusName::read(destination).map_err(Error::Name)?);
        message.error_name = Some(ErrorName::coined(name));
        message.with_body(vec![Value::from(text)])
    }

    /// The refusal of `call` as the error `name`, saying `text`, to its
    /// sender: `name` made within atomos's namespace or a named standard's
    /// (decision 0319), never a free text.
    ///
    /// ```compile_fail,E0308
    /// use atomos_dbus::message::Message;
    ///
    /// fn refused(call: &Message) -> Result<Message, atomos_dbus::message::Error> {
    ///     Message::error(call, "de.ts13.atomos.Power.Error.Failed", "no")
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::NotACall`] as [`Message::method_return`].
    pub fn error(call: &Self, name: ReverseDomainName, text: &str) -> Result<Self, Error> {
        let mut message = Self::method_return(call)?;
        message.kind = Kind::Error;
        message.error_name = Some(ErrorName::coined(name));
        message.with_body(vec![Value::from(text)])
    }

    /// The refusal of `call` as the error `name`, saying `text`, to its
    /// sender: a name the program relays, read off the wire as another
    /// program wrote it -- a reply's ([`Message::error_name`]) or one
    /// [`ErrorName::read`] checked where its owner reads it --, never one it
    /// coins, which [`Message::error`] takes (decision 0319). The types say
    /// which is which: a coined name is no relayed one.
    ///
    /// ```compile_fail
    /// use atomos_dbus::message::Message;
    ///
    /// fn relayed(
    ///     call: &Message,
    ///     name: atomos_namespace::ReverseDomainName,
    /// ) -> Result<Message, atomos_dbus::message::Error> {
    ///     Message::relaying_error(call, name, "relayed")
    /// }
    /// ```
    ///
    /// Nor does a coined name made an [`ErrorName`] outside this crate,
    /// which keeps that step its own:
    ///
    /// ```compile_fail
    /// use atomos_dbus::message::Message;
    /// use atomos_dbus::names::ErrorName;
    ///
    /// fn relayed(
    ///     call: &Message,
    ///     name: atomos_namespace::ReverseDomainName,
    /// ) -> Result<Message, atomos_dbus::message::Error> {
    ///     Message::relaying_error(call, &ErrorName::from(name), "relayed")
    /// }
    /// ```
    ///
    /// Each text compiles in this crate's tests -- the first with the name
    /// a relayed one, the second by this crate's own step -- which hold the
    /// texts equal but for that, so each example above fails for the coined
    /// name and nothing else.
    ///
    /// # Errors
    ///
    /// [`Error::NotACall`] as [`Message::method_return`].
    pub fn relaying_error(call: &Self, name: &ErrorName, text: &str) -> Result<Self, Error> {
        let mut message = Self::method_return(call)?;
        message.kind = Kind::Error;
        message.error_name = Some(name.clone());
        message.with_body(vec![Value::from(text)])
    }

    /// The refusal of the call `serial` of `destination` as the error
    /// `name`, saying `text`, where `name` is relayed: [`Message::error_to`]
    /// for a name read off the wire, as [`Message::relaying_error`] is
    /// [`Message::error`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where `destination` breaks its grammar.
    pub fn relaying_error_to(
        destination: &str,
        serial: NonZeroU32,
        name: &ErrorName,
        text: &str,
    ) -> Result<Self, Error> {
        let mut message = Self::empty(Kind::Error);
        message.reply_serial = Some(serial);
        message.destination = Some(BusName::read(destination).map_err(Error::Name)?);
        message.error_name = Some(name.clone());
        message.with_body(vec![Value::from(text)])
    }

    /// The refusal of `call` as another call was refused, `refused`: the
    /// error's name and text the callee answered, which
    /// [`crate::connection::Error::Refused`] keeps as they came off the
    /// wire, relayed as they came ([`Message::relaying_error`]) -- logind's
    /// `AccessDenied` passed on by the session manager, for one. None where
    /// `refused` is no refusal, or its name does not read, which no name a
    /// message carried fails.
    ///
    /// # Errors
    ///
    /// [`Error::NotACall`] as [`Message::method_return`].
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "an error's name read off the wire, as the refusal kept it (decision 0319)"
    )]
    pub fn relaying_refusal(
        call: &Self,
        refused: &crate::connection::Error,
    ) -> Option<Result<Self, Error>> {
        let crate::connection::Error::Refused { name, text } = refused else {
            return None;
        };
        let name = ErrorName::read(name).ok()?;
        Some(Self::relaying_error(call, &name, text))
    }

    /// The message, of the interface `interface`: a name made within
    /// atomos's namespace or a named standard's (decision 0319), never a
    /// free text.
    ///
    /// ```
    /// use atomos_dbus::message::Message;
    ///
    /// let call = Message::method_call("/de/ts13/atomos/Power", "Get")
    ///     .and_then(|call| call.with_interface(atomos_namespace::name!("Power")));
    /// assert!(call.is_ok_and(|call| call.interface().is_some_and(|name| name == "de.ts13.atomos.Power")));
    /// ```
    ///
    /// ```compile_fail,E0308
    /// let _ = atomos_dbus::message::Message::method_call("/a", "Get")
    ///     .and_then(|call| call.with_interface("de.ts13.atomos.Power"));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Local`] for the interface kept for a connection's own use.
    pub fn with_interface(mut self, interface: ReverseDomainName) -> Result<Self, Error> {
        if interface == LOCAL {
            return Err(Error::Local);
        }
        self.interface = Some(InterfaceName::from(interface));
        Ok(self)
    }

    /// The message, to the connection that holds `destination`.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it breaks its grammar.
    pub fn with_destination(mut self, destination: &str) -> Result<Self, Error> {
        self.destination = Some(BusName::read(destination).map_err(Error::Name)?);
        Ok(self)
    }

    /// The message, from `sender`: what a bus says of who sent it.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it breaks its grammar.
    pub fn with_sender(mut self, sender: &str) -> Result<Self, Error> {
        self.sender = Some(BusName::read(sender).map_err(Error::Name)?);
        Ok(self)
    }

    /// The message, its body `body`, its signature theirs.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] where the values' types are no signature: a
    /// dictionary entry outside an array, a struct with no field, more
    /// than 255 bytes or too deep.
    pub fn with_body(mut self, body: Vec<Value>) -> Result<Self, Error> {
        let types: Vec<Type> = body.iter().map(Value::type_of).collect();
        self.signature = Signature::of(&types).map_err(Error::Signature)?;
        self.body = Body::Values(body);
        Ok(self)
    }

    /// The message, carrying `fds`: the descriptors its `h` values index.
    #[must_use]
    pub fn with_fds(mut self, fds: Vec<OwnedFd>) -> Self {
        // A message carries at most what a send can: far below 2^32.
        self.unix_fds = u32::try_from(fds.len()).unwrap_or(u32::MAX);
        self.fds = fds;
        self
    }

    /// The message, declaring `count` descriptors it does not carry: its
    /// sender lends them at the send that borrows them
    /// ([`crate::peer_to_peer::PeerConnection::send_lending`]), or writes
    /// them beside its bytes itself, as a broker that shares one descriptor
    /// among the writes it goes to, never copying it.
    #[must_use]
    pub fn lending(mut self, count: usize) -> Self {
        // A message lends at most what a send can: far below 2^32.
        self.unix_fds = u32::try_from(count).unwrap_or(u32::MAX);
        self.fds = Vec::new();
        self
    }

    /// The message, with `flags`.
    #[must_use]
    pub const fn with_flags(mut self, flags: Flags) -> Self {
        self.flags = flags;
        self
    }

    /// The message, written in `endianness`.
    #[must_use]
    pub const fn with_endianness(mut self, endianness: Endianness) -> Self {
        self.endianness = endianness;
        self
    }

    /// Its byte order.
    #[must_use]
    pub const fn endianness(&self) -> Endianness {
        self.endianness
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Its flags.
    #[must_use]
    pub const fn flags(&self) -> Flags {
        self.flags
    }

    /// The serial it was read with; none for one made here, which the
    /// connection that sends it gives one.
    #[must_use]
    pub const fn serial(&self) -> Option<NonZeroU32> {
        self.serial
    }

    /// The object it is a call to, or a signal from.
    #[must_use]
    pub const fn path(&self) -> Option<&ObjectPath> {
        self.path.as_ref()
    }

    /// Its interface.
    #[must_use]
    pub const fn interface(&self) -> Option<&InterfaceName> {
        self.interface.as_ref()
    }

    /// Its method or signal.
    #[must_use]
    pub const fn member(&self) -> Option<&MemberName> {
        self.member.as_ref()
    }

    /// An error's name.
    #[must_use]
    pub const fn error_name(&self) -> Option<&ErrorName> {
        self.error_name.as_ref()
    }

    /// The serial of the call it answers.
    #[must_use]
    pub const fn reply_serial(&self) -> Option<NonZeroU32> {
        self.reply_serial
    }

    /// The connection it is to.
    #[must_use]
    pub const fn destination(&self) -> Option<&BusName> {
        self.destination.as_ref()
    }

    /// The connection it is from, as the bus says it.
    #[must_use]
    pub const fn sender(&self) -> Option<&BusName> {
        self.sender.as_ref()
    }

    /// Its body's signature.
    #[must_use]
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Its body's values: of a message read, decoded and held to its
    /// signature the first time they are asked for.
    ///
    /// # Errors
    ///
    /// [`Error::Body`] where the body read breaks the wire's rules.
    pub fn body(&self) -> Result<&[Value], Error> {
        match &self.body {
            Body::Values(values) => Ok(values),
            Body::Read {
                bytes,
                endianness,
                unix_fds,
                decoded,
                ..
            } => decoded
                .get_or_init(|| {
                    marshalling::decode(bytes, self.signature.types(), *endianness, *unix_fds)
                })
                .as_deref()
                .map_err(|error| Error::Body(error.clone())),
        }
    }

    /// Its body, where it is a method's answer of `signature`: what a
    /// client reads of the answer to its call, whatever carried it. A
    /// refusal is said by its name and text, as the callee wrote them.
    ///
    /// # Errors
    ///
    /// [`Unreturned`] for a refusal, a message that is no answer, and a
    /// body that is not of `signature` or does not read.
    pub fn returned(&self, signature: &str) -> Result<&[Value], Unreturned> {
        match self.kind {
            Kind::MethodReturn => {}
            Kind::Error => {
                return Err(Unreturned::Refused {
                    name: self
                        .error_name()
                        .map_or_else(String::new, ToString::to_string),
                    text: self.error_text().unwrap_or_default().to_owned(),
                });
            }
            Kind::MethodCall | Kind::Signal => return Err(Unreturned::NoAnswer),
        }
        let body = || Unreturned::Body {
            expected: signature.to_owned(),
        };
        if self.signature.as_ref() != signature {
            return Err(body());
        }
        self.body().map_err(|_| body())
    }

    /// Its body held to its signature and its descriptors in full, as
    /// [`Message::body`] holds it, without a value made: of a message read,
    /// once, and the first arguments' places kept. What a bus checks before
    /// it forwards a body as the bytes it came in.
    ///
    /// # Errors
    ///
    /// [`Error::Body`] where the body read breaks the wire's rules.
    pub fn check_body(&self) -> Result<(), Error> {
        self.located().map(drop)
    }

    /// Where the first arguments of a body read are, checked once.
    fn located(&self) -> Result<&[Located], Error> {
        match &self.body {
            Body::Values(_) => Ok(&[]),
            Body::Read {
                bytes,
                endianness,
                unix_fds,
                checked,
                ..
            } => checked
                .get_or_init(|| marshalling::check(bytes, &self.signature, *endianness, *unix_fds))
                .as_deref()
                .map_err(|error| Error::Body(error.clone())),
        }
    }

    /// Its argument `index`, of the first [`marshalling::INDEXED`], as a
    /// match rule reads it; `None` past its last, past those indexed, or
    /// where its body breaks the wire's rules. A body read is checked in
    /// place for it and not decoded: a bus holding a stranger's signal to
    /// a rule reads its texts where they are.
    #[must_use]
    pub fn argument(&self, index: usize) -> Option<Argument<'_>> {
        if index >= marshalling::INDEXED {
            return None;
        }
        match &self.body {
            Body::Values(values) => values.get(index).map(|value| match value {
                Value::String(text) => Argument::Text(text),
                Value::ObjectPath(path) => Argument::Path(path),
                _ => Argument::Other,
            }),
            Body::Read { bytes, .. } => {
                let located = self.located().ok()?.get(index)?;
                let text = || std::str::from_utf8(&bytes[located.start..located.end]).ok();
                Some(match located.code {
                    b's' => Argument::Text(text()?),
                    b'o' => Argument::Path(text()?),
                    _ => Argument::Other,
                })
            }
        }
    }

    /// What an error says: the text its body begins with, where it has one.
    #[must_use]
    pub fn error_text(&self) -> Option<&str> {
        self.body().ok()?.first().and_then(Value::string)
    }

    /// How many descriptors it carries, as its header declares.
    #[must_use]
    pub const fn unix_fds(&self) -> u32 {
        self.unix_fds
    }

    /// The descriptors it carries, borrowed.
    #[must_use]
    pub fn fds(&self) -> &[OwnedFd] {
        &self.fds
    }

    /// The descriptors it carries, taken: the one at an `h` value's index
    /// is the value's. The message declares none after, so that it is not
    /// sent again declaring descriptors it no longer carries.
    pub fn take_fds(&mut self) -> Vec<OwnedFd> {
        self.unix_fds = 0;
        std::mem::take(&mut self.fds)
    }

    /// The descriptors that came with a message read: as many as its header
    /// declares.
    ///
    /// # Errors
    ///
    /// [`Error::Descriptors`] for another number, the descriptors dropped.
    pub fn attach(&mut self, fds: Vec<OwnedFd>) -> Result<(), Error> {
        if fds.len() != usize::try_from(self.unix_fds).unwrap_or(usize::MAX) {
            return Err(Error::Descriptors {
                declared: self.unix_fds,
                attached: fds.len(),
            });
        }
        self.fds = fds;
        Ok(())
    }

    /// How long the message that begins with `start` is, header and body,
    /// once its first [`FIXED`] bytes are there: `None` before.
    ///
    /// # Errors
    ///
    /// [`Error::Endianness`] for a first byte that names no order, and
    /// [`Error::TooLong`] for a message longer than 128 MiB.
    pub fn length(start: &[u8]) -> Result<Option<usize>, Error> {
        let Some(fixed) = start.get(..FIXED) else {
            return Ok(None);
        };
        let endianness = Endianness::of(fixed[0]).ok_or(Error::Endianness { byte: fixed[0] })?;
        let number = |at: usize| {
            let mut bytes = [0_u8; 4];
            bytes.copy_from_slice(&fixed[at..at + 4]);
            let number = match endianness {
                Endianness::Little => u32::from_le_bytes(bytes),
                Endianness::Big => u32::from_be_bytes(bytes),
            };
            usize::try_from(number).unwrap_or(usize::MAX)
        };
        let (body, fields) = (number(4), number(12));
        if fields > LONGEST_ARRAY {
            return Err(Error::Header(marshalling::Error::ArrayTooLong {
                length: fields,
            }));
        }
        let length = (FIXED + fields).next_multiple_of(8).saturating_add(body);
        if length > LONGEST_MESSAGE {
            return Err(Error::TooLong { length });
        }
        Ok(Some(length))
    }

    /// The message `bytes` are, every byte of it, held to the protocol
    /// whole (the module's list). Its descriptors are [`Message::attach`]ed
    /// after.
    ///
    /// # Errors
    ///
    /// [`Error`] for the first rule it breaks.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        match Self::read_any(bytes)? {
            Read::Message(message) => Ok(*message),
            Read::Unknown { code, .. } => Err(Error::UnknownKind { code }),
        }
    }

    /// What `bytes` are, as a client reads its stream: a message, held to
    /// the protocol as [`Message::read`] holds it, or one of a kind no
    /// version of the specification names, which the specification has a
    /// reader pass over ("Message Format": a message of an unknown type
    /// "must be ignored") -- its header held to the protocol all the same,
    /// so that the stream is read past it whole and its descriptors are
    /// closed. The kind 0 is no kind: it is refused, as every reader
    /// refuses it.
    ///
    /// # Errors
    ///
    /// As [`Message::read`], [`Error::UnknownKind`] for the kind 0 alone.
    pub fn read_any(bytes: &[u8]) -> Result<Read, Error> {
        let declared = Self::length(bytes)?.ok_or(Error::Truncated)?;
        if declared != bytes.len() {
            return Err(if declared > bytes.len() {
                Error::Truncated
            } else {
                Error::Length {
                    declared,
                    actual: bytes.len(),
                }
            });
        }
        // The order was checked by the length.
        let endianness = Endianness::of(bytes[0]).unwrap_or(Endianness::NATIVE);
        let code = bytes[1];
        if code == 0 {
            return Err(Error::UnknownKind { code });
        }
        let kind = Kind::of(code);
        if bytes[3] != VERSION {
            return Err(Error::Version { version: bytes[3] });
        }
        // A kind no version names is read as a method call's header, every
        // field to its grammar, and not checked for the fields a kind
        // needs: none is named for it.
        let mut message = Self::empty(kind.unwrap_or(Kind::MethodCall));
        message.endianness = endianness;
        message.flags = Flags::from_bits_truncate(bytes[2]);
        // Past the four bytes read above and the body's length, which the
        // length read too.
        let mut reader = Reader::new(bytes, endianness, 0);
        reader.skip(8);
        let serial = reader.uint32().map_err(Error::Header)?;
        message.serial = Some(NonZeroU32::new(serial).ok_or(Error::NoSerial)?);
        // a(yv): each field a structure of its code and a variant, read
        // as the array, the structure and the variant it is.
        let fields = reader
            .array_of(8, |reader| {
                reader.align(8)?;
                Ok((reader.byte()?, reader.variant(2)?))
            })
            .map_err(Error::Header)?;
        reader.align(8).map_err(Error::Header)?;
        let mut seen = [false; 10];
        for (field, value) in &fields {
            message.field(*field, value, &mut seen)?;
        }
        if kind.is_none() {
            return Ok(Read::Unknown {
                code,
                unix_fds: message.unix_fds,
            });
        }
        message.check()?;
        message.body = Body::Read {
            bytes: bytes[reader.at()..].to_vec(),
            endianness,
            unix_fds: message.unix_fds,
            decoded: OnceCell::new(),
            checked: OnceCell::new(),
        };
        Ok(Read::Message(Box::new(message)))
    }

    /// The header field of `code` and `value` taken into the message.
    #[expect(
        clippy::disallowed_methods,
        reason = "an error's name read off the wire, as the message's header carries it (decision 0319)"
    )]
    fn field(&mut self, code: u8, value: &Value, seen: &mut [bool; 10]) -> Result<(), Error> {
        let Some(once) = seen.get_mut(usize::from(code)) else {
            // A code the spec does not name: passed over.
            return Ok(());
        };
        if code == 0 {
            return Err(Error::Field {
                field: "0".to_owned(),
                why: "of the code no field has",
            });
        }
        if std::mem::replace(once, true) {
            return Err(Error::Field {
                field: field::name(code).to_owned(),
                why: "there twice",
            });
        }
        let wrong = || Error::Field {
            field: field::name(code).to_owned(),
            why: "of another type than its own",
        };
        let text = || value.string().ok_or_else(wrong);
        let serial = || {
            value
                .uint32()
                .ok_or_else(wrong)
                .and_then(|number| NonZeroU32::new(number).ok_or(Error::NoSerial))
        };
        match code {
            field::PATH => {
                let path = value.object_path().ok_or_else(wrong)?;
                if path == LOCAL_PATH {
                    return Err(Error::Local);
                }
                self.path = Some(path.clone());
            }
            field::INTERFACE => {
                let interface = text()?;
                if LOCAL == interface {
                    return Err(Error::Local);
                }
                self.interface = Some(InterfaceName::read(interface).map_err(Error::Name)?);
            }
            field::MEMBER => self.member = Some(MemberName::read(text()?).map_err(Error::Name)?),
            field::ERROR_NAME => {
                self.error_name = Some(ErrorName::read(text()?).map_err(Error::Name)?);
            }
            field::REPLY_SERIAL => self.reply_serial = Some(serial()?),
            field::DESTINATION => {
                self.destination = Some(BusName::read(text()?).map_err(Error::Name)?);
            }
            field::SENDER => self.sender = Some(BusName::read(text()?).map_err(Error::Name)?),
            field::SIGNATURE => {
                let Value::Signature(signature) = value else {
                    return Err(wrong());
                };
                self.signature = signature.clone();
            }
            _ => self.unix_fds = value.uint32().ok_or_else(wrong)?,
        }
        Ok(())
    }

    /// The fields the message's kind needs, there.
    fn check(&self) -> Result<(), Error> {
        let missing = |field| Error::Missing {
            kind: self.kind,
            field,
        };
        match self.kind {
            Kind::MethodCall | Kind::Signal => {
                self.path.as_ref().ok_or_else(|| missing("PATH"))?;
                self.member.as_ref().ok_or_else(|| missing("MEMBER"))?;
                if self.kind == Kind::Signal {
                    self.interface
                        .as_ref()
                        .ok_or_else(|| missing("INTERFACE"))?;
                }
            }
            Kind::Error => {
                self.error_name
                    .as_ref()
                    .ok_or_else(|| missing("ERROR_NAME"))?;
                self.reply_serial.ok_or_else(|| missing("REPLY_SERIAL"))?;
            }
            Kind::MethodReturn => {
                self.reply_serial.ok_or_else(|| missing("REPLY_SERIAL"))?;
            }
        }
        Ok(())
    }

    /// The message written, with the serial `serial`, in its byte order.
    ///
    /// # Errors
    ///
    /// [`Error::Body`] where its body breaks the wire's rules -- a text
    /// with a NUL, a descriptor index past those it carries, too deep --
    /// and [`Error::TooLong`] for more than 128 MiB.
    pub fn encode(&self, serial: NonZeroU32) -> Result<Vec<u8>, Error> {
        let body = match &self.body {
            // A body read in the order it is written in, declaring the
            // descriptors it declared, is its very bytes once checked: the
            // wire has one writing of each value.
            Body::Read {
                bytes,
                endianness,
                unix_fds,
                ..
            } if *endianness == self.endianness && *unix_fds == self.unix_fds => {
                self.check_body()?;
                bytes.clone()
            }
            _ => marshalling::encode(self.body()?, self.endianness, self.unix_fds)
                .map_err(Error::Body)?,
        };
        let mut fields = Vec::new();
        let mut field = |code: u8, value: Value| {
            fields.push(Value::Struct(vec![
                Value::Byte(code),
                Value::Variant(Box::new(value)),
            ]));
        };
        if let Some(path) = &self.path {
            field(field::PATH, Value::ObjectPath(path.clone()));
        }
        if let Some(interface) = &self.interface {
            field(field::INTERFACE, Value::from(interface.as_ref()));
        }
        if let Some(member) = &self.member {
            field(field::MEMBER, Value::from(member.as_ref()));
        }
        if let Some(name) = &self.error_name {
            field(field::ERROR_NAME, Value::from(name.as_ref()));
        }
        if let Some(reply_serial) = self.reply_serial {
            field(field::REPLY_SERIAL, Value::Uint32(reply_serial.get()));
        }
        if let Some(destination) = &self.destination {
            field(field::DESTINATION, Value::from(destination.as_ref()));
        }
        if let Some(sender) = &self.sender {
            field(field::SENDER, Value::from(sender.as_ref()));
        }
        if !self.signature.is_empty() {
            field(field::SIGNATURE, Value::Signature(self.signature.clone()));
        }
        if self.unix_fds > 0 {
            field(field::UNIX_FDS, Value::Uint32(self.unix_fds));
        }
        let mut writer = Writer::new(self.endianness, 0);
        for byte in [
            self.endianness.byte(),
            self.kind.code(),
            self.flags.bits(),
            VERSION,
        ] {
            writer.byte(byte);
        }
        // At most 128 MiB once checked below, so it fits.
        writer.uint32(u32::try_from(body.len()).unwrap_or(u32::MAX));
        writer.uint32(serial.get());
        writer
            .value(&Value::Array(Array::decoded(header_entry(), fields)), 0)
            .map_err(Error::Header)?;
        writer.pad(8);
        let length = writer.length() + body.len();
        if length > LONGEST_MESSAGE {
            return Err(Error::TooLong { length });
        }
        let mut bytes = writer.into_bytes();
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }
}

/// An object path for a message: its grammar, and not the one kept for a
/// connection's own use.
fn object_path(path: &str) -> Result<ObjectPath, Error> {
    if path == LOCAL_PATH {
        return Err(Error::Local);
    }
    ObjectPath::read(path).map_err(Error::Name)
}

/// A header field's type, `(yv)`.
fn header_entry() -> Type {
    Type::Struct(vec![Type::Byte, Type::Variant])
}

#[cfg(test)]
impl Message {
    /// Whether its body has been decoded yet: what a test of when it is
    /// decoded asks.
    pub(crate) fn decoded(&self) -> bool {
        match &self.body {
            Body::Values(_) => true,
            Body::Read { decoded, .. } => decoded.get().is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_namespace::ReverseDomainName;

    use super::{Argument, Error, FIXED, Flags, Kind, LOCAL, Message, Unreturned, header_entry};
    use crate::marshalling::{self, Endianness, Writer};
    use crate::names::{ErrorName, ObjectPath};
    use crate::signature::Signature;
    use crate::specified::{FAILED, NO_REPLY};
    use crate::value::{Array, Value};

    /// An interface of no service's, for the codec's own tests.
    const EXAMPLE: ReverseDomainName = atomos_namespace::name!("Test", "Peer");

    /// The serial the tests send with.
    const SERIAL: NonZeroU32 = NonZeroU32::MIN;

    /// A message's bytes as another writer might make them: the kind's
    /// `code`, `serial`, `fields` as they are and `body`, little-endian.
    fn raw(code: u8, serial: u32, fields: Vec<(u8, Value)>, body: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new(Endianness::Little, 0);
        for byte in [b'l', code, 0, 1] {
            writer.byte(byte);
        }
        writer.uint32(u32::try_from(body.len()).expect("small"));
        writer.uint32(serial);
        let entries = fields
            .into_iter()
            .map(|(code, value)| {
                Value::Struct(vec![Value::Byte(code), Value::Variant(Box::new(value))])
            })
            .collect();
        writer
            .value(&Value::Array(Array::decoded(header_entry(), entries)), 0)
            .expect("written");
        writer.pad(8);
        let mut bytes = writer.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    /// Whether `bytes` read as a message, and if not, why.
    fn read(bytes: &[u8]) -> Result<(), Error> {
        Message::read(bytes).map(drop)
    }

    /// The fields of a call of `Get` on `/a`.
    fn call_fields() -> Vec<(u8, Value)> {
        vec![
            (1, ObjectPath::read("/a").expect("good").into()),
            (3, "Get".into()),
        ]
    }

    /// A call of every field and a body, read back from its bytes.
    fn round_trip(message: &Message) -> Message {
        Message::read(&message.encode(SERIAL).expect("written")).expect("read")
    }

    #[test]
    fn a_client_reads_an_answer_of_its_signature_and_a_refusal_as_said() {
        // Requirement: R18.2, every interface crate's client reads an
        // answer once. Technique: decision table. Oracle: the D-Bus
        // Specification's message kinds.
        let call = round_trip(
            &Message::method_call("/a", "Get")
                .and_then(|call| call.with_sender(":1.4"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        );
        let answered = Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![7_u32.into()]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(answered.returned("u"), Ok(&[Value::Uint32(7)][..]));
        assert_eq!(
            answered.returned("s"),
            Err(Unreturned::Body {
                expected: "s".to_owned()
            })
        );
        let refused = Message::error(&call, FAILED, "no")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            refused.returned("u"),
            Err(Unreturned::Refused {
                name: FAILED.word().to_owned(),
                text: "no".to_owned()
            })
        );
        assert_eq!(call.returned(""), Err(Unreturned::NoAnswer));
    }

    #[test]
    fn a_call_with_every_field_reads_back_in_both_orders() {
        for order in [Endianness::Little, Endianness::Big] {
            let call = Message::method_call(crate::specified::BUS_PATH, "GetNameOwner")
                .and_then(|call| call.with_interface(crate::specified::BUS))
                .and_then(|call| call.with_destination("org.freedesktop.DBus"))
                .and_then(|call| call.with_sender(":1.7"))
                .and_then(|call| call.with_body(vec!["org.a.b".into(), Value::UnixFd(0)]))
                .expect("a call")
                .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()])
                .with_flags(Flags::NO_AUTO_START | Flags::ALLOW_INTERACTIVE_AUTHORIZATION)
                .with_endianness(order);
            assert_eq!(call.fds().len(), 1);
            let read = round_trip(&call);
            assert_eq!(read.endianness(), order);
            assert_eq!(read.kind(), Kind::MethodCall);
            assert_eq!(read.flags(), call.flags());
            assert_eq!(read.serial(), Some(SERIAL));
            assert_eq!(call.serial(), None);
            assert_eq!(
                read.path().map(ToString::to_string).as_deref(),
                Some(crate::specified::BUS_PATH)
            );
            assert_eq!(
                read.interface().map(std::convert::AsRef::as_ref),
                Some("org.freedesktop.DBus")
            );
            assert_eq!(
                read.member().map(std::convert::AsRef::as_ref),
                Some("GetNameOwner")
            );
            assert_eq!(
                read.destination().map(std::convert::AsRef::as_ref),
                Some("org.freedesktop.DBus")
            );
            assert_eq!(read.sender().map(std::convert::AsRef::as_ref), Some(":1.7"));
            assert_eq!(read.signature().to_string(), "sh");
            assert_eq!(read.body(), call.body());
            assert_eq!(read.unix_fds(), 1);
            // The descriptor itself travels beside the bytes: a message read
            // has none until they are attached.
            assert!(read.fds().is_empty());
            assert_eq!(read.error_name(), None);
            assert_eq!(read.reply_serial(), None);
        }
    }

    #[test]
    fn a_reply_and_an_error_answer_their_call_to_its_sender() {
        let call = round_trip(
            &Message::method_call("/a", "Get")
                .and_then(|call| call.with_sender(":1.2"))
                .expect("a call"),
        );
        let reply = Message::method_return(&call)
            .and_then(|reply| reply.with_body(vec![Value::Boolean(true)]))
            .expect("a reply");
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(reply.reply_serial(), Some(SERIAL));
        assert_eq!(
            reply.destination().map(std::convert::AsRef::as_ref),
            Some(":1.2")
        );
        assert_eq!(round_trip(&reply).body(), Ok(&[Value::Boolean(true)][..]));
        let error = Message::error(&call, FAILED, "no").expect("an error");
        let read = round_trip(&error);
        assert_eq!(read.kind(), Kind::Error);
        assert_eq!(
            read.error_name().map(std::convert::AsRef::as_ref),
            Some("org.freedesktop.DBus.Error.Failed")
        );
        assert_eq!(read.error_text(), Some("no"));
        assert_eq!(read.reply_serial(), Some(SERIAL));
        // A call never sent, and what is no call, are answered by nothing.
        let unsent = Message::method_call("/a", "Get").expect("a call");
        assert!(matches!(
            Message::method_return(&unsent),
            Err(Error::NotACall)
        ));
        assert!(matches!(
            Message::method_return(&read),
            Err(Error::NotACall)
        ));
        assert!(matches!(
            Message::error(&read, FAILED, "no"),
            Err(Error::NotACall)
        ));
    }

    #[test]
    fn the_arguments_a_rule_reads_are_found_in_a_body_made_or_read() {
        let made = Message::method_call("/a", "Get")
            .and_then(|call| {
                call.with_body(vec![
                    "text".into(),
                    ObjectPath::read("/x").expect("good").into(),
                    Value::Uint32(7),
                ])
            })
            .expect("a call");
        let read = round_trip(&made);
        for message in [&made, &read] {
            assert_eq!(message.argument(0), Some(Argument::Text("text")));
            assert_eq!(message.argument(1), Some(Argument::Path("/x")));
            assert_eq!(message.argument(2), Some(Argument::Other));
            assert_eq!(message.argument(3), None);
            assert_eq!(message.argument(64), None);
            assert_eq!(message.check_body(), Ok(()));
        }
        assert!(!read.decoded());
        // A body that breaks its rules has no argument.
        let leftover = Message::read(&raw(1, 1, call_fields(), &[0, 0, 0, 0])).expect("read");
        assert_eq!(leftover.argument(0), None);
        assert!(matches!(leftover.check_body(), Err(Error::Body(_))));
    }

    /// Any value a body may hold of a few levels, texts and paths among
    /// them behind every container: what the property below reads in
    /// place.
    fn any_argument() -> proptest::strategy::BoxedStrategy<Value> {
        use proptest::prelude::{Just, Strategy, any, prop_oneof};
        let leaf = prop_oneof![
            any::<u8>().prop_map(Value::Byte),
            any::<bool>().prop_map(Value::Boolean),
            any::<u32>().prop_map(Value::Uint32),
            any::<i64>().prop_map(Value::Int64),
            "[a-z./]{0,6}".prop_map(Value::String),
            prop_oneof![Just("/"), Just("/a"), Just("/a/b")]
                .prop_map(|path| Value::ObjectPath(ObjectPath::read(path).expect("a path"))),
        ];
        leaf.prop_recursive(3, 16, 3, |inner| {
            prop_oneof![
                inner
                    .clone()
                    .prop_map(|value| Value::Variant(Box::new(value))),
                proptest::collection::vec(inner, 1..3).prop_map(Value::Struct),
                proptest::collection::vec("[a-z]{0,3}", 0..3).prop_map(|texts| {
                    Value::Array(
                        Array::new(
                            crate::signature::Type::String,
                            texts.into_iter().map(Value::String).collect(),
                        )
                        .expect("one type"),
                    )
                }),
            ]
        })
        .boxed()
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_argument_read_in_place_is_the_value_decoded(
            values in proptest::collection::vec(any_argument(), 0..70),
        ) {
            for order in [Endianness::Little, Endianness::Big] {
                let made = Message::signal("/a", EXAMPLE, "M")
                    .and_then(|signal| signal.with_body(values.clone()))
                    .expect("a signal")
                    .with_endianness(order);
                let read = Message::read(&made.encode(NonZeroU32::MIN).expect("written"))
                    .expect("read");
                for index in 0..=values.len() {
                    let expected = (index < marshalling::INDEXED)
                        .then(|| values.get(index))
                        .flatten()
                        .map(|value| match value {
                            Value::String(text) => Argument::Text(text),
                            Value::ObjectPath(path) => Argument::Path(path),
                            _ => Argument::Other,
                        });
                    proptest::prop_assert_eq!(read.argument(index), expected, "{}", index);
                    proptest::prop_assert_eq!(made.argument(index), expected, "{}", index);
                }
                proptest::prop_assert!(!read.decoded());
                proptest::prop_assert_eq!(read.body().map(<[Value]>::to_vec), Ok(values.clone()));
            }
        }
    }

    #[test]
    fn a_body_read_is_written_as_its_bytes_or_anew_in_another_order() {
        let made = Message::method_call("/a", "Get")
            .and_then(|call| call.with_body(vec!["text".into(), Value::UnixFd(0)]))
            .expect("a call")
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]);
        let mut read = round_trip(&made);
        read.attach(vec![std::fs::File::open("/dev/null").expect("null").into()])
            .expect("one");
        // As it came: the very bytes.
        assert_eq!(read.encode(SERIAL), made.encode(SERIAL));
        // In the other order: written anew.
        let other = match read.endianness() {
            Endianness::Little => Endianness::Big,
            Endianness::Big => Endianness::Little,
        };
        let mut turned = round_trip(&made);
        turned
            .attach(vec![std::fs::File::open("/dev/null").expect("null").into()])
            .expect("one");
        let turned = turned.with_endianness(other);
        let written = turned.encode(SERIAL).expect("written");
        assert_eq!(written[0], other.byte());
        assert_eq!(Message::read(&written).expect("read").body(), made.body());
        // Its descriptors taken, its `h` indexes none: refused, not written
        // as bytes that declare none.
        let _ = read.take_fds();
        assert!(matches!(
            read.encode(SERIAL),
            Err(Error::Body(marshalling::Error::UnixFd {
                index: 0,
                count: 0
            }))
        ));
    }

    #[test]
    fn an_error_to_a_serial_alone_reads_as_the_error_to_its_call() {
        let serial = NonZeroU32::new(9).expect("not nought");
        let error = Message::error_to(":1.4", serial, NO_REPLY, "gone").expect("an error");
        let read = round_trip(&error);
        assert_eq!(read.kind(), Kind::Error);
        assert_eq!(read.reply_serial(), Some(serial));
        assert_eq!(
            read.destination().map(std::convert::AsRef::as_ref),
            Some(":1.4")
        );
        assert_eq!(read.error_text(), Some("gone"));
        assert_eq!(read.error_name(), Some(&ErrorName::coined(NO_REPLY)));
        assert!(matches!(
            Message::error_to("a", serial, NO_REPLY, "no"),
            Err(Error::Name(_))
        ));
    }

    /// Verifies: REQ-NAMESPACE-11. Technique: partition -- a name relayed
    /// to a call and one relayed to a serial alone. Oracle: specification,
    /// the D-Bus Specification's error message: its `ERROR_NAME` the name
    /// that came, as it came.
    #[test]
    fn a_relayed_error_reads_back_under_the_name_that_came() {
        let serial = NonZeroU32::new(9).expect("not nought");
        let came = round_trip(&Message::error_to(":1.4", serial, FAILED, "no").expect("an error"));
        let name = came.error_name().expect("a name came");
        let call = round_trip(
            &Message::method_call("/a", "Ask")
                .and_then(|call| call.with_sender(":1.7"))
                .expect("a call"),
        );
        let relayed = round_trip(&relaying::relayed(&call, name).expect("relayed"));
        assert_eq!(relayed.kind(), Kind::Error);
        assert_eq!(relayed.error_name(), Some(name));
        assert_eq!(relayed.error_text(), Some("relayed"));
        let to = round_trip(
            &Message::relaying_error_to(":1.7", serial, name, "relayed").expect("relayed"),
        );
        assert_eq!(to.reply_serial(), Some(serial));
        assert_eq!(to.error_name(), Some(name));
        assert!(matches!(
            Message::relaying_error_to("a", serial, name, "no"),
            Err(Error::Name(_))
        ));
        let signal = Message::signal("/a", EXAMPLE, "Changed").expect("a signal");
        assert!(matches!(
            Message::relaying_error(&signal, name, "no"),
            Err(Error::NotACall)
        ));
    }

    /// Verifies: REQ-NAMESPACE-11. Technique: partition -- a refusal, a
    /// refusal whose name does not read, and another failure. Oracle:
    /// specification, the D-Bus Specification's error message: its
    /// `ERROR_NAME` the name that came, as it came.
    #[test]
    fn a_refusal_is_relayed_under_the_name_it_came_with() {
        let call = round_trip(
            &Message::method_call("/a", "Ask")
                .and_then(|call| call.with_sender(":1.7"))
                .expect("a call"),
        );
        let refused = crate::connection::Error::Refused {
            name: "org.freedesktop.DBus.Error.AccessDenied".to_owned(),
            text: "not you".to_owned(),
        };
        let relayed = round_trip(
            &Message::relaying_refusal(&call, &refused)
                .expect("a refusal")
                .expect("relayed"),
        );
        assert_eq!(relayed.kind(), Kind::Error);
        assert_eq!(
            relayed.error_name().map(ToString::to_string).as_deref(),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
        assert_eq!(relayed.error_text(), Some("not you"));
        let unread = crate::connection::Error::Refused {
            name: "no name".to_owned(),
            text: String::new(),
        };
        assert!(Message::relaying_refusal(&call, &unread).is_none());
        let unexpected = crate::connection::Error::Unexpected { method: "Ask" };
        assert!(Message::relaying_refusal(&call, &unexpected).is_none());
    }

    /// The compile-fail examples of [`Message::relaying_error`], each
    /// compiled as this crate may: with the name a relayed one, and with a
    /// coined name made an [`ErrorName`] by this crate's own step.
    mod relaying {
        mod read {
            // twin 1: begin
            use crate::message::Message;

            pub(super) fn relayed(
                call: &Message,
                name: &crate::names::ErrorName,
            ) -> Result<Message, crate::message::Error> {
                Message::relaying_error(call, name, "relayed")
            }
            // twin 1: end
        }

        /// The first twin, for the tests beside this module.
        pub(super) fn relayed(
            call: &crate::message::Message,
            name: &crate::names::ErrorName,
        ) -> Result<crate::message::Message, crate::message::Error> {
            read::relayed(call, name)
        }

        mod coined {
            // twin 2: begin
            use crate::message::Message;
            use crate::names::ErrorName;

            pub(super) fn relayed(
                call: &Message,
                name: atomos_namespace::ReverseDomainName,
            ) -> Result<Message, crate::message::Error> {
                Message::relaying_error(call, &ErrorName::coined(name), "relayed")
            }
            // twin 2: end
        }

        /// The `index`th example of [`Message::relaying_error`] and its twin,
        /// each as it is written, the example's paths those of this crate
        /// and `mapped` the one difference.
        fn texts(index: usize, mapped: (&str, &str)) -> (String, String) {
            let source = include_str!("message.rs");
            let lines: Vec<&str> = source.lines().collect();
            let example: Vec<&str> = lines
                .split(|line| line.trim() == "/// ```compile_fail")
                .nth(index)
                .expect("the example")
                .iter()
                .take_while(|line| line.trim() != "/// ```")
                .map(|line| {
                    let line = line.trim_start().trim_start_matches("///");
                    line.strip_prefix(' ').unwrap_or(line)
                })
                .collect();
            let begin = format!("// twin {index}: begin");
            let end = format!("// twin {index}: end");
            let twin: Vec<&str> = lines
                .iter()
                .skip_while(|line| line.trim() != begin)
                .skip(1)
                .take_while(|line| line.trim() != end)
                .map(|line| {
                    line.strip_prefix("            ")
                        .unwrap_or(line.trim_start())
                })
                .collect();
            (
                example
                    .join("\n")
                    .replace("fn relayed(", "pub(super) fn relayed(")
                    .replace(mapped.0, mapped.1)
                    .replace("atomos_dbus::", "crate::"),
                twin.join("\n"),
            )
        }

        /// Verifies: REQ-NAMESPACE-11. Technique: syntax -- each refused
        /// example against its twin. Oracle: the coordinator's ruling (b)
        /// on relayed error names, made airtight: the examples the compiler
        /// refuses are the texts that compile with a relayed name, and with
        /// this crate's own step from a coined one -- each difference the
        /// one -- so each fails for the coined name, never for a slip of its
        /// own; and the second compiles in this crate as it says.
        #[test]
        fn each_refused_relay_is_the_twin_that_compiles_as_this_crate_may() {
            let (example, twin) = texts(
                1,
                (
                    "atomos_namespace::ReverseDomainName",
                    "&atomos_dbus::names::ErrorName",
                ),
            );
            assert_eq!(example, twin);
            assert_eq!(twin.lines().count(), 8);
            let (example, twin) = texts(2, ("ErrorName::from(", "ErrorName::coined("));
            assert_eq!(example, twin);
            assert_eq!(twin.lines().count(), 9);
            let call = super::round_trip(
                &crate::message::Message::method_call("/a", "Ask")
                    .and_then(|call| call.with_sender(":1.7"))
                    .expect("a call"),
            );
            let made = coined::relayed(&call, crate::specified::FAILED).expect("relayed");
            assert!(
                made.error_name()
                    .is_some_and(|name| *name == crate::specified::FAILED)
            );
        }
    }

    #[test]
    fn a_signal_reads_back_and_the_local_names_are_no_message_s() {
        let signal = Message::signal("/a", EXAMPLE, "Changed").expect("a signal");
        let read = round_trip(&signal);
        assert_eq!(read.kind(), Kind::Signal);
        assert_eq!(read.error_text(), None);
        assert!(matches!(
            Message::method_call(crate::specified::LOCAL_PATH, "Disconnected"),
            Err(Error::Local)
        ));
        assert!(matches!(
            Message::signal("/a", LOCAL, "Disconnected"),
            Err(Error::Local)
        ));
        assert!(matches!(
            Message::method_call("a", "Get"),
            Err(Error::Name(_))
        ));
        assert!(matches!(
            Message::method_call("/a", "a.b"),
            Err(Error::Name(_))
        ));
        assert!(matches!(
            Message::method_call("/a", "Get").and_then(|call| call.with_destination("a")),
            Err(Error::Name(_))
        ));
        assert!(matches!(
            Message::method_call("/a", "Get").and_then(|call| call.with_sender("a")),
            Err(Error::Name(_))
        ));
        assert!(matches!(
            Message::method_call("/a", "Get")
                .and_then(|call| call.with_body(vec![Value::Struct(Vec::new())])),
            Err(Error::Signature(_))
        ));
    }

    #[test]
    fn descriptors_are_attached_as_many_as_declared_and_taken() {
        let declared = Message::method_call("/a", "Get")
            .and_then(|call| call.with_body(vec![Value::UnixFd(0)]))
            .expect("a call")
            .with_fds(vec![std::fs::File::open("/dev/null").expect("null").into()]);
        let mut read = round_trip(&declared);
        assert!(matches!(
            read.attach(Vec::new()),
            Err(Error::Descriptors {
                declared: 1,
                attached: 0
            })
        ));
        read.attach(vec![std::fs::File::open("/dev/null").expect("null").into()])
            .expect("one");
        assert_eq!(read.take_fds().len(), 1);
        assert!(read.fds().is_empty());
        assert_eq!(read.unix_fds(), 0);
        // Its `h` is read after the descriptor is taken, against the one
        // that came.
        assert_eq!(read.body().expect("its body"), [Value::UnixFd(0)]);
    }

    #[test]
    fn the_length_is_read_from_the_first_sixteen_bytes() {
        let bytes = Message::method_call("/a", "Get")
            .expect("a call")
            .encode(SERIAL)
            .expect("written");
        assert_eq!(Message::length(&bytes[..FIXED - 1]), Ok(None));
        assert_eq!(Message::length(&bytes[..FIXED]), Ok(Some(bytes.len())));
        let mut other = bytes.clone();
        other[0] = b'x';
        assert_eq!(
            Message::length(&other),
            Err(Error::Endianness { byte: b'x' })
        );
        let mut long_fields = bytes.clone();
        long_fields[12..16].copy_from_slice(&(1_u32 << 27).to_le_bytes());
        assert_eq!(
            Message::length(&long_fields),
            Err(Error::Header(marshalling::Error::ArrayTooLong {
                length: 1 << 27
            }))
        );
        let mut long_body = bytes;
        long_body[4..8].copy_from_slice(&(1_u32 << 27).to_le_bytes());
        assert!(matches!(
            Message::length(&long_body),
            Err(Error::TooLong { length }) if length > 1 << 27
        ));
    }

    /// Verifies: REQ-BUS-160. Technique: partition -- a kind named, one no
    /// version names, the kind 0. Oracle: specification -- the D-Bus
    /// Specification 0.43, "Message Format": a message of an unknown type
    /// must be ignored; 0 is an invalid type.
    #[test]
    fn a_kind_no_version_names_is_read_to_be_passed_over_and_the_kind_0_is_refused() {
        let mut fields = call_fields();
        fields.push((9, Value::Uint32(2)));
        let mut unknown = raw(5, 1, fields, &[]);
        assert!(matches!(
            Message::read_any(&unknown),
            Ok(super::Read::Unknown {
                code: 5,
                unix_fds: 2
            })
        ));
        // The broker's reader refuses it still.
        assert_eq!(read(&unknown), Err(Error::UnknownKind { code: 5 }));
        // Its header is held to the protocol all the same.
        let mut twice = call_fields();
        twice.push((3, "Get".into()));
        assert!(matches!(
            Message::read_any(&raw(5, 1, twice, &[])),
            Err(Error::Field { .. })
        ));
        unknown[1] = 0;
        assert!(matches!(
            Message::read_any(&unknown),
            Err(Error::UnknownKind { code: 0 })
        ));
        assert!(matches!(
            Message::read_any(&raw(1, 1, call_fields(), &[])),
            Ok(super::Read::Message(message)) if message.kind() == Kind::MethodCall
        ));
    }

    #[test]
    fn what_the_header_breaks_is_refused() {
        let good = raw(1, 1, call_fields(), &[]);
        assert!(Message::read(&good).is_ok());
        assert_eq!(read(&good[..20]), Err(Error::Truncated));
        assert_eq!(read(&good[..10]), Err(Error::Truncated));
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(
            read(&longer),
            Err(Error::Length {
                declared: good.len(),
                actual: good.len() + 1
            })
        );
        let mut kind = good.clone();
        kind[1] = 5;
        assert_eq!(read(&kind), Err(Error::UnknownKind { code: 5 }));
        kind[1] = 0;
        assert_eq!(read(&kind), Err(Error::UnknownKind { code: 0 }));
        let mut version = good.clone();
        version[3] = 2;
        assert_eq!(read(&version), Err(Error::Version { version: 2 }));
        assert_eq!(read(&raw(1, 0, call_fields(), &[])), Err(Error::NoSerial));
        // An unknown flag is passed over.
        let mut flags = good.clone();
        flags[2] = 0xff;
        assert_eq!(
            Message::read(&flags).map(|read| read.flags()),
            Ok(Flags::all())
        );
        // So is a field the spec does not name; its value is not kept.
        let mut fields = call_fields();
        fields.push((200, "anything".into()));
        assert!(Message::read(&raw(1, 1, fields, &[])).is_ok());
        let mut fields = call_fields();
        fields.push((0, "nothing".into()));
        assert_eq!(
            read(&raw(1, 1, fields, &[])),
            Err(Error::Field {
                field: "0".to_owned(),
                why: "of the code no field has"
            })
        );
        let mut twice = call_fields();
        twice.push((3, "Set".into()));
        assert_eq!(
            read(&raw(1, 1, twice, &[])),
            Err(Error::Field {
                field: "MEMBER".to_owned(),
                why: "there twice"
            })
        );
        // The padding after the fields, not zero.
        let mut padding = raw(1, 1, vec![(3, "Get".into())], &[]);
        let last = padding.len() - 1;
        padding[last] = 1;
        assert!(matches!(
            read(&padding),
            Err(Error::Header(marshalling::Error::Padding { .. }))
        ));
    }

    #[test]
    fn every_field_of_another_type_than_its_own_is_refused() {
        for (code, name) in [
            (1, "PATH"),
            (2, "INTERFACE"),
            (3, "MEMBER"),
            (4, "ERROR_NAME"),
            (5, "REPLY_SERIAL"),
            (6, "DESTINATION"),
            (7, "SENDER"),
            (8, "SIGNATURE"),
            (9, "UNIX_FDS"),
        ] {
            let fields = vec![(code, Value::Int16(1))];
            assert_eq!(
                read(&raw(1, 1, fields, &[])),
                Err(Error::Field {
                    field: name.to_owned(),
                    why: "of another type than its own"
                }),
                "{name}"
            );
        }
        assert_eq!(
            read(&raw(2, 1, vec![(5, Value::Uint32(0))], &[])),
            Err(Error::NoSerial)
        );
    }

    #[test]
    fn every_name_of_the_header_is_held_to_its_grammar() {
        for (code, text) in [(2, "a"), (3, "a.b"), (4, "a"), (6, "a"), (7, "a")] {
            let mut fields = call_fields();
            fields.retain(|(known, _)| *known != code);
            fields.push((code, text.into()));
            assert!(
                matches!(read(&raw(1, 1, fields, &[])), Err(Error::Name(_))),
                "{code}"
            );
        }
        let local_path = vec![
            (
                1,
                ObjectPath::read(crate::specified::LOCAL_PATH)
                    .expect("good")
                    .into(),
            ),
            (3, "Get".into()),
        ];
        assert_eq!(read(&raw(1, 1, local_path, &[])), Err(Error::Local));
        let mut local_interface = call_fields();
        local_interface.push((2, "org.freedesktop.DBus.Local".into()));
        assert_eq!(read(&raw(1, 1, local_interface, &[])), Err(Error::Local));
    }

    #[test]
    fn each_kind_needs_its_fields() {
        let path = || (1, Value::from(ObjectPath::read("/a").expect("good")));
        for (code, fields, kind, field) in [
            (1, vec![(3, "Get".into())], Kind::MethodCall, "PATH"),
            (1, vec![path()], Kind::MethodCall, "MEMBER"),
            (
                4,
                vec![path(), (3, "Changed".into())],
                Kind::Signal,
                "INTERFACE",
            ),
            (3, vec![(5, Value::Uint32(1))], Kind::Error, "ERROR_NAME"),
            (3, vec![(4, "a.b".into())], Kind::Error, "REPLY_SERIAL"),
            (2, Vec::new(), Kind::MethodReturn, "REPLY_SERIAL"),
        ] {
            assert_eq!(
                read(&raw(code, 1, fields, &[])),
                Err(Error::Missing { kind, field }),
                "{kind} {field}"
            );
        }
    }

    #[test]
    fn a_body_is_held_to_its_signature_and_its_descriptors_when_asked_for() {
        // A body without a signature is bytes left over: the message, its
        // header whole, is read, and its body refused each time it is asked
        // for -- and so is writing it again.
        let leftover = Message::read(&raw(1, 1, call_fields(), &[0, 0, 0, 0])).expect("read");
        for _ in 0..2 {
            assert_eq!(
                leftover.body(),
                Err(Error::Body(marshalling::Error::TrailingData { length: 4 }))
            );
        }
        assert_eq!(leftover.error_text(), None);
        assert!(matches!(leftover.encode(SERIAL), Err(Error::Body(_))));
        let mut fields = call_fields();
        fields.push((8, Signature::read("h").expect("good").into()));
        // A descriptor's index past those it declares, as a bus forwards it.
        let past = Message::read(&raw(1, 1, fields.clone(), &[0, 0, 0, 0])).expect("read");
        assert_eq!(
            past.body(),
            Err(Error::Body(marshalling::Error::UnixFd {
                index: 0,
                count: 0
            }))
        );
        fields.push((9, Value::Uint32(1)));
        let read = Message::read(&raw(1, 1, fields, &[0, 0, 0, 0])).expect("one descriptor");
        assert_eq!(read.body(), Ok(&[Value::UnixFd(0)][..]));
        assert!(matches!(
            Message::method_call("/a", "Get")
                .and_then(|call| call.with_body(vec![Value::UnixFd(0)]))
                .and_then(|call| call.encode(SERIAL)),
            Err(Error::Body(marshalling::Error::UnixFd {
                index: 0,
                count: 0
            }))
        ));
    }

    #[test]
    fn a_message_longer_than_128_mib_is_not_written() {
        // A text just inside a message's length, which the header pushes
        // past it.
        let text = "a".repeat(marshalling::LONGEST_MESSAGE - 8);
        assert!(matches!(
            Message::method_call("/a", "Get")
                .and_then(|call| call.with_body(vec![Value::String(text)]))
                .and_then(|call| call.encode(SERIAL)),
            Err(Error::TooLong { length }) if length > marshalling::LONGEST_MESSAGE
        ));
    }

    #[test]
    fn each_kind_has_its_code_its_word_and_its_words() {
        for (kind, code, word, said) in [
            (Kind::MethodCall, 1, "method_call", "method call"),
            (Kind::MethodReturn, 2, "method_return", "method return"),
            (Kind::Error, 3, "error", "error"),
            (Kind::Signal, 4, "signal", "signal"),
        ] {
            assert_eq!(kind.code(), code);
            assert_eq!(Kind::of(code), Some(kind));
            assert_eq!(kind.word(), word);
            assert_eq!(kind.to_string(), said);
        }
        assert_eq!(Kind::of(0), None);
    }

    #[test]
    fn each_error_says_what_is_wrong() {
        let said: Vec<String> = [
            Error::Truncated,
            Error::Endianness { byte: 1 },
            Error::Version { version: 2 },
            Error::UnknownKind { code: 9 },
            Error::Length {
                declared: 1,
                actual: 2,
            },
            Error::TooLong { length: 3 },
            Error::NoSerial,
            Error::Field {
                field: "PATH".to_owned(),
                why: "there twice",
            },
            Error::Missing {
                kind: Kind::Signal,
                field: "PATH",
            },
            Error::Local,
            Error::NotACall,
            Error::Descriptors {
                declared: 1,
                attached: 0,
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the message ends before its header or its body does",
                "the first byte 0x01 names no byte order",
                "the message is of the protocol's version 2, not 1",
                "the message is of kind 9, which the spec does not name",
                "the header says 1 bytes, and 2 were handed over",
                "a message of 3 bytes is longer than the 128 MiB one may have",
                "the message's serial is 0",
                "the header field PATH is there twice",
                "a signal needs the header field PATH",
                "the interface and the path of org.freedesktop.DBus.Local are no message's",
                "only a method call that was sent is replied to",
                "the header declares 1 descriptors, and 0 came",
            ]
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The standard answers of a served object, from its one description
//! ([`crate::description`]): `Introspect` from the document written once,
//! `Properties.Get`, `GetAll` and `Set` from the properties described and
//! the values the program gives, `PropertiesChanged` written from the
//! description, and every refusal of what the object does not have; the
//! calls of its own methods, their arguments of the types described, handed
//! to the program ([`Implementation`]). A program on the event loop serves
//! by the dispatcher (`crate::dispatch`); one that waits by a connection's
//! own `receive` asks [`answer`] of each call itself: one way, two drivers.
//!
//! **A refusal quotes nothing the caller wrote.** What the object does not
//! have is refused by the description's own words -- the interface, the
//! method, the property the description names -- or by saying that the
//! object has no such member ([`Refusal`]): a refusal is made of items of
//! the description alone, never of a text, so that a caller's string --
//! unbounded, or made to mislead whoever reads the refusal -- cannot reach
//! one. Its name is the Specification's, typed ([`crate::specified`]).
//!
//! **`org.freedesktop.DBus.Peer` is every connection's**, answered once by
//! the connection itself, whatever it serves ([`peer`]): `Ping` returned,
//! and `GetMachineId` answered from `/etc/machine-id` -- which every
//! process may read --, as every D-Bus peer answers them; refused as no
//! method where the connection's program keeps the machine's identity
//! ([`Identity::Kept`]: the keyring, decision 0150).

use atomos_namespace::ReverseDomainName;

use crate::description::{
    GET, GET_ALL, INTROSPECTION, Interface, Method, Object, PEERING, PROPERTIES_INTERFACE,
    Property, SET,
};
use crate::message::{self, Argument, Flags, Kind, Message};
use crate::signature::Signature;
use crate::specified::{
    FAILED, INTROSPECTABLE, INVALID_ARGS, PEER, PROPERTIES, PROPERTY_READ_ONLY, UNKNOWN_INTERFACE,
    UNKNOWN_METHOD, UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
};
use crate::value::{Array, Value};

/// The `PropertiesChanged` signal's name.
pub const PROPERTIES_CHANGED: &str = "PropertiesChanged";

/// Where the machine's ID is read (`machine-id(5)`).
pub const MACHINE_ID: &str = "/etc/machine-id";

/// Whether a connection tells a peer that asks it (`Peer.GetMachineId`)
/// the machine's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Identity {
    /// Told, from [`MACHINE_ID`], as every D-Bus peer tells it.
    #[default]
    Told,
    /// Kept: `GetMachineId` refused as no method -- the keyring's, which
    /// has no reason to tell a peer who the machine is (decision 0150);
    /// and a service's an app reaches while its sandbox hides the file.
    Kept,
}

/// The machine's ID `text` says (`machine-id(5)`): 32 lowercase
/// hexadecimal digits and a newline; `None` for anything else, as for a
/// machine that has none yet (`uninitialized`).
#[must_use]
pub fn machine_id(text: &str) -> Option<String> {
    let id = text.strip_suffix('\n').unwrap_or(text);
    (id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| id.to_owned())
}

/// The machine's ID, read from [`MACHINE_ID`]: `None` where it cannot be
/// read or is none.
#[must_use]
pub fn the_machine_s_id() -> Option<String> {
    std::fs::read_to_string(MACHINE_ID)
        .ok()
        .and_then(|text| machine_id(&text))
}

/// A refusal of a call by what the object's description does not have: its
/// name the Specification's, its text the description's words.
///
/// It is made of items of a description alone, never of a text:
///
/// ```compile_fail,E0308
/// let _ = atomos_dbus::served::Refusal::unknown_method("caller's text");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    name: ReverseDomainName,
    text: String,
}

impl Refusal {
    /// No object is served at the path called.
    #[must_use]
    pub fn unknown_object() -> Self {
        Self::of(
            UNKNOWN_OBJECT,
            "no object is served at this path".to_owned(),
        )
    }

    /// The object has no interface of the name called.
    #[must_use]
    pub fn unknown_interface() -> Self {
        Self::of(
            UNKNOWN_INTERFACE,
            "the object has no such interface".to_owned(),
        )
    }

    /// `interface` has no method of the name called.
    #[must_use]
    pub fn unknown_method(interface: &'static Interface) -> Self {
        Self::of(
            UNKNOWN_METHOD,
            format!("the interface {} has no such method", interface.name()),
        )
    }

    /// The object has no method of the name called, in any of its
    /// interfaces: a call that names no interface.
    #[must_use]
    pub fn no_such_method() -> Self {
        Self::of(UNKNOWN_METHOD, "the object has no such method".to_owned())
    }

    /// `method` of `interface` was called with arguments of other types
    /// than it takes.
    #[must_use]
    pub fn invalid_arguments(interface: &'static Interface, method: &'static Method) -> Self {
        Self::of(
            INVALID_ARGS,
            format!(
                "{} of {} takes ({})",
                method.name(),
                interface.name(),
                method.input_signature()
            ),
        )
    }

    /// `interface` has no property of the name asked for.
    #[must_use]
    pub fn unknown_property(interface: &'static Interface) -> Self {
        Self::of(
            UNKNOWN_PROPERTY,
            format!("the interface {} has no such property", interface.name()),
        )
    }

    /// `property` of `interface` is read alone, and was asked to be set.
    #[must_use]
    pub fn read_only(interface: &'static Interface, property: &'static Property) -> Self {
        Self::of(
            PROPERTY_READ_ONLY,
            format!("{} of {} is read alone", property.name(), interface.name()),
        )
    }

    /// `property` of `interface` is written alone, and was asked to be
    /// read.
    #[must_use]
    pub fn write_only(interface: &'static Interface, property: &'static Property) -> Self {
        Self::of(
            INVALID_ARGS,
            format!(
                "{} of {} is written alone",
                property.name(),
                interface.name()
            ),
        )
    }

    /// `property` of `interface` was set to a value of another type than
    /// its own.
    #[must_use]
    pub fn mistyped(interface: &'static Interface, property: &'static Property) -> Self {
        Self::of(
            INVALID_ARGS,
            format!(
                "{} of {} is of the type {}",
                property.name(),
                interface.name(),
                property.signature()
            ),
        )
    }

    /// The machine's ID could not be read.
    fn no_machine_id() -> Self {
        Self::of(FAILED, "the machine's ID cannot be read".to_owned())
    }

    /// The refusal named `name`, saying `text`.
    const fn of(name: ReverseDomainName, text: String) -> Self {
        Self { name, text }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> ReverseDomainName {
        self.name
    }

    /// What it says.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The error answering `call` with it.
    ///
    /// # Errors
    ///
    /// [`message::Error::NotACall`] as [`Message::error`].
    pub fn answer(&self, call: &Message) -> Result<Message, message::Error> {
        Message::error(call, self.name, &self.text)
    }
}

/// A failure of a call of the object's own, as its program says it: an
/// error's name of atomos's or a named standard's, typed (decision 0319),
/// and the program's own text, which quotes what the caller wrote no more
/// than a [`Refusal`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    name: ReverseDomainName,
    text: String,
}

impl Failure {
    /// The failure named `name`, saying `text`.
    #[must_use]
    pub fn new(name: ReverseDomainName, text: impl Into<String>) -> Self {
        Self {
            name,
            text: text.into(),
        }
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> ReverseDomainName {
        self.name
    }

    /// What it says.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// What a call of the object's own methods came to.
#[derive(Debug)]
pub enum Outcome {
    /// It returned these values, of the method's outputs.
    Returned(Vec<Value>),
    /// It failed.
    Failed(Failure),
    /// It is answered later, by the program, once what it waits for came:
    /// a call it keeps to answer ([`Message::method_return`]).
    Later,
}

/// What a program serves an object by: its methods, and its properties'
/// values.
pub trait Implementation {
    /// `call`, of `method` of `interface`, its arguments of the types the
    /// method takes -- the crate held them to it --, carried out. An
    /// object whose description has no method is never asked; one that has
    /// and gives no answer of its own refuses every call as no method.
    fn call(
        &mut self,
        interface: &'static Interface,
        method: &'static Method,
        call: &Message,
    ) -> Outcome {
        let _ = (method, call);
        Outcome::Failed(Failure {
            name: UNKNOWN_METHOD,
            text: Refusal::unknown_method(interface).text,
        })
    }

    /// The value now of `property` of `interface`, which may be read: of
    /// its type.
    fn property(&self, interface: &'static Interface, property: &'static Property) -> Value;

    /// `call`, of `method` of `interface`, refused by the description
    /// before it was carried out -- its arguments not of the types the
    /// method takes --, `refusal` being its answer: told for a program
    /// that judges, counts or journals every call of its methods, whose
    /// answer it does not change. Nothing is done with it where the
    /// program does nothing.
    fn refused(
        &mut self,
        interface: &'static Interface,
        method: &'static Method,
        call: &Message,
        refusal: &Refusal,
    ) {
        let _ = (interface, method, call, refusal);
    }

    /// `property` of `interface`, which may be written, set to `value`, of
    /// its type: why not, where it is not. An object whose description
    /// has no property that may be written is never asked; one that has
    /// and gives no answer of its own refuses every write.
    ///
    /// # Errors
    ///
    /// The [`Failure`] the set is answered with.
    fn set(
        &mut self,
        interface: &'static Interface,
        property: &'static Property,
        value: Value,
    ) -> Result<(), Failure> {
        let _ = value;
        Err(Failure::new(
            PROPERTY_READ_ONLY,
            format!(
                "{} of {} is set by nobody here",
                property.name(),
                interface.name()
            ),
        ))
    }
}

/// Why an answer could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The message could not be made.
    #[error("the answer could not be made")]
    Message(#[from] message::Error),
    /// The program gave a value of another type than its property's: the
    /// program's fault, said to it rather than to the caller.
    #[error("the value given of {property} of {interface} is not of its type {signature}")]
    Mistyped {
        /// The interface.
        interface: ReverseDomainName,
        /// The property.
        property: &'static str,
        /// The property's type.
        signature: &'static str,
    },
}

impl Error {
    /// That a value given of `property` of `interface` is not of its type.
    const fn mistyped(interface: &Interface, property: &Property) -> Self {
        Self::Mistyped {
            interface: interface.name(),
            property: property.name(),
            signature: property.signature(),
        }
    }
}

/// What a call to an object was answered with.
#[derive(Debug, Default)]
pub struct Answered {
    /// The answer to send: none for a call that expects none, or one the
    /// program answers later.
    pub reply: Option<Message>,
    /// The signal a property set sends: its `PropertiesChanged`.
    pub signal: Option<Message>,
}

/// The answer of `object`, served by `implementation`, to `call`: what its
/// description answers itself, refuses, or hands to the program. A message
/// that is no method call is answered with nothing.
///
/// # Errors
///
/// [`Error`] where an answer could not be made of what the program gave:
/// a value of another type than its method's or property's says so here,
/// rather than reaching the caller.
pub fn answer(
    object: &Object,
    children: &[&str],
    call: &Message,
    implementation: &mut dyn Implementation,
) -> Result<Answered, Error> {
    if call.kind() != Kind::MethodCall {
        return Ok(Answered::default());
    }
    let mut signal = None;
    let outcome = match standard(call) {
        Some(Standard::Introspect) => Ok(vec![object.document_with(children).into()]),
        Some(Standard::Get) => get(object, call, implementation),
        Some(Standard::GetAll) => get_all(object, call, implementation),
        Some(Standard::Set) => set(object, call, implementation).map(|changed| {
            signal = Some(changed);
            Vec::new()
        }),
        Some(Standard::Unknown(interface)) => {
            Err(Answer::Refused(Refusal::unknown_method(interface)))
        }
        None => own(object, call, implementation),
    };
    let path = call.path().map_or("/", AsRef::as_ref);
    let signal = match signal {
        Some((interface, property)) if property.access().readable() => Some(changed(
            path,
            interface,
            &[(property, implementation.property(interface, property))],
            &[],
        )?),
        Some((interface, property)) => Some(changed(path, interface, &[], &[property])?),
        None => None,
    };
    let reply = match outcome {
        Ok(values) => Some(Message::method_return(call)?.with_body(values)?),
        Err(Answer::Refused(refusal)) => Some(refusal.answer(call)?),
        Err(Answer::Failed(failure)) => Some(Message::error(call, failure.name, &failure.text)?),
        Err(Answer::Later) => None,
        Err(Answer::Mistyped(interface, property)) => {
            return Err(Error::mistyped(interface, property));
        }
    };
    let expected = !call.flags().contains(Flags::NO_REPLY_EXPECTED);
    Ok(Answered {
        reply: reply.filter(|_| expected),
        signal,
    })
}

/// The answer of a path no object is served at, `children` below it:
/// `Introspect` answered with their names, as GDBus and sd-bus answer it,
/// where there are any; every other call refused as to no object.
///
/// # Errors
///
/// [`message::Error`] as [`Message::error`].
pub fn answer_unserved(
    children: &[&str],
    call: &Message,
) -> Result<Option<Message>, message::Error> {
    if call.kind() != Kind::MethodCall || call.flags().contains(Flags::NO_REPLY_EXPECTED) {
        return Ok(None);
    }
    if !children.is_empty() && matches!(standard(call), Some(Standard::Introspect)) {
        let document = crate::description::document_of_children(children);
        return Ok(Some(
            Message::method_return(call)?.with_body(vec![document.into()])?,
        ));
    }
    Refusal::unknown_object().answer(call).map(Some)
}

/// The names of the paths among `served` one element below `path`, or of
/// the elements below it that lead to them, each once, in the order they
/// first come: what a path's `Introspect` lists as the objects below it
/// ([`answer`]'s and [`answer_unserved`]'s `children`).
#[must_use]
pub fn children<'a>(served: impl IntoIterator<Item = &'a str>, path: &str) -> Vec<&'a str> {
    let prefix = if path == "/" {
        "/".to_owned()
    } else {
        format!("{path}/")
    };
    let mut names: Vec<&'a str> = Vec::new();
    for below in served
        .into_iter()
        .filter_map(|served| served.strip_prefix(prefix.as_str()))
    {
        let name = below.split('/').next().unwrap_or(below);
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// The answer to `call` where it is a call of [`PEER`], which every
/// connection gives itself: `Ping` returned; `GetMachineId`, where
/// `identity` tells it, answered with the ID `read` gives, refused as
/// failed where it gives none; every other method refused; `Some(None)`
/// for such a call that expects no answer, and `None` for any other
/// message.
#[must_use]
pub fn peer(
    call: &Message,
    identity: Identity,
    read: impl FnOnce() -> Option<String>,
) -> Option<Option<Message>> {
    if call.kind() != Kind::MethodCall
        || call
            .interface()
            .is_none_or(|interface| *interface != PEER.word())
    {
        return None;
    }
    if call.flags().contains(Flags::NO_REPLY_EXPECTED) {
        return Some(None);
    }
    let member = call.member().map_or("", AsRef::as_ref);
    let answer = match (member, identity) {
        ("Ping", _) => Message::method_return(call),
        ("GetMachineId", Identity::Told) => match read() {
            Some(id) => {
                Message::method_return(call).and_then(|told| told.with_body(vec![id.into()]))
            }
            None => Refusal::no_machine_id().answer(call),
        },
        _ => Refusal::unknown_method(&PEERING).answer(call),
    };
    // A call read off the wire is answered: neither fails.
    Some(answer.ok())
}

/// The signal that `changed`, each property of `interface` with its value
/// now, and `invalidated`, each without, changed on the object at `path`:
/// `PropertiesChanged`, of the names the description gives.
///
/// # Errors
///
/// [`Error::Mistyped`] where a value is not of its property's type, and
/// [`Error::Message`] for a path that breaks its grammar.
pub fn changed(
    path: &str,
    interface: &'static Interface,
    changed: &[(&'static Property, Value)],
    invalidated: &[&'static Property],
) -> Result<Message, Error> {
    let mut entries = Vec::with_capacity(changed.len());
    for (property, value) in changed {
        if !typed(property, value) {
            return Err(Error::mistyped(interface, property));
        }
        entries.push((property.name().to_owned(), value.clone()));
    }
    let names = invalidated
        .iter()
        .map(|property| property.name().to_owned())
        .collect();
    Ok(
        Message::signal(path, PROPERTIES, PROPERTIES_CHANGED)?.with_body(vec![
            interface.name().word().into(),
            Value::Array(Array::variant_dictionary(entries)),
            Value::Array(Array::of_strings(names)),
        ])?,
    )
}

/// Whether `value` is of `property`'s type.
fn typed(property: &Property, value: &Value) -> bool {
    Signature::single(property.signature()).is_ok_and(|wanted| wanted == value.type_of())
}

/// Why a call was not answered with values.
enum Answer {
    /// By the description.
    Refused(Refusal),
    /// By the program.
    Failed(Failure),
    /// The program answers it later.
    Later,
    /// The program gave a value of another type than the property's.
    Mistyped(&'static Interface, &'static Property),
}

/// A call of a standard interface the object answers.
enum Standard {
    /// `Introspectable.Introspect`.
    Introspect,
    /// `Properties.Get`.
    Get,
    /// `Properties.GetAll`.
    GetAll,
    /// `Properties.Set`.
    Set,
    /// Another member of one of them.
    Unknown(&'static Interface),
}

/// The standard method `call` calls, where it is one: by its interface, or
/// by its member alone where it names no interface.
fn standard(call: &Message) -> Option<Standard> {
    let member = call.member().map_or("", AsRef::as_ref);
    let interface = call.interface().map(AsRef::as_ref);
    let named = |standard: ReverseDomainName| interface == Some(standard.word());
    let introspectable = interface.is_none() || named(INTROSPECTABLE);
    let properties = interface.is_none() || named(PROPERTIES);
    match member {
        "Introspect" if introspectable => Some(Standard::Introspect),
        "Get" if properties => Some(Standard::Get),
        "GetAll" if properties => Some(Standard::GetAll),
        "Set" if properties => Some(Standard::Set),
        _ if named(INTROSPECTABLE) => Some(Standard::Unknown(&INTROSPECTION)),
        _ if named(PROPERTIES) => Some(Standard::Unknown(&PROPERTIES_INTERFACE)),
        _ => None,
    }
}

/// The strings `call` gives, where its signature is `expected` and says
/// them alone: read in place, not decoded -- so that a call of the bus's
/// largest size costs its size and no more.
fn strings<'a>(call: &'a Message, expected: &'static Method) -> Result<Vec<&'a str>, Answer> {
    if call.signature().as_ref() != expected.input_signature() {
        return Err(Answer::Refused(Refusal::invalid_arguments(
            &PROPERTIES_INTERFACE,
            expected,
        )));
    }
    Ok((0..expected.inputs().len())
        .filter_map(|index| match call.argument(index) {
            Some(Argument::Text(text)) => Some(text),
            _ => None,
        })
        .collect())
}

/// The interface of `object` a property call names, `name`: every
/// interface of the object where the name is empty, as the specification
/// lets a caller ask.
fn interfaces_named(object: &Object, name: &str) -> Result<Vec<&'static Interface>, Answer> {
    if name.is_empty() {
        return Ok(object.interfaces().to_vec());
    }
    object
        .interface(name)
        .map(|interface| vec![interface])
        .ok_or(Answer::Refused(Refusal::unknown_interface()))
}

/// The answer to `Properties.Get`.
fn get(
    object: &Object,
    call: &Message,
    implementation: &dyn Implementation,
) -> Result<Vec<Value>, Answer> {
    let asked = strings(call, &GET)?;
    let [interface, name] = asked.as_slice() else {
        return Err(Answer::Refused(Refusal::invalid_arguments(
            &PROPERTIES_INTERFACE,
            &GET,
        )));
    };
    let interfaces = interfaces_named(object, interface)?;
    let found = interfaces.iter().find_map(|interface| {
        interface
            .property(name)
            .map(|property| (*interface, property))
    });
    let Some((interface, property)) = found else {
        return Err(Answer::Refused(match interfaces.as_slice() {
            [interface] => Refusal::unknown_property(interface),
            _ => Refusal::unknown_interface(),
        }));
    };
    if !property.access().readable() {
        return Err(Answer::Refused(Refusal::write_only(interface, property)));
    }
    let value = implementation.property(interface, property);
    if !typed(property, &value) {
        return Err(Answer::Mistyped(interface, property));
    }
    Ok(vec![Value::Variant(Box::new(value))])
}

/// The answer to `Properties.GetAll`: every property that may be read.
fn get_all(
    object: &Object,
    call: &Message,
    implementation: &dyn Implementation,
) -> Result<Vec<Value>, Answer> {
    let asked = strings(call, &GET_ALL)?;
    let [interface] = asked.as_slice() else {
        return Err(Answer::Refused(Refusal::invalid_arguments(
            &PROPERTIES_INTERFACE,
            &GET_ALL,
        )));
    };
    let mut entries = Vec::new();
    for interface in interfaces_named(object, interface)? {
        for property in interface.properties() {
            if !property.access().readable() {
                continue;
            }
            let value = implementation.property(interface, property);
            if !typed(property, &value) {
                return Err(Answer::Mistyped(interface, property));
            }
            entries.push((property.name().to_owned(), value));
        }
    }
    Ok(vec![Value::Array(Array::variant_dictionary(entries))])
}

/// The answer to `Properties.Set`: the property set, which then changed.
fn set(
    object: &Object,
    call: &Message,
    implementation: &mut dyn Implementation,
) -> Result<(&'static Interface, &'static Property), Answer> {
    let invalid = || Answer::Refused(Refusal::invalid_arguments(&PROPERTIES_INTERFACE, &SET));
    if call.signature().as_ref() != SET.input_signature() {
        return Err(invalid());
    }
    let Ok(
        [
            Value::String(interface),
            Value::String(name),
            Value::Variant(value),
        ],
    ) = call.body()
    else {
        return Err(invalid());
    };
    let interfaces = interfaces_named(object, interface)?;
    let found = interfaces.iter().find_map(|interface| {
        interface
            .property(name)
            .map(|property| (*interface, property))
    });
    let Some((interface, property)) = found else {
        return Err(Answer::Refused(match interfaces.as_slice() {
            [interface] => Refusal::unknown_property(interface),
            _ => Refusal::unknown_interface(),
        }));
    };
    if !property.access().writable() {
        return Err(Answer::Refused(Refusal::read_only(interface, property)));
    }
    if !typed(property, value) {
        return Err(Answer::Refused(Refusal::mistyped(interface, property)));
    }
    implementation
        .set(interface, property, (**value).clone())
        .map_err(Answer::Failed)?;
    Ok((interface, property))
}

/// The answer to a call of one of the object's own methods.
fn own(
    object: &Object,
    call: &Message,
    implementation: &mut dyn Implementation,
) -> Result<Vec<Value>, Answer> {
    let member = call.member().map_or("", AsRef::as_ref);
    let (interface, method) = match call.interface() {
        Some(name) => {
            let interface = object
                .interface(name)
                .ok_or(Answer::Refused(Refusal::unknown_interface()))?;
            let method = interface
                .method(member)
                .ok_or(Answer::Refused(Refusal::unknown_method(interface)))?;
            (interface, method)
        }
        None => object
            .interfaces()
            .iter()
            .find_map(|interface| interface.method(member).map(|method| (*interface, method)))
            .ok_or(Answer::Refused(Refusal::no_such_method()))?,
    };
    if call.signature().as_ref() != method.input_signature() {
        let refusal = Refusal::invalid_arguments(interface, method);
        implementation.refused(interface, method, call, &refusal);
        return Err(Answer::Refused(refusal));
    }
    match implementation.call(interface, method, call) {
        Outcome::Returned(values) => Ok(values),
        Outcome::Failed(failure) => Err(Answer::Failed(failure)),
        Outcome::Later => Err(Answer::Later),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;

    use atomos_namespace::ReverseDomainName;
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, proptest};

    use super::{
        Error, Failure, Identity, Implementation, MACHINE_ID, Outcome, PROPERTIES_CHANGED, Refusal,
        answer, answer_unserved, changed, children, machine_id, peer, the_machine_s_id,
    };
    use crate::description::{Access, Argument, Interface, Method, Object, Property, Signal};
    use crate::message::{Flags, Kind, Message};
    use crate::specified::{
        ACCESS_DENIED, FAILED, INTROSPECTABLE, INVALID_ARGS, PEER, PROPERTIES, PROPERTY_READ_ONLY,
        UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
    };
    use crate::value::Value;

    /// The tests' interface's name.
    const TEST: ReverseDomainName = atomos_namespace::name!("Test", "Served");

    /// A second interface, of one method.
    const OTHER: ReverseDomainName = atomos_namespace::name!("Test", "Other");

    /// The tests' interface.
    const SERVED: Interface = Interface::new(
        TEST,
        &[
            Method::new(
                "Ask",
                &[Argument::new("question", "s")],
                &[Argument::new("answer", "s")],
            ),
            Method::new("Later", &[], &[]),
            Method::new("Refuse", &[], &[]),
        ],
        &[Signal::new("Told", &[])],
        &[
            Property::new("Count", "u", Access::Read),
            Property::new("Name", "s", Access::ReadWrite),
            Property::new("Secret", "s", Access::Write),
        ],
    );

    /// The second.
    const SECOND: Interface = Interface::new(OTHER, &[Method::new("Only", &[], &[])], &[], &[]);

    /// An implementation that keeps its properties and says what it was
    /// called with.
    #[derive(Default)]
    struct Kept {
        values: BTreeMap<&'static str, Value>,
        called: Vec<String>,
        /// The calls the description refused, as told.
        refusals: Vec<String>,
        /// A value of another type than its property's, given back.
        mistyped: bool,
    }

    impl Implementation for Kept {
        fn call(
            &mut self,
            interface: &'static Interface,
            method: &'static Method,
            call: &Message,
        ) -> Outcome {
            self.called
                .push(format!("{}.{}", interface.name(), method.name()));
            match method.name() {
                "Ask" => Outcome::Returned(call.body().expect("its body").to_vec()),
                "Later" => Outcome::Later,
                "Refuse" => Outcome::Failed(Failure::new(ACCESS_DENIED, "not you")),
                _ => Outcome::Returned(Vec::new()),
            }
        }

        fn property(&self, _: &'static Interface, property: &'static Property) -> Value {
            if self.mistyped {
                return Value::Boolean(true);
            }
            self.values
                .get(property.name())
                .cloned()
                .unwrap_or(Value::Uint32(7))
        }

        fn set(
            &mut self,
            _: &'static Interface,
            property: &'static Property,
            value: Value,
        ) -> Result<(), Failure> {
            self.values.insert(property.name(), value);
            Ok(())
        }

        fn refused(
            &mut self,
            interface: &'static Interface,
            method: &'static Method,
            _: &Message,
            refusal: &Refusal,
        ) {
            self.refusals.push(format!(
                "{}.{}: {} {}",
                interface.name(),
                method.name(),
                refusal.name(),
                refusal.text()
            ));
        }
    }

    /// An implementation that writes nothing: the trait's own `set`.
    struct Unwritable;

    impl Implementation for Unwritable {
        fn call(&mut self, _: &'static Interface, _: &'static Method, _: &Message) -> Outcome {
            Outcome::Returned(Vec::new())
        }

        fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
            Value::from("x")
        }
    }

    /// `message` as a callee receives it: sent by `:1.9`, written and read
    /// back.
    fn received(message: Message) -> Message {
        let message = message.with_sender(":1.9").expect("a sender");
        Message::read(&message.encode(NonZeroU32::MIN).expect("written")).expect("read")
    }

    /// A call of `member` of `interface`, where it names one, on `/a`, with
    /// `body`.
    fn call(interface: Option<ReverseDomainName>, member: &str, body: Vec<Value>) -> Message {
        let made = Message::method_call("/a", member).expect("a call");
        let made = match interface {
            Some(interface) => made.with_interface(interface).expect("an interface"),
            None => made,
        };
        received(made.with_body(body).expect("a body"))
    }

    /// The object of the tests' two interfaces.
    fn object() -> Object {
        Object::new(&[&SERVED, &SECOND]).expect("described")
    }

    /// What `call` was answered with by `implementation`: the body, or the
    /// error's name and text.
    fn answered(
        implementation: &mut dyn Implementation,
        call: &Message,
    ) -> Result<Vec<Value>, (String, String)> {
        let reply = answer(&object(), &[], call, implementation)
            .expect("answered")
            .reply
            .expect("a reply");
        match reply.kind() {
            Kind::Error => Err((
                reply.error_name().expect("named").to_string(),
                reply.error_text().expect("a text").to_owned(),
            )),
            _ => Ok(reply.body().expect("its body").to_vec()),
        }
    }

    /// An error of `name`, saying `text`, as [`answered`] gives it.
    fn refused(name: ReverseDomainName, text: &str) -> Result<Vec<Value>, (String, String)> {
        Err((name.word().to_owned(), text.to_owned()))
    }

    /// Verifies: REQ-BUS-163. Technique: partition -- a described method's
    /// call of other arguments, of an unknown method, of a method of no
    /// interface named, and to an implementation that keeps the trait's
    /// own `refused`. Oracle: specification -- the program is told of the
    /// first alone, with the refusal it is answered by, and is not asked
    /// to carry it out.
    #[test]
    fn a_call_the_description_refuses_is_told_to_the_program_and_answered_alike() {
        let mut kept = Kept::default();
        let mistyped = call(Some(TEST), "Ask", vec![Value::Uint32(1)]);
        let wanted = refused(INVALID_ARGS, "Ask of de.ts13.atomos.Test.Served takes (s)");
        assert_eq!(answered(&mut kept, &mistyped), wanted);
        let unnamed = call(None, "Ask", Vec::new());
        assert_eq!(answered(&mut kept, &unnamed), wanted);
        assert_eq!(
            answered(&mut kept, &call(Some(TEST), "Unknown", Vec::new())),
            refused(
                UNKNOWN_METHOD,
                "the interface de.ts13.atomos.Test.Served has no such method"
            )
        );
        assert_eq!(
            kept.refusals,
            ["de.ts13.atomos.Test.Served.Ask: org.freedesktop.DBus.Error.InvalidArgs Ask of \
                 de.ts13.atomos.Test.Served takes (s)"; 2]
        );
        assert_eq!(kept.called, Vec::<String>::new());
        // The trait's own: nothing done, the answer the same.
        assert_eq!(answered(&mut Unwritable, &mistyped), wanted);
    }

    /// Verifies: REQ-BUS-163. Technique: decision table, each property
    /// call against each access. Oracle: specification -- the D-Bus
    /// Specification 0.43's `org.freedesktop.DBus.Properties`.
    #[test]
    fn properties_are_answered_as_their_description_says() {
        let mut kept = Kept::default();
        kept.values.insert("Name", Value::from("n"));
        let get = |interface: &str, name: &str| {
            call(Some(PROPERTIES), "Get", vec![interface.into(), name.into()])
        };
        assert_eq!(
            answered(&mut kept, &get(TEST.word(), "Count")),
            Ok(vec![Value::Variant(Box::new(Value::Uint32(7)))])
        );
        // An empty interface's name asks every interface.
        assert_eq!(
            answered(&mut kept, &get("", "Name")),
            Ok(vec![Value::Variant(Box::new(Value::from("n")))])
        );
        assert_eq!(
            answered(&mut kept, &get("", "Nothing")),
            refused(UNKNOWN_INTERFACE, "the object has no such interface")
        );
        assert_eq!(
            answered(&mut kept, &get(TEST.word(), "Nothing")),
            refused(
                UNKNOWN_PROPERTY,
                "the interface de.ts13.atomos.Test.Served has no such property"
            )
        );
        assert_eq!(
            answered(&mut kept, &get("org.example.None", "Count")),
            refused(UNKNOWN_INTERFACE, "the object has no such interface")
        );
        assert_eq!(
            answered(&mut kept, &get(TEST.word(), "Secret")),
            refused(
                INVALID_ARGS,
                "Secret of de.ts13.atomos.Test.Served is written alone"
            )
        );
        assert_eq!(
            answered(
                &mut kept,
                &call(Some(PROPERTIES), "Get", vec![TEST.word().into()])
            ),
            refused(
                INVALID_ARGS,
                "Get of org.freedesktop.DBus.Properties takes (ss)"
            )
        );
        let all = answered(&mut kept, &call(None, "GetAll", vec![TEST.word().into()]))
            .expect("every property");
        let all = all.first().and_then(Value::array).expect("a dictionary");
        assert_eq!(
            all.entries()
                .map(|(name, _)| name.string().expect("a name"))
                .collect::<Vec<_>>(),
            ["Count", "Name"]
        );
        assert_eq!(
            answered(
                &mut kept,
                &call(Some(PROPERTIES), "GetAll", vec![Value::Uint32(1)])
            ),
            refused(
                INVALID_ARGS,
                "GetAll of org.freedesktop.DBus.Properties takes (s)"
            )
        );
        assert_eq!(
            answered(
                &mut kept,
                &call(Some(PROPERTIES), "GetAll", vec!["org.example.None".into()])
            ),
            refused(UNKNOWN_INTERFACE, "the object has no such interface")
        );
        assert_eq!(
            answered(&mut kept, &call(Some(PROPERTIES), "Watch", Vec::new())),
            refused(
                UNKNOWN_METHOD,
                "the interface org.freedesktop.DBus.Properties has no such method"
            )
        );
    }

    /// The `Set` of `name` of the tests' interface to `value`.
    fn set(name: &str, value: Value) -> Message {
        call(
            Some(PROPERTIES),
            "Set",
            vec![
                TEST.word().into(),
                name.into(),
                Value::Variant(Box::new(value)),
            ],
        )
    }

    /// Verifies: REQ-BUS-163. Technique: decision table. Oracle:
    /// specification -- a property set is told by `PropertiesChanged`, its
    /// value where it may be read, its name invalidated where not.
    #[test]
    fn a_property_set_is_held_to_its_access_and_type_and_told() {
        let mut kept = Kept::default();
        let set_name = set("Name", Value::from("m"));
        let answered_set = answer(&object(), &[], &set_name, &mut kept).expect("answered");
        assert_eq!(
            answered_set.reply.map(|reply| reply.kind()),
            Some(Kind::MethodReturn)
        );
        let signal = answered_set.signal.expect("a signal");
        assert_eq!(
            signal.interface().map(ToString::to_string),
            Some(PROPERTIES.word().to_owned())
        );
        assert_eq!(
            signal.member().map(ToString::to_string),
            Some(PROPERTIES_CHANGED.to_owned())
        );
        assert_eq!(
            signal.path().map(ToString::to_string),
            Some("/a".to_owned())
        );
        let body = received(signal).body().expect("its body").to_vec();
        assert_eq!(body[0], Value::from(TEST.word()));
        assert_eq!(
            body[1]
                .array()
                .and_then(|changed| changed.entry("Name"))
                .and_then(Value::variant),
            Some(&Value::from("m"))
        );
        assert_eq!(kept.values.get("Name"), Some(&Value::from("m")));
        // Written alone: invalidated, its value not sent.
        let secret = answer(&object(), &[], &set("Secret", Value::from("s")), &mut kept)
            .expect("answered")
            .signal
            .expect("a signal");
        let body = received(secret).body().expect("its body").to_vec();
        assert_eq!(
            body[1].array().map(|changed| changed.items().len()),
            Some(0)
        );
        assert_eq!(
            body[2].array().map(|names| names.items().to_vec()),
            Some(vec![Value::from("Secret")])
        );
        assert_eq!(
            answered(&mut kept, &set("Count", Value::Uint32(1))),
            refused(
                PROPERTY_READ_ONLY,
                "Count of de.ts13.atomos.Test.Served is read alone"
            )
        );
        assert_eq!(
            answered(&mut kept, &set("Name", Value::Uint32(1))),
            refused(
                INVALID_ARGS,
                "Name of de.ts13.atomos.Test.Served is of the type s"
            )
        );
        assert_eq!(
            answered(&mut kept, &set("Nothing", Value::Uint32(1))),
            refused(
                UNKNOWN_PROPERTY,
                "the interface de.ts13.atomos.Test.Served has no such property"
            )
        );
        assert_eq!(
            answered(
                &mut kept,
                &call(Some(PROPERTIES), "Set", vec![TEST.word().into()])
            ),
            refused(
                INVALID_ARGS,
                "Set of org.freedesktop.DBus.Properties takes (ssv)"
            )
        );
        // A program that writes nothing refuses every write.
        assert_eq!(
            answered(&mut Unwritable, &set("Name", Value::from("m"))),
            refused(
                PROPERTY_READ_ONLY,
                "Name of de.ts13.atomos.Test.Served is set by nobody here"
            )
        );
        assert_eq!(
            answered(&mut Unwritable, &call(None, "Only", Vec::new())),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-BUS-163. Technique: decision table, each way a call
    /// of a method is answered. Oracle: specification -- the D-Bus
    /// Specification 0.43's errors of the standard interfaces.
    #[test]
    fn a_method_is_handed_to_the_program_only_as_described() {
        let mut kept = Kept::default();
        assert_eq!(
            answered(&mut kept, &call(Some(TEST), "Ask", vec!["q".into()])),
            Ok(vec![Value::from("q")])
        );
        // No interface named: the first that has the method.
        assert_eq!(
            answered(&mut kept, &call(None, "Only", Vec::new())),
            Ok(Vec::new())
        );
        assert_eq!(
            kept.called,
            [
                "de.ts13.atomos.Test.Served.Ask",
                "de.ts13.atomos.Test.Other.Only"
            ]
        );
        assert_eq!(
            answered(&mut kept, &call(Some(TEST), "Ask", vec![Value::Uint32(1)])),
            refused(INVALID_ARGS, "Ask of de.ts13.atomos.Test.Served takes (s)")
        );
        assert_eq!(
            answered(&mut kept, &call(Some(TEST), "Nothing", Vec::new())),
            refused(
                UNKNOWN_METHOD,
                "the interface de.ts13.atomos.Test.Served has no such method"
            )
        );
        assert_eq!(
            answered(&mut kept, &call(None, "Nothing", Vec::new())),
            refused(UNKNOWN_METHOD, "the object has no such method")
        );
        assert_eq!(
            answered(
                &mut kept,
                &call(
                    Some(atomos_namespace::name!("Test", "None")),
                    "Ask",
                    Vec::new()
                )
            ),
            refused(UNKNOWN_INTERFACE, "the object has no such interface")
        );
        assert_eq!(
            answered(&mut kept, &call(Some(TEST), "Refuse", Vec::new())),
            refused(ACCESS_DENIED, "not you")
        );
        // Answered later, by the program: nothing now.
        let later = answer(
            &object(),
            &[],
            &call(Some(TEST), "Later", Vec::new()),
            &mut kept,
        )
        .expect("answered");
        assert!(later.reply.is_none() && later.signal.is_none());
        // A call that expects no answer is given none.
        let quiet = received(
            Message::method_call("/a", "Ask")
                .and_then(|call| call.with_interface(TEST))
                .and_then(|call| call.with_body(vec!["q".into()]))
                .expect("a call")
                .with_flags(Flags::NO_REPLY_EXPECTED),
        );
        assert!(
            answer(&object(), &[], &quiet, &mut kept)
                .expect("answered")
                .reply
                .is_none()
        );
        // What is no call is answered with nothing.
        let told = received(Message::signal("/a", TEST, "Told").expect("a signal"));
        assert!(
            answer(&object(), &[], &told, &mut kept)
                .expect("answered")
                .reply
                .is_none()
        );
    }

    /// Verifies: REQ-BUS-163. Technique: example. Oracle: specification --
    /// `Introspect` answers the object's document with the objects below.
    #[test]
    fn introspect_answers_the_document_with_the_objects_below() {
        let mut kept = Kept::default();
        for introspect in [
            call(Some(INTROSPECTABLE), "Introspect", Vec::new()),
            call(None, "Introspect", Vec::new()),
        ] {
            let reply = answer(&object(), &["b"], &introspect, &mut kept)
                .expect("answered")
                .reply
                .expect("a reply");
            assert_eq!(
                reply.body().expect("its body"),
                [Value::from(object().document_with(&["b"]))]
            );
        }
        assert_eq!(
            answered(
                &mut kept,
                &call(Some(INTROSPECTABLE), "Describe", Vec::new())
            ),
            refused(
                UNKNOWN_METHOD,
                "the interface org.freedesktop.DBus.Introspectable has no such method"
            )
        );
    }

    /// Verifies: REQ-BUS-163. Technique: partition. Oracle: specification
    /// -- a call to a path no object is at is refused `UnknownObject`; its
    /// `Introspect` lists the objects below, as GDBus answers it.
    #[test]
    fn a_path_nothing_is_served_at_is_refused_or_lists_what_is_below() {
        let introspect = call(Some(INTROSPECTABLE), "Introspect", Vec::new());
        let listed = answer_unserved(&["c"], &introspect)
            .expect("answered")
            .expect("a reply");
        assert_eq!(
            listed.body().expect("its body"),
            [Value::from(crate::description::document_of_children(&[
                "c"
            ]))]
        );
        for (children, refused_call) in [
            (&[][..], &introspect),
            (&["c"][..], &call(Some(TEST), "Ask", Vec::new())),
        ] {
            let refusal = answer_unserved(children, refused_call)
                .expect("answered")
                .expect("a reply");
            assert_eq!(
                refusal.error_name().map(ToString::to_string),
                Some(UNKNOWN_OBJECT.word().to_owned())
            );
            assert_eq!(
                refusal.error_text(),
                Some("no object is served at this path")
            );
        }
        let told = received(Message::signal("/a", TEST, "Told").expect("a signal"));
        assert!(answer_unserved(&[], &told).expect("answered").is_none());
    }

    #[test]
    fn a_path_lists_each_element_below_it_on_the_way_to_what_is_served_once() {
        // Requirement: R18.2, a path's `Introspect` lists the objects below
        // it. Technique: example over the root, a path between, a served
        // path and one beside them. Oracle: the D-Bus Specification's
        // introspection of a tree, as GDBus lists it.
        let served = ["/org/a/One", "/org/a/Two", "/org/b", "/de/c"];
        assert_eq!(children(served, "/"), ["org", "de"]);
        assert_eq!(children(served, "/org"), ["a", "b"]);
        assert_eq!(children(served, "/org/a"), ["One", "Two"]);
        assert_eq!(children(served, "/org/b"), Vec::<&str>::new());
        assert_eq!(children(served, "/or"), Vec::<&str>::new());
    }

    #[test]
    fn an_object_that_answers_no_method_of_its_own_refuses_it_as_none() {
        // Requirement: R18.2. Technique: example. Oracle: the D-Bus
        // Specification's UnknownMethod.
        struct Silent;
        impl Implementation for Silent {
            fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
                Value::Boolean(true)
            }
        }
        let asked = call(Some(TEST), "Ask", Vec::new());
        let Outcome::Failed(failure) = Silent.call(&SECOND, &SECOND.methods()[0], &asked) else {
            panic!("a call of an object without methods of its own is refused");
        };
        assert_eq!(failure.name(), UNKNOWN_METHOD);
        assert_eq!(
            failure.text(),
            "the interface de.ts13.atomos.Test.Other has no such method"
        );
        assert!(matches!(
            Silent.property(&SECOND, &SERVED.properties()[0]),
            Value::Boolean(true)
        ));
    }

    /// An ID of the machine's.
    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// Verifies: REQ-BUS-162. Technique: decision table -- each method of
    /// Peer against a connection that tells the machine's identity, one
    /// that keeps it, and one whose machine has no ID to read. Oracle:
    /// specification -- the D-Bus Specification 0.43,
    /// `org.freedesktop.DBus.Peer`; decision 0150 as amended 2026-12-30:
    /// the keyring keeps it.
    #[test]
    fn a_peer_s_ping_and_the_machine_s_id_are_answered_and_nothing_else_of_it() {
        let ping = peer(
            &call(Some(PEER), "Ping", Vec::new()),
            Identity::Kept,
            || None,
        )
        .expect("a peer's call")
        .expect("an answer");
        assert_eq!(ping.kind(), Kind::MethodReturn);
        let asked = call(Some(PEER), "GetMachineId", Vec::new());
        let told = peer(&asked, Identity::Told, || Some(ID.to_owned()))
            .expect("a peer's call")
            .expect("an answer");
        assert_eq!(told.body().expect("its body"), [Value::from(ID)]);
        let unread = peer(&asked, Identity::Told, || None)
            .expect("a peer's call")
            .expect("an answer");
        assert_eq!(
            (
                unread.error_name().map(ToString::to_string),
                unread.error_text()
            ),
            (
                Some(FAILED.word().to_owned()),
                Some("the machine's ID cannot be read")
            )
        );
        let kept = peer(&asked, Identity::Kept, || Some(ID.to_owned()))
            .expect("a peer's call")
            .expect("an answer");
        assert_eq!(
            (
                kept.error_name().map(ToString::to_string),
                kept.error_text()
            ),
            (
                Some(UNKNOWN_METHOD.word().to_owned()),
                Some("the interface org.freedesktop.DBus.Peer has no such method")
            )
        );
        let other = peer(
            &call(Some(PEER), "Other", Vec::new()),
            Identity::Told,
            || None,
        )
        .expect("a peer's call")
        .expect("an answer");
        assert_eq!(
            other.error_name().map(ToString::to_string),
            Some(UNKNOWN_METHOD.word().to_owned())
        );
        let quiet = received(
            Message::method_call("/", "Ping")
                .and_then(|call| call.with_interface(PEER))
                .expect("a call")
                .with_flags(Flags::NO_REPLY_EXPECTED),
        );
        assert!(matches!(peer(&quiet, Identity::Told, || None), Some(None)));
        assert!(peer(&call(None, "Ping", Vec::new()), Identity::Told, || None).is_none());
        assert!(
            peer(
                &call(Some(TEST), "Ping", Vec::new()),
                Identity::Told,
                || None
            )
            .is_none()
        );
        assert!(
            peer(
                &received(Message::signal("/", PEER, "Ping").expect("a signal")),
                Identity::Told,
                || None
            )
            .is_none()
        );
        assert_eq!(Identity::default(), Identity::Told);
    }

    /// Verifies: REQ-BUS-162. Technique: partition, boundary (31, 32, 33
    /// digits). Oracle: machine-id(5) -- 32 lowercase hexadecimal digits
    /// and a newline; and the machine's own file, read as the test's
    /// oracle.
    #[test]
    fn the_machine_s_id_is_32_lowercase_hexadecimal_digits() {
        assert_eq!(machine_id(&format!("{ID}\n")).as_deref(), Some(ID));
        assert_eq!(machine_id(ID).as_deref(), Some(ID));
        for refused in [
            "uninitialized\n",
            "",
            "0123456789ABCDEF0123456789ABCDEF\n",
            "0123456789abcdef0123456789abcde\n",
            "0123456789abcdef0123456789abcdef0\n",
        ] {
            assert_eq!(machine_id(refused), None, "{refused:?}");
        }
        let file = std::fs::read_to_string(MACHINE_ID).ok();
        assert_eq!(the_machine_s_id(), file.as_deref().and_then(machine_id));
    }

    /// Verifies: REQ-BUS-163. Technique: fault injection -- a program that
    /// gives a value of another type. Oracle: specification -- the
    /// property's type, described.
    #[test]
    fn a_value_of_another_type_than_its_property_s_is_the_program_s_fault() {
        let mut kept = Kept {
            mistyped: true,
            ..Kept::default()
        };
        let mistyped = Error::Mistyped {
            interface: TEST,
            property: "Count",
            signature: "u",
        };
        let get = call(
            Some(PROPERTIES),
            "Get",
            vec![TEST.word().into(), "Count".into()],
        );
        assert_eq!(
            answer(&object(), &[], &get, &mut kept).map(drop),
            Err(mistyped.clone())
        );
        let all = call(Some(PROPERTIES), "GetAll", vec![TEST.word().into()]);
        assert_eq!(
            answer(&object(), &[], &all, &mut kept).map(drop),
            Err(mistyped.clone())
        );
        let count = SERVED.property("Count").expect("described");
        assert_eq!(
            changed("/a", &SERVED, &[(count, Value::Boolean(true))], &[]).map(drop),
            Err(mistyped.clone())
        );
        assert_eq!(
            mistyped.to_string(),
            "the value given of Count of de.ts13.atomos.Test.Served is not of its type u"
        );
        assert!(matches!(
            changed("no path", &SERVED, &[], &[]),
            Err(Error::Message(_))
        ));
        let refusal = Refusal::unknown_object();
        assert_eq!(
            (refusal.name(), refusal.text()),
            (UNKNOWN_OBJECT, "no object is served at this path")
        );
        let failure = Failure::new(ACCESS_DENIED, "no");
        assert_eq!((failure.name(), failure.text()), (ACCESS_DENIED, "no"));
    }

    /// What a strategy gives a property: its access and a value.
    fn access() -> impl Strategy<Value = Access> {
        proptest::prop_oneof![
            Just(Access::Read),
            Just(Access::Write),
            Just(Access::ReadWrite)
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUS-163. Technique: property over descriptions
        /// and values. Oracle: specification -- `GetAll` holds exactly the
        /// properties that may be read, `Get` each of them, and a `Set` of
        /// one that may be written is what `Get` and `PropertiesChanged`
        /// say after.
        #[test]
        fn get_get_all_set_and_the_signal_agree_with_the_description(
            accesses in proptest::collection::vec(access(), 1..5),
            value in proptest::num::u32::ANY,
        ) {
            const NAMES: [&str; 4] = ["A", "B", "C", "D"];
            let properties: &'static [Property] = Box::leak(
                accesses
                    .iter()
                    .zip(NAMES)
                    .map(|(access, name)| Property::new(name, "u", *access))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let interface: &'static Interface =
                Box::leak(Box::new(Interface::new(TEST, &[], &[], properties)));
            let object = Object::new(&[interface]).expect("described");
            let mut kept = Kept::default();
            for property in properties {
                let written = received(
                    Message::method_call("/a", "Set")
                        .and_then(|call| call.with_interface(PROPERTIES))
                        .and_then(|call| call.with_body(vec![
                            TEST.word().into(),
                            property.name().into(),
                            Value::Variant(Box::new(Value::Uint32(value))),
                        ]))
                        .expect("a call"),
                );
                let set = answer(&object, &[], &written, &mut kept).expect("answered");
                let reply = set.reply.expect("a reply");
                prop_assert_eq!(reply.kind() == Kind::MethodReturn, property.access().writable());
                prop_assert_eq!(set.signal.is_some(), property.access().writable());
                let read = received(
                    Message::method_call("/a", "Get")
                        .and_then(|call| call.with_interface(PROPERTIES))
                        .and_then(|call| call.with_body(vec![TEST.word().into(), property.name().into()]))
                        .expect("a call"),
                );
                let got = answer(&object, &[], &read, &mut kept).expect("answered").reply.expect("a reply");
                prop_assert_eq!(got.kind() == Kind::MethodReturn, property.access().readable());
                if property.access().readable() && property.access().writable() {
                    prop_assert_eq!(
                        got.body().expect("its body"),
                        [Value::Variant(Box::new(Value::Uint32(value)))]
                    );
                }
            }
            let all = received(
                Message::method_call("/a", "GetAll")
                    .and_then(|call| call.with_interface(PROPERTIES))
                    .and_then(|call| call.with_body(vec![TEST.word().into()]))
                    .expect("a call"),
            );
            let all = answer(&object, &[], &all, &mut kept).expect("answered").reply.expect("a reply");
            let readable = properties.iter().filter(|property| property.access().readable()).count();
            prop_assert!(all.body().expect("its body")[0].array().is_some_and(|all| all.items().len() == readable));
        }
    }
}

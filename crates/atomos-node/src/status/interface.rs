// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Status` (decision 0302; its description is
//! `data/de.ts13.atomos.Status.varlink`): every call read into a closed,
//! typed [`Request`] before anything acts on it ([`read`], [`called`]),
//! and the replies it answers with.
//!
//! **Bounds.** A message is at most [`LONGEST`] bytes. A parameter a
//! method does not take, of another type, or naming no category or item of
//! a status, refuses the call with `org.varlink.service.InvalidParameter`;
//! a method the interface does not have, with `MethodNotFound`. What a
//! caller is told is its tier's ([`super::tier`]), after this.

use std::str::FromStr as _;

use atomos_catalogue::status::Category;
use atomos_json::{Map, Value};
use atomos_status::table::{self, ItemId, Spec, Unnamed};
use atomos_status::{Item, Tier};
use atomos_varlink::message::{self, Call, Message, Reply};
use atomos_varlink::service::{self, Failure, Interface};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Status"),
    include_str!(concat!(
        "../../data/",
        atomos_namespace::reverse_domain!("Status"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest message the agent reads, NUL not counted: a call names a
/// category and an item at most.
pub const LONGEST: usize = 4096;

/// Which items a call asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// Every item.
    Whole,
    /// One category's.
    Category(Category),
    /// Every item of one row of the table: a row's identifier up to its
    /// subject.
    Row(&'static Spec),
    /// One item.
    Item(ItemId),
}

impl Selection {
    /// What `category` and `item` select: every item where neither is
    /// given, an item only within the category given with it.
    ///
    /// # Errors
    ///
    /// `InvalidParameter`, naming the parameter that names nothing, or the
    /// item outside the category.
    pub fn of(category: Option<&str>, item: Option<&str>) -> Result<Self, Failure> {
        let category = category
            .map(|word| Category::from_str(word).map_err(|_| invalid("category")))
            .transpose()?;
        // The item's selection, and the row it is of.
        let item = item
            .map(|identifier| match ItemId::read(identifier) {
                Ok(id) => Ok((id.spec(), Self::Item(id))),
                // A row of one item for each subject, by its identifier up
                // to the subject: every item of it.
                Err(Unnamed::Subject { .. }) => table::row(identifier)
                    .filter(|spec| spec.subject.is_some())
                    .map(|spec| (spec, Self::Row(spec)))
                    .ok_or_else(|| invalid("item")),
                Err(_) => Err(invalid("item")),
            })
            .transpose()?;
        match (category, item) {
            (None, None) => Ok(Self::Whole),
            (Some(category), None) => Ok(Self::Category(category)),
            (Some(category), Some((row, _))) if category != row.category => Err(invalid("item")),
            (_, Some((_, item))) => Ok(item),
        }
    }

    /// Whether it selects `item` for a caller of `tier`: an item by its
    /// subject only where the tier sees the subject, a value of its row's
    /// tier -- to a caller below it, asking for one item of a row is asking
    /// for the row, so that what it is told never says whether a subject it
    /// may not see is there.
    #[must_use]
    pub fn holds(&self, item: &Item, tier: Tier) -> bool {
        match self {
            Self::Whole => true,
            Self::Category(category) => item.category() == *category,
            Self::Row(spec) => std::ptr::eq(item.id().spec(), *spec),
            Self::Item(id) if item.seen_by(tier) => item.id() == id,
            Self::Item(id) => std::ptr::eq(item.id().spec(), id.spec()),
        }
    }
}

/// What a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The service interface's.
    Service(Call),
    /// `Get`.
    Get(Selection),
    /// `Subscribe`: the selection, and with `more` each change of it.
    Subscribe(Selection),
    /// `Check`.
    Check,
}

/// A call, read, and how it is to be answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Called {
    /// What it asks.
    pub request: Request,
    /// Whether further replies are wanted.
    pub more: bool,
    /// Whether no reply is wanted.
    pub oneway: bool,
}

atomos_error::error! {
    /// Why a message is no call the interface answers.
    #[derive(Debug)]
    pub enum Error {
        /// It is no Varlink message.
        #[error("the message could not be read")]
        Message(#[source] message::Error),
        /// It is a reply, where calls are answered.
        #[error("a reply came where calls are answered")]
        Reply,
        /// It is a call the interface refuses, with the protocol's error.
        #[error("the call is refused: {0}")]
        Refused(Failure),
    }
}

/// One message, without its NUL, read into the call it is.
///
/// # Errors
///
/// [`Error`], naming what is refused.
pub fn read(input: &[u8]) -> Result<Called, Error> {
    match message::read(input).map_err(Error::Message)? {
        Message::Call(call) => called(&call).map_err(Error::Refused),
        Message::Reply(_) => Err(Error::Reply),
    }
}

/// A parameter of another type, or naming nothing.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// The parameters of `call`, refused where one is not among `known`.
fn parameters<'a>(call: &'a Call, known: &[&str]) -> Result<&'a Map<String, Value>, Failure> {
    match call
        .parameters
        .keys()
        .find(|name| !known.contains(&name.as_str()))
    {
        Some(unknown) => Err(invalid(unknown)),
        None => Ok(&call.parameters),
    }
}

/// The optional string parameter `name` of `fields`: absent, null, or a
/// string.
fn optional<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, Failure> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(invalid(name)),
    }
}

/// The selection of a call of `Get` or `Subscribe`.
fn selection(call: &Call) -> Result<Selection, Failure> {
    let fields = parameters(call, &["category", "item"])?;
    Selection::of(optional(fields, "category")?, optional(fields, "item")?)
}

/// A call, read into the request it is.
///
/// # Errors
///
/// The service interface's [`Failure`]: `InterfaceNotFound`,
/// `MethodNotFound` and `InvalidParameter`.
pub fn called(call: &Call) -> Result<Called, Failure> {
    if call.upgrade {
        return Err(invalid("upgrade"));
    }
    if call.oneway && call.more {
        return Err(invalid("more"));
    }
    let (interface, method) =
        message::split(&call.method).ok_or_else(|| Failure::MethodNotFound(call.method.clone()))?;
    let request = if interface == service::INTERFACE {
        Request::Service(call.clone())
    } else if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    } else {
        match method {
            "Get" => Request::Get(selection(call)?),
            "Subscribe" => Request::Subscribe(selection(call)?),
            "Check" => {
                parameters(call, &[])?;
                Request::Check
            }
            _ => return Err(Failure::MethodNotFound(call.method.clone())),
        }
    };
    Ok(Called {
        request,
        more: call.more,
        oneway: call.oneway,
    })
}

/// The reply of `Get`: `status`, a view.
#[must_use]
pub fn got(status: Value) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("status".to_owned(), status);
    Reply::new(parameters)
}

/// A reply of `Subscribe`: `status`, a view, and the items `changed`.
#[must_use]
pub fn subscribed(status: Value, changed: Vec<String>) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("status".to_owned(), status);
    parameters.insert(
        "changed".to_owned(),
        Value::Array(changed.into_iter().map(Value::String).collect()),
    );
    Reply::new(parameters)
}

/// The reply of `Check`: `status`, a view, and whether it was evaluated
/// for the call.
#[must_use]
pub fn checked(status: Value, checked: bool) -> Reply {
    let mut parameters = Map::new();
    parameters.insert("status".to_owned(), status);
    parameters.insert("checked".to_owned(), Value::Bool(checked));
    Reply::new(parameters)
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::status::Category;
    use atomos_json::{Value, json};
    use atomos_status::table::{self, ItemId};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;

    use super::{Request, Selection, called};

    /// A call of `method` with `parameters`.
    fn call(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("parameters are an object");
        };
        Call {
            method: method.to_owned(),
            parameters,
            ..Call::default()
        }
    }

    /// Verifies: REQ-STATUS-16. Technique: partition -- a call, a reply
    /// and bytes that are no message. Oracle: specification (only a call is
    /// answered).
    #[test]
    fn a_message_is_read_as_a_call_and_nothing_else() {
        let get = call("de.ts13.atomos.Status.Get", json!({"category": "storage"}));
        assert_eq!(
            super::read(&get.json()).expect("a call").request,
            Request::Get(Selection::Category(Category::Storage))
        );
        assert!(matches!(
            super::read(br#"{"parameters": {}}"#),
            Err(super::Error::Reply)
        ));
        assert!(matches!(
            super::read(b"not a message"),
            Err(super::Error::Message(_))
        ));
        assert!(matches!(
            super::read(br#"{"method": "de.ts13.atomos.Status.Forget"}"#),
            Err(super::Error::Refused(_))
        ));
    }

    /// Verifies: REQ-STATUS-16. Technique: partition. Oracle: specification
    /// -- the interface's description.
    #[test]
    fn a_call_names_a_category_an_item_or_a_row_or_nothing() {
        let read = |parameters| called(&call("de.ts13.atomos.Status.Get", parameters));
        assert_eq!(
            read(json!({})).map(|called| called.request),
            Ok(Request::Get(Selection::Whole))
        );
        assert_eq!(
            read(json!({"category": "storage", "item": null})).map(|called| called.request),
            Ok(Request::Get(Selection::Category(Category::Storage)))
        );
        assert_eq!(
            read(json!({"item": "storage.pool.tank"})).map(|called| called.request),
            Ok(Request::Get(Selection::Item(
                ItemId::about(&table::STORAGE_POOL, "tank").expect("a pool")
            )))
        );
        assert_eq!(
            read(json!({"category": "storage", "item": "storage.pool"}))
                .map(|called| called.request),
            Ok(Request::Get(Selection::Row(&table::STORAGE_POOL)))
        );
        assert_eq!(
            read(json!({"item": "time"})).map(|called| called.request),
            Ok(Request::Get(Selection::Item(
                ItemId::of(&table::TIME).expect("one item")
            )))
        );
    }

    /// Verifies: REQ-STATUS-16. Technique: partition, each refusal. Oracle:
    /// the Varlink specification's errors.
    #[test]
    fn a_call_that_names_nothing_or_asks_more_than_the_interface_is_refused() {
        let refused = |method: &str, parameters| called(&call(method, parameters)).err();
        let invalid = |name: &str| Some(Failure::InvalidParameter(name.to_owned()));
        assert_eq!(
            refused("de.ts13.atomos.Status.Get", json!({"category": "weather"})),
            invalid("category")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Get", json!({"item": "weather"})),
            invalid("item")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Get", json!({"item": ""})),
            invalid("item")
        );
        assert_eq!(
            refused(
                "de.ts13.atomos.Status.Get",
                json!({"item": "storage.pool."})
            ),
            invalid("item")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Get", json!({"item": 7})),
            invalid("item")
        );
        assert_eq!(
            refused(
                "de.ts13.atomos.Status.Get",
                json!({"category": "time", "item": "storage.state"})
            ),
            invalid("item")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Get", json!({"items": "time"})),
            invalid("items")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Check", json!({"now": true})),
            invalid("now")
        );
        assert_eq!(
            refused("de.ts13.atomos.Status.Set", json!({})),
            Some(Failure::MethodNotFound(
                "de.ts13.atomos.Status.Set".to_owned()
            ))
        );
        assert_eq!(
            refused("de.ts13.atomos.Power.GetState", json!({})),
            Some(Failure::InterfaceNotFound(
                "de.ts13.atomos.Power".to_owned()
            ))
        );
        let mut both = call("de.ts13.atomos.Status.Subscribe", json!({}));
        both.more = true;
        both.oneway = true;
        assert_eq!(called(&both).err(), invalid("more"));
        let mut upgrade = call("de.ts13.atomos.Status.Get", json!({}));
        upgrade.upgrade = true;
        assert_eq!(called(&upgrade).err(), invalid("upgrade"));
    }
}

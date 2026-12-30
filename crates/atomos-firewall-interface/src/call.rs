// SPDX-License-Identifier: Apache-2.0

//! A call of `de.ts13.atomos.Firewall`: `Change`, the set it names and the
//! elements it adds and takes away ([`Change`]), written ([`call`]) and
//! read ([`read`]).
//!
//! A call is read as strictly as the interface types it, and bounded
//! before the owner judges it: a parameter the method does not take, one
//! missing or of another type refuses the call with `org.varlink.service.
//! InvalidParameter` naming it; a method the interface does not have, with
//! `MethodNotFound`; one of another interface's, with `InterfaceNotFound`.
//! The bounds are the owner's protection, not the kernel's: a set's name
//! of 1 to 64 bytes of letters, digits, `_`, `-` and `.` (the names the
//! firewall module gives a set); between 1 and [`MOST_ELEMENTS`] elements
//! in all; between 1 and [`MOST_VALUES`] texts an element, each of 1 to
//! [`LONGEST_VALUE`] bytes -- the longest a value of a field is written
//! with, an IPv6 address with an IPv4 one in it --; a timeout a number of
//! seconds a 32-bit number holds.

use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call};
use atomos_varlink::service::Failure;

use crate::INTERFACE;

/// The most elements one call adds and takes away together.
pub const MOST_ELEMENTS: usize = 64;

/// The most texts one element has: a key's most fields.
pub const MOST_VALUES: usize = 5;

/// The longest text of a value: `ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255`.
pub const LONGEST_VALUE: usize = 45;

/// The longest name of a set.
pub const LONGEST_SET: usize = 64;

/// The method's name in the interface.
pub const CHANGE: &str = "Change";

/// An element asked for: a text for each field of the set's key, in its
/// order, and how many seconds it stays.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Element {
    /// The texts of its values.
    pub values: Vec<String>,
    /// How many seconds it stays; none for as long as the set keeps it.
    pub timeout: Option<u32>,
}

/// What a call asks: elements added to a set and elements taken from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The set's name.
    pub set: String,
    /// The elements added.
    pub add: Vec<Element>,
    /// The elements taken away.
    pub remove: Vec<Element>,
}

/// The call that asks `change`.
#[must_use]
pub fn call(change: &Change) -> Call {
    let elements = |elements: &[Element]| {
        Value::Array(
            elements
                .iter()
                .map(|element| {
                    let mut object = Map::new();
                    object.insert(
                        "values".to_owned(),
                        Value::Array(
                            element
                                .values
                                .iter()
                                .map(|value| Value::from(value.as_str()))
                                .collect(),
                        ),
                    );
                    if let Some(timeout) = element.timeout {
                        object.insert("timeout".to_owned(), Value::from(timeout));
                    }
                    Value::Object(object)
                })
                .collect(),
        )
    };
    let mut parameters = Map::new();
    parameters.insert("set".to_owned(), Value::from(change.set.as_str()));
    parameters.insert("add".to_owned(), elements(&change.add));
    parameters.insert("remove".to_owned(), elements(&change.remove));
    Call::new(&format!("{INTERFACE}.{CHANGE}"), parameters)
}

/// What `call` asks.
///
/// # Errors
///
/// The [`Failure`] the call is answered with.
pub fn read(call: &Call) -> Result<Change, Failure> {
    let Some((interface, name)) = message::split(&call.method) else {
        return Err(Failure::MethodNotFound(call.method.clone()));
    };
    if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    }
    if name != CHANGE {
        return Err(Failure::MethodNotFound(call.method.clone()));
    }
    let parameters = &call.parameters;
    only(parameters, &["set", "add", "remove"], "")?;
    let set = parameters
        .get("set")
        .and_then(Value::as_str)
        .filter(|set| is_set_name(set))
        .ok_or_else(|| invalid("set"))?
        .to_owned();
    let add = elements(parameters, "add")?;
    let remove = elements(parameters, "remove")?;
    if !(1..=MOST_ELEMENTS).contains(&(add.len() + remove.len())) {
        return Err(invalid(if add.is_empty() { "add" } else { "remove" }));
    }
    Ok(Change { set, add, remove })
}

/// Whether `name` is a set's name the interface carries.
#[must_use]
pub fn is_set_name(name: &str) -> bool {
    (1..=LONGEST_SET).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// The parameter `name` refused.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// `object`'s keys all among `allowed`: the first that is not, refused by
/// its place -- `within` and its name.
fn only(object: &Map<String, Value>, allowed: &[&str], within: &str) -> Result<(), Failure> {
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(invalid(&format!("{within}{key}"))),
        None => Ok(()),
    }
}

/// The elements of the array `name`, each bounded.
fn elements(parameters: &Map<String, Value>, name: &str) -> Result<Vec<Element>, Failure> {
    let list = parameters
        .get(name)
        .and_then(Value::as_array)
        .filter(|list| list.len() <= MOST_ELEMENTS)
        .ok_or_else(|| invalid(name))?;
    list.iter()
        .map(|element| {
            let object = element.as_object().ok_or_else(|| invalid(name))?;
            only(object, &["values", "timeout"], &format!("{name}."))?;
            let values = object
                .get("values")
                .and_then(Value::as_array)
                .filter(|values| (1..=MOST_VALUES).contains(&values.len()))
                .ok_or_else(|| invalid(&format!("{name}.values")))?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .filter(|text| (1..=LONGEST_VALUE).contains(&text.len()))
                        .map(str::to_owned)
                        .ok_or_else(|| invalid(&format!("{name}.values")))
                })
                .collect::<Result<_, _>>()?;
            let timeout = match object.get("timeout") {
                None | Some(Value::Null) => None,
                Some(timeout) => Some(
                    timeout
                        .as_u64()
                        .and_then(|seconds| u32::try_from(seconds).ok())
                        .ok_or_else(|| invalid(&format!("{name}.timeout")))?,
                ),
            };
            Ok(Element { values, timeout })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;
    use proptest::prelude::{any, proptest};

    use super::{Change, Element, LONGEST_VALUE, MOST_ELEMENTS, call, is_set_name, read};

    fn asked(method: &str, parameters: Value) -> Call {
        let Value::Object(parameters) = parameters else {
            panic!("an object");
        };
        Call::new(method, parameters)
    }

    fn element(values: &[&str], timeout: Option<u32>) -> Element {
        Element {
            values: values.iter().map(|value| (*value).to_owned()).collect(),
            timeout,
        }
    }

    const CHANGE: &str = "de.ts13.atomos.Firewall.Change";

    /// Verifies: REQ-FIREWALL-228. Technique: partition. Oracle:
    /// specification, the interface's description.
    /// A change written reads back as itself, with and without timeouts,
    /// adding and taking away.
    #[test]
    fn a_change_written_reads_back_as_itself() {
        let change = Change {
            set: "steer".to_owned(),
            add: vec![element(&["2001:db8::7", "443"], None)],
            remove: vec![element(&["192.0.2.7", "443"], Some(30))],
        };
        let written = call(&change);
        assert_eq!(written.method, CHANGE);
        assert_eq!(read(&written), Ok(change));
    }

    /// Verifies: REQ-FIREWALL-228. Technique: partition. Oracle:
    /// specification, Varlink's own errors.
    /// A method of another interface, or none of this one's, is refused
    /// as Varlink says.
    #[test]
    fn another_interface_or_method_is_refused_as_varlink_says() {
        let parameters = json!({"set": "s", "add": [{"values": ["192.0.2.1"]}], "remove": []});
        assert_eq!(
            read(&asked("de.ts13.atomos.Other.Change", parameters.clone())),
            Err(Failure::InterfaceNotFound(
                "de.ts13.atomos.Other".to_owned()
            ))
        );
        assert_eq!(
            read(&asked("de.ts13.atomos.Firewall.Flush", parameters.clone())),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.Firewall.Flush".to_owned()
            ))
        );
        assert_eq!(
            read(&asked("Change", parameters)),
            Err(Failure::MethodNotFound("Change".to_owned()))
        );
    }

    /// Verifies: REQ-FIREWALL-228. Technique: boundary. Oracle:
    /// specification, the call's bounds.
    /// The bounds: a set's name of 1 to 64 bytes of its characters;
    /// between 1 and 64 elements in all; between 1 and 5 texts an element,
    /// each of 1 to 45 bytes; a timeout a 32-bit number of seconds.
    #[test]
    fn a_call_beyond_its_bounds_is_refused_naming_the_parameter() {
        let refused = |parameters: Value, name: &str| {
            assert_eq!(
                read(&asked(CHANGE, parameters.clone())),
                Err(Failure::InvalidParameter(name.to_owned())),
                "{parameters}"
            );
        };
        let one = json!([{"values": ["192.0.2.1"]}]);
        refused(json!({"set": "", "add": one, "remove": []}), "set");
        refused(json!({"set": "a b", "add": one, "remove": []}), "set");
        refused(
            json!({"set": "s".repeat(65), "add": one, "remove": []}),
            "set",
        );
        refused(json!({"set": 7, "add": one, "remove": []}), "set");
        refused(json!({"set": "s", "add": [], "remove": []}), "add");
        refused(json!({"set": "s", "remove": []}), "add");
        refused(json!({"set": "s", "add": one}), "remove");
        refused(
            json!({"set": "s", "add": one, "remove": [], "flush": true}),
            "flush",
        );
        let many = Value::Array(vec![json!({"values": ["192.0.2.1"]}); MOST_ELEMENTS]);
        refused(json!({"set": "s", "add": many, "remove": one}), "remove");
        let too_many = Value::Array(vec![json!({"values": ["192.0.2.1"]}); MOST_ELEMENTS + 1]);
        refused(json!({"set": "s", "add": too_many, "remove": []}), "add");
        refused(json!({"set": "s", "add": [7], "remove": []}), "add");
        refused(
            json!({"set": "s", "add": [{"values": []}], "remove": []}),
            "add.values",
        );
        refused(
            json!({"set": "s", "add": [{"values": ["1", "2", "3", "4", "5", "6"]}], "remove": []}),
            "add.values",
        );
        refused(
            json!({"set": "s", "add": [{"values": [""]}], "remove": []}),
            "add.values",
        );
        refused(
            json!({"set": "s", "add": [{"values": ["1".repeat(LONGEST_VALUE + 1)]}], "remove": []}),
            "add.values",
        );
        refused(
            json!({"set": "s", "add": [{"values": [7]}], "remove": []}),
            "add.values",
        );
        refused(
            json!({"set": "s", "add": [], "remove": [{"values": ["1"], "timeout": -1}]}),
            "remove.timeout",
        );
        refused(
            json!({"set": "s", "add": [{"values": ["1"], "timeout": 4_294_967_296_u64}], "remove": []}),
            "add.timeout",
        );
        refused(
            json!({"set": "s", "add": [{"values": ["1"], "cause": "x"}], "remove": []}),
            "add.cause",
        );
        // Within them: a name of 64 bytes, 64 elements, five texts of 45
        // bytes, the greatest timeout, a timeout said as none.
        let full = json!({"values": vec!["f".repeat(LONGEST_VALUE); 5], "timeout": u32::MAX});
        let within = json!({
            "set": "s".repeat(64),
            "add": Value::Array(vec![full; MOST_ELEMENTS - 1]),
            "remove": [{"values": ["1"], "timeout": null}],
        });
        let read = read(&asked(CHANGE, within)).expect("within the bounds");
        assert_eq!(read.add.len() + read.remove.len(), MOST_ELEMENTS);
        assert_eq!(read.remove[0].timeout, None);
        assert!(is_set_name("served.dns_tcp.lan-2.6"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-228. Technique: property. Oracle: invariant.
        /// Property: any change within the bounds reads back as itself.
        #[test]
        fn any_change_within_the_bounds_reads_back_as_itself(
            set in "[a-z0-9_.-]{1,64}",
            add in proptest::collection::vec(
                (proptest::collection::vec("[0-9a-f:.]{1,45}", 1..=5), any::<Option<u32>>()),
                0..32,
            ),
            remove in proptest::collection::vec(
                (proptest::collection::vec("[0-9a-f:.]{1,45}", 1..=5), any::<Option<u32>>()),
                1..32,
            ),
        ) {
            let elements = |list: Vec<(Vec<String>, Option<u32>)>| {
                list.into_iter()
                    .map(|(values, timeout)| Element { values, timeout })
                    .collect::<Vec<_>>()
            };
            let change = Change { set, add: elements(add), remove: elements(remove) };
            assert_eq!(read(&call(&change)), Ok(change));
        }
    }
}

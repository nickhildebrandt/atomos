// SPDX-License-Identifier: Apache-2.0

//! The service interface every Varlink service answers,
//! `org.varlink.service`: what the service is and which interfaces it
//! has (`GetInfo`), each interface's description (`GetInterfaceDescription`),
//! and the errors the protocol names for every service ([`Failure`]).
//! `varlinkctl info` and `varlinkctl introspect` ask these.

use atomos_json::{Map, Value, json};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::message::{Call, Reply};

/// The service interface, by its name, the Varlink specification's, and
/// its description, as the specification gives it.
pub const DEFINITION: Interface = Interface::new(
    ReverseDomainName::standard(Standard::Varlink, "org.varlink.service"),
    include_str!("../data/org.varlink.service.varlink"),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// An interface a service serves: its name -- atomos's own, built from
/// its namespace, or a standard's (`atomos-namespace`, decision 0319) --
/// and its description in the Varlink interface definition language,
/// which declares that name. A constant of it is checked as it is
/// compiled, so that what `varlinkctl introspect` shows of an interface is
/// the interface it calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    name: ReverseDomainName,
    description: &'static str,
}

impl Interface {
    /// The interface `name`, described by `description`.
    ///
    /// # Panics
    ///
    /// Where `name` holds an underscore, which Varlink's grammar of an
    /// interface's name does not take, and where `description` does not
    /// declare `name` -- its first line that is neither empty nor a
    /// comment is not `interface` and the name: a programming error, which
    /// in a constant is the compiler's error.
    #[must_use]
    pub const fn new(name: ReverseDomainName, description: &'static str) -> Self {
        assert!(
            !holds_underscore(name.word().as_bytes()),
            "a Varlink interface's name holds no underscore"
        );
        assert!(
            declares(description.as_bytes(), name.word().as_bytes()),
            "a Varlink interface's description declares the name it is served by"
        );
        Self { name, description }
    }

    /// Its name.
    #[must_use]
    pub const fn name(self) -> ReverseDomainName {
        self.name
    }

    /// Its description.
    #[must_use]
    pub const fn description(self) -> &'static str {
        self.description
    }
}

/// Whether `description` declares the interface `name`: its first line
/// that is neither empty nor a comment (`#` to the line's end, after
/// blanks) is the keyword `interface`, blanks and the name, then the
/// line's end, a blank or the description's end.
const fn declares(description: &[u8], name: &[u8]) -> bool {
    let mut index = 0;
    loop {
        index = blanks(description, index);
        if index == description.len() {
            return false;
        }
        match description[index] {
            b'\n' => index += 1,
            b'#' => {
                while index < description.len() && description[index] != b'\n' {
                    index += 1;
                }
            }
            _ => break,
        }
    }
    let keyword: &[u8] = b"interface";
    if !holds(description, index, keyword) {
        return false;
    }
    let after = blanks(description, index + keyword.len());
    if after == index + keyword.len() || !holds(description, after, name) {
        return false;
    }
    let end = after + name.len();
    end == description.len() || matches!(description[end], b'\n' | b'\r' | b' ' | b'\t')
}

/// Whether `name` holds an underscore: a D-Bus name may, a Varlink
/// interface's may not (the Varlink specification's `interface_name`).
const fn holds_underscore(name: &[u8]) -> bool {
    let mut index = 0;
    while index < name.len() {
        if name[index] == b'_' {
            return true;
        }
        index += 1;
    }
    false
}

/// The index of the first byte at or after `index` that is no blank.
const fn blanks(text: &[u8], mut index: usize) -> usize {
    while index < text.len() && matches!(text[index], b' ' | b'\t' | b'\r') {
        index += 1;
    }
    index
}

/// Whether `text` holds `word` at `index`.
const fn holds(text: &[u8], index: usize, word: &[u8]) -> bool {
    if text.len() < index + word.len() {
        return false;
    }
    let mut at = 0;
    while at < word.len() {
        if text[index + at] != word[at] {
            return false;
        }
        at += 1;
    }
    true
}

atomos_error::error! {
    /// An error of the service interface's, said by its name and what it
    /// names.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Failure {
        /// The interface called is not the service's.
        #[error("org.varlink.service.InterfaceNotFound ({0})")]
        InterfaceNotFound(String),
        /// The method called is not its interface's.
        #[error("org.varlink.service.MethodNotFound ({0})")]
        MethodNotFound(String),
        /// The method is its interface's, and the service does not do it.
        #[error("org.varlink.service.MethodNotImplemented ({0})")]
        MethodNotImplemented(String),
        /// A parameter, by its name, that the method does not take as given.
        #[error("org.varlink.service.InvalidParameter ({0})")]
        InvalidParameter(String),
        /// The caller may not call the method.
        #[error("org.varlink.service.PermissionDenied")]
        PermissionDenied,
        /// The method answers only a call that asks for more replies.
        #[error("org.varlink.service.ExpectedMore")]
        ExpectedMore,
    }
}

impl Failure {
    /// The error's name.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::InterfaceNotFound(_) => "org.varlink.service.InterfaceNotFound",
            Self::MethodNotFound(_) => "org.varlink.service.MethodNotFound",
            Self::MethodNotImplemented(_) => "org.varlink.service.MethodNotImplemented",
            Self::InvalidParameter(_) => "org.varlink.service.InvalidParameter",
            Self::PermissionDenied => "org.varlink.service.PermissionDenied",
            Self::ExpectedMore => "org.varlink.service.ExpectedMore",
        }
    }

    /// The error as a reply.
    #[must_use]
    pub fn reply(&self) -> Reply {
        self.clone().into_reply()
    }

    /// The error as a reply, the text it names moved into it, not copied:
    /// a text a caller sent -- the interface it asked for, which may be a
    /// password sent in its place -- is held once, by the reply, for the
    /// reply's writer to wipe.
    #[must_use]
    pub fn into_reply(self) -> Reply {
        let word = self.word();
        let parameters = match self {
            Self::InterfaceNotFound(interface) => one("interface", interface),
            Self::MethodNotFound(method) | Self::MethodNotImplemented(method) => {
                one("method", method)
            }
            Self::InvalidParameter(parameter) => one("parameter", parameter),
            Self::PermissionDenied | Self::ExpectedMore => Map::new(),
        };
        Reply::failed(word, parameters)
    }
}

/// An object of one member, `name`, holding `text`.
fn one(name: &str, text: String) -> Map<String, Value> {
    let mut parameters = Map::new();
    parameters.insert(name.to_owned(), Value::String(text));
    parameters
}

/// `value`'s fields, where it is an object.
fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(object) => object,
        _ => Map::new(),
    }
}

/// Who makes every service of atomos's, as `GetInfo` says it.
pub const VENDOR: &str = "atomos";

/// Where every service of atomos's is described, as `GetInfo` says it: the
/// project's website (`atomos-namespace`, decision 0319).
pub const URL: &str = atomos_namespace::website!();

/// What a service says of itself: of atomos's, by [`VENDOR`], at the exact
/// atomos the program says to `--version` ([`atomos_version::STATED`],
/// decision 0068), described at [`URL`] -- the same for every service, so
/// that only its product and its interfaces are its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    product: String,
    interfaces: &'static [Interface],
}

impl Info {
    /// The service `product` that serves `interfaces`; the service
    /// interface's own is added to them when it answers.
    #[must_use]
    pub fn of(product: &str, interfaces: &'static [Interface]) -> Self {
        Self {
            product: product.to_owned(),
            interfaces,
        }
    }

    /// Whether the service serves the interface named `interface`: one of
    /// its own, never the service interface, which is answered for it.
    #[must_use]
    pub fn serves(&self, interface: &str) -> bool {
        self.interfaces
            .iter()
            .any(|served| served.name() == interface)
    }

    /// The answer to `call`, where it calls the service interface; none
    /// where it calls another.
    #[must_use]
    pub fn answer(&self, call: &Call) -> Option<Reply> {
        let method = call.method.strip_prefix(INTERFACE)?.strip_prefix('.')?;
        Some(match method {
            "GetInfo" => {
                let mut interfaces = vec![INTERFACE.to_owned()];
                interfaces.extend(
                    self.interfaces
                        .iter()
                        .map(|interface| interface.name.word().to_owned()),
                );
                Reply::new(object(json!({
                    "vendor": VENDOR,
                    "product": self.product,
                    "version": atomos_version::STATED,
                    "url": URL,
                    "interfaces": interfaces,
                })))
            }
            "GetInterfaceDescription" => match call.parameters.get("interface") {
                Some(Value::String(interface)) if interface == INTERFACE => {
                    Reply::new(object(json!({ "description": DESCRIPTION })))
                }
                Some(Value::String(interface)) => self
                    .interfaces
                    .iter()
                    .find(|served| served.name == interface.as_str())
                    .map_or_else(
                        || Failure::InterfaceNotFound(interface.clone()).into_reply(),
                        |served| Reply::new(object(json!({ "description": served.description }))),
                    ),
                _ => Failure::InvalidParameter("interface".to_owned()).into_reply(),
            },
            _ => Failure::MethodNotFound(call.method.clone()).into_reply(),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::{Map, Value, json};
    use atomos_namespace::{ReverseDomainName, name};

    use super::{DEFINITION, DESCRIPTION, Failure, INTERFACE, Info, Interface, declares};
    use crate::message::Call;

    const THING: Interface = Interface::new(name!("Thing"), "interface de.ts13.atomos.Thing\n");

    fn info() -> Info {
        Info::of("a test", &[THING])
    }

    fn called(method: &str, parameters: Value) -> Call {
        Call::new(
            method,
            atomos_json::from_value(parameters).expect("an object"),
        )
    }

    /// Verifies: REQ-NAMESPACE-4. Technique: partition, the service
    /// interface and one interface of atomos's. Oracle: specification, the
    /// Varlink specification's `GetInfo`; the vendor, the version and the
    /// address every service of atomos's says alike: the workspace's
    /// `homepage` and what the program says to `--version` (decision 0068).
    #[test]
    fn the_service_says_what_it_is_and_every_interface_it_has() {
        let reply = info()
            .answer(&called("org.varlink.service.GetInfo", json!({})))
            .expect("the service interface's");
        assert_eq!(reply.error, None);
        assert_eq!(
            Value::Object(reply.parameters),
            json!({
                "vendor": "atomos",
                "product": "a test",
                "version": atomos_version::STATED,
                "url": "https://atomos.ts13.de",
                "interfaces": ["org.varlink.service", "de.ts13.atomos.Thing"],
            })
        );
    }

    #[test]
    fn each_interface_is_described_and_another_is_not_found() {
        let described = |interface: Value| {
            info()
                .answer(&called(
                    "org.varlink.service.GetInterfaceDescription",
                    json!({ "interface": interface }),
                ))
                .expect("the service interface's")
        };
        assert_eq!(
            described(json!("de.ts13.atomos.Thing")).parameters["description"],
            "interface de.ts13.atomos.Thing\n"
        );
        assert_eq!(
            described(json!("org.varlink.service")).parameters["description"],
            DESCRIPTION
        );
        let missing = described(json!("org.example.Other"));
        assert_eq!(
            missing.error.as_deref(),
            Some("org.varlink.service.InterfaceNotFound")
        );
        assert_eq!(missing.parameters["interface"], "org.example.Other");
        let invalid = described(json!(1));
        assert_eq!(
            invalid.error.as_deref(),
            Some("org.varlink.service.InvalidParameter")
        );
        assert_eq!(invalid.parameters["parameter"], "interface");
    }

    #[test]
    fn another_interface_s_call_is_not_the_service_s_to_answer() {
        assert_eq!(
            info().answer(&called("de.ts13.atomos.Thing.Get", json!({}))),
            None
        );
        assert_eq!(
            info().answer(&called("org.varlink.serviceX.Get", json!({}))),
            None
        );
        let unknown = info()
            .answer(&called("org.varlink.service.Other", json!({})))
            .expect("the service interface's");
        assert_eq!(
            unknown.error.as_deref(),
            Some("org.varlink.service.MethodNotFound")
        );
        assert_eq!(unknown.parameters["method"], "org.varlink.service.Other");
    }

    #[test]
    fn every_failure_is_its_error_with_its_parameters() {
        for (failure, word, parameters) in [
            (
                Failure::MethodNotImplemented("a.b.C".to_owned()),
                "org.varlink.service.MethodNotImplemented",
                json!({"method": "a.b.C"}),
            ),
            (
                Failure::PermissionDenied,
                "org.varlink.service.PermissionDenied",
                json!({}),
            ),
            (
                Failure::ExpectedMore,
                "org.varlink.service.ExpectedMore",
                json!({}),
            ),
        ] {
            let reply = failure.reply();
            assert!(failure.to_string().starts_with(word), "{failure}");
            assert_eq!(reply.error.as_deref(), Some(word));
            assert_eq!(Value::Object(reply.parameters), parameters);
            assert!(!reply.continues);
        }
        assert_eq!(
            Failure::InvalidParameter("kinds".to_owned()).to_string(),
            "org.varlink.service.InvalidParameter (kinds)"
        );
        assert_eq!(super::object(json!(1)), Map::new());
    }

    #[test]
    fn the_description_is_the_protocol_s_service_interface() {
        assert!(DESCRIPTION.contains("interface org.varlink.service\n"));
        for member in [
            "method GetInfo()",
            "method GetInterfaceDescription(interface: string)",
            "error InterfaceNotFound (interface: string)",
            "error MethodNotFound (method: string)",
            "error MethodNotImplemented (method: string)",
            "error InvalidParameter (parameter: string)",
            "error PermissionDenied ()",
            "error ExpectedMore ()",
        ] {
            assert!(DESCRIPTION.contains(member), "{member}");
        }
    }

    /// Verifies: REQ-NAMESPACE-4. Technique: partition, a standard's
    /// interface and atomos's. Oracle: specification, the Varlink
    /// specification's service interface.
    #[test]
    fn the_service_interface_is_named_by_the_varlink_standard() {
        assert_eq!(INTERFACE, "org.varlink.service");
        assert_eq!(DEFINITION.name(), "org.varlink.service");
        assert!(
            DEFINITION.description().starts_with(
                "# The Varlink Service Interface is provided by every varlink service."
            )
        );
        assert_eq!(THING.name(), name!("Thing"));
        assert_eq!(THING.description(), "interface de.ts13.atomos.Thing\n");
        let made_while_running = Interface::new(
            std::hint::black_box(name!("Thing")),
            std::hint::black_box("# The thing.\ninterface de.ts13.atomos.Thing\n"),
        );
        assert_eq!(made_while_running.name(), THING.name());
    }

    /// Verifies: REQ-NAMESPACE-4. Technique: partition, the description's
    /// head -- comments and blank lines before, blanks around, the name's
    /// end -- every valid and invalid class. Oracle: specification, the
    /// Varlink specification's interface definition.
    #[test]
    fn a_description_declares_its_name_after_its_comments() {
        let name = b"de.ts13.atomos.Thing";
        for declaring in [
            "interface de.ts13.atomos.Thing",
            "interface de.ts13.atomos.Thing\n",
            "# A comment.\n\n  # Another.\ninterface de.ts13.atomos.Thing\n",
            "\r\n\tinterface \t de.ts13.atomos.Thing \n",
            "interface de.ts13.atomos.Thing\r\n",
            "interface de.ts13.atomos.Thing\tmore",
        ] {
            assert!(declares(declaring.as_bytes(), name), "{declaring:?}");
        }
        for refusing in [
            "",
            "# only a comment",
            "# only a comment\n\n",
            "interfacede.ts13.atomos.Thing\n",
            "interface\n",
            "interface de.ts13.atomos.Thin\n",
            "interface de.ts13.atomos.Things\n",
            "interface de.ts13.atomos.Other\n",
            "type Thing ()\ninterface de.ts13.atomos.Thing\n",
            "interfac",
        ] {
            assert!(!declares(refusing.as_bytes(), name), "{refusing:?}");
        }
    }

    /// Verifies: REQ-NAMESPACE-4. Technique: partition, a D-Bus name's
    /// underscore. Oracle: specification, the Varlink specification's
    /// `interface_name`.
    #[test]
    #[should_panic(expected = "a Varlink interface's name holds no underscore")]
    fn a_name_with_an_underscore_is_no_varlink_interface_s() {
        let thing: ReverseDomainName = name!("power_profiles");
        let _ = Interface::new(
            std::hint::black_box(thing),
            "interface de.ts13.atomos.power_profiles\n",
        );
    }

    /// Verifies: REQ-NAMESPACE-4. Technique: partition, a description of
    /// another name. Oracle: specification, decision 0319.
    #[test]
    #[should_panic(
        expected = "a Varlink interface's description declares the name it is served by"
    )]
    fn a_description_of_another_name_is_a_programming_error() {
        let description: &'static str = "interface org.example.Thing\n";
        let thing: ReverseDomainName = name!("Thing");
        let _ = Interface::new(thing, std::hint::black_box(description));
    }
}

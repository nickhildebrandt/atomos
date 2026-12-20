// SPDX-License-Identifier: Apache-2.0

//! The service interface every Varlink service answers,
//! `org.varlink.service`: what the service is and which interfaces it
//! has (`GetInfo`), each interface's description (`GetInterfaceDescription`),
//! and the errors the protocol names for every service ([`Failure`]).
//! `varlinkctl info` and `varlinkctl introspect` ask these.

use serde_json::{Map, Value, json};

use crate::message::{Call, Reply};

/// The interface's name.
pub const INTERFACE: &str = "org.varlink.service";

/// Its description, as the protocol's specification gives it.
pub const DESCRIPTION: &str = include_str!("../data/org.varlink.service.varlink");

/// An error of the service interface's, said by its name and what it
/// names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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
        let parameters = match self {
            Self::InterfaceNotFound(interface) => json!({ "interface": interface }),
            Self::MethodNotFound(method) | Self::MethodNotImplemented(method) => {
                json!({ "method": method })
            }
            Self::InvalidParameter(parameter) => json!({ "parameter": parameter }),
            Self::PermissionDenied | Self::ExpectedMore => json!({}),
        };
        Reply::failed(self.word(), object(parameters))
    }
}

/// `value`'s fields, where it is an object.
fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(object) => object,
        _ => Map::new(),
    }
}

/// What a service says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Who made it.
    pub vendor: String,
    /// What it is.
    pub product: String,
    /// Its version.
    pub version: String,
    /// Where it is described.
    pub url: String,
    /// Its interfaces, each by its name and its description; the service
    /// interface's own is added.
    pub interfaces: Vec<(String, String)>,
}

impl Info {
    /// The answer to `call`, where it calls the service interface; none
    /// where it calls another.
    #[must_use]
    pub fn answer(&self, call: &Call) -> Option<Reply> {
        let method = call.method.strip_prefix(INTERFACE)?.strip_prefix('.')?;
        Some(match method {
            "GetInfo" => {
                let mut interfaces = vec![INTERFACE.to_owned()];
                interfaces.extend(self.interfaces.iter().map(|(name, _)| name.clone()));
                Reply::new(object(json!({
                    "vendor": self.vendor,
                    "product": self.product,
                    "version": self.version,
                    "url": self.url,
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
                    .find(|(name, _)| name == interface)
                    .map_or_else(
                        || Failure::InterfaceNotFound(interface.clone()).reply(),
                        |(_, description)| {
                            Reply::new(object(json!({ "description": description })))
                        },
                    ),
                _ => Failure::InvalidParameter("interface".to_owned()).reply(),
            },
            _ => Failure::MethodNotFound(call.method.clone()).reply(),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::{DESCRIPTION, Failure, Info};
    use crate::message::Call;

    fn info() -> Info {
        Info {
            vendor: "atomos".to_owned(),
            product: "a test".to_owned(),
            version: "0.1.0".to_owned(),
            url: "the url".to_owned(),
            interfaces: vec![(
                "org.example.Thing".to_owned(),
                "interface org.example.Thing\n".to_owned(),
            )],
        }
    }

    fn called(method: &str, parameters: Value) -> Call {
        Call::new(
            method,
            serde_json::from_value(parameters).expect("an object"),
        )
    }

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
                "version": "0.1.0",
                "url": "the url",
                "interfaces": ["org.varlink.service", "org.example.Thing"],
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
            described(json!("org.example.Thing")).parameters["description"],
            "interface org.example.Thing\n"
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
            info().answer(&called("org.example.Thing.Get", json!({}))),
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
}

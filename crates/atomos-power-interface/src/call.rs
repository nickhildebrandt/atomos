// SPDX-License-Identifier: Apache-2.0

//! The calls of `de.ts13.atomos.Power`: every call read into a closed,
//! typed [`Request`] before the service acts on it ([`read`], [`called`]),
//! and the subscription a reader asks for ([`subscribe`]).
//!
//! **Bounds.** A message is at most [`LONGEST`](crate::LONGEST) bytes; an
//! application's name is at most [`APPLICATION`] bytes of a D-Bus name's
//! characters, and a reason at most [`REASON`] bytes of text without
//! control characters: both are shown to the person as they came. A
//! parameter a method does not take, or one of another type, refuses the
//! call with `org.varlink.service.InvalidParameter`; a method the interface
//! does not have, with `MethodNotFound`. Who may change the profile is the
//! service's, after this.

use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::{self, Failure};

use crate::INTERFACE;
use crate::profile::Profile;

/// The longest name of an application holding a profile, in bytes.
pub const APPLICATION: usize = 255;

/// The longest reason of a hold, in bytes.
pub const REASON: usize = 256;

/// The call `Subscribe` asks with: the state, and with `more` the state
/// again at every change of it.
#[must_use]
pub fn subscribe() -> Call {
    let mut call = Call::new(
        atomos_namespace::reverse_domain!("Power", "Subscribe"),
        Map::new(),
    );
    call.more = true;
    call
}

/// What a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The service interface's.
    Service(Call),
    /// `GetState`.
    State,
    /// `Subscribe`: the state, and with `more` each change of it.
    Subscribe,
    /// `SetProfile`: a person's choice.
    SetProfile(Profile),
    /// `HoldProfile`: a program's hold, as long as the call lasts.
    HoldProfile {
        /// The profile.
        profile: Profile,
        /// The program, as it names itself.
        application: String,
        /// Why, for the person.
        reason: String,
    },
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

/// Why a message is no call the interface answers.
#[derive(Debug, thiserror::Error)]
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

/// A parameter of another type or out of bounds.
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

/// The string parameter `name` of `fields`, held to `fits`.
fn text<'a>(
    fields: &'a Map<String, Value>,
    name: &str,
    fits: impl Fn(&str) -> bool,
) -> Result<&'a str, Failure> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| fits(value))
        .ok_or_else(|| invalid(name))
}

/// The profile parameter of `fields`.
fn profile(fields: &Map<String, Value>) -> Result<Profile, Failure> {
    text(fields, "profile", |_| true)?
        .parse()
        .map_err(|_| invalid("profile"))
}

/// Whether `name` is an application's name as a D-Bus name is made:
/// letters, digits, `.`, `_` and `-`, one at least.
fn is_application(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= APPLICATION
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// Whether `character` is not shown as itself, or breaks the line: every
/// character of Unicode 16's general categories Cf (format), Zl and Zp
/// (line and paragraph separator), and of its property
/// `Default_Ignorable_Code_Point` (DerivedCoreProperties.txt) -- the
/// bidirectional controls, invisible joiners, the Hangul fillers, the
/// variation selectors and the tag characters -- by which a reason could
/// pass for another program's or take more lines than it shows.
fn is_format(character: char) -> bool {
    matches!(
        character,
        // Cf and Default_Ignorable_Code_Point, in order.
        '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            // Zl and Zp.
            | '\u{2028}'..='\u{2029}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// Whether `reason` is a reason shown as it came: text, no control or
/// format character, one character at least.
fn is_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= REASON
        && !reason
            .chars()
            .any(|character| character.is_control() || is_format(character))
}

/// A call, read into the request it is.
///
/// # Errors
///
/// The service interface's [`Failure`]: `InterfaceNotFound`,
/// `MethodNotFound`, `InvalidParameter`, and `ExpectedMore` for a hold
/// that would end with its own reply.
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
            "GetState" => {
                parameters(call, &[])?;
                Request::State
            }
            "Subscribe" => {
                parameters(call, &[])?;
                Request::Subscribe
            }
            "SetProfile" => Request::SetProfile(profile(parameters(call, &["profile"])?)?),
            "HoldProfile" => {
                let fields = parameters(call, &["profile", "application", "reason"])?;
                if !call.more {
                    return Err(Failure::ExpectedMore);
                }
                Request::HoldProfile {
                    profile: profile(fields)?,
                    application: text(fields, "application", is_application)?.to_owned(),
                    reason: text(fields, "reason", is_reason)?.to_owned(),
                }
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

#[cfg(test)]
mod tests {
    use atomos_json::json;
    use atomos_varlink::service::Failure;
    use proptest::prelude::*;

    use super::{
        APPLICATION, Called, Error, REASON, Request, is_application, is_reason, read, subscribe,
    };
    use crate::profile::Profile;

    #[test]
    fn an_application_is_named_as_a_d_bus_name_is() {
        assert!(is_application("org.gnome.Builder"));
        assert!(is_application("steam_app-1"));
        assert!(!is_application(""));
        assert!(!is_application("a b"));
        assert!(!is_application(&"a".repeat(256)));
    }

    #[test]
    fn a_reason_is_text_without_control_characters() {
        assert!(is_reason("Ein Spiel l\u{e4}uft"));
        assert!(!is_reason(""));
        assert!(!is_reason("two\nlines"));
        assert!(!is_reason(&"x".repeat(257)));
        for format in [
            '\u{202e}',
            '\u{2066}',
            '\u{200b}',
            '\u{feff}',
            '\u{ad}',
            // Past the first list: the separators of lines and paragraphs,
            // a tag character, a Hangul filler, variation selectors, an
            // Arabic number sign and an Egyptian format control.
            '\u{2028}',
            '\u{2029}',
            '\u{e0041}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{600}',
            '\u{13430}',
        ] {
            assert!(!is_reason(&format!("a{format}b")), "{format:?}");
        }
    }

    /// The request `message` reads as, or why it is refused.
    fn refusal(message: &str) -> Failure {
        match read(message.as_bytes()) {
            Err(Error::Refused(failure)) => failure,
            other => panic!("{message} was not refused: {other:?}"),
        }
    }

    /// Verifies: REQ-POWER-12. Technique: partition. Oracle:
    /// specification, the description's methods and their parameters.
    #[test]
    fn each_method_is_read_into_its_request() {
        assert_eq!(
            read(br#"{"method":"de.ts13.atomos.Power.GetState"}"#).ok(),
            Some(Called {
                request: Request::State,
                more: false,
                oneway: false
            })
        );
        assert_eq!(
            read(br#"{"method":"de.ts13.atomos.Power.Subscribe","more":true}"#)
                .ok()
                .map(|called| (called.request, called.more)),
            Some((Request::Subscribe, true))
        );
        assert_eq!(
            read(br#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":"power-saver"},"oneway":true}"#)
                .ok()
                .map(|called| (called.request, called.oneway)),
            Some((Request::SetProfile(Profile::PowerSaver), true))
        );
        assert_eq!(
            read(
                br#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"org.gnome.Builder","reason":"building"}}"#
            )
            .ok()
            .map(|called| called.request),
            Some(Request::HoldProfile {
                profile: Profile::Performance,
                application: "org.gnome.Builder".to_owned(),
                reason: "building".to_owned()
            })
        );
        assert!(matches!(
            read(br#"{"method":"org.varlink.service.GetInfo"}"#).map(|called| called.request),
            Ok(Request::Service(_))
        ));
    }

    /// Verifies: REQ-POWER-12. Technique: partition. Oracle:
    /// specification, the description's methods and their parameters.
    #[test]
    fn every_other_message_is_refused_with_the_protocol_s_error() {
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.GetState","parameters":{"x":1}}"#),
            Failure::InvalidParameter("x".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.Subscribe","parameters":{"x":1}}"#),
            Failure::InvalidParameter("x".to_owned())
        );
        assert_eq!(
            refusal(
                r#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":"turbo"}}"#
            ),
            Failure::InvalidParameter("profile".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":3}}"#),
            Failure::InvalidParameter("profile".to_owned())
        );
        assert_eq!(
            refusal(
                r#"{"method":"de.ts13.atomos.Power.HoldProfile","parameters":{"profile":"performance","application":"a","reason":"b"}}"#
            ),
            Failure::ExpectedMore
        );
        assert_eq!(
            refusal(
                r#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"a b","reason":"b"}}"#
            ),
            Failure::InvalidParameter("application".to_owned())
        );
        assert_eq!(
            refusal(
                r#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"a","reason":""}}"#
            ),
            Failure::InvalidParameter("reason".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.Overclock"}"#),
            Failure::MethodNotFound("de.ts13.atomos.Power.Overclock".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"org.example.Other.Call"}"#),
            Failure::InterfaceNotFound("org.example.Other".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.GetState","upgrade":true}"#),
            Failure::InvalidParameter("upgrade".to_owned())
        );
        assert_eq!(
            refusal(r#"{"method":"de.ts13.atomos.Power.Subscribe","more":true,"oneway":true}"#),
            Failure::InvalidParameter("more".to_owned())
        );
        let reply = read(br#"{"parameters":{}}"#);
        assert!(matches!(reply, Err(Error::Reply)));
        assert_eq!(
            reply.map_or_else(|error| atomos_error::said(&error), |_| String::new()),
            "a reply came where calls are answered"
        );
        let garbage = read(b"profile");
        assert!(matches!(garbage, Err(Error::Message(_))));
        assert!(
            garbage
                .map_or_else(|error| atomos_error::said(&error), |_| String::new())
                .starts_with("the message could not be read: ")
        );
        assert_eq!(
            atomos_error::said(&Error::Refused(Failure::ExpectedMore)),
            "the call is refused: org.varlink.service.ExpectedMore"
        );
    }

    #[test]
    fn the_subscription_a_reader_asks_is_read_by_the_service_as_one() {
        let called = read(&subscribe().json()).expect("read");
        assert_eq!(called.request, Request::Subscribe);
        assert!(called.more);
        assert!(!called.oneway);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-POWER-13. Technique: property -- any name and
        /// reason. Oracle: specification, a hold's bounds.
        #[test]
        fn a_hold_is_read_only_within_its_bounds(
            application in "[A-Za-z0-9._ -]{0,300}",
            reason in "\\PC{0,300}",
        ) {
            let message = json!({
                "method": "de.ts13.atomos.Power.HoldProfile",
                "more": true,
                "parameters": {"profile": "power-saver", "application": application, "reason": reason},
            })
            .to_string();
            match read(message.as_bytes()) {
                Ok(Called { request: Request::HoldProfile { application: read_application, reason: read_reason, .. }, .. }) => {
                    prop_assert!(!read_application.is_empty() && read_application.len() <= APPLICATION);
                    prop_assert!(!read_application.contains(' '));
                    prop_assert!(!read_reason.is_empty() && read_reason.len() <= REASON);
                    prop_assert_eq!(read_application, application);
                    prop_assert_eq!(read_reason, reason);
                }
                Err(Error::Refused(Failure::InvalidParameter(parameter))) => {
                    prop_assert!(parameter == "application" || parameter == "reason");
                }
                other => prop_assert!(false, "{other:?}"),
            }
        }
    }
}

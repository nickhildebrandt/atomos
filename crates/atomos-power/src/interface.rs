// SPDX-License-Identifier: Apache-2.0

//! The interface `de.ts13.atomos.Power` (decision 0202; its description is
//! `data/de.ts13.atomos.Power.varlink`): every call read into a closed, typed
//! [`Request`] before anything acts on it ([`read`], [`called`]), and the
//! state the service says written as the interface carries it
//! ([`State::wire`]).
//!
//! **Bounds.** A message is at most [`LONGEST`] bytes; an application's
//! name is at most [`APPLICATION`] bytes of a D-Bus name's characters, and
//! a reason at most [`REASON`] bytes of text without control characters:
//! both are shown to the person as they came. A parameter a method does
//! not take, or one of another type, refuses the call with
//! `org.varlink.service.InvalidParameter`; a method the interface does not
//! have, with `MethodNotFound`. Who may change the profile is
//! [`crate::server`]'s, after this.

use atomos_json::{Map, Value, json};
use atomos_varlink::message::{self, Call, Message, Reply};
use atomos_varlink::service::{self, Failure, Interface};

use crate::gauge::Gauged;
use crate::machine::Degraded;
use crate::policy::{Battery as Held, Policy, Refused};
use crate::profile::Profile;
use crate::row::{Applied, Outcome};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Power"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Power"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest message the service reads, NUL not counted.
pub const LONGEST: usize = 4096;

/// The longest name of an application holding a profile, in bytes.
pub const APPLICATION: usize = 255;

/// The longest reason of a hold, in bytes.
pub const REASON: usize = 256;

/// The error a choice or a hold of a profile the hardware does not offer
/// is answered with.
pub const NOT_OFFERED: &str = atomos_namespace::reverse_domain!("Power", "ProfileNotOffered");

/// The error a hold of `balanced` is answered with.
pub const NOT_HELD: &str = atomos_namespace::reverse_domain!("Power", "ProfileNotHeld");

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
/// character of Unicode 18.0's general categories Cf (format), Zl and Zp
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

/// A refusal of the policy's, as the interface's error.
#[must_use]
pub fn refusal(refused: Refused) -> Reply {
    let (error, profile) = match refused {
        Refused::NotOffered(profile) => (NOT_OFFERED, profile),
        Refused::NotHeld(profile) => (NOT_HELD, profile),
    };
    let mut parameters = Map::new();
    parameters.insert("profile".to_owned(), json!(profile.word()));
    Reply::failed(error, parameters)
}

/// What the service says of the machine's power.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State(pub Value);

impl State {
    /// The state of `policy` -- on mains or on battery, and whether a
    /// supply from outside is online beside it ([`crate::supply::Supply`]),
    /// with what holds performance back and the settings last written,
    /// `applied`, that did not read back as written; `defaults` where the
    /// machine's own settings stand, as the service found them: on mains,
    /// nothing kept or held; `powering_off` where the empty battery's
    /// action is under way ([`crate::critical`]), which the session warns
    /// of; and what the batteries' fuel gauge says of them, `gauged`
    /// ([`crate::gauge`]): their limit, whether they are held at it, and
    /// the seconds until empty and until full.
    ///
    /// A hold is told by its profile, application and reason, not by its
    /// holder's user: anyone may read the state, as anyone may read
    /// power-profiles-daemon's, which tells no user either.
    #[must_use]
    pub fn of(
        policy: &Policy,
        degraded: &[Degraded],
        applied: &[Applied],
        defaults: bool,
        powering_off: bool,
        gauged: &Gauged,
    ) -> Self {
        let supply = policy.supply();
        let unmet: Vec<Value> = applied
            .iter()
            .filter(|applied| !applied.met())
            .map(|applied| {
                json!({
                    "place": applied.setting.place.display().to_string(),
                    "wanted": applied.setting.value,
                    "read": match &applied.outcome {
                        Outcome::Unmet(read) => Some(read.as_str()),
                        Outcome::Met | Outcome::Failed(_) => None,
                    },
                })
            })
            .collect();
        let mut state = json!({
            "defaults": defaults,
            "profile": policy.active().word(),
            "chosen": policy.chosen().word(),
            "profiles": policy.offered().iter().map(|profile| profile.word()).collect::<Vec<_>>(),
            "holds": policy.holds().values().map(|hold| json!({
                "profile": hold.profile.word(),
                "application": hold.application,
                "reason": hold.reason,
            })).collect::<Vec<_>>(),
            "lowBattery": policy.battery() == Held::Held,
            "poweringOff": powering_off,
            "degraded": degraded.iter().map(|degraded| degraded.word()).collect::<Vec<_>>(),
            "mains": supply.mains,
            "outside": supply.outside,
            "unmet": unmet,
        });
        if let (Some(battery), Value::Object(fields)) = (supply.battery, &mut state) {
            let mut wired = Map::new();
            if let Some(percent) = battery.percent {
                wired.insert("percent".to_owned(), json!(percent));
            }
            wired.insert("charging".to_owned(), json!(battery.charging));
            wired.insert("held".to_owned(), json!(gauged.held));
            if let Some(limit) = gauged.limit {
                wired.insert("limit".to_owned(), json!(limit));
            }
            for (name, time) in [("toEmpty", gauged.to_empty), ("toFull", gauged.to_full)] {
                if let Some(time) = time {
                    wired.insert(name.to_owned(), json!(seconds(time)));
                }
            }
            fields.insert("battery".to_owned(), Value::Object(wired));
        }
        Self(state)
    }

    /// The state as the reply of `GetState` and `Subscribe` carries it.
    #[must_use]
    pub fn wire(&self) -> Reply {
        let mut parameters = Map::new();
        parameters.insert("state".to_owned(), self.0.clone());
        Reply::new(parameters)
    }
}

/// `time` in whole seconds, as the interface's `int` carries them: at most
/// `i64::MAX`.
fn seconds(time: std::time::Duration) -> i64 {
    i64::try_from(time.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{is_application, is_reason, seconds};

    #[test]
    fn a_time_is_carried_in_whole_seconds_within_the_interface_s_int() {
        assert_eq!(seconds(Duration::from_millis(5_999)), 5);
        assert_eq!(seconds(Duration::from_secs(u64::MAX)), i64::MAX);
    }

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
}

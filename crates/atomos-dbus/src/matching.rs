// SPDX-License-Identifier: Apache-2.0

//! Match rules: what a connection asks the bus to send it (`AddMatch`,
//! "Match Rules" of the D-Bus Specification 0.43), read, written in one
//! canonical form, and held to a message.
//!
//! A rule is `key='value'` pairs apart by `,`, every key at most once:
//! `type`, `sender`, `interface`, `member`, `path`, `path_namespace`,
//! `destination`, `arg0` to `arg63`, `arg0path` to `arg63path`,
//! `arg0namespace` and `eavesdrop` -- and each argument once, by whichever
//! of its keys: `arg1` and `arg1path` together, or `arg0` and
//! `arg0namespace`, are refused as `dbus-daemon` refuses them. A value is quoted with `'`; inside the
//! quotes every byte stands for itself, and outside them `\'` is an
//! apostrophe -- the only escape there is (`dbus-daemon`'s
//! `bus_match_rule_parse`).
//!
//! What a value is held to: `type` one of the four kinds, `sender` and
//! `destination` bus names, `interface` and `member` their grammars,
//! `path` and `path_namespace` object paths, and never both,
//! `arg0namespace` a namespace of bus names, `eavesdrop` `true` or `false`.
//! Whether a bus lets a connection eavesdrop is the bus's to decide; the
//! rule only says that it asks.
//!
//! [`MatchRule::matches`] holds a message to the rule as the spec says,
//! comparing the sender as the message names it: a broker that knows the
//! owner of a well-known name resolves it first.

use std::collections::BTreeMap;
use std::fmt;

use crate::message::{Argument as MessageArgument, Kind, Message};
use crate::names::{self, BusName, InterfaceName, MemberName, ObjectPath};

/// The highest argument a rule may name, `arg63`.
pub const HIGHEST_ARGUMENT: u8 = 63;

atomos_error::error! {
    /// Why a text is no match rule.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It breaks the grammar.
        #[error("{text:?} is no match rule: {why}")]
        Malformed {
            /// The rule.
            text: String,
            /// What of the grammar it breaks.
            why: String,
        },
        /// A value that breaks its name's grammar.
        #[error("a value of the match rule breaks its grammar")]
        Name(#[source] names::Error),
    }
}

/// A match rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct MatchRule {
    kind: Option<Kind>,
    sender: Option<BusName>,
    interface: Option<InterfaceName>,
    member: Option<MemberName>,
    path: Option<ObjectPath>,
    path_namespace: Option<ObjectPath>,
    destination: Option<BusName>,
    arguments: BTreeMap<u8, Argument>,
    eavesdrop: Option<bool>,
}

/// What a rule asks of one argument of a message's body.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Argument {
    /// `argN`: a text, this one.
    Text(String),
    /// `argNpath`: a text or a path that is this, or below or above it
    /// where the one above ends with `/`.
    Path(String),
    /// `arg0namespace`: a bus name in this namespace.
    Namespace(String),
}

/// The error a malformed rule `text` is, for `why`.
fn malformed(text: &str, why: impl Into<String>) -> Error {
    Error::Malformed {
        text: text.to_owned(),
        why: why.into(),
    }
}

impl MatchRule {
    /// The rule that matches every message.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The rule, matching messages of `kind` alone.
    #[must_use]
    pub const fn kind(mut self, kind: Kind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// The rule, matching messages from `sender` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no bus name.
    pub fn sender(mut self, sender: &str) -> Result<Self, Error> {
        self.sender = Some(BusName::read(sender).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages of `interface` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no interface's name.
    pub fn interface(mut self, interface: &str) -> Result<Self, Error> {
        self.interface = Some(InterfaceName::read(interface).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages of `member` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no member's name.
    pub fn member(mut self, member: &str) -> Result<Self, Error> {
        self.member = Some(MemberName::read(member).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages of the object at `path` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no object path; [`Error::Malformed`]
    /// where the rule has a `path_namespace`.
    pub fn path(mut self, path: &str) -> Result<Self, Error> {
        if self.path_namespace.is_some() {
            return Err(malformed(
                path,
                "path and path_namespace exclude each other",
            ));
        }
        self.path = Some(ObjectPath::read(path).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages of the objects at or below `path` alone.
    ///
    /// # Errors
    ///
    /// As [`MatchRule::path`], the other way round.
    pub fn path_namespace(mut self, path: &str) -> Result<Self, Error> {
        if self.path.is_some() {
            return Err(malformed(
                path,
                "path and path_namespace exclude each other",
            ));
        }
        self.path_namespace = Some(ObjectPath::read(path).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages to `destination` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no bus name.
    pub fn destination(mut self, destination: &str) -> Result<Self, Error> {
        self.destination = Some(BusName::read(destination).map_err(Error::Name)?);
        Ok(self)
    }

    /// The rule, matching messages whose argument `index` is the text
    /// `value` alone (`argN`).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] past [`HIGHEST_ARGUMENT`], or for an index the
    /// rule names already.
    pub fn argument(self, index: u8, value: &str) -> Result<Self, Error> {
        self.with_argument(index, Argument::Text(value.to_owned()))
    }

    /// The rule, matching messages whose argument `index` is a text or a
    /// path that is `value`, or is below it or above it where the one
    /// above ends with `/` (`argNpath`).
    ///
    /// # Errors
    ///
    /// As [`MatchRule::argument`].
    pub fn argument_path(self, index: u8, value: &str) -> Result<Self, Error> {
        self.with_argument(index, Argument::Path(value.to_owned()))
    }

    /// The rule, matching messages whose first argument is a bus name in
    /// the namespace `namespace` (`arg0namespace`).
    ///
    /// # Errors
    ///
    /// [`Error::Name`] where it is no namespace of bus names, and as
    /// [`MatchRule::argument`].
    pub fn argument0_namespace(self, namespace: &str) -> Result<Self, Error> {
        names::namespace(namespace).map_err(Error::Name)?;
        self.with_argument(0, Argument::Namespace(namespace.to_owned()))
    }

    /// The rule, saying whether it asks for messages to others too.
    #[must_use]
    pub const fn eavesdrop(mut self, eavesdrop: bool) -> Self {
        self.eavesdrop = Some(eavesdrop);
        self
    }

    /// Whether the rule asks for messages to others too: `eavesdrop='true'`.
    #[must_use]
    pub fn asks_to_eavesdrop(&self) -> bool {
        self.eavesdrop == Some(true)
    }

    /// The rule, asking `argument` of the argument `index`: held to the
    /// rule's limits, and to its naming each argument once.
    fn with_argument(mut self, index: u8, argument: Argument) -> Result<Self, Error> {
        let (Argument::Text(value) | Argument::Path(value) | Argument::Namespace(value)) =
            &argument;
        if index > HIGHEST_ARGUMENT {
            return Err(malformed(value, format!("arg{index} is past arg63")));
        }
        if self.arguments.contains_key(&index) {
            return Err(malformed(value, format!("arg{index} is there twice")));
        }
        self.arguments.insert(index, argument);
        Ok(self)
    }

    /// The rule `text` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it breaks the grammar, a key is unknown or there
    /// twice, or a value breaks its own.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut rule = Self::new();
        let mut keys: Vec<String> = Vec::new();
        for (key, value) in pairs(text)? {
            if keys.contains(&key) {
                return Err(malformed(text, format!("the key {key} is there twice")));
            }
            // A refusal of the builder's says its value; the rule's says it
            // whole.
            rule = rule.with(text, &key, &value).map_err(|error| match error {
                Error::Malformed { why, .. } => malformed(text, why),
                Error::Name(error) => Error::Name(error),
            })?;
            keys.push(key);
        }
        Ok(rule)
    }

    /// The rule with `key` set to `value`, of the rule `text`.
    fn with(self, text: &str, key: &str, value: &str) -> Result<Self, Error> {
        match key {
            "type" => {
                let kind = [
                    Kind::Signal,
                    Kind::MethodCall,
                    Kind::MethodReturn,
                    Kind::Error,
                ]
                .into_iter()
                .find(|kind| kind.word() == value)
                .ok_or_else(|| malformed(text, format!("{value:?} is no message's type")))?;
                Ok(self.kind(kind))
            }
            "sender" => self.sender(value),
            "interface" => self.interface(value),
            "member" => self.member(value),
            "path" => self.path(value),
            "path_namespace" => self.path_namespace(value),
            "destination" => self.destination(value),
            "arg0namespace" => self.argument0_namespace(value),
            "eavesdrop" => match value {
                "true" => Ok(self.eavesdrop(true)),
                "false" => Ok(self.eavesdrop(false)),
                _ => Err(malformed(text, "eavesdrop is true or false")),
            },
            _ => {
                let unknown = || malformed(text, format!("no key is named {key}"));
                let number = key.strip_prefix("arg").ok_or_else(unknown)?;
                let (digits, path) = match number.strip_suffix("path") {
                    Some(digits) => (digits, true),
                    None => (number, false),
                };
                // Decimal, without a leading nought but for 0 itself.
                if digits.is_empty()
                    || !digits.bytes().all(|byte| byte.is_ascii_digit())
                    || (digits.len() > 1 && digits.starts_with('0'))
                {
                    return Err(unknown());
                }
                let index = digits.parse::<u8>().map_err(|_| unknown())?;
                if path {
                    self.argument_path(index, value)
                } else {
                    self.argument(index, value)
                }
            }
        }
    }

    /// The sender the rule names, if it names one: a unique name, or a
    /// well-known name whose owner a bus resolves.
    #[must_use]
    pub const fn of_sender(&self) -> Option<&BusName> {
        self.sender.as_ref()
    }

    /// Whether `message` is one the rule matches, its sender as the
    /// message names it.
    #[must_use]
    pub fn matches(&self, message: &Message) -> bool {
        self.matches_from(message, |name| {
            message.sender().is_some_and(|sender| sender == name)
        })
    }

    /// Whether `message` is one the rule matches, where `is_sender` says
    /// whether a name is its sender's: a bus answers for the well-known
    /// names the sender owns, as the spec has a rule's `sender` match "the
    /// unique name of the owner" of a well-known name.
    #[must_use]
    pub fn matches_from(&self, message: &Message, is_sender: impl Fn(&BusName) -> bool) -> bool {
        let equal = |wanted: Option<&str>, found: Option<&str>| match wanted {
            Some(wanted) => found == Some(wanted),
            None => true,
        };
        self.kind.is_none_or(|kind| kind == message.kind())
            && self.sender.as_ref().is_none_or(&is_sender)
            && equal(
                self.interface.as_deref(),
                message.interface().map(|name| &**name),
            )
            && equal(self.member.as_deref(), message.member().map(|name| &**name))
            && equal(self.path.as_deref(), message.path().map(|path| &**path))
            && equal(
                self.destination.as_deref(),
                message.destination().map(|name| &**name),
            )
            && self
                .path_namespace
                .as_ref()
                .is_none_or(|namespace| message.path().is_some_and(|path| namespace.contains(path)))
            // The body last, and only for a rule that names an argument:
            // a message the header already tells apart is not looked into,
            // and one that is, is read in place, not decoded. A body that
            // breaks the rules has no argument a rule can match.
            && self.arguments.iter().all(|(index, wanted)| {
                let found = message.argument(usize::from(*index));
                match wanted {
                    Argument::Text(wanted) => {
                        matches!(found, Some(MessageArgument::Text(found)) if found == wanted)
                    }
                    Argument::Path(wanted) => matches!(
                        found,
                        Some(MessageArgument::Text(found) | MessageArgument::Path(found))
                            if path_related(wanted, found)
                    ),
                    Argument::Namespace(namespace) => matches!(
                        found,
                        Some(MessageArgument::Text(name)) if name
                            .strip_prefix(namespace.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
                    ),
                }
            })
    }
}

/// Whether `wanted` and `found` are equal, or the one ending with `/` is the
/// start of the other: `argNpath`'s comparison.
fn path_related(wanted: &str, found: &str) -> bool {
    wanted == found
        || (wanted.ends_with('/') && found.starts_with(wanted))
        || (found.ends_with('/') && wanted.starts_with(found))
}

/// The key and value pairs of the rule `text`, in order, each value
/// unquoted.
fn pairs(text: &str) -> Result<Vec<(String, String)>, Error> {
    let mut pairs = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (key, after) = rest
            .split_once('=')
            .ok_or_else(|| malformed(text, "a key has no `=` and value"))?;
        let key = key.trim_start_matches(' ');
        if key.is_empty() {
            return Err(malformed(text, "a value has no key"));
        }
        let mut value = String::new();
        let mut quoted = false;
        let mut chars = after.char_indices();
        rest = "";
        while let Some((at, character)) = chars.next() {
            match (quoted, character) {
                (_, '\'') => quoted = !quoted,
                (false, '\\') if after[at + 1..].starts_with('\'') => {
                    value.push('\'');
                    chars.next();
                }
                (false, ',') => {
                    rest = &after[at + 1..];
                    break;
                }
                (_, character) => value.push(character),
            }
        }
        if quoted {
            return Err(malformed(text, "a quote is not closed"));
        }
        pairs.push((key.to_owned(), value));
    }
    Ok(pairs)
}

impl fmt::Display for MatchRule {
    /// The rule in its canonical form: every key it has, in the order the
    /// spec lists them -- the arguments by their index -- each value quoted
    /// and an apostrophe in it escaped.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut pairs: Vec<(String, &str)> = Vec::new();
        if let Some(kind) = self.kind {
            pairs.push(("type".to_owned(), kind.word()));
        }
        for (key, value) in [
            ("sender", self.sender.as_deref()),
            ("interface", self.interface.as_deref()),
            ("member", self.member.as_deref()),
            ("path", self.path.as_deref()),
            ("path_namespace", self.path_namespace.as_deref()),
            ("destination", self.destination.as_deref()),
        ] {
            if let Some(value) = value {
                pairs.push((key.to_owned(), value));
            }
        }
        for (index, argument) in &self.arguments {
            pairs.push(match argument {
                Argument::Text(value) => (format!("arg{index}"), value),
                Argument::Path(value) => (format!("arg{index}path"), value),
                Argument::Namespace(value) => (format!("arg{index}namespace"), value),
            });
        }
        if let Some(eavesdrop) = self.eavesdrop {
            pairs.push((
                "eavesdrop".to_owned(),
                if eavesdrop { "true" } else { "false" },
            ));
        }
        for (index, (key, value)) in pairs.iter().enumerate() {
            if index > 0 {
                formatter.write_str(",")?;
            }
            write!(formatter, "{key}='{}'", value.replace('\'', "'\\''"))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use atomos_namespace::ReverseDomainName;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, HIGHEST_ARGUMENT, MatchRule, path_related};
    use crate::message::{Kind, Message};
    use crate::names::ObjectPath;
    use crate::specified::BUS;
    use crate::value::Value;

    /// The bus's `NameOwnerChanged` for `name`, from the bus.
    fn name_owner_changed(name: &str) -> Message {
        Message::signal(crate::specified::BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|signal| signal.with_sender("org.freedesktop.DBus"))
            .and_then(|signal| signal.with_body(vec![name.into(), "".into(), ":1.5".into()]))
            .expect("a signal")
    }

    #[test]
    fn the_keyring_s_rule_is_written_and_read_back_and_matches_its_signal() {
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .sender("org.freedesktop.DBus")
            .and_then(|rule| rule.interface("org.freedesktop.DBus"))
            .and_then(|rule| rule.member("NameOwnerChanged"))
            .and_then(|rule| rule.path(crate::specified::BUS_PATH))
            .and_then(|rule| rule.argument(0, "org.freedesktop.NetworkManager"))
            .expect("a rule");
        let written = rule.to_string();
        assert_eq!(
            written,
            "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',\
             member='NameOwnerChanged',path='/org/freedesktop/DBus',\
             arg0='org.freedesktop.NetworkManager'"
        );
        assert_eq!(MatchRule::read(&written), Ok(rule.clone()));
        assert!(rule.matches(&name_owner_changed("org.freedesktop.NetworkManager")));
        assert!(!rule.matches(&name_owner_changed("org.freedesktop.login1")));
        let call =
            Message::method_call(crate::specified::BUS_PATH, "NameOwnerChanged").expect("a call");
        assert!(!rule.matches(&call));
        assert!(MatchRule::new().matches(&call));
    }

    #[test]
    fn every_key_is_read_and_written_in_the_spec_s_order() {
        let text = "eavesdrop='false',arg2path='/a/',arg0namespace='com.example',\
                    arg1='x',destination=':1.2',path_namespace='/org',member='M',\
                    interface='a.b',sender=':1.1',type='method_call',arg3='it'\\''s'";
        let rule = MatchRule::read(text).expect("good");
        assert_eq!(
            rule.to_string(),
            "type='method_call',sender=':1.1',interface='a.b',member='M',\
             path_namespace='/org',destination=':1.2',arg0namespace='com.example',\
             arg1='x',arg2path='/a/',arg3='it'\\''s',eavesdrop='false'"
        );
        // A rule is what it asks, whatever order its keys came in.
        assert_eq!(
            MatchRule::read("arg2='b',arg1path='/a',arg0namespace='c'"),
            MatchRule::read("arg0namespace='c',arg1path='/a',arg2='b'")
        );
        assert!(!rule.asks_to_eavesdrop());
        assert!(
            MatchRule::read("eavesdrop=true")
                .expect("good")
                .asks_to_eavesdrop()
        );
        for kind in ["signal", "method_call", "method_return", "error"] {
            let rule = MatchRule::read(&format!("type={kind}")).expect(kind);
            assert_eq!(rule.to_string(), format!("type='{kind}'"));
        }
        // Unquoted values, and spaces before a key, as clients write them.
        assert_eq!(
            MatchRule::read(" member=A, path=/b").map(|rule| rule.to_string()),
            Ok("member='A',path='/b'".to_owned())
        );
        assert_eq!(MatchRule::read(""), Ok(MatchRule::new()));
        assert_eq!(
            MatchRule::read("arg0='a,b'").map(|rule| rule.to_string()),
            Ok("arg0='a,b'".to_owned())
        );
    }

    #[test]
    fn what_the_grammar_refuses_is_said_with_its_reason() {
        for (text, why) in [
            ("type", "a key has no `=` and value"),
            ("='a'", "a value has no key"),
            ("member='a", "a quote is not closed"),
            ("member='a',member='b'", "the key member is there twice"),
            ("type='call'", "\"call\" is no message's type"),
            ("eavesdrop='yes'", "eavesdrop is true or false"),
            ("colour='red'", "no key is named colour"),
            ("arg='a'", "no key is named arg"),
            ("argx='a'", "no key is named argx"),
            ("arg01='a'", "no key is named arg01"),
            ("arg300='a'", "no key is named arg300"),
        ] {
            assert_eq!(
                MatchRule::read(text),
                Err(Error::Malformed {
                    text: text.to_owned(),
                    why: why.to_owned()
                }),
                "{text}"
            );
        }
        assert_eq!(
            MatchRule::read("arg64='a'"),
            Err(Error::Malformed {
                text: "arg64='a'".to_owned(),
                why: "arg64 is past arg63".to_owned()
            })
        );
        assert_eq!(
            MatchRule::new()
                .argument_path(1, "/a")
                .and_then(|rule| rule.argument_path(1, "/b")),
            Err(Error::Malformed {
                text: "/b".to_owned(),
                why: "arg1 is there twice".to_owned()
            })
        );
        // An argument is named once, by whichever of its keys, as
        // dbus-daemon 1.16 refuses "arg1='a',arg1path='/a'" ("Argument
        // arg1path matched more than once").
        for (text, index) in [
            ("arg1='a',arg1path='/a'", 1),
            ("arg1path='/a',arg1='a'", 1),
            ("arg0='a',arg0namespace='a'", 0),
            ("arg0namespace='a',arg0path='/a'", 0),
        ] {
            assert_eq!(
                MatchRule::read(text),
                Err(Error::Malformed {
                    text: text.to_owned(),
                    why: format!("arg{index} is there twice")
                }),
                "{text}"
            );
        }
        for text in [
            "path='/a',path_namespace='/b'",
            "path_namespace='/b',path='/a'",
        ] {
            assert_eq!(
                MatchRule::read(text),
                Err(Error::Malformed {
                    text: text.to_owned(),
                    why: "path and path_namespace exclude each other".to_owned()
                })
            );
        }
        for bad in [
            "sender='a'",
            "interface='a'",
            "member='a.b'",
            "path='a'",
            "path_namespace='a'",
            "destination='a'",
            "arg0namespace='a.'",
        ] {
            assert!(matches!(MatchRule::read(bad), Err(Error::Name(_))), "{bad}");
        }
        assert_eq!(
            MatchRule::read("x=1").expect_err("refused").to_string(),
            "\"x=1\" is no match rule: no key is named x"
        );
        assert_eq!(
            MatchRule::read("path=a").expect_err("refused").to_string(),
            "a value of the match rule breaks its grammar"
        );
    }

    #[test]
    fn a_rule_matches_each_header_and_argument_as_the_spec_says() {
        let call = Message::method_call("/org/a/b", "Get")
            .and_then(|call| call.with_interface(atomos_namespace::name!("Test")))
            .and_then(|call| call.with_destination(":1.9"))
            .and_then(|call| call.with_sender(":1.3"))
            .and_then(|call| {
                call.with_body(vec![
                    "com.example.Service".into(),
                    ObjectPath::read("/x/y").expect("good").into(),
                    Value::Uint32(1),
                ])
            })
            .expect("a call");
        let matching = [
            "type='method_call'",
            "sender=':1.3'",
            "interface='de.ts13.atomos.Test'",
            "member='Get'",
            "path='/org/a/b'",
            "path_namespace='/org/a'",
            "path_namespace='/'",
            "destination=':1.9'",
            "arg0='com.example.Service'",
            "arg0path='com.example.Service'",
            "arg1path='/x/'",
            "arg1path='/x/y'",
            "arg0namespace='com.example'",
            "arg0namespace='com'",
            "arg0namespace='com.example.Service'",
        ];
        for text in matching {
            assert!(MatchRule::read(text).expect(text).matches(&call), "{text}");
        }
        let failing = [
            "type='signal'",
            "sender=':1.4'",
            "interface='org.b'",
            "member='Set'",
            "path='/org/a'",
            "path_namespace='/org/ab'",
            "destination=':1.8'",
            "arg0='com'",
            "arg1='/x/y'",
            "arg2='1'",
            "arg5='a'",
            "arg2path='/'",
            "arg1path='/x'",
            "arg0namespace='com.ex'",
        ];
        for text in failing {
            assert!(!MatchRule::read(text).expect(text).matches(&call), "{text}");
        }
        let pathless = Message::method_return(
            &Message::read(&call.encode(std::num::NonZeroU32::MIN).expect("written"))
                .expect("read"),
        )
        .expect("a reply");
        assert!(
            !MatchRule::read("path_namespace='/'")
                .expect("good")
                .matches(&pathless)
        );
        assert!(
            !MatchRule::read("arg0namespace='com'")
                .expect("good")
                .matches(&pathless)
        );
    }

    #[test]
    fn a_body_is_never_decoded_to_match_a_rule() {
        let signal = Message::signal("/a", atomos_namespace::name!("Test"), "Changed")
            .and_then(|signal| signal.with_body(vec![Value::Uint32(1)]))
            .expect("a signal");
        let read = Message::read(&signal.encode(std::num::NonZeroU32::MIN).expect("written"))
            .expect("read");
        // Told apart by the header, an argument named or not.
        for (text, matched) in [
            ("member='Other'", false),
            ("type='signal',interface='de.ts13.atomos.Test'", true),
            ("member='Other',arg0='a'", false),
        ] {
            assert_eq!(
                MatchRule::read(text).expect(text).matches(&read),
                matched,
                "{text}"
            );
            assert!(!read.decoded(), "{text}");
        }
        // An argument named is read in place: the body is checked, never
        // decoded into values.
        assert!(!MatchRule::read("arg0='a'").expect("good").matches(&read));
        assert!(!read.decoded());
        assert_eq!(read.check_body(), Ok(()));
    }

    #[test]
    fn an_argument_path_relates_in_both_directions_through_a_trailing_slash() {
        assert!(path_related("/a/", "/a/b"));
        assert!(path_related("/a/b", "/a/"));
        assert!(path_related("/a", "/a"));
        assert!(!path_related("/a", "/a/b"));
        assert!(!path_related("/a/b", "/a"));
    }

    /// The paths the property below writes messages and rules of.
    const PATHS: [&str; 5] = ["/", "/a", "/a/b", "/ab", "/a/b/c"];

    /// The texts it writes bodies and rules of: names, namespaces and paths
    /// above and below one another.
    const TEXTS: [&str; 10] = [
        "", "a", "a.b", "a.b.c", "a.bc", "ab", "ab.c", "/a", "/a/", "/a/b",
    ];

    /// The interfaces a message made and a rule asked of name: of no
    /// service's.
    const INTERFACES: [&str; 2] = ["de.ts13.atomos.Test.B", "de.ts13.atomos.Test.C"];

    /// `interface`, one of [`INTERFACES`], as a message names it.
    const fn example(interface: &'static str) -> ReverseDomainName {
        ReverseDomainName::atomos(interface)
    }

    /// A message as the property below makes it, its parts kept.
    #[derive(Debug, Clone)]
    struct Made {
        signal: bool,
        path: &'static str,
        interface: Option<&'static str>,
        member: &'static str,
        sender: Option<&'static str>,
        destination: Option<&'static str>,
        body: Vec<Value>,
    }

    /// A rule as the property below writes it, its parts kept: each
    /// argument an index, a kind -- 0 `argN`, 1 `argNpath`, 2
    /// `arg0namespace` -- and a value.
    #[derive(Debug, Clone)]
    struct Asked {
        kind: Option<bool>,
        sender: Option<&'static str>,
        interface: Option<&'static str>,
        member: Option<&'static str>,
        destination: Option<&'static str>,
        path: Option<(bool, &'static str)>,
        arguments: std::collections::BTreeMap<u8, (u8, &'static str)>,
    }

    fn any_made() -> impl proptest::strategy::Strategy<Value = Made> {
        use proptest::prelude::{Just, Strategy, prop_oneof};
        use proptest::sample::select;
        let value = prop_oneof![
            6 => select(&TEXTS[..]).prop_map(|text| Value::String(text.to_owned())),
            1 => select(&PATHS[..]).prop_map(|path| ObjectPath::read(path).expect("a path").into()),
            1 => Just(Value::Uint32(1)),
            1 => Just(Value::Struct(vec![Value::String("a".to_owned())])),
        ];
        (
            any::<bool>(),
            select(&PATHS[..]),
            proptest::option::of(select(&INTERFACES[..])),
            select(&["M", "N"][..]),
            proptest::option::of(select(&[":1.1", ":1.2"][..])),
            proptest::option::of(select(&[":1.1", "a.b"][..])),
            proptest::collection::vec(value, 1..4),
        )
            .prop_map(
                |(signal, path, interface, member, sender, destination, body)| Made {
                    signal,
                    path,
                    // A signal names its interface.
                    interface: interface.or(signal.then_some(INTERFACES[0])),
                    member,
                    sender,
                    destination,
                    body,
                },
            )
    }

    /// A rule naming each of the header's names with the probability
    /// `header`, a path or a path's namespace with the probability `path`,
    /// and as many arguments as `arguments` says: what a rule names rarely
    /// lets the rest decide often.
    fn any_asked(
        header: f64,
        path: f64,
        arguments: std::ops::Range<usize>,
    ) -> impl proptest::strategy::Strategy<Value = Asked> {
        use proptest::prelude::Strategy;
        use proptest::sample::select;
        let weighted = |value| proptest::option::weighted(header, value);
        // arg0 most often, the one argument of every kind.
        let index = proptest::prop_oneof![2 => proptest::prelude::Just(0_u8), 1 => 1_u8..3];
        let argument = (index, 0_u8..3).prop_flat_map(|(index, kind)| {
            // A namespace is arg0's alone, of bus names; a path of paths.
            let kind = if index == 0 { kind } else { kind % 2 };
            let values: &'static [&'static str] = match kind {
                0 => &TEXTS,
                1 => &["/", "/a", "/a/", "/a/b"],
                _ => &["a", "a.b", "ab"],
            };
            select(values).prop_map(move |value| (index, (kind, value)))
        });
        let names = |names: &'static [&'static str]| weighted(select(names));
        (
            proptest::option::weighted(header, any::<bool>()),
            names(&[":1.1", ":1.2", "a.b"]),
            names(&INTERFACES),
            names(&["M", "N"]),
            names(&[":1.1", "a.b"]),
            proptest::option::weighted(path, (any::<bool>(), select(&PATHS[..]))),
            proptest::collection::vec(argument, arguments),
        )
            .prop_map(
                |(kind, sender, interface, member, destination, path, arguments)| Asked {
                    kind,
                    sender,
                    interface,
                    member,
                    destination,
                    path,
                    arguments: arguments.into_iter().collect(),
                },
            )
    }

    impl Asked {
        /// The rule's text.
        fn text(&self) -> String {
            let mut pairs = Vec::new();
            if let Some(signal) = self.kind {
                pairs.push(format!(
                    "type='{}'",
                    if signal { "signal" } else { "method_call" }
                ));
            }
            for (key, value) in [
                ("sender", self.sender),
                ("interface", self.interface),
                ("member", self.member),
                ("destination", self.destination),
            ] {
                if let Some(value) = value {
                    pairs.push(format!("{key}='{value}'"));
                }
            }
            if let Some((namespace, path)) = self.path {
                let key = if namespace { "path_namespace" } else { "path" };
                pairs.push(format!("{key}='{path}'"));
            }
            for (index, (kind, value)) in &self.arguments {
                let key = match kind {
                    0 => format!("arg{index}"),
                    1 => format!("arg{index}path"),
                    _ => "arg0namespace".to_owned(),
                };
                pairs.push(format!("{key}='{value}'"));
            }
            pairs.join(",")
        }

        /// Whether the rule matches `made`, as the D-Bus Specification says
        /// it, held to the values `made`'s body was made of.
        fn matches(&self, made: &Made) -> bool {
            let same = |wanted: Option<&str>, found: Option<&str>| {
                wanted.is_none_or(|wanted| found == Some(wanted))
            };
            let below = |above: &str, path: &str| {
                above == "/" || path == above || path.starts_with(&format!("{above}/"))
            };
            let related = |wanted: &str, found: &str| {
                wanted == found
                    || (wanted.ends_with('/') && found.starts_with(wanted))
                    || (found.ends_with('/') && wanted.starts_with(found))
            };
            self.kind.is_none_or(|signal| signal == made.signal)
                && same(self.sender, made.sender)
                && same(self.interface, made.interface)
                && same(self.member, Some(made.member))
                && same(self.destination, made.destination)
                && self.path.is_none_or(|(namespace, path)| {
                    if namespace {
                        below(path, made.path)
                    } else {
                        path == made.path
                    }
                })
                && self.arguments.iter().all(|(index, (kind, wanted))| {
                    match (kind, made.body.get(usize::from(*index))) {
                        (0, Some(Value::String(found))) => found == wanted,
                        (1, Some(Value::String(found))) => related(wanted, found),
                        (1, Some(Value::ObjectPath(found))) => related(wanted, found),
                        (2, Some(Value::String(found))) => {
                            found == wanted || found.starts_with(&format!("{wanted}."))
                        }
                        _ => false,
                    }
                })
        }
    }

    impl Made {
        /// The message, written and read back as a bus reads it.
        fn message(&self) -> Message {
            let mut message = if self.signal {
                let interface = self.interface.unwrap_or(INTERFACES[0]);
                Message::signal(self.path, example(interface), self.member)
            } else {
                Message::method_call(self.path, self.member).and_then(|call| match self.interface {
                    Some(interface) => call.with_interface(example(interface)),
                    None => Ok(call),
                })
            }
            .and_then(|message| message.with_body(self.body.clone()))
            .expect("a message");
            if let Some(sender) = self.sender {
                message = message.with_sender(sender).expect("a sender");
            }
            if let Some(destination) = self.destination {
                message = message
                    .with_destination(destination)
                    .expect("a destination");
            }
            Message::read(&message.encode(std::num::NonZeroU32::MIN).expect("written"))
                .expect("read")
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_rule_of_arguments_matches_as_the_spec_says(
            asked in any_asked(0.1, 0.1, 1..3),
            made in any_made(),
        ) {
            let rule = MatchRule::read(&asked.text()).expect("a rule");
            prop_assert_eq!(
                rule.matches(&made.message()),
                asked.matches(&made),
                "{} against {:?}",
                asked.text(),
                made
            );
        }

        #[test]
        fn any_rule_of_the_header_matches_as_the_spec_says(
            asked in any_asked(0.2, 0.9, 0..1),
            made in any_made(),
        ) {
            let rule = MatchRule::read(&asked.text()).expect("a rule");
            prop_assert_eq!(
                rule.matches(&made.message()),
                asked.matches(&made),
                "{} against {:?}",
                asked.text(),
                made
            );
        }

        #[test]
        fn any_text_value_is_written_and_read_back(value in "[ -~]{0,20}") {
            let rule = MatchRule::new().argument(3, &value).expect("a rule");
            prop_assert_eq!(MatchRule::read(&rule.to_string()), Ok(rule));
        }

        #[test]
        fn arguments_named_in_any_order_are_one_rule(
            indices in proptest::sample::subsequence((0..=HIGHEST_ARGUMENT).collect::<Vec<_>>(), 0..6),
            shuffled in any::<proptest::sample::Index>(),
        ) {
            let pairs: Vec<String> = indices.iter().map(|index| format!("arg{index}='{index}'")).collect();
            let mut turned = pairs.clone();
            turned.rotate_left(shuffled.index(pairs.len() + 1));
            let rule = MatchRule::read(&pairs.join(",")).expect("a rule");
            prop_assert_eq!(MatchRule::read(&turned.join(",")), Ok(rule.clone()));
            prop_assert_eq!(rule.to_string(), pairs.join(","));
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The session manager's own `de.ts13.atomos.Session1` at
//! `/de/ts13/atomos/Session1` ([`DESCRIBED`]), under the name of the same
//! words (D-20261229-0227: GNOME's names leave atomos's own power path):
//!
//! - **`End(s kind, s mode)`**: the session ended as [`End`] says, in the
//!   [`Mode`] asked -- asking first where an app holds it, ending at once
//!   where nothing does or the mode forces it.
//! - **`Suspend()`**: the machine suspended at once, logind's inhibitors
//!   honoured.
//! - **`Abilities() -> ((sss) power_off, (sss) restart, (sss) suspend)`**:
//!   what the machine can do now, as one record ([`Abilities`]): each
//!   action's [`Ability`] -- available, after an authentication, held back
//!   by an inhibitor, unavailable, or refused or unanswered by logind with
//!   its error's name and text, so that the shell shows why an entry
//!   cannot be used instead of hiding it.
//! - **`Inhibitions`** (`a(usssasas)`, read): the inhibitions held, each
//!   its number, the unit of the program that holds it -- told by the
//!   caller's process, never by what it says --, the app's identifier and
//!   reason as given, what it asked to hold off and what it holds off now
//!   ([`Inhibition`]); announced by `PropertiesChanged`.
//! - **`EndAsked(u question, s kind, au holding)`**, sent to the owner of
//!   the shell's name alone, and **`AnswerEnd(u question, b end)`**: the
//!   question the shell is asked before the session ends while an
//!   inhibition holds it, the inhibitions that hold it by their numbers,
//!   and the shell's answer -- to end it, or to keep it ([`EndAsked`]).
//!
//! The words of the end, the mode and the abilities are atomos's, never
//! gnome-session's numbers.

use atomos_dbus::description::{Access, Argument, Interface, Method, Property, Signal};
use atomos_dbus::message::{self, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::{Flags, Malformed, Unmade};

/// The session manager's own name, which is its interface's as well.
pub const NAME: ReverseDomainName = atomos_namespace::name!("Session1");

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Session1");

/// An ability's signature: its word, and the error's name and text that
/// refused it.
pub const ABILITY: &str = "(sss)";

/// An inhibition's signature, as [`Inhibition`] is carried.
pub const INHIBITION: &str = "(usssasas)";

/// `End`.
pub const END: Method = Method::new(
    "End",
    &[Argument::new("kind", "s"), Argument::new("mode", "s")],
    &[],
);

/// `Suspend`.
pub const SUSPEND: Method = Method::new("Suspend", &[], &[]);

/// `Abilities`.
pub const ABILITIES: Method = Method::new(
    "Abilities",
    &[],
    &[
        Argument::new("power_off", ABILITY),
        Argument::new("restart", ABILITY),
        Argument::new("suspend", ABILITY),
    ],
);

/// `AnswerEnd`.
pub const ANSWER_END: Method = Method::new(
    "AnswerEnd",
    &[Argument::new("question", "u"), Argument::new("end", "b")],
    &[],
);

/// `EndAsked`.
pub const END_ASKED: Signal = Signal::new(
    "EndAsked",
    &[
        Argument::new("question", "u"),
        Argument::new("kind", "s"),
        Argument::new("holding", "au"),
    ],
);

/// `Inhibitions`.
pub const INHIBITIONS: Property = Property::new("Inhibitions", "a(usssasas)", Access::Read);

/// The interface, as the session manager serves it.
pub const DESCRIBED: Interface = Interface::new(
    NAME,
    &[END, SUSPEND, ABILITIES, ANSWER_END],
    &[END_ASKED],
    &[INHIBITIONS],
);

/// How the session ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum End {
    /// The person logs out.
    Logout,
    /// The machine powers off.
    PowerOff,
    /// The machine restarts.
    Restart,
}

impl End {
    /// Every one.
    pub const ALL: [Self; 3] = [Self::Logout, Self::PowerOff, Self::Restart];

    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Logout => "logout",
            Self::PowerOff => "power-off",
            Self::Restart => "restart",
        }
    }

    /// The one `word` says.
    ///
    /// # Errors
    ///
    /// [`Malformed::Word`] for a word that is no end's.
    pub fn of_word(word: &str) -> Result<Self, Malformed> {
        Self::ALL
            .into_iter()
            .find(|end| end.word() == word)
            .ok_or(Malformed::Word("end"))
    }
}

/// Whether the session's end asks first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The shell is asked first, always.
    Normal,
    /// The shell is asked only where an inhibition holds the end.
    NoConfirmation,
    /// The session ends without asking, whatever holds it.
    Forced,
}

impl Mode {
    /// Every one.
    pub const ALL: [Self; 3] = [Self::Normal, Self::NoConfirmation, Self::Forced];

    /// Its word.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::NoConfirmation => "no-confirmation",
            Self::Forced => "forced",
        }
    }

    /// The one `word` says.
    ///
    /// # Errors
    ///
    /// [`Malformed::Word`] for a word that is no mode's.
    pub fn of_word(word: &str) -> Result<Self, Malformed> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.word() == word)
            .ok_or(Malformed::Word("mode"))
    }
}

/// The session's end asked, as `End` carries it.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn end(kind: End, mode: Mode) -> Result<Message, message::Error> {
    called(&END, vec![kind.word().into(), mode.word().into()])
}

/// The end and the mode a call's `arguments` ask, where they are `End`'s.
///
/// # Errors
///
/// [`Malformed::Value`] for arguments of another signature, and
/// [`Malformed::Word`] for a word the interface does not say.
pub fn read_end(arguments: &[Value]) -> Result<(End, Mode), Malformed> {
    let [Value::String(kind), Value::String(mode)] = arguments else {
        return Err(Malformed::Value("ss"));
    };
    Ok((End::of_word(kind)?, Mode::of_word(mode)?))
}

/// The machine's suspend asked.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn suspend() -> Result<Message, message::Error> {
    called(&SUSPEND, Vec::new())
}

/// Whether an action of the machine can be taken now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Ability {
    /// It can be taken.
    Available,
    /// It can be taken after an authentication.
    Challenge,
    /// An inhibitor holds it back; asking shows which.
    Blocked,
    /// It cannot be taken.
    #[default]
    Unavailable,
    /// logind refused the question, by the error named, saying the text.
    Refused {
        /// The error's name, logind's own.
        error: String,
        /// What it says.
        text: String,
    },
    /// logind did not answer the question: why, said.
    Unanswered {
        /// Why.
        text: String,
    },
}

impl Ability {
    /// Its word.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Challenge => "challenge",
            Self::Blocked => "blocked",
            Self::Unavailable => "unavailable",
            Self::Refused { .. } => "refused",
            Self::Unanswered { .. } => "unanswered",
        }
    }

    /// Whether a menu offers it: anything but unavailable, so that a
    /// refusal is shown with why, never hidden.
    #[must_use]
    pub const fn offered(&self) -> bool {
        !matches!(self, Self::Unavailable)
    }

    /// It as the bus carries it: [`ABILITY`].
    #[must_use]
    pub fn value(&self) -> Value {
        let (error, text) = match self {
            Self::Refused { error, text } => (error.as_str(), text.as_str()),
            Self::Unanswered { text } => ("", text.as_str()),
            Self::Available | Self::Challenge | Self::Blocked | Self::Unavailable => ("", ""),
        };
        Value::Struct(vec![self.word().into(), error.into(), text.into()])
    }

    /// The ability `value` carries.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for a value of another signature than
    /// [`ABILITY`], and [`Malformed::Word`] for a word the interface does
    /// not say.
    pub fn read(value: &Value) -> Result<Self, Malformed> {
        let Some(
            [
                Value::String(word),
                Value::String(error),
                Value::String(text),
            ],
        ) = value.fields()
        else {
            return Err(Malformed::Value(ABILITY));
        };
        Ok(match word.as_str() {
            "available" => Self::Available,
            "challenge" => Self::Challenge,
            "blocked" => Self::Blocked,
            "unavailable" => Self::Unavailable,
            "refused" => Self::Refused {
                error: error.clone(),
                text: text.clone(),
            },
            "unanswered" => Self::Unanswered { text: text.clone() },
            _ => return Err(Malformed::Word("ability")),
        })
    }
}

/// What the machine can do now: each action's [`Ability`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Abilities {
    /// Powering off.
    pub power_off: Ability,
    /// Restarting.
    pub restart: Ability,
    /// Suspending.
    pub suspend: Ability,
}

impl Abilities {
    /// Them as `Abilities` answers them.
    #[must_use]
    pub fn values(&self) -> Vec<Value> {
        vec![
            self.power_off.value(),
            self.restart.value(),
            self.suspend.value(),
        ]
    }

    /// What the session manager answered `Abilities` with.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a refusal, an answer of another signature, or an
    /// ability [`Ability::read`] refuses.
    pub fn read(answer: &Message) -> Result<Self, Malformed> {
        // The signature holds the three, in this order.
        let mut read = answer
            .returned("(sss)(sss)(sss)")?
            .iter()
            .map(Ability::read);
        Ok(Self {
            power_off: read.next().transpose()?.unwrap_or_default(),
            restart: read.next().transpose()?.unwrap_or_default(),
            suspend: read.next().transpose()?.unwrap_or_default(),
        })
    }
}

/// What the machine can do asked.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn abilities() -> Result<Message, message::Error> {
    called(&ABILITIES, Vec::new())
}

/// An inhibition held, as `Inhibitions` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inhibition {
    /// Its number: the cookie it was answered with.
    pub id: u32,
    /// The unit of the program that holds it, as its process runs in it;
    /// empty where that could not be told.
    pub unit: String,
    /// The app's identifier, as it gave it.
    pub application: String,
    /// Why, in the app's words.
    pub reason: String,
    /// What it asked to hold off.
    pub asked: Flags,
    /// What it holds off now.
    pub holding: Flags,
}

impl Inhibition {
    /// It as the bus carries it: [`INHIBITION`].
    #[must_use]
    pub fn value(&self) -> Value {
        Value::Struct(vec![
            self.id.into(),
            self.unit.as_str().into(),
            self.application.as_str().into(),
            self.reason.as_str().into(),
            Array::of_strings(self.asked.words()).into(),
            Array::of_strings(self.holding.words()).into(),
        ])
    }

    /// The inhibition `value` carries.
    ///
    /// # Errors
    ///
    /// [`Malformed::Value`] for a value of another signature than
    /// [`INHIBITION`], and [`Malformed::Word`] for a word that is no
    /// flag's.
    pub fn read(value: &Value) -> Result<Self, Malformed> {
        // One refusal for a value of another signature, its elements' too.
        let (
            true,
            Some(
                [
                    Value::Uint32(id),
                    Value::String(unit),
                    Value::String(application),
                    Value::String(reason),
                    Value::Array(asked),
                    Value::Array(holding),
                ],
            ),
        ) = (of_signature(value, INHIBITION), value.fields())
        else {
            return Err(Malformed::Value(INHIBITION));
        };
        let flags = |array: &Array| Flags::of_words(array.items().iter().filter_map(Value::string));
        Ok(Self {
            id: *id,
            unit: unit.clone(),
            application: application.clone(),
            reason: reason.clone(),
            asked: flags(asked)?,
            holding: flags(holding)?,
        })
    }
}

/// `held` as `Inhibitions` carries them: `a(usssasas)`.
///
/// # Errors
///
/// None in practice: every element is of [`INHIBITION`]'s type.
pub fn inhibitions(held: &[Inhibition]) -> Result<Array, value::Error> {
    // Every inhibition's value is of one type, an empty one's too.
    let element = Inhibition::default().value().type_of();
    Array::new(element, held.iter().map(Inhibition::value).collect())
}

/// The inhibitions `value`, `Inhibitions`' value, lists.
///
/// # Errors
///
/// [`Malformed`] for a value of another signature, or an inhibition
/// [`Inhibition::read`] refuses.
pub fn read_inhibitions(value: &Value) -> Result<Vec<Inhibition>, Malformed> {
    let (true, Some(listed)) = (of_signature(value, INHIBITIONS.signature()), value.array()) else {
        return Err(Malformed::Value(INHIBITIONS.signature()));
    };
    listed.items().iter().map(Inhibition::read).collect()
}

/// The question the shell is asked before the session ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndAsked {
    /// Its number, which the answer names.
    pub question: u32,
    /// How the session would end.
    pub kind: End,
    /// The inhibitions that hold the end, by their numbers.
    pub holding: Vec<u32>,
}

impl EndAsked {
    /// The signal that asks it, to the shell's connection `shell` alone.
    ///
    /// # Errors
    ///
    /// [`Unmade::Message`] for a connection's name that is no bus name.
    pub fn signal(&self, shell: &str) -> Result<Message, Unmade> {
        let holding = self.holding.iter().copied().map(Value::from).collect();
        let holding = Array::new(Type::Uint32, holding)?;
        Message::signal(PATH, NAME, END_ASKED.name())?
            .with_destination(shell)?
            .with_body(vec![
                self.question.into(),
                self.kind.word().into(),
                holding.into(),
            ])
            .map_err(Unmade::from)
    }

    /// The question a signal's `arguments` ask.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for arguments of another signature, or a word that is
    /// no end's.
    pub fn read(arguments: &[Value]) -> Result<Self, Malformed> {
        let [
            Value::Uint32(question),
            Value::String(kind),
            Value::Array(holding),
        ] = arguments
        else {
            return Err(Malformed::Value("usau"));
        };
        let holding: Option<Vec<u32>> = holding.items().iter().map(Value::uint32).collect();
        Ok(Self {
            question: *question,
            kind: End::of_word(kind)?,
            holding: holding.ok_or(Malformed::Value("usau"))?,
        })
    }
}

/// Whether `value` is of the complete type `signature`, its arrays'
/// elements too.
fn of_signature(value: &Value, signature: &str) -> bool {
    value.type_of().to_string() == signature
}

/// The shell's answer to the question `question`: to end the session, or
/// to keep it.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn answer_end(question: u32, end: bool) -> Result<Message, message::Error> {
    called(&ANSWER_END, vec![question.into(), end.into()])
}

/// The call of `method` with `arguments`, to the session manager.
fn called(method: &Method, arguments: Vec<Value>) -> Result<Message, message::Error> {
    Message::method_call(PATH, method.name())?
        .with_interface(NAME)?
        .with_destination(NAME.word())?
        .with_body(arguments)
}

#[cfg(test)]
mod tests {
    //! Session1's calls, answers and signals written and read back.

    use std::num::NonZeroU32;

    use atomos_dbus::description::Object;
    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{
        ANSWER_END, Abilities, Ability, DESCRIBED, End, EndAsked, Inhibition, Mode, abilities,
        answer_end, end, inhibitions, read_end, read_inhibitions, suspend,
    };
    use crate::{Flags, Malformed};

    fn ability() -> impl Strategy<Value = Ability> {
        prop_oneof![
            Just(Ability::Available),
            Just(Ability::Challenge),
            Just(Ability::Blocked),
            Just(Ability::Unavailable),
            ("[a-zA-Z.]{1,24}", "\\PC{0,24}")
                .prop_map(|(error, text)| Ability::Refused { error, text }),
            "\\PC{0,24}".prop_map(|text| Ability::Unanswered { text }),
        ]
    }

    fn inhibition() -> impl Strategy<Value = Inhibition> {
        (
            any::<u32>(),
            "[a-z.@-]{0,24}",
            "[a-zA-Z.]{0,24}",
            "\\PC{0,24}",
            1_u32..32,
            0_u32..32,
        )
            .prop_map(
                |(id, unit, application, reason, asked, holding)| Inhibition {
                    id,
                    unit,
                    application,
                    reason,
                    asked: Flags::of(asked).unwrap_or(Flags::NONE),
                    holding: Flags::of(holding).unwrap_or(Flags::NONE),
                },
            )
    }

    #[test]
    fn the_description_is_session1() {
        // Technique: example. Oracle: the D-Bus Specification's grammars,
        // held by atomos-dbus's description; D-20261229-0227.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let document = object.document();
        for written in [
            "<interface name=\"de.ts13.atomos.Session1\">",
            "<arg name=\"power_off\" type=\"(sss)\" direction=\"out\"/>",
            "<property name=\"Inhibitions\" type=\"a(usssasas)\" access=\"read\"/>",
            "<signal name=\"EndAsked\">",
        ] {
            assert!(document.contains(written), "{document}");
        }
    }

    #[test]
    fn a_word_the_interface_does_not_say_is_refused() {
        // Technique: breaker. Oracle: the words described.
        assert_eq!(
            read_end(&["shutdown".into(), "normal".into()]),
            Err(Malformed::Word("end"))
        );
        assert_eq!(
            read_end(&["logout".into(), "force".into()]),
            Err(Malformed::Word("mode"))
        );
        assert_eq!(read_end(&[1_u32.into()]), Err(Malformed::Value("ss")));
        let unknown = Value::Struct(vec!["maybe".into(), "".into(), "".into()]);
        assert_eq!(Ability::read(&unknown), Err(Malformed::Word("ability")));
        assert_eq!(
            Ability::read(&Value::Uint32(3)),
            Err(Malformed::Value(super::ABILITY))
        );
        assert_eq!(
            read_inhibitions(&Value::Uint32(0)),
            Err(Malformed::Value("a(usssasas)"))
        );
        assert_eq!(
            Inhibition::read(&Value::Uint32(0)),
            Err(Malformed::Value(super::INHIBITION))
        );
        assert_eq!(EndAsked::read(&[]), Err(Malformed::Value("usau")));
        assert_eq!(
            [
                Ability::Available,
                Ability::Challenge,
                Ability::Blocked,
                Ability::Unavailable
            ]
            .map(|ability| ability.offered()),
            [true, true, true, false]
        );
        let asked = suspend().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            asked.member().map(ToString::to_string).as_deref(),
            Some("Suspend")
        );
        let answer =
            answer_end(3, true).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            answer.member().map(ToString::to_string).as_deref(),
            Some(ANSWER_END.name())
        );
        assert_eq!(
            Inhibition::default().value().type_of().to_string(),
            super::INHIBITION
        );
    }

    #[test]
    fn a_list_whose_elements_are_of_another_type_is_refused_not_read_empty() {
        // Technique: breaker. Oracle: the signatures described; a list
        // served as a(usssauau) would read as inhibitions of no flags.
        let flags = Array::new(Type::Uint32, vec![Value::Uint32(1)])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let other = Value::Struct(vec![
            7_u32.into(),
            "app.scope".into(),
            "org.example.App".into(),
            "Playing".into(),
            flags.clone().into(),
            flags.clone().into(),
        ]);
        assert_eq!(
            Inhibition::read(&other),
            Err(Malformed::Value(super::INHIBITION))
        );
        let listed = Array::new(other.type_of(), vec![other])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read_inhibitions(&listed.into()),
            Err(Malformed::Value("a(usssasas)"))
        );
        let words = Array::of_strings(vec!["1".to_owned()]);
        assert_eq!(
            EndAsked::read(&[3_u32.into(), "logout".into(), words.into()]),
            Err(Malformed::Value("usau"))
        );
        assert_eq!(
            EndAsked::read(&[3_u32.into(), "logout".into(), flags.into()]),
            Ok(EndAsked {
                question: 3,
                kind: End::Logout,
                holding: vec![1]
            })
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: decision 0209, D-20261229-0227. Technique: property.
        /// Oracle: invariant.
        ///
        /// Any end, any abilities, any inhibitions and any question are
        /// read as they were written.
        #[test]
        fn anything_written_is_read_as_it_was(
            kind in proptest::sample::select(End::ALL.to_vec()),
            mode in proptest::sample::select(Mode::ALL.to_vec()),
            power_off in ability(),
            restart in ability(),
            suspending in ability(),
            held in proptest::collection::vec(inhibition(), 0..4),
            question in any::<u32>(),
            holding in proptest::collection::vec(any::<u32>(), 0..4),
        ) {
            let asked = end(kind, mode).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(read_end(asked.body().unwrap_or_default()), Ok((kind, mode)));
            let can = Abilities { power_off, restart, suspend: suspending };
            let answer = abilities()
                .and_then(|asked| asked.encode(NonZeroU32::MIN))
                .and_then(|bytes| Message::read(&bytes))
                .and_then(|sent| Message::method_return(&sent))
                .and_then(|answer| answer.with_body(can.values()))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(Abilities::read(&answer), Ok(can));
            let listed = inhibitions(&held).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(read_inhibitions(&listed.into()), Ok(held));
            let told = EndAsked { question, kind, holding };
            let signal = told
                .signal(":1.2")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(EndAsked::read(signal.body().unwrap_or_default()), Ok(told));
        }
    }
}

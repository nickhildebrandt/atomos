// SPDX-License-Identifier: Apache-2.0

//! The pairing agent: what BlueZ asks while two devices pair
//! (`org.bluez.Agent1`), answered by the person's consent alone.
//!
//! **A pairing is the person's act, never the device's.** The agent
//! takes a question only about the one device the person asked to pair,
//! in Settings, and only while that pairing runs
//! ([`Agent::pairing`]); or, while the person has made the machine
//! visible to others ([`Agent::invite`]), about the first device that
//! asks a question the person answers -- digits to compare, or digits it
//! shows to be typed here: a phone, a car -- its name shown. Every other
//! question -- a device nearby that asks to pair, to be let in, to have a
//! code the machine shows typed on its own keyboard, which asks the
//! person nothing, or to pair with nothing compared (Just Works) -- is
//! refused at once, without showing anybody anything. That closes two doors GNOME leaves
//! open, where whichever agent is the default shows a stranger's request
//! as a dialog: a dialog a person may confirm without reading, and a
//! flood of dialogs that is a denial of service in itself. A device the
//! person did not ask for never reaches a screen.
//!
//! **An answer is to the question the person saw.** Each question held
//! has a serial of its own ([`Agent::asked`]), and an answer names it
//! ([`Agent::answer`]): one to a question withdrawn since -- while the
//! same device asks again, with the same digits even -- answers nothing.
//! A comparison is confirmed by its digits, never by a bare yes.
//!
//! What is asked is what Secure Simple Pairing -- Secure Connections
//! wherever both sides have them -- needs of a person (Core
//! Specification, Vol 3, Part H, 2.3.5.6): to **compare** six digits
//! both sides show (numeric comparison), to **type** six digits the
//! machine shows on the device's keyboard (passkey entry), or to
//! **enter** six digits the device shows. A legacy PIN, which pairing
//! before Bluetooth 2.1 used and whose key a listener derives from a
//! recording, is refused: every device since Bluetooth 2.1 pairs by
//! Secure Simple Pairing, and a device older than that is not worth the
//! key a listener takes.
//!
//! The agent decides and holds the question; it sends nothing. The client
//! ([`crate::client`]) hands it each call and sends what it answers --
//! which is what keeps the decisions a pure function of the calls, and
//! tested as one.

use std::collections::BTreeSet;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::specified::{ACCESS_DENIED, UNKNOWN_METHOD};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

/// Where the agent's object is: the path it is registered at.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Bluetooth", "Agent");

/// The agent's interface, which BlueZ calls.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Agent1");

/// What the agent can do, as BlueZ's `RegisterAgent` takes it: show
/// digits and take them typed, which every pairing method of Secure
/// Connections may need.
pub const CAPABILITY: &str = "KeyboardDisplay";

/// The error a refusal is, BlueZ's.
pub const REJECTED: ReverseDomainName =
    ReverseDomainName::standard(Standard::BlueZ, "org.bluez.Error.Rejected");

/// The highest passkey: six decimal digits.
pub const HIGHEST_PASSKEY: u32 = 999_999;

atomos_error::error! {
    /// Why a call could not be answered.
    #[derive(Debug)]
    pub enum Error {
        /// The answer could not be made.
        #[error("the agent's answer could not be made")]
        Message(#[from] atomos_dbus::message::Error),
        /// An answer, and no question to answer.
        #[error("the person answered, and nothing was asked")]
        Unasked,
        /// An answer of another kind than the question asks, or a comparison
        /// confirmed with other digits than the ones it shows.
        #[error("the answer does not answer the question asked")]
        Unanswerable,
        /// An answer to another question than the one asked now: one the
        /// person saw before it was withdrawn and another asked.
        #[error("the answer is to question {answered}, and question {asked} is asked")]
        Stale {
            /// The question answered.
            answered: u64,
            /// The question asked.
            asked: u64,
        },
    }
}

/// What the person is asked while the device they chose pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// Whether the six digits the device shows are `passkey`: numeric
    /// comparison, answered [`Answer::Yes`] or [`Answer::No`].
    Compare {
        /// The device.
        device: ObjectPath,
        /// The digits both sides show.
        passkey: u32,
    },
    /// The six digits the device shows, typed here: passkey entry, answered
    /// [`Answer::Passkey`] or [`Answer::No`].
    Enter {
        /// The device.
        device: ObjectPath,
    },
    /// Whether the device, which asked itself while the person paired it,
    /// may pair with no digits compared: answered [`Answer::Yes`] or
    /// [`Answer::No`].
    Allow {
        /// The device.
        device: ObjectPath,
    },
}

/// What the person is shown, with nothing to answer: the digits to type on
/// the device's keyboard, and how many it says were typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The device.
    pub device: ObjectPath,
    /// The six digits.
    pub passkey: u32,
    /// How many of them the device says were typed.
    pub entered: u16,
}

/// The person's answer to a [`Question`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// The device that asked with nothing compared may pair
    /// ([`Question::Allow`]).
    Yes,
    /// The digits differ, or the person declined.
    No,
    /// Digits: those the device shows, as typed ([`Question::Enter`]); or
    /// those both sides show, as the person saw them, confirming a
    /// comparison ([`Question::Compare`]) -- a confirmation names what it
    /// confirms, so that it confirms nothing else.
    Passkey(u32),
}

/// What a call of BlueZ's comes to.
#[derive(Debug)]
pub enum Decision {
    /// Answered at once: the reply to send.
    Answered(Message),
    /// Answered at once, and digits to show the person.
    Shown(Message, Notice),
    /// The person is asked: the call is held until they answer
    /// ([`Agent::answer`]).
    Asked(Question),
    /// BlueZ withdrew the question it asked: the reply to send, and the
    /// question no longer shown.
    Withdrawn(Message),
}

/// The agent: whom it answers, the device the person is pairing, and the
/// call held while the person is asked.
#[derive(Debug, Default)]
pub struct Agent {
    /// The connection BlueZ is on the bus, which alone may ask.
    bluez: Option<String>,
    /// The device the person asked to pair, or the one that asked while
    /// the person invited one.
    expected: Option<ObjectPath>,
    /// Whether [`Self::expected`] asked itself, in the person's
    /// invitation, rather than was asked by the person.
    incoming: bool,
    /// Whether the person accepted the pairing of [`Self::expected`]:
    /// asked for it, or answered its question yes. A device that asked in
    /// the invitation connects no service before.
    accepted: bool,
    /// Whether the person invites a device to pair: the machine is
    /// visible to others at their word.
    inviting: bool,
    /// The devices the machine is paired with already, none of which an
    /// invitation takes.
    paired: BTreeSet<ObjectPath>,
    /// The call the person is asked about, its question, and the
    /// question's serial.
    held: Option<(Message, Question, u64)>,
    /// How many questions were held: the serial of the latest.
    questions: u64,
}

impl Agent {
    /// An agent that answers BlueZ, on the bus as `bluez`, alone.
    #[must_use]
    pub fn of(bluez: &str) -> Self {
        Self {
            bluez: Some(bluez.to_owned()),
            ..Self::default()
        }
    }

    /// BlueZ, on the bus as `bluez` -- again, or anew -- answered alone
    /// from here on: what was asked before forgotten, and the serials of
    /// questions going on, so that an answer to one asked before is never
    /// taken for one asked now.
    pub fn answering(&mut self, bluez: &str) {
        self.gone();
        self.bluez = Some(bluez.to_owned());
    }

    /// BlueZ gone from the bus: nobody answered, nothing asked kept, and
    /// the serials of questions going on.
    pub fn gone(&mut self) {
        *self = Self {
            questions: self.questions,
            ..Self::default()
        };
    }

    /// The person asked to pair `device`: questions about it are theirs
    /// to answer until [`Agent::settled`].
    pub fn pairing(&mut self, device: &ObjectPath) {
        self.expected = Some(device.clone());
        self.accepted = true;
    }

    /// The pairing ended, as it did: no question is taken any more, and
    /// one still held is let go.
    pub fn settled(&mut self) {
        self.expected = None;
        self.incoming = false;
        self.accepted = false;
        self.held = None;
    }

    /// The person invites a device to pair while the machine is visible:
    /// the first that asks by digits, while no pairing runs, is taken as
    /// [`Agent::expected`] ([`Agent::incoming`]), and the invitation ends.
    pub const fn invite(&mut self) {
        self.inviting = true;
    }

    /// The invitation ended -- the machine hidden, its time up: a device
    /// that asked in it and has not paired is let go with it.
    pub fn uninvite(&mut self) {
        self.inviting = false;
        if self.incoming {
            self.settled();
        }
    }

    /// The devices the machine is paired with now. One of them that asks
    /// in an invitation is refused: its bond is the person's already, and
    /// a device that asks to replace it -- one that lost its key, or one
    /// that took its address -- is forgotten by the person first, and
    /// paired anew.
    pub fn paired(&mut self, devices: BTreeSet<ObjectPath>) {
        self.paired = devices;
    }

    /// Whether the person invites a device to pair.
    #[must_use]
    pub const fn inviting(&self) -> bool {
        self.inviting
    }

    /// The device that asked to pair in the person's invitation, while its
    /// pairing runs: its end is no answer to a `Pair`, but its being
    /// paired.
    #[must_use]
    pub const fn incoming(&self) -> Option<&ObjectPath> {
        if self.incoming {
            return self.expected.as_ref();
        }
        None
    }

    /// The device whose pairing the person asked for, while it runs.
    #[must_use]
    pub const fn expected(&self) -> Option<&ObjectPath> {
        self.expected.as_ref()
    }

    /// The question the person is asked now, and its serial: new for
    /// every question, which an answer names ([`Agent::answer`]).
    #[must_use]
    pub fn asked(&self) -> Option<(u64, &Question)> {
        self.held
            .as_ref()
            .map(|(_, question, serial)| (*serial, question))
    }

    /// What `call`, a method call to the connection, comes to.
    ///
    /// # Errors
    ///
    /// [`Error::Message`] where the reply cannot be made: `call` was no
    /// method call.
    pub fn decide(&mut self, call: Message) -> Result<Decision, Error> {
        if call.kind() != Kind::MethodCall {
            return Err(Error::Message(atomos_dbus::message::Error::NotACall));
        }
        let from_bluez = call
            .sender()
            .is_some_and(|sender| Some(sender.as_ref()) == self.bluez.as_deref());
        if !from_bluez {
            return refused(&call, ACCESS_DENIED, "BlueZ alone asks the pairing agent");
        }
        let ours = call.path().is_some_and(|path| *path == PATH)
            && call
                .interface()
                .is_some_and(|interface| *interface == INTERFACE);
        let member = call.member().map(ToString::to_string);
        let (true, Some(member)) = (ours, member) else {
            return refused(
                &call,
                UNKNOWN_METHOD,
                "the agent serves org.bluez.Agent1 alone",
            );
        };
        let body = call.body()?;
        let device = body.first().and_then(Value::object_path).cloned();
        let passkey = body.get(1).and_then(Value::uint32);
        let entered = body.get(2).and_then(entered);
        // The first device that asks the person a question in their
        // invitation is theirs to answer; one that asks with nothing to
        // compare, or has digits shown for its own keyboard -- which asks
        // the person nothing, and so is no consent -- is refused below, as
        // every device is that is not the one expected.
        let by_digits = matches!(member.as_str(), "RequestConfirmation" | "RequestPasskey");
        if let Some(asking) = &device
            && self.inviting
            && by_digits
            && self.expected.is_none()
            && !self.paired.contains(asking)
        {
            self.expected = Some(asking.clone());
            self.incoming = true;
            self.inviting = false;
        }
        match (member.as_str(), device) {
            // BlueZ withdraws the question asked, or lets the agent go:
            // the pairing it asked about still ends with BlueZ's answer
            // to `Pair`, and is expected until then.
            ("Release" | "Cancel", _) => {
                let reply = Message::method_return(&call)?;
                if self.held.take().is_some() {
                    self.withdrawn();
                    return Ok(Decision::Withdrawn(reply));
                }
                Ok(Decision::Answered(reply))
            }
            ("RequestPinCode" | "DisplayPinCode", _) => refused(
                &call,
                REJECTED,
                "a legacy PIN, which pairing since Bluetooth 2.1 never asks for",
            ),
            (_, Some(device)) if self.expected.as_ref() != Some(&device) => refused(
                &call,
                REJECTED,
                "no pairing the person asked for: only the device chosen in Settings pairs",
            ),
            ("AuthorizeService", Some(_)) if !self.accepted => refused(
                &call,
                REJECTED,
                "a device that asked to pair connects nothing before the person accepts it",
            ),
            ("AuthorizeService", Some(_)) => {
                // The device being paired connects a service before the
                // pairing is over -- a keyboard its input -- which the
                // person's choice to pair it covers: their asking for the
                // pairing, or their yes to the device that asked.
                Ok(Decision::Answered(Message::method_return(&call)?))
            }
            ("DisplayPasskey", Some(device)) => {
                let (Some(passkey), Some(entered)) = (passkey, entered) else {
                    return refused(&call, REJECTED, "a passkey of another shape than BlueZ's");
                };
                let notice = Notice {
                    device,
                    passkey,
                    entered,
                };
                Ok(Decision::Shown(Message::method_return(&call)?, notice))
            }
            ("RequestConfirmation", Some(device)) => {
                let Some(passkey) = passkey else {
                    return refused(&call, REJECTED, "a passkey of another shape than BlueZ's");
                };
                self.hold(call, Question::Compare { device, passkey })
            }
            ("RequestPasskey", Some(device)) => self.hold(call, Question::Enter { device }),
            ("RequestAuthorization", Some(device)) => self.hold(call, Question::Allow { device }),
            _ => refused(&call, UNKNOWN_METHOD, "no method of org.bluez.Agent1"),
        }
    }

    /// The person's `answer` to question `serial`, the one asked: the
    /// reply to send. An answer is tied to the question the person saw:
    /// one to a question withdrawn since, while another is asked, answers
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`] where nothing is asked, [`Error::Stale`] where
    /// another question is, [`Error::Unanswerable`] where `answer` does
    /// not answer the question -- the question stays asked either way --
    /// and [`Error::Message`] where the reply cannot be made.
    pub fn answer(&mut self, serial: u64, answer: Answer) -> Result<Message, Error> {
        let Some((call, question, asked)) = self.held.take() else {
            return Err(Error::Unasked);
        };
        let reply = match (&question, answer) {
            _ if serial != asked => {
                self.held = Some((call, question, asked));
                return Err(Error::Stale {
                    answered: serial,
                    asked,
                });
            }
            (_, Answer::No) => {
                self.withdrawn();
                return Ok(Message::error(
                    &call,
                    REJECTED,
                    "the person declined the pairing",
                )?);
            }
            (Question::Allow { .. }, Answer::Yes) => Message::method_return(&call)?,
            (Question::Compare { passkey: shown, .. }, Answer::Passkey(passkey))
                if passkey == *shown =>
            {
                Message::method_return(&call)?
            }
            (Question::Enter { .. }, Answer::Passkey(passkey)) if passkey <= HIGHEST_PASSKEY => {
                Message::method_return(&call)?.with_body(vec![Value::from(passkey)])?
            }
            _ => {
                self.held = Some((call, question, asked));
                return Err(Error::Unanswerable);
            }
        };
        self.accepted = true;
        Ok(reply)
    }

    /// A question about a device that asked in the person's invitation
    /// declined or withdrawn: its pairing ends with no answer of BlueZ's to
    /// wait for, and the invitation stands for another -- the person may
    /// decline a stranger and pair their own phone.
    fn withdrawn(&mut self) {
        if self.incoming {
            self.settled();
            self.inviting = true;
        }
    }

    /// `call` held while the person is asked `question`: a second question
    /// while one is asked is refused, as BlueZ asks one at a time.
    fn hold(&mut self, call: Message, question: Question) -> Result<Decision, Error> {
        if self.held.is_some() {
            return refused(&call, REJECTED, "a question is asked already");
        }
        self.questions += 1;
        self.held = Some((call, question.clone(), self.questions));
        Ok(Decision::Asked(question))
    }
}

/// The number of digits typed, a `q`.
const fn entered(value: &Value) -> Option<u16> {
    match value {
        Value::Uint16(count) => Some(*count),
        _ => None,
    }
}

/// `call` refused as `name`, saying `text`.
fn refused(call: &Message, name: ReverseDomainName, text: &str) -> Result<Decision, Error> {
    Ok(Decision::Answered(Message::error(call, name, text)?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;

    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::specified::PEER;
    use atomos_dbus::value::Value;
    use atomos_namespace::ReverseDomainName;

    use super::{
        Agent, Answer, Decision, Error, HIGHEST_PASSKEY, INTERFACE, Notice, PATH, Question,
        REJECTED,
    };

    /// BlueZ's unique name on the bus.
    const BLUEZ: &str = ":1.7";
    const HEADSET: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_13";
    const STRANGER: &str = "/org/bluez/hci0/dev_66_66_66_66_66_66";

    fn path(text: &str) -> ObjectPath {
        ObjectPath::read(text).expect("a path")
    }

    /// `member` of the agent called by `sender` with `body`, as it arrives:
    /// sent, with its serial.
    fn call_from(
        sender: &str,
        at: &str,
        interface: ReverseDomainName,
        member: &str,
        body: Vec<Value>,
    ) -> Message {
        let call = Message::method_call(at, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_sender(sender))
            .and_then(|call| call.with_destination(":1.9"))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
    }

    fn call(member: &str, body: Vec<Value>) -> Message {
        call_from(BLUEZ, PATH, INTERFACE, member, body)
    }

    fn device(at: &str) -> Value {
        Value::ObjectPath(path(at))
    }

    /// The agent, the person pairing the headset.
    fn pairing() -> Agent {
        let mut agent = Agent::of(BLUEZ);
        agent.pairing(&path(HEADSET));
        agent
    }

    /// The error a decision answered with, or none for a return.
    fn refusal(decision: &Decision) -> Option<String> {
        let reply = match decision {
            Decision::Answered(reply) | Decision::Shown(reply, _) | Decision::Withdrawn(reply) => {
                reply
            }
            Decision::Asked(question) => panic!("asked {question:?}"),
        };
        match reply.kind() {
            Kind::MethodReturn => None,
            Kind::Error => Some(reply.error_name().expect("a name").to_string()),
            other => panic!("{other:?}"),
        }
    }

    fn decided(agent: &mut Agent, message: Message) -> Decision {
        agent
            .decide(message)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_question_about_a_device_the_person_did_not_choose_is_refused_unseen() {
        for member in [
            "RequestConfirmation",
            "RequestAuthorization",
            "RequestPasskey",
            "DisplayPasskey",
            "AuthorizeService",
        ] {
            // Nobody pairing at all, and the person pairing another.
            for mut agent in [Agent::of(BLUEZ), pairing()] {
                let body = vec![device(STRANGER), Value::from(123_456_u32), Value::Uint16(0)];
                let decision = decided(&mut agent, call(member, body));
                assert_eq!(
                    refusal(&decision).as_deref(),
                    Some(REJECTED.word()),
                    "{member}"
                );
                assert_eq!(agent.asked(), None);
            }
        }
    }

    #[test]
    fn a_legacy_pin_is_refused_even_for_the_device_being_paired() {
        for (member, body) in [
            ("RequestPinCode", vec![device(HEADSET)]),
            ("DisplayPinCode", vec![device(HEADSET), Value::from("0000")]),
        ] {
            let decision = decided(&mut pairing(), call(member, body));
            assert_eq!(
                refusal(&decision).as_deref(),
                Some(REJECTED.word()),
                "{member}"
            );
        }
    }

    #[test]
    fn only_bluez_may_ask_and_only_the_agent_s_methods() {
        let mut agent = pairing();
        let body = || vec![device(HEADSET), Value::from(1_u32)];
        let stranger = call_from(":1.66", PATH, INTERFACE, "RequestConfirmation", body());
        assert_eq!(
            refusal(&decided(&mut agent, stranger)).as_deref(),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
        // An agent that knows no BlueZ believes nobody.
        let unknowing = call("RequestConfirmation", body());
        assert_eq!(
            refusal(&decided(&mut Agent::default(), unknowing)).as_deref(),
            Some("org.freedesktop.DBus.Error.AccessDenied")
        );
        for unknown in [
            call_from(
                BLUEZ,
                "/elsewhere",
                INTERFACE,
                "RequestConfirmation",
                body(),
            ),
            call_from(BLUEZ, PATH, PEER, "Ping", Vec::new()),
            call("Introspect", vec![device(HEADSET)]),
        ] {
            assert_eq!(
                refusal(&decided(&mut agent, unknown)).as_deref(),
                Some("org.freedesktop.DBus.Error.UnknownMethod")
            );
        }
        let signal = Message::signal(PATH, INTERFACE, "Release").expect("a signal");
        assert!(matches!(agent.decide(signal), Err(Error::Message(_))));
    }

    #[test]
    fn the_device_being_paired_is_compared_and_answered_by_the_person() {
        let mut agent = pairing();
        let decision = decided(
            &mut agent,
            call(
                "RequestConfirmation",
                vec![device(HEADSET), Value::from(123_456_u32)],
            ),
        );
        let question = Question::Compare {
            device: path(HEADSET),
            passkey: 123_456,
        };
        assert!(matches!(&decision, Decision::Asked(asked) if *asked == question));
        assert_eq!(agent.asked(), Some((1, &question)));
        // A second question while one is asked is refused; the first stays.
        let second = decided(
            &mut agent,
            call("RequestAuthorization", vec![device(HEADSET)]),
        );
        assert_eq!(refusal(&second).as_deref(), Some(REJECTED.word()));
        // A comparison is confirmed by the digits it shows, and by no
        // others; an answer of another kind leaves the question asked.
        for unanswerable in [Answer::Passkey(1), Answer::Yes] {
            assert!(matches!(
                agent.answer(1, unanswerable),
                Err(Error::Unanswerable)
            ));
        }
        assert_eq!(agent.asked(), Some((1, &question)));
        let reply = agent.answer(1, Answer::Passkey(123_456)).expect("answered");
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(reply.body().expect("a body"), []);
        assert_eq!(reply.reply_serial(), Some(NonZeroU32::MIN));
        assert_eq!(agent.asked(), None);
        assert!(matches!(agent.answer(1, Answer::Yes), Err(Error::Unasked)));
        assert_eq!(
            Error::Unasked.to_string(),
            "the person answered, and nothing was asked"
        );
    }

    #[test]
    fn an_answer_to_a_question_withdrawn_answers_none_asked_since() {
        let mut agent = pairing();
        let compared = || {
            call(
                "RequestConfirmation",
                vec![device(HEADSET), Value::from(123_456_u32)],
            )
        };
        decided(&mut agent, compared());
        let (seen, _) = agent.asked().expect("asked");
        // Withdrawn, and the same device asks again with the same digits:
        // the answer the person gave the first approves not the second.
        assert!(matches!(
            decided(&mut agent, call("Cancel", Vec::new())),
            Decision::Withdrawn(_)
        ));
        decided(&mut agent, compared());
        let (asked, _) = agent.asked().expect("asked again");
        assert_ne!(asked, seen);
        for stale in [Answer::Passkey(123_456), Answer::No] {
            let refused = agent.answer(seen, stale);
            assert!(
                matches!(refused, Err(Error::Stale { answered, asked: now }) if answered == seen && now == asked),
                "{refused:?}"
            );
        }
        assert_eq!(
            Error::Stale {
                answered: 1,
                asked: 2
            }
            .to_string(),
            "the answer is to question 1, and question 2 is asked"
        );
        // The question asked now stays, for the person's answer to it.
        let reply = agent
            .answer(asked, Answer::Passkey(123_456))
            .expect("answered");
        assert_eq!(reply.kind(), Kind::MethodReturn);
    }

    #[test]
    fn serials_go_on_when_bluez_comes_again() {
        let mut agent = pairing();
        decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
        let (seen, _) = agent.asked().expect("asked");
        agent.gone();
        assert_eq!(agent.asked(), None);
        // A call of BlueZ's while it is gone is nobody's.
        let gone = decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
        assert!(refusal(&gone).is_some());
        agent.answering(BLUEZ);
        assert_eq!(agent.asked(), None);
        assert_eq!(agent.expected(), None);
        agent.pairing(&path(HEADSET));
        decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
        let (asked, _) = agent.asked().expect("asked anew");
        assert!(asked > seen);
        assert!(matches!(
            agent.answer(seen, Answer::Passkey(1)),
            Err(Error::Stale { .. })
        ));
    }

    #[test]
    fn digits_entered_are_passed_on_and_a_no_refuses() {
        let mut agent = pairing();
        let decision = decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
        assert!(matches!(decision, Decision::Asked(Question::Enter { .. })));
        assert!(matches!(
            agent.answer(1, Answer::Passkey(HIGHEST_PASSKEY + 1)),
            Err(Error::Unanswerable)
        ));
        assert!(matches!(
            agent.answer(1, Answer::Yes),
            Err(Error::Unanswerable)
        ));
        let reply = agent.answer(1, Answer::Passkey(42)).expect("answered");
        assert_eq!(reply.body().expect("a body"), [Value::from(42_u32)]);

        let decision = decided(
            &mut agent,
            call("RequestAuthorization", vec![device(HEADSET)]),
        );
        assert!(matches!(decision, Decision::Asked(Question::Allow { .. })));
        // The second question: its own serial.
        let reply = agent.answer(2, Answer::No).expect("answered");
        assert_eq!(
            reply.error_name().map(ToString::to_string).as_deref(),
            Some(REJECTED.word())
        );
    }

    #[test]
    fn digits_to_type_are_shown_and_answered_at_once() {
        let mut agent = pairing();
        let decision = decided(
            &mut agent,
            call(
                "DisplayPasskey",
                vec![device(HEADSET), Value::from(7_u32), Value::Uint16(3)],
            ),
        );
        let Decision::Shown(reply, notice) = decision else {
            panic!("{decision:?}");
        };
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(
            notice,
            Notice {
                device: path(HEADSET),
                passkey: 7,
                entered: 3
            }
        );
        // Of another shape than BlueZ's: refused.
        for (member, body) in [
            ("DisplayPasskey", vec![device(HEADSET), Value::from(7_u32)]),
            (
                "DisplayPasskey",
                vec![device(HEADSET), Value::from(7_u32), Value::from(3_u32)],
            ),
            (
                "RequestConfirmation",
                vec![device(HEADSET), Value::from("seven")],
            ),
        ] {
            let decision = decided(&mut agent, call(member, body));
            assert_eq!(
                refusal(&decision).as_deref(),
                Some(REJECTED.word()),
                "{member}"
            );
        }
    }

    #[test]
    fn the_device_being_paired_may_connect_its_services() {
        let decision = decided(
            &mut pairing(),
            call(
                "AuthorizeService",
                vec![device(HEADSET), Value::from("0x1124")],
            ),
        );
        assert_eq!(refusal(&decision), None);
    }

    #[test]
    fn a_device_that_asked_in_an_invitation_connects_nothing_before_the_person_accepts_it() {
        let connecting = || {
            call(
                "AuthorizeService",
                vec![device(STRANGER), Value::from("0x1124")],
            )
        };
        let mut agent = invited();
        let decision = decided(
            &mut agent,
            call(
                "RequestConfirmation",
                vec![device(STRANGER), Value::from(123_456_u32)],
            ),
        );
        assert!(matches!(decision, Decision::Asked(_)));
        assert_eq!(
            refusal(&decided(&mut agent, connecting())).as_deref(),
            Some(REJECTED.word())
        );
        // Wrong digits accept nothing either.
        assert!(agent.answer(1, Answer::Passkey(123_457)).is_err());
        assert_eq!(
            refusal(&decided(&mut agent, connecting())).as_deref(),
            Some(REJECTED.word())
        );
        agent.answer(1, Answer::Passkey(123_456)).expect("answered");
        assert_eq!(refusal(&decided(&mut agent, connecting())), None);
        // The pairing over, the next device that asks is not accepted yet.
        agent.settled();
        agent.invite();
        decided(&mut agent, call("RequestPasskey", vec![device(STRANGER)]));
        assert_eq!(
            refusal(&decided(&mut agent, connecting())).as_deref(),
            Some(REJECTED.word())
        );
    }

    #[test]
    fn a_cancel_or_release_withdraws_the_question_and_keeps_the_pairing() {
        for member in ["Cancel", "Release"] {
            let mut agent = pairing();
            decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
            let decision = decided(&mut agent, call(member, Vec::new()));
            assert!(matches!(decision, Decision::Withdrawn(_)), "{member}");
            assert_eq!(agent.asked(), None);
            assert_eq!(agent.expected(), Some(&path(HEADSET)));
            let decision = decided(&mut agent, call(member, Vec::new()));
            assert!(matches!(decision, Decision::Answered(_)), "{member}");
            assert_eq!(agent.expected(), Some(&path(HEADSET)));
        }
    }

    /// The agent, the person inviting a device to pair.
    fn invited() -> Agent {
        let mut agent = Agent::of(BLUEZ);
        agent.invite();
        agent
    }

    #[test]
    fn in_an_invitation_the_first_device_that_asks_by_digits_is_the_person_s_to_answer() {
        for (member, body) in [
            (
                "RequestConfirmation",
                vec![device(STRANGER), Value::from(123_456_u32)],
            ),
            ("RequestPasskey", vec![device(STRANGER)]),
        ] {
            let mut agent = invited();
            let decision = decided(&mut agent, call(member, body));
            assert!(matches!(decision, Decision::Asked(_)), "{member}");
            assert_eq!(agent.incoming(), Some(&path(STRANGER)), "{member}");
            assert_eq!(agent.expected(), Some(&path(STRANGER)), "{member}");
            assert!(!agent.inviting(), "{member}");
            // One device at a time: another that asks now is refused.
            let other = decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
            assert_eq!(
                refusal(&other).as_deref(),
                Some(REJECTED.word()),
                "{member}"
            );
        }
    }

    #[test]
    fn in_an_invitation_a_pairing_with_nothing_compared_is_refused() {
        // Nothing compared, or digits shown for the device's own keyboard:
        // the person is asked nothing, and gives no consent.
        for (member, body) in [
            ("RequestAuthorization", vec![device(STRANGER)]),
            (
                "DisplayPasskey",
                vec![device(STRANGER), Value::from(42_u32), Value::Uint16(0)],
            ),
        ] {
            let mut agent = invited();
            let decision = decided(&mut agent, call(member, body));
            assert_eq!(
                refusal(&decision).as_deref(),
                Some(REJECTED.word()),
                "{member}"
            );
            assert_eq!(agent.expected(), None, "{member}");
            assert!(agent.inviting(), "{member}");
        }
        // And without an invitation, the first that asks by digits is too.
        let mut agent = Agent::of(BLUEZ);
        let decision = decided(&mut agent, call("RequestPasskey", vec![device(STRANGER)]));
        assert_eq!(refusal(&decision).as_deref(), Some(REJECTED.word()));
        assert_eq!(agent.incoming(), None);
    }

    #[test]
    fn in_an_invitation_a_device_paired_already_is_refused() {
        let mut agent = invited();
        agent.paired(BTreeSet::from([path(STRANGER)]));
        let decision = decided(&mut agent, call("RequestPasskey", vec![device(STRANGER)]));
        assert_eq!(refusal(&decision).as_deref(), Some(REJECTED.word()));
        assert_eq!(agent.incoming(), None);
        assert!(agent.inviting());
    }

    #[test]
    fn a_device_that_asked_in_an_invitation_and_was_declined_leaves_it_standing() {
        let mut agent = invited();
        decided(&mut agent, call("RequestPasskey", vec![device(STRANGER)]));
        let reply = agent.answer(1, Answer::No).expect("answered");
        assert_eq!(reply.kind(), Kind::Error);
        assert_eq!(agent.expected(), None);
        assert!(agent.inviting());
        // Withdrawn by BlueZ, too.
        decided(&mut agent, call("RequestPasskey", vec![device(HEADSET)]));
        let decision = decided(&mut agent, call("Cancel", Vec::new()));
        assert!(matches!(decision, Decision::Withdrawn(_)));
        assert_eq!(agent.expected(), None);
        assert!(agent.inviting());
        // An invitation that ends lets the device that asked in it go.
        decided(&mut agent, call("RequestPasskey", vec![device(STRANGER)]));
        agent.uninvite();
        assert_eq!((agent.expected(), agent.inviting()), (None, false));
        // A pairing the person asked for outlives an invitation that ends.
        let mut agent = pairing();
        agent.invite();
        agent.uninvite();
        assert_eq!(agent.expected(), Some(&path(HEADSET)));
        assert_eq!(agent.incoming(), None);
    }
}

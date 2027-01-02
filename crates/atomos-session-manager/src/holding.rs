// SPDX-License-Identifier: Apache-2.0

//! The apps' inhibitions as the service holds them, without a socket: what
//! an `Inhibit`, an `Uninhibit` or the bus's word that a connection left
//! does to what the session holds ([`Held`]) and to logind's inhibitors,
//! what the journal is told of it, and the messages the service sends for
//! it -- each inhibition's signal and the change of what the session holds
//! off, then the call's answer.
//!
//! The service's loop ([`crate::program`]) hands each message of the
//! session bus here, logind behind its system bus ([`Logind`]), and sends
//! what comes back; the afl target `drive_session_manager` hands it any
//! sequence of messages, logind standing in, and reads the same.
//!
//! An inhibition is held before logind is asked: an inhibition logind
//! refuses -- polkit's verdict -- is still held for the session's end, and
//! said. logind's inhibitor is kept while the inhibition is held, and let
//! go of with it: given back by its holder, or with everything else its
//! connection held where the bus says the connection left.

use std::collections::BTreeMap;

use atomos_dbus::connection;
use atomos_dbus::message::Message;
use atomos_dbus::owner;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::message::session_manager::{
    SESSION_INHIBITION_HELD, SESSION_INHIBITION_NOT_FORWARDED, SESSION_INHIBITION_REFUSED,
    SESSION_INHIBITION_RELEASED,
};

use crate::ending::{End, Mode};
use crate::inhibition::{Flags, Held, Inhibition, Limits};
use crate::interface::{self, Error, Handled};
use crate::logind::Action;

/// logind as the inhibitions ask it.
pub trait Logind {
    /// What the service keeps while logind holds its inhibitor: the
    /// descriptor logind answered with.
    type Inhibitor;

    /// logind's `block` inhibitor of `what` for `who`, saying `why`.
    ///
    /// # Errors
    ///
    /// [`connection::Error`] where logind refused it, or did not answer.
    fn inhibit(
        &mut self,
        what: &str,
        who: &str,
        why: &str,
    ) -> Result<Self::Inhibitor, connection::Error>;
}

/// What a message from the session bus came to.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a message and taken apart at once, never kept"
)]
#[derive(Debug)]
pub enum Heard {
    /// It asked of the inhibitions, or was the bus's word that a
    /// connection left.
    Inhibitions {
        /// What the service sends for it, in this order: each
        /// inhibition's signal, the change of what the session holds off,
        /// then the call's answer where it was a call.
        sent: Vec<Message>,
        /// The connection that left, by its unique name, where one did.
        left: Option<String>,
    },
    /// It asked the rest of the service, whose answer it is to make.
    Rest(Rest),
}

/// What a message asks that is no inhibition's.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a message and taken apart at once, never kept"
)]
#[derive(Debug)]
pub enum Rest {
    /// It is answered by this message, at once.
    Answer(Message),
    /// It asks for the session's end.
    End(End, Mode),
    /// It asks whether the machine may take this action.
    Can(Action),
    /// It asks for the machine to suspend.
    Suspend,
    /// It is no call, nor the word that a connection left: the
    /// end-session dialog's answer, or what tells the service nothing.
    Signal,
}

/// The inhibitions the session holds, and logind's inhibitors `I` kept
/// for them by their cookies.
#[derive(Debug)]
pub struct Holding<I> {
    held: Held,
    forwarded: BTreeMap<u32, I>,
}

impl<I> Holding<I> {
    /// None held, at most `limits`.
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            held: Held::new(limits),
            forwarded: BTreeMap::new(),
        }
    }

    /// What the session holds.
    #[must_use]
    pub const fn held(&self) -> &Held {
        &self.held
    }

    /// The cookies of the inhibitions logind holds an inhibitor for.
    pub fn forwarded(&self) -> impl Iterator<Item = u32> + '_ {
        self.forwarded.keys().copied()
    }

    /// `message`, which asks what `handled` says
    /// ([`interface::handled`] over [`Holding::held`]), made of what the
    /// session holds: an inhibition held and forwarded to `logind`, given
    /// back by its holder, or everything a connection that left held let
    /// go -- what is said of it told to `journal`.
    ///
    /// # Errors
    ///
    /// [`Error`] where a message to send could not be made.
    pub fn heard(
        &mut self,
        message: &Message,
        handled: Handled,
        logind: &mut impl Logind<Inhibitor = I>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Heard, Error> {
        let sent = match handled {
            Handled::Inhibit(inhibition) => self.inhibit(message, inhibition, logind, journal)?,
            Handled::Uninhibit { cookie, holder } => {
                let before = self.held.inhibited();
                match self.held.give_back(cookie, &holder) {
                    Ok(inhibition) => {
                        let mut sent = self.released(&[(cookie, inhibition)], before, journal)?;
                        sent.push(interface::answered(message, Vec::new())?);
                        sent
                    }
                    Err(refusal) => vec![interface::refusal(message, &refusal.to_string())?],
                }
            }
            Handled::Nothing => {
                let Some(name) = owner::left(message) else {
                    return Ok(Heard::Rest(Rest::Signal));
                };
                let name: &str = name.as_ref();
                let before = self.held.inhibited();
                let gone = self.held.left(name);
                return Ok(Heard::Inhibitions {
                    sent: self.released(&gone, before, journal)?,
                    left: Some(name.to_owned()),
                });
            }
            Handled::Answer(answer) => return Ok(Heard::Rest(Rest::Answer(answer))),
            Handled::End(end, mode) => return Ok(Heard::Rest(Rest::End(end, mode))),
            Handled::Can(action) => return Ok(Heard::Rest(Rest::Can(action))),
            Handled::Suspend => return Ok(Heard::Rest(Rest::Suspend)),
        };
        Ok(Heard::Inhibitions { sent, left: None })
    }

    /// Holds `inhibition`, asked by `call`, forwarded to `logind`: the
    /// signals, then the answer -- the cookie, or the refusal alone.
    fn inhibit(
        &mut self,
        call: &Message,
        inhibition: Inhibition,
        logind: &mut impl Logind<Inhibitor = I>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Message>, Error> {
        let what = inhibition.flags.logind();
        let who = named(&inhibition);
        let (reason, flags) = (inhibition.reason.clone(), inhibition.flags);
        let before = self.held.inhibited();
        let cookie = match self.held.hold(inhibition) {
            Ok(cookie) => cookie,
            Err(refusal) => {
                journal.say(
                    Priority::Warning,
                    &SESSION_INHIBITION_REFUSED,
                    format_args!("an inhibition of {who} refused: {refusal}"),
                );
                return Ok(vec![interface::refusal(call, &refusal.to_string())?]);
            }
        };
        let forwarded = match what {
            Some(what) => match logind.inhibit(&what, &who, &reason) {
                Ok(inhibitor) => {
                    self.forwarded.insert(cookie, inhibitor);
                    format!("held at logind as {what}")
                }
                Err(error) => {
                    journal.say(
                        Priority::Warning,
                        &SESSION_INHIBITION_NOT_FORWARDED,
                        format_args!(
                            "logind holds no {what} for {who}, the session's end is asked still: {}",
                            said(&error)
                        ),
                    );
                    "held by the session alone, logind refused".to_owned()
                }
            },
            None => "held by the session alone".to_owned(),
        };
        journal.say(
            Priority::Info,
            &SESSION_INHIBITION_HELD,
            format_args!(
                "inhibition {cookie} of {who} ({:#x}, {reason:?}): {forwarded}",
                flags.bits()
            ),
        );
        let mut sent = vec![interface::inhibitor_signal("InhibitorAdded", cookie)?];
        sent.extend(self.changed(before)?);
        sent.push(interface::answered(call, vec![cookie.into()])?);
        Ok(sent)
    }

    /// Lets go at logind of the inhibitions `gone`, which the session let
    /// go of: each one's removal to send, and what the session holds off
    /// where it changed from `before`.
    fn released(
        &mut self,
        gone: &[(u32, Inhibition)],
        before: Flags,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Message>, Error> {
        let mut sent = Vec::with_capacity(gone.len() + 1);
        for (cookie, inhibition) in gone {
            // The inhibitor dropped: logind lets go of it.
            self.forwarded.remove(cookie);
            journal.say(
                Priority::Info,
                &SESSION_INHIBITION_RELEASED,
                format_args!("inhibition {cookie} of {} let go", named(inhibition)),
            );
            sent.push(interface::inhibitor_signal("InhibitorRemoved", *cookie)?);
        }
        sent.extend(self.changed(before)?);
        Ok(sent)
    }

    /// `PropertiesChanged`, where what the session holds off changed from
    /// `before`.
    fn changed(&self, before: Flags) -> Result<Option<Message>, Error> {
        let now = self.held.inhibited();
        (now != before)
            .then(|| interface::actions_changed(now))
            .transpose()
    }
}

/// Who holds `inhibition`, as logind and the journal name it: the app's
/// identifier, or its connection's unique name where it gave none.
fn named(inhibition: &Inhibition) -> String {
    if inhibition.application.is_empty() {
        inhibition.holder.clone()
    } else {
        inhibition.application.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use atomos_dbus::connection;
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::specified::{BUS, BUS_PATH};
    use atomos_dbus::value::Value;
    use atomos_journal::Recording;

    use super::{Heard, Holding, Logind, Rest};
    use crate::inhibition::{Flags, Limits};
    use crate::interface::{self, NAME, PATH};

    /// logind, standing in: each inhibitor it holds by its number, while
    /// the service keeps it; refusing every one while `refusing`.
    #[derive(Default)]
    struct Stand {
        holds: Rc<RefCell<Vec<u32>>>,
        given: u32,
        refusing: bool,
    }

    /// An inhibitor of [`Stand`]'s: let go of as it is dropped.
    #[derive(Debug)]
    struct Kept {
        number: u32,
        holds: Rc<RefCell<Vec<u32>>>,
    }

    impl Drop for Kept {
        fn drop(&mut self) {
            self.holds
                .borrow_mut()
                .retain(|number| *number != self.number);
        }
    }

    impl Logind for Stand {
        type Inhibitor = Kept;

        fn inhibit(&mut self, _: &str, _: &str, _: &str) -> Result<Kept, connection::Error> {
            if self.refusing {
                return Err(connection::Error::Unexpected { method: "Inhibit" });
            }
            self.given += 1;
            self.holds.borrow_mut().push(self.given);
            Ok(Kept {
                number: self.given,
                holds: Rc::clone(&self.holds),
            })
        }
    }

    /// A call of `member` with `body` from `sender`, as the bus hands it
    /// on.
    fn asking(member: &str, sender: &str, body: Vec<Value>) -> Message {
        let message = Message::method_call(PATH, member)
            .and_then(|call| call.with_interface(NAME))
            .and_then(|call| call.with_sender(sender))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        let bytes = message.encode(std::num::NonZeroU32::MIN).expect("written");
        Message::read(&bytes).expect("read")
    }

    /// `Inhibit` of `flags` from `sender`.
    fn inhibiting(sender: &str, flags: Flags) -> Message {
        asking(
            "Inhibit",
            sender,
            vec![
                "app".into(),
                0_u32.into(),
                "busy".into(),
                flags.bits().into(),
            ],
        )
    }

    /// The bus's word that `name` left.
    fn leaving(name: &str) -> Message {
        let signal = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
            .and_then(|signal| signal.with_sender(BUS.word()))
            .and_then(|signal| signal.with_body(vec![name.into(), name.into(), "".into()]))
            .expect("the bus's word");
        let bytes = signal.encode(std::num::NonZeroU32::MIN).expect("written");
        Message::read(&bytes).expect("read")
    }

    /// `message` heard by `holding`: what it sends, by each message's
    /// member or kind, and who left.
    fn heard_by(
        holding: &mut Holding<Kept>,
        logind: &mut Stand,
        message: &Message,
    ) -> (Vec<String>, Option<String>) {
        let handled = interface::handled(message, holding.held()).expect("handled");
        let mut journal = Recording::default();
        match holding
            .heard(message, handled, logind, &mut journal)
            .expect("made")
        {
            Heard::Inhibitions { sent, left } => (
                sent.iter()
                    .map(|sent| match sent.kind() {
                        Kind::Signal => sent.member().map_or_default(ToString::to_string),
                        kind => format!("{kind:?}"),
                    })
                    .collect(),
                left,
            ),
            Heard::Rest(rest) => panic!("not the inhibitions': {rest:?}"),
        }
    }

    /// Verifies: decision 0209 (an inhibition forwarded to logind while it
    /// is held). Technique: state transition, held, given back by another
    /// and by its holder. Oracle: the signals gnome-session sends, in its
    /// order, and logind's stand-in.
    #[test]
    fn an_inhibition_is_held_at_logind_until_its_holder_gives_it_back() {
        let mut logind = Stand::default();
        let mut holding = Holding::new(Limits::SESSION);
        let (sent, _) = heard_by(
            &mut holding,
            &mut logind,
            &inhibiting(":1.5", Flags::LOGOUT),
        );
        assert_eq!(
            sent,
            ["InhibitorAdded", "PropertiesChanged", "MethodReturn"]
        );
        assert_eq!(*logind.holds.borrow(), [1]);
        let cookie = holding.forwarded().next().expect("forwarded");
        let (sent, _) = heard_by(
            &mut holding,
            &mut logind,
            &asking("Uninhibit", ":1.6", vec![cookie.into()]),
        );
        assert_eq!(sent, ["Error"], "another's is refused");
        assert_eq!(*logind.holds.borrow(), [1]);
        let (sent, _) = heard_by(
            &mut holding,
            &mut logind,
            &asking("Uninhibit", ":1.5", vec![cookie.into()]),
        );
        assert_eq!(
            sent,
            ["InhibitorRemoved", "PropertiesChanged", "MethodReturn"]
        );
        assert!(logind.holds.borrow().is_empty(), "logind let go");
        assert_eq!(holding.forwarded().count(), 0);
    }

    /// Verifies: decision 0209 (what a connection held let go when it
    /// leaves the bus). Technique: state transition, two connections, one
    /// leaving. Oracle: the bus's `NameOwnerChanged` and logind's
    /// stand-in.
    #[test]
    fn a_connection_that_leaves_lets_go_of_all_it_held_and_no_other() {
        let mut logind = Stand::default();
        let mut holding = Holding::new(Limits::SESSION);
        for (sender, flags) in [
            (":1.5", Flags::LOGOUT),
            (":1.5", Flags::SUSPEND),
            (":1.7", Flags::IDLE),
        ] {
            heard_by(&mut holding, &mut logind, &inhibiting(sender, flags));
        }
        assert_eq!(*logind.holds.borrow(), [1, 2, 3]);
        let (sent, gone) = heard_by(&mut holding, &mut logind, &leaving(":1.5"));
        assert_eq!(
            sent,
            ["InhibitorRemoved", "InhibitorRemoved", "PropertiesChanged"]
        );
        assert_eq!(gone.as_deref(), Some(":1.5"));
        assert_eq!(*logind.holds.borrow(), [3], "the other's kept");
        assert_eq!(holding.held().inhibited(), Flags::IDLE);
        let (sent, gone) = heard_by(&mut holding, &mut logind, &leaving(":1.9"));
        assert!(sent.is_empty(), "nothing held, nothing said");
        assert_eq!(gone.as_deref(), Some(":1.9"));
    }

    /// Verifies: decision 0209 (an inhibition logind refuses still held
    /// for the session's end). Technique: fault injection, logind refusing.
    /// Oracle: the module's documentation.
    #[test]
    fn an_inhibition_logind_refuses_is_held_by_the_session_alone() {
        let mut logind = Stand {
            refusing: true,
            ..Stand::default()
        };
        let mut holding = Holding::new(Limits::SESSION);
        let (sent, _) = heard_by(
            &mut holding,
            &mut logind,
            &inhibiting(":1.5", Flags::LOGOUT),
        );
        assert_eq!(
            sent,
            ["InhibitorAdded", "PropertiesChanged", "MethodReturn"]
        );
        assert_eq!(holding.held().holding(Flags::LOGOUT).len(), 1);
        assert_eq!(holding.forwarded().count(), 0);
        // What logind has no counterpart for is not asked of it.
        logind.refusing = false;
        heard_by(
            &mut holding,
            &mut logind,
            &inhibiting(":1.5", Flags::SWITCH),
        );
        assert!(logind.holds.borrow().is_empty());
    }

    /// Verifies: decision 0209. Technique: partition, a signal that is no
    /// leaving and a call answered at once. Oracle: the module's
    /// documentation -- they are the rest of the service's.
    #[test]
    fn what_asks_no_inhibition_is_handed_back() {
        let mut logind = Stand::default();
        let mut holding: Holding<Kept> = Holding::new(Limits::SESSION);
        let mut journal = Recording::default();
        let other = Message::signal(PATH, NAME, "Whatever")
            .and_then(|signal| signal.with_sender(":1.5"))
            .expect("a signal");
        let handled = interface::handled(&other, holding.held()).expect("handled");
        assert!(matches!(
            holding.heard(&other, handled, &mut logind, &mut journal),
            Ok(Heard::Rest(Rest::Signal))
        ));
        let asked = asking("IsInhibited", ":1.5", vec![1_u32.into()]);
        let handled = interface::handled(&asked, holding.held()).expect("handled");
        assert!(matches!(
            holding.heard(&asked, handled, &mut logind, &mut journal),
            Ok(Heard::Rest(Rest::Answer(_)))
        ));
        assert_eq!(journal.said(), Vec::<&str>::new(), "nothing said");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Who owns a well-known name, followed, and whom a program believes for
//! it: the one follower every atomos program without GLib uses where it
//! heeds a service by its name -- logind, dconf's writer, NetworkManager,
//! `wpa_supplicant`, the shell -- instead of a copy of its own in each.
//!
//! **Two rules of trust**, both the D-Bus Specification's:
//!
//! - **The bus alone speaks as the bus.** A bus sets every message's
//!   sender itself, so `org.freedesktop.DBus` is the sender of the bus's
//!   own messages and of nobody else's. Who owns the name is taken from the
//!   bus's `NameOwnerChanged` alone: the same signal from any other sender
//!   -- the owner itself among them, which could otherwise hand the
//!   program's next calls to whom it chose -- says nothing of the owner.
//! - **Only the owner speaks as the name.** A message counts as the
//!   service's ([`Heard::FromOwner`]) where its sender is the unique name
//!   that owns the name at the moment the message comes, and nobody's
//!   where nobody owns it. A match rule that names the service's name does
//!   not do this for the program: the bus delivers a signal sent to the
//!   program by name past every rule, and the program cannot see whether
//!   the bus honours a rule at all.
//!
//! **Nothing falls between.** [`Followed::follow`] asks the bus to send the
//! name's changes ([`rule`]) before it asks who owns the name
//! (`GetNameOwner`), so every change after the answer is sent to the
//! program. The answer is who owns the name now ([`Followed::owner`]): the
//! one a program calls and heeds from then on. The changes that came
//! before it, while it was waited for, are already in the connection's
//! queue, and so are the messages around them; those are judged by the
//! owner they came under -- the old owner the first queued change names,
//! then each queued change in its turn -- so that each is believed exactly
//! when its sender owned the name as it came. The queued changes are past
//! already, the answer said their outcome: they are no change to the
//! program ([`Heard::Other`]), and once the last of them is heard, the
//! answer judges again. Where the connection let a message go
//! ([`Connection::let_go`]), what came before it is believed of nobody: the
//! message let go may have been the change it came under, and a chain of
//! the changes kept cannot show it -- the owner may have left and come
//! back. The same holds where the owner is asked again
//! ([`Followed::ask_again`]), as a program does where its connection let
//! messages go: a change among them may be lost, and nothing else says it.
//! The follower is to hear every message the connection hands on, in
//! order, for it counts what is queued.
//!
//! **What a program does with a change is its own**, said in its own
//! documentation: the compositor ends its session, the settings daemon and
//! the network manager heed the new owner, the keyring registers with it.
//! [`Heard::Owner`] comes once per change, never for a word of the bus that
//! changes nothing, and [`Followed::ask_again`] says a change it learned
//! the same way. A program that heeds nobody but the service keeps only
//! what the bus and the owner send while a call waits
//! ([`Followed::heeded`], [`Connection::keep_only_from`]).
//!
//! GLib's programs follow a name by GDBus's own follower
//! (`g_bus_watch_name`), which keeps the same two rules: decision 0150
//! keeps GDBus beside this crate where GTK forces it.

use std::time::Duration;

use crate::connection::{Connection, Error};
use crate::matching::{self, MatchRule};
use crate::message::{Kind, Message};
use crate::names::BusName;
use crate::specified::{BUS, BUS_PATH};
use crate::value::Value;

/// The bus's signal that a name changed hands: `(s name, s old_owner, s
/// new_owner)`, an empty owner being nobody.
pub const NAME_OWNER_CHANGED: &str = "NameOwnerChanged";

/// The rule that has the bus send its `NameOwnerChanged` of `name`, and
/// nothing else: the bus as its sender, the bus's object, interface and
/// signal, and `name` as its first argument.
///
/// # Errors
///
/// [`matching::Error`] where `name` breaks a bus name's grammar.
pub fn rule(name: &str) -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())?
        .interface(BUS.word())?
        .member(NAME_OWNER_CHANGED)?
        .path(BUS_PATH)?
        .argument(0, name)
}

/// The rule that has the bus send its word of every connection's
/// departure: its `NameOwnerChanged` whose new owner is empty, the bus as
/// its sender ([`left`] reads it).
///
/// # Errors
///
/// None the rule's own grammar gives; as [`MatchRule`]'s builders.
pub fn departures() -> Result<MatchRule, matching::Error> {
    MatchRule::new()
        .kind(Kind::Signal)
        .sender(BUS.word())?
        .interface(BUS.word())?
        .member(NAME_OWNER_CHANGED)?
        .path(BUS_PATH)?
        .argument(2, "")
}

/// The unique name `message` says left the bus: where it is the bus's own
/// `NameOwnerChanged` -- from the bus, of the bus's object, interface and
/// signal -- of a unique name whose new owner is empty. The same signal
/// from anybody but the bus says nothing.
#[must_use]
pub fn left(message: &Message) -> Option<BusName> {
    if !from_the_bus(message) {
        return None;
    }
    match message.body() {
        Ok([Value::String(name), Value::String(_), Value::String(owner)]) if owner.is_empty() => {
            unique(name)
        }
        _ => None,
    }
}

/// Whether `message` is the bus's own `NameOwnerChanged`: from the bus, of
/// the bus's object, interface and signal.
fn from_the_bus(message: &Message) -> bool {
    let is = |field: Option<&str>, wanted: &str| field == Some(wanted);
    message.kind() == Kind::Signal
        && is(message.sender().map(AsRef::as_ref), BUS.word())
        && is(message.path().map(AsRef::as_ref), BUS_PATH)
        && is(message.interface().map(AsRef::as_ref), BUS.word())
        && is(message.member().map(AsRef::as_ref), NAME_OWNER_CHANGED)
}

/// What a message is to a program that follows a name's owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// The name changed hands since the program last knew: owned by this
    /// unique name now, or by nobody.
    Owner(Option<BusName>),
    /// A message from the unique name that owned the name as it came.
    FromOwner,
    /// Anything else, which says nothing as the name: a stranger's message
    /// -- one that names the name, or forges the bus's signal, among them
    /// --, the bus's word of another name or of a change already past, or a
    /// message while nobody owns the name.
    Other,
}

/// A well-known name and who owns it, as the bus says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    name: BusName,
    /// Who owns the name now, as the bus last said.
    owner: Option<BusName>,
    /// Who owned it as the next message the connection hands on came.
    judging: Option<BusName>,
    /// How many of the bus's changes of the name, past when the owner was
    /// last asked, are still to be heard in the connection's queue.
    past: usize,
    /// How many of the queued messages, which came before a message the
    /// connection let go, are still to be heard: nobody's.
    doubtful: usize,
}

impl Followed {
    /// `name` followed on `connection`, each call waited for `within`: the
    /// bus asked to send its changes ([`rule`]), then who owns it now.
    ///
    /// # Errors
    ///
    /// [`Error::Rule`] where `name` is no bus name, and what failed on the
    /// connection.
    pub fn follow(
        connection: &mut Connection,
        name: &str,
        within: Duration,
    ) -> Result<Self, Error> {
        let name =
            BusName::read(name).map_err(|source| Error::Rule(matching::Error::Name(source)))?;
        connection.add_match(&rule(&name)?, within)?;
        let mut followed = Self {
            name,
            owner: None,
            judging: None,
            past: 0,
            doubtful: 0,
        };
        followed.ask_again(connection, within)?;
        Ok(followed)
    }

    /// `name` to be followed, nobody believed to own it until the bus's
    /// answer is taken ([`Followed::answered`]): the follower a program on
    /// the event loop drives (`crate::dispatch`), whose loop hands on the
    /// bus's changes after the answer in their order, and nothing before.
    ///
    /// # Errors
    ///
    /// [`matching::Error::Name`] where `name` is no bus name.
    pub fn unasked(name: &str) -> Result<Self, matching::Error> {
        Ok(Self {
            name: BusName::read(name).map_err(matching::Error::Name)?,
            owner: None,
            judging: None,
            past: 0,
            doubtful: 0,
        })
    }

    /// The bus's `answer` of who owns the name taken as who owns it now,
    /// nothing queued before it left to judge: whether the name changed
    /// hands since the program last knew.
    pub fn answered(&mut self, answer: Option<BusName>) -> Heard {
        self.settle(answer, std::iter::empty(), 0)
    }

    /// Who owns the name asked of the bus again, on `connection` within
    /// `within`: where messages were let go, a change among them. Whether
    /// the name changed hands since the program last knew.
    ///
    /// # Errors
    ///
    /// What failed on the connection.
    pub fn ask_again(
        &mut self,
        connection: &mut Connection,
        within: Duration,
    ) -> Result<Heard, Error> {
        let answer = connection.name_owner(&self.name, within)?;
        let (queued, before_loss) = connection.queued();
        Ok(self.settle(answer, queued, before_loss))
    }

    /// The name followed.
    #[must_use]
    pub const fn name(&self) -> &BusName {
        &self.name
    }

    /// Who owns the name now, as the bus last said: `None` where nobody
    /// does. The one a program calls.
    #[must_use]
    pub const fn owner(&self) -> Option<&BusName> {
        self.owner.as_ref()
    }

    /// The senders a program that heeds nobody but the name's owner keeps
    /// while a call waits ([`Connection::keep_only_from`]): the bus, and the
    /// owner where somebody owns the name. What came before is queued
    /// already, whoever sent it.
    #[must_use]
    pub fn heeded(&self) -> Vec<String> {
        std::iter::once(BUS.word().to_owned())
            .chain(self.owner.iter().map(ToString::to_string))
            .collect()
    }

    /// What `message`, the next the connection handed on, is: the bus's
    /// word that the name changed hands, followed; a message from the owner
    /// it came under; or anything else.
    pub fn heard(&mut self, message: &Message) -> Heard {
        if self.doubtful > 0 {
            // Came before a message let go, which may have been the change
            // it came under: no word of the owner, and nobody's.
            self.doubtful -= 1;
            return Heard::Other;
        }
        if let Some((_, new)) = self.change(message) {
            if self.past > 0 {
                // A change the answer already said: it moves the judging
                // alone, and the last of them hands it back to the answer.
                self.past -= 1;
                self.judging = if self.past == 0 {
                    self.owner.clone()
                } else {
                    new
                };
                return Heard::Other;
            }
            self.judging.clone_from(&new);
            return self.moved(new);
        }
        match (message.sender(), &self.judging) {
            (Some(sender), Some(owner)) if sender == owner => Heard::FromOwner,
            _ => Heard::Other,
        }
    }

    /// The bus's `answer` taken as who owns the name now, and the messages
    /// still `queued`, which came before it: the first `before_loss` of
    /// them, which came before a message let go, believed of nobody; the
    /// rest judged by the owner the first of the bus's changes of the name
    /// among them began from -- each later one heard in its turn --, or by
    /// the answer where none is queued. Whether the name changed hands
    /// since the program last knew.
    fn settle<'a>(
        &mut self,
        answer: Option<BusName>,
        queued: impl Iterator<Item = &'a Message>,
        before_loss: usize,
    ) -> Heard {
        let mut changes = queued
            .skip(before_loss)
            .filter_map(|message| self.change(message));
        let first = changes.next();
        let past = changes.count() + usize::from(first.is_some());
        self.judging = first.map_or_else(|| answer.clone(), |(old, _)| old);
        self.past = past;
        self.doubtful = before_loss;
        self.moved(answer)
    }

    /// `owner` taken as who owns the name now: whether that is a change.
    fn moved(&mut self, owner: Option<BusName>) -> Heard {
        if owner == self.owner {
            return Heard::Other;
        }
        self.owner.clone_from(&owner);
        Heard::Owner(owner)
    }

    /// The old and the new owner, where `message` is the bus's
    /// `NameOwnerChanged` of the name: from the bus, of the bus's object,
    /// interface and signal, of the signal's arguments. An owner the bus
    /// names that is no unique name is believed to be nobody.
    fn change(&self, message: &Message) -> Option<(Option<BusName>, Option<BusName>)> {
        if !from_the_bus(message) {
            return None;
        }
        let Ok([Value::String(name), Value::String(old), Value::String(new)]) = message.body()
        else {
            return None;
        };
        (*name == *self.name).then(|| (unique(old), unique(new)))
    }
}

/// The unique name `owner` is, as `NameOwnerChanged` says it: `None` for
/// the empty owner, nobody, and for anything that is no unique name.
fn unique(owner: &str) -> Option<BusName> {
    BusName::read(owner).ok().filter(BusName::is_unique)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_namespace::{ReverseDomainName, Standard};
    use proptest::option;
    use proptest::prelude::{Strategy, any, prop_assert_eq, prop_oneof, proptest};
    use proptest::sample::Index;

    use super::{
        BUS, BUS_PATH, Followed, Heard, NAME_OWNER_CHANGED, departures, left, rule, unique,
    };
    use crate::message::Message;
    use crate::names::BusName;

    /// The name the tests follow.
    const NAME: &str = "org.freedesktop.login1";

    /// `message` as a program receives it: written, and read back.
    fn received(message: &Message) -> Message {
        Message::read(&message.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
    }

    /// The unique name of peer `peer`.
    fn peer(peer: u8) -> String {
        format!(":1.{peer}")
    }

    /// A `NameOwnerChanged` of `name` from `old` to `new`, sent by
    /// `sender`.
    fn changed(sender: &str, name: &str, old: &str, new: &str) -> Message {
        received(
            &Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                .and_then(|signal| signal.with_sender(sender))
                .and_then(|signal| signal.with_body(vec![name.into(), old.into(), new.into()]))
                .expect("a signal"),
        )
    }

    /// A signal of the service's interface from `sender`, its body naming
    /// `body`.
    fn said(sender: &str, body: &str) -> Message {
        received(
            &Message::signal(
                "/org/freedesktop/login1",
                ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.login1.Manager",
                ),
                "PrepareForSleep",
            )
            .and_then(|signal| signal.with_sender(sender))
            .and_then(|signal| signal.with_body(vec![body.into()]))
            .expect("a signal"),
        )
    }

    /// The follower of [`NAME`], believing `owner` owns it.
    fn believing(owner: Option<&str>) -> Followed {
        let owner = owner.map(|owner| BusName::read(owner).expect("a unique name"));
        Followed {
            name: BusName::read(NAME).expect("a name"),
            judging: owner.clone(),
            owner,
            past: 0,
            doubtful: 0,
        }
    }

    /// The owner `owner` is: a peer's unique name, or nobody.
    fn owned(owner: Option<u8>) -> Option<BusName> {
        owner.map(|owner| BusName::read(&peer(owner)).expect("a unique name"))
    }

    /// Verifies: REQ-BUS-1. Technique: syntax. Oracle: specification.
    #[test]
    fn the_rule_asks_for_the_bus_s_word_of_the_name_alone() {
        let rule = rule(NAME).expect("a rule");
        assert_eq!(
            rule.to_string(),
            "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',\
             member='NameOwnerChanged',path='/org/freedesktop/DBus',\
             arg0='org.freedesktop.login1'"
        );
        assert!(rule.matches(&changed(BUS.word(), NAME, "", ":1.4")));
        assert!(!rule.matches(&changed(BUS.word(), "org.example.Other", "", ":1.4")));
    }

    /// Verifies: REQ-BUS-1. Technique: partition -- the bus's word of a
    /// departure, of a name taken, a stranger's forgery, a well-known name
    /// let go. Oracle: specification -- `NameOwnerChanged`'s arguments in
    /// the D-Bus Specification 0.43.
    #[test]
    fn a_departure_is_the_bus_s_word_that_a_unique_name_has_no_owner() {
        let rule = departures().expect("a rule");
        assert_eq!(
            rule.to_string(),
            "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',\
             member='NameOwnerChanged',path='/org/freedesktop/DBus',arg2=''"
        );
        let gone = changed(BUS.word(), &peer(7), &peer(7), "");
        assert!(rule.matches(&gone));
        assert_eq!(left(&gone), owned(Some(7)));
        for word in [
            // A name taken, not left.
            changed(BUS.word(), &peer(7), "", &peer(7)),
            // A stranger's forgery of the bus's word.
            changed(&peer(9), &peer(7), &peer(7), ""),
            // A well-known name let go: its owner is still there.
            changed(BUS.word(), NAME, &peer(7), ""),
            said(BUS.word(), ""),
            // Another signal of the bus's with the same body, the signal
            // of another body, and of another interface.
            received(
                &Message::signal(BUS_PATH, BUS, "NameLost")
                    .and_then(|signal| signal.with_sender(BUS.word()))
                    .and_then(|signal| {
                        signal.with_body(vec![peer(7).into(), peer(7).into(), "".into()])
                    })
                    .expect("a signal"),
            ),
            received(
                &Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                    .and_then(|signal| signal.with_sender(BUS.word()))
                    .and_then(|signal| signal.with_body(vec![peer(7).into()]))
                    .expect("a signal"),
            ),
            received(
                &Message::signal(
                    BUS_PATH,
                    atomos_namespace::name!("Test"),
                    NAME_OWNER_CHANGED,
                )
                .and_then(|signal| signal.with_sender(BUS.word()))
                .and_then(|signal| {
                    signal.with_body(vec![peer(7).into(), peer(7).into(), "".into()])
                })
                .expect("a signal"),
            ),
            // A call is no signal, though it says the same; a signal with
            // no sender is nobody's.
            received(
                &Message::method_call(BUS_PATH, NAME_OWNER_CHANGED)
                    .and_then(|call| call.with_interface(BUS))
                    .and_then(|call| call.with_sender(BUS.word()))
                    .and_then(|call| {
                        call.with_body(vec![peer(7).into(), peer(7).into(), "".into()])
                    })
                    .expect("a call"),
            ),
            received(
                &Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                    .and_then(|signal| {
                        signal.with_body(vec![peer(7).into(), peer(7).into(), "".into()])
                    })
                    .expect("a signal"),
            ),
        ] {
            assert_eq!(left(&word), None, "{word:?}");
        }
        assert!(!rule.matches(&changed(BUS.word(), &peer(7), "", &peer(7))));
    }

    /// Verifies: REQ-BUS-1. Technique: state transition -- a follower made
    /// before the bus's answer, then answered. Oracle: specification --
    /// nobody is believed until the bus says, and its answer is the owner.
    #[test]
    fn a_follower_unasked_believes_nobody_until_the_bus_answers() {
        let mut followed = Followed::unasked(NAME).expect("a follower");
        assert_eq!(followed.owner(), None);
        assert_eq!(followed.name().as_ref(), NAME);
        assert_eq!(
            followed.answered(owned(Some(3))),
            Heard::Owner(owned(Some(3)))
        );
        assert_eq!(followed.answered(owned(Some(3))), Heard::Other);
        assert_eq!(followed.owner(), owned(Some(3)).as_ref());
        assert_eq!(followed.answered(None), Heard::Owner(None));
        assert!(Followed::unasked("not a name").is_err());
    }

    /// Verifies: REQ-BUS-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_owner_changes_by_the_bus_s_word_of_the_name_alone() {
        let mut followed = believing(Some(":1.4"));
        // The bus's word of another name, a stranger's forgery and the
        // owner's own, each naming a new owner: nobody's word of the owner.
        for message in [
            changed(BUS.word(), "org.example.Other", ":1.4", ":1.9"),
            changed(":1.9", NAME, ":1.4", ":1.9"),
            received(
                &Message::method_call(BUS_PATH, NAME_OWNER_CHANGED)
                    .and_then(|call| call.with_interface(BUS))
                    .and_then(|call| call.with_sender(BUS.word()))
                    .and_then(|call| {
                        call.with_body(vec![NAME.into(), ":1.4".into(), ":1.9".into()])
                    })
                    .expect("a call"),
            ),
        ] {
            assert_eq!(followed.heard(&message), Heard::Other);
            assert_eq!(followed.owner(), owned(Some(4)).as_ref());
        }
        let forged = changed(":1.4", NAME, ":1.4", ":1.9");
        assert_eq!(followed.heard(&forged), Heard::FromOwner);
        assert_eq!(followed.owner(), owned(Some(4)).as_ref());
        // The bus's own: the name changed hands, then it was let go.
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, ":1.4", ":1.9")),
            Heard::Owner(owned(Some(9)))
        );
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, ":1.9", "")),
            Heard::Owner(None)
        );
        assert_eq!(followed.owner(), None);
    }

    /// Verifies: REQ-BUS-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_word_of_the_bus_not_of_the_signal_s_shape_or_naming_no_unique_owner_trusts_nobody() {
        let mut followed = believing(Some(":1.4"));
        // Two of the three names, and the three of another type: no word of
        // the name at all.
        let short = received(
            &Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                .and_then(|signal| signal.with_sender(BUS.word()))
                .and_then(|signal| signal.with_body(vec![NAME.into(), ":1.4".into()]))
                .expect("a signal"),
        );
        let typed = received(
            &Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
                .and_then(|signal| signal.with_sender(BUS.word()))
                .and_then(|signal| signal.with_body(vec![NAME.into(), 4_u32.into(), 9_u32.into()]))
                .expect("a signal"),
        );
        let elsewhere = received(
            &Message::signal("/org/freedesktop/DBus/Other", BUS, NAME_OWNER_CHANGED)
                .and_then(|signal| signal.with_sender(BUS.word()))
                .and_then(|signal| signal.with_body(vec![NAME.into(), "".into(), ":1.9".into()]))
                .expect("a signal"),
        );
        for message in [short, typed, elsewhere] {
            assert_eq!(followed.heard(&message), Heard::Other);
            assert_eq!(followed.owner(), owned(Some(4)).as_ref());
        }
        // A well-known name, or none that reads, said to own it: nobody
        // is believed.
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, ":1.4", "org.example.Impostor")),
            Heard::Owner(None)
        );
        assert_eq!(unique("not a name"), None);
        assert_eq!(unique(""), None);
        assert_eq!(unique(":1.4"), owned(Some(4)));
    }

    /// Verifies: REQ-BUS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_is_the_name_s_only_from_its_owner() {
        let mut followed = believing(Some(":1.4"));
        assert_eq!(followed.heard(&said(":1.4", "")), Heard::FromOwner);
        // A stranger, one that names the service's name or its owner in
        // the body among them, and a message with no sender at all.
        assert_eq!(followed.heard(&said(":1.9", "")), Heard::Other);
        assert_eq!(followed.heard(&said(":1.9", NAME)), Heard::Other);
        assert_eq!(followed.heard(&said(":1.9", ":1.4")), Heard::Other);
        let unsent = Message::signal("/a", atomos_namespace::name!("Test"), "B").expect("a signal");
        assert_eq!(followed.heard(&unsent), Heard::Other);
        // Nobody owns it: nobody speaks as it, the bus least.
        let mut nobody = believing(None);
        assert_eq!(nobody.heard(&said(":1.4", "")), Heard::Other);
        assert_eq!(nobody.heard(&said(BUS.word(), "")), Heard::Other);
    }

    /// Verifies: REQ-BUS-3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_change_is_said_once_and_a_word_that_changes_nothing_not_at_all() {
        let mut followed = believing(None);
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, "", ":1.4")),
            Heard::Owner(owned(Some(4)))
        );
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, "", ":1.4")),
            Heard::Other
        );
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, ":1.4", "")),
            Heard::Owner(None)
        );
        assert_eq!(
            followed.heard(&changed(BUS.word(), NAME, ":1.4", "")),
            Heard::Other
        );
    }

    /// Verifies: REQ-BUS-3. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_answer_is_the_owner_now_and_the_queue_is_judged_by_the_owner_it_came_under() {
        // Nothing queued: the answer, said once.
        let mut followed = believing(None);
        assert_eq!(
            followed.settle(owned(Some(4)), [].iter(), 0),
            Heard::Owner(owned(Some(4)))
        );
        assert_eq!(followed.settle(owned(Some(4)), [].iter(), 0), Heard::Other);
        // The answer's owner arrived while it was waited for: it owns the
        // name now, the queue came under nobody, and its arrival, past, is
        // no second change.
        let queued = [said(":1.4", ""), changed(BUS.word(), NAME, "", ":1.4")];
        let mut followed = believing(None);
        assert_eq!(
            followed.settle(owned(Some(4)), queued.iter(), 0),
            Heard::Owner(owned(Some(4)))
        );
        assert_eq!(followed.owner(), owned(Some(4)).as_ref());
        assert_eq!(followed.heeded(), [BUS.word(), ":1.4"]);
        assert_eq!(followed.heard(&queued[0]), Heard::Other);
        assert_eq!(followed.heard(&queued[1]), Heard::Other);
        assert_eq!(followed.heard(&said(":1.4", "")), Heard::FromOwner);
        // The owner left, and the change to the next one was let go after
        // it: what came before the loss is nobody's, and after it the
        // answer judges.
        let queued = [
            said(":1.4", ""),
            changed(BUS.word(), NAME, ":1.4", ""),
            said(":1.9", ""),
        ];
        let mut followed = believing(Some(":1.4"));
        assert_eq!(
            followed.settle(owned(Some(9)), queued.iter(), 2),
            Heard::Owner(owned(Some(9)))
        );
        assert_eq!(followed.heard(&queued[0]), Heard::Other);
        assert_eq!(followed.heard(&queued[1]), Heard::Other);
        assert_eq!(followed.heard(&queued[2]), Heard::FromOwner);
        assert_eq!(followed.owner(), owned(Some(9)).as_ref());
        // The owner left and the next one came, both while the answer was
        // waited for: the queue is judged by each in its turn.
        let queued = [
            changed(BUS.word(), NAME, ":1.4", ""),
            said(":1.4", ""),
            changed(BUS.word(), NAME, "", ":1.9"),
            said(":1.9", ""),
        ];
        let mut followed = believing(Some(":1.4"));
        assert_eq!(
            followed.settle(owned(Some(9)), queued.iter(), 0),
            Heard::Owner(owned(Some(9)))
        );
        let heard: Vec<Heard> = queued
            .iter()
            .map(|message| followed.heard(message))
            .collect();
        assert_eq!(
            heard,
            [Heard::Other, Heard::Other, Heard::Other, Heard::FromOwner]
        );
        // The owner left, and the change to the next one was let go: what
        // came before the loss is nobody's, its sender's leaving unseen,
        // and the chain after it is judged as before.
        let queued = [
            changed(BUS.word(), NAME, ":1.4", ":1.5"),
            said(":1.5", ""),
            changed(BUS.word(), NAME, ":1.6", ":1.9"),
            said(":1.9", ""),
        ];
        let mut followed = believing(Some(":1.4"));
        assert_eq!(
            followed.settle(owned(Some(9)), queued.iter(), 2),
            Heard::Owner(owned(Some(9)))
        );
        let heard: Vec<Heard> = queued
            .iter()
            .map(|message| followed.heard(message))
            .collect();
        assert_eq!(
            heard,
            [Heard::Other, Heard::Other, Heard::Other, Heard::FromOwner]
        );
        assert_eq!(followed.heard(&said(":1.9", "")), Heard::FromOwner);
        // A forgery in the queue is no word of the bus's.
        let queued = [changed(":1.9", NAME, ":1.7", ":1.9")];
        let mut followed = believing(None);
        assert_eq!(
            followed.settle(owned(Some(4)), queued.iter(), 0),
            Heard::Owner(owned(Some(4)))
        );
        assert_eq!(followed.heard(&said(":1.4", "")), Heard::FromOwner);
    }

    /// Verifies: REQ-BUS-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_heeded_are_the_bus_and_the_owner() {
        assert_eq!(believing(Some(":1.4")).heeded(), [BUS.word(), ":1.4"]);
        assert_eq!(believing(None).heeded(), [BUS.word()]);
        assert_eq!(believing(None).name().as_ref(), NAME);
    }

    /// One step of a bus's history after the follower's rule is in place.
    #[derive(Debug, Clone)]
    enum Step {
        /// The name changes hands, to a peer or to nobody; a change to the
        /// owner it has is no change, and the bus says none.
        Moves(Option<u8>),
        /// A peer sends a signal of the service's interface.
        Says(u8),
        /// A peer sends the bus's signal of the name, forged, naming a
        /// peer or nobody as the new owner.
        Forges(u8, Option<u8>),
        /// The bus says another name changed hands.
        Elsewhere(Option<u8>),
    }

    fn any_step() -> impl Strategy<Value = Step> {
        let peer = 1_u8..6;
        prop_oneof![
            option::of(peer.clone()).prop_map(Step::Moves),
            peer.clone().prop_map(Step::Says),
            (peer.clone(), option::of(peer.clone())).prop_map(|(by, to)| Step::Forges(by, to)),
            option::of(peer).prop_map(Step::Elsewhere),
        ]
    }

    /// A message of a bus's history, with who owned the name as it came
    /// and after it.
    type Came = (Option<u8>, Option<u8>, Message);

    /// The owner's unique name as the bus writes it: empty for nobody.
    fn written(owner: Option<u8>) -> String {
        owner.map_or_else(String::new, peer)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BUS-1, REQ-BUS-2, REQ-BUS-3. Technique: property. Oracle: specification.
        ///
        /// A bus's history -- changes of the name, peers' signals, forged
        /// changes, other names' changes -- from any owner, the follower
        /// asked at any point of it, whatever it believed before, any of
        /// what came before the answer let go: the answer is the owner from
        /// then on; each queued message that came before the last one let
        /// go is believed of nobody, and each after it exactly when its
        /// sender owned the name as it came -- no message ever believed of
        /// a sender that did not; and after the answer, each message is
        /// believed exactly so, and each change is said exactly once, in
        /// its turn.
        #[test]
        fn a_message_is_believed_exactly_when_its_sender_owned_the_name_as_it_came(
            start in option::of(1_u8..6),
            steps in proptest::collection::vec(any_step(), 0..40),
            believed in option::of(1_u8..6),
            asked in any::<Index>(),
            lost in proptest::collection::vec(any::<bool>(), 40),
        ) {
            // The history as the bus sends it, and who owned the name as
            // each message came and after it; a change to the owner it has
            // dropped.
            let mut owner = start;
            let mut history = Vec::new();
            for step in steps {
                let before = owner;
                let message = match step {
                    Step::Moves(to) if to == owner => continue,
                    Step::Moves(to) => {
                        owner = to;
                        changed(BUS.word(), NAME, &written(before), &written(to))
                    }
                    Step::Says(by) => said(&peer(by), NAME),
                    Step::Forges(by, to) => changed(&peer(by), NAME, &written(before), &written(to)),
                    Step::Elsewhere(to) => changed(BUS.word(), "org.example.Other", "", &written(to)),
                };
                history.push((before, owner, message));
            }
            // Asked at `at`: what came before the answer and was not let go
            // is queued, as many of it before the last message let go as
            // the connection says, and the answer is who owned the name
            // then.
            let at = asked.index(history.len() + 1);
            let answer = history.get(at).map_or(owner, |(before, _, _)| *before);
            let kept: Vec<(bool, &Came)> = history[..at]
                .iter()
                .zip(&lost)
                .map(|(step, lost)| (*lost, step))
                .collect();
            let last_lost = kept.iter().rposition(|(lost, _)| *lost).map_or(0, |at| at + 1);
            let before_loss = kept[..last_lost].iter().filter(|(lost, _)| !lost).count();
            let queued: Vec<&Came> = kept
                .iter()
                .filter(|(lost, _)| !lost)
                .map(|(_, step)| *step)
                .collect();
            let mut followed = believing(believed.map(peer).as_deref());
            let settled = followed.settle(
                owned(answer),
                queued.iter().map(|(_, _, message)| message),
                before_loss,
            );
            let expected = if answer == believed {
                Heard::Other
            } else {
                Heard::Owner(owned(answer))
            };
            prop_assert_eq!(settled, expected);
            let now = owned(answer);
            for (index, (before, _, message)) in queued.iter().enumerate() {
                let heard = followed.heard(message);
                prop_assert_eq!(followed.owner(), now.as_ref());
                let from = index >= before_loss
                    && before.is_some_and(|before| message.sender().is_some_and(|sender| *sender == *peer(before)));
                prop_assert_eq!(heard, if from { Heard::FromOwner } else { Heard::Other });
            }
            for (before, after, message) in &history[at..] {
                let heard = followed.heard(message);
                let expected = if after != before {
                    Heard::Owner(owned(*after))
                } else if before.is_some_and(|before| message.sender().is_some_and(|sender| *sender == *peer(before))) {
                    Heard::FromOwner
                } else {
                    Heard::Other
                };
                prop_assert_eq!(heard, expected);
                let owner = owned(*after);
                prop_assert_eq!(followed.owner(), owner.as_ref());
            }
        }
    }
}

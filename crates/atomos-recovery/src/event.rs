// SPDX-License-Identifier: Apache-2.0

//! What happens to a code, in one shape for every kind: made, confirmed,
//! used, replaced, acknowledged. The engine says the event; the record it
//! goes to is the kind's own ([`crate::Record`]) and is kept by its owner
//! -- the project's file and ledger, the person's chain, the release
//! record -- each a [`Ledger`] of its kind alone. An event of one kind
//! reaches no other kind's ledger:
//!
//! ```compile_fail,E0308
//! // A person's event never reaches the project's ledger.
//! use atomos_recovery::{Event, Ledger, PersonalRecoveryCode, ProjectRecoveryKey};
//! fn recorded(
//!     ledger: &mut impl Ledger<ProjectRecoveryKey>,
//!     event: Event<PersonalRecoveryCode>,
//! ) {
//!     ledger.record(event);
//! }
//! ```
//!
//! ```
//! // The project's own events do.
//! use atomos_recovery::{Event, Ledger, ProjectRecoveryKey};
//! fn recorded(ledger: &mut impl Ledger<ProjectRecoveryKey>, event: Event<ProjectRecoveryKey>) {
//!     ledger.record(event);
//! }
//! ```
//!
//! An event carries no time and no scope: the ledger that records it is
//! one scope's, and dates it by its own clock.

use std::marker::PhantomData;

use crate::kind::{Authority, Kind, KindName};

/// What happened to a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// It was committed, the first of its scope.
    Made,
    /// It was typed back from its paper.
    Confirmed,
    /// It was read and verified, and opened what it opens.
    Used,
    /// It was committed in place of another.
    Replaced,
    /// A use of it was acknowledged.
    Acknowledged,
}

impl Act {
    /// Every act, in its order.
    pub const ALL: [Self; 5] = [
        Self::Made,
        Self::Confirmed,
        Self::Used,
        Self::Replaced,
        Self::Acknowledged,
    ];

    /// The act's word, as a record spells it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Made => "made",
            Self::Confirmed => "confirmed",
            Self::Used => "used",
            Self::Replaced => "replaced",
            Self::Acknowledged => "acknowledged",
        }
    }
}

/// One event of a code of the kind `K`.
#[derive(Debug)]
pub struct Event<K: Kind> {
    act: Act,
    by: Option<String>,
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> Clone for Event<K> {
    fn clone(&self) -> Self {
        Self::new(self.act, self.by.clone())
    }
}

impl<K: Kind> PartialEq for Event<K> {
    fn eq(&self, other: &Self) -> bool {
        self.act == other.act && self.by == other.by
    }
}

impl<K: Kind> Eq for Event<K> {}

impl<K: Kind> Event<K> {
    /// `act`, by whom where it names someone.
    pub(crate) fn new(act: Act, by: Option<String>) -> Self {
        Self {
            act,
            by,
            kind: PhantomData,
        }
    }

    /// What happened.
    #[must_use]
    pub fn act(&self) -> Act {
        self.act
    }

    /// The code's kind.
    #[must_use]
    pub fn kind(&self) -> KindName {
        K::NAME
    }

    /// Who did it, where the act names someone: the authority of a
    /// replacement, of an acknowledgement.
    #[must_use]
    pub fn by(&self) -> Option<&str> {
        self.by.as_deref()
    }

    /// This use acknowledged by `authority`, the kind's own.
    ///
    /// # Errors
    ///
    /// [`NotAUse`], where this event is no use.
    pub fn acknowledged(&self, authority: &K::Authority) -> Result<Self, NotAUse> {
        if self.act != Act::Used {
            return Err(NotAUse(self.act));
        }
        Ok(Self::new(Act::Acknowledged, Some(authority.said())))
    }
}

atomos_error::error! {
    /// Only a use is acknowledged.
    #[error("only a use of a recovery code is acknowledged, and this event is `{}`", .0.word())]
    #[derive(Debug, PartialEq, Eq)]
    pub struct NotAUse(pub Act);
}

/// Where the events of a code of the kind `K` are recorded: kept by the
/// kind's record's owner, for one scope.
pub trait Ledger<K: Kind> {
    /// Whether a code of the kind is committed in it already: what
    /// [`Unrooted::of`] asks before a first code is begun.
    fn rooted(&self) -> bool;

    /// `event`, recorded.
    fn record(&mut self, event: Event<K>);
}

/// The proof, from the kind's own record, that no code of the kind is
/// committed in it yet: what a first code is begun with
/// ([`crate::Ceremony::begin`]). A code that is there is replaced with the
/// kind's authority alone ([`crate::Ceremony::replace`]), so that nobody
/// makes a person's code anew "in place of" the old one without it. Only a
/// ledger gives one:
///
/// ```compile_fail,E0451
/// // A proof is not made by hand.
/// use std::marker::PhantomData;
/// use atomos_recovery::{PersonalRecoveryCode, Unrooted};
/// let unrooted = Unrooted::<PersonalRecoveryCode> { kind: PhantomData };
/// ```
#[derive(Debug)]
pub struct Unrooted<K: Kind> {
    kind: PhantomData<fn() -> K>,
}

impl<K: Kind> Unrooted<K> {
    /// The proof that `ledger` holds no code of the kind, where it holds
    /// none; nothing where it does.
    #[must_use]
    pub fn of(ledger: &impl Ledger<K>) -> Option<Self> {
        (!ledger.rooted()).then_some(Self { kind: PhantomData })
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Event, Ledger, NotAUse, Unrooted};
    use crate::kind::{Administrator, KindName, ProjectRecoveryKey};

    /// A ledger that keeps what it is given.
    struct Kept(Vec<Event<ProjectRecoveryKey>>);

    impl Ledger<ProjectRecoveryKey> for Kept {
        fn rooted(&self) -> bool {
            self.0.iter().any(|event| event.act() == Act::Made)
        }

        fn record(&mut self, event: Event<ProjectRecoveryKey>) {
            self.0.push(event);
        }
    }

    #[test]
    fn a_first_code_is_proved_unrooted_by_its_ledger_alone() {
        let mut ledger = Kept(Vec::new());
        assert!(Unrooted::of(&ledger).is_some());
        ledger.record(Event::new(Act::Made, None));
        assert!(Unrooted::of(&ledger).is_none());
    }

    #[test]
    fn a_use_is_acknowledged_by_the_kind_s_authority_and_nothing_else_is() {
        let used = Event::<ProjectRecoveryKey>::new(Act::Used, None);
        assert_eq!(used.kind(), KindName::ProjectRecoveryKey);
        assert_eq!(used.by(), None);
        let carl = Administrator::signed("SHA256:carl");
        let acknowledged = used.acknowledged(&carl).expect("a use");
        assert_eq!(acknowledged.act(), Act::Acknowledged);
        assert_eq!(
            acknowledged.by(),
            Some("the administrator whose key is SHA256:carl")
        );
        let made = Event::<ProjectRecoveryKey>::new(Act::Made, None);
        assert_eq!(made.acknowledged(&carl), Err(NotAUse(Act::Made)));
        assert_eq!(
            NotAUse(Act::Made).to_string(),
            "only a use of a recovery code is acknowledged, and this event is `made`"
        );
        let mut ledger = Kept(Vec::new());
        ledger.record(acknowledged.clone());
        assert_eq!(ledger.0, [acknowledged]);
    }

    #[test]
    fn every_act_has_its_word() {
        assert_eq!(
            Act::ALL.map(Act::word),
            ["made", "confirmed", "used", "replaced", "acknowledged"]
        );
    }
}

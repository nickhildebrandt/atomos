// SPDX-License-Identifier: Apache-2.0

//! Temporary authorisations: the answer to a challenge of an action whose
//! implicit authorisation keeps it (`auth_self_keep`, `auth_admin_keep`),
//! kept for [`KEPT`] -- five minutes -- so that the same subject is not
//! asked again at once.
//!
//! What the authority's own design takes from polkit, and what not
//! (trusteddialog section 5.3, attacker review F11):
//!
//! - **Only a mechanism's check keeps one**: a check by root or by the
//!   action's owner for another process ([`crate::decide::Checker::Mechanism`]).
//!   A process checking itself keeps nothing, so that a program cannot
//!   collect authorisations a mechanism would later honour.
//! - **One is the subject's process's and user's, the action's and the
//!   details' alone**: it is keyed on the process's identity -- the
//!   caller's own type, the pidfd's, never a pid that another process may
//!   reuse --, its user, the action and every detail the person was shown,
//!   all as the mechanism's check named them. polkit 127's widening to
//!   the same user, a parent, the control group or the terminal is not
//!   taken.
//! - **It ends** after [`KEPT`], when its person locks the screen or ends
//!   the session ([`Temporary::revoke_user`]), and when they revoke it.

use crate::subject::Details;

/// How long a temporary authorisation lasts, in seconds: five minutes.
pub const KEPT: u64 = 5 * 60;

/// The most temporary authorisations kept at once: a bound on what a flood
/// of challenges answered can make the authority hold. The oldest goes
/// first.
pub const MOST: usize = 1024;

/// One temporary authorisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept<I> {
    /// Its identifier, `tmpauthz<n>`, as polkit names one.
    pub identifier: String,
    /// The subject's process.
    pub process: I,
    /// The subject's user.
    pub uid: u32,
    /// The action.
    pub action: String,
    /// The details the person was shown.
    pub details: Details,
    /// When it was kept, in seconds of the authority's clock.
    pub since: u64,
}

impl<I> Kept<I> {
    /// When it ends, in seconds of the authority's clock.
    #[must_use]
    pub fn until(&self) -> u64 {
        self.since.saturating_add(KEPT)
    }
}

/// The temporary authorisations an authority holds, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Temporary<I> {
    /// What is kept.
    kept: Vec<Kept<I>>,
    /// The number of the next one's identifier.
    next: u64,
}

impl<I> Default for Temporary<I> {
    fn default() -> Self {
        Self {
            kept: Vec::new(),
            next: 1,
        }
    }
}

impl<I: Eq + Clone> Temporary<I> {
    /// An authorisation kept from `now` for what a mechanism's check was
    /// of -- its subject's process and user, its action and its details,
    /// which only [`crate::decide::checker`] proves: its identifier.
    pub fn keep(&mut self, mechanism: crate::decide::Mechanism<I>, now: u64) -> String {
        self.expire(now);
        if self.kept.len() == MOST {
            self.kept.remove(0);
        }
        let identifier = format!("tmpauthz{}", self.next);
        self.next += 1;
        self.kept.push(Kept {
            identifier: identifier.clone(),
            process: mechanism.process,
            uid: mechanism.uid,
            action: mechanism.action,
            details: mechanism.details,
            since: now,
        });
        identifier
    }

    /// The authorisation kept for exactly `subject`'s process and user,
    /// `action` and `details` that has not ended at `now`.
    #[must_use]
    pub fn covering(
        &self,
        subject: &crate::decide::Subject<I>,
        action: &str,
        details: &Details,
        now: u64,
    ) -> Option<&Kept<I>> {
        self.kept.iter().find(|kept| {
            kept.process == subject.process
                && kept.uid == subject.uid
                && kept.action == action
                && kept.details == *details
                && now < kept.until()
        })
    }

    /// Every authorisation of `uid`'s that has not ended at `now`.
    pub fn of_user(&self, uid: u32, now: u64) -> impl Iterator<Item = &Kept<I>> {
        self.kept
            .iter()
            .filter(move |kept| kept.uid == uid && now < kept.until())
    }

    /// Every authorisation of `uid`'s ended: at a lock, at the session's
    /// end, or on the person's word. How many were.
    pub fn revoke_user(&mut self, uid: u32) -> usize {
        let before = self.kept.len();
        self.kept.retain(|kept| kept.uid != uid);
        before - self.kept.len()
    }

    /// The authorisation `identifier` ended, where it is `uid`'s: whether
    /// one was.
    pub fn revoke(&mut self, identifier: &str, uid: u32) -> bool {
        let before = self.kept.len();
        self.kept
            .retain(|kept| !(kept.identifier == identifier && kept.uid == uid));
        before != self.kept.len()
    }

    /// Every authorisation ended by `now` let go.
    pub fn expire(&mut self, now: u64) {
        self.kept.retain(|kept| now < kept.until());
    }
}

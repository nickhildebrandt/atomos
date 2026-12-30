// SPDX-License-Identifier: Apache-2.0

//! A configuration with its claims, derived the first time a reader asks
//! for them and never again while it stays as it is (05-needsonce,
//! 05-claimsonce joined; D-20261229-1539).
//!
//! [`super::derive`] is a pure function of the configuration, and the
//! dearest a command makes many times over: the firewall's proof asks the
//! claims of who reaches what, the findings of the configuration ask what
//! its own tests repeat, a summary counts them, an image carries them. Each
//! reader of one configuration reads the one derivation of [`Claimed`],
//! which travels with the configuration it is of -- never a bare list a
//! reader could pair with another configuration -- and is dropped the
//! moment anybody may change the configuration: any `&mut` of it
//! ([`std::ops::DerefMut`]) takes the claims away, so that a configuration
//! bound after it was read is derived anew, as the value it has become.
//! Nothing is kept beyond the value: a command that reads the files again
//! reads a new one.
//!
//! A value and its clones share one derivation while neither changes: a
//! copy taken before anybody asked -- the machine a command about it alone
//! is handed of its project's one assembly -- reads the claims the first
//! asker of either derived. Each value counts its derivations with every
//! value cloned from it ([`Claimed::derivations`]): a machine as its
//! project assembles it and the same machine as a command binds it share
//! one count, whichever thread derives them, so that what a command derives
//! of a machine is read of the machine, never of a thread.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use super::Expectation;
use crate::schema::Config;

/// A configuration and what it claims: its claims derived of it the first
/// time they are asked for ([`Claimed::claims`]), and taken away by every
/// change of it.
#[derive(Debug, Clone)]
pub struct Claimed {
    /// The configuration.
    config: Config,
    /// Its claims, once a reader asked for them since it last changed:
    /// shared with every clone of it that has not changed since.
    claims: Arc<OnceLock<Vec<Expectation>>>,
    /// How many times its claims were derived, its own and those of every
    /// value cloned from it, shared by them all.
    derived: Arc<AtomicU64>,
}

impl Claimed {
    /// `config`, its claims not yet derived.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            config,
            claims: Arc::new(OnceLock::new()),
            derived: Arc::new(AtomicU64::new(0)),
        }
    }

    /// What the configuration claims ([`super::derive`]): derived the first
    /// time it -- or a clone of it that has not changed since -- is asked
    /// for since the configuration last changed, and read from that
    /// derivation after.
    #[must_use]
    pub fn claims(&self) -> &[Expectation] {
        self.claims.get_or_init(|| {
            // Ordering: Relaxed -- a count that is a statistic: the read-modify-write loses
            // none, only its value is read, and the claims are published by the `OnceLock`,
            // never through it.
            self.derived.fetch_add(1, Ordering::Relaxed);
            super::derive(&self.config)
        })
    }

    /// How many times the claims were derived, of this value and of every
    /// value cloned from it or it from: once for each value they had when
    /// a reader asked, on whatever thread.
    #[must_use]
    pub fn derivations(&self) -> u64 {
        // Ordering: Relaxed -- the statistic's own value alone is read: a reader that counts
        // another thread's derivations has joined that thread, which orders them before it.
        self.derived.load(Ordering::Relaxed)
    }

    /// The configuration, given up: its claims with it.
    #[must_use]
    pub fn into_config(self) -> Config {
        self.config
    }
}

impl From<Config> for Claimed {
    fn from(config: Config) -> Self {
        Self::new(config)
    }
}

impl std::ops::Deref for Claimed {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

impl std::ops::DerefMut for Claimed {
    /// The configuration, to change: what it claimed is taken away, and
    /// derived anew of what it becomes when it is next asked for; its
    /// clones keep theirs.
    fn deref_mut(&mut self) -> &mut Config {
        self.claims = Arc::new(OnceLock::new());
        &mut self.config
    }
}

#[cfg(test)]
mod tests {
    use super::Claimed;

    /// A router of the recommended project, read.
    fn router() -> crate::schema::Config {
        let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                       Europe/Berlin\n    people: 4\nnetworks:\n  - name: lan\n    range: \
                       10.0.1.0/24\n    vlan: 11\nmachines:\n  - name: gw\n    instances: one\n";
        let router = "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: \
                      passphrase\n";
        crate::recommended::machine(project, "gw", router).expect("it reads")
    }

    /// Verifies: REQ-BUILD-774. Technique: state-transition -- new, copied
    /// before it is asked, read twice, cloned, changed, read again, and read
    /// on another thread.
    /// Oracle: specification -- one derivation a value, counted by the
    /// value and its clones, and `derive` of the value as it is.
    ///
    /// A configuration's claims are derived once for each value it has,
    /// and any change of it takes them away.
    #[test]
    fn the_claims_are_derived_once_a_value_and_anew_after_a_change() {
        let mut claimed = Claimed::new(router());
        assert_eq!(
            claimed.derivations(),
            0,
            "nothing derived before it is asked"
        );
        // A copy taken before anybody asked, asked first: one derivation
        // for both, which the origin reads.
        let early = claimed.clone();
        assert_eq!(
            early.claims(),
            crate::expectations::derive(&claimed).as_slice()
        );
        assert_eq!(claimed.derivations(), 1, "derived for the copy");
        assert!(
            std::ptr::eq(early.claims(), claimed.claims()),
            "one derivation, shared"
        );
        assert_eq!(
            claimed.claims(),
            crate::expectations::derive(&claimed).as_slice()
        );
        assert_eq!(claimed.derivations(), 1, "one for the value");
        let _ = claimed.claims();
        let copy = claimed.clone();
        assert_eq!(copy.claims(), claimed.claims());
        assert_eq!(
            claimed.derivations(),
            1,
            "read again and copied: not derived"
        );

        // Any change, even a reading through `&mut`, takes the claims away;
        // the copy, changed on a thread of its own, counts with its origin.
        claimed.description = None;
        let changed = claimed.claims().to_vec();
        assert_eq!(claimed.derivations(), 2, "derived anew after the change");
        assert_eq!(changed, crate::expectations::derive(&claimed));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut copy = copy;
                copy.description = None;
                let _ = copy.claims();
            });
        });
        assert_eq!(
            claimed.derivations(),
            3,
            "the copy's derivation on another thread counted with it"
        );
        assert_eq!(
            Claimed::from(claimed.clone().into_config()).claims(),
            changed.as_slice()
        );
    }
}

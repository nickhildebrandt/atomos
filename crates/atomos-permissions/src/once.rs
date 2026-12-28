// SPDX-License-Identifier: Apache-2.0

//! "Only this time": a grant that lasts while one instance of the subject
//! runs, and is never written (decision 0274). Android's one-time
//! permission lasts while the app is in use; an atomos app's instance is
//! its unit as `atomos_peer::unit` reads it (decision 0227), and a grant
//! for it ends when that unit does -- the permission
//! service, which watches the units, says so ([`Once::end`]).
//!
//! The instance is a number the service gives each running instance, never
//! one the subject says, and never reused for another instance of the same
//! subject while the service runs.
//!
//! **While it lasts.** What nothing names again -- a session, a terminal's
//! tab, a transient unit, an app told by a unit the image did not install
//! -- is offered both answers too, as every asker is (D-20261228-0320-3):
//! its second lasts as long as the subject does, held here and never
//! written, and the prompt says so in plain words -- "Allow while this tab
//! is open", never "always" (the coordinator's ruling of 2026-12-28). It
//! ends when the subject does ([`Once::ended`]).

use std::collections::BTreeMap;

use crate::resource::Access;
use crate::subject::Subject;
use crate::table::{Coarsenable, Key};

/// The grants that last while an instance runs, and while a subject
/// nothing names again lasts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Once {
    grants: BTreeMap<(Key, u64), Access>,
    held: BTreeMap<Key, Access>,
}

impl Once {
    /// None at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Grants `access` of `key` to instance `instance` of its subject, in
    /// place of any before. The person's reply alone grants it, through
    /// [`crate::decision::replied`], which refuses an approximate reply of
    /// a resource given whole or not at all.
    pub(crate) fn allow(&mut self, key: Key, instance: u64, access: Access) {
        self.grants.insert((key, instance), access);
    }

    /// What instance `instance` of the subject has of `key`, if anything.
    #[must_use]
    pub fn access(&self, key: &Key, instance: u64) -> Option<Access> {
        self.grants.get(&(key.clone(), instance)).copied()
    }

    /// Grants `access` of `key` while its subject lasts, in place of any
    /// before: the person's second answer for what nothing names again.
    /// The person's reply alone grants it, through
    /// [`crate::decision::replied`], for such a subject alone.
    pub(crate) fn hold(&mut self, key: Key, access: Access) {
        self.held.insert(key, access);
    }

    /// What `key`'s subject has of it while it lasts, if anything.
    #[must_use]
    pub fn held(&self, key: &Key) -> Option<Access> {
        self.held.get(key).copied()
    }

    /// Ends every grant of `subject`, which ended -- its session closed,
    /// its tab, its unit stopped --: what it held while it lasted, and every
    /// instance's; how many.
    pub fn ended(&mut self, subject: &Subject) -> usize {
        let before = self.grants.len() + self.held.len();
        self.grants.retain(|(key, _), _| key.subject() != subject);
        self.held.retain(|key, _| key.subject() != subject);
        before - self.grants.len() - self.held.len()
    }

    /// Ends every grant of instance `instance` of `subject`, which stopped;
    /// how many it held.
    pub fn end(&mut self, subject: &Subject, instance: u64) -> usize {
        let before = self.grants.len();
        self.grants
            .retain(|(key, held), _| !(key.subject() == subject && *held == instance));
        before - self.grants.len()
    }

    /// Ends every grant of `key`, whichever instance held it, and what its
    /// subject held while it lasts: the person took the resource back.
    pub fn revoke(&mut self, key: &Key) -> usize {
        let before = self.grants.len() + self.held.len();
        self.grants.retain(|(held, _), _| held != key);
        self.held.remove(key);
        before - self.grants.len() - self.held.len()
    }

    /// Makes every grant of `key` approximate, whichever instance holds it:
    /// the person narrowed the location in Settings; how many it holds.
    pub(crate) fn coarsen(&mut self, key: &Coarsenable) -> usize {
        let mut held = 0;
        for ((granted, _), access) in &mut self.grants {
            if granted == key.key() {
                *access = Access::Approximate;
                held += 1;
            }
        }
        if let Some(access) = self.held.get_mut(key.key()) {
            *access = Access::Approximate;
            held += 1;
        }
        held
    }

    /// The grants held, each with its instance: what the indicator and the
    /// privacy pages show as "only this time".
    pub fn grants(&self) -> impl Iterator<Item = (&Key, u64, Access)> {
        self.grants
            .iter()
            .map(|((key, instance), access)| (key, *instance, *access))
    }

    /// The grants held while their subjects last: what the privacy pages
    /// show as "while this tab is open", "while this session lasts".
    pub fn holds(&self) -> impl Iterator<Item = (&Key, Access)> {
        self.held.iter().map(|(key, access)| (key, *access))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::Once;
    use crate::resource::{Access, Resource};
    use crate::subject::Subject;
    use crate::table::{Coarsenable, Key};

    fn key(subject: &str, resource: Resource) -> Key {
        Key::new(Subject::from_str(subject).unwrap(), resource, None).unwrap()
    }

    #[test]
    fn a_grant_holds_for_its_instance_alone() {
        let mut once = Once::new();
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        once.allow(camera.clone(), 1, Access::Whole);
        assert_eq!(once.access(&camera, 1), Some(Access::Whole));
        assert_eq!(once.access(&camera, 2), None);
        assert_eq!(
            once.access(&key("app:org.gnome.Snapshot", Resource::Microphone), 1),
            None
        );
    }

    #[test]
    fn an_instance_that_ends_takes_its_grants_and_no_other_s() {
        let mut once = Once::new();
        let snapshot = Subject::from_str("app:org.gnome.Snapshot").unwrap();
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        let microphone = key("app:org.gnome.Snapshot", Resource::Microphone);
        let other = key("app:org.example.Chat", Resource::Camera);
        once.allow(camera.clone(), 1, Access::Whole);
        once.allow(microphone.clone(), 1, Access::Whole);
        once.allow(camera.clone(), 2, Access::Whole);
        once.allow(other.clone(), 1, Access::Whole);
        assert_eq!(once.end(&snapshot, 1), 2);
        assert_eq!(once.end(&snapshot, 1), 0);
        assert_eq!(once.access(&camera, 2), Some(Access::Whole));
        assert_eq!(once.access(&other, 1), Some(Access::Whole));
        assert_eq!(once.grants().count(), 2);
    }

    #[test]
    fn a_grant_taken_back_ends_in_every_instance() {
        let mut once = Once::new();
        let location = key("app:org.gnome.Maps", Resource::Location);
        once.allow(location.clone(), 1, Access::Approximate);
        once.allow(location.clone(), 7, Access::Whole);
        assert_eq!(once.revoke(&location), 2);
        assert_eq!(once.grants().count(), 0);
    }

    #[test]
    fn a_location_coarsened_is_approximate_in_every_instance_and_nothing_else_changes() {
        let mut once = Once::new();
        let location = key("app:org.gnome.Maps", Resource::Location);
        let camera = key("app:org.gnome.Maps", Resource::Camera);
        once.allow(location.clone(), 1, Access::Whole);
        once.allow(location.clone(), 7, Access::Approximate);
        once.allow(camera.clone(), 1, Access::Whole);
        let coarsenable = Coarsenable::new(location.clone()).unwrap();
        assert_eq!(once.coarsen(&coarsenable), 2);
        assert_eq!(once.access(&location, 1), Some(Access::Approximate));
        assert_eq!(once.access(&location, 7), Some(Access::Approximate));
        assert_eq!(once.access(&camera, 1), Some(Access::Whole));
        let other = Coarsenable::new(key("app:org.example.Chat", Resource::Location)).unwrap();
        assert_eq!(once.coarsen(&other), 0);
        assert_eq!(once.grants().count(), 3);
    }

    /// Verifies: REQ-PERM-284. Technique: a tab's grant held, used by
    /// every instance, coarsened, taken back and ended with the tab.
    /// Oracle: the coordinator's ruling of 2026-12-28 -- the second answer
    /// lasts as long as the tab.
    ///
    /// What a terminal's tab is granted while it lasts holds for every
    /// command in it and for nothing else, and ends with the tab.
    #[test]
    fn a_grant_held_while_its_subject_lasts_ends_with_it() {
        let mut once = Once::new();
        let tab = "terminal:0123456789abcdef0123456789abcdef";
        let location = key(tab, Resource::Location);
        let other = key(
            "terminal:fedcba9876543210fedcba9876543210",
            Resource::Location,
        );
        once.hold(location.clone(), Access::Whole);
        once.allow(location.clone(), 3, Access::Whole);
        once.hold(other.clone(), Access::Whole);
        assert_eq!(once.held(&location), Some(Access::Whole));
        assert_eq!(once.held(&key(tab, Resource::Camera)), None);
        let coarsenable = Coarsenable::new(location.clone()).unwrap();
        assert_eq!(once.coarsen(&coarsenable), 2);
        assert_eq!(once.held(&location), Some(Access::Approximate));
        let listed: Vec<(String, Access)> = once
            .holds()
            .map(|(key, access)| (key.to_string(), access))
            .collect();
        assert_eq!(
            listed,
            [
                (format!("{tab} location"), Access::Approximate),
                (
                    "terminal:fedcba9876543210fedcba9876543210 location".to_owned(),
                    Access::Whole
                )
            ]
        );
        assert_eq!(once.ended(&Subject::from_str(tab).unwrap()), 2);
        assert_eq!(once.held(&location), None);
        assert_eq!(once.access(&location, 3), None);
        assert_eq!(once.held(&other), Some(Access::Whole));
        assert_eq!(once.revoke(&other), 1);
        assert_eq!(once.holds().count(), 0);
    }

    /// Verifies: REQ-PERM-284. Technique: an app's instance told by a
    /// transient scope and one as the image installed it, numbered alike.
    /// Oracle: decision 0274 section 3 -- an app told by a unit the image
    /// did not install is given nothing of the app's.
    ///
    /// The scope's "only this time" and the app's are apart, though the
    /// service numbers each subject's instances on its own.
    #[test]
    fn a_scope_of_an_app_s_name_reads_none_of_the_app_s_grants() {
        use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

        let scope = Unit {
            id: "app-org.gnome.Maps-1.scope".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        };
        let scoped = Key::new(Subject::app(&scope).unwrap(), Resource::Location, None).unwrap();
        let installed = key("app:org.gnome.Maps", Resource::Location);
        let mut once = Once::new();
        once.allow(installed.clone(), 1, Access::Whole);
        assert_eq!(once.access(&installed, 1), Some(Access::Whole));
        assert_eq!(once.access(&scoped, 1), None);
        once.allow(scoped.clone(), 1, Access::Approximate);
        assert_eq!(once.access(&scoped, 1), Some(Access::Approximate));
        assert_eq!(once.access(&installed, 1), Some(Access::Whole));
    }

    #[test]
    fn a_grant_again_replaces_the_one_before() {
        let mut once = Once::new();
        let location = key("app:org.gnome.Maps", Resource::Location);
        once.allow(location.clone(), 1, Access::Approximate);
        once.allow(location.clone(), 1, Access::Whole);
        let held: Vec<(u64, Access)> = once
            .grants()
            .map(|(_, instance, access)| (instance, access))
            .collect();
        assert_eq!(held, [(1, Access::Whole)]);
    }
}

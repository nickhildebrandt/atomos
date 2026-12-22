// SPDX-License-Identifier: Apache-2.0

//! "Only this time": a grant that lasts while one instance of the subject
//! runs, and is never written (decision 0274). Android's one-time
//! permission lasts while the app is in use; an atomos app's instance is
//! the unit its launcher starts (`app-atomos-<id>@<n>.service`, decision
//! 0227), and a grant for it ends when that unit does -- the permission
//! service, which watches the units, says so ([`Once::end`]).
//!
//! The instance is a number the service gives each running instance, never
//! one the subject says, and never reused for another instance of the same
//! subject while the service runs.

use std::collections::BTreeMap;

use crate::resource::Access;
use crate::subject::Subject;
use crate::table::Key;

/// The grants that last while an instance runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Once {
    grants: BTreeMap<(Key, u64), Access>,
}

impl Once {
    /// None at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Grants `access` of `key` to instance `instance` of its subject, in
    /// place of any before: for a resource that does not coarsen, whole.
    pub fn allow(&mut self, key: Key, instance: u64, access: Access) {
        let access = key.resource().given(access);
        self.grants.insert((key, instance), access);
    }

    /// What instance `instance` of the subject has of `key`, if anything.
    #[must_use]
    pub fn access(&self, key: &Key, instance: u64) -> Option<Access> {
        self.grants.get(&(key.clone(), instance)).copied()
    }

    /// Ends every grant of instance `instance` of `subject`, which stopped;
    /// how many it held.
    pub fn end(&mut self, subject: &Subject, instance: u64) -> usize {
        let before = self.grants.len();
        self.grants
            .retain(|(key, held), _| !(key.subject() == subject && *held == instance));
        before - self.grants.len()
    }

    /// Ends every grant of `key`, whichever instance held it: the person
    /// took the resource back in Settings.
    pub fn revoke(&mut self, key: &Key) -> usize {
        let before = self.grants.len();
        self.grants.retain(|(held, _), _| held != key);
        before - self.grants.len()
    }

    /// The grants held, each with its instance: what the indicator and the
    /// privacy pages show as "only this time".
    pub fn grants(&self) -> impl Iterator<Item = (&Key, u64, Access)> {
        self.grants
            .iter()
            .map(|((key, instance), access)| (key, *instance, *access))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use super::Once;
    use crate::resource::{Access, Resource};
    use crate::subject::Subject;
    use crate::table::Key;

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
    fn a_resource_that_does_not_coarsen_is_held_whole() {
        let mut once = Once::new();
        let camera = key("app:org.gnome.Snapshot", Resource::Camera);
        once.allow(camera.clone(), 1, Access::Approximate);
        assert_eq!(once.access(&camera, 1), Some(Access::Whole));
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

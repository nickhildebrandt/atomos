// SPDX-License-Identifier: Apache-2.0

//! What a containment withdraws on one machine (decision 0161, graded
//! containment; permissionseverywhere section 8): the project's grants
//! change only with a new signed version, and an administrator who must take
//! one away on one machine at once -- an incident's response -- withdraws
//! it there.
//!
//! **A withdrawal is a forced refusal**, never the removal of a grant: a
//! pair of a subject and a resource that the decision refuses before any
//! table is read ([`crate::decision::decide`], its first step), whatever
//! the project or the person granted -- every object of the resource, every
//! instance of the subject, an app told by a unit the image did not install
//! among them. So a containment narrows and never widens: it
//! cannot turn the project's silence into a question, nor a refusal into a
//! grant, and what the tables answer with one is never more than without
//! it.
//!
//! Who may contain, how it is signed and kept, and that the unit is
//! restarted so that what it holds open is dropped, are the containment's
//! executor's (decision 0161); this is the set the decision reads.

use std::collections::{BTreeMap, BTreeSet};

use crate::resource::Resource;
use crate::subject::{Kind, Subject};
use crate::table::Key;

/// The pairs withdrawn on this machine: of each kind, each name's
/// resources. A subject is held by its kind and name alone, so that a
/// withdrawal reaches an app told by a unit the image did not install --
/// a transient scope of the app's name -- as it reaches the app.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Containment {
    withdrawn: BTreeMap<Kind, BTreeMap<String, BTreeSet<Resource>>>,
}

impl Containment {
    /// Nothing withdrawn.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            withdrawn: BTreeMap::new(),
        }
    }

    /// Withdraws `resource` from `subject`, every instance of it; whether
    /// it was not withdrawn already.
    pub fn withdraw(&mut self, subject: &Subject, resource: Resource) -> bool {
        self.withdrawn
            .entry(subject.kind())
            .or_default()
            .entry(subject.name().to_owned())
            .or_default()
            .insert(resource)
    }

    /// Whether `key` is withdrawn: its subject's resource, whatever its
    /// object and whatever told the subject.
    #[must_use]
    pub fn withdraws(&self, key: &Key) -> bool {
        let subject = key.subject();
        self.withdrawn
            .get(&subject.kind())
            .and_then(|names| names.get(subject.name()))
            .is_some_and(|resources| resources.contains(&key.resource()))
    }

    /// Every pair withdrawn, in the order subjects sort: what the readout
    /// lists, each subject as its kind and name.
    pub fn withdrawn(&self) -> impl Iterator<Item = (Kind, &str, Resource)> {
        self.withdrawn.iter().flat_map(|(kind, names)| {
            names.iter().flat_map(move |(name, resources)| {
                resources
                    .iter()
                    .map(move |resource| (*kind, name.as_str(), *resource))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

    use super::Containment;
    use crate::resource::Resource;
    use crate::subject::Subject;
    use crate::table::Key;

    fn subject(text: &str) -> Subject {
        Subject::from_str(text).unwrap()
    }

    /// Verifies: REQ-PERM-285. Technique: partition over the subject, how it was told, the resource
    /// and the object. Oracle: the pairs withdrawn.
    ///
    /// A withdrawal reaches its subject's resource, whatever the object and whatever told the
    /// subject -- an app's transient scope of its name as the app --, and no other pair
    /// (permissionseverywhere section 8).
    #[test]
    fn a_withdrawal_reaches_every_object_and_instance_of_its_pair_and_nothing_else() {
        let mut containment = Containment::new();
        let mail = subject("app:org.example.Mail");
        assert!(containment.withdraw(&mail, Resource::Secrets));
        assert!(!containment.withdraw(&mail, Resource::Secrets));
        assert!(containment.withdraw(&subject("service:doorbell.service"), Resource::Camera));
        assert!(containment.withdraw(&subject("app:org.example.Chat"), Resource::Camera));
        for owner in ["app:org.example.Wallet", "unit:vault.service"] {
            let key = Key::new(mail.clone(), Resource::Secrets, Some(owner.to_owned())).unwrap();
            assert!(containment.withdraws(&key), "{owner}");
        }
        let scope = Unit {
            id: "app-org.example.Chat-1.scope".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        };
        let fleeting = Subject::app(&scope).unwrap();
        assert!(!fleeting.remembered());
        let key = Key::new(fleeting, Resource::Camera, None).unwrap();
        assert!(containment.withdraws(&key));
        for (other, resource) in [
            ("app:org.example.Mail", Resource::Location),
            ("app:org.example.Maps", Resource::Camera),
            ("service:doorbell.service", Resource::Microphone),
        ] {
            let key = Key::new(subject(other), resource, None).unwrap();
            assert!(!containment.withdraws(&key), "{other} {resource}");
        }
        let listed: Vec<String> = containment
            .withdrawn()
            .map(|(kind, name, resource)| format!("{kind}:{name} {resource}"))
            .collect();
        assert_eq!(
            listed,
            [
                "app:org.example.Chat camera",
                "app:org.example.Mail secrets",
                "service:doorbell.service camera"
            ]
        );
        assert!(Containment::new().withdrawn().next().is_none());
    }
}

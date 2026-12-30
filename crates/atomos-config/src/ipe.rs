// SPDX-License-Identifier: Apache-2.0

//! Whether a machine's image loads the kernel's Integrity Policy
//! Enforcement policy, under which only what the image holds executes
//! ([Q-578](../../../docs/QUESTIONS.md), roadmap M4.9): decided here, by
//! what the configuration contains and never by a kind of machine
//! (D-20261223-0828), for the step that lays the policy, the finding that
//! names what keeps it off, and the claims that hold a running machine to
//! it (M4.9's second part).
//!
//! An image loads it unless its configuration holds something that runs
//! what the image does not hold, by design ([`Beyond`]):
//!
//! - **a desktop session**, whose person runs what the person builds or
//!   fetches (Q-575);
//! - **a member of its site's cluster**: k3s, which unpacks parts of itself
//!   into the cluster's dataset and runs them from there, and the
//!   containers and virtual machines it runs from the images it pulls;
//! - **a kiosk's page**: Chromium compiles the page's scripts into memory it
//!   then executes, and its unit is excepted from `MemoryDenyWriteExecute`
//!   for it; IPE refuses anonymous executable memory, by the same rule
//!   (measurement 0555). An application a kiosk shows runs under
//!   `MemoryDenyWriteExecute` as every unit does, and keeps nothing off.
//!
//! The development environments of decision 0298 run foreign programs too;
//! the configuration says nothing of them yet, and a variant joins
//! [`Beyond`] with the field that brings them.

use crate::schema::Config;

/// What of a machine's configuration runs what its image does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beyond {
    /// A desktop session (`desktop`).
    DesktopSession,
    /// A member of its site's cluster (the site's `cluster`).
    Cluster,
    /// A kiosk that shows a page (`kiosk`'s `url`).
    KioskPage,
}

/// Each thing of `config` that runs what its image does not hold, in the
/// order [`Beyond`] declares them: none, and its image loads the policy.
#[must_use]
pub fn beyond_the_image(config: &Config) -> Vec<Beyond> {
    [
        (config.has_a_desktop(), Beyond::DesktopSession),
        (config.cluster.is_some(), Beyond::Cluster),
        (
            config
                .kiosk
                .as_ref()
                .is_some_and(|kiosk| kiosk.value.url.is_some()),
            Beyond::KioskPage,
        ),
    ]
    .into_iter()
    .filter_map(|(holds, beyond)| holds.then_some(beyond))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{Beyond, beyond_the_image};

    /// A machine of `source` in a project whose blocks are `blocks`.
    fn machine(blocks: &str, source: &str) -> crate::schema::Config {
        crate::recommended::on(blocks, source).expect("the case reads")
    }

    /// The one member of a cluster of one, as k3s's claims' tests make it,
    /// its file opening with `beside`.
    fn member(beside: &str) -> crate::schema::Config {
        let mut machines = crate::recommended::every(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
             machines: [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
             internet: none\nmachines:\n  - name: node1\n    instances: one\n",
            &[&format!(
                "{beside}target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\npools:\n  - \
               name: data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\nvault:\n  \
               unlock: hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    \
               subject: data\n    because: the hypervisor keeps the disk\n"
            )],
        )
        .expect("one server assembles");
        machines.remove(0)
    }

    /// A person's account, for a desktop session.
    const PERSON: &str = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n";

    /// Requirement: Q-578 as amended 2026-12-23 (D-20261223-0828) -- an
    /// image loads the IPE policy where nothing of its configuration runs
    /// what the image does not hold, and leaves it off, naming each reason,
    /// where something does. Technique: partition over the configuration's
    /// contents -- none of them, each alone, a cluster's member with each of
    /// the others (a desktop session beside a kiosk is refused by
    /// coherence), whose reasons come in [`Beyond`]'s order -- and the
    /// kiosk's two kinds. Oracle: Q-578's
    /// list (a desktop session; containers, k3s and virtual machines, a
    /// cluster's) and its rule for a program that writes the code it runs.
    #[test]
    fn the_policy_is_left_off_by_what_runs_beyond_the_image_alone() {
        let kiosk = |what: &str| {
            format!("users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n{what}")
        };
        let desktop = format!("{PERSON}desktop:\n  users: [ada]\n");
        let page = kiosk("  url: https://example.com/\n");
        // On the heap: a configuration is large, and seven of them are more
        // than a test's stack should hold.
        let cases = vec![
            (machine("", ""), vec![]),
            (machine("", &desktop), vec![Beyond::DesktopSession]),
            (member(""), vec![Beyond::Cluster]),
            (machine("", &page), vec![Beyond::KioskPage]),
            (
                member(&desktop),
                vec![Beyond::DesktopSession, Beyond::Cluster],
            ),
            (member(&page), vec![Beyond::Cluster, Beyond::KioskPage]),
            (
                machine(
                    "",
                    &kiosk("  command: [/usr/bin/app]\n  display: graphical\n"),
                ),
                vec![],
            ),
        ];
        for (config, beyond) in cases {
            assert_eq!(beyond_the_image(&config), beyond);
        }
    }
}

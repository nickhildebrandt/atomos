// SPDX-License-Identifier: Apache-2.0

//! No start of the machine waits for the network (the brief trialnetwork,
//! after the coordinator's ruling of 2026-12-26 17:36 under the owner's rule
//! D-20261226-1701, no stopgaps; decision 0061 unchanged).
//!
//! A version on trial is judged by `boot-complete.target`, which
//! `systemd-boot-check-no-failures` holds; that check runs after
//! `multi-user.target` and `graphical.target`. A target is ordered after
//! every unit it wants, unless the unit or the target has no default
//! dependencies (systemd.target(5)). So a service wanted by one of them and
//! ordered after `network-online.target` holds the target until the
//! network is online -- and on a socket with a link and no DHCP server, a
//! Wi-Fi not joined yet, it never is: `NetworkManager-wait-online.service`
//! fails after its minute, and the version falls back for the world's
//! doing. A service the boot waits for starts without the network and acts
//! when it comes; one that cannot start before it is waited for by no
//! target ([`Service::waited_for_by_no_target`]).
//!
//! The unit module refuses the first form where a service is installed
//! ([`holds_the_boot_on_the_network`]), and a service ordered before one of
//! those targets itself and after the network, with default dependencies
//! or none: only a service it writes can be written so. What another unit
//! orders, or a drop-in adds, is the image's to audit as a whole.

use atomos_modulekit::unit_file::{NETWORK_ONLINE, THE_BOOT_S};

use super::Service;

impl Service {
    /// The service, waited for by no target that wants it: none of
    /// systemd's default dependencies, which would order the target after
    /// it ([`Service::early`]), but the one of them it needs to start at
    /// all -- `basic.target`, required and started after. What a service
    /// that cannot start before the network is up is, where a target the
    /// boot waits for wants it.
    #[must_use]
    pub fn waited_for_by_no_target(mut self) -> Self {
        self.early = true;
        self.requires.insert(0, BASIC.to_owned());
        self.after.insert(0, BASIC.to_owned());
        self
    }
}

/// The target every service of the machine's starts after, by its default
/// dependencies.
const BASIC: &str = "basic.target";

/// Why `service` would hold the boot until the network is online, if it
/// would: ordered after [`NETWORK_ONLINE`], and before a target the boot's
/// assessment waits for -- by its own `Before=`, or wanted by the target,
/// which is ordered after it by its default dependencies.
pub(super) fn holds_the_boot_on_the_network(service: &Service) -> Option<String> {
    if !service.after.iter().any(|unit| unit == NETWORK_ONLINE) {
        return None;
    }
    if let Some(target) = service
        .before
        .iter()
        .find(|target| THE_BOOT_S.contains(&target.as_str()))
    {
        return Some(format!(
            "it is ordered before {target} and after {NETWORK_ONLINE}: a network that never \
             answers would hold the boot and fail a version's trial -- start it without the \
             network and have it act when the network comes"
        ));
    }
    if service.early {
        return None;
    }
    let target = service
        .wanted_by
        .iter()
        .find(|target| THE_BOOT_S.contains(&target.as_str()))?;
    Some(format!(
        "it is wanted by {target}, which waits for it, and ordered after {NETWORK_ONLINE}: a \
         network that never answers would hold the boot and fail a version's trial -- start it \
         without the network and have it act when the network comes, or let no target wait \
         for it (no default dependencies, after basic.target)"
    ))
}

#[cfg(test)]
mod tests {
    use atomos_program_manifest::ProgramManifest;

    use super::{NETWORK_ONLINE, THE_BOOT_S, holds_the_boot_on_the_network};
    use crate::systemd::Service;

    fn service(wanted_by: &str, after: &[&str], early: bool) -> Service {
        let mut service = Service::declared(
            ProgramManifest::new("atomos-example", "An example").running(&["/usr/bin/true"]),
        )
        .wanted_by(wanted_by);
        service.after = after.iter().map(|unit| (*unit).to_owned()).collect();
        service.early = early;
        service
    }

    /// Verifies: REQ-UPDATE-242. Technique: scenario. Oracle: specification.
    ///
    /// A service that cannot start before the network is up holds no target
    /// that wants it, and starts as one with systemd's default dependencies
    /// would (systemd.unit(5), "Default Dependencies"): the unit's lines.
    #[test]
    fn a_service_waited_for_by_no_target_still_starts_after_basic_target() {
        let mut wanted = service("multi-user.target", &[NETWORK_ONLINE], false);
        wanted.requires = vec!["atomos-example-before.service".to_owned()];
        let unit = crate::systemd::render(&wanted.waited_for_by_no_target());
        for line in [
            "DefaultDependencies=no\n",
            "Requires=basic.target atomos-example-before.service\n",
            "After=basic.target network-online.target\n",
            "Conflicts=shutdown.target\n",
            "Before=shutdown.target\n",
            "WantedBy=multi-user.target\n",
        ] {
            assert!(unit.contains(line), "{line}{unit}");
        }
    }

    /// Verifies: REQ-UPDATE-242. Technique: partition. Oracle: specification.
    ///
    /// No unit `multi-user.target` or `graphical.target` waits for may wait
    /// for the network: partitions of the wanting target, the ordering and
    /// the default dependencies, judged by systemd.target(5) -- a target is
    /// ordered after what it wants unless either side has no default
    /// dependencies -- and by a unit's own `Before=`.
    #[test]
    fn a_service_the_boot_waits_for_is_never_ordered_after_the_network() {
        for target in THE_BOOT_S {
            let problem = holds_the_boot_on_the_network(&service(
                target,
                &["nss-lookup.target", NETWORK_ONLINE],
                false,
            ))
            .expect("refused");
            assert!(
                problem.starts_with(&format!(
                    "it is wanted by {target}, which waits for it, and ordered after \
                     network-online.target"
                )),
                "{problem}"
            );
        }
        // Waited for by no target: the same ordering is the unit's own.
        assert_eq!(
            holds_the_boot_on_the_network(&service(
                "multi-user.target",
                &["basic.target", NETWORK_ONLINE],
                true
            )),
            None
        );
        // Started without the network.
        assert_eq!(
            holds_the_boot_on_the_network(&service(
                "multi-user.target",
                &["nss-lookup.target"],
                false
            )),
            None
        );
        // Wanted by a target no assessment waits for: the network's own,
        // or the timers', which has no default dependencies.
        for target in [NETWORK_ONLINE, "timers.target"] {
            assert_eq!(
                holds_the_boot_on_the_network(&service(target, &[NETWORK_ONLINE], false)),
                None,
                "{target}"
            );
        }
        // Ordered before a target the boot waits for by its own line, with
        // default dependencies or none.
        for early in [false, true] {
            let mut before = service("timers.target", &[NETWORK_ONLINE], early);
            before.before = vec!["graphical.target".to_owned()];
            let problem = holds_the_boot_on_the_network(&before).expect("refused");
            assert!(
                problem.starts_with(
                    "it is ordered before graphical.target and after network-online.target"
                ),
                "{problem}"
            );
            // Before another target, after the network: none of the boot's.
            before.before = vec!["nss-lookup.target".to_owned()];
            assert_eq!(holds_the_boot_on_the_network(&before), None);
        }
    }
}

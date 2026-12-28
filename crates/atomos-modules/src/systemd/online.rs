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

use atomos_modulekit::boot_targets::{NETWORK_ONLINE, THE_BOOT_S};

use super::{Ordering, Service};

impl Service {
    /// The service, waited for by no target that wants it: none of
    /// systemd's default dependencies, which would order the target after
    /// it ([`Ordering::Unwaited`]), but the one of them it needs to start at
    /// all -- `basic.target`, required and started after. What a service
    /// that cannot start before the network is up is, where a target the
    /// boot waits for wants it.
    #[must_use]
    pub fn waited_for_by_no_target(mut self) -> Self {
        self.ordering = Ordering::Unwaited;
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
/// assessment waits for -- by its own `Before=`, any of them, or wanted by
/// the target, which is ordered after it by its default dependencies. Of
/// those targets a service of the module is wanted by `multi-user.target`
/// alone, at the boot ([`super::Stage::MultiUser`]): its activation refuses
/// any other as a unit it starts with ([`super::Activation::unsayable`]),
/// and what another writer's unit or link makes `graphical.target`,
/// `boot-complete.target` or `default.target` want is the image audit's
/// (`atomos_engine::audit::no_boot_target_waits_for_the_network`).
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
    if service.ordering.drops_the_defaults() {
        return None;
    }
    let target = service
        .activation
        .wanted_by()
        .into_iter()
        .find(|target| THE_BOOT_S.contains(target))?;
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
    use crate::systemd::{Service, Stage, With};

    /// The stages of the boot whose targets the boot's assessment does not
    /// wait for: `sysinit.target` and `local-fs.target`, which have no
    /// default dependencies, and `timers.target`, which has none either.
    const NOT_THE_BOOT_S: [Stage; 3] = [
        Stage::SystemInitialisation,
        Stage::LocalFileSystems,
        Stage::Timers,
    ];

    /// A service started at every boot at `stage` -- on demand where none --
    /// ordered after `after`, with or without systemd's default
    /// dependencies.
    fn service(stage: Option<Stage>, after: &[&str], early: bool) -> Service {
        let mut service = Service::declared(
            ProgramManifest::new("atomos-example", "An example").running(&["/usr/bin/true"]),
        );
        if let Some(stage) = stage {
            service = service.at_boot(stage, "an example");
        }
        service.after = after.iter().map(|unit| (*unit).to_owned()).collect();
        if early {
            service.ordering = crate::systemd::Ordering::Unwaited;
        }
        service
    }

    /// Verifies: REQ-UPDATE-242. Technique: scenario. Oracle: specification.
    ///
    /// A service that cannot start before the network is up holds no target
    /// that wants it, and starts as one with systemd's default dependencies
    /// would (systemd.unit(5), "Default Dependencies"): the unit's lines.
    #[test]
    fn a_service_waited_for_by_no_target_still_starts_after_basic_target() {
        let mut wanted = service(Some(Stage::MultiUser), &[NETWORK_ONLINE], false);
        wanted.requires = vec!["atomos-example-before.service".to_owned()];
        let unit = crate::systemd::render(&wanted.waited_for_by_no_target())
            .text()
            .expect("it says itself");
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
    /// No unit a target of the boot's assessment waits for may wait for the
    /// network: partitions of how the service is wanted -- at the boot by
    /// `multi-user.target`, by a stage the assessment does not wait for, on
    /// demand --, of the ordering and of the default dependencies, judged by
    /// systemd.target(5) -- a target is ordered after what it wants unless
    /// either side has no default dependencies -- and by a unit's own
    /// `Before=`, of each of the boot's targets.
    #[test]
    fn a_service_the_boot_waits_for_is_never_ordered_after_the_network() {
        let problem = holds_the_boot_on_the_network(&service(
            Some(Stage::MultiUser),
            &["nss-lookup.target", NETWORK_ONLINE],
            false,
        ))
        .expect("refused");
        assert!(
            problem.starts_with(
                "it is wanted by multi-user.target, which waits for it, and ordered after \
                 network-online.target"
            ),
            "{problem}"
        );
        // Waited for by no target: the same ordering is the unit's own.
        assert_eq!(
            holds_the_boot_on_the_network(&service(
                Some(Stage::MultiUser),
                &["basic.target", NETWORK_ONLINE],
                true
            )),
            None
        );
        // Started without the network.
        assert_eq!(
            holds_the_boot_on_the_network(&service(
                Some(Stage::MultiUser),
                &["nss-lookup.target"],
                false
            )),
            None
        );
        // Wanted by a stage whose target no assessment waits for, or by
        // nothing at the boot.
        for stage in NOT_THE_BOOT_S.map(Some).into_iter().chain([None]) {
            assert_eq!(
                holds_the_boot_on_the_network(&service(stage, &[NETWORK_ONLINE], false)),
                None,
                "{stage:?}"
            );
        }
        // Ordered before a target the boot waits for by its own line, with
        // default dependencies or none, whatever wants it.
        for (target, early) in THE_BOOT_S
            .into_iter()
            .flat_map(|target| [(target, false), (target, true)])
        {
            let mut before = service(Some(Stage::Timers), &[NETWORK_ONLINE], early);
            before.before = vec![target.to_owned()];
            let problem = holds_the_boot_on_the_network(&before).expect("refused");
            assert!(
                problem.starts_with(&format!(
                    "it is ordered before {target} and after network-online.target"
                )),
                "{problem}"
            );
            // Before another target, after the network: none of the boot's.
            before.before = vec!["nss-lookup.target".to_owned()];
            assert_eq!(holds_the_boot_on_the_network(&before), None);
        }
    }

    /// Verifies: REQ-UPDATE-242. Technique: partition. Oracle: specification.
    ///
    /// The one way a service of the module is wanted by a target of the
    /// boot is `multi-user.target` at the boot: a service that would start
    /// with any of the boot's targets, or with the network's, as a unit it
    /// starts with is refused by its activation before the rule is asked,
    /// naming the target.
    #[test]
    fn no_service_starts_with_a_target_of_the_boot_but_at_the_boot() {
        for target in THE_BOOT_S.into_iter().chain([NETWORK_ONLINE]) {
            let mut with = service(None, &[NETWORK_ONLINE], false);
            with.activation.with.push(With {
                unit: target.to_owned(),
                because: "an example",
            });
            let refused = with.activation.unsayable().expect("refused");
            assert!(
                refused.starts_with(&format!("it is started with {target:?}, which is neither")),
                "{refused}"
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The stateful components atomos's images carry from upstream, and the
//! step rules each moves by (update-compatibility §3.1, §3.2;
//! atomos-migrations §2.3; Q-506).
//!
//! One table, in code, because each row is a fact about software atomos
//! does not write -- what Debian, Kubernetes, etcd, PostgreSQL and OpenZFS
//! support -- never a choice of a project; a mixed-version window no
//! upstream states is atomos's own, and its row says so: a new upstream rule is a change
//! to atomos, reviewed and tested as any other. Each row says the statement
//! it follows; the documents themselves:
//!
//! - Debian 13's release notes, section 4.2.1:
//!   <https://www.debian.org/releases/trixie/release-notes/upgrading.en.html>
//! - Kubernetes' version skew policy:
//!   <https://kubernetes.io/releases/version-skew-policy/>, and k3s's
//!   manual upgrades: <https://docs.k3s.io/upgrades/manual>
//! - etcd's upgrade to 3.6: <https://etcd.io/docs/v3.6/upgrades/upgrade_3_6/>
//! - `pg_upgrade`: <https://www.postgresql.org/docs/current/pgupgrade.html>
//! - zpool-features(7):
//!   <https://openzfs.github.io/openzfs-docs/man/master/7/zpool-features.7.html>
//!
//! The module that lays a component into an image declares it
//! ([`atomos_modulekit::module::Module::migrations`]): `updates` atomos's
//! release, `zfs` OpenZFS. Kubernetes, etcd and PostgreSQL are declared by
//! the modules that will run them (roadmap M5); their rows wait here, read
//! by nothing else, so that there is one table.

use atomos_modulekit::migration::names::Generation;
use atomos_modulekit::migration::rules::{Compatibility, Floor, Mixed, Skipping};

/// atomos's release, the generation of every version `atomos publish`
/// keeps of a machine: one release at a time, each release's first version
/// the barrier a machine further behind is pushed first.
///
/// Today a version's release is the Debian release its root was laid from,
/// as its build's record says, and Debian upgrades from the release before
/// alone. atomos leaves Debian (the owner, 2026-12-23); from then on the
/// record names atomos's own release, and only the source of the
/// generation changes, not this rule. A cluster rolls one machine after
/// another, so its members run a release and the one before side by side
/// while it does: n-minus 1 is atomos's own, as for its components.
pub const ATOMOS_RELEASE: Compatibility = Compatibility {
    skipping: Skipping::OneStep,
    floors: &[],
    denied: &[],
    mixed: Mixed::n_minus(1),
    source: "today the Debian release a version's root is laid from -- Debian 13's release \
             notes, section 4.2.1: only upgrades from Debian 12 (bookworm) are supported -- and \
             a cluster's members a release apart while one rolls (atomos's own, Q-583)",
};

/// A Kubernetes minor, k3s's among them: one at a time, the control plane
/// within one minor of itself.
pub const KUBERNETES_MINOR: Compatibility = Compatibility {
    skipping: Skipping::OneStep,
    floors: &[],
    denied: &[],
    mixed: Mixed::n_minus(1),
    source: "Kubernetes' version skew policy: kube-apiserver instances are within one minor \
             version and an upgrade does not skip minor versions, even in single-instance \
             clusters; k3s's manual upgrades: a plan does not skip intermediate minor versions",
};

/// An etcd minor: one at a time, and 3.6 only from 3.5.32 on, the floor
/// update-compatibility §3.1 read from etcd's guide.
pub const ETCD_MINOR: Compatibility = Compatibility {
    skipping: Skipping::OneStep,
    floors: &[Floor {
        to: Generation::of(&[3, 6]),
        at_least: Generation::of(&[3, 5, 32]),
    }],
    denied: &[],
    mixed: Mixed::n_minus(1),
    source: "etcd's upgrade guides: one minor version at a time, a cluster of both minors \
             during the upgrade, and 3.6 from 3.5.32 or later",
};

/// A PostgreSQL major: skipped as `pg_upgrade` allows, and one major for a
/// whole cluster, whose replicas stream from a primary of the same major.
pub const POSTGRESQL_MAJOR: Compatibility = Compatibility {
    skipping: Skipping::Free,
    floors: &[],
    denied: &[],
    mixed: Mixed::None,
    source: "pg_upgrade: upgrades from 9.2.X and later to the current major release; streaming \
             replication between servers of one major version",
};

/// OpenZFS: skipped freely, since a new version's features stay disabled
/// until a pool's `compatibility` is raised -- a convert after
/// finalisation -- and run one version apart while a group rolls, which is
/// atomos's own window.
pub const OPENZFS: Compatibility = Compatibility {
    skipping: Skipping::Free,
    floors: &[],
    denied: &[],
    mixed: Mixed::n_minus(1),
    source: "zpool-features(7): new features stay disabled until enabled, features cannot be \
             disabled once enabled, and the compatibility property pins the set a pool may use; \
             a group's members a version apart while one rolls (atomos's own)",
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::migration::check::{Rule, findings};
    use atomos_modulekit::migration::names::{Generation, Name};
    use atomos_modulekit::migration::rules::{Compatibility, Mixed, Skipping};
    use atomos_modulekit::migration::vector::{Carrier, Granularity};
    use atomos_modulekit::migration::{Component, Migrations, Pin};
    use atomos_modulekit::module::Module as _;

    use super::{ATOMOS_RELEASE, ETCD_MINOR, KUBERNETES_MINOR, OPENZFS, POSTGRESQL_MAJOR};

    /// The rule of each finding the registry raises over a module that
    /// declares `component` alone, in the order it says them.
    fn raised(component: Component) -> Vec<Rule> {
        let declared = BTreeMap::from([("planted", Migrations::new().component(component))]);
        findings(&declared)
            .into_iter()
            .map(|finding| finding.rule)
            .collect()
    }

    /// Verifies: REQ-MIGRATIONS-6. Technique: partition. Oracle: specification.
    #[test]
    fn each_upstream_component_moves_by_the_rule_its_source_states() {
        // Combinatorial over the table's rows and its two dimensions;
        // oracle: update-compatibility sections 3.1 and 3.2, each row's
        // upstream source as quoted there.
        let rows = [
            (
                ATOMOS_RELEASE,
                Skipping::OneStep,
                Mixed::n_minus(1),
                "Debian 12",
            ),
            (
                KUBERNETES_MINOR,
                Skipping::OneStep,
                Mixed::n_minus(1),
                "skew policy",
            ),
            (ETCD_MINOR, Skipping::OneStep, Mixed::n_minus(1), "3.5.32"),
            (POSTGRESQL_MAJOR, Skipping::Free, Mixed::None, "9.2.X"),
            (
                OPENZFS,
                Skipping::Free,
                Mixed::n_minus(1),
                "compatibility property",
            ),
        ];
        for (row, skipping, mixed, cites) in rows {
            assert_eq!(
                (row.skipping, row.mixed),
                (skipping, mixed),
                "{}",
                row.source
            );
            assert!(row.source.contains(cites), "{}", row.source);
        }
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: combinatorial. Oracle: specification.
    #[test]
    fn every_row_refuses_a_raise_across_a_generation_of_each_carrier_without_its_migration() {
        // Combinatorial over the table's rows and each granularity a
        // package carrier reads: pinned at its first generation, nothing
        // is said; a planted raise to the next generation at that
        // granularity, with no migration to it, is refused -- whatever
        // the row's skipping and window, since the rule asks no row.
        let rows: [(&str, Compatibility); 5] = [
            ("atomos-release", ATOMOS_RELEASE),
            ("kubernetes", KUBERNETES_MINOR),
            ("etcd", ETCD_MINOR),
            ("postgresql", POSTGRESQL_MAJOR),
            ("openzfs", OPENZFS),
        ];
        let kinds = [
            (Granularity::Major, &[2][..], "3.0.0"),
            (Granularity::Minor, &[2, 4][..], "2.5.0"),
            (Granularity::Patch, &[2, 4, 5][..], "2.4.6"),
        ];
        for (name, row) in rows {
            for (granularity, first, raise) in kinds {
                let component = |version| {
                    Component::new(Name::new(name), row)
                        .carried_by(Carrier::Package { name, granularity })
                        .pinned(Pin {
                            version,
                            first: Generation::of(first),
                        })
                };
                assert_eq!(raised(component("2.4.5")), [], "{name} {granularity:?}");
                assert_eq!(
                    raised(component(raise)),
                    [Rule::ShippedGenerationNotNewest],
                    "{name} {granularity:?} raised to {raise}"
                );
            }
        }
        // And each component a module pins, as it declares it: the same
        // declaration, its pin raised to the next generation its carrier
        // reads, is refused.
        let mut pinned = 0;
        let registry = crate::registry().expect("the registry");
        for module in registry.ordered() {
            for component in module.migrations().components() {
                let (Some(carrier), Some(pin)) = (component.carrier(), component.pin()) else {
                    continue;
                };
                pinned += 1;
                assert_eq!(raised(component.clone()), [], "{}", component.name());
                let ships = component.shipped_generation().expect("read").to_string();
                let mut numbers: Vec<u32> = ships
                    .split('.')
                    .map(|number| number.parse().expect("a number"))
                    .collect();
                if let Some(last) = numbers.last_mut() {
                    *last += 1;
                }
                let raise = numbers
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(".");
                let raise: &'static str = Box::leak(format!("{raise}.0").into_boxed_str());
                assert_eq!(
                    raised(component.clone().pinned(Pin {
                        version: raise,
                        ..pin
                    })),
                    [Rule::ShippedGenerationNotNewest],
                    "{} by {carrier} raised to {raise}",
                    component.name()
                );
            }
        }
        assert!(pinned > 0, "no module pins a component");
    }

    /// Verifies: REQ-MIGRATIONS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn etcd_reaches_3_6_only_from_its_floor_and_postgresql_skips_majors() {
        // Boundary: one patch below the floor and at it; a jump of three
        // majors.
        let minor = |minor: u32| Generation::of(&[3, minor]);
        let known = [minor(4), minor(5), minor(6)];
        assert!(!ETCD_MINOR.admits(Generation::of(&[3, 5, 31]), minor(6), &known));
        assert!(ETCD_MINOR.admits(Generation::of(&[3, 5, 32]), minor(6), &known));
        assert!(!ETCD_MINOR.admits(minor(4), minor(6), &known));
        let majors = [15, 16, 17, 18].map(|major| Generation::of(&[major]));
        assert!(POSTGRESQL_MAJOR.admits(majors[0], majors[3], &majors));
        assert!(!ATOMOS_RELEASE.admits(
            Generation::of(&[12]),
            Generation::of(&[14]),
            &[
                Generation::of(&[12]),
                Generation::of(&[13]),
                Generation::of(&[14]),
            ]
        ));
    }
}

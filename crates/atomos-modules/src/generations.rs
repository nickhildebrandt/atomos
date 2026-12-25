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
use atomos_modulekit::migration::rules::{
    Compatibility, Floor, Mixed, Numbering, Skipping, Upstream,
};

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
pub const KUBERNETES_MINOR: Upstream = Upstream {
    numbering: Numbering::Minor,
    compatibility: Compatibility {
        skipping: Skipping::OneStep,
        floors: &[],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "Kubernetes' version skew policy: kube-apiserver instances are within one minor \
                 version and an upgrade does not skip minor versions, even in single-instance \
                 clusters; k3s's manual upgrades: a plan does not skip intermediate minor versions",
    },
};

/// An etcd minor: one at a time, and 3.6 only from 3.5.32 on, the floor
/// update-compatibility §3.1 read from etcd's guide.
pub const ETCD_MINOR: Upstream = Upstream {
    numbering: Numbering::Minor,
    compatibility: Compatibility {
        skipping: Skipping::OneStep,
        floors: &[Floor {
            to: Generation::of(&[3, 6]),
            at_least: Generation::of(&[3, 5, 32]),
        }],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "etcd's upgrade guides: one minor version at a time, a cluster of both minors \
                 during the upgrade, and 3.6 from 3.5.32 or later",
    },
};

/// A PostgreSQL major, whose minor releases keep its data directory:
/// skipped as `pg_upgrade` allows, and one major for a whole cluster, whose
/// replicas stream from a primary of the same major.
pub const POSTGRESQL_MAJOR: Upstream = Upstream {
    numbering: Numbering::Major,
    compatibility: Compatibility {
        skipping: Skipping::Free,
        floors: &[],
        denied: &[],
        mixed: Mixed::None,
        source: "pg_upgrade: upgrades from 9.2.X and later to the current major release; streaming \
                 replication between servers of one major version",
    },
};

/// OpenZFS: its generation a series, whose feature sets `compatibility.d`
/// names (`openzfs-2.2`), since a patch release of a series adds no
/// feature; skipped freely, since a new version's features stay disabled
/// until a pool's `compatibility` is raised -- a convert after finalisation
/// -- and run one version apart while a group rolls, which is atomos's own
/// window.
pub const OPENZFS: Upstream = Upstream {
    numbering: Numbering::Minor,
    compatibility: Compatibility {
        skipping: Skipping::Free,
        floors: &[],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "zpool-features(7): new features stay disabled until enabled, features cannot be \
                 disabled once enabled, and the compatibility property pins the set a pool may use; \
                 a group's members a version apart while one rolls (atomos's own)",
    },
};

#[cfg(test)]
mod tests {
    use atomos_modulekit::migration::names::Generation;
    use atomos_modulekit::migration::rules::{Mixed, Numbering, Skipping};

    use super::{ATOMOS_RELEASE, ETCD_MINOR, KUBERNETES_MINOR, OPENZFS, POSTGRESQL_MAJOR};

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
                KUBERNETES_MINOR.compatibility,
                Skipping::OneStep,
                Mixed::n_minus(1),
                "skew policy",
            ),
            (
                ETCD_MINOR.compatibility,
                Skipping::OneStep,
                Mixed::n_minus(1),
                "3.5.32",
            ),
            (
                POSTGRESQL_MAJOR.compatibility,
                Skipping::Free,
                Mixed::None,
                "9.2.X",
            ),
            (
                OPENZFS.compatibility,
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

    /// Verifies: REQ-MIGRATIONS-6, REQ-MIGRATIONS-53. Technique: partition. Oracle: specification.
    #[test]
    fn each_upstream_s_generation_is_the_release_number_that_may_change_its_stored_form() {
        // Oracle: each upstream's statement of what a release of each kind
        // may change -- pg_upgrade converts a major's data directory, a
        // Kubernetes or etcd minor may change a storage version, OpenZFS
        // adds features by series.
        let rows = [
            (KUBERNETES_MINOR, Numbering::Minor, "v1.35.4+k3s1", "1.35"),
            (ETCD_MINOR, Numbering::Minor, "v3.6.5", "3.6"),
            (POSTGRESQL_MAJOR, Numbering::Major, "18.1", "18"),
            (OPENZFS, Numbering::Minor, "2.4.5", "2.4"),
        ];
        for (row, numbering, release, generation) in rows {
            assert_eq!(row.numbering, numbering, "{}", row.compatibility.source);
            assert_eq!(
                row.numbering
                    .generation(release)
                    .map(|read| read.to_string())
                    .as_deref(),
                Some(generation)
            );
        }
    }

    /// Verifies: REQ-MIGRATIONS-6. Technique: boundary. Oracle: specification.
    #[test]
    fn etcd_reaches_3_6_only_from_its_floor_and_postgresql_skips_majors() {
        // Boundary: one patch below the floor and at it; a jump of three
        // majors.
        let minor = |minor: u32| Generation::of(&[3, minor]);
        let known = [minor(4), minor(5), minor(6)];
        assert!(
            !ETCD_MINOR
                .compatibility
                .admits(Generation::of(&[3, 5, 31]), minor(6), &known)
        );
        assert!(
            ETCD_MINOR
                .compatibility
                .admits(Generation::of(&[3, 5, 32]), minor(6), &known)
        );
        assert!(!ETCD_MINOR.compatibility.admits(minor(4), minor(6), &known));
        let majors = [15, 16, 17, 18].map(|major| Generation::of(&[major]));
        assert!(
            POSTGRESQL_MAJOR
                .compatibility
                .admits(majors[0], majors[3], &majors)
        );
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

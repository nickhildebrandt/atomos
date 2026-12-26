// SPDX-License-Identifier: Apache-2.0

//! A guard Lease: the one Lease of a workload whose volume atomos
//! replicates (replication-review §2.4.2), as the node agents find and hold
//! it -- in the workload's namespace, labelled [`LABEL`], naming in its
//! annotations the machines that hold a copy of the volume ([`MACHINES`],
//! which the CSI controller alone writes, its admission policy says) and
//! the pod the workload runs as ([`POD`]). Its holder is a machine's name,
//! its transitions the generation in the site (decision 0127 rule 2).
//!
//! The machines are a list the annotation writes as names parted by commas,
//! read by one reader ([`read`]).

use atomos_kubernetes::lease::Lease;
use atomos_kubernetes::object;
use atomos_replication::lease::Record;

/// The label every guard Lease carries, whatever its value.
pub const LABEL: &str = "atomos.dev/guard";

/// The annotation naming the machines that hold a copy of the workload's
/// volume, parted by commas: who may hold the Lease. One of the agreements
/// with the CSI driver (roadmap M19.29), which writes it: named here alone,
/// and taken from here (coordinator, 2026-12-26).
pub const MACHINES: &str = "atomos.dev/machines";

/// The annotation naming the pod the workload runs as, in the Lease's
/// namespace.
pub const POD: &str = "atomos.dev/pod";

/// The scheduling gate a guarded workload's pod is made with: no node
/// runs it until its holder releases it to itself (KEP-3838,
/// replication-review §2.4.5). The agreement with the workload core
/// (roadmap M5.87), whose generated pod template carries it: named here
/// alone, and taken from here (coordinator, 2026-12-26).
pub const GATE: &str = "atomos.dev/holder";

/// The name the API server knows a machine's holder of guard Leases by,
/// before the machine's name: its client certificate's common name, which
/// the cluster's roles grant what it may do and the guard Leases' admission
/// policy holds a writer to -- the Lease's holder, or the one it takes it
/// from (decision 0127).
pub const USER: &str = "atomos:holder:";

/// The user the CSI controller writes a guard Lease's machines as, which
/// alone may ([`MACHINES`]) -- and which alone deletes a guard Lease: its
/// service account's. The other agreement with the CSI driver (roadmap
/// M19.29), whose controller runs as it: named here alone, and taken from
/// here (coordinator, 2026-12-26).
pub const MACHINES_WRITER: &str = "system:serviceaccount:atomos-csi:atomos-csi-controller";

/// The machine a holder's user `name` names ([`USER`]), where it is one's.
#[must_use]
pub fn machine_of(name: &str) -> Option<&str> {
    name.strip_prefix(USER)
        .filter(|machine| atomos_kubernetes::object::label(machine))
}

/// The most machines a volume's copies are on: a site's servers, seven at
/// the most (decision 0148), and room beyond.
pub const MOST_MACHINES: usize = 16;

/// Why a Lease is no guard this machine takes, or an annotation no list of
/// machines.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The machines' list names nobody.
    #[error("the list of machines is empty")]
    Empty,
    /// A name in it is no node's name.
    #[error("{0:?} is no machine's name")]
    Unnamed(String),
    /// A name is in it twice.
    #[error("{0} is named twice")]
    Twice(String),
    /// It names more than [`MOST_MACHINES`].
    #[error("it names {0} machines, more than {MOST_MACHINES}")]
    TooMany(usize),
    /// An annotation is missing.
    #[error("the Lease {lease} has no annotation {annotation}")]
    Unannotated {
        /// The Lease, `<namespace>/<name>`.
        lease: String,
        /// The annotation.
        annotation: &'static str,
    },
    /// The Lease's machines are none.
    #[error("the Lease {lease}'s machines")]
    Machines {
        /// The Lease, `<namespace>/<name>`.
        lease: String,
        /// Why.
        #[source]
        why: Box<Error>,
    },
    /// The pod it names is no pod's name.
    #[error("the Lease {lease} names {pod:?}, no pod's name")]
    Pod {
        /// The Lease, `<namespace>/<name>`.
        lease: String,
        /// What it names.
        pod: String,
    },
}

/// The machines `text`, an annotation's value, names: each a node's name
/// (a DNS label), once, and one to [`MOST_MACHINES`] of them.
///
/// # Errors
///
/// [`Error`] where it names nobody, a name that is no node's, one twice, or
/// too many.
pub fn read(text: &str) -> Result<Vec<String>, Error> {
    if text.is_empty() {
        return Err(Error::Empty);
    }
    let mut machines: Vec<String> = Vec::new();
    for name in text.split(',') {
        if !object::label(name) {
            return Err(Error::Unnamed(name.to_owned()));
        }
        if machines.iter().any(|machine| machine == name) {
            return Err(Error::Twice(name.to_owned()));
        }
        machines.push(name.to_owned());
    }
    if machines.len() > MOST_MACHINES {
        return Err(Error::TooMany(machines.len()));
    }
    Ok(machines)
}

/// A guard Lease, as a node agent holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// The Lease, as last read.
    pub lease: Lease,
    /// The machines that may hold it.
    pub machines: Vec<String>,
    /// The workload's pod, in the Lease's namespace.
    pub pod: String,
}

impl Guard {
    /// The guard `lease` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where an annotation is missing, or names no machines or no
    /// pod.
    pub fn of(lease: Lease) -> Result<Self, Error> {
        let named = format!("{}/{}", lease.namespace, lease.object.name);
        let annotation = |annotation| {
            lease
                .object
                .annotations
                .get(annotation)
                .ok_or_else(|| Error::Unannotated {
                    lease: named.clone(),
                    annotation,
                })
        };
        let machines = read(annotation(MACHINES)?).map_err(|why| Error::Machines {
            lease: named.clone(),
            why: Box::new(why),
        })?;
        let pod = annotation(POD)?.clone();
        if !object::subdomain(&pod) {
            return Err(Error::Pod { lease: named, pod });
        }
        Ok(Self {
            lease,
            machines,
            pod,
        })
    }

    /// Whether `machine` may hold it.
    #[must_use]
    pub fn admits(&self, machine: &str) -> bool {
        self.machines.iter().any(|named| named == machine)
    }

    /// Its Lease as decision 0127's agent reads a record.
    #[must_use]
    pub fn record(&self) -> Record {
        Record {
            holder: self.lease.holder.clone(),
            transitions: self.lease.transitions,
            version: self.lease.object.version.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_kubernetes::lease::Lease;
    use atomos_kubernetes::object;
    use atomos_replication::lease::Record;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};
    use serde_json::json;

    use super::{Error, Guard, MOST_MACHINES, machine_of, read};

    /// Verifies: REQ-REPLICATION-19. Technique: partition. Oracle: the
    /// user's form, `atomos:holder:` and a node's name (RFC 1123 label).
    #[test]
    fn a_holder_s_user_names_its_machine_and_nothing_else_does() {
        assert_eq!(machine_of("atomos:holder:node1"), Some("node1"));
        for none in [
            "atomos:holder:",
            "atomos:holder:Node1",
            "atomos:holder:a.b",
            "system:node:node1",
            "node1",
        ] {
            assert_eq!(machine_of(none), None, "{none}");
        }
    }

    fn lease(annotations: &serde_json::Value) -> Lease {
        let text = json!({
            "kind": "Lease",
            "metadata": {"name": "db", "namespace": "shop", "resourceVersion": "17",
                         "labels": {"atomos.dev/guard": ""}, "annotations": annotations},
            "spec": {"holderIdentity": "node2", "leaseTransitions": 4},
        });
        Lease::of(
            object::read(text.to_string().as_bytes())
                .expect("read")
                .remove(0),
        )
        .expect("a Lease")
    }

    /// Verifies: REQ-REPLICATION-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_guard_names_its_machines_and_its_pod_and_reads_as_a_record() {
        let guard = Guard::of(lease(&json!({
            "atomos.dev/machines": "node1,node2,node3", "atomos.dev/pod": "db-0",
        })))
        .expect("a guard");
        assert_eq!(guard.machines, ["node1", "node2", "node3"]);
        assert_eq!(guard.pod, "db-0");
        assert!(guard.admits("node3") && !guard.admits("node4"));
        assert_eq!(
            guard.record(),
            Record {
                holder: Some("node2".to_owned()),
                transitions: 4,
                version: "17".to_owned(),
            }
        );
    }

    /// Verifies: REQ-REPLICATION-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_guard_without_its_annotations_is_refused_by_what_is_missing() {
        let refused = |annotations| {
            Guard::of(lease(&annotations))
                .expect_err("refused")
                .to_string()
        };
        assert_eq!(
            refused(json!({"atomos.dev/pod": "db-0"})),
            "the Lease shop/db has no annotation atomos.dev/machines"
        );
        assert_eq!(
            refused(json!({"atomos.dev/machines": "node1"})),
            "the Lease shop/db has no annotation atomos.dev/pod"
        );
        assert_eq!(
            refused(json!({"atomos.dev/machines": "", "atomos.dev/pod": "db-0"})),
            "the Lease shop/db's machines"
        );
        assert_eq!(
            refused(json!({"atomos.dev/machines": "node1", "atomos.dev/pod": "../db"})),
            r#"the Lease shop/db names "../db", no pod's name"#
        );
    }

    /// Verifies: REQ-REPLICATION-19. Technique: boundary. Oracle: specification.
    #[test]
    fn the_machines_are_one_to_the_most_names_each_once() {
        assert_eq!(read("node1"), Ok(vec!["node1".to_owned()]));
        assert_eq!(read(""), Err(Error::Empty));
        assert_eq!(read("node1,"), Err(Error::Unnamed(String::new())));
        assert_eq!(
            read("node1, node2"),
            Err(Error::Unnamed(" node2".to_owned()))
        );
        assert_eq!(read("Node1"), Err(Error::Unnamed("Node1".to_owned())));
        assert_eq!(read("node1,node1"), Err(Error::Twice("node1".to_owned())));
        let most: Vec<String> = (0..MOST_MACHINES).map(|at| format!("n{at}")).collect();
        assert_eq!(read(&most.join(",")), Ok(most.clone()));
        let more = format!("{},x", most.join(","));
        assert_eq!(read(&more), Err(Error::TooMany(MOST_MACHINES + 1)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-REPLICATION-19. Technique: property. Oracle: invariant.
        #[test]
        fn any_annotation_is_read_or_refused_and_what_is_read_writes_back_the_same(
            text in "[a-z0-9,.-]{0,60}",
        ) {
            if let Ok(machines) = read(&text) {
                prop_assert!(!machines.is_empty() && machines.len() <= MOST_MACHINES);
                prop_assert_eq!(machines.join(","), text);
            }
        }
    }
}

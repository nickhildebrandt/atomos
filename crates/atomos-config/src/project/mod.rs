// SPDX-License-Identifier: Apache-2.0

//! A project: what several machines share, and each machine's own file
//! (round 15, [projects](../../../../docs/planning/projects.md)).
//!
//! The project file, `atomos.project.yaml`, holds the domain, the sites, the
//! networks and the list of machines; each machine's file holds that machine
//! alone. Everything after the check reads one machine at a time, so a
//! machine's configuration is **assembled** here from its entry, its file and
//! the project's blocks it is on -- [`assemble_every`] -- and the rest of atomos
//! reads it as it always read one.
//!
//! Three jobs, a module each: the files' types and their reading (`types`),
//! the project-wide check (`check`), and a machine's assembly (`assemble`);
//! what spans the project -- its backups, its host keys, how its machines
//! are introduced to each other, its links, its network plan, a pair, the
//! plane -- each in a module of its own.

mod assemble;
mod backups;
mod check;
mod cluster;
mod host_keys;
mod introduce;
mod links;
mod network_plan;
mod pair;
pub mod plane;
mod types;

use crate::error::{Error, Location};

pub(crate) use assemble::scale;
pub use assemble::{
    Administration, FromTheProject, alone, alone_s, alone_with, assemble_every, lone,
};
pub use check::one_provider_each;
pub use cluster::{
    API_PORT, AUTHORITIES_UNIT, Block as ClusterBlock, CLUSTER_DATA, CLUSTER_DATASET,
    CLUSTER_RESERVATION, CLUSTER_RESOLVER, Cluster, ETCD_CLIENT_PORT, ETCD_PEER_PORT, K3S_PROGRAM,
    K3S_SHA256, K3S_SIZE, K3S_TLS, K3S_UNIT, K3S_VERSION, KUBELET_PORT, MOST_VOTERS,
    Member as ClusterMember, POD_INTERFACE_PREFIX, POD_RANGE, POD_TUNNEL_PORT, PODS_FILE,
    PODS_ROOT, PODS_SET, PODS_SLICE, POLICY_MANIFEST, SERVICE_RANGE,
    added_nothing as cluster_adds_nothing, runs as cluster_runs,
};
pub use host_keys::{HostKey, SshHosts};
pub use introduce::{NamedBy, Neighbour, Reached, Trust};
pub use links::{Link, LinkEnd, LinkPeer};
pub use network_plan::{AddressFromName, HeldBefore};
pub use pair::{FAILOVER_PORT, Member, Membership, Pair, Shared, awaiting_vrrp};
pub use types::{
    Attachment, DEVICE, Entry, FILE, Instances, MachineFile, Project, ProjectNetwork, Site,
    Tunnelled, machine, machine_with, read, read_with,
};

/// A refusal of one field of the project file.
fn refused(
    path: &str,
    location: Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

// SPDX-License-Identifier: Apache-2.0

//! A project: what several machines share, and each image's own file
//! (round 15, [projects](../../../../docs/planning/projects.md)).
//!
//! The project file, `atomos.project.yaml`, holds what is global, once --
//! the domain, the sites, the networks, the list of machines, the policies
//! every image follows; each image file holds what one build is and does.
//! Every key has one home ([`crate::layout`], decision 0282's layout).
//! Everything after the check reads one machine at a time, so a machine's
//! configuration is **assembled** here from its entry, its image file and
//! the project's blocks it is on -- [`assemble_every`] -- and the rest of
//! atomos reads it as it always read one.
//!
//! Three jobs, a module each: the files' types and their reading (`types`),
//! the project-wide check (`check`), and a machine's assembly (`assemble`);
//! what spans the project -- its backups, its host keys, how its machines
//! are introduced to each other, its links, its network plan, a pair, the
//! plane, the sites' agreement group, who administers it -- each in a
//! module of its own.

pub mod administration;
mod allowances;
mod assemble;
pub mod authorities;
mod backups;
mod check;
mod cluster;
mod controls;
mod guests;
mod host_keys;
mod introduce;
mod links;
mod metadata;
pub mod model;
mod network_plan;
mod pair;
pub mod placement;
pub mod plane;
pub mod sitesgroup;
pub mod told;
mod types;

use crate::error::{Error, Location};

pub(crate) use assemble::scale;
pub use assemble::{
    FromTheProject, Unbuilt, alone, alone_s, alone_with, assemble_beside_unbuilt, assemble_every,
    lone,
};
pub use check::one_provider_each;
pub(crate) use cluster::unwritten as cluster_network_unwritten;
pub use cluster::{
    API_PORT, AUTHORITIES_CREDENTIAL, AUTHORITIES_UNIT, CLUSTER_DATA, CLUSTER_DATASET,
    CLUSTER_RESERVATION, CLUSTER_RESOLVER, Cluster, DELEGATED_CONTROLLERS, ETCD_CLIENT_PORT,
    ETCD_PEER_PORT, FOUNDING_UNIT, Given as ClusterGiven, K3S_ALONE, K3S_BESIDE, K3S_KUBECONFIG,
    K3S_PARTS, K3S_PER_POD, K3S_PROGRAM, K3S_SETTINGS, K3S_SETTINGS_DROP_INS, K3S_SHA256, K3S_SIZE,
    K3S_SUBGROUP, K3S_TLS, K3S_UNIT, K3S_VERSION, KUBELET_KUBECONFIG, KUBELET_PORT, MOST_PODS,
    MOST_VOTERS, Member as ClusterMember, NODE_PODS_MANIFEST, NODE_PODS_POLICY, NODE_PODS_REFUSAL,
    NODE_USER_PREFIX, POD_BRIDGE, POD_INTERFACE_PREFIX, POD_PARTS, POD_PREFIX, POD_RANGE,
    POD_TASKS_UNIT, POD_TUNNEL, POD_TUNNEL_PORT, PODS_FILE, PODS_GROUP, PODS_RESOLVER, PODS_ROOT,
    PODS_SET, POLICY_MANIFEST, SERVICE_RANGE, SiteCluster, UNMANAGED_CONTROLLER,
    WORKLOAD_OBJECTS_MANIFEST, added_nothing as cluster_adds_nothing, given as cluster_given,
};
pub use controls::one_holder_each;
pub use host_keys::{HostKey, SshHosts};
pub use introduce::{NamedBy, Neighbour, Reached, Trust};
pub use links::{Carried, LINK_PORTS, Link, LinkEnd, LinkPeer};
pub use metadata::{
    EmergencyContact, LONGEST_METADATA, PHONE_DIGITS_FEWEST, PHONE_DIGITS_MOST,
    contacts_named_like_people, is_phone, named_like_a_person,
};
pub use network_plan::{AddressFromName, HeldBefore};
pub use pair::{FAILOVER_PORT, Member, Membership, Pair, Shared, awaiting_vrrp};
pub use types::{
    Attachment, DEVICE, Entry, FILE, ImageFile, Instances, Project, ProjectNetwork, Site,
    Tunnelled, image, image_with, read, read_with,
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

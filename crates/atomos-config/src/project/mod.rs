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

mod backups;
mod cluster;
mod host_keys;
mod introduce;
mod links;
mod metadata;
mod network_plan;
mod pair;
pub mod placement;
pub mod plane;
mod test_world;

use std::collections::{BTreeMap, BTreeSet};

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::error::{Error, Location};
use crate::schema::acknowledge::Acknowledgement;
use crate::schema::networks::{
    Addressing, Dhcp, Fixed, Internet, Isolation, Network, Pppoe, Range, Role, Wifi,
};
use crate::schema::units::{self, NETWORK_NAME};
use crate::schema::variables::Variable;
use crate::schema::{Config, at};
use crate::substitution::Scope;

pub use cluster::{
    API_PORT, AUTHORITIES_UNIT, Block as ClusterBlock, CLUSTER_DATA, CLUSTER_DATASET,
    CLUSTER_RESERVATION, CLUSTER_RESOLVER, Cluster, DELEGATED_CONTROLLERS, ETCD_CLIENT_PORT,
    ETCD_PEER_PORT, K3S_PROGRAM, K3S_SETTINGS, K3S_SHA256, K3S_SIZE, K3S_TLS, K3S_UNIT,
    K3S_VERSION, KUBELET_PORT, MOST_VOTERS, Member as ClusterMember, POD_INTERFACE_PREFIX,
    POD_RANGE, POD_TUNNEL_PORT, PODS_FILE, PODS_RESOLVER, PODS_ROOT, PODS_SET, PODS_SLICE,
    POLICY_MANIFEST, SERVICE_RANGE, UNMANAGED_CONTROLLER, WORKLOAD_OBJECTS_MANIFEST,
    added_nothing as cluster_adds_nothing, runs as cluster_runs,
};
pub use host_keys::{HostKey, SshHosts};
pub use introduce::{NamedBy, Neighbour, Reached, Trust};
pub use links::{Link, LinkEnd, LinkPeer};
pub use metadata::{
    EmergencyContact, LONGEST_METADATA, PHONE_DIGITS_FEWEST, PHONE_DIGITS_MOST,
    contacts_named_like_people, is_phone, named_like_a_person,
};
pub use network_plan::{AddressFromName, HeldBefore};
pub use pair::{FAILOVER_PORT, Member, Membership, Pair, Shared, awaiting_vrrp};
pub(crate) use test_world::of_the_test_world;

/// The project file's name, one in a project's directory.
pub const FILE: &str = "atomos.project.yaml";

/// What each device of a class adds to the class's name to make its host
/// name (Q-273): a dash, and eight digits that `atomos-init` fills from the
/// device's machine ID at every boot.
pub const DEVICE: &str = "-????????";

/// The project file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    /// The project's name.
    pub name: Spanned<String>,
    /// For a human reader.
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// The organisation the project is of, as it names itself: the release
    /// document's first line (Q-504).
    #[serde(default)]
    pub organisation: Option<Spanned<String>>,
    /// The project's title for a human reader: the release document's title
    /// (Q-504).
    #[serde(default)]
    pub title: Option<Spanned<String>>,
    /// The organisation's language, a BCP 47 tag (RFC 5646): the language of
    /// the release document's first page (Q-504).
    #[serde(default)]
    pub language: Option<Spanned<String>>,
    /// Whom to reach in an emergency, each by the duty they hold, never by a
    /// person's name (Q-504, Q-489): optional.
    #[serde(default)]
    pub emergency_contacts: Vec<EmergencyContact>,
    /// Values looked up before the file is read: each `${name}` in this file
    /// and in every machine's file of the project (decision 0282, T4).
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, each of which
    /// is used here or in an image file ([`assemble_every`]).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// The one name the instance answers to, inside and out.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,
    /// The places the machines are, each with its timezone: a choice,
    /// one site at least (Q-518) -- a cloud project's says `UTC`.
    #[serde(default)]
    pub sites: Vec<Site>,
    /// Every network, once.
    #[serde(default)]
    pub networks: Vec<ProjectNetwork>,
    /// Every machine: its name, file, site and how many there are.
    pub machines: Vec<Entry>,
    /// The machine the project's atomos Management Plane runs on, whole: a
    /// single machine of `machines`, by its name -- written in a managed
    /// project, and making one of a project that writes it (Q-511, Q-621;
    /// [`plane`]).
    #[serde(default)]
    pub plane: Option<Spanned<String>>,
    /// What the project knows it is warned of: each a warning raised at a
    /// line of this file, for any of its machines -- what a machine's own
    /// lines raise is acknowledged in its file.
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// Tests of its machines, each saying which with `on` (round 15).
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// `WireGuard` between two sites' machines, each declared once (round
    /// 15, Q-274).
    #[serde(default)]
    pub links: Vec<Link>,
    /// How often the project's machines are backed up, and how long their
    /// hub keeps a backup (Q-454): choices, written where a pool of the
    /// project holds backups (Q-518).
    #[serde(default)]
    pub backup: Option<Spanned<crate::schema::backup::Settings>>,
    /// The project's administrators, each with their key: the one list of
    /// who is one (decision 0057).
    #[serde(default)]
    pub administrators: Vec<crate::schema::administrators::Administrator>,
    /// The project's one recovery key (Q-384): its public half, who vouched
    /// for it, and every use of it.
    #[serde(default)]
    pub recovery: Option<crate::schema::recovery::Recovery>,
    /// Each single machine's SSH host key, as an administrator vouched for
    /// it: what the project's SSH host authority certifies (decision 0268).
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    /// The SSH host keys the project revoked: every machine and every
    /// administrator's client refuses each, certified or not (decision
    /// 0268).
    #[serde(default)]
    pub revoked_host_keys: Vec<Spanned<String>>,
    /// The one password policy of the project's persons (decision 0270):
    /// the standard where it writes none.
    #[serde(default)]
    pub passwords: Option<crate::schema::passwords::Passwords>,
    /// What the project's people may use, each role once (Q-356): the
    /// catalogue Identity's assignments name at run time (roadmap M6.10).
    #[serde(default)]
    pub roles: Vec<crate::schema::roles::Role>,
    /// The velocity brake's limits (decision 0097): for each class of
    /// security-critical acts, how many one administrator may make in an
    /// hour and a day before the next waits for an approval.
    #[serde(default)]
    pub brake: Option<crate::schema::brake::Brake>,
    /// What the project's machines were used for: removed, and refused
    /// where written ([`crate::schema::removed::UseOfFeeds`]).
    #[serde(default, rename = "use")]
    pub usage: crate::schema::removed::Removed<crate::schema::removed::UseOfFeeds>,
    /// The names the threat feeds never block, each with why it is safe:
    /// on every machine of the project, for every client or the clients of
    /// the networks each names -- their one home (decision 0089; decision
    /// 0282's layout, L4).
    #[serde(default)]
    pub allowances: Vec<crate::schema::dns::Allowance>,
    /// Whose clocks the project trusts: the servers every machine of it
    /// that takes time from the internet keeps time from, over NTS -- a
    /// choice written where one does (Q-150, Q-518).
    #[serde(default)]
    pub time: Option<Spanned<crate::schema::time::Time>>,
    /// The threat feeds the project takes, for the resolver and the
    /// firewall alike -- a choice written where a machine of it resolves
    /// upstream or forwards (Q-496, Q-518, decision 0100).
    #[serde(default)]
    pub threats: Option<Spanned<Vec<crate::schema::threats::Threat>>>,
    /// Whether the project's images take what is proprietary -- codecs
    /// under patent pools, non-free firmware, processor microcode -- or
    /// none of it: the project's one consent, a choice written in every
    /// project (the owner, 2026-12-18; Q-521, [`crate::proprietary`]).
    #[serde(default)]
    pub proprietary: Option<Spanned<bool>>,
    /// Whom the project's desktops ask where they are: a choice written
    /// where a machine of it has a desktop session (decision 0201).
    #[serde(default)]
    pub location: Option<Spanned<crate::schema::location::Location>>,
    /// How much of the build machine's disk the project's builds may keep
    /// in atomos's cache; without it, what an image or a record still uses
    /// is kept and nothing else (the owner, 2026-12-15).
    #[serde(default)]
    pub cache: Option<crate::schema::cache::Cache>,
    /// Where the project's telemetry is received: the OTLP/HTTP receiver
    /// every machine of it ships its journal to (roadmap M7.5). Without it,
    /// nothing leaves a machine.
    #[serde(default)]
    pub telemetry: Option<Spanned<crate::schema::telemetry::Telemetry>>,
    /// How long the project keeps each class of the data its machines
    /// hold (decision 0160): choices, each written where the project keeps
    /// a kind of data of its class (Q-518).
    #[serde(default)]
    pub retention: Option<Spanned<crate::schema::retention::Retention>>,
    /// The firewall's threat protection's switch: removed, and refused
    /// where written ([`crate::schema::removed::ProjectFirewall`]).
    #[serde(default)]
    pub firewall: crate::schema::removed::Removed<crate::schema::removed::ProjectFirewall>,
    /// What the project runs in its cluster (roadmap M5.87): each workload,
    /// referring by name to the entries that keep its data.
    #[serde(default)]
    pub workloads: Vec<crate::schema::workloads::Workload>,
    /// The database clusters, each with its databases: entries of their
    /// own, created by their lines and by nothing else.
    #[serde(default)]
    pub database_clusters: Vec<crate::schema::database_clusters::DatabaseCluster>,
    /// The key-value stores.
    #[serde(default)]
    pub key_value_stores: Vec<crate::schema::key_value_stores::KeyValueStore>,
    /// The buckets of object storage.
    #[serde(default)]
    pub buckets: Vec<crate::schema::buckets::Bucket>,
    /// The volumes.
    #[serde(default)]
    pub volumes: Vec<crate::schema::volumes::Volume>,
    /// The file's last line: where a choice it does not write is to be
    /// added, said by its refusal. Never in the file.
    #[serde(skip)]
    pub ends: u64,
    /// Whether this is no project a person wrote but the one a machine's
    /// file is read in alone ([`lone`]): never a managed one, whatever the
    /// machine provides, as no file is there to write its plane in (Q-511).
    /// Never in the file.
    #[serde(skip)]
    pub lone: bool,
}

/// A place machines are at.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Its name.
    pub name: Spanned<String>,
    /// The clock of every machine at it.
    pub timezone: Spanned<String>,
    /// The country it is in, where its timezone is several countries' and a
    /// radio is at it: the regulatory domain the radios obey (Q-067, Q-518).
    #[serde(default)]
    pub country: Option<Spanned<String>>,
    /// Where it is, and the radius its machines are within: the project's
    /// own data, for managing its machines -- the fleet, the risk analysis,
    /// physical security -- and never a source of the position an
    /// application is given (decision 0201, amended 2026-12-22).
    #[serde(default)]
    pub position: Option<Spanned<crate::schema::location::Position>>,
    /// Its parts -- a building, a floor, a room -- each a machine's entry
    /// may name (decision 0201): failure domains, with the project's
    /// own position of each where one is written.
    #[serde(default)]
    pub rooms: Vec<crate::schema::location::Room>,
    /// How many independent power feeds supply its machines that name no
    /// room: a fact of the building atomos cannot know
    /// ([`crate::schema::location::POWER_FEEDS`]).
    #[serde(default)]
    pub power_feeds: Option<Spanned<u8>>,
    /// How many people work from it: its headcount, a fact only the project
    /// knows, required (the owner's decision of 2026-12-20, amending
    /// decision 0084) -- the input of the continuity model's derivations.
    /// Read through [`crate::choices`], which refuses a site without it.
    #[serde(default)]
    pub people: Option<Spanned<u32>>,
    /// When its people work, a weekly time: a fact the continuity model
    /// counts an outage's hours within (decision 0084), assumed `always`
    /// where it is not written -- assuming closing hours would make an
    /// outage look free (rules.md, D5).
    #[serde(default)]
    pub hours: Option<Spanned<crate::schema::weekly_time::WeeklyTime>>,
    /// The machines of the site that run its Kubernetes cluster together
    /// (roadmap M5.1, decision 0148): one cluster per site at most, never
    /// across sites (Q-361).
    #[serde(default)]
    pub cluster: Option<Spanned<cluster::Block>>,
}

/// A network, as the project declares it: what is the network's own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectNetwork {
    /// Its name.
    pub name: Spanned<String>,
    /// Its addresses, `192.168.10.0/24`; absent where somebody else hands
    /// an address on it.
    #[serde(default)]
    pub range: Option<Spanned<String>>,
    /// What the internet is to it, for every machine on it (Q-330).
    #[serde(default)]
    pub internet: Option<Spanned<Internet>>,
    /// Its VLAN id.
    #[serde(default)]
    pub vlan: Option<Spanned<u16>>,
    /// Its names below the domain.
    #[serde(default)]
    pub subdomain: Option<Spanned<String>>,
    /// What it keeps apart: its clients from each other, the standard and
    /// never written (Q-492), or nothing, `none`, a weakening acknowledged.
    #[serde(default)]
    pub isolation: Option<Spanned<Isolation>>,
    /// A limit on what its clients start through its provider, every route
    /// from it taken together, each way alike (roadmap M5.64).
    #[serde(default)]
    pub rate: Option<Spanned<crate::schema::units::Rate>>,
    /// What its clients may send through the routes from it, held apart.
    #[serde(default)]
    pub upload: Option<Spanned<crate::schema::units::Rate>>,
    /// What may come back to them through those routes, held apart.
    #[serde(default)]
    pub download: Option<Spanned<crate::schema::units::Rate>>,
    /// What each of its clients may have forwarded through its provider,
    /// where it is not what every client may (roadmap M5.64).
    #[serde(default)]
    pub connections: Option<Spanned<crate::schema::firewall::Connections>>,
    /// The run of addresses its provider hands out.
    #[serde(default)]
    pub dhcp: Option<Spanned<String>>,
    /// A wireless network machines join.
    #[serde(default)]
    pub wifi: Option<Wifi>,
    /// The devices that reach it through a tunnel, whose end is its
    /// provider; said at the tunnel's first line, the one below
    /// `wireguard:`.
    #[serde(default)]
    pub wireguard: Option<Spanned<Tunnelled>>,
}

impl ProjectNetwork {
    /// The subdomain its own names are under: the one it declares, or, where
    /// its provider hands addresses out and it declares none, its name -- as
    /// [`crate::schema::networks::Network::own_subdomain`] says of a machine's
    /// network (decision 0076).
    #[must_use]
    pub fn own_subdomain(&self) -> Option<&Spanned<String>> {
        self.subdomain
            .as_ref()
            .or_else(|| self.dhcp.as_ref().map(|_| &self.name))
    }

    /// The field [`ProjectNetwork::own_subdomain`] is written in.
    #[must_use]
    pub fn own_subdomain_field(&self) -> &'static str {
        if self.subdomain.is_some() {
            "networks.subdomain"
        } else {
            "networks.name"
        }
    }
}

/// A network devices reach through a tunnel: the port its provider answers
/// on, and who may join (round 15, projects' `WireGuard`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnelled {
    /// The UDP port the provider answers on from the exposed network;
    /// `WireGuard`'s own unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// The devices that may join.
    pub peers: Spanned<Vec<crate::schema::wireguard::Peer>>,
}

/// How many machines an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Instances {
    /// One machine, with an identity in the project.
    One,
    /// A class: any number, told apart by the installer.
    Many,
    /// A router pair (Q-378, decision 0128): two machines, `<name>-a` and
    /// `<name>-b`, built from one file, that provide its networks together.
    Pair,
}

/// A machine of the project.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Its name: the host name of a single machine, a class's name --
    /// identity alone, never read for what it says ([`crate::name`]).
    pub name: Spanned<crate::name::MachineName>,
    /// Its file, `<name>.atomos.yaml` unless written.
    #[serde(default)]
    pub file: Option<Spanned<String>>,
    /// Its site; derived where the project has one.
    #[serde(default)]
    pub site: Option<Spanned<String>>,
    /// The room of its site it is in, where the site has rooms (decision
    /// 0201).
    #[serde(default)]
    pub room: Option<Spanned<String>>,
    /// How many power supplies of its own this machine draws through -- a
    /// fact of the machine atomos cannot know
    /// ([`crate::schema::location::POWER_SUPPLIES`]): its own, another
    /// fact than its place's `power_feeds` (decision 0282, one home per
    /// key), and the two read together, as a server with two supplies on a
    /// room's A and B feeds ([`crate::single_points`]).
    #[serde(default)]
    pub power_supplies: Option<Spanned<u8>>,
    /// One, many or a pair -- no default (round 15, 1.5).
    pub instances: Spanned<Instances>,
    /// The pair it is a member of, where it is one: never written, made as
    /// the project is read from an entry `instances: pair`, which becomes
    /// its two members.
    #[serde(skip)]
    pub pair: Option<Membership>,
}

impl Entry {
    /// The file it is described in, relative to the project's directory.
    #[must_use]
    pub fn file(&self) -> String {
        self.file.as_ref().map_or_else(
            || format!("{}.atomos.yaml", self.name.value),
            |file| file.value.clone(),
        )
    }

    /// The name the project file knows it by: a member of a router pair by
    /// its pair's, as rights are held on it (decision 0128), any other
    /// machine by its own.
    #[must_use]
    pub fn known_as(&self) -> String {
        self.pair.as_ref().map_or_else(
            || self.name.value.to_string(),
            |membership| membership.pair.value.clone(),
        )
    }
}

/// An image file, `<name>.atomos.yaml`, as a person writes it: what one
/// build is and does -- one image, which one machine or many devices
/// install (decision 0282's layout, the owner's word). Its name, its site
/// and how many there are are its entry's in the project file, and the
/// networks it is on, the domain, the clock and the country the project's;
/// none of them is a field here, so a file that writes one is refused at
/// it, with the keys it takes and the home that takes it
/// ([`crate::layout`]).
///
/// What everything after the check reads is the [`Config`] [`assemble_every`]
/// makes of this, its entry and the project's blocks: nothing reads a
/// machine from any other text.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageFile {
    /// Free text for a human reader, on one line: it becomes
    /// `PRETTY_HOSTNAME` in `/etc/machine-info`, the machine's name for a
    /// person (`os-release` names the system, atomos, M24.56).
    #[serde(default)]
    pub description: Option<Spanned<String>>,
    /// Values this file looks up once, before anything is built: each
    /// `${name}` in it, put into the file as read (§14b, decision 0282 T4).
    #[serde(default)]
    pub variables: Vec<Spanned<Variable>>,
    /// The names of the variables this file uses: its own, every one of
    /// which it must, and its project's ([`assemble_every`]).
    #[serde(skip)]
    pub used: BTreeSet<String>,
    /// Console and X keyboard layout, e.g. `de`: a choice.
    #[serde(default)]
    pub keyboard: Option<Spanned<String>>,
    /// Locale, e.g. `de_DE.UTF-8`: a choice.
    #[serde(default)]
    pub locale: Option<Spanned<String>>,
    /// Whether the machine may sleep, `allowed` or `never`: a choice where
    /// it provides nothing.
    #[serde(default)]
    pub sleep: Option<Spanned<crate::schema::Sleep>>,
    /// Debian packages to install. Recommends are never pulled in.
    #[serde(default)]
    pub packages: Vec<Spanned<String>>,
    /// Files copied into the image at build time.
    #[serde(default)]
    pub files: Vec<crate::schema::FileCopy>,
    /// Accounts and their groups.
    #[serde(default)]
    pub users: Vec<crate::schema::User>,
    /// The project's networks the machine is on, and what is its own on each.
    #[serde(default)]
    pub networks: Vec<Attachment>,
    /// Sockets bundled into one, for a network's `socket` to name (Q-119).
    #[serde(default)]
    pub bonds: Vec<crate::schema::bonds::Bond>,
    /// Which hardware the machine has to work with, in coarse categories.
    #[serde(default)]
    pub hardware: Vec<Spanned<crate::schema::hardware::Hardware>>,
    /// Where the machine forwards the names it does not serve.
    #[serde(default)]
    pub dns: Option<Spanned<crate::schema::dns::Dns>>,
    /// What one network may reach of another through the machine.
    #[serde(default)]
    pub firewall: crate::schema::firewall::Firewall,
    /// The operator's own tests (Q-186).
    #[serde(default)]
    pub tests: Vec<crate::schema::operator_tests::Test>,
    /// One page or program, shown on the machine's screen as one user.
    #[serde(default)]
    pub kiosk: Option<Spanned<crate::schema::kiosk::Kiosk>>,
    /// A desktop session, for the people it names (Q-465).
    #[serde(default)]
    pub desktop: Option<Spanned<crate::schema::desktop::Desktop>>,
    /// Remote access by SSH.
    #[serde(default)]
    pub ssh: Option<crate::schema::Ssh>,
    /// The instance's domain kept pointing at the machine (Q-135).
    #[serde(default)]
    pub dyndns: Option<crate::schema::dyndns::Dyndns>,
    /// Refused: PostgreSQL runs only through `CloudNativePG` in k3s (Q-362).
    #[serde(default)]
    pub postgres: crate::schema::removed::Removed<crate::schema::removed::Postgres>,
    /// Programs run as services of the operator's own (M3.22, Q-314).
    #[serde(default)]
    pub services: Vec<crate::schema::services::Service>,
    /// How the vault opens (Q-123): required once anything needs a vault.
    #[serde(default)]
    pub vault: Option<Spanned<crate::schema::vault::Vault>>,
    /// The ZFS pools, and the datasets mounted from them.
    #[serde(default)]
    pub pools: Vec<crate::schema::storage::Pool>,
    /// Filesystems that exist already, mounted by their UUID or their label.
    #[serde(default)]
    pub mounts: Vec<crate::schema::mounts::Mount>,
    /// The journal's block: removed, and refused where written
    /// ([`crate::schema::removed::Journal`]); the project's `retention`
    /// says how long the journal keeps (decision 0160).
    #[serde(default)]
    pub journal: crate::schema::removed::Removed<crate::schema::removed::Journal>,
    /// The share of the memory left once what the machine runs has its
    /// share that its file cache may take: a choice on a machine with a
    /// pool (Q-518).
    #[serde(default)]
    pub file_cache: Option<Spanned<crate::schema::units::Share>>,
    /// How the image reaches the machine it runs on, `installation` or
    /// `vm`: a choice.
    #[serde(default)]
    pub target: Option<Spanned<crate::schema::Target>>,
    /// How versions reach the machine (decision 0098, amended by 0100): the
    /// networks its receiver answers on, a choice where it applies.
    #[serde(default)]
    pub updates: Option<Spanned<crate::schema::update::Updates>>,
    /// The warnings the file's lines raise that it knows of, each with why
    /// the machine is right anyway (Q-225).
    #[serde(default)]
    pub acknowledge: Vec<Acknowledgement>,
    /// A field the file writes with nothing in it: found as it is read
    /// ([`image`]) and said once the assembled machine's own fields are
    /// checked -- a field's own check says more of an empty list it
    /// requires. Never in the file.
    #[serde(skip)]
    pub written_empty: Option<Box<Error>>,
    /// The file's last line: where a choice it does not write is to be
    /// added, said by its refusal. Never in the file.
    #[serde(skip)]
    pub ends: u64,
}

impl ImageFile {
    /// What the file's fields settle once it is read, before anything is
    /// checked: how a `dyndns` block keeps its record, from the one field of
    /// two it writes.
    ///
    /// # Errors
    ///
    /// As [`crate::schema::dyndns::Dyndns::settle`].
    fn settle(&mut self, path: &str) -> Result<(), Error> {
        self.dyndns
            .as_mut()
            .map_or(Ok(()), |dyndns| dyndns.settle(path))
    }
}

/// A machine's attachment to a network of the project: what is the
/// machine's own on it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// The project's network.
    pub network: Spanned<String>,
    /// Whether this machine runs it: `provider`, or `consumer`, the default
    /// -- the lesser role, which opens nothing; read it through
    /// [`Attachment::provides`] and [`Attachment::role`].
    #[serde(default)]
    pub role: Option<Spanned<Role>>,
    /// Its address on it, fixed: derived where nothing is written -- a
    /// provider's the range's first host, a single machine's on a network
    /// the project provides from its name, and DHCP everywhere else.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// A `PPPoE` session, and what it logs in with: the address's source
    /// where it is written, in place of `address`.
    #[serde(default)]
    pub pppoe: Option<Pppoe>,
    /// Its socket, where every machine of the entry has the same.
    #[serde(default)]
    pub socket: Option<Spanned<String>>,
    /// Whether the network arrives tagged on that socket.
    #[serde(default)]
    pub tagged: Option<Spanned<bool>>,
    /// That this network is the machine's way out, where it is on several a
    /// provider routes to a way out (Q-272).
    #[serde(default)]
    pub way_out: Option<Spanned<bool>>,
    /// The router, beside a fixed address on a network the internet is behind
    /// (Q-275).
    #[serde(default)]
    pub gateway: Option<Spanned<String>>,
    /// Its place among the machine's ways out, where it has several
    /// (Q-272, multi-WAN).
    #[serde(default)]
    pub priority: Option<Spanned<u8>>,
}

impl Attachment {
    /// Whether this machine runs the network: `role: provider`, written.
    #[must_use]
    pub fn provides(&self) -> bool {
        self.role
            .as_ref()
            .is_some_and(|role| role.value == Role::Provider)
    }

    /// Its role, written -- or `consumer`, the default, at the line of the
    /// network it is on.
    #[must_use]
    pub fn role(&self) -> Spanned<Role> {
        self.role
            .clone()
            .unwrap_or_else(|| Spanned::new(Role::Consumer, self.network.defined))
    }
}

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

/// A network's `isolation: clients` refused: atomos's standard, written
/// only to depart from it (Q-492, decision 0100), as `dnssec: true` is.
fn isolation_unwritten(path: &str, network: &ProjectNetwork) -> Result<(), Error> {
    let Some(isolation) = network
        .isolation
        .as_ref()
        .filter(|isolation| isolation.value == Isolation::Clients)
    else {
        return Ok(());
    };
    Err(refused(
        path,
        at(isolation),
        "networks.isolation",
        (
            "the standard written: a network keeps its clients apart without it",
            "no `isolation`, or `isolation: none` for clients that reach each other",
        ),
        "isolation: clients".to_owned(),
        "take it out: atomos's standard is written only to depart from it (Q-492, decision \
         0100)",
    ))
}

/// Read a project file and check it on its own terms: its names, its sites,
/// its networks and its machines.
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column.
pub fn read(path: &str, source: &str) -> Result<Project, Error> {
    read_with(path, source, &Scope::default())
}

/// Read a project file as [`read`] does, each `${name}` in it the value
/// `scope` gives its variable (decision 0282, T1-T5).
///
/// # Errors
///
/// As [`read`], and where a `${` names no variable of the file, or one
/// whose value `scope` does not give.
pub fn read_with(path: &str, source: &str, scope: &Scope<'_>) -> Result<Project, Error> {
    let (mut project, used): (Project, _) = crate::substitution::read(path, source, scope)?;
    project.used = used;
    project.ends = last_line(source);
    for link in &mut project.links {
        link.settle(path)?;
    }
    project.check(path)?;
    crate::nothing_written(path, source)?;
    // After the check, which knows a pair by its name: everything after
    // reads its two members.
    let networks: Vec<String> = project
        .networks
        .iter()
        .map(|network| network.name.value.clone())
        .collect();
    project.machines = pair::expanded(path, std::mem::take(&mut project.machines), &networks)?;
    // The workloads and their entries, against the machines as everything
    // after reads them: a pair's two members by their own names. Which
    // machine provides a network is its file's to say, and asked again
    // where the files are read ([`crate::choices::settle`]).
    crate::workload::Platform::of(
        &crate::workload::Context::of(&project, &[]),
        &[crate::workload::Declared::by_the_project(&project, path)],
    )?;
    Ok(project)
}

impl Project {
    /// Its fields on their own terms.
    fn check(&self, path: &str) -> Result<(), Error> {
        units::named(path, "name", &self.name, NAME, "names the project")?;
        if let Some(description) = &self.description {
            crate::schema::validate_description(path, description)?;
        }
        metadata::check(self, path)?;
        if let Some(domain) = &self.domain {
            crate::schema::validate_domain(path, domain)?;
        }
        self.check_sites(path)?;
        self.check_networks(path)?;
        self.check_machines(path)?;
        self.check_host_keys(path)?;
        cluster::check(self, path)?;
        self.names_apart(path)?;
        self.check_links(path)?;
        self.check_plane(path)?;
        if let Some(backup) = &self.backup {
            crate::schema::backup::validate_settings(path, &backup.value)?;
        }
        if let Some(time) = &self.time {
            crate::schema::time::validate(path, time)?;
        }
        if let Some(retention) = &self.retention {
            retention.value.validate(path)?;
        }
        if let Some(threats) = &self.threats {
            crate::schema::threats::validate(path, threats)?;
        }
        if let Some(location) = &self.location {
            crate::schema::location::validate(path, location)?;
        }
        if let Some(telemetry) = &self.telemetry {
            crate::schema::telemetry::validate(path, telemetry)?;
            let domain = self.telemetry_has_a_domain(path, telemetry)?;
            crate::schema::telemetry::validate_receiver(path, telemetry, domain)?;
        }
        self.with_places(|places| {
            crate::schema::administrators::validate(
                path,
                &self.administrators,
                self.recovery.as_ref(),
                places,
            )
        })?;
        if let Some(recovery) = &self.recovery {
            crate::schema::recovery::validate(path, recovery, &self.administrators)?;
        }
        crate::coherence::acknowledge::validate(path, &self.acknowledge)?;
        if let Some(cache) = &self.cache {
            crate::schema::cache::validate(path, cache)?;
        }
        if let Some(brake) = &self.brake {
            crate::schema::brake::validate(path, brake)?;
        }
        if let Some(passwords) = &self.passwords {
            crate::schema::passwords::validate(path, passwords)?;
        }
        crate::schema::roles::validate(path, &self.roles)?;
        let networks: Vec<&str> = self
            .networks
            .iter()
            .map(|network| network.name.value.as_str())
            .collect();
        let known: Vec<String> = self.machines.iter().map(Entry::known_as).collect();
        let machines: Vec<&str> = known.iter().map(String::as_str).collect();
        crate::schema::dns::validate_allowances(path, &self.allowances, &networks, &machines)?;
        self.check_tests(path)
    }

    /// `telemetry` in a project with a domain, which it answers: each
    /// machine proves who it is to the receiver with the internal CA's
    /// certificate for its name under the domain, and the CA vouches for
    /// names under the domain and no others (Q-134).
    fn telemetry_has_a_domain(
        &self,
        path: &str,
        telemetry: &Spanned<crate::schema::telemetry::Telemetry>,
    ) -> Result<&str, Error> {
        if let Some(domain) = &self.domain {
            return Ok(&domain.value);
        }
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(telemetry),
            field: "telemetry".to_owned(),
            problem: "a receiver of telemetry in a project with no domain".to_owned(),
            expected: "a `domain:` beside it".to_owned(),
            found: "no domain".to_owned(),
            remedy: "write the project's domain: each machine proves who it is to the receiver \
                     with the internal CA's certificate for its name under the domain, which is \
                     all the CA vouches for"
                .to_owned(),
        }
        .at())
    }

    /// A machine and a network of one name: a name is one thing's, and a
    /// reference to either is never in doubt (Q-331).
    fn names_apart(&self, path: &str) -> Result<(), Error> {
        let Some((machine, network)) = self.machines.iter().find_map(|entry| {
            Some((
                entry,
                self.networks
                    .iter()
                    .find(|network| network.name.value == entry.name.value)?,
            ))
        }) else {
            return Ok(());
        };
        Err(crate::error::Contradiction {
            path: path.to_owned(),
            problem: format!("{:?} names a machine and a network", machine.name.value),
            primary: crate::error::Anchor {
                file: None,
                location: at(&machine.name),
                field: "machines.name".to_owned(),
                note: format!("the machine {:?}", machine.name.value),
            },
            related: vec![crate::error::Anchor {
                file: None,
                location: at(&network.name),
                field: "networks.name".to_owned(),
                note: format!("the network {:?}", network.name.value),
            }],
            remedy: "rename one of them: a name is one thing's, wherever it is referred to"
                .to_owned(),
        }
        .at())
    }

    /// A test that names a router pair as the machine that asks it or is
    /// asked it, refused: which member that is, is not built yet.
    fn no_pair_named(
        &self,
        path: &str,
        test: &crate::schema::operator_tests::Test,
    ) -> Result<(), Error> {
        let named_pair = [test.by.as_ref(), test.on.as_ref()]
            .into_iter()
            .flatten()
            .find(|named| {
                self.machines.iter().any(|entry| {
                    entry.name.value == named.value && entry.instances.value == Instances::Pair
                })
            });
        let Some(named) = named_pair else {
            return Ok(());
        };
        Err(refused(
            path,
            at(named),
            if test.by.as_ref() == Some(named) {
                "tests.by"
            } else {
                "tests.on"
            },
            ("a router pair named by a test", "a single machine"),
            format!("{:?}, `instances: pair`", named.value),
            "a pair is two machines, and which of them a test asks or is asked of is not built \
             yet (roadmap M5.5): its own claims test it on both members",
        ))
    }

    /// Its tests: each of one of its machines, named by `on`, and asked from
    /// a network -- or on the machine, as its own tests are. What a test is
    /// on its own terms, and against the machine it is of, the machine's
    /// check says, of the lines here. A test asked by a machine, `machine`
    /// naming it, is that machine's to ask, of a single machine `on` names
    /// where its kind does not say.
    fn check_tests(&self, path: &str) -> Result<(), Error> {
        let machines = || {
            self.machines
                .iter()
                .map(|entry| entry.name.value.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        for test in &self.tests {
            // A machine and a network never share a name (`names_apart`), so
            // a machine named where a network belongs is no guess.
            if let Some(from) = test.from.as_ref().filter(|from| {
                self.machines
                    .iter()
                    .any(|entry| entry.name.value == from.value)
            }) {
                return Err(refused(
                    path,
                    at(from),
                    "tests.from",
                    (
                        "a machine where the network a test is asked from belongs",
                        "a network of the project",
                    ),
                    format!("{:?}, a machine", from.value),
                    &format!(
                        "a test a machine asks names it with `by: {}`; `from` names the \
                         network the prober stands on",
                        from.value
                    ),
                ));
            }
            if let Some(asking) = &test.by
                && self.asked_from_a_machine(test).is_none()
            {
                return Err(refused(
                    path,
                    at(asking),
                    "tests.by",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}; its machines are {}", asking.value, machines()),
                    "name the machine of the project's `machines` that asks the test",
                ));
            }
            // What the machine that asks it may ask, its `target` says, which
            // its own file holds: held to it as every machine is assembled
            // ([`asked_as_their_machines_ask`]).
            let asked_from_a_machine = self.asked_from_a_machine(test).is_some();
            self.no_pair_named(path, test)?;
            let Some(on) = &test.on else {
                if asked_from_a_machine {
                    continue;
                }
                return Err(refused(
                    path,
                    at(&test.name),
                    "tests.on",
                    (
                        "a project's test of no machine",
                        "`on`, the machine it is a test of",
                    ),
                    format!("{:?}", test.name.value),
                    &format!(
                        "a test is asked of a machine; the project's are {}",
                        machines()
                    ),
                ));
            };
            let Some(entry) = self
                .machines
                .iter()
                .find(|entry| entry.name.value == on.value)
            else {
                return Err(refused(
                    path,
                    at(on),
                    "tests.on",
                    ("a machine the project does not have", "one of its machines"),
                    format!("{:?}; its machines are {}", on.value, machines()),
                    "name a machine of the project's `machines`",
                ));
            };
            if asked_from_a_machine && entry.instances.value == Instances::Many {
                return Err(refused(
                    path,
                    at(on),
                    "tests.on",
                    (
                        "a class's port asked by its name",
                        "a single machine, whose name its network's provider answers",
                    ),
                    format!("{:?}, a class", on.value),
                    "a class's devices are any number of machines and no one name: ask a \
                     single machine's port",
                ));
            }
        }
        Ok(())
    }

    /// The machine that asks a test, where its `machine` names one.
    fn asked_from_a_machine(&self, test: &crate::schema::operator_tests::Test) -> Option<&Entry> {
        let asking = test.by.as_ref()?;
        self.machines
            .iter()
            .find(|entry| entry.name.value == asking.value)
    }

    fn check_sites(&self, path: &str) -> Result<(), Error> {
        let names: Vec<Spanned<String>> = self.sites.iter().map(|site| site.name.clone()).collect();
        crate::schema::once(path, &names, "sites.name", "site")?;
        for site in &self.sites {
            units::named(
                path,
                "sites.name",
                &site.name,
                NAME,
                "names a place machines are at",
            )?;
            // The machine's checks, said of the field as this file writes it.
            let site_s = |mut invalid: Box<crate::error::Invalid>| {
                invalid.field = format!("sites.{}", invalid.field);
                Error::Invalid(invalid)
            };
            crate::schema::system::validate_timezone(path, &site.timezone).map_err(site_s)?;
            if let Some(country) = &site.country {
                crate::schema::system::validate_country(path, country).map_err(site_s)?;
            }
            if let Some(position) = &site.position {
                crate::schema::location::validate_position(path, "sites.position", position)?;
            }
            if let Some(feeds) = &site.power_feeds {
                crate::schema::location::validate_power_feeds(path, "sites.power_feeds", feeds)?;
            }
            crate::schema::location::validate_rooms(path, &site.rooms)?;
        }
        Ok(())
    }

    /// A network's subdomain is below the project's domain, which this file
    /// says or does not: whether a machine provides the network yet or not.
    fn below_the_domain(&self, path: &str, subdomain: &Spanned<String>) -> Result<(), Error> {
        if self.domain.is_some() {
            return Ok(());
        }
        Err(refused(
            path,
            at(subdomain),
            "networks.subdomain",
            (
                "a subdomain and no domain to place it under",
                "a domain on the project",
            ),
            format!("{:?} below nothing", subdomain.value),
            "a subdomain is placed under the project's `domain`, so there has to be one",
        ))
    }

    /// Its networks, each on its own terms and against each other: names,
    /// ranges and subdomains each one network's. A VLAN id is one network's
    /// among those a site's machines are on, which their files say: checked
    /// once they are read ([`assemble_every`]).
    fn check_networks(&self, path: &str) -> Result<(), Error> {
        let names: Vec<Spanned<String>> = self
            .networks
            .iter()
            .map(|network| network.name.clone())
            .collect();
        crate::schema::once(path, &names, "networks.name", "network")?;
        for network in &self.networks {
            units::named(
                path,
                "networks.name",
                &network.name,
                NETWORK_NAME,
                "becomes an interface's name",
            )?;
            if let Some(vlan) = &network.vlan {
                crate::schema::networks::validate_vlan(path, vlan)?;
            }
            if let Some(subdomain) = &network.subdomain {
                crate::schema::networks::validate_label(path, subdomain, "networks.subdomain")?;
                self.below_the_domain(path, subdomain)?;
            }
            if let Some(wifi) = &network.wifi {
                crate::schema::networks::validate_ssid(path, &wifi.ssid)?;
            }
            if let Some(dhcp) = &network.dhcp {
                crate::schema::networks::validate_range(path, dhcp)?;
            }
            isolation_unwritten(path, network)?;
            if let Some(range) = &network.range
                && !crate::schema::networks::a_range(&range.value)
            {
                return Err(refused(
                    path,
                    at(range),
                    "networks.range",
                    (
                        "not a network's range",
                        "its first address and prefix length, no host bit set, a /30 at the \
                         most: 192.168.10.0/24",
                    ),
                    format!("{:?}", range.value),
                    "a machine's own address on it is the machine's to say, beside the network \
                     it is on",
                ));
            }
            if let (Some(dhcp), Some(range)) = (&network.dhcp, &network.range)
                && let (Some((octets, prefix)), Some((first, last))) = (
                    crate::schema::networks::parse_cidr(&range.value),
                    crate::schema::networks::parse_range(&dhcp.value),
                )
            {
                let mask = crate::schema::networks::mask(prefix);
                let base = u32::from_be_bytes(octets);
                let inside = |address: u32| address & mask == base;
                if !inside(first) || !inside(last) || first == base || last == base | !mask {
                    return Err(refused(
                        path,
                        at(dhcp),
                        "networks.dhcp",
                        (
                            "addresses handed out that are not the network's",
                            "a run of host addresses inside the network's range",
                        ),
                        format!("{:?} in {}", dhcp.value, range.value),
                        "every address handed out is one a host on the network can hold",
                    ));
                }
            }
            if let (Some(dhcp), None) = (&network.dhcp, &network.range) {
                return Err(refused(
                    path,
                    at(dhcp),
                    "networks.dhcp",
                    (
                        "addresses handed out of a range nobody declared",
                        "dhcp beside the network's range",
                    ),
                    format!("{:?}", dhcp.value),
                    "write the network's range, which the run of addresses is in",
                ));
            }
        }
        network_plan::ranges_apart(self, path)?;
        network_plan::subdomains_apart(self, path)
    }

    fn check_machines(&self, path: &str) -> Result<(), Error> {
        if self.machines.is_empty() {
            return Err(refused(
                path,
                at(&self.name),
                "machines",
                ("a project with no machine", "a machine at least"),
                "no machine".to_owned(),
                "a project is the machines it builds; `atomos init` writes one",
            ));
        }
        let names: Vec<Spanned<crate::name::MachineName>> = self
            .machines
            .iter()
            .map(|machine| machine.name.clone())
            .collect();
        crate::schema::once(path, &names, "machines.name", "machine")?;
        for machine in &self.machines {
            // A class's devices each add their own digits to its name: it
            // leaves room for them.
            let (longest, becomes) = match machine.instances.value {
                Instances::One => (
                    NAME,
                    "is the machine's host name, and its files' and its image's",
                ),
                Instances::Many => (
                    NAME - DEVICE.len(),
                    "is each device's host name, a dash and eight digits of its own after it",
                ),
                Instances::Pair => (
                    pair::LONGEST,
                    "is the pair's name, and each member's with `-a` or `-b` after it",
                ),
            };
            // The name's syntax is its host name's (Q-273), checked as one.
            let host_name = Spanned::new(
                machine.name.value.host_name().to_owned(),
                machine.name.defined,
            );
            units::named(path, "machines.name", &host_name, longest, becomes)?;
            if let Some(file) = &machine.file {
                let fine = file.value.ends_with(".atomos.yaml")
                    && !file.value.starts_with('/')
                    && !file.value.split('/').any(|part| part == "..");
                if !fine {
                    return Err(refused(
                        path,
                        at(file),
                        "machines.file",
                        (
                            "not a machine's file in the project",
                            "a path in the project's directory, ending in .atomos.yaml",
                        ),
                        format!("{:?}", file.value),
                        "a machine's file is the project's: beside the project file, or below it",
                    ));
                }
            }
            let site = self.site_of(path, machine)?;
            check_room(path, site, machine)?;
            if let Some(supplies) = &machine.power_supplies {
                crate::schema::location::validate_power_supplies(path, supplies)?;
            }
        }
        Ok(())
    }

    /// The site a machine is at: its entry's, or the project's one -- none
    /// in a project that declares none, whose machines keep UTC.
    ///
    /// # Errors
    ///
    /// A site no site of the project's is, or none where there are several.
    pub fn site_of(&self, path: &str, machine: &Entry) -> Result<Option<&Site>, Error> {
        let known = || {
            self.sites
                .iter()
                .map(|site| site.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match (&machine.site, &self.sites[..]) {
            (Some(named), sites) => sites
                .iter()
                .find(|site| site.name.value == named.value)
                .map(Some)
                .ok_or_else(|| {
                    refused(
                        path,
                        at(named),
                        "machines.site",
                        (
                            "a site the project does not have",
                            "one of the project's sites",
                        ),
                        format!("{:?}; the sites are {}", named.value, known()),
                        "declare the site under `sites`, or name one that is there",
                    )
                }),
            (None, []) => Ok(None),
            (None, [one]) => Ok(Some(one)),
            (None, _) => Err(refused(
                path,
                at(&machine.name),
                "machines.site",
                (
                    "a machine at no site, in a project of several",
                    "the site it is at",
                ),
                format!("no site; the sites are {}", known()),
                "where a project has one site every machine is at it; with several, each says \
                 which",
            )),
        }
    }

    /// What `act` makes of the project's machines and sites, by name: what
    /// an administrator's right is held on (decision 0096).
    pub fn with_places<T>(
        &self,
        act: impl FnOnce(crate::schema::administrators::Places<'_>) -> T,
    ) -> T {
        // A pair once, by its name: what the project file names it by.
        let mut known: Vec<String> = Vec::with_capacity(self.machines.len());
        for name in self.machines.iter().map(Entry::known_as) {
            if !known.contains(&name) {
                known.push(name);
            }
        }
        let machines: Vec<&str> = known.iter().map(String::as_str).collect();
        let sites: Vec<&str> = self
            .sites
            .iter()
            .map(|site| site.name.value.as_str())
            .collect();
        act(crate::schema::administrators::Places {
            machines: &machines,
            sites: &sites,
        })
    }

    /// What the admission of `entry`, of this project read from `path`,
    /// appoints them to (decision 0096).
    ///
    /// # Errors
    ///
    /// As [`crate::schema::administrators::appointment`].
    pub fn appointment(
        &self,
        path: &str,
        entry: &crate::schema::administrators::Administrator,
    ) -> Result<atomos_vault::administrator::Appointment, Error> {
        self.with_places(|places| crate::schema::administrators::appointment(path, entry, places))
    }

    /// Whether the administrator `name` is a competent co-signer of an act
    /// that uses `used` on the machine `machine` (decision 0096): admitted,
    /// and holding that right on it, or `full`. The one question of rights
    /// the velocity brake asks of a second pair of eyes (decision 0097);
    /// whether they are the actor, or one the actor added lately, is the
    /// brake's own. An act on the project itself -- publishing, admitting,
    /// removing -- uses `full`, which every machine answers alike; one on
    /// several machines asks of each.
    ///
    /// Read from a project its own check passed, read from `path`: a name
    /// the list lacks or has not admitted, and a machine the project lacks,
    /// co-sign nothing.
    #[must_use]
    pub fn cosigns(
        &self,
        path: &str,
        name: &str,
        used: atomos_vault::administrator::rights::Right,
        machine: &str,
    ) -> bool {
        let Some(entry) = self
            .administrators
            .iter()
            .find(|entry| entry.name.value == name && entry.admitted.is_some())
        else {
            return false;
        };
        let Some(at) = self
            .machines
            .iter()
            .find(|entry| entry.name.value == machine)
        else {
            return false;
        };
        let (Ok(appointment), Ok(site)) = (self.appointment(path, entry), self.site_of(path, at))
        else {
            return false;
        };
        let known_as = at.known_as();
        appointment.rights.cosigns(
            used,
            atomos_vault::administrator::rights::Place {
                machine: &known_as,
                site: site.map(|site| site.name.value.as_str()),
            },
        )
    }

    /// The project's network of that name.
    #[must_use]
    pub fn network(&self, name: &str) -> Option<&ProjectNetwork> {
        self.networks
            .iter()
            .find(|network| network.name.value == name)
    }
}

/// Read an image file ([`ImageFile`]): what the machine is and does,
/// with each network it is on an [`Attachment`].
///
/// # Errors
///
/// [`Error`] naming the file, the line and the column -- for a field the
/// file does not take, among them what is its entry's or the project's to
/// say, with the keys it takes.
pub fn image(path: &str, source: &str) -> Result<ImageFile, Error> {
    image_with(path, source, &Scope::default())
}

/// Read an image file as [`image`] does, each `${name}` in it the value
/// `scope` gives its variable -- the file's own, or its project's (decision
/// 0282, T1-T5).
///
/// # Errors
///
/// As [`image`], and where a `${` names no variable known in the file, or
/// one whose value `scope` does not give, and where the file declares a
/// variable of a name its project's has.
pub fn image_with(path: &str, source: &str, scope: &Scope<'_>) -> Result<ImageFile, Error> {
    let (mut machine, used): (ImageFile, _) = crate::substitution::read(path, source, scope)?;
    machine.used = used;
    machine.settle(path)?;
    crate::schema::storage::lay_out_holds(source, &mut machine.pools);
    machine.written_empty = crate::nothing_written(path, source).err().map(Box::new);
    machine.ends = last_line(source);
    Ok(machine)
}

/// The last line of `source` that holds anything: where a line added at
/// the end of the file goes after.
fn last_line(source: &str) -> u64 {
    let lines = source
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .last()
        .map_or(0, |(index, _)| index + 1);
    u64::try_from(lines).unwrap_or(u64::MAX)
}

/// A machine's file `source`, read and assembled as the one machine of a
/// project that declares nothing else: no site, no network, no domain --
/// what atomos writes for itself, the prober's file, and a machine a test
/// needs nothing of a project for. Called `name`, a single machine of an
/// image project whatever it provides ([`lone`]).
///
/// # Errors
///
/// As [`image`] and [`assemble_every`].
pub fn alone(path: &str, name: &str, source: &str) -> Result<Config, Error> {
    alone_with(path, name, source, &Scope::default())
}

/// Read an image file as [`alone`] does, each `${name}` in it the value
/// `scope` gives its own variable (decision 0282, T1-T5): a lone file has
/// no project whose variables it knows.
///
/// # Errors
///
/// As [`alone`], and as [`image_with`].
pub fn alone_with(
    path: &str,
    name: &str,
    source: &str,
    scope: &Scope<'_>,
) -> Result<Config, Error> {
    let project = lone(name)?;
    let entry = &project.machines[0];
    let mut assembled = assemble_every(
        &project,
        FILE,
        vec![(entry, path.to_owned(), image_with(path, source, scope)?)],
    )?;
    let (_, _, config) = assembled.remove(0);
    Ok(config)
}

/// The project [`alone`] reads the machine `name`'s file in, [`alone_s`]:
/// an image project, never a managed one, whatever its machine provides --
/// a managed project chooses its plane in writing, and here no file is
/// there to write it in (Q-511).
///
/// # Errors
///
/// As [`read`].
pub fn lone(name: &str) -> Result<Project, Error> {
    let mut project = read(FILE, &alone_s(name))?;
    project.lone = true;
    Ok(project)
}

/// The project file [`alone`] reads its machine in: the machine, called
/// `name`, a single one, at one site of the project's own, on UTC, of one
/// person -- whoever runs it -- taking what is proprietary and keeping its
/// security evidence as atomos recommends: atomos's own choices for a
/// machine of no project of a person's.
#[must_use]
pub fn alone_s(name: &str) -> String {
    let evidence = crate::schema::retention::Class::SecurityEvidence.recommended();
    format!(
        "name: {name}\nsites:\n  - name: {name}\n    timezone: UTC\n    people: 1\nmachines:\n  \
         - name: {name}\n    instances: one\nproprietary: true\nretention:\n  security_evidence: \
         {evidence}d\n"
    )
}

/// Every network a machine is on, as it is on it -- `named`, the addresses
/// derived from its name, put at their attachments -- and where each
/// address no machine wrote is said: the project's, its network's range's
/// or the machine's name's.
fn networks(
    declared: &[&ProjectNetwork],
    path: &str,
    attachments: Vec<Attachment>,
    many: bool,
    mut named: Vec<network_plan::FromAName>,
) -> Result<(Vec<Network>, Vec<FromTheProject>), Error> {
    let mut networks = Vec::with_capacity(attachments.len());
    let mut derived = Vec::new();
    for ((index, attachment), declared) in attachments.into_iter().enumerate().zip(declared) {
        let from_its_name = named
            .iter()
            .position(|named| named.attachment == index)
            .map(|at| named.swap_remove(at));
        let network = network(declared, path, attachment, many, from_its_name)?;
        // An address the project's file says: derived from the network's
        // range or the machine's name. One the network hands out, or a
        // session's, is said at the machine's own line.
        let of_the_project =
            network.from_the_name.is_some() || network.address_derived && network.written_address();
        if of_the_project {
            derived.push(FromTheProject {
                at: at(&network.address),
                field: "networks.address",
                written: if network.from_the_name.is_some() {
                    "machines.name"
                } else {
                    "networks.range"
                },
            });
        }
        networks.push(network);
    }
    Ok((networks, derived))
}

/// The tunnels a machine is the end of: each `WireGuard` network of the
/// project's it provides -- a tunnel's end is its network's provider.
fn tunnel_ends(
    project: &Project,
    networks: &[crate::schema::networks::Network],
) -> Vec<crate::schema::wireguard::WireGuard> {
    networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter_map(|network| {
            let declared = project
                .networks
                .iter()
                .find(|declared| declared.name.value == network.name.value)?;
            let tunnelled = &declared.wireguard.as_ref()?.value;
            Some(crate::schema::wireguard::WireGuard {
                network: declared.name.clone(),
                port: tunnelled.port.clone(),
                peers: tunnelled.peers.clone(),
            })
        })
        .collect()
}

/// Check the room a machine's entry names, where it names one: one of the
/// rooms of the site it is at. The room is a failure domain, the project's
/// data for the placement and the risk analysis (M12.68), and never a
/// source of where an application is told the machine is (decision 0201,
/// amended 2026-12-22).
///
/// # Errors
///
/// [`Error::Invalid`] at a room its site does not have, or at a room named
/// by a machine at no site.
fn check_room(path: &str, site: Option<&Site>, machine: &Entry) -> Result<(), Error> {
    let Some(named) = &machine.room else {
        return Ok(());
    };
    let rooms = site.map_or(&[][..], |site| &site.rooms[..]);
    if rooms.iter().any(|room| room.name.value == named.value) {
        return Ok(());
    }
    let known: Vec<&str> = rooms.iter().map(|room| room.name.value.as_str()).collect();
    Err(refused(
        path,
        at(named),
        "machines.room",
        (
            "a room its site does not have",
            "one of the rooms of the site it is at",
        ),
        if known.is_empty() {
            format!("{:?}; its site has no rooms", named.value)
        } else {
            format!("{:?}; the rooms are {}", named.value, known.join(", "))
        },
        "declare the room under its site's `rooms`, or name one that is there",
    ))
}

/// One machine assembled, with the addresses derived from its name on the
/// project's networks it is on ([`network_plan::addresses_from_names`]).
fn assemble_one(
    project: &Project,
    project_path: &str,
    (entry, machine, chosen): (&Entry, ImageFile, crate::choices::Chosen),
    (path, declared): (&str, &[&ProjectNetwork]),
    (named, management): (Vec<network_plan::FromAName>, plane::Management),
    alone: &[String],
) -> Result<Config, Error> {
    let many = entry.instances.value == Instances::Many;
    pair::held(project, path, entry, &machine)?;
    let shared = pair::virtual_addresses(path, entry, &machine.networks, declared)?;
    let (networks, derived) = networks(declared, path, machine.networks, many, named)?;
    let pair = pair::shared(entry, shared, &networks);
    let wireguard = tunnel_ends(project, &networks);
    let mut ssh_hosts = project.ssh_hosts(entry, &host_keys::subdomains(&networks));
    // A machine of the test world alone is no host of the field's
    // (decision 0277 §5).
    ssh_hosts
        .machines
        .retain(|machine| !alone.contains(machine));
    let target = chosen.target.value;
    let config = Config {
        name: entry.name.clone(),
        domain: project.domain.clone(),
        description: machine.description,
        hostname: None,
        timezone: chosen.timezone,
        keyboard: chosen.keyboard,
        locale: chosen.locale,
        country: chosen.country,
        sleep: chosen.sleep,
        packages: machine.packages,
        files: machine.files,
        users: machine.users,
        networks,
        bonds: machine.bonds,
        hardware: machine.hardware,
        dns: machine.dns,
        firewall: machine.firewall,
        tests: with_the_project_s(machine.tests, project, entry, target),
        kiosk: machine.kiosk,
        desktop: machine.desktop,
        ssh: machine.ssh,
        wireguard,
        dyndns: machine.dyndns,
        // Derived once every machine is assembled (`backups::derived`).
        backup: None,
        services: machine.services,
        vault: machine.vault,
        pools: machine.pools,
        mounts: machine.mounts,
        retention: chosen.retention,
        file_cache: chosen.file_cache,
        time: project.time.clone(),
        target: chosen.target,
        acknowledge: machine.acknowledge,
        project_acknowledge: project.acknowledge.clone(),
        machine: None,
        from_the_project: Vec::new(),
        written_empty: None,
        trust: None,
        asks: if target == crate::schema::Target::TestWorld {
            Vec::new()
        } else {
            asked_by(project, entry).cloned().collect()
        },
        links: links::of(project, entry),
        published: published(project, project_path),
        updates: machine.updates,
        threats: project.threats.clone(),
        location: project.location.clone(),
        proprietary: chosen.proprietary,
        telemetry: project.telemetry.clone(),
        allowances: project.allowances.clone(),
        administrators: crate::schema::administrators::appointed(&project.administrators),
        brake: project.brake.clone(),
        passwords: project.passwords.clone(),
        roles: project.roles.clone(),
        emergency_contacts: project.emergency_contacts.clone(),
        administration: administration(project, project_path),
        scale: scale(project, alone),
        // Derived once every machine is assembled (`single_points::derived`).
        single_points: Vec::new(),
        pair,
        ssh_hosts,
        management,
        // Its cluster and the members' names; their network and addresses
        // once every machine is assembled (`cluster::clustered`).
        cluster: cluster::provisional(project, entry),
    };
    if many {
        nothing_of_one_in_a_class(path, &config)?;
    }
    let mut config = config;
    let mut owned = from_the_project(&config);
    owned.extend(derived);
    owned.extend(written_there(project, entry, &config));
    config
        .validate(path)
        .and_then(|()| tests_named_once(path, &config))
        .map_err(|error| attributed(error, (project_path, path), &owned))?;
    // After the fields' own checks, which say more of an empty list they
    // require: what is left is a field nobody needed to write.
    if let Some(empty) = machine.written_empty {
        return Err(*empty);
    }
    if many {
        owned.push(named_as_a_class(&mut config, entry));
    }
    config.from_the_project = owned;
    Ok(config)
}

/// What a machine of `project`, read from `project_path`, is told of its
/// updates (decision 0098): the project and its owners, the administrators
/// who hold `full` and alone sign a version and push it (decision 0096) --
/// nothing where it has none, as nobody could sign one.
fn published(project: &Project, project_path: &str) -> Option<crate::schema::update::Published> {
    let administrators =
        crate::schema::administrators::owners(project_path, &project.administrators);
    let first = project.administrators.iter().find(|entry| {
        entry.admitted.is_some() && crate::schema::administrators::holds_full(entry)
    })?;
    (!administrators.is_empty()).then(|| crate::schema::update::Published {
        project: project.name.value.clone(),
        at: at(&first.name),
        administrators,
        recovery: project.recovery.as_ref().and_then(|recovery| {
            let read = crate::schema::recovery::read(project_path, recovery).ok()?;
            Some(crate::schema::update::RecoveryKey {
                key: read.key,
                at: at(&recovery.key),
            })
        }),
        // Checked as the project was read (`Project::check`): what does not
        // read was refused there.
        brake: crate::schema::brake::limits(project_path, project.brake.as_ref())
            .unwrap_or_default(),
        // A member of the cluster that runs the workloads is told them as
        // the cluster is (`cluster::clustered`).
        entries: atomos_brake::kept::Kept::default(),
    })
}

/// Who administers a project, as the finding of a sole owner weighs it
/// (decision 0097 as amended 2026-12-23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Administration {
    /// The project's owners, by name: the administrators it admits who hold
    /// `full` -- every approver a machine verifies, and so the four eyes a
    /// machine's brake can have (decision 0096).
    pub administrators: Vec<String>,
    /// Where its first administrator is written.
    pub at: Location,
}

/// The scale of `project` (Q-617): its sites' people together -- a site's
/// headcount is required, and one not written is refused before any machine
/// is assembled ([`crate::choices`]) -- and its machines, each one, a pair's
/// two members two and a class's devices none of their own: they are its
/// people's, counted as people. A machine of the test world alone, of
/// `alone`, is none of the field's (decision 0277 §5).
pub(crate) fn scale(project: &Project, alone: &[String]) -> crate::risk::Scale {
    crate::risk::Scale {
        people: project
            .sites
            .iter()
            .filter_map(|site| site.people.as_ref())
            .map(|people| u64::from(people.value))
            .sum(),
        machines: project
            .machines
            .iter()
            .filter(|entry| !alone.iter().any(|name| *name == entry.name.value))
            .map(|entry| match entry.instances.value {
                Instances::One => 1,
                Instances::Pair => 2,
                Instances::Many => 0,
            })
            .sum(),
    }
}

/// [`Administration`] of `project`, read from `project_path`: none where it
/// lists no administrator.
fn administration(project: &Project, project_path: &str) -> Option<Administration> {
    let first = project.administrators.first()?;
    Some(Administration {
        administrators: crate::schema::administrators::owners(
            project_path,
            &project.administrators,
        )
        .into_iter()
        .map(|administrator| administrator.name)
        .collect(),
        at: at(&first.name),
    })
}

/// What of a machine's the project file says beyond its fields: a link's
/// key, said of the link's line there, and a test of the project's, said of
/// its lines there, whatever of it is refused or claimed.
fn written_there(project: &Project, entry: &Entry, config: &Config) -> Vec<FromTheProject> {
    config
        .links
        .iter()
        .map(|link| FromTheProject {
            at: link.entered,
            field: "links",
            written: "links",
        })
        .chain(
            of_the_project(project, entry)
                .chain(asked_by(project, entry))
                .flat_map(crate::schema::operator_tests::Test::spans)
                .map(|at| FromTheProject {
                    at,
                    field: "tests",
                    written: "tests",
                }),
        )
        .collect()
}

/// Each test of a machine named once, whoever wrote it -- the machine's file
/// or the project's, of it or asked by it: its name is the machine's claim's.
fn tests_named_once(path: &str, config: &Config) -> Result<(), Error> {
    let names: Vec<Spanned<String>> = config
        .tests
        .iter()
        .chain(&config.asks)
        .map(|test| test.name.clone())
        .collect();
    crate::schema::once(path, &names, "tests.name", "test name")
}

/// A class's host name, which is each device's own (Q-273): its name, and
/// digits its machine ID gives it at boot -- written down from its entry,
/// once what a file may say is checked: nobody writes one. Answers where it
/// is the project's.
fn named_as_a_class(config: &mut Config, entry: &Entry) -> FromTheProject {
    config.hostname = Some(Spanned::new(
        format!("{}{DEVICE}", entry.name.value),
        entry.instances.defined,
    ));
    FromTheProject {
        at: at(&entry.instances),
        field: "hostname",
        written: "machines.instances",
    }
}

/// A machine's tests, `own`, and the project's of it, each as its own -- its
/// `on` said, and that it is written in the project file, whose directory
/// its files' sources are relative to. A machine of the test world alone
/// (`target`) asks the project's tests it is named to ask (`by`) as its
/// own, of every kind its own file could ask, a person's suite among them
/// (decision 0277 §5): nothing it asks ships, so it is no client held to
/// what a client of the field asks; the machine `on` names, the one its
/// suite is of, is the person's to say.
fn with_the_project_s(
    own: Vec<crate::schema::operator_tests::Test>,
    project: &Project,
    entry: &Entry,
    target: crate::schema::Target,
) -> Vec<crate::schema::operator_tests::Test> {
    let asked = (target == crate::schema::Target::TestWorld)
        .then(|| asked_by(project, entry))
        .into_iter()
        .flatten();
    own.into_iter()
        .chain(of_the_project(project, entry).chain(asked).map(|test| {
            crate::schema::operator_tests::Test {
                on: None,
                by: None,
                in_the_project: true,
                ..test.clone()
            }
        }))
        .collect()
}

/// Each of the project's tests a machine asks (`by`) held to what that
/// machine may ask, by the `target` its own file, read in `read`, writes:
/// a machine of the field what a client asks of another
/// ([`crate::schema::operator_tests::validate_asked`]), a machine of the
/// test world alone every kind its own file could ask, held as its own are
/// once it is assembled.
fn asked_as_their_machines_ask(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    for test in &project.tests {
        let Some(asking) = &test.by else {
            continue;
        };
        let of_the_test_world = read.iter().any(|(entry, _, machine)| {
            entry.name.value == asking.value
                && machine
                    .target
                    .as_ref()
                    .is_some_and(|target| target.value == crate::schema::Target::TestWorld)
        });
        if !of_the_test_world {
            crate::schema::operator_tests::validate_asked(project_path, test)?;
        }
    }
    Ok(())
}

/// The project's tests of the machine `entry` is, asked on it or by the
/// prober: not those another machine asks of it, which are that machine's.
fn of_the_project<'a>(
    project: &'a Project,
    entry: &'a Entry,
) -> impl Iterator<Item = &'a crate::schema::operator_tests::Test> + 'a {
    project.tests.iter().filter(|test| {
        test.on
            .as_ref()
            .is_some_and(|on| on.value == entry.name.value)
            && project.asked_from_a_machine(test).is_none()
    })
}

/// The project's tests the machine `entry` is asks of the others.
fn asked_by<'a>(
    project: &'a Project,
    entry: &'a Entry,
) -> impl Iterator<Item = &'a crate::schema::operator_tests::Test> + 'a {
    project.tests.iter().filter(|test| {
        project
            .asked_from_a_machine(test)
            .is_some_and(|from| from.name.value == entry.name.value)
    })
}

/// A value a machine of a project takes from the project: where it was
/// written there, the field it is in the machine, and the field it is
/// written as in the project file -- the clock is the machine's
/// `timezone` and the project's `sites.timezone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FromTheProject {
    /// Its place in the project file.
    pub at: Location,
    /// The field it is in the assembled machine.
    pub field: &'static str,
    /// The field it is written as in the project file.
    pub written: &'static str,
}

/// What only a single machine may say, refused in a class's file (round 15,
/// a single machine or a class, rules 1 and 4): every device of a class is
/// the same image, so what it holds, every device holds.
///
/// - A database served its clients by a certificate of the internal CA:
///   issuing one needs the CA's key in the machine's vault, and the CA's key
///   is on the one machine that issues, not on any number of them. A class
///   serves no network, so no clock over NTS either.
/// - The instance's domain kept pointing at the machine: one name, kept by
///   whichever device asked last.
/// - A port that is a card's hardware address: one device's card, which no
///   other device has -- a class's ports are slots, or found by the
///   installer (round 15, rule 4).
fn nothing_of_one_in_a_class(path: &str, config: &Config) -> Result<(), Error> {
    let card = config
        .networks
        .iter()
        .filter_map(|network| Some((network.socket.as_ref()?, "networks.socket")))
        .chain(
            config
                .bonds
                .iter()
                .flat_map(|bond| bond.sockets.iter().map(|port| (port, "bonds.sockets"))),
        )
        .find(|(port, _)| crate::schema::bonds::is_hardware_address(&port.value));
    if let Some((port, field)) = card {
        return Err(refused(
            path,
            at(port),
            field,
            (
                "a class's socket is the PCI slot its card is in, never a card's hardware \
                 address",
                "the slot, as udev names it (`pci-0000:00:10.0`) -- `udevadm info \
                 --query=property --property=ID_PATH /sys/class/net/<interface>` says it on a \
                 device of the class -- or a bond's name",
            ),
            format!("{:?}", port.value),
            "a hardware address is one device's card, and every other device of the class has \
             another: name the slot the card is in, which every device of the class has alike",
        ));
    }
    if let Some(dyndns) = &config.dyndns {
        return Err(refused(
            path,
            at(&dyndns.protocol),
            "dyndns",
            (
                "the instance's domain kept by a class",
                "a single machine that keeps it",
            ),
            "a dyndns block".to_owned(),
            "one name points at one machine: kept by every device of a class, it points at \
             whichever asked last",
        ));
    }
    Ok(())
}

/// Where the assembled configuration's values from the project file were
/// written there, and the field each is: what a refusal of them is said of.
fn from_the_project(config: &Config) -> Vec<FromTheProject> {
    let mut owned = Vec::new();
    let mut take = |at: Location, field: &'static str, written: &'static str| {
        owned.push(FromTheProject { at, field, written });
    };
    take(at(&config.name), "name", "machines.name");
    take(at(&config.proprietary), "proprietary", "proprietary");
    take(
        config.retention.security_evidence.at,
        "retention.security_evidence",
        "retention.security_evidence",
    );
    if let Some(threats) = &config.threats {
        take(at(threats), "threats", "threats");
        for threat in &threats.value {
            take(
                threat.at().unwrap_or_else(|| at(threats)),
                "threats",
                "threats",
            );
            if let Some(key) = &threat.key {
                take(at(key), "threats.key", "threats.key");
            }
        }
    }
    if let Some(location) = &config.location {
        take(at(location), "location", "location");
        if let Some(lookup) = &location.value.lookup {
            take(at(lookup), "location.lookup", "location.lookup");
        }
        if let Some(key) = &location.value.key {
            take(at(key), "location.key", "location.key");
        }
    }
    written_of_the_telemetry(config, &mut take);
    if let Some(time) = &config.time {
        take(at(time), "time", "time");
        for server in &time.value.servers {
            take(at(server), "time.servers", "time.servers");
        }
    }
    if let Some(published) = &config.published {
        take(published.at, "administrators", "administrators");
    }
    if let Some(administration) = &config.administration {
        take(administration.at, "administrators", "administrators");
    }
    written_of_the_policies(config, &mut take);
    if let plane::Management::Plane {
        perimeter: Some(perimeter),
    } = &config.management
    {
        take(perimeter.at, "plane", "plane");
    }
    take(at(&config.timezone), "timezone", "sites.timezone");
    if let Some(country) = &config.country {
        take(at(country), "country", "sites.country");
    }
    for external in config
        .administrators
        .iter()
        .filter_map(|appointed| appointed.external)
    {
        take(
            external,
            "administrators.external",
            "administrators.external",
        );
    }
    for network in &config.networks {
        written_of_the_network(network, &mut take);
    }
    written_of_the_tunnels(config, &mut take);
    owned
}

/// Where the tunnels' values from the project file were written there:
/// [`from_the_project`]'s, a tunnel being its network's, every line of it.
fn written_of_the_tunnels(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    for access in &config.wireguard {
        // The network it is on is the network's own line.
        take(at(&access.network), "wireguard.network", "networks.name");
        let mut lines = vec![at(&access.network), at(&access.peers)];
        lines.extend(access.port.as_ref().map(at));
        for peer in &access.peers.value {
            lines.extend([at(&peer.name), at(&peer.address), at(&peer.key)]);
            lines.extend(peer.tunnel.as_ref().map(at));
        }
        for line in lines {
            take(line, "wireguard", "networks.wireguard");
        }
    }
}

/// Where the security receiver was written in the project file, whose
/// finding (`receiver-outside-retention`) the project's file acknowledges,
/// as it names the receiver (roadmap M7.55): [`from_the_project`]'s.
fn written_of_the_telemetry(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    if let Some(security) = config
        .telemetry
        .as_ref()
        .and_then(|telemetry| telemetry.value.security())
    {
        take(
            at(security.to),
            "telemetry.security.to",
            "telemetry.security.to",
        );
    }
}

/// Where the project's policies and metadata the configuration takes were
/// written there: the brake's rates, the password policy, the domain and
/// each emergency contact's duty.
fn written_of_the_policies(
    config: &Config,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    for (_, _, _, rate) in config
        .brake
        .iter()
        .flat_map(crate::schema::brake::Brake::rates)
    {
        take(at(rate), "brake", "brake");
    }
    if let Some(passwords) = &config.passwords {
        take(
            at(&passwords.minimum_length),
            "passwords.minimum_length",
            "passwords.minimum_length",
        );
    }
    for role in &config.roles {
        take(at(&role.name), "roles.name", "roles.name");
    }
    if let Some(domain) = &config.domain {
        take(at(domain), "domain", "domain");
    }
    for contact in &config.emergency_contacts {
        take(
            at(&contact.duty),
            "emergency_contacts.duty",
            "emergency_contacts.duty",
        );
    }
}

/// Where a network's values from the project file were written there, each
/// as the assembled machine has it: [`from_the_project`]'s, network by
/// network.
fn written_of_the_network(
    network: &Network,
    take: &mut impl FnMut(Location, &'static str, &'static str),
) {
    // Each written as the assembled machine has it.
    let connections = network.connections.as_ref();
    let said = [
        (network.vlan.as_ref().map(at), "networks.vlan"),
        (
            network
                .internet
                .as_ref()
                .filter(|_| network.way_out.is_none())
                .map(at),
            "networks.internet",
        ),
        (network.range.as_ref().map(at), "networks.range"),
        (network.subdomain.as_ref().map(at), "networks.subdomain"),
        (network.isolation.as_ref().map(at), "networks.isolation"),
        (network.rate.as_ref().map(at), "networks.rate"),
        (network.upload.as_ref().map(at), "networks.upload"),
        (network.download.as_ref().map(at), "networks.download"),
        (connections.map(at), "networks.connections"),
        (
            connections
                .and_then(|connections| connections.value.concurrent.as_ref())
                .map(at),
            "networks.connections.concurrent",
        ),
        (
            connections
                .and_then(|connections| connections.value.new.as_ref())
                .map(at),
            "networks.connections.new",
        ),
    ];
    for (location, field) in said {
        if let Some(location) = location {
            take(location, field, field);
        }
    }
    if let Some(dhcp) = &network.dhcp {
        take(at(&dhcp.range), "networks.dhcp.range", "networks.dhcp");
    }
    if let Some(wifi) = &network.wifi {
        take(at(&wifi.ssid), "networks.wifi.ssid", "networks.wifi.ssid");
        take(
            at(&wifi.passphrase),
            "networks.wifi.passphrase",
            "networks.wifi.passphrase",
        );
    }
}

/// A refusal of the assembled configuration, said of the file each of its
/// lines is in: a value the project gave is the project file's line, and
/// its field the one written there -- `sites.timezone`, not the machine's
/// `timezone`.
fn attributed(error: Error, (project, machine): (&str, &str), owned: &[FromTheProject]) -> Error {
    let ours = |location: Location, field: &str| {
        owned
            .iter()
            .find(|owned| owned.at == location && field.starts_with(owned.field))
    };
    let renamed = |field: &mut String, owned: &FromTheProject| {
        *field = format!("{}{}", owned.written, &field[owned.field.len()..]);
    };
    match error {
        Error::Invalid(mut invalid) => match ours(invalid.location, &invalid.field) {
            Some(owned) => {
                project.clone_into(&mut invalid.path);
                renamed(&mut invalid.field, owned);
                Error::Invalid(invalid)
            }
            None => Error::Invalid(invalid),
        },
        Error::Contradiction(mut contradiction) => {
            let primary = ours(contradiction.primary.location, &contradiction.primary.field);
            if let Some(owned) = primary {
                renamed(&mut contradiction.primary.field, owned);
            }
            let (own, other) = if primary.is_some() {
                (project, machine)
            } else {
                (machine, project)
            };
            own.clone_into(&mut contradiction.path);
            for anchor in &mut contradiction.related {
                let theirs = ours(anchor.location, &anchor.field);
                if let Some(owned) = theirs {
                    renamed(&mut anchor.field, owned);
                }
                if theirs.is_some() != primary.is_some() {
                    anchor.file = Some(other.to_owned());
                }
            }
            Error::Contradiction(contradiction)
        }
        // Nothing of another machine's file to attribute: an assembled
        // configuration's checks say one refusal, and several are said only
        // of the files' reading, before any machine is assembled.
        other @ (Error::Parse { .. }
        | Error::Unwritten(_)
        | Error::Unacknowledged(_)
        | Error::Refusals(_)) => other,
    }
}

/// One network as the machine is on it: the project's network, and the
/// machine's attachment to it -- at the address its name leads to, where
/// the project derives one.
fn network(
    declared: &ProjectNetwork,
    path: &str,
    attachment: Attachment,
    many: bool,
    from_its_name: Option<network_plan::FromAName>,
) -> Result<Network, Error> {
    if many && attachment.provides() {
        return Err(refused(
            path,
            at(&attachment.role()),
            "networks.role",
            (
                "a class that provides a network",
                "consumer: only a single machine provides anything",
            ),
            format!(
                "{:?} provided by every device of a class",
                attachment.network.value
            ),
            "make the provider a machine of its own, `instances: one`: of a network, there is \
             one provider, and a class is any number",
        ));
    }
    a_way_out_where_one_can_be(path, &attachment)?;
    let (address, from_the_name) = match from_its_name {
        Some(named) => (named.address, Some(named.told)),
        None => (address(declared, path, &attachment, many)?, None),
    };
    // What its provider does on it -- its names, its addresses handed out,
    // its clients kept apart -- is the provider's alone; every machine on it
    // is on its VLAN, and joins its radio.
    let runs = attachment.provides();
    let handed = address.value == Addressing::Dhcp;
    let role = attachment.role();
    let address_derived = attachment.address.is_none();
    Ok(Network {
        address_derived,
        // Told once every machine is read ([`introduce`]).
        kept_apart_by_its_provider: false,
        name: attachment.network,
        role,
        address,
        vlan: declared.vlan.clone(),
        subdomain: declared.subdomain.clone().filter(|_| runs),
        dhcp: declared
            .dhcp
            .clone()
            .filter(|_| runs)
            .map(|range| Dhcp { range }),
        wifi: declared.wifi.clone(),
        pppoe: attachment.pppoe,
        gateway: attachment.gateway,
        priority: attachment.priority,
        socket: attachment.socket,
        tagged: attachment.tagged,
        isolation: declared.isolation.clone().filter(|_| runs),
        rate: declared.rate.clone().filter(|_| runs),
        upload: declared.upload.clone().filter(|_| runs),
        download: declared.download.clone().filter(|_| runs),
        connections: declared.connections.clone().filter(|_| runs),
        neighbours: Vec::new(),
        named_by: None,
        from_the_name,
        // Refused above where it is `false`: written, it is `true`.
        way_out: attachment.way_out.as_ref().map(at),
        internet: match (
            attachment.way_out,
            declared.internet.as_ref().map(|internet| internet.value),
        ) {
            // Its way out, as the machine says, where the project says the
            // internet is not on the network: behind it, and not reaching in
            // -- a router of the project's translates the addresses -- said
            // at its own line. Where the project says the internet is there,
            // the way out written states what that says (D8).
            (Some(way_out), None | Some(Internet::None)) => {
                Some(Spanned::new(Internet::Outbound, way_out.defined))
            }
            _ => declared.internet.clone(),
        },
        // Its addresses, where somebody else's DHCP server hands this
        // machine one of them: what an inward service is accepted from.
        range: declared.range.clone().filter(|_| !runs && handed),
    })
}

/// A machine's `way_out` (Q-272), where it says one: `true`, on a network
/// of somebody else's -- never one it provides. Where the internet is behind
/// or reaches into the network already, it states that (D8). `false` says
/// nothing (§11b): a network is no way out unless the project derives it as
/// one or the file says it is, and the derivation is not withdrawn by it.
fn a_way_out_where_one_can_be(path: &str, attachment: &Attachment) -> Result<(), Error> {
    let Some(way_out) = attachment.way_out.as_ref() else {
        return Ok(());
    };
    if !way_out.value {
        return Err(refused(
            path,
            at(way_out),
            "networks.way_out",
            (
                "`way_out: false`, which says nothing",
                "`way_out: true`, or no `way_out`",
            ),
            format!("way_out: false on {:?}", attachment.network.value),
            "leave it out: a network is the machine's way out only where the project derives \
             it or `way_out: true` says it, and `false` withdraws no derivation",
        ));
    }
    if !attachment.provides() {
        return Ok(());
    }
    Err(refused(
        path,
        at(way_out),
        "networks.way_out",
        (
            "a way out on a network this machine provides",
            "way_out on a network of somebody else's",
        ),
        format!("way_out on {:?}", attachment.network.value),
        "this machine provides it: its way out is somebody else's network",
    ))
}

/// An address a machine's file writes on a network with a range: one of the
/// range's hosts -- not another network's, which the range's prefix length
/// would quietly make it one of, and not the range's own address or its
/// broadcast address, which no host holds. An address that is none is the
/// machine's checks' to say.
fn a_host_of(
    declared: &ProjectNetwork,
    path: &str,
    written: &Spanned<String>,
    range: Range,
) -> Result<(), Error> {
    let Ok(address) = written.value.parse::<std::net::Ipv4Addr>() else {
        return Ok(());
    };
    if range.holds_as_host(address) {
        return Ok(());
    }
    let declared_range = declared
        .range
        .as_ref()
        .map_or("", |range| range.value.as_str());
    Err(refused(
        path,
        at(written),
        "networks.address",
        (
            if range.holds(address) {
                "the range's own address or its broadcast address, which no host holds"
            } else {
                "an address outside the network's range"
            },
            &format!(
                "a host of {declared_range}, written alone: {} to {}",
                range.first_host(),
                range.last_host()
            ),
        ),
        format!("{:?} on {:?}", written.value, declared.name.value),
        "an address on a network the project gives a range is one of its hosts, its prefix \
         length the range's",
    ))
}

/// The machine's address on a network: as written -- with the network's
/// prefix length, where the project declares its range -- or, for the
/// provider of a network with a range, its first host, derived; a class's
/// by DHCP. A single machine's derived from its name is the whole project's
/// to say ([`network_plan::addresses_from_names`]), not this.
fn address(
    declared: &ProjectNetwork,
    path: &str,
    attachment: &Attachment,
    many: bool,
) -> Result<Spanned<Addressing>, Error> {
    if let Some(session) = &attachment.pppoe {
        return dialled(path, attachment, session, many);
    }
    // A range the project's check refused never gets here
    // ([`crate::schema::networks::a_range`]).
    let range = declared
        .range
        .as_ref()
        .and_then(|range| Range::read(&range.value));
    let Some(written) = &attachment.address else {
        return Ok(match range {
            Some(range) if attachment.provides() => {
                let defined = declared.range.as_ref().unwrap_or(&declared.name).defined;
                Spanned::new(
                    Addressing::Fixed(range.with_host(range.first_host())),
                    defined,
                )
            }
            // Nothing derives one: the network hands it out, as every
            // network somebody else runs does unless told otherwise.
            _ => Spanned::new(Addressing::Dhcp, attachment.network.defined),
        });
    };
    match (written.value.as_str(), range) {
        ("pppoe", _) => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a session where an address belongs",
                "dhcp, or the machine's fixed address",
            ),
            format!("{:?}", written.value),
            "a PPPoE session is said by its block alone: take `address` out, and write \
             `pppoe:` with the account the provider issued",
        )),
        ("dhcp", _) => Ok(Spanned::new(Addressing::Dhcp, written.defined)),
        (_, _) if many => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a fixed address on a class",
                "dhcp: a class's devices are told theirs",
            ),
            format!("{:?}", written.value),
            "every device of a class is the same image: one fixed address would be every \
             device's",
        )),
        (text, Some(_)) if text.contains('/') => Err(refused(
            path,
            at(written),
            "networks.address",
            (
                "a prefix length the network has already",
                "the address alone; its prefix length is the network's range's",
            ),
            format!("{:?}", written.value),
            "the project says the network's range once",
        )),
        (text, Some(range)) => {
            a_host_of(declared, path, written, range)?;
            let host = crate::schema::networks::parse_octets(text).ok_or_else(|| {
                crate::schema::networks::unreadable_address(
                    path,
                    written,
                    &format!("{text}/{}", range.prefix()),
                )
            })?;
            Ok(Spanned::new(
                Addressing::Fixed(range.with_host(std::net::Ipv4Addr::from(host))),
                written.defined,
            ))
        }
        (text, None) => text
            .parse::<Fixed>()
            .map(|fixed| Spanned::new(Addressing::Fixed(fixed), written.defined))
            .map_err(|_| crate::schema::networks::unreadable_address(path, written, text)),
    }
}

/// A machine's address where its `pppoe` block is written: the session's,
/// at the block's account -- the one source of its address there, beside
/// which `address` is refused, and which a class does not dial: every
/// device would log in as one account.
fn dialled(
    path: &str,
    attachment: &Attachment,
    session: &Pppoe,
    many: bool,
) -> Result<Spanned<Addressing>, Error> {
    if let Some(written) = &attachment.address {
        return Err(crate::error::Contradiction {
            path: path.to_owned(),
            problem: format!(
                "two sources of the address on {:?}",
                attachment.network.value
            ),
            primary: crate::error::Anchor {
                file: None,
                location: at(written),
                field: "networks.address".to_owned(),
                note: format!("address: {}", written.value),
            },
            related: vec![crate::error::Anchor {
                file: None,
                location: at(&session.username),
                field: "networks.pppoe".to_owned(),
                note: "a PPPoE session, which hands the address".to_owned(),
            }],
            remedy: "the session hands the machine its address: take `address` out".to_owned(),
        }
        .at());
    }
    if many {
        return Err(refused(
            path,
            at(&session.username),
            "networks.pppoe",
            (
                "a PPPoE session on a class",
                "a single machine's: `instances: one`",
            ),
            format!("a session of {:?}", session.username.value),
            "every device of a class would dial as one account, and a provider lets one \
             session in: make the machine that dials one of its own",
        ));
    }
    Ok(Spanned::new(Addressing::Pppoe, session.username.defined))
}

/// Every machine of a project, assembled, and each that runs a network told
/// of the others on it ([`Neighbour`]): what `atomos` reads a project as.
/// `read` is each machine's entry, its file's path as it is said, and the
/// file read ([`image`]).
///
/// # Errors
///
/// Two machines that provide one network, a tunnel on a network no machine
/// provides, a machine that does not assemble,
/// a fixed address two hosts hold or one in the run its provider hands out,
/// a network with no host left for an address derived from a name, an
/// address asked of a provider that hands none out, one VLAN
/// id on two networks of one site, a subdomain that hides a name of the
/// project's, or a name a network would answer for two things.
pub fn assemble_every<'p>(
    project: &'p Project,
    project_path: &str,
    read: Vec<(&'p Entry, String, ImageFile)>,
) -> Result<Vec<(&'p Entry, String, Config)>, Error> {
    // A machine's own references first, every one refused at the line that
    // writes it: what is inferred of the project from its machines'
    // networks is inferred only from networks it has.
    let declared = network_plan::declared_networks(project, &read)?;
    asked_as_their_machines_ask(project, project_path, &read)?;
    test_world::nothing_that_ships_depends_on_it(project, project_path, &read)?;
    one_provider_each(&read)?;
    every_variable_used(project, project_path, &read)?;
    // Every choice written where it applies, every one missing said at once
    // (Q-518, decision 0100).
    let settled = crate::choices::settle(project, project_path, &read)?;
    // What only every machine says -- who provides a network, who ends its
    // tunnel, the single points its places share -- is asked where every
    // machine of the project is read.
    let every = read.len() == project.machines.len();
    if every {
        the_internet_said_where_nobody_provides(project, project_path, &read)?;
        allowances_reach_their_clients(project, project_path, &read)?;
        let all: Vec<(&str, &ImageFile)> = read
            .iter()
            .map(|(_, path, machine)| (path.as_str(), machine))
            .collect();
        network_plan::tunnels_ended(project, project_path, &all)?;
    }
    // Before any is assembled, as which hosts are free is every machine's
    // to say; checked with the rest after.
    let named = network_plan::addresses_from_names(project, project_path, &read)?;
    network_plan::handed_where_handed_out(project, &read)?;
    let management = {
        let files: Vec<(&Entry, &str, &ImageFile)> = read
            .iter()
            .map(|(entry, path, machine)| (*entry, path.as_str(), machine))
            .collect();
        plane::managed(project, &files)
    };
    let alone: Vec<String> =
        test_world::of_the_test_world(read.iter().map(|(entry, _, machine)| (*entry, machine)))
            .into_iter()
            .map(str::to_owned)
            .collect();
    // Every machine assembled, each one refused said: one machine's
    // mistake is no reason to keep quiet about another's.
    let mut assembled = Vec::new();
    let mut refused = Vec::new();
    for ((((entry, path, machine), declared), told), chosen) in read
        .into_iter()
        .zip(declared)
        .zip(named.into_iter().zip(management))
        .zip(settled.machines)
    {
        match assemble_one(
            project,
            project_path,
            (entry, machine, chosen),
            (&path, &declared),
            told,
            &alone,
        ) {
            Ok(config) => assembled.push((entry, path, config)),
            // A router pair's two machines are assembled from one file: a
            // refusal of that file is said once.
            Err(error) => {
                let said = error.to_string();
                if !refused.iter().any(|one: &Error| one.to_string() == said) {
                    refused.push(error);
                }
            }
        }
    }
    if let Some(refused) = Error::every(refused) {
        return Err(refused);
    }
    network_plan::addresses_held_once(project, project_path, &assembled)?;
    network_plan::vlans_apart_on_each_site(project, project_path, &assembled)?;
    network_plan::subdomains_hide_no_name(project, project_path, &assembled)?;
    pair::partnered(&mut assembled);
    cluster::clustered(project, project_path, &mut assembled)?;
    introduce::introduce(&mut assembled)?;
    links::linked(project, project_path, &mut assembled)?;
    backups::derived(
        project,
        project_path,
        settled.backup.as_ref(),
        &mut assembled,
    )?;
    introduce::told_what_they_open(&mut assembled)?;
    if every {
        allowances_held_by_a_resolver(project, project_path, &assembled)?;
        // Last, as what a machine is depended on for is all of the above.
        crate::single_points::derived(project, project_path, &mut assembled);
    }
    for (_, path, config) in &assembled {
        crate::coherence::told_a_resolver(path, config)?;
        crate::coherence::a_network_s_ceilings_have_connections_to_hold(path, config)?;
    }
    Ok(assembled)
}

/// Every variable used (decision 0282, T4): a machine's in its file, and a
/// project's in its file or in a machine's -- which only every machine read
/// can say. A variable nothing uses is a command run, or a file read, for
/// nothing, and most often the half of a misspelt name.
fn every_variable_used(
    project: &Project,
    project_path: &str,
    read: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    for (_, path, machine) in read {
        if let Some(unused) = machine
            .variables
            .iter()
            .find(|variable| !machine.used.contains(&variable.value.name.value))
        {
            return Err(unused_variable(path, unused, "in this file"));
        }
    }
    if read.len() < project.machines.len() {
        return Ok(());
    }
    let unused = project.variables.iter().find(|variable| {
        let name = &variable.value.name.value;
        !project.used.contains(name)
            && read
                .iter()
                .all(|(_, _, machine)| !machine.used.contains(name))
    });
    unused.map_or(Ok(()), |unused| {
        Err(unused_variable(
            project_path,
            unused,
            "in the project's file or in any machine's file of it",
        ))
    })
}

/// The refusal of a variable nothing uses `where`.
fn unused_variable(path: &str, variable: &Spanned<Variable>, place: &str) -> Error {
    let name = &variable.value.name;
    crate::error::Invalid {
        path: path.to_owned(),
        location: crate::schema::at(name),
        field: "variables.name".to_owned(),
        problem: "a variable nothing uses".to_owned(),
        expected: format!("`${{{}}}` {place}", name.value),
        found: format!("{:?}, used nowhere", name.value),
        remedy: "use it, or delete it: a value nothing reads is a file read or a command run \
                 for nothing, and most often the half of a name misspelt where it is used"
            .to_owned(),
    }
    .at()
}

/// Each machine an allowance of the project names one whose resolver asks
/// upstream, where the threat feeds refuse and the allowance lets a name
/// through (decision 0089, as amended 2026-12-25): on a machine that asks
/// nobody upstream -- one that runs no resolver of its own, or answers only
/// the project's names -- nothing is refused, so an allowance that names
/// only it lifts nothing, a line that reads as a protection lifted.
///
/// # Errors
///
/// [`Error::Invalid`] at the first machine so named, in the project file.
fn allowances_held_by_a_resolver(
    project: &Project,
    project_path: &str,
    assembled: &[(&Entry, String, Config)],
) -> Result<(), Error> {
    for machine in project
        .allowances
        .iter()
        .flat_map(|allowance| &allowance.machines)
    {
        let asks_upstream = assembled.iter().any(|(_, _, config)| {
            config.known_as() == machine.value && config.forwards_to().is_some()
        });
        if !asks_upstream {
            return Err(refused(
                project_path,
                at(machine),
                "allowances.machines",
                (
                    "a machine whose resolver asks no resolver upstream: no threat feed \
                     refuses a name there, so the allowance lets nothing through on it",
                    "a machine that serves a network and names its resolvers in `dns.upstream`",
                ),
                format!("{:?}", machine.value),
                "name the machine whose resolver the clients ask -- the router of their \
                 network -- or leave `machines` out to let the name through on every \
                 machine that asks upstream",
            ));
        }
    }
    Ok(())
}

/// Each network an allowance of the project names served by a machine
/// the allowance holds on (decision 0089, as amended 2026-12-25): one
/// whose clients no resolver of its machines serves is let through
/// nowhere, a line that reads as a protection lifted and lifts none.
///
/// # Errors
///
/// [`Error::Invalid`] at the first network so named, in the project file.
fn allowances_reach_their_clients(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    for allowance in &project.allowances {
        let held_on = |entry: &Entry| {
            allowance.machines.is_empty()
                || allowance
                    .machines
                    .iter()
                    .any(|machine| machine.value == entry.known_as())
        };
        let unserved = allowance.networks.iter().find(|network| {
            !machines.iter().any(|(entry, _, machine)| {
                held_on(entry)
                    && machine.networks.iter().any(|attachment| {
                        attachment.network.value == network.value && attachment.provides()
                    })
            })
        });
        if let Some(network) = unserved {
            return Err(refused(
                project_path,
                at(network),
                "allowances.networks",
                (
                    "a network no machine the allowance holds on serves: its clients ask \
                     no resolver it lets the name through on",
                    "a network one of the allowance's machines provides",
                ),
                format!("{:?}", network.value),
                "name the networks whose provider is among the allowance's `machines`, or \
                 name that provider under `machines`; where the network's resolver is \
                 somebody else's, the allowance is theirs to make",
            ));
        }
    }
    Ok(())
}

/// A network no machine of the project provides says what only its
/// provider can know, and nothing only its provider acts on.
///
/// What the internet is to it is said (D4, D5): only its provider can know
/// it, and that is somebody else. Unsaid, `none` would be the less careful
/// answer -- a machine's openings are narrowed to the network's subnet only
/// where the internet is behind it -- and `outbound` would route the machine
/// out where nothing may lead. Where a machine of the project provides the
/// network, its absence means `none`: the provider's other networks are what
/// lead out.
///
/// Its `subdomain`, `isolation`, `rate`, `upload`, `download`,
/// `connections` and `dhcp` are refused (§11b): its names, its clients kept
/// apart and held to their share, and its addresses handed out are its
/// provider's to serve, and no machine of the project is, so each would be
/// read and dropped -- `isolation: none` written, and clients kept apart or
/// not by somebody else.
///
/// # Errors
///
/// [`Error::Invalid`] at the network's name in the project file, or at the
/// field only its provider acts on.
fn the_internet_said_where_nobody_provides(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, ImageFile)],
) -> Result<(), Error> {
    for network in &project.networks {
        let provided = machines.iter().any(|(_, _, machine)| {
            machine.networks.iter().any(|attachment| {
                attachment.network.value == network.name.value && attachment.provides()
            })
        });
        if provided {
            continue;
        }
        if network.internet.is_none() {
            return Err(refused(
                project_path,
                at(&network.name),
                "networks.internet",
                (
                    "a network nobody in the project provides, and nothing says what the \
                     internet is to it",
                    "`internet: none`, `outbound` or `exposed`",
                ),
                format!("{:?} with no `internet`", network.name.value),
                "say it: `none` where the internet is not on it, `outbound` where it is \
                 behind it -- a router of somebody else's -- and `exposed` where it reaches \
                 into it. Only its provider knows, and that is not a machine of this project",
            ));
        }
        let served = [
            ("subdomain", network.subdomain.as_ref().map(at)),
            ("isolation", network.isolation.as_ref().map(at)),
            ("rate", network.rate.as_ref().map(at)),
            ("upload", network.upload.as_ref().map(at)),
            ("download", network.download.as_ref().map(at)),
            ("connections", network.connections.as_ref().map(at)),
            ("dhcp", network.dhcp.as_ref().map(at)),
        ];
        if let Some((field, location)) = served
            .into_iter()
            .find_map(|(field, location)| location.map(|location| (field, location)))
        {
            return Err(refused(
                project_path,
                location,
                &format!("networks.{field}"),
                (
                    "a field only the network's provider acts on, on a network nobody in the \
                     project provides",
                    "no such field, or a machine of the project with `role: provider` on it",
                ),
                format!("`{field}` on {:?}", network.name.value),
                "leave it out: its provider is somebody else, and no machine of this project \
                 serves the network's names, keeps its clients apart or hands out its \
                 addresses -- or give the network a provider among the project's machines",
            ));
        }
    }
    Ok(())
}

/// One provider of each network: two machines that both run one -- both
/// hand out its addresses, both answer for its names -- are a riddle in
/// operation, and refused here, naming both.
///
/// # Errors
///
/// [`Error::Contradiction`] naming both machines' lines.
pub fn one_provider_each(machines: &[(&Entry, String, ImageFile)]) -> Result<(), Error> {
    let mut providers: BTreeMap<&str, (&str, &Attachment)> = BTreeMap::new();
    for (entry, path, machine) in machines {
        // The members of a pair provide its networks together: one provider,
        // by the pair's name.
        let name = entry
            .pair
            .as_ref()
            .map_or(entry.name.value.host_name(), |membership| {
                membership.pair.value.as_str()
            });
        for attachment in &machine.networks {
            if !attachment.provides() {
                continue;
            }
            // One machine on a network twice is that machine's file naming
            // it twice, which its own check says.
            if let Some((first, earlier)) =
                providers.insert(&attachment.network.value, (name, attachment))
                && first != name
            {
                return Err(crate::error::Contradiction {
                    path: path.clone(),
                    problem: format!(
                        "two machines provide {:?}: {name} and {first}",
                        attachment.network.value
                    ),
                    primary: crate::error::Anchor {
                        file: None,
                        location: at(&attachment.role()),
                        field: "networks.role".to_owned(),
                        note: format!("{name} provides it"),
                    },
                    related: vec![crate::error::Anchor {
                        file: None,
                        location: at(&earlier.role()),
                        field: format!("{first}'s networks.role"),
                        note: "and so does this machine".to_owned(),
                    }],
                    remedy: "one machine runs a network -- its addresses, its names, its clock; \
                             the other is a consumer on it"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}

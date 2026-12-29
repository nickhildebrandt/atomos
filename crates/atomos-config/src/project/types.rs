// SPDX-License-Identifier: Apache-2.0

//! The project file's types and their reading: the project file,
//! `atomos.project.yaml` -- its sites, its networks, its machines' entries --
//! and a machine's own file, each read into its type, with the questions a
//! read project answers of itself (a machine's site, an administrator's
//! appointment).

use std::collections::BTreeSet;
use std::fmt;

use atomos_yaml::Spanned;
use serde::Deserialize;
use serde::de::{self, Deserializer};

use super::{EmergencyContact, HostKey, Link, Membership, cluster, pair, refused};
use crate::error::Error;
use crate::schema::acknowledge::Acknowledgement;
use crate::schema::at;
use crate::schema::networks::{Internet, Isolation, Pppoe, Role, Wifi};
use crate::schema::variables::Variable;
use crate::substitution::Scope;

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
    /// is used here or in an image file ([`assemble_every`](super::assemble_every)).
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
    /// [`super::plane`]).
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
    /// The servers and sites named for what they allow below atomos's
    /// cryptography -- each one host, acknowledged: no post-quantum key
    /// exchange, or TLS 1.2 (decision 0066 as amended,
    /// D-20261227-2253-12, Q-412). Every machine of the project applies
    /// them all.
    #[serde(default)]
    pub cryptographic_exceptions: Vec<crate::schema::cryptography::CryptographicException>,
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
    /// file is read in alone ([`super::lone`]): never a managed one, whatever the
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
    /// The security level its asset owner set as the zone's target (IEC
    /// 62443-3-2's SL-T): what the release document holds the level the
    /// zone is capable of against, and nothing atomos enforces.
    #[serde(default)]
    pub target_security_level: Option<TargetSecurityLevel>,
}

/// A security level a zone's asset owner sets as its target, 1 to 4 --
/// IEC 62443-3-3's levels a target is set to; level 0 asks nothing and is
/// no target. Read as its number, and nothing else is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSecurityLevel {
    /// SL 1.
    One,
    /// SL 2.
    Two,
    /// SL 3.
    Three,
    /// SL 4.
    Four,
}

impl TargetSecurityLevel {
    /// Every target, SL 1 to SL 4.
    pub const ALL: [Self; 4] = [Self::One, Self::Two, Self::Three, Self::Four];

    /// What a target is, for a refusal that says what was expected.
    pub const EXPECTED: &'static str =
        "a target security level: 1, 2, 3 or 4, IEC 62443-3-3's levels (level 0 asks nothing)";

    /// Its number, as a file writes it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }

    /// The target `number` is: none for a number of no target.
    #[must_use]
    pub fn of(number: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|level| u64::from(level.number()) == number)
    }
}

impl<'de> Deserialize<'de> for TargetSecurityLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Targets)
    }
}

/// The reader of a target: a number of one, and nothing else.
struct Targets;

impl de::Visitor<'_> for Targets {
    type Value = TargetSecurityLevel;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(TargetSecurityLevel::EXPECTED)
    }

    fn visit_u64<E: de::Error>(self, written: u64) -> Result<TargetSecurityLevel, E> {
        TargetSecurityLevel::of(written).ok_or_else(|| {
            E::custom(format!(
                "expected {}, and found {written}",
                TargetSecurityLevel::EXPECTED
            ))
        })
    }

    fn visit_i64<E: de::Error>(self, written: i64) -> Result<TargetSecurityLevel, E> {
        u64::try_from(written)
            .ok()
            .and_then(TargetSecurityLevel::of)
            .ok_or_else(|| {
                E::custom(format!(
                    "expected {}, and found {written}",
                    TargetSecurityLevel::EXPECTED
                ))
            })
    }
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
/// What everything after the check reads is the [`crate::schema::Config`] [`super::assemble_every`]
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
    /// which it must, and its project's ([`assemble_every`](super::assemble_every)).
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

    /// Every administrator this project, read from `path`, admits, with the
    /// rights their admission grants: what the vault's one authorisation of
    /// a signer is held to
    /// ([`atomos_vault::administrator::signing_administrator`]).
    ///
    /// Read from a project its own check passed: an entry not admitted is
    /// none of them.
    #[must_use]
    pub fn admitted(&self, path: &str) -> Vec<atomos_vault::administrator::Admitted> {
        self.administrators
            .iter()
            .filter(|entry| entry.admitted.is_some())
            .filter_map(|entry| {
                Some(atomos_vault::administrator::Admitted {
                    administrator: crate::schema::administrators::read(path, entry).ok()?,
                    rights: self.appointment(path, entry).ok()?.rights,
                })
            })
            .collect()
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

    /// The machine that asks a test, where its `machine` names one.
    pub(super) fn asked_from_a_machine(
        &self,
        test: &crate::schema::operator_tests::Test,
    ) -> Option<&Entry> {
        let asking = test.by.as_ref()?;
        self.machines
            .iter()
            .find(|entry| entry.name.value == asking.value)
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

#[cfg(test)]
mod tests {
    use super::{TargetSecurityLevel, read};

    /// A project of one site and one machine, its network `hall` given
    /// `target`.
    fn project(target: &str) -> Result<super::Project, crate::error::Error> {
        read(
            "atomos.project.yaml",
            &format!(
                "name: lone\norganisation: Example studio\ntitle: The studio's machine\n\
                 language: en\nsites:\n  - name: studio\n    timezone: UTC\n    people: 2\n\
                 machines:\n  - name: ws01\n    instances: one\nnetworks:\n  - name: hall\n    \
                 range: 192.168.40.0/24\n    internet: outbound\n    \
                 target_security_level: {target}\n"
            ),
        )
    }

    /// Verifies: REQ-COMPLIANCE-22. Technique: boundary (0, 1, 4, 5, -1)
    /// and partition (a word). Oracle: specification -- IEC 62443-3-3's
    /// levels a target is set to are 1 to 4, level 0 asks nothing, and the
    /// reader says what a target is where it refuses one.
    ///
    /// Class: P.
    #[test]
    fn a_network_s_target_security_level_is_one_to_four() {
        for level in TargetSecurityLevel::ALL {
            let read = project(&level.number().to_string()).expect("a target");
            let hall = read.networks.first().expect("hall");
            assert_eq!(hall.target_security_level, Some(level));
        }
        for written in ["0", "5", "-1", "three"] {
            let refused = project(written).expect_err(written);
            let said = atomos_error::said(&refused);
            assert!(
                said.contains(TargetSecurityLevel::EXPECTED),
                "{written}: {said}"
            );
        }
        assert_eq!(TargetSecurityLevel::of(0), None);
        assert_eq!(TargetSecurityLevel::of(3), Some(TargetSecurityLevel::Three));
    }
}

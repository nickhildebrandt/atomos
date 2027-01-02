// SPDX-License-Identifier: Apache-2.0

//! The configuration schema.
//!
//! One file describes one system. It carries no version: the format is the one
//! this atomos reads, and a field it does not know is refused like any other.
//!
//! Every type here rejects unknown fields. A misspelled key is a mistake the
//! reader wants to hear about immediately, not a setting silently ignored.

pub mod acknowledge;
pub mod address;
pub mod administrators;
pub mod backup;
pub mod bonds;
pub mod boot;
pub mod brake;
pub mod buckets;
pub mod cache;
pub mod cryptography;
pub mod database_clusters;
mod delivery;
pub mod derived;
pub mod desktop;
pub mod devices;
pub mod diagnostics;
pub mod dns;
pub mod dyndns;
pub mod environment;
pub(crate) mod files;
pub mod firewall;
pub mod hardware;
pub mod journal;
pub mod key_value_stores;
pub mod kiosk;
pub mod location;
pub mod networks;
pub mod observation;
pub mod operator_tests;
mod packages;
pub mod passwords;
pub mod recovery;
pub mod registry;
pub mod removed;
pub mod retention;
pub mod roles;
pub mod secret_floor;
pub mod services;
mod ssh;
pub mod storage;
pub(crate) mod system;
pub mod telemetry;
pub mod text;
pub mod threats;
pub mod time;
pub mod units;
pub mod update;
mod users;
pub mod variables;
pub mod vault;
mod vault_ref;
pub mod vm;
pub mod volumes;
pub mod weekly_time;
pub mod wireguard;
pub mod workloads;

use atomos_network_plan::beside_the_wire;
use atomos_yaml::Spanned;

use crate::error::{Error, Location};
use dns::Dns;
use firewall::Firewall;
use kiosk::Kiosk;
use networks::{Network, Role};
use secret_floor::SecretField;

pub use delivery::{SETUP_TARGET, Target};
pub use files::{FileCopy, SET_ID, TMPFILES_DIRECTORIES, USER_TMPFILES_DIRECTORIES, parse_mode};
pub use ssh::{GENERATE, KEYGEN, SSH_UNIT, Ssh, SshUser};
pub use system::{COMMAND_LINE_LOCALE, Sleep, command_line_locale, command_line_session};
pub(crate) use users::SECURITY_KEY;
pub use users::{Circles, HOME_MODE, HOMES, NOLOGIN, User, home_of, in_order};
pub use vault_ref::VaultRef;

/// A complete system description: one machine, as everything after the
/// check reads it -- assembled from its entry, its file and the project's
/// blocks it is on ([`crate::project::assemble_every`]), and never read from text:
/// what a person writes is a [`crate::project::ImageFile`] and the
/// project's file, and nothing reads a second dialect of the two.
#[derive(Debug, Clone)]
pub struct Config {
    /// Identifies the build. Mixed into the cache chain, so renaming it forks a
    /// fresh chain rather than invalidating the old one. Its machine's name:
    /// identity alone, never read for what it says ([`crate::name`]).
    pub name: Spanned<crate::name::MachineName>,

    /// The one domain this instance answers under, inside and out. Networks
    /// take subdomains below it.
    pub domain: Option<Spanned<String>>,

    /// Free text for a human reader, on one line: what the machine is called
    /// for a person, `PRETTY_HOSTNAME` in `/etc/machine-info`. The system's
    /// own name, `PRETTY_NAME` in `os-release`, is atomos's (M24.56).
    pub description: Option<Spanned<String>>,

    /// The host name, where it is not the machine's name: a class's, which
    /// each device fills with digits of its machine ID at boot (Q-273). Never
    /// written: derived as the project is assembled.
    pub hostname: Option<Spanned<String>>,

    /// IANA timezone, e.g. `Europe/Berlin`: its site's.
    pub timezone: Spanned<String>,

    /// Console and X keyboard layout, e.g. `de`: a choice, written.
    pub keyboard: Spanned<String>,

    /// Locale, e.g. `de_DE.UTF-8`: a choice, written.
    pub locale: Spanned<String>,

    /// The country this machine is in, as an ISO 3166 code: `DE` -- its
    /// site's, where the site says one. Absent, it is derived from the
    /// timezone where the zone is one country's ([`crate::country`]); the
    /// site says it where the zone is several's and a radio is at it
    /// (Q-067, Q-518). Today it decides one thing, the wireless regulatory
    /// domain.
    pub country: Option<Spanned<String>>,

    /// Whether the machine may sleep: `allowed` or `never`, written where it
    /// provides nothing; none where it provides anything, which never
    /// sleeps ([`Config::may_sleep`]).
    pub sleep: Option<Spanned<system::Sleep>>,

    /// Debian packages to install. Recommends are never pulled in.
    pub packages: Vec<Spanned<String>>,

    /// Files copied into the image at build time.
    pub files: Vec<FileCopy>,

    /// Accounts and their groups; who logs in over SSH, and by which keys,
    /// is `ssh.users`'.
    pub users: Vec<User>,

    /// Logical networks and what we are on each of them.
    pub networks: Vec<Network>,

    /// Sockets bundled into one port, for a network's `socket` to name, when
    /// every machine this file builds has the same ones (Q-119).
    pub bonds: Vec<bonds::Bond>,

    /// Which hardware this machine has to work with, in coarse categories.
    ///
    /// Everything here adds; nothing here takes anything away (§12c). An empty
    /// list is a machine with the Debian standard and no more, which is what a
    /// server wants.
    pub hardware: Vec<Spanned<hardware::Hardware>>,

    /// Where this machine asks about names it does not serve. Needed once it
    /// serves a network of its own, and meaningless before that.
    pub dns: Option<Spanned<Dns>>,

    /// Who may reach whom. Everything not written is denied.
    pub firewall: Firewall,

    /// The operator's own tests (Q-186): each a claim the image carries
    /// beside the ones the configuration implies.
    pub tests: Vec<operator_tests::Test>,

    /// One page, shown on the machine's screen as one user. Absent means the
    /// machine shows nothing of its own accord.
    pub kiosk: Option<Spanned<Kiosk>>,

    /// A desktop session, for the people it names (Q-465). Absent means the
    /// machine has none: nothing graphical, no browser, no manual in HTML.
    pub desktop: Option<Spanned<desktop::Desktop>>,

    /// Remote access. Absent means SSH is off.
    pub ssh: Option<Ssh>,

    /// The components whose programs say their debug entries, and until
    /// when (decision 0352): the image file's. Absent means none does --
    /// nothing debugs by default.
    pub diagnostics: Option<Spanned<diagnostics::Diagnostics>>,

    /// The devices that may join a network from anywhere, over `WireGuard`
    /// (Q-132): the tunnels of the project's networks this machine provides,
    /// taken from the project as it is assembled. None where it provides none.
    pub wireguard: Vec<wireguard::WireGuard>,

    /// The instance's domain kept pointing at the machine's public address
    /// (Q-135). Absent means it is kept by nobody here.
    pub dyndns: Option<dyndns::Dyndns>,

    /// What the machine is to the backup (Q-454): the hub it is backed up
    /// to, or what it holds as its site's hub. Never in a file, derived as
    /// the project is assembled; absent, the machine is backed up nowhere.
    pub backup: Option<backup::Backup>,

    /// Programs run as services of the operator's own (M3.22, Q-314), each
    /// under a unit atomos writes and confines, reached on its ports from
    /// the networks it names. Absent means none.
    pub services: Vec<services::Service>,

    /// How the vault opens (Q-123, Q-405): required once anything needs a
    /// vault, and meaningless before that.
    pub vault: Option<Spanned<vault::Vault>>,

    /// How many disks carry the boot region (Q-508, [`boot`]): absent, two,
    /// the standard.
    pub boot: Option<Spanned<boot::Boot>>,

    /// Everything persistent: the ZFS pools, and the datasets mounted from
    /// them. More than one is normal: `system` and `backup`, say. None is a
    /// stateless machine.
    pub pools: Vec<storage::Pool>,

    /// How long the project keeps each class of data (decision 0160): its
    /// `retention` block's periods, the journal's among them -- the
    /// security evidence's.
    pub retention: retention::Periods,

    /// The share of the memory the file cache, ZFS's, may take of what is
    /// left once what the machine runs has its share: a choice written on a
    /// machine with a pool, none on one without (Q-518).
    pub file_cache: Option<Spanned<units::Share>>,

    /// Whose clocks the project trusts (Q-150): its `time`, taken from the
    /// project as the machine is assembled, where it writes one -- which it
    /// does where a machine of it takes time from the internet (Q-518).
    pub time: Option<Spanned<time::Time>>,

    /// How this system reaches the machine it runs on: a choice, written.
    pub target: Spanned<Target>,

    /// The warnings the configuration knows it raises, each with the reason
    /// it is right anyway (Q-225, decision 0042). Absent means none: every
    /// warning is said as one.
    pub acknowledge: Vec<acknowledge::Acknowledgement>,

    /// How the machine's file writes its `acknowledge:`, where it does:
    /// never in the file, read with it, so that a stop says where its items
    /// go ([`crate::warnings::listed`]).
    pub acknowledge_written: Option<acknowledge::Written>,

    /// The project's acknowledgements, for a machine of a project: never in
    /// a machine's file, taken from the project's as the machine is
    /// assembled ([`crate::project::assemble_every`]), and answering what is
    /// raised at a line of the project's file alone
    /// ([`crate::warnings::said`]).
    pub project_acknowledge: Vec<acknowledge::Acknowledgement>,

    /// How the project's file writes its `acknowledge:`, where it does, as
    /// [`Self::acknowledge_written`] for the machine's.
    pub project_acknowledge_written: Option<acknowledge::Written>,

    /// The name of the project the machine is of, taken from it as the
    /// machine is assembled: what every finding raised at a line of the
    /// project's file names among its facts ([`crate::warnings::Warning::in_the_project`]),
    /// so that an acknowledgement copied with a project's file into another
    /// project answers nothing there.
    pub project: String,

    /// The one machine this configuration is built for, when the build is
    /// given its settings: never in the file, which describes a system and
    /// not a machine ([`crate::machine`]).
    pub machine: Option<crate::machine::Machine>,

    /// The settings a single virtual machine is bound by where its build is
    /// given none, and which the build writes beside its image: derived as
    /// the project is assembled, each network the file binds to no socket on
    /// a card of its own (roadmap M11.8; [`atomos_settings::hardware_address`]).
    /// Never in the file; none for any other machine.
    pub derived_settings: Option<atomos_settings::Settings>,

    /// What owns the machine's links, addresses and routes
    /// ([`crate::machine::Subsystem::of`]): never in the file -- NetworkManager
    /// as a configuration is assembled, the atomos Network Manager only
    /// where `atomos test`'s world asks for its preview (decision 0338), set
    /// before anything of the build reads it.
    pub subsystem: crate::machine::Subsystem,

    /// Where the values a machine of a project takes from the project were
    /// written there, each with the field it is: never in a file, recorded as
    /// the machine is assembled ([`crate::project::assemble_every`]), and what says
    /// that a claim's line is the project file's rather than the machine's.
    pub from_the_project: Vec<crate::project::FromTheProject>,

    /// The instance's own root this machine trusts, where a machine of its
    /// project serves NTS with a certificate of the internal CA: never in a
    /// file, derived as
    /// the project is assembled ([`crate::project::assemble_every`]).
    pub trust: Option<crate::project::Trust>,

    /// The organisation's own authorities this machine trusts for its
    /// project's domain alone, as the project names them: never in a
    /// machine's file, taken from the project's as it is assembled
    /// ([`crate::project::assemble_every`]).
    pub authorities: Vec<crate::project::authorities::Authority>,

    /// The project's tests this machine asks of the others, `machine` naming
    /// it: never in a file, taken from the project's as it is assembled.
    /// Each keeps its `on`, the machine asked, where its kind does not say.
    pub asks: Vec<operator_tests::Test>,

    /// This machine's half of each link between sites it is an end of
    /// (Q-274): never in a file, derived as the project is assembled.
    pub links: Vec<crate::project::LinkEnd>,

    /// Where the machine takes a newer version of itself from, and whose
    /// signature it takes one under (decision 0067): never in a machine's
    /// file, taken from the project's `update` and `administrators` as it is
    /// assembled.
    pub published: Option<update::Published>,

    /// The public half of the project's recovery key (Q-384), where it has
    /// one: never in a machine's file, taken from the project's `recovery`
    /// as it is assembled -- whether or not an administrator of it holds
    /// `full` -- so that every image of the project carries it, and a
    /// machine whose TPM opens its vault has its own key escrowed to it
    /// (decision 0258 as amended 2026-12-24, roadmap M8.48).
    pub recovery: Option<update::RecoveryKey>,

    /// How versions reach the machine (decision 0098, amended by 0100):
    /// the networks its receiver answers on, a choice written where it
    /// applies -- a single machine on a network, of a project that admits
    /// an administrator.
    pub updates: Option<Spanned<update::Updates>>,

    /// The threat feeds the project takes (Q-518, decision 0100): its
    /// `threats`, taken from the project as the machine is assembled, where
    /// it writes one -- which it does where a machine of it resolves
    /// upstream or forwards.
    pub threats: Option<Spanned<Vec<threats::Threat>>>,

    /// Whom the machine's desktop asks where it is (decision 0201): the
    /// project's `location`, taken from the project as the machine is
    /// assembled, where it writes one -- which it does where a machine of it
    /// has a desktop session.
    pub location: Option<Spanned<location::Location>>,

    /// Where the project's telemetry is received (roadmap M7.5): its
    /// `telemetry`, taken from the project as the machine is assembled.
    pub telemetry: Option<Spanned<telemetry::Telemetry>>,

    /// The project's `cryptographic_exceptions` -- each server or site
    /// named for what it allows below atomos's cryptography, acknowledged
    /// -- taken from the project as the machine is assembled: every machine
    /// of it applies them all (decision 0066 as amended).
    pub cryptographic_exceptions: Vec<cryptography::CryptographicException>,

    /// The project's `allowances` -- the names the threat feeds never block
    /// -- taken from the project as the machine is assembled (decision
    /// 0089).
    pub allowances: Vec<dns::Allowance>,

    /// The project's administrators as this machine knows them (decision
    /// 0096, amended 2026-12-23): each admitted one's name, and where the
    /// project's file says they are external. Never in a file, taken from
    /// the project's `administrators` as the machine is assembled.
    pub administrators: Vec<administrators::Appointed>,

    /// The project's `passwords` block, where it writes one: the policy
    /// every password a person of the project chooses is held to (decision
    /// 0270), and where a minimum below the standard is said. Never in a
    /// machine's file, taken from the project as the machine is assembled.
    pub passwords: Option<passwords::Passwords>,

    /// The project's `roles`: what its people may use (Q-356), each to be
    /// held by the people of the Identity groups it is assigned to at run
    /// time. Never in a machine's file, taken from the project as the
    /// machine is assembled, where nothing holds one yet (`unbuilt-roles`).
    pub roles: Vec<roles::Role>,

    /// The project's `brake` block, where it writes one: the velocity
    /// brake's limits each machine counts by (decision 0097), and what the
    /// warnings of a limit raised are said at. Never in a machine's file,
    /// taken from the project as the machine is assembled.
    pub brake: Option<brake::Brake>,

    /// The project's emergency contacts (Q-504): what a duty that reads
    /// like a person's name is warned of at
    /// ([`crate::project::contacts_named_like_people`]). Never in a
    /// machine's file, taken from the project as the machine is assembled.
    pub emergency_contacts: Vec<crate::project::EmergencyContact>,

    /// Who administers the machine's project, for the finding of a sole
    /// owner (decision 0097). Never in a file, taken from the project as the
    /// machine is assembled.
    pub administration: Option<crate::project::administration::Administration>,

    /// How many depend on the machine's project: its sites' people and its
    /// machines, the scale the risk analysis weighs every finding's severity
    /// by (Q-617). Never in a file, taken from the project as the machine is
    /// assembled.
    pub scale: crate::risk::Scale,

    /// The single points of failure of its place the machine depends on,
    /// where the risk analysis finds one in proportion -- each with every
    /// machine of the project that depends on it, so that every one says
    /// the one finding alike (Q-613, Q-617). Never in a file, derived once
    /// every machine is assembled ([`crate::single_points::derived`]).
    pub single_points: Vec<crate::single_points::SinglePoint>,

    /// The router pair this machine is a member of, where it is one
    /// (decision 0128): the pair's name, its partner, and on each network
    /// it provides the virtual address and both members' own. Never in a
    /// file, derived as the project is assembled.
    pub pair: Option<crate::project::Pair>,

    /// What the machine is told of the project's SSH host authority
    /// (decision 0268): the names it is trusted for, this machine's names
    /// and recorded host key, the keys revoked -- never in a file, made as
    /// the machine is assembled -- and the authority's public half and this
    /// machine's certificate, bound by the build from the project's keys.
    pub ssh_hosts: crate::project::SshHosts,

    /// What the machine is to its project's atomos Management Plane (Q-511):
    /// of an image project, the plane's own machine, or a consumer of the
    /// plane another runs. Never in a file, derived as the project is
    /// assembled ([`crate::project::plane`]).
    pub management: crate::project::plane::Management,

    /// The site's Kubernetes cluster this machine is a member of, where it
    /// is one (roadmap M5.1, decision 0148): its network, every member's
    /// address on it and its own. Never in a machine's file, derived from
    /// its site's `cluster` block as the project is assembled.
    pub cluster: Option<crate::project::Cluster>,

    /// Its seat of the sites' agreement group, where it holds one: each
    /// site's member, and its learner, of a project with a plane (decision
    /// 0081 as amended 2026-12-31). Never in a file, derived as the project
    /// is assembled ([`crate::project::sitesgroup`]).
    pub sites_group: Option<crate::project::sitesgroup::SitesGroup>,
}

/// Where a filesystem mounted at one path meets a person's home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Meeting {
    /// Mounted at the home itself.
    At,
    /// Mounted at a directory above it: the home lies on the filesystem,
    /// as every home lies on one mounted at `/home`.
    Above,
    /// Mounted at a directory in it: part of the home lies on the
    /// filesystem.
    Below,
}

/// Where a filesystem mounted at `at` meets `home`: at it, above it or
/// below it -- each a directory boundary, so that `/home/ad` is beside
/// `/home/ada`, and `/` above every path -- or nowhere.
pub(crate) fn meets(at: &str, home: &str) -> Option<Meeting> {
    let under = |path: &str, top: &str| {
        top == "/"
            || path
                .strip_prefix(top)
                .is_some_and(|below| below.starts_with('/'))
    };
    if at == home {
        Some(Meeting::At)
    } else if under(home, at) {
        Some(Meeting::Above)
    } else if under(at, home) {
        Some(Meeting::Below)
    } else {
        None
    }
}

/// Whether a filesystem mounted at one of `paths` holds `person`'s home: at
/// the home or at a directory above it ([`meets`]). A person without a
/// home, a service account, has none held.
fn holds(paths: &[&str], person: &User) -> bool {
    person.home().is_some_and(|home| {
        paths
            .iter()
            .any(|path| matches!(meets(path, &home), Some(Meeting::At | Meeting::Above)))
    })
}

impl Config {
    /// The person whose home is `path`, where it is one: a person `users`
    /// declares, whose home is under [`HOMES`].
    #[must_use]
    pub fn person_at(&self, path: &str) -> Option<&User> {
        self.users
            .iter()
            .find(|user| user.home().as_deref() == Some(path))
    }

    /// Each person whose home a pool's dataset holds, in the order `users`
    /// declares them: a dataset at the home or at a directory above it, as
    /// a dataset at `/home` holds every home. The home the image makes is
    /// hidden under it. Who gives it to the person: a home below a dataset's top,
    /// the start, only where it is not there yet ([`Self::homes_below`]); a
    /// dataset's top that is the home, root's as ZFS makes it, the start,
    /// every time, until roadmap M6.39's dataset homes are made the measured
    /// way ([`Self::dataset_homes`]). The claims of each home say a
    /// departure by name.
    #[must_use]
    pub fn held_homes(&self) -> Vec<&User> {
        let held = self.holding();
        self.users
            .iter()
            .filter(|user| holds(&held, user))
            .collect()
    }

    /// Each person whose home lies below the top of a pool's dataset above
    /// the home, never at it, as a dataset at `/home` holds every home, in
    /// the order `users` declares them: the home is a directory in it,
    /// which the start makes where it is not there yet and leaves as it is
    /// found where it is ([`storage::HOMES_MADE`]).
    #[must_use]
    pub fn homes_below(&self) -> Vec<&User> {
        let held = self.holding();
        self.users
            .iter()
            .filter(|user| holds(&held, user))
            .filter(|user| {
                user.home()
                    .is_some_and(|home| !held.contains(&home.as_str()))
            })
            .collect()
    }

    /// Each person whose home is the top of a dataset a pool declares, in
    /// the order `users` declares them: root's as ZFS makes it, so the start
    /// gives it to its person at every start ([`storage::HOMES_MADE`]) until
    /// roadmap M6.39's dataset homes are made the measured way, by a folder
    /// in a dataset that the service manager makes.
    #[must_use]
    pub fn dataset_homes(&self) -> Vec<&User> {
        let held = self.holding();
        self.users
            .iter()
            .filter(|user| {
                user.home()
                    .is_some_and(|home| held.contains(&home.as_str()))
            })
            .collect()
    }

    /// Where a dataset a pool declares is mounted: the one kind of
    /// filesystem other than the image's that holds a person's home.
    fn holding(&self) -> Vec<&str> {
        self.pools
            .iter()
            .flat_map(|pool| &pool.datasets)
            .map(|dataset| dataset.path.value.as_str())
            .collect()
    }

    /// The first dataset of an encrypted pool that holds a person's home
    /// ([`Self::held_homes`]), in the order the pools and their datasets
    /// are declared: mounted once the pool has its key, after the start's
    /// rules ([`storage::HOMES_MADE`]), so a home at its top stays root's and a home
    /// below it is not made until roadmap M6.39's open item is built -- the
    /// finding `unbuilt-encrypted-home` ([`crate::unbuilt`]).
    #[must_use]
    pub fn encrypted_home(&self) -> Option<&storage::Dataset> {
        self.pools
            .iter()
            .filter(|pool| pool.is_encrypted())
            .flat_map(|pool| &pool.datasets)
            .find(|dataset| {
                self.users
                    .iter()
                    .any(|user| holds(&[dataset.path.value.as_str()], user))
            })
    }

    /// The share of the memory its file cache may take, as a whole number
    /// of hundredths: none on a machine without a pool, which has no file
    /// cache of ZFS's.
    #[must_use]
    pub fn file_cache_percent(&self) -> Option<u8> {
        self.file_cache.as_ref().map(|share| share.value.percent())
    }

    /// Whether anything this machine writes outlives a boot. A property of the
    /// configuration, not of
    /// the delivery (Q-063, Q-114): a configuration with pools is persistent
    /// and one without is stateless, whatever it is delivered as.
    #[must_use]
    pub fn is_persistent(&self) -> bool {
        !self.pools.is_empty()
    }

    /// The wired networks this machine keeps the clients of apart (Q-492):
    /// a `WireGuard` network of its own has no wire, and every packet of
    /// its peers passes this machine already.
    pub fn wires_kept_apart(&self) -> impl Iterator<Item = &Network> {
        self.networks
            .iter()
            .filter(|network| network.keeps_clients_apart() && !self.is_tunnel(network))
    }

    /// The networks this machine provides on a wire -- not a `WireGuard`
    /// tunnel -- each with its static address there, in the order the
    /// configuration declares them: the links its own frames are judged on
    /// (`traffic:encrypted`), and the only ones its reflector takes part in
    /// (decision 0284), so that every reverse name the reflector passes on
    /// is one the classification holds within the link's zones.
    pub fn provided_links(&self) -> impl Iterator<Item = (&Network, networks::Fixed)> {
        self.networks
            .iter()
            .filter(|network| network.role.value == Role::Provider && !self.is_tunnel(network))
            .filter_map(|network| Some((network, network.address.value.fixed()?)))
    }

    /// Whether `network` is a `WireGuard` network of its own: one an access
    /// joins that no wire carries, which is a network with no VLAN (Q-132).
    /// Its interface is the tunnel's, it is bound to no socket, and nothing
    /// hands out its addresses.
    #[must_use]
    pub fn is_tunnel(&self, network: &Network) -> bool {
        network.vlan.is_none()
            && self
                .wireguard
                .iter()
                .any(|access| access.network.value == network.name.value)
    }

    /// Whether `network`'s interface carries Ethernet's frames, each with
    /// its hardware addresses -- a wire, a VLAN on one, a bond, a wireless
    /// network --: never a `PPPoE` session's, whose frames are PPP's, nor a
    /// tunnel's, whose packets are decrypted with no frame around them. The
    /// one reading of it, for the ingress program's attachments
    /// ([`crate::ingress::rule`]), the protection matrix and the boot's
    /// check of a version's own networks ([`Config::checked_at_boot`]).
    #[must_use]
    pub fn carries_frames(&self, network: &Network) -> bool {
        network.pppoe.is_none() && !self.is_tunnel(network)
    }

    /// The VLAN `network` arrives at this machine tagged with, on a VLAN
    /// device of its own -- none where it arrives untagged. A network says
    /// its VLAN, and on a machine whose binding is known, the binding says
    /// whether its socket carries it tagged; one that arrives untagged is
    /// its socket, renamed, and the id is the network's, for the switch, and
    /// nothing on this machine says it.
    #[must_use]
    pub fn tagged_vlan(&self, network: &Network) -> Option<u16> {
        let vlan = network.vlan.as_ref()?.value;
        self.machine
            .as_ref()
            .is_none_or(|machine| machine.tagged.contains(&network.name.value))
            .then_some(vlan)
    }

    /// Whether it provides a network: runs it, hands its addresses out
    /// where it has a pool, answers its names and routes it -- a router.
    #[must_use]
    pub fn provides_a_network(&self) -> bool {
        self.first_provided_network().is_some()
    }

    /// The first network it provides ([`Self::provides_a_network`]): the
    /// one that makes it a router, which a claim of what follows from that
    /// names as its origin.
    #[must_use]
    pub fn first_provided_network(&self) -> Option<&Network> {
        self.networks
            .iter()
            .find(|network| network.role.value == Role::Provider)
    }

    /// The first network atomos serves `service` on here
    /// ([`Network::served`], roadmap M3.172): the one a claim of what
    /// follows from serving it names as its origin.
    #[must_use]
    pub fn first_serving(&self, service: networks::Served) -> Option<&Network> {
        self.networks.iter().find(|network| network.serves(service))
    }

    /// Whether a service of its own -- the person's -- speaks `protocol`, a
    /// protocol by its name, to the clients of `network`: what a network's
    /// DHCP tells them where atomos's own part is left out (roadmap M3.172).
    #[must_use]
    pub fn answers_on(&self, protocol: &str, network: &str) -> bool {
        self.services.iter().any(|service| {
            service
                .speaks
                .iter()
                .any(|spoken| spoken.value.protocol_name() == protocol)
                && service
                    .reachable_from
                    .iter()
                    .any(|reached| reached.value == network)
        })
    }

    /// Whether its resolver answers a network's clients: atomos's DNS
    /// served on a network it provides ([`networks::Served::Dns`]).
    #[must_use]
    pub fn resolves_for_a_network(&self) -> bool {
        self.first_serving(networks::Served::Dns).is_some()
    }

    /// Whether it keeps its domain pointing at its public address (its
    /// `dyndns` block): the program that keeps it is built into its image,
    /// and runs under its own ceiling.
    #[must_use]
    pub fn keeps_its_domain(&self) -> bool {
        self.dyndns.is_some()
    }

    /// Whether it has a desktop session: the atomos Desktop, and its
    /// Manual, are built into its image.
    #[must_use]
    pub fn has_a_desktop(&self) -> bool {
        self.desktop.is_some()
    }

    /// Its vault, where it opens at boot (Q-115, decision 0031): the keyring
    /// opens it before the units it gives secrets start, and gives each the
    /// entries its table names (decision 0033) -- the receiver's key, the
    /// journal shipper's certificate, the backup's keys, a network's secret,
    /// the pools' keys. Its block says whether
    /// ([`vault::Vault::opens_at_boot`]); None where the machine has no
    /// vault, or one that opens later. Whatever is given a secret at boot,
    /// or built for the vault opened then, asks this; the `vault` field
    /// itself answers only what the file holds -- whether something needs
    /// the block, what the project's vault carries for the machine. So
    /// coherence, which accepts any block where a vault is needed and says
    /// it opens at every boot, is to be decided with the first way that
    /// opens later; no way does today.
    #[must_use]
    pub fn vault_opened_at_boot(&self) -> Option<&Spanned<vault::Vault>> {
        self.vault
            .as_ref()
            .filter(|block| block.value.opens_at_boot())
    }

    /// What a version of the machine declares of whom it trusts and how it
    /// brakes (decision 0097), where its project admits an owner who signs
    /// one: the administrators, the recovery key, the limits and the entries
    /// that keep its workloads' data its image carries in `/etc/atomos` --
    /// what the build digests into its `os-release`, and what `atomos
    /// publish` declares. None where nobody signs a version.
    #[must_use]
    pub fn declaration(&self) -> Option<atomos_brake::declaration::Declaration<'_>> {
        let published = self.published.as_ref()?;
        Some(atomos_brake::declaration::Declaration {
            administrators: &published.administrators,
            recovery: self.recovery.as_ref().map(|recovery| &recovery.key),
            limits: &published.brake,
            entries: &published.entries,
        })
    }

    /// Where this machine asks about names (Q-053), derived from its roles,
    /// its addresses and its `dns` block: the one answer the resolver file,
    /// the resolver, the network backend, the decisions and the claims all
    /// read.
    ///
    /// A machine whose resolver a network it provides asks -- atomos's DNS
    /// served there ([`Self::resolves_for_a_network`]) -- asks it too: it
    /// alone knows the names of the networks it serves.
    /// A machine whose `dns` block names the resolvers to ask -- on whatever
    /// networks, however it is addressed on them -- asks them through a
    /// resolver of its own as well, so that what the block says of them
    /// holds: over TLS under the name they prove, and every answer checked
    /// against the root's keys (the owner's answer of 2026-12-22, item 11.8,
    /// amending Q-053: the newest rules win, STD-SEC-59 and Q-634); the
    /// project's names it asks of the project's resolvers
    /// ([`Self::project_zones`]). A machine on a network a machine of its
    /// project runs, that names no resolvers and runs no network, asks the
    /// project's resolvers through a resolver of its own, over TLS under
    /// their names ([`Self::project_resolvers`]; Q-634, D-20261224-0545),
    /// whatever its address there -- where every network that tells it a
    /// resolver is the project's: one that a network of somebody else's
    /// hands a resolver asks that one, as it did. Each reader matches every variant of
    /// [`dns::Resolution`] -- what goes by the resolvers its own resolver
    /// forwards to ([`Self::forwards_to`]) among them. Every other machine
    /// asks what its networks name, and one they name nothing asks nobody.
    #[must_use]
    pub fn resolution(&self) -> dns::Resolution<'_> {
        if let Some(block) = &self.dns {
            return dns::Resolution::Local(dns::Forwarding::Upstream(block));
        }
        if self.resolves_for_a_network() {
            return dns::Resolution::Local(dns::Forwarding::Alone);
        }
        // Every network that hands it a resolver to ask, the project's:
        // none hands it one of somebody else's, which it would no longer
        // ask. A network it is on at a static address tells it its provider
        // (`Told::ByItsProvider`) only where the project runs it. A machine
        // of the project that runs several of its networks is said once, on
        // the first, the rest its `also`.
        let run_by_the_project = |network: &Network| {
            network.named_by.is_some()
                || self
                    .networks
                    .iter()
                    .filter_map(|other| other.named_by.as_ref())
                    .any(|runs| runs.also.contains(&network.name.value))
        };
        let project_s = self
            .networks
            .iter()
            .filter(|network| matches!(network.told(), dns::Told::Handed))
            .all(run_by_the_project);
        if !self.project_resolvers().is_empty() && project_s {
            return dns::Resolution::Local(dns::Forwarding::Project);
        }
        // A network of somebody else's that hands it one: asked as told. A
        // network the project runs beside it tells it nothing of its own
        // here -- its provider's name over TLS comes with M3.196.
        let told = self
            .networks
            .iter()
            .any(|network| matches!(network.told(), dns::Told::Handed));
        if told {
            dns::Resolution::Assigned
        } else {
            dns::Resolution::Absent
        }
    }

    /// The `dns` block whose resolvers this machine's own resolver forwards
    /// to: what the threat feeds' zones, the decisions, the claims of where
    /// it asks upstream, the world a test stands for and the advisories go
    /// by. None where it runs no resolver, or one that forwards nowhere.
    #[must_use]
    pub fn forwards_to(&self) -> Option<&Spanned<dns::Dns>> {
        match self.resolution() {
            dns::Resolution::Local(dns::Forwarding::Upstream(block)) => Some(block),
            dns::Resolution::Local(dns::Forwarding::Alone | dns::Forwarding::Project)
            | dns::Resolution::Assigned
            | dns::Resolution::Absent => None,
        }
    }

    /// The address a member of a cluster's pods ask about names (roadmap
    /// M5.245): its own on the cluster's network, where its own resolver
    /// answers them -- a pod reaches no other address of the machine's --
    /// as it forwards its own questions. None where the machine is no
    /// member, or runs no resolver of its own: its pods are given nobody to
    /// ask, never the resolver its networks name -- which a pod would ask
    /// in the clear, from beyond the member -- until the member asks that
    /// one through a resolver of its own too (Q-053 as amended on
    /// 2026-12-22, roadmap M3.196).
    #[must_use]
    pub fn pods_resolver(&self) -> Option<&str> {
        let cluster = self.cluster.as_ref()?;
        match self.resolution() {
            dns::Resolution::Local(_) => Some(cluster.address.as_str()),
            dns::Resolution::Assigned | dns::Resolution::Absent => None,
        }
    }

    /// The zones of the project's names this machine's own resolver asks
    /// the project's resolvers for (the owner's answer of 2026-12-22, item
    /// 11.8): where it runs one and is on networks machines of its project
    /// run, the instance's domain -- of every such machine, each answering
    /// the names of its own networks -- and each such network's reverse
    /// zones, of the machine that runs it. A machine that provides networks
    /// of its own and joins another's asks so too, and so does one with no
    /// way out (Q-268), whose resolver refuses every other name. None where
    /// it asks what its networks name, which is the project's resolver
    /// itself.
    #[must_use]
    pub fn project_zones(&self) -> Vec<dns::ProjectZone> {
        if !matches!(self.resolution(), dns::Resolution::Local(_)) {
            return Vec::new();
        }
        // Each network this machine is on that a machine of the project
        // runs, with that one's resolver where it serves the network's DNS
        // (roadmap M3.172): told on the first of its networks alone, and
        // the rest named there.
        let asked: Vec<(&Network, dns::ProjectResolver)> = self
            .networks
            .iter()
            .filter_map(|network| Some((network, network.named_by.as_ref()?.asked()?)))
            .flat_map(|(network, resolver)| {
                let also = network.named_by.iter().flat_map(|runs| &runs.also);
                std::iter::once(network)
                    .chain(also.filter_map(|also| {
                        self.networks.iter().find(|other| other.name.value == *also)
                    }))
                    .map(move |network| (network, resolver.clone()))
            })
            .collect();
        let mut zones: Vec<dns::ProjectZone> = Vec::new();
        if let (Some(domain), Some((first, _))) = (&self.domain, asked.first()) {
            let mut resolvers: Vec<dns::ProjectResolver> = Vec::new();
            for (_, resolver) in &asked {
                if !resolvers.contains(resolver) {
                    resolvers.push(resolver.clone());
                }
            }
            zones.push(dns::ProjectZone {
                zone: domain.value.clone(),
                resolvers,
                network: first.name.value.clone(),
            });
        }
        for (network, resolver) in asked {
            let reverse = network
                .inward_subnet()
                .and_then(|subnet| networks::parse_cidr(&subnet))
                .map_or_default(dns::reverse_zones);
            // The networks do not overlap, and their zones hold their own
            // addresses' names alone: no zone is asked twice.
            zones.extend(reverse.into_iter().map(|zone| dns::ProjectZone {
                zone,
                resolvers: vec![resolver.clone()],
                network: network.name.value.clone(),
            }));
        }
        zones
    }

    /// The project's resolvers a machine that names none and runs no
    /// network asks every name of ([`dns::Forwarding::Project`]): the
    /// machine of its project that runs each network it is on and serves its
    /// DNS (roadmap M3.172), by its address there and the name its
    /// certificate proves over TLS, each once, in the order of the networks.
    /// None where no machine of the project runs a network it is on and
    /// serves its DNS.
    #[must_use]
    pub fn project_resolvers(&self) -> Vec<dns::ProjectResolver> {
        let mut out: Vec<dns::ProjectResolver> = Vec::new();
        for asked in self
            .networks
            .iter()
            .filter_map(|network| network.named_by.as_ref()?.asked())
        {
            if !out.contains(&asked) {
                out.push(asked);
            }
        }
        out
    }

    /// The interface an access's tunnel is (Q-132): the network's own, for a
    /// network of the VPN's own; for a network with a wire, the one beside
    /// the wire's ([`beside_the_wire`]).
    #[must_use]
    pub fn tunnel_of(&self, access: &wireguard::WireGuard) -> String {
        let network = &access.network.value;
        let own = self
            .networks
            .iter()
            .any(|declared| declared.name.value == *network && self.is_tunnel(declared));
        if own {
            network.clone()
        } else {
            beside_the_wire(network)
        }
    }

    /// The tunnel beside a network with a wire, where an access joins it:
    /// the interface its peers are on, which reaches what the wire's clients
    /// reach and is reached as they are (Q-017). None for every other
    /// network, a network of the VPN's own included -- its interface is the
    /// tunnel itself.
    #[must_use]
    pub fn beside(&self, network: &Network) -> Option<String> {
        let joined = self
            .wireguard
            .iter()
            .any(|access| access.network.value == network.name.value);
        (joined && !self.is_tunnel(network)).then(|| beside_the_wire(&network.name.value))
    }

    /// The interfaces `network` is on this machine: its own, which bears
    /// its name, and the tunnel beside it where a `WireGuard` access joins
    /// it ([`Config::beside`]) -- whose peers are the network's clients,
    /// and so reach what the wire's clients reach (Q-017, Q-132). The one
    /// answer for every reader of it: the firewall's openings, and the
    /// sockets a service listens on a network's interfaces alone with.
    #[must_use]
    pub fn interfaces(&self, network: &str) -> Vec<networks::Interface> {
        let beside = self
            .networks
            .iter()
            .filter(|declared| declared.name.value == network)
            .find_map(|declared| self.beside(declared));
        std::iter::once(networks::Interface {
            name: network.to_owned(),
            wired: true,
        })
        .chain(beside.map(|name| networks::Interface { name, wired: false }))
        .collect()
    }

    /// Every `WireGuard` tunnel's interface on this machine: each access's
    /// ([`Config::tunnel_of`]) and each link's between sites (Q-274), in that
    /// order. What a tunnel carries is routed asymmetrically by its nature,
    /// so each filters by reverse path loosely.
    #[must_use]
    pub fn tunnels(&self) -> Vec<String> {
        self.tunnelled()
            .into_iter()
            .map(|carried| carried.interface)
            .collect()
    }

    /// Every tunnel of this machine with the prefixes it carries: each
    /// `WireGuard` tunnel of the project's, in the order of
    /// [`Config::tunnels`], and then, on a member of a cluster, its pods'
    /// tunnel. The one list the firewall's refusal of each tunnel's prefixes
    /// on every other link is written from, and a project tunnel's routes in
    /// its own table and its rule (attack-r7-1). A network of the VPN's own
    /// carries its network's prefix, which holds its peers' addresses; a
    /// tunnel beside a wire each peer's address alone, the wire's prefix
    /// being the wire's; a link between sites the networks the other end
    /// provides; the pods' tunnel, flannel's `wireguard-native` between the
    /// members, the cluster's pods' range ([`crate::project::POD_PREFIX`]),
    /// which also leaves by the member's own pods' bridge and their own
    /// interfaces. Flannel routes that range in `main` itself, where a
    /// lease's narrower route would win: the firewall's refusal is what
    /// holds it (the coordinator's ruling of 2026-12-30, form (c); the switch
    /// to the atomos Network Manager restores the routing). Never a
    /// default: no tunnel carries one, so no route of a tunnel's table is
    /// one a rule's `suppress_prefixlength 0` would pass over.
    #[must_use]
    pub fn carried(&self) -> Vec<networks::Carried> {
        let mut carried = self.tunnelled();
        if self.cluster.is_some() {
            carried.push(networks::Carried {
                interface: crate::project::POD_TUNNEL.to_owned(),
                prefixes: vec![crate::project::POD_PREFIX],
                beside: vec![
                    crate::project::POD_BRIDGE.to_owned(),
                    format!("{}*", crate::project::POD_INTERFACE_PREFIX),
                ],
            });
        }
        carried
    }

    /// The routing table of this machine's tunnel `interface` and the
    /// priority of the rule that asks it, by its place among the project's
    /// tunnels of this machine ([`Config::tunnelled`]) as both writers of
    /// its routing place it (`atomos_network_plan::tunnel_routing`). None
    /// for an interface that is no such tunnel's, and for one past the
    /// thousand a machine's rules have room for, which the profiles refuse.
    #[must_use]
    pub fn tunnel_routing(&self, interface: &str) -> Option<(u32, u32)> {
        let tunnels = self.tunnelled();
        let place = atomos_network_plan::tunnel_place(
            tunnels.iter().map(|tunnel| tunnel.interface.as_str()),
            interface,
        )?;
        atomos_network_plan::tunnel_routing(place)
    }

    /// Every `WireGuard` tunnel of the project's on this machine, with the
    /// prefixes it carries ([`Config::carried`]), in the order of
    /// [`Config::tunnels`]: the tunnels whose routes are in a table of their
    /// own, asked before every table a lease's route can be in -- what a
    /// lease aiming routes past them leaves alone, as the pods' tunnel's,
    /// held by the firewall alone, it does not.
    #[must_use]
    pub fn tunnelled(&self) -> Vec<networks::Carried> {
        let accesses = self.wireguard.iter().map(|access| {
            let interface = self.tunnel_of(access);
            let own = self.networks.iter().find(|network| {
                network.name.value == access.network.value && self.is_tunnel(network)
            });
            let prefixes = match own {
                Some(network) => network
                    .address
                    .value
                    .fixed()
                    .map(networks::Fixed::network)
                    .into_iter()
                    .collect(),
                // A peer's address that is no IPv4 address is refused by the
                // coherence check (`coherence::wireguard`) before anything
                // is written of it, so none is passed over here.
                None => access
                    .peers
                    .value
                    .iter()
                    .filter_map(|peer| peer.address.value.parse::<std::net::Ipv4Addr>().ok())
                    .map(|address| atomos_ip_address::Prefix::host(address.into()))
                    .collect(),
            };
            networks::Carried {
                interface,
                prefixes,
                beside: Vec::new(),
            }
        });
        let links = self.links.iter().map(|link| networks::Carried {
            interface: link.name.clone(),
            // Written by the project's reading from each far network's typed
            // address (`project::links`), so each reads back.
            prefixes: link
                .peer
                .carries
                .iter()
                .filter_map(|carried| carried.range.parse::<atomos_ip_address::Prefix>().ok())
                .map(atomos_ip_address::Prefix::network)
                .collect(),
            beside: Vec::new(),
        });
        accesses.chain(links).collect()
    }

    /// The pool this machine keeps its device vault on (Q-128): the one
    /// that holds its state ([`Config::state_holder`]), where its vault opens
    /// at boot ([`Config::vault_opened_at_boot`]) -- the keyring that
    /// opens it is what keeps it. None for a stateless machine, and for one
    /// with no vault.
    #[must_use]
    pub fn device_vault_pool(&self) -> Option<&storage::Pool> {
        self.state_holder()
            .filter(|_| self.vault_opened_at_boot().is_some())
    }

    /// Whether this machine forwards packets, and so says so to the kernel:
    /// it runs a network of its own -- a router -- or is a member of a
    /// cluster, which forwards between its pods, the pods' tunnel and the
    /// cluster's network (decision 0148). One that only joins other
    /// people's networks, and runs no pods, is not a router nobody asked
    /// for.
    #[must_use]
    pub fn forwards(&self) -> bool {
        self.cluster.is_some() || self.provides_a_network()
    }

    /// The kernel settings a member of a cluster runs with, each its key and
    /// its value ([`Config::cluster_sysctls`]).
    pub const CLUSTER_SYSCTLS: [(&'static str, &'static str); 7] = [
        ("vm.overcommit_memory", "1"),
        ("vm.panic_on_oom", "0"),
        ("kernel.panic_on_oops", "1"),
        ("kernel.keys.root_maxkeys", "1000000"),
        ("kernel.keys.root_maxbytes", "25000000"),
        ("vm.nr_hugepages", "0"),
        ("vm.nr_overcommit_hugepages", "0"),
    ];

    /// The keys of [`Config::CLUSTER_SYSCTLS`] alone, in their order.
    pub const CLUSTER_SYSCTL_KEYS: [&'static str; 7] = {
        let mut keys = [""; 7];
        let mut at = 0;
        while at < keys.len() {
            keys[at] = Self::CLUSTER_SYSCTLS[at].0;
            at += 1;
        }
        keys
    };

    /// The sysctls a member of a cluster sets beside every machine's
    /// (decision 0148): what the kubelet holds the kernel to and is not let
    /// change itself (`protect-kernel-defaults`, CIS Kubernetes 4.2.6) --
    /// memory overcommitted, as a container's runtime expects; the OOM
    /// killer, never a panic, for a container out of memory; an oops a
    /// panic, which the machine starts again from ten seconds after
    /// (`kernel.panic`, every machine's); and room in root's keyring for a
    /// key each container's runtime asks. And no huge page, reserved or
    /// overcommitted: a member's kernel has no `hugetlb` controller
    /// (`crate::project::UNMANAGED_CONTROLLER`, roadmap M5.180), so no
    /// control group could bound a pod's huge pages, and none is there to
    /// take -- the image says so in the file sysctl reads last, where no
    /// configuration can write (a copy into a `sysctl.d` directory or onto
    /// `/etc/sysctl.conf` is refused on every machine). Nothing for any
    /// other machine.
    #[must_use]
    pub fn cluster_sysctls(&self) -> &'static [(&'static str, &'static str)] {
        if self.cluster.is_none() {
            return &[];
        }
        &Self::CLUSTER_SYSCTLS
    }

    /// Whether this machine hands addresses out: a network it serves with a
    /// pool of addresses, which Kea serves.
    #[must_use]
    pub fn hands_out_addresses(&self) -> bool {
        self.handing_out().next().is_some()
    }

    /// The networks this machine hands addresses out on: each it serves
    /// with a pool of addresses, each by a Kea of its own.
    pub fn handing_out(&self) -> impl Iterator<Item = &Network> {
        self.networks
            .iter()
            .filter(|network| network.serves(networks::Served::Dhcp))
    }

    /// The pool this machine keeps its journal on (Q-136): the one that
    /// holds its state ([`Config::state_holder`]). None for a stateless
    /// machine, whose journal is in memory.
    #[must_use]
    pub fn journal_pool(&self) -> Option<&storage::Pool> {
        self.state_holder()
    }

    /// The pool that holds the machine's own state -- its journal, its
    /// device vault, what its services keep (decision 0100): its one pool,
    /// and of several, the one that says `holds: [state]`, which a machine of
    /// several pools writes on one. None without a pool.
    #[must_use]
    pub fn state_holder(&self) -> Option<&storage::Pool> {
        match self.pools.as_slice() {
            [only] => Some(only),
            pools => pools.iter().find(|pool| pool.holds(storage::Holds::State)),
        }
    }

    /// Whether this machine ships its journal to the project's telemetry
    /// receiver (roadmap M7.5): its project names one, its vault opens at
    /// boot -- the keyring gives the shipper the certificate the machine
    /// proves who it is with -- and it is no class's machine, whose machines
    /// would share one certificate between them, so that one machine stolen
    /// would give every other away (M18.10 ends that).
    #[must_use]
    pub fn ships_its_journal(&self) -> bool {
        self.telemetry.is_some()
            && self.domain.is_some()
            && self.device_of().is_none()
            && self.vault_opened_at_boot().is_some()
    }

    /// The networks this machine is a client of whose provider keeps their
    /// clients apart (Q-492), each with the provider's address there, which
    /// the project tells it: what `atomos-node observe-isolation` watches
    /// for a device that reaches this machine directly (research
    /// network-isolation §6.1, roadmap M5.74). None outside a project,
    /// where no provider is known.
    #[must_use]
    pub fn observed_apart(&self) -> Vec<(&networks::Network, &str)> {
        self.networks
            .iter()
            .filter(|network| network.kept_apart_by_its_provider)
            .filter_map(|network| {
                let provider = network.named_by.as_ref()?;
                Some((network, provider.address.as_str()))
            })
            .collect()
    }

    /// The ways out whose address a DHCP lease hands them, in the order of
    /// [`Self::ways_out`], each with every tunnel's carried prefixes
    /// ([`Self::carried`]): what `atomos-node observe-overlap` watches for a
    /// network, numbered by the lease, that overlaps what a tunnel carries
    /// (attack-r7-1). None where the machine has no such way out, or no
    /// tunnel that carries anything: the network a fixed address names is
    /// the configuration's, which says it.
    #[must_use]
    pub fn observed_for_overlap(
        &self,
    ) -> Option<(Vec<&networks::Network>, Vec<networks::Carried>)> {
        let leased: Vec<&networks::Network> = self
            .ways_out()
            .into_iter()
            .filter(|network| network.address.value == networks::Addressing::Dhcp)
            .collect();
        let carried: Vec<networks::Carried> = self
            .carried()
            .into_iter()
            .filter(|tunnel| !tunnel.prefixes.is_empty())
            .collect();
        (!leased.is_empty() && !carried.is_empty()).then_some((leased, carried))
    }

    /// How many days the journal keeps an entry: the security evidence's
    /// period, as the project's `retention` says (decision 0160).
    #[must_use]
    pub fn journal_keeps(&self) -> u64 {
        self.retention.security_evidence.days
    }

    /// The administrators who push a version to this machine (decision
    /// 0098): the project's, where a network reaches its receiver
    /// ([`Config::pushed_from`]) and it is a single machine. A class's
    /// machines would answer with one key between them, which a stolen one
    /// would give away for all, and so run no receiver until each has a key
    /// of its own (`unbuilt-receiver`).
    #[must_use]
    pub fn pushed(&self) -> Option<&update::Published> {
        self.published
            .as_ref()
            .filter(|_| self.device_of().is_none() && !self.pushed_from().is_empty())
    }

    /// The networks `updates.reachable_from` names, where the machine's
    /// file writes `updates`.
    #[must_use]
    pub fn reachable_from(&self) -> Option<&Spanned<Vec<Spanned<String>>>> {
        self.updates
            .as_ref()
            .map(|updates| &updates.value.reachable_from)
    }

    /// The networks an administrator's `atomos publish` reaches this
    /// machine's receiver from (decision 0098, amended by 0100):
    /// `updates.reachable_from`, a choice written where it applies; none
    /// where it does not. One list for the openings, the claims and whether
    /// a receiver runs at all.
    #[must_use]
    pub fn pushed_from(&self) -> Vec<&str> {
        self.reachable_from().map_or_else(Vec::new, |written| {
            written
                .value
                .iter()
                .map(|network| network.value.as_str())
                .collect()
        })
    }

    /// The networks the boot's check of a version's own networks asks
    /// NetworkManager about (REQ-UPDATE-247, `atomos-update networks
    /// held`): each network an administrator reaches the machine on --
    /// `ssh.reachable_from` -- or pushes its versions over --
    /// [`Config::pushed_from`] -- that the machine binds to a card, in the
    /// networks' order; never a `PPPoE` session or a `WireGuard` network,
    /// which no card carries under its name ([`Config::carries_frames`]).
    /// A version that cannot bring these up could be neither administered
    /// nor updated again.
    #[must_use]
    pub fn checked_at_boot(&self) -> Vec<&str> {
        let administered: Vec<&str> = self.ssh.as_ref().map_or_else(Vec::new, |ssh| {
            ssh.reachable_from
                .value
                .iter()
                .map(|network| network.value.as_str())
                .collect()
        });
        let pushed = self.pushed_from();
        self.networks
            .iter()
            .filter(|network| self.carries_frames(network))
            .map(|network| network.name.value.as_str())
            .filter(|name| administered.contains(name) || pushed.contains(name))
            .filter(|name| {
                self.machine.as_ref().is_some_and(|machine| {
                    machine.binds(name) && !machine.hardware_of(name).is_empty()
                })
            })
            .collect()
    }

    /// Whether versions reach this single machine by an installation medium
    /// alone (decision 0098): its project admits an administrator, and no
    /// network reaches its receiver -- its file says none, or it is on no
    /// network at all. A class runs no receiver whatever is written, which
    /// [`crate::unbuilt`] says, and is not by stick alone by choice.
    #[must_use]
    pub fn by_stick_alone(&self) -> bool {
        self.published.is_some() && self.device_of().is_none() && self.pushed_from().is_empty()
    }

    /// Whether this machine's receiver runs (decision 0098): versions are
    /// pushed to it, and its vault opens at boot, which gives the receiver
    /// the key its project made for it, the one `atomos publish` takes it
    /// by. A machine with none has nothing to give: there, no receiver
    /// runs, and versions reach the machine by its stick.
    #[must_use]
    pub fn receives_pushes(&self) -> bool {
        self.pushed().is_some() && self.vault_opened_at_boot().is_some()
    }

    /// The backup this machine's image carries (Q-454): the project's,
    /// where its vault, opened at boot ([`Config::vault_opened_at_boot`]),
    /// gives the backup's units their keys. Without one nothing of the
    /// backup is written, as nothing would give them one.
    #[must_use]
    pub fn backup_carried(&self) -> Option<&backup::Backup> {
        self.backup
            .as_ref()
            .filter(|_| self.vault_opened_at_boot().is_some())
    }

    /// The units whose run defers a `PPPoE` session's renewal (roadmap
    /// M21.33, research pppoe-experience section 4.2), each once, from the
    /// facts and the names the units are written by: as a machine backed
    /// up, each pool's snapshot on its timer, the run of its backup the
    /// hub's pull follows; as a hub, each machine's pull; where versions
    /// are pushed to it, the receiver that relays a push to the slot it is
    /// written into for as long as it lasts. No unit replicates a pool or a
    /// dataset to another machine, so none is a replication's.
    #[must_use]
    pub fn vetoes(&self) -> Vec<atomos_network_plan::Veto> {
        use atomos_network_plan::{Veto, Work};
        let veto = |work: Work, unit: String| Veto { work, unit };
        let mut vetoes = Vec::new();
        if let Some(backup) = self.backup_carried() {
            if backup.to.is_some() {
                vetoes.extend(
                    self.pools
                        .iter()
                        .map(|pool| veto(Work::Backup, backup::snapshot_unit(&pool.name.value))),
                );
            }
            if let Some(holding) = &backup.holding {
                vetoes.extend(
                    holding
                        .sources
                        .iter()
                        .map(|source| veto(Work::Backup, backup::pull_unit(&source.name))),
                );
            }
        }
        if self.receives_pushes() {
            vetoes.push(veto(Work::Update, update::RECEIVER.to_owned()));
        }
        vetoes
    }

    /// Whether this machine keeps its SSH host key sealed to its TPM on the
    /// ESP (decision 0065): SSH on, and no device vault on a pool to keep
    /// it in. Such a machine's SSH step lays decision 0065's barrier, which
    /// the vault's units the TPM opens then share rather than write again.
    #[must_use]
    pub fn seals_its_host_key(&self) -> bool {
        self.ssh.is_some() && self.device_vault_pool().is_none()
    }

    /// Whether this machine needs a vault for its SSH host key (Q-128): SSH
    /// is on and the machine has a pool, whose device vault is where it
    /// keeps the key -- a vault opened at boot. Every machine's key outlives a
    /// boot: one without a pool seals it to its TPM instead (decision 0065).
    #[must_use]
    pub fn needs_a_vault_for_its_host_key(&self) -> bool {
        self.ssh.is_some() && self.is_persistent()
    }

    /// The machine's host name: the one the build is given for its machine
    /// ([`crate::machine`]), a class's ([`Config::hostname`]), or its name in
    /// the project, which it follows from.
    ///
    /// One answer for everything that writes or claims it -- `/etc/hostname`,
    /// the resolver's own records, the claims -- because two that derived it
    /// differently would check an image against a name it was never given.
    #[must_use]
    pub fn host_name(&self) -> &str {
        if let Some(machine) = &self.machine {
            return &machine.hostname;
        }
        self.hostname
            .as_ref()
            .map_or(self.name.value.host_name(), |hostname| {
                hostname.value.as_str()
            })
    }

    /// The name the project file knows it by, as [`crate::project::Entry::known_as`]
    /// says it of its entry: a member of a router pair by its pair's
    /// (decision 0128), any other machine by its own -- what an allowance's
    /// `machines` names.
    #[must_use]
    pub fn known_as(&self) -> &str {
        self.pair
            .as_ref()
            .map_or(self.name.value.as_reference(), |pair| pair.name.as_str())
    }

    /// The name the networks it provides know it by: its pair's, where it
    /// is a member of one (decision 0128), whose virtual address their
    /// clients are told -- or its own host name.
    #[must_use]
    pub fn served_host(&self) -> &str {
        self.pair
            .as_ref()
            .map_or_else(|| self.host_name(), |pair| pair.name.as_str())
    }

    /// The address the clients of `network` are told is their router,
    /// resolver and clock, without its prefix length: its pair's virtual one
    /// there, where it is a member of a pair, or its own -- none where it
    /// has no address written, which no network it serves lacks.
    #[must_use]
    pub fn served_address(&self, network: &networks::Network) -> Option<String> {
        match self
            .pair
            .as_ref()
            .and_then(|pair| pair.on(&network.name.value))
        {
            Some(shared) => Some(shared.address.clone()),
            None => network
                .address
                .value
                .fixed()
                .map(|fixed| fixed.host().to_string()),
        }
    }

    /// Each network a member of a pair hands addresses out on, as it shares
    /// it (decision 0128): where its DHCP server fails over with its
    /// partner's. None on a machine of no pair, and none of a network
    /// without a pool, where no DHCP server runs.
    pub fn failovers(&self) -> impl Iterator<Item = &crate::project::Shared> {
        self.pair.iter().flat_map(|pair| {
            pair.networks.iter().filter(|shared| {
                self.networks.iter().any(|there| {
                    there.name.value == shared.network && there.serves(networks::Served::Dhcp)
                })
            })
        })
    }

    /// What a class's machine is called before the digits it fills from its
    /// machine ID at boot (Q-273): none where the machine is a single one.
    #[must_use]
    pub fn device_of(&self) -> Option<&str> {
        self.host_name().strip_suffix(crate::project::DEVICE)
    }

    /// The network the internet reaches into, the public address's, if the
    /// machine has one (Q-330): of several, the one its ways out take first
    /// (Q-272), where the address it is reached at is while that one is up.
    #[must_use]
    pub fn exposed_network(&self) -> Option<&Network> {
        self.ways_out()
            .into_iter()
            .find(|network| network.marked_exposed().is_some())
    }

    /// Whether the internet reaches into the network called `name`: the
    /// machine's one such network, or one of several ways out (Q-272).
    #[must_use]
    pub fn is_exposed(&self, name: &str) -> bool {
        self.networks
            .iter()
            .any(|network| network.name.value == name && network.marked_exposed().is_some())
    }

    /// Its ways out, the networks of somebody else's the internet is behind
    /// (Q-330), in the order its default route takes them (Q-272): by their
    /// `priority`, the first first -- a machine with one has no priority to
    /// say, and one with several says each.
    #[must_use]
    pub fn ways_out(&self) -> Vec<&Network> {
        let mut out: Vec<&Network> = self
            .networks
            .iter()
            .filter(|network| network.is_way_out())
            .collect();
        out.sort_by_key(|network| network.priority.as_ref().map(|priority| priority.value));
        out
    }

    /// Whether it goes out by several networks, each with its priority
    /// (Q-272): one failing, the next takes over.
    #[must_use]
    pub fn multi_wan(&self) -> bool {
        self.ways_out().len() > 1
    }

    /// Where a `WireGuard` peer reaches this machine from the internet
    /// (Q-158): the instance's `domain`, which `dyndns` keeps pointing here --
    /// unless it is one of the [`SPECIAL_USE`] names, which nothing on the
    /// internet answers -- else the exposed network's address where it is
    /// fixed; none where neither says.
    #[must_use]
    pub fn reached_at(&self) -> Option<String> {
        if let Some(domain) = self
            .domain
            .as_ref()
            .filter(|domain| !special_use(&domain.value))
        {
            return Some(domain.value.clone());
        }
        let written = self.exposed_network()?.address.value.fixed()?;
        Some(written.host().to_string())
    }
}

impl Config {
    /// How many disks carry the machine's boot region ([`boot::level`]).
    #[must_use]
    pub fn boot_level(&self) -> atomos_hardware::roles::Level {
        boot::level(self.boot.as_ref(), self.target.value)
    }

    /// Check that the configuration describes a system that could exist.
    ///
    /// Two levels, in order: every declaration on its own terms, then the file
    /// as a whole (master prompt section 24).
    ///
    /// # Errors
    ///
    /// Returns the first [`Error::Invalid`] or
    /// [`Error::Contradiction`] found, naming every line involved and
    /// what to do about it.
    pub fn validate(&self, path: &str) -> Result<(), Error> {
        if let Some(description) = &self.description {
            validate_description(path, description)?;
        }
        self.validate_identity(path)?;
        packages::validate(path, &self.packages)?;
        files::validate(path, &self.files)?;
        operator_tests::validate(path, &self.tests)?;
        services::validate(path, self)?;
        users::validate(path, &self.users)?;
        bonds::validate(path, &self.bonds)?;
        // A network an access names may be a tunnel of its own, which has no
        // VLAN: what makes it one is the access.
        let tunnels: Vec<&str> = self
            .wireguard
            .iter()
            .map(|access| access.network.value.as_str())
            .collect();
        networks::validate(path, &self.networks, &self.bonds, &tunnels)?;
        hardware::validate(path, &self.hardware)?;
        vm::validate(path, &self.pools)?;
        if let Some(dns) = &self.dns {
            dns::validate(path, dns)?;
        }
        firewall::validate(path, &self.firewall, &self.networks)?;
        if let Some(domain) = &self.domain {
            validate_domain(path, domain)?;
        }
        boot::validate(path, self.boot.as_ref(), &self.target)?;
        storage::validate(path, &self.pools)?;
        if let Some(ssh) = &self.ssh {
            ssh::validate(path, ssh)?;
        }
        wireguard::validate(path, &self.wireguard)?;
        if let Some(dyndns) = &self.dyndns {
            dyndns::validate(path, dyndns)?;
        }
        if let Some(kiosk) = &self.kiosk {
            kiosk::validate(path, &kiosk.value)?;
        }
        if let Some(desktop) = &self.desktop {
            desktop::validate(path, desktop)?;
        }
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics::validate(path, diagnostics)?;
        }

        // Level two runs only once every declaration is valid on its own
        // terms. Looking for contradictions between values that are themselves
        // wrong produces confident nonsense.
        crate::coherence::validate(path, self)?;

        // Last, what no block builds yet: refused only once everything the
        // file says of it holds, so that a value wrong on its own terms is
        // told as that first.
        storage::not_built(path, &self.pools)?;

        Ok(())
    }
}

/// A description is a line of `machine-info`, so it is one line: a newline in
/// it would end the value and start a line nobody wrote.
pub(crate) fn validate_description(path: &str, description: &Spanned<String>) -> Result<(), Error> {
    one_line(
        path,
        text::TextField::Description,
        description,
        "it becomes the name a person sees for this machine, in machine-info; write it on one \
         line",
    )
}

/// The field of text `field`, read ([`text::read`]), and one line, refused
/// at it otherwise -- a line break makes two lines, and a tab or another
/// control character is no text a person reads -- with `remedy` saying
/// where the line goes.
///
/// # Errors
///
/// [`Error::Invalid`] at the text.
pub(crate) fn one_line(
    path: &str,
    field: text::TextField,
    written: &Spanned<String>,
    remedy: &str,
) -> Result<(), Error> {
    let value = text::read(path, field, written)?;
    if !value.chars().any(char::is_control) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(written),
        field: field.word().to_owned(),
        problem: one_line_or_not(value).to_owned(),
        expected: field.expected(),
        found: format!("{value:?}"),
        remedy: remedy.to_owned(),
    }
    .at())
}

/// The names set aside for use inside a network, which no resolver on the
/// internet answers, and so never a way in from it: `home.arpa` for a home
/// (RFC 8375), `local` for multicast DNS (RFC 6762), `internal` for a
/// private network (ICANN, 2024), and `localhost`, `test`, `invalid` and
/// `example` (RFC 6761, RFC 2606). A domain under one of them names the
/// instance inside, and a device outside is pointed somewhere else.
pub const SPECIAL_USE: &[&str] = &[
    "home.arpa",
    "local",
    "internal",
    "localhost",
    "test",
    "invalid",
    "example",
];

/// Whether `domain` is one of the [`SPECIAL_USE`] names or under one.
#[must_use]
pub fn special_use(domain: &str) -> bool {
    SPECIAL_USE.iter().any(|name| {
        domain == *name
            || domain
                .strip_suffix(name)
                .is_some_and(|above| above.ends_with('.'))
    })
}

/// A fully qualified domain name: dot-separated labels, at most 253 characters.
///
/// There is exactly one per instance, and it is the same name inside and out —
/// either a local FQDN or a public one. A machine that answers to two
/// different names depending on where you ask from is a machine nobody can
/// write a certificate for.
pub(crate) fn validate_domain(path: &str, domain: &Spanned<String>) -> Result<(), Error> {
    let value = &domain.value;
    if atomos_dns::name::lower_case_host_labels(value).is_some_and(|labels| labels >= 2) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(domain),
        field: "domain".to_owned(),
        problem: "not a fully qualified domain name".to_owned(),
        expected: "at least two dot-separated labels, such as office.example.com or gw.local"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "one name, used inside and out. A single label would resolve differently \
                 depending on the resolver's search list"
            .to_owned(),
    }
    .at())
}

/// An HTTPS URL with a host and nothing in it the service writes itself,
/// as atomos-uri's one reader of URI references read it: no user, no
/// password, no port 0 and -- where `query` is false -- no query: dyndns2's
/// update and `address_from`, and the telemetry receiver's address. Its
/// host is a host name or an IPv4 address; an IPv6 literal, read as one, is
/// refused (IPv4 only, Q-570). A fragment, which no request sends, is not
/// judged.
pub(crate) fn https_url(url: &atomos_uri::Written, query: bool) -> bool {
    let Some(reference) = url.reference() else {
        return false;
    };
    let Some(authority) = reference.authority() else {
        return false;
    };
    reference.scheme() == Some("https")
        && authority.userinfo().is_none()
        && authority.port() != Some(0)
        && (query || reference.query().is_none())
        && match authority.host() {
            Some(atomos_uri::Host::Name(name)) => atomos_dns::name::is_host_name(name.as_str()),
            Some(atomos_uri::Host::V4(_)) => true,
            Some(atomos_uri::Host::V6(_)) | None => false,
        }
}

/// An absolute, normalised path inside the image.
///
/// Shared by every block that names one, because a path that needs
/// normalising is a path the reader and the system can disagree about, and
/// disagreeing about that in two different ways would be worse.
pub(crate) fn validate_absolute_path(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), Error> {
    let text = &value.value;
    let ok = text.starts_with('/')
        && !text.contains("//")
        && !text
            .split('/')
            .any(|part| part == "." || part == ".." || part.len() > 255)
        && (text == "/" || !text.ends_with('/'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: "not a usable absolute path".to_owned(),
        expected: "an absolute, normalised path such as /etc/motd".to_owned(),
        found: format!("{text:?}"),
        remedy: "no relative paths, no `.` or `..`, no doubled or trailing slash, no name of \
                 more than 255 bytes: a path that needs normalising is one the reader and the \
                 system can disagree about, and a longer name is one no filesystem the machine \
                 has can hold"
            .to_owned(),
    }
    .at())
}

/// What is wrong with text that should be one line and has a control
/// character in it: a line break makes two lines, and a tab is not one.
pub(crate) fn one_line_or_not(text: &str) -> &'static str {
    if text.contains(['\n', '\r']) {
        "more than one line"
    } else {
        "a tab or another control character"
    }
}

/// Where a spanned value was written.
#[must_use]
pub fn at<T>(spanned: &Spanned<T>) -> Location {
    Location {
        line: spanned.defined.line(),
        column: spanned.defined.column(),
    }
}

/// Each entry of a list once, refused at the second.
///
/// Not harmful in itself -- the second adds nothing -- but almost always the
/// visible half of a mistake, so it is said rather than quietly merged.
///
/// # Errors
///
/// [`Error::Invalid`] at the second time it is said.
pub(crate) fn once<T: PartialEq + std::fmt::Debug>(
    path: &str,
    list: &[Spanned<T>],
    field: &str,
    what: &str,
) -> Result<(), Error> {
    for (index, entry) in list.iter().enumerate() {
        if list[..index]
            .iter()
            .any(|earlier| earlier.value == entry.value)
        {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(entry),
                field: field.to_owned(),
                problem: format!("the same {what} twice"),
                expected: format!("each {what} once"),
                found: format!("{:?}", entry.value),
                remedy: "delete one of them: naming it twice adds nothing, and a list with a \
                         repeat in it is usually two lists merged where the other said \
                         something else as well"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// What a member of `cluster` refers to in the project's vault: its
/// authorities and token, which the build makes where the vault lacks them
/// and the keyring gives k3s (roadmap M5.1, decision 0148); and every
/// secret the cluster's workloads name, which each member carries for the
/// one writer of their Secrets, and the build makes where a workload's
/// `generated` names it (roadmap M5.37).
fn cluster_references(cluster: &crate::project::Cluster) -> Vec<Reference<'_>> {
    let mut out = vec![Reference {
        field: SecretField::SitesCluster,
        at: cluster.entered,
        entry: vault::cluster_entry(&cluster.name).into(),
    }];
    out.extend(cluster.secrets.iter().map(|named| Reference {
        field: named.field,
        at: named.at,
        entry: named.entry.as_str().into(),
    }));
    out
}

/// One place a configuration names a secret.
///
/// What the check step resolves against the vault, and what the build hands to
/// whatever needs the secret. The configuration never holds one (§11c), so
/// every secret in a system is one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference<'a> {
    /// The field, by its type: its path is the one the file writes,
    /// `networks.wifi.passphrase`.
    pub field: secret_floor::SecretField,
    /// Where it is written, line and column like every other place an error
    /// points at (§6).
    pub at: Location,
    /// The entry it names: as written, or -- for a `WireGuard` access's key,
    /// which the file names by its network -- as derived, `wireguard_<network>`.
    pub entry: std::borrow::Cow<'a, str>,
}

impl Reference<'_> {
    /// The least the secret it names must be, by the role its field gives
    /// it: checked where the vault is read ([`secret_floor`]).
    #[must_use]
    pub fn floor(&self) -> Option<&'static secret_floor::Floor> {
        self.field.floor()
    }
}

impl Config {
    /// The secrets the project's services are given, in the order they name
    /// them: a service's bearer token for its metrics' endpoint, which the
    /// keyring gives the machine's collector (decision 0278, roadmap
    /// M5.168), carried with the machine's vault; and each credential it is
    /// handed, which the keyring gives its unit as it starts (Q-128,
    /// decision 0033).
    fn secrets_of_services(&self) -> Vec<Reference<'_>> {
        let mut out = Vec::new();
        for service in &self.services {
            if let Some(token) = service
                .metrics
                .as_ref()
                .and_then(|metrics| metrics.value.bearer_token.as_ref())
            {
                out.push(Reference {
                    field: SecretField::MetricsBearerToken,
                    at: at(token),
                    entry: token.value.entry().into(),
                });
            }
            out.extend(service.credentials.iter().map(|credential| Reference {
                field: SecretField::ServicesCredentialsSecret,
                at: at(&credential.value.secret),
                entry: credential.value.secret.value.entry().into(),
            }));
        }
        out
    }

    /// The secrets of the `WireGuard` accesses: each access's server key,
    /// and each foreign device's preshared key ([`Config::references`]).
    fn secrets_of_wireguard(&self) -> Vec<Reference<'_>> {
        let mut out = Vec::new();
        // Each access's server key, which the build puts in the vault under
        // its network's name where the vault lacks it (Q-132 3a, M3.5).
        for access in &self.wireguard {
            out.push(Reference {
                field: SecretField::WireguardNetwork,
                at: at(&access.network),
                entry: format!("wireguard_{}", access.network.value).into(),
            });
        }
        // Each foreign device's preshared key, which `atomos vpn add` keeps
        // in the project's vault under its name and its network's, and the
        // keyring hands NetworkManager (decision 0066, D-20261229-2152-20):
        // never the build's to make, as only the device's side may hold it.
        for access in &self.wireguard {
            for peer in &access.peers.value {
                out.push(Reference {
                    field: SecretField::WireguardPeersName,
                    at: at(&peer.name),
                    entry: wireguard::preshared_entry(&access.network.value, &peer.name.value)
                        .into(),
                });
            }
        }
        out
    }

    /// The secrets the program that keeps the domain and the backup are
    /// given: their vault references, each with the field it is written in
    /// -- or, for the backup's, the field it is derived from.
    fn secrets_of_dyndns_and_backup(&self) -> Vec<Reference<'_>> {
        let dyndns = self.dyndns.iter().flat_map(|dyndns| {
            [
                (SecretField::DyndnsPassword, dyndns.password.as_ref()),
                (SecretField::DyndnsKey, dyndns.key.as_ref()),
            ]
        });
        let mut out: Vec<Reference<'_>> = dyndns
            .filter_map(|(field, reference)| {
                reference.map(|reference| Reference {
                    field,
                    at: at(reference),
                    entry: reference.value.entry().into(),
                })
            })
            .collect();
        // The backup's keys, each atomos's own entry, which the build makes
        // where the vault lacks it -- said where the machine is entered, or
        // at the hub's `holds`.
        if let Some(backup) = &self.backup {
            for (field, at, entry) in backup.entries(&self.name.value) {
                out.push(Reference {
                    field,
                    at,
                    entry: entry.into(),
                });
            }
        }
        out
    }

    /// Every secret this configuration names, in the order it names them.
    ///
    /// Collected here rather than by each caller walking the schema, because
    /// a field added without being collected is a secret nothing checks —
    /// which is the same failure as a field added without an expectation, and
    /// is caught the same way: by there being one place to add it to.
    #[must_use]
    pub fn references(&self) -> Vec<Reference<'_>> {
        let mut out = Vec::new();
        for network in &self.networks {
            if let Some(wifi) = &network.wifi {
                out.push(Reference {
                    field: SecretField::WifiPassphrase,
                    at: at(&wifi.passphrase),
                    entry: wifi.passphrase.value.entry().into(),
                });
            }
            if let Some(pppoe) = &network.pppoe {
                out.push(Reference {
                    field: SecretField::PppoePassword,
                    at: at(&pppoe.password),
                    entry: pppoe.password.value.entry().into(),
                });
            }
        }
        out.extend(self.secrets_of_dyndns_and_backup());
        out.extend(self.secrets_of_services());
        // A keyed feed's key, which the keyring gives the threat feeds'
        // fetcher (decision 0089): where the machine fetches it.
        for key in crate::threats::keys(self) {
            out.push(Reference {
                field: SecretField::ThreatsKey,
                at: at(key),
                entry: key.value.entry().into(),
            });
        }
        // The location service's key, which the keyring gives its unit
        // (decision 0201): where the machine has a desktop session.
        if let Some(key) = location::key(self) {
            out.push(Reference {
                field: SecretField::LocationKey,
                at: at(key),
                entry: key.value.entry().into(),
            });
        }
        out.extend(self.secrets_of_wireguard());
        // Each link's key of this end's, which the build puts in the
        // project's vault under the link's name and the end's (Q-274, M3.5).
        for link in &self.links {
            out.push(Reference {
                field: SecretField::LinksName,
                at: link.entered,
                entry: link.entry.as_str().into(),
            });
        }
        // The machine's issuing intermediate, which the build issues from
        // the project's CA root into the project's vault where it lacks it
        // (Q-485, roadmap M4.59): read for the clock this machine serves
        // over NTS, whose keys the keyring issues a certificate for from it
        // (Q-263), and so carried only where it serves one
        // ([`vault::carries_issuing`]); its resolver's front over TLS is
        // issued from the same, and never the reason it is carried (decision
        // 0392 point 2, as amended 2027-01-01) -- the vault's even where a
        // TPM opens it, which is not built yet: until it is, the clock is
        // served over plain NTP, and the intermediate waits for the
        // installer. The root itself is no entry, and no machine's.
        if vault::carries_issuing(self)
            && let Some(provider) = self.first_serving(networks::Served::Ntp)
        {
            out.push(Reference {
                field: SecretField::NetworksRole,
                at: at(&provider.role),
                entry: vault::issuing_entry(&self.name.value).into(),
            });
        }
        // The authority of its pair, which the build makes in the project's
        // vault where it lacks it, and the keyring issues the member's
        // certificate for its DHCP failover from (decision 0128).
        if let Some(pair) = &self.pair {
            out.push(Reference {
                field: SecretField::MachinesInstances,
                at: pair.entered,
                entry: vault::pair_authority_entry(&pair.name).into(),
            });
        }
        if let Some(cluster) = &self.cluster {
            out.extend(cluster_references(cluster));
        }
        // The key its receiver answers with, which the build makes in the
        // project's vault where it lacks it, and the keyring gives the
        // receiver (decision 0098): carried wherever the machine has a vault
        // and versions are pushed to it, given where the vault opens at boot.
        if let (Some(pushed), Some(_)) = (self.pushed(), &self.vault) {
            out.push(Reference {
                field: SecretField::Administrators,
                at: pushed.at,
                entry: vault::receiver_entry(&self.name.value).into(),
            });
        }
        // The certificate the machine proves who it is with to the
        // telemetry receiver, which the build issues in the project's vault
        // where it lacks it, and the keyring gives the shipper (roadmap
        // M7.5): carried wherever the machine has a vault and is no class's
        // machine, given where the vault opens at boot.
        if let (Some(telemetry), Some(_), None) = (&self.telemetry, &self.vault, self.device_of()) {
            out.push(Reference {
                field: SecretField::Telemetry,
                at: at(telemetry),
                entry: telemetry::entry(&self.name.value).into(),
            });
        }
        out
    }

    /// Where `field` refers to a secret at `at`, as a refusal of the secret
    /// says it -- an origin, said as every claim's is: in the project's
    /// file, by the field that file writes, where the machine takes the
    /// value from there; in its own file otherwise.
    #[must_use]
    pub fn place_of(&self, field: SecretField, at: Location) -> crate::expectations::Origin {
        match self.written_in_the_project(field.path(), at) {
            Some(written) => crate::expectations::Origin::in_the_project(&written, Some(at)),
            None => crate::expectations::Origin::at(field.path(), at),
        }
    }

    /// The field `field` at `at` is written as in the project's file, where
    /// the machine takes it from there ([`crate::project::FromTheProject`]);
    /// `None` where its own file writes it. The one answer to whether a place
    /// is the project file's, for claims, findings, refusals and secrets
    /// alike.
    ///
    /// A value recorded under a field and one under a field within it are
    /// one value, a dot apart either way -- `networks.dhcp` and
    /// `networks.dhcp.range` -- and what is within keeps its rest:
    /// `threats.key` recorded as `threats` is written `threats.key`.
    #[must_use]
    pub fn written_in_the_project(&self, field: &str, at: Location) -> Option<String> {
        written_in_the_project(&self.from_the_project, field, at)
    }

    /// Every name this configuration serves or reaches by name, each with
    /// the field it is written in: what a network's own subdomain may hide
    /// none of (decision 0076).
    ///
    /// Collected here rather than by each check walking the schema, as
    /// [`Config::references`] is: a field that names a host and is not
    /// collected is a name a network can hide unnoticed, so a field added
    /// that does is added here.
    ///
    /// - This machine's own name under `domain`, the instance's, where there
    ///   is one: every name the internal CA certifies for it is that name,
    ///   or the same under a subdomain it runs.
    /// - What its own tests say it serves: a certificate (`tls`, `audit`)
    ///   and a page (`http`).
    /// - What it reaches by name: a name its tests ask its resolver for, any
    ///   name the tests it asks of another machine name, the page its kiosk
    ///   shows, its time servers, the server that keeps its domain, and the
    ///   target it backs up to.
    ///
    /// A test that holds where it does not answer names nothing in use.
    #[must_use]
    pub fn names_in_use(&self, domain: Option<&str>) -> Vec<NameInUse> {
        let (field, line) = match self.hostname.as_ref() {
            Some(hostname) => ("hostname", at(hostname)),
            None => ("name", at(&self.name)),
        };
        let mut out: Vec<NameInUse> = domain
            .map(|domain| NameInUse {
                name: format!("{}.{domain}", self.host_name()),
                what: "this machine's name",
                field,
                at: line,
                served: true,
            })
            .into_iter()
            .collect();
        // Each test, and each check among a test's steps.
        let tests = self
            .tests
            .iter()
            .flat_map(operator_tests::Test::checks)
            .map(|test| (test, true));
        let asked = self
            .asks
            .iter()
            .map(|test| (std::borrow::Cow::Borrowed(test), false));
        for (test, own) in tests.chain(asked).filter(|(test, _)| !test.negated()) {
            out.extend(named_by_a_test(&test, own));
        }
        if let Some(url) = self
            .kiosk
            .as_ref()
            .and_then(|kiosk| kiosk.value.url.as_ref())
        {
            out.extend(reached(
                url_host(&url.value).as_deref(),
                at(url),
                "kiosk.url",
                "the page the kiosk shows",
            ));
        }
        for (server, name) in self.time.iter().flat_map(|time| time.value.named()) {
            out.extend(reached(
                Some(name),
                at(server),
                "time.servers",
                "a server the clock is kept from",
            ));
        }
        if let Some(dyndns) = &self.dyndns {
            let field = match dyndns.protocol.value {
                dyndns::Protocol::Dyndns2 => "dyndns.dyndns2",
                dyndns::Protocol::Rfc2136 => "dyndns.rfc2136",
            };
            out.extend(reached(
                dyndns.server.value.host().as_deref(),
                at(&dyndns.server),
                field,
                "the server that keeps the instance's domain",
            ));
        }
        out
    }
}

/// The field `field` at `at` as the project's file writes it, among what a
/// machine takes from there, `from_the_project`
/// ([`Config::written_in_the_project`]): the one answer whether a place is
/// the project file's, for a configuration and for what kept only its
/// values taken from the project (the findings' SARIF log).
#[must_use]
pub(crate) fn written_in_the_project(
    from_the_project: &[crate::project::FromTheProject],
    field: &str,
    at: Location,
) -> Option<String> {
    let within = |longer: &str, shorter: &str| {
        longer
            .strip_prefix(shorter)
            .filter(|rest| rest.is_empty() || rest.starts_with('.'))
            .map(str::len)
    };
    from_the_project.iter().find_map(|owned| {
        if owned.at != at {
            return None;
        }
        match within(field, owned.field) {
            Some(rest) => Some(format!("{}{}", owned.written, &field[field.len() - rest..])),
            None => within(owned.field, field).map(|_| owned.written.to_owned()),
        }
    })
}

/// A name a configuration serves or reaches ([`Config::names_in_use`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameInUse {
    /// The name, in lower case, without a final dot.
    pub name: String,
    /// What it is, in a phrase: `the page the kiosk shows`.
    pub what: &'static str,
    /// The field it is written in, as the file writes it: `kiosk.url`.
    pub field: &'static str,
    /// Where.
    pub at: Location,
    /// Whether the machine serves it, rather than reaches it: a name it
    /// serves is hidden under a network's subdomain too, where no client
    /// is answered with it -- a name it reaches there is a client's lease.
    pub served: bool,
}

impl NameInUse {
    /// Whether a network whose names are under `zone` hides it from its
    /// clients: it is the zone itself, or a name the machine serves under
    /// it other than `answered`, the one name of the machine's the zone
    /// answers -- its own there, on a network it is named on.
    #[must_use]
    pub fn hidden_by(&self, zone: &str, answered: Option<&str>) -> bool {
        self.name == zone
            || (self.served
                && self
                    .name
                    .strip_suffix(zone)
                    .is_some_and(|above| above.ends_with('.'))
                && answered != Some(self.name.as_str()))
    }
}

/// What a test names: a certificate, a page or an auditor's target its
/// machine serves where the test is its `own`, and a name its resolver is
/// asked for; every name a test asked of another machine names is reached.
fn named_by_a_test(test: &operator_tests::Test, own: bool) -> Option<NameInUse> {
    let (host, written, field, what, served) = match test.kind()? {
        operator_tests::Kind::Tls(site) => (
            site.read()
                .and_then(|read| address::Site::of(read, 443))
                .map(|site| site.name()),
            at(site.written()),
            "tests.tls",
            "a name a test says is served a certificate",
            own,
        ),
        operator_tests::Kind::Audit(target) => (
            target
                .read()
                .and_then(|read| address::Site::of(read, 443))
                .map(|site| site.name())
                .filter(|name| name != "ssh"),
            at(target.written()),
            "tests.audit",
            "a name a test has audited",
            own,
        ),
        operator_tests::Kind::Http(url, _) => (
            url_host(&url.value),
            at(url),
            "tests.http",
            "a page a test asks for",
            own,
        ),
        operator_tests::Kind::Resolves(name) => (
            Some(name.value.clone()),
            at(name),
            "tests.resolves",
            "a name a test asks the resolver for",
            false,
        ),
        _ => return None,
    };
    let mut named = reached(host.as_deref(), written, field, what)?;
    named.served = served;
    Some(named)
}

/// A name reached by name, where `host` is one -- an address is none.
fn reached(
    host: Option<&str>,
    written: Location,
    field: &'static str,
    what: &'static str,
) -> Option<NameInUse> {
    let name = host?.trim_end_matches('.').to_ascii_lowercase();
    // A host name's top label is never a number: no address is one.
    atomos_dns::name::is_host_name(&name).then_some(NameInUse {
        name,
        what,
        field,
        at: written,
        served: false,
    })
}

/// The host of an address, without its port and an IPv6 address without
/// its brackets, as atomos-uri's one reader of URI references read it: none
/// for a text that is no URI with a host. An address with an account in it
/// is one no field that names a page lets through.
pub(crate) fn url_host(url: &atomos_uri::Written) -> Option<String> {
    url.reference().and_then(address::host_of)
}

#[cfg(test)]
mod tests {
    use super::{Location, https_url, named_by_a_test, operator_tests, reached, url_host};

    /// Requirement: an `https` URL a block names is read by atomos-uri, an
    /// IPv6 literal as one host -- which no project names (Q-570).
    /// Technique: partition, a name, an IPv4 address, an IPv6 literal with
    /// a port and without, one without brackets, a query asked and not.
    /// Oracle: RFC 3986 section 3.2.2, Q-570.
    #[test]
    fn an_https_url_names_a_host_a_project_may_name() {
        for (url, query, holds) in [
            ("https://dyn.example/nic/update", false, true),
            ("https://198.51.100.1:8443/nic/update", false, true),
            ("https://dyn.example/a?b", false, false),
            ("https://dyn.example/a?b", true, true),
            ("https://[2001:db8::1]/nic/update", false, false),
            ("https://[2001:db8::1]:8443/nic/update", false, false),
            ("https://2001:db8::1/nic/update", false, false),
        ] {
            assert_eq!(
                https_url(&atomos_uri::Written::read(url), query),
                holds,
                "{url}"
            );
        }
        for (url, host) in [
            ("https://Web.Example:8443/a", Some("web.example")),
            ("https://[2001:db8::1]:8443/a", Some("2001:db8::1")),
            ("https://[2001:db8::1]/a", Some("2001:db8::1")),
            ("https://2001:db8::1/a", None),
        ] {
            assert_eq!(
                url_host(&atomos_uri::Written::read(url)).as_deref(),
                host,
                "{url}"
            );
        }
    }

    /// Requirement: a name a test reaches is its site's or its page's host,
    /// an IPv6 literal read as one -- an address, which names no name.
    /// Technique: partition, each kind of test with a name and with an
    /// IPv6 literal, and the auditor's `ssh`. Oracle: RFC 3986 section
    /// 3.2.2.
    #[test]
    fn a_test_names_its_host_and_an_ipv6_literal_names_none() {
        for (kind, named) in [
            ("tls: 'Gw.Example:8443'", Some("gw.example")),
            ("tls: '[2001:db8::1]:8443'", None),
            ("tls: '[2001:db8::1]'", None),
            ("audit: 'gw.example:4460'", Some("gw.example")),
            ("audit: '[2001:db8::1]:4460'", None),
            ("audit: ssh", None),
            ("http: 'https://web.example:8443/a'", Some("web.example")),
            ("http: 'https://[2001:db8::1]:8443/a'", None),
        ] {
            let test: operator_tests::Test =
                atomos_yaml::read(&format!("name: t\n{kind}\nby: desk\n")).expect("a test");
            let name = named_by_a_test(&test, true).map(|named| named.name);
            assert_eq!(name.as_deref(), named, "{kind}");
        }
    }

    #[test]
    fn a_name_reached_is_its_host_name_normalised_and_an_address_is_none() {
        // Technique: equivalence classes -- a host name in either case with
        // a final dot, an address, a name that is no host's, none. Oracle:
        // RFC 1123 section 2.1 (an address is no host's name) and RFC 4343
        // (a name compares without regard to case).
        let written = Location { line: 1, column: 1 };
        let name = |host: Option<&str>| {
            reached(host, written, "tests.http", "a page a test asks for").map(|named| named.name)
        };
        assert_eq!(
            name(Some("Board.Example.NET.")).as_deref(),
            Some("board.example.net")
        );
        for none in [
            None,
            Some("192.0.2.1"),
            Some("board..example.net"),
            Some("a_b.example"),
        ] {
            assert_eq!(name(none), None, "{none:?}");
        }
    }
}

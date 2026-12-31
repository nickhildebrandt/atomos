// SPDX-License-Identifier: Apache-2.0

//! `kea` — the addresses every network this machine runs hands out.
//!
//! A base module [§5a]: DHCP for a network this machine *provides* and gives
//! a pool, by ISC's Kea ([decision 0047], which put Kea where dnsmasq was),
//! written as one file for the machine and one per network. Every module that
//! wants a network's addresses handed out -- the network block today -- goes
//! through here, so that what a client is told is decided once.
//!
//! ## What this module decides, and no caller can
//!
//! - **A server answers on the interfaces it serves, and on no other.** Kea
//!   is given the served networks' interfaces by name and opens nothing else:
//!   a DHCP server answering on somebody else's uplink breaks *their*
//!   network, and nothing on ours would show it.
//! - **A lease is twelve hours.** Long enough that a laptop keeps its address
//!   across a lunch break, short enough that a renumbering is over within a
//!   working day. Not a field: there is no answer a person would look up.
//! - **Where there is DHCP there is time.** A client is told its clock is
//!   this machine, as it is told its router and its resolver are.
//! - **A lease's name is answered, and Kea tells nobody.** The name a client
//!   asks for, qualified with its network's own subdomain -- the one it
//!   declares, or its name, never the instance's domain itself, where it
//!   could shadow a public name -- is answered by the
//!   resolver while its lease lasts ([`PROGRAM`]): read from Kea's own file
//!   of leases by a service of its own, which holds it to what a client may
//!   be called. Kea reaches nothing of the resolver's, and the resolver
//!   reads nothing Kea writes (decision 0076).
//! - **Nobody's name is taken.** A client is never given a name no client
//!   is ([`NEVER_GIVEN`]), a name the network publishes, or the name of a
//!   machine of the project but by that machine's hardware address -- by
//!   none, where the configuration does not know it; and a name another
//!   lease holds stays that lease's while it lasts. Each refusal is said in
//!   the journal once, with the hardware address that asked.
//! - **One Kea for each network** (decision 0086, the resilience
//!   research's G2): `atomos-kea@<network>.service`, atomos's own unit, runs
//!   Kea on the network's interface alone, from a configuration of its own
//!   ([`atomos_config::expectations::kea_configuration`]) and into a lease
//!   file of its own. A packet that crashes one network's Kea, or a fault
//!   in its pool, leaves every other network's served: each is started
//!   again after a wait that grows, and never given up on.
//! - **A Kea opens its sockets once, as it starts** ([`KEA_SOCKETS`]):
//!   its own interface's, or it ends, failing, and its unit starts it
//!   again. Kea 2.6.3, trying its sockets again, opens every interface that
//!   appeared since it started as its own -- once the Kea of a VLAN made
//!   after it stopped, it held that VLAN's port, and the VLAN went unserved
//!   until both were started again (keavlan, 2026-12-24;
//!   `ingress:dhcp_restarted/<network>` claims it apart).
//! - **A server answers nowhere the ingress program does not protect.**
//!   Kea's packet socket is handed every frame before the firewall, and the
//!   XDP program is the one limit in front of it. Each network's Kea is
//!   bound to the network's unit of the program,
//!   `atomos-ingress@<interface>.service` (`BindsTo=`, `After=`), and
//!   wanted by it: it starts once the program protects the network, stops
//!   whenever the unit does -- the interface gone, the program taken off --
//!   and starts again with it. A network whose interface is not there has
//!   no Kea running and keeps no other from starting; whether that is a
//!   fault of the hardware or of the image, the boot's assessment says
//!   (`atomos-ingress assess`, [`crate::ingress`]).
//!
//! - **A router pair shares its leases through Kea's own failover**
//!   ([decision 0128]): each network's Kea on each member loads ISC's High
//!   Availability hook and its lease commands, in hot standby -- member `a`
//!   serves, `b` takes every lease update and takes over once it can no
//!   longer reach `a` *and* clients go unanswered -- over TLS on the
//!   network itself, from the partner's address alone, each member proving
//!   itself with a certificate of the pair's own authority, and the
//!   listener taking the failover's commands and no other. Nothing else
//!   runs between the members: no database, no cluster. What a client is
//!   told is its router, resolver and clock is the pair's virtual address.
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [decision 0128]: ../../../docs/decisions/0128-a-router-pair-shares-its-leases-through-kea.md
//! [decision 0047]: ../../../docs/decisions/0047-k3s-and-the-cluster-stack.md

use std::fmt::Write as _;

use atomos_config::expectations::{
    KEA_SOCKETS, NEVER_GIVEN, kea_configuration, kea_interfaces, kea_subnet_file, kea_unit,
    lease_names_file,
};
use atomos_config::layers::Layer;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::{Error, Module, ModuleId};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};
use crate::unbound;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("kea");

/// Where what a network's leases may be named is kept, a file per network:
/// the network, the domain its leases are named under, the labels never
/// given there, the names the network publishes already, and the names of
/// the project's other machines that take their address there by DHCP --
/// each bound to its hardware address, and the names it is answered by
/// besides (round 15). Root's, read by [`PROGRAM`].
pub const NAMES: &str = atomos_config::expectations::LEASE_NAMES;

/// The program that tells the resolver the names of the leases.
pub const PROGRAM: &str = "/usr/lib/atomos/lease-names";

/// Its service, which runs it as a user of its own.
pub const NAMING: &str = atomos_config::expectations::NAMING;

/// How long, in seconds, after a reload of Unbound's it tells Unbound the
/// names once more: Unbound reads its configuration again, which drops
/// whatever it was told, after its reload returned -- the longest that
/// leaves a lease unnamed.
pub const RETOLD: u32 = 10;

/// Where every network's Kea keeps its leases, a file each
/// ([`atomos_ingress_definition::leases::file`]), which [`PROGRAM`] reads.
pub const STATE: &str = atomos_ingress_definition::leases::STATE;

/// The group Kea runs as, which its lease files are readable by.
pub const GROUP: &str = "_kea";

/// The account Kea runs as, as Debian's package makes it.
const ACCOUNT: &str = "_kea";

/// Kea's program.
const SERVER: &str = "/usr/sbin/kea-dhcp4";

/// How a network's Kea is started again after it failed -- a fault, or its
/// interface without its address yet when it started, which it ends on
/// rather than try its sockets again ([`KEA_SOCKETS`]): after a second,
/// then waits that grow to five seconds, for as long as it fails. Five, the
/// wait between tries of Kea's own it replaces: an interface whose address
/// or carrier comes late is served within five seconds of it, well inside
/// the minute the boot's assessment gives a network's Kea
/// (`atomos_ingress::assessment::PATIENCE`), which a wait grown to a minute
/// would reach. A port without a cable has its Kea started every five
/// seconds, as its Kea tried its sockets every five before.
const RECOVERY: atomos_program_manifest::Recovery = atomos_program_manifest::Recovery {
    first: "1s",
    steps: 2,
    last: "5s",
};

/// How long a lease lasts, in seconds: twelve hours.
pub const LEASE: u32 = 12 * 60 * 60;

/// How often, in milliseconds, a member's Kea asks its partner's whether
/// it is there: every two seconds, a request of a few hundred bytes over a
/// connection kept open (decision 0128).
pub const HEARTBEAT: u32 = 2_000;

/// How long, in milliseconds, a member's Kea goes without an answer to its
/// heartbeat before it takes the partner's contact as lost: ten seconds,
/// five heartbeats. A serving member that loses contact holds its answers to
/// a client's request, which wait for the partner to take the lease, until
/// then -- measured at eleven seconds from a blackholed channel to answers
/// again, as each lost heartbeat waits for its own end.
pub const UNANSWERED: u32 = 10_000;

/// How long, in milliseconds, a client asks before the standby counts it as
/// one the serving member does not answer: thirty seconds, longer than the
/// serving member's own eleven of holding its answers back when contact is
/// lost -- so that a channel lost while both members live never makes the
/// standby take over, as the clients the serving member answers stop asking
/// before they count (decision 0128, measured).
pub const UNACKNOWLEDGED: u32 = 30_000;

/// How many clients, counted as unanswered, the standby lets go before it
/// takes over: one -- it takes over at the second. Kea's way to tell a dead
/// partner from a lost channel; at none, which turns the count off, the
/// standby would take over as soon as contact is lost, and a channel lost
/// while both live would have both hand out one pool.
pub const UNANSWERED_CLIENTS: u32 = 1;

/// How many threads a member's failover asks its partner with, and answers
/// it with: four each, whatever the machine's cores -- Kea's own default is
/// one for each of its packet threads, as many as the machine has cores,
/// and each thread asking keeps a connection of its own to the partner,
/// which the partner's firewall counts (`atomos_config::openings::FAILOVER`).
/// Four carry a lease update each at once, more than a network's clients
/// ask for (measurement 0114).
pub const FAILOVER_THREADS: u32 = 4;

/// The hook libraries the failover loads, by name, which Kea takes from the
/// one directory it loads hooks from (2.6.3 and later): ISC's High
/// Availability hook, and the lease commands it sends its partner its
/// leases with -- both in Debian's `kea-common`, which the server's package
/// brings.
const HOOKS: (&str, &str) = ("libdhcp_lease_cmds.so", "libdhcp_ha.so");

/// The credentials a network's Kea is given for its failover: its member's
/// certificate, its key and the pair's authority's certificate, which the
/// partner's must chain to.
pub const FAILOVER_CREDENTIALS: [&str; 3] =
    ["failover.pem", "failover.key", "failover-authority.pem"];

/// What the package is called, and what reads these files.
pub(crate) const PACKAGES: &[&str] = &["kea-dhcp4-server"];

/// The unit Debian's package ships, which serves every network in one
/// process: never enabled -- the image's preset disables it, whatever its
/// script enabled -- as each network's Kea runs in a unit of its own.
pub(crate) const UNIT: &str = "kea-dhcp4-server.service";

/// Hand addresses out on `networks`, the served networks with a pool, in the
/// order the configuration names them; the leases of `named`, those of them
/// whose names atomos's resolver answers (decision 0076; roadmap M3.172),
/// told to it by name.
///
/// # Errors
///
/// [`Error::Tree`] naming the file, and what [`apt::install`] says when the
/// package cannot be installed -- in which case nothing is written.
pub fn hand_out(
    build: &mut Build<'_>,
    networks: &[String],
    named: &[String],
    failovers: &[Failover],
) -> Result<(), Error> {
    if let Some(network) = networks.iter().find(|network| !interface_name(network)) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{network:?} is not an interface's name, which the check step refuses before a \
                 build"
            ),
        });
    }
    apt::install(build, &Request::of(PACKAGES)?)?;
    for network in networks {
        let failover = failovers
            .iter()
            .find(|failover| failover.network == *network);
        systemfile::install(
            build.image,
            &SystemFile {
                path: kea_configuration(network),
                contents: configuration(network, failover),
                because: format!("networks.{network}.dhcp, which this machine hands out"),
            },
        )?;
        systemd::install(build.image, ID, &serving(network, failover))?;
        if let Some(failover) = failover {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: alone_configuration(network),
                    contents: configuration(network, None),
                    because: format!(
                        "networks.{network}.dhcp, which {} serves alone where the keyring \
                         cannot give it its certificate (decision 0128)",
                        failover.member
                    ),
                },
            )?;
            systemfile::install(
                build.image,
                &SystemFile {
                    path: failover_table(network),
                    contents: failover.table(),
                    because: format!(
                        "the certificate {network}'s DHCP server proves itself to {} with \
                         (decision 0128)",
                        failover.partner
                    ),
                },
            )?;
        }
    }
    // What names the leases, where a resolver of atomos's answers them:
    // they leave with it (roadmap M3.172).
    if named.is_empty() {
        return Ok(());
    }
    build
        .image
        .write(PROGRAM, program(named).as_bytes(), 0o755)
        .map_err(|error| Error::tree(ID, format!("writing {PROGRAM}"), error))?;
    systemd::install(build.image, ID, &naming())
}

/// Where Kea keeps its process's file: its own runtime directory.
const PIDFILE_DIRECTORY: atomos_program_manifest::Variable =
    match atomos_program_manifest::Variable::new("KEA_PIDFILE_DIR") {
        Ok(variable) => variable,
        Err(_) => panic!("KEA_PIDFILE_DIR is a variable a unit sets"),
    };

/// Where Kea keeps its lock file: `none`, which takes none.
const LOCKFILE_DIRECTORY: atomos_program_manifest::Variable =
    match atomos_program_manifest::Variable::new("KEA_LOCKFILE_DIR") {
        Ok(variable) => variable,
        Err(_) => panic!("KEA_LOCKFILE_DIR is a variable a unit sets"),
    };

/// The unit of the Kea that serves `network`, atomos's own (decision 0086):
/// as Kea's account, as Debian's unit runs it, with port 67 and the raw
/// socket a client with no address is answered on; packet sockets and IPv4
/// on the machine's interfaces, and netlink to find the one it serves. Bound
/// to the network's unit of the ingress program, after it, and wanted by
/// it. Its leases in a file of its own in Kea's state directory, read by
/// its group; its process's file in a runtime directory of its own, and no
/// lock file -- two Kea's would share Debian's. Started again after every
/// failure, never given up on.
fn serving(network: &str, failover: Option<&Failover>) -> systemd::Service {
    let protected = atomos_ingress_definition::units::instance(network);
    let configuration = kea_configuration(network);
    let runtime = format!("kea/{network}");
    // A member of a pair is given its certificate by the keyring, as its
    // unit starts, and starts after it -- wanting it, never requiring it: a
    // keyring that fails or stops neither stops this Kea nor keeps it from
    // starting (F11). What the keyring could not give is given as
    // `atomos_secret::credential::NOT_GIVEN`, and the member's own start decides what it
    // serves then ([`started`]).
    let keyring = failover.map_or_else(Vec::new, |_| vec![KEYRING.to_owned()]);
    let mut after = vec![protected.clone()];
    after.extend(keyring.iter().cloned());
    // And after the device vault's gate, where the machine keeps one, which
    // ends once the keyring has placed the device vault: the certificate
    // kept the last time is given from it, where none is issued at this
    // start (F11; the coordinator's K3 of 2026-12-30). Ordered after alone:
    // the gate is the machine's to start, and a machine that keeps no
    // device vault has none.
    if failover.is_some() {
        after.push(atomos_config::schema::vault::KEPT_UNIT.to_owned());
    }
    let mut readable = vec![configuration.clone()];
    readable.extend(failover.map(|_| alone_configuration(network)));
    let start = failover.map_or_else(
        || {
            [SERVER, "-c", configuration.as_str()]
                .map(str::to_owned)
                .to_vec()
        },
        |failover| vec![SHELL.to_owned(), "-c".to_owned(), started(failover)],
    );
    let mut service = systemd::Service::declared(atomos_program_manifest::ProgramManifest {
        start,
        credentials: failover.map_or_else(Vec::new, |_| {
            FAILOVER_CREDENTIALS
                .iter()
                .map(|credential| {
                    (
                        (*credential).to_owned(),
                        atomos_config::schema::vault::GIVE.to_owned(),
                    )
                })
                .collect()
        }),
        optional_credentials: failover.map_or_else(Vec::new, |_| {
            FAILOVER_CREDENTIALS.map(str::to_owned).to_vec()
        }),
        user: atomos_program_manifest::User::Fixed(ACCOUNT.to_owned()),
        capabilities: vec![
            atomos_program_manifest::Capability::BindPrivilegedPort,
            atomos_program_manifest::Capability::RawSocket,
        ],
        netlink: true,
        restart: atomos_program_manifest::Restart::Recovering(RECOVERY),
        environment: [
            (PIDFILE_DIRECTORY, format!("/run/{runtime}")),
            (LOCKFILE_DIRECTORY, "none".to_owned()),
        ]
        .into_iter()
        .collect(),
        directories: atomos_program_manifest::Directories {
            state: vec!["kea".to_owned()],
            runtime: vec![runtime],
            group_access: atomos_program_manifest::GroupAccess::Read,
            ..atomos_program_manifest::Directories::default()
        },
        readable,
        ..atomos_program_manifest::ProgramManifest::new(
            kea_unit(network).trim_end_matches(".service"),
            format!("Hand addresses out on {network}"),
        )
        .reaching(atomos_program_manifest::Network::Link)
    })
    .in_layer(Layer::Network)
    .with(
        &protected,
        "it hands out the addresses of the network its ingress protects, while it does",
    );
    service.wants = keyring;
    service.bound_to = vec![protected];
    service.after = after;
    service
}

/// The service that tells the resolver the names of the leases: as a user
/// of its own, in Kea's group to read its leases and in Unbound's to reach
/// its control socket, and nothing else -- no network, no address family but
/// the local one and netlink, over which `unbound-control` lists the
/// machine's addresses (`getifaddrs`) to resolve the `control-interface:` of
/// Unbound's configuration, and refuses to run where it cannot; nothing
/// written but what it told the resolver. Bound to
/// the resolver, which forgets every name it was told when it stops: started
/// with it, and stopped with it, to tell it every name again. Reloaded with
/// it, which makes it forget them too: told every name at once, and again
/// within [`RETOLD`] seconds.
fn naming() -> systemd::Service {
    let mut service = systemd::Service::declared(atomos_program_manifest::ProgramManifest {
        start: vec![PROGRAM.to_owned()],
        reload: vec![PROGRAM.to_owned(), "again".to_owned()],
        network: atomos_program_manifest::Network::Unix,
        netlink: true,
        groups: vec![GROUP.to_owned(), unbound::ACCOUNT.to_owned()],
        directories: atomos_program_manifest::Directories {
            state: vec![NAMING.to_owned()],
            runtime: vec![NAMING.to_owned()],
            ..atomos_program_manifest::Directories::default()
        },
        limits: atomos_program_manifest::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(16),
            ..atomos_program_manifest::Limits::default()
        },
        ..atomos_program_manifest::ProgramManifest::new(
            NAMING,
            "Tell the resolver the names of the addresses DHCP hands out",
        )
    })
    .in_layer(Layer::Network)
    .with(
        unbound::UNIT,
        "the resolver forgets every name it was told when it stops, and is told them again",
    );
    service.reloaded_with = vec![unbound::UNIT.to_owned()];
    service.after = vec![unbound::UNIT.to_owned()];
    service.bound_to = vec![unbound::UNIT.to_owned()];
    service
}

/// Whether `name` is an interface's name Kea, a unit's condition and a
/// device's unit can all say as it is: what the check step lets a network be
/// called.
fn interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The keyring's unit, which gives a member's Kea its certificate.
const KEYRING: &str = atomos_config::schema::vault::KEYRING_UNIT;

/// The shell a pair member's Kea is started through ([`started`]).
const SHELL: &str = "/bin/sh";

/// The configuration a pair member's Kea on `network` serves alone with:
/// the one a machine of no pair has, read where the keyring could not give
/// it its certificate (decision 0128, F11).
#[must_use]
pub fn alone_configuration(network: &str) -> String {
    format!("/etc/kea/kea-dhcp4-{network}-alone.conf")
}

/// How a pair member's Kea starts, as a shell's script: with its failover
/// where the keyring gave it all three of its credentials -- and where it
/// did not, a keyring or a vault that failed (F11), the primary serves
/// alone, as a server of no pair, and the standby not at all: it says so
/// and fails, and is started again until it is given them. Both serving
/// alone would hand one pool out twice. A standby that has its own while
/// the primary serves alone never reaches it, and serves as well once its
/// wait is over -- the split at the start, measured (measurement 0114),
/// which nothing in Kea prevents and gating the failover on VRRP does
/// (roadmap M5.5); meanwhile both members fail the pair's claims.
#[must_use]
pub fn started(failover: &Failover) -> String {
    let network = &failover.network;
    let credentials = FAILOVER_CREDENTIALS.join(" ");
    let paired = kea_configuration(network);
    let without = if failover.primary {
        format!(
            "echo \"<2>{member} is given no certificate for its failover on {network}, and \
             serves it alone as the pair's primary\" >&2; exec {SERVER} -c {alone}",
            member = failover.member,
            alone = alone_configuration(network),
        )
    } else {
        format!(
            "echo \"<2>{member} is given no certificate for its failover on {network}, and \
             as the pair's standby serves nothing until it is\" >&2; exit 1",
            member = failover.member,
        )
    };
    format!(
        "for credential in {credentials}; do \
         file=\"$CREDENTIALS_DIRECTORY/$credential\"; \
         if [ ! -s \"$file\" ] || grep -qxF \"{not_given}\" \"$file\"; then {without}; fi; \
         done; \
         exec {SERVER} -c {paired}",
        not_given = atomos_secret::credential::NOT_GIVEN,
    )
}

/// Where the keyring's table for the failover of `network`'s Kea is: what
/// it issues that unit (decision 0128).
#[must_use]
pub fn failover_table(network: &str) -> String {
    format!("{}/kea-{network}", atomos_vault::CREDENTIAL_TABLES)
}

/// Where systemd puts the credential `name` of `network`'s Kea, which its
/// configuration reads.
fn credential(network: &str, name: &str) -> String {
    format!("/run/credentials/{}/{name}", kea_unit(network))
}

/// A network's DHCP server as one member of a router pair serves it
/// (decision 0128): who it is, who its partner is, and where each listens.
///
/// The rich face (§5b): what the failover of one network needs, minus
/// everything this module decides -- the mode, the timings, TLS, the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failover {
    /// The network, which is also its interface's name.
    pub network: String,
    /// This member's name: what its server is called in the failover.
    pub member: String,
    /// The partner's name.
    pub partner: String,
    /// Whether this member is the one that serves while both run: the
    /// pair's member `a`.
    pub primary: bool,
    /// This member's own address on the network, without its prefix
    /// length: where its failover listens.
    pub own: String,
    /// The partner's address there: where its failover is asked, and the
    /// one address the firewall lets reach this member's.
    pub partner_address: String,
    /// The vault entry of the pair's authority, which this member's
    /// certificate is issued from.
    pub authority: String,
    /// The names the certificate is for: this member's own, under the
    /// network's domain.
    pub names: Vec<String>,
}

impl Failover {
    /// The keyring's table line that issues this member's certificate to
    /// its network's Kea.
    fn table(&self) -> String {
        let [certificate, key, anchor] = FAILOVER_CREDENTIALS;
        format!(
            "# The certificate {}'s DHCP server on {} proves itself to {}'s with, and the\n\
             # pair's authority, which {}'s must chain to (decision 0128).\n\
             peer\t{}\t{certificate}\t{key}\t{anchor}\t{}\t{}\n",
            self.member,
            self.network,
            self.partner,
            self.partner,
            kea_unit(&self.network),
            self.authority,
            self.names.join(","),
        )
    }

    /// The hook libraries' part of the configuration: the lease commands,
    /// and the failover between this member and its partner.
    fn hooks(&self) -> String {
        let network = &self.network;
        let [certificate, key, anchor] = FAILOVER_CREDENTIALS;
        let (lease_commands, failover) = HOOKS;
        let port = atomos_config::project::FAILOVER_PORT;
        let (primary, standby) = if self.primary {
            (
                (&self.member, &self.own),
                (&self.partner, &self.partner_address),
            )
        } else {
            (
                (&self.partner, &self.partner_address),
                (&self.member, &self.own),
            )
        };
        format!(
            "\x20   # The leases shared with {partner}, the other member of the pair (decision\n\
             \x20   # 0128): hot standby, {first} serving and {second} taking every lease it\n\
             \x20   # hands out, over TLS on {network} itself.\n\
             \x20   \"hooks-libraries\": [\n\
             \x20       {{ \"library\": \"{lease_commands}\" }},\n\
             \x20       {{\n\
             \x20           \"library\": \"{failover}\",\n\
             \x20           \"parameters\": {{ \"high-availability\": [ {{\n\
             \x20               \"this-server-name\": \"{member}\",\n\
             \x20               \"mode\": \"hot-standby\",\n\
             \x20               # Contact lost after {UNANSWERED} ms without an answer to a\n\
             \x20               # heartbeat every {HEARTBEAT} ms; the standby takes over only\n\
             \x20               # once more than {UNANSWERED_CLIENTS} client has asked for longer than\n\
             \x20               # {UNACKNOWLEDGED} ms unanswered besides: a dead partner, not a\n\
             \x20               # channel lost between two that had reached each other.\n\
             \x20               \"heartbeat-delay\": {HEARTBEAT},\n\
             \x20               \"max-response-delay\": {UNANSWERED},\n\
             \x20               \"max-ack-delay\": {UNACKNOWLEDGED},\n\
             \x20               \"max-unacked-clients\": {UNANSWERED_CLIENTS},\n\
             \x20               # Its partner's certificate, of the pair's own authority, and\n\
             \x20               # no other's; its own, which it answers and asks with.\n\
             \x20               \"trust-anchor\": \"{trust}\",\n\
             \x20               \"cert-file\": \"{cert}\",\n\
             \x20               \"key-file\": \"{key_file}\",\n\
             \x20               \"require-client-certs\": true,\n\
             \x20               # The failover's commands, and no other, on its listener.\n\
             \x20               \"restrict-commands\": true,\n\
             \x20               # Its own listener, in this process: nothing else runs between\n\
             \x20               # the members; {FAILOVER_THREADS} threads asking the partner, each with a\n\
             \x20               # connection of its own, and {FAILOVER_THREADS} answering it.\n\
             \x20               \"multi-threading\": {{\n\
             \x20                   \"enable-multi-threading\": true,\n\
             \x20                   \"http-dedicated-listener\": true,\n\
             \x20                   \"http-client-threads\": {FAILOVER_THREADS},\n\
             \x20                   \"http-listener-threads\": {FAILOVER_THREADS}\n\
             \x20               }},\n\
             \x20               \"peers\": [\n\
             \x20                   {{ \"name\": \"{primary_name}\", \"url\": \"https://{primary_address}:{port}/\", \"role\": \"primary\", \"auto-failover\": true }},\n\
             \x20                   {{ \"name\": \"{standby_name}\", \"url\": \"https://{standby_address}:{port}/\", \"role\": \"standby\", \"auto-failover\": true }}\n\
             \x20               ]\n\
             \x20           }} ] }}\n\
             \x20       }}\n\
             \x20   ],\n",
            partner = self.partner,
            first = primary.0,
            second = standby.0,
            member = self.member,
            trust = credential(network, anchor),
            cert = credential(network, certificate),
            key_file = credential(network, key),
            primary_name = primary.0,
            primary_address = primary.1,
            standby_name = standby.0,
            standby_address = standby.1,
        )
    }
}

/// The configuration of the Kea of `network`: its interface alone, its
/// lease file, and its part
/// ([`atomos_config::expectations::KEA_SUBNETS`]), included -- and, on a
/// member of a router pair, the failover with its partner.
fn configuration(network: &str, failover: Option<&Failover>) -> String {
    let leases = atomos_ingress_definition::leases::of(std::path::Path::new(STATE), network);
    let hooks = failover.map_or_else(String::new, Failover::hooks);
    format!(
        "{{\n\
         \"Dhcp4\": {{\n\
         \x20   # The interface of {network}, and no other: a server answering on somebody\n\
         \x20   # else's uplink breaks their network. Its Kea runs once the ingress\n\
         \x20   # program protects it, and stops whenever it does not (decision 0086).\n\
         \x20   \"interfaces-config\": {{\n\
         \x20       {},\n\
         \x20       # Its sockets opened once, as it starts, and never tried again: a Kea\n\
         \x20       # that tries again looks for interfaces anew and opens one made since\n\
         \x20       # as its own -- another network's VLAN, whose Kea then finds its port\n\
         \x20       # held. Where its interface has no address yet -- its appearing started\n\
         \x20       # Kea, before NetworkManager gave it the address -- it ends, failing,\n\
         \x20       # and its unit starts it again.\n\
         \x20       {KEA_SOCKETS}\n\
         \x20   }},\n\
         \x20   # The leases, in a file of this network's own in Kea's state directory,\n\
         \x20   # kept across a restart.\n\
         \x20   \"lease-database\": {{\n\
         \x20       \"type\": \"memfile\",\n\
         \x20       \"name\": \"{}\",\n\
         \x20       \"persist\": true,\n\
         \x20       \"lfc-interval\": 3600\n\
         \x20   }},\n\
         \x20   # The one server of this network: a client asking for an address that is\n\
         \x20   # not its own here is told so at once.\n\
         \x20   \"authoritative\": true,\n\
         \x20   # Twelve hours, renewed at half of it and rebound at seven eighths.\n\
         \x20   \"valid-lifetime\": {LEASE},\n\
         \x20   \"calculate-tee-times\": true,\n\
         \x20   # The name a client asks for, of letters, digits, dots and hyphens alone,\n\
         \x20   # qualified with its network's domain and kept with its lease. Nothing is\n\
         \x20   # sent to a DNS server: the resolver is told by a service that reads it.\n\
         \x20   \"ddns-send-updates\": false,\n\
         \x20   \"hostname-char-set\": \"[^A-Za-z0-9.-]\",\n\
         \x20   \"hostname-char-replacement\": \"\",\n\
         \x20   # Packets handled by threads of their own: Kea's own default since 2.4,\n\
         \x20   # written as every Kea of atomos's runs, and what a pair's failover's\n\
         \x20   # own listener needs.\n\
         \x20   \"multi-threading\": {{ \"enable-multi-threading\": true }},\n\
         {hooks}\
         \x20   \"subnet4\": [\n\
         \x20       <?include \"{}\"?>\n\
         \x20   ]\n\
         }}\n\
         }}\n",
        kea_interfaces(&[network]),
        leases.display(),
        kea_subnet_file(network),
    )
}

/// A network this machine hands addresses out on.
///
/// The rich face (§5b): everything Kea can be told about one network, minus
/// everything this module has already decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pooled {
    /// The logical name, which is also its interface's.
    pub network: String,
    /// This machine's address on it, without its prefix length: what a
    /// client is told its router is.
    pub address: String,
    /// The resolvers a client is told to ask, each once: this machine's
    /// address where atomos's resolver serves the network, the addresses
    /// of the project's own resolvers there where it does not (roadmap
    /// M3.172), and none where neither -- the network's DNS then the
    /// person's own business.
    pub resolvers: Vec<String>,
    /// Whether a client is told this machine's address as its clock: where
    /// atomos's time service serves the network.
    pub clock: bool,
    /// The network itself, `192.168.10.0/24`.
    pub subnet: String,
    /// The first and last address handed out.
    pub pool: (String, String),
    /// The domain names on this network live under, where atomos's
    /// resolver answers them: its own subdomain, the one it declares or its
    /// name (decision 0076). Told to its clients, and what a lease's name is
    /// qualified with -- always, so that no client names a name at the top
    /// of the tree, or one directly under the instance's domain, where it
    /// could be a public one. None where atomos serves no DNS there: no
    /// lease is named, and its clients are told no domain.
    pub domain: Option<String>,
    /// The project's other machines that take their address here by DHCP
    /// (round 15): the name each one's lease asks for, which is its alone.
    pub members: Vec<Member>,
    /// The names under [`Pooled::domain`] the network publishes already --
    /// the machines' the configuration gives -- which no lease takes.
    pub taken: Vec<String>,
}

/// A machine of the project that takes its address on a network by DHCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The name its lease is answered by: its own, under the network's
    /// domain.
    pub name: String,
    /// The hardware address it is on the network by, which the name is
    /// given to alone -- and, where the configuration does not know it, to
    /// no client.
    pub hardware: Option<String>,
    /// The names it is answered by besides, at its lease's address: its
    /// whole name, where that is another.
    pub aliases: Vec<String>,
}

/// Hand addresses out on a network: its part of Kea's configuration.
///
/// The interface other modules call (§5a).
///
/// # Errors
///
/// [`Error::Unsupported`] for a network whose subnet is none, which the check
/// step refuses before a build; [`Error::Tree`] naming the file.
pub fn pool(build: &mut Build<'_>, pooled: &Pooled) -> Result<(), Error> {
    let Pooled {
        network,
        address,
        resolvers,
        clock,
        subnet,
        pool: (first, last),
        domain,
        members,
        taken,
    } = pooled;
    let Some((octets, length)) = atomos_config::schema::networks::parse_cidr(subnet)
        .map(atomos_config::schema::networks::Fixed::cidr)
        .filter(|(octets, _)| u32::from_be_bytes(*octets) != 0)
    else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the network {network} is on {subnet:?}, which is no network: the check step \
                 refuses that before a build"
            ),
        });
    };
    // Kea's number for it: its first address, as the 32 bits it is. Unique on
    // a machine, as two networks it serves do not overlap, and the same at
    // every build, which a lease is kept against.
    let id = u32::from_be_bytes(octets);
    let base = octets.map(|octet| octet.to_string()).join(".");
    // The router: this machine. The resolver, the clock and the domain a
    // name here is under where atomos serves them there (roadmap M3.172):
    // what is left out is not told.
    let option =
        |name: &str, data: &str| format!("{{ \"name\": \"{name}\", \"data\": \"{data}\" }}");
    let mut options = vec![option("routers", address)];
    if !resolvers.is_empty() {
        options.push(option("domain-name-servers", &resolvers.join(", ")));
    }
    if *clock {
        options.push(option("ntp-servers", address));
    }
    options.extend(domain.iter().map(|domain| option("domain-name", domain)));
    // And what a lease's name is qualified with.
    let suffix = domain
        .as_ref()
        .map_or_default(|domain| format!(",\n\x20   \"ddns-qualifying-suffix\": \"{domain}\""));
    let out = format!(
        "{{\n\
         \x20   # Kea's number for {network}: its first address, as 32 bits.\n\
         \x20   \"id\": {id},\n\
         \x20   \"subnet\": \"{subnet}\",\n\
         \x20   \"pools\": [ {{ \"pool\": \"{first} - {last}\" }} ],\n\
         \x20   # The router: this machine; the resolver, the clock and the domain a\n\
         \x20   # name here is under, which a lease's name is qualified with, where\n\
         \x20   # they are served here.\n\
         \x20   \"option-data\": [\n\
         \x20       {}\n\
         \x20   ]{suffix}\n\
         }}\n",
        options.join(",\n        ")
    );
    systemfile::install(
        build.image,
        &SystemFile {
            path: kea_subnet_file(network),
            contents: out,
            because: format!("networks.{network}.dhcp, which this machine hands out"),
        },
    )?;
    let Some(domain) = domain else {
        return Ok(());
    };
    systemfile::install(
        build.image,
        &SystemFile {
            path: lease_names_file(network),
            contents: names(id, (&base, length), domain, members, taken),
            because: format!("what a lease on {network} may be named (decision 0076)"),
        },
    )
}

/// What a network's leases may be named: the file [`PROGRAM`] reads for the
/// network numbered `id`, at `base` of `length`, under `domain`.
fn names(
    id: u32,
    (base, length): (&str, u8),
    domain: &str,
    members: &[Member],
    taken: &[String],
) -> String {
    let mut names = format!(
        "# The network: Kea's number for it, its first address and its prefix's\n\
         # length, and the domain a lease's name is under -- one label, qualified\n\
         # with it.\n\
         network {id} {base} {length} {domain}\n\
         # A label no lease here is named by: what a client finds a proxy's\n\
         # configuration by unasked, and the loopback's name.\n"
    );
    for label in NEVER_GIVEN {
        let _ = writeln!(names, "refused {label}");
    }
    // The machine's own name among them, always: never a lease's.
    names.push_str("# A name the network publishes already, which no lease takes.\n");
    for name in taken {
        let _ = writeln!(names, "taken {name}");
    }
    if !members.is_empty() {
        names.push_str(
            "# A machine of the project that takes its address here: its name, given\n\
             # to the lease of its hardware address alone -- to none, where that is\n\
             # not known (-) -- and the names that lease is answered by besides.\n",
        );
    }
    for member in members {
        let _ = writeln!(
            names,
            "reserved {} {}",
            member.name,
            member.hardware.as_deref().unwrap_or("-")
        );
        if !member.aliases.is_empty() {
            let _ = writeln!(names, "alias {} {}", member.name, member.aliases.join(" "));
        }
    }
    names
}

/// The program that tells the resolver the names of the leases, its places
/// filled: the lease files of every network of `networks`.
fn program(networks: &[String]) -> String {
    let leases: Vec<String> = networks
        .iter()
        .map(|network| {
            atomos_ingress_definition::leases::of(std::path::Path::new(STATE), network)
                .display()
                .to_string()
        })
        .collect();
    PROGRAM_TEXT
        .replace("@LEASES@", &leases.join(" "))
        .replace("@NAMES@", NAMES)
        .replace("@TTL@", &unbound::TTL.to_string())
        .replace("@RETOLD@", &RETOLD.to_string())
}

/// What tells the resolver the names of the leases (M5.4, decision 0076).
///
/// Kea tells nobody anything: it keeps its leases in its own file, and this
/// program -- a service of its own, as a user of its own, with nothing but
/// the right to read that file and to reach Unbound's control socket --
/// reads them, every time a line is added to it, and tells Unbound what
/// they are now. Read whole, never followed lease by lease: what Kea's file
/// says is what is answered, in whatever order Kea wrote it, and a name
/// missed is answered at the next line. Everything Kea wrote is somebody
/// else's words, held to what a lease may be called before a byte of it
/// reaches the resolver: a client names itself, so its name is one label,
/// lower-cased, under its network's domain -- the only domain Kea's file
/// may name it under; the address is in the network the lease is on, and
/// the lease is one Kea still holds.
///
/// And nobody's name is taken: a label the network's file refuses, a name
/// it publishes or answers a lease by besides its own, and a name of the
/// project's machines but by the lease of the hardware address it is bound
/// to on its network, are no client's. Of the clients left asking for one
/// name, the one that holds it keeps it while its lease lasts, and the first
/// to ask for it is given it when it is free. Each refusal is said once on standard
/// error, at the journal's warning, with the name, the hardware address and
/// the address -- what was validated, and nothing else Kea wrote.
///
/// What it told Unbound it keeps, so that a name no lease has any more is
/// taken back, and who holds which name is known at the next reading;
/// every name a lease has is told again each time, which Unbound keeps
/// once. Unbound forgets what it was told at a reload, which reads its
/// configuration again: the service is reloaded with Unbound, and its
/// reload, `again`, has it tell every name at once and once more [`RETOLD`]
/// seconds later, by when Unbound has read its configuration. Nothing else
/// wakes it: it told every name again every ten seconds before, whether or
/// not anything had changed -- eight programs started each time, which kept
/// an idle router busy and an emulated one at a fifth of its pace (the long
/// run at ea0d39c0).
const PROGRAM_TEXT: &str = r#"#!/bin/sh
# Written by atomos: tells Unbound the names of the addresses Kea hands out,
# read from Kea's own file of leases (M5.4, decision 0076).
# Changes here are replaced on the next build; change the configuration instead.
set -u
# Each network's Kea's file of leases: names Kea's state directory and the
# networks give, of letters, digits, `-` and `_` alone.
leases='@LEASES@'
names=@NAMES@
answered=${STATE_DIRECTORY:?}/answered
refused=${STATE_DIRECTORY:?}/refused
ttl=@TTL@
# What it is told to do, a line each: a line of Kea's, or `again`.
events=${RUNTIME_DIRECTORY:?}/events

# Its reload: Unbound was reloaded, and forgot every name it was told.
if [ "${1:-}" = again ]; then
    echo again > "$events"
    exit
fi

# Each network's leases as its Kea reads them at its start: the file its
# cleanup made, or the two it makes that from, then the file it writes to now.
files() {
    for file in $leases; do
        if [ -f "$file.completed" ]; then
            echo "$file.completed"
        else
            for earlier in "$file.2" "$file.1"; do
                if [ -f "$earlier" ]; then echo "$earlier"; fi
            done
        fi
        if [ -f "$file" ]; then echo "$file"; fi
    done
}

# Every record the leases name now, a line each, as Unbound takes it; and
# every lease refused its name, a line each in the file of refusals.
named='
function number(address, octet,   count, i) {
    count = split(address, octet, ".")
    if (count != 4) return -1
    for (i = 1; i <= 4; i++)
        if (octet[i] !~ /^[0-9]+$/ || length(octet[i]) > 3 || octet[i] + 0 > 255) return -1
    return ((octet[1] * 256 + octet[2]) * 256 + octet[3]) * 256 + octet[4]
}
function refuse(name, address, why) {
    print name " " hardware[address] " " address " " why > refusals
}
function keeps(one, other, name) {
    if (holder[name] == one) return 1
    if (holder[name] == other) return 0
    if (since[one] != since[other]) return since[one] < since[other]
    return one < other
}
phase == "names" && FNR == 1 { on = "" }
phase == "names" && $1 == "network" && NF == 5 {
    on = $2; first[$2] = number($3); size[$2] = 2 ^ (32 - $4); domain[$2] = $5; next
}
phase == "names" && $1 == "refused" && NF == 2 && on != "" { never[on, $2] = 1; next }
phase == "names" && $1 == "taken" && NF == 2 { taken[$2] = 1; next }
phase == "names" && $1 == "reserved" && NF == 3 && on != "" { bound[$2] = $3; next }
phase == "names" && $1 == "alias" && NF >= 3 {
    for (i = 3; i <= NF; i++) { also[$2] = also[$2] " " $i; taken[$i] = 1 }
    next
}
phase == "answered" && NF == 5 && $3 == "IN" && $4 == "A" {
    name = $1; sub(/\.$/, "", name); holder[name] = $5; next
}
phase == "leases" && FNR == 1 {
    fields = NF
    for (i = 1; i <= NF; i++) column[$i] = i
    next
}
phase == "leases" && NF == fields && column["address"] && column["hostname"] && column["hwaddr"] {
    address = $column["address"]
    subnet[address] = $column["subnet_id"]; hostname[address] = $column["hostname"]
    expire[address] = $column["expire"]; lifetime[address] = $column["valid_lifetime"]
    state[address] = $column["state"]; hardware[address] = tolower($column["hwaddr"])
}
END {
    for (address in subnet) {
        id = subnet[address]
        if (state[address] != "0" || lifetime[address] + 0 <= 0 || expire[address] + 0 <= now) continue
        if (!(id in domain)) continue
        at = number(address)
        if (at < 0 || at < first[id] || at >= first[id] + size[id]) continue
        name = tolower(hostname[address]); sub(/\.$/, "", name)
        label = name; under = ""
        if (index(name, ".")) { label = substr(name, 1, index(name, ".") - 1); under = substr(name, index(name, ".") + 1) }
        if (under != "" && under != domain[id]) continue
        if (length(label) > 63 || label !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) continue
        name = label "." domain[id]
        if (hardware[address] !~ /^[0-9a-f][0-9a-f](:[0-9a-f][0-9a-f])*$/) hardware[address] = "-"
        if ((id, label) in never) { refuse(name, address, "never"); continue }
        if (name in taken) { refuse(name, address, "published"); continue }
        if (name in bound && (bound[name] == "-" || bound[name] != hardware[address])) {
            refuse(name, address, "reserved"); continue
        }
        since[address] = expire[address] - lifetime[address]
        asking[name, ++count[name]] = address
    }
    for (name in count) {
        keeper = asking[name, 1]
        for (i = 2; i <= count[name]; i++) if (keeps(asking[name, i], keeper, name)) keeper = asking[name, i]
        for (i = 1; i <= count[name]; i++) if (asking[name, i] != keeper) refuse(name, asking[name, i], "held")
        split(keeper, octet, ".")
        print name ". " ttl " IN A " keeper
        aliases = split(also[name], alias, " ")
        for (i = 1; i <= aliases; i++) print alias[i] ". " ttl " IN A " keeper
        print octet[4] "." octet[3] "." octet[2] "." octet[1] ".in-addr.arpa. " ttl " IN PTR " name "."
    }
}'

# Why a lease was refused its name, as the journal says it.
because() {
    case $1 in
    never) echo "a name no client is given" ;;
    published) echo "a name the network publishes already" ;;
    reserved) echo "the name of a machine of the project, bound to another hardware address or to none" ;;
    held) echo "held by another lease while it lasts" ;;
    esac
}

# Tell Unbound what the leases name now, and take back what they no longer
# do: a name by its every record, the ones it still has told again after.
# Every refusal not said before is said first, at the journal's warning.
tell() {
    set -- "$names"/*.conf
    [ -f "$1" ] || return 0
    [ -f "$answered" ] || : > "$answered"
    [ -f "$refused" ] || : > "$refused"
    : > "$refused.new"
    awk -v now="$(date +%s)" -v ttl="$ttl" -v refusals="$refused.new" "$named" phase=names "$@" \
        phase=answered "$answered" FS=, phase=leases $(files) | LC_ALL=C sort -u > "$answered.new" \
        || return 1
    LC_ALL=C sort -u -o "$refused.new" "$refused.new"
    LC_ALL=C comm -13 "$refused" "$refused.new" | while read -r name hardware address why; do
        echo "<4>refused $name to $hardware at $address: $(because "$why")" >&2
    done
    mv "$refused.new" "$refused"
    LC_ALL=C comm -23 "$answered" "$answered.new" | cut -d ' ' -f 1 | LC_ALL=C sort -u \
        | /usr/sbin/unbound-control local_datas_remove > /dev/null || return 1
    /usr/sbin/unbound-control local_datas < "$answered.new" > /dev/null || return 1
    mv "$answered.new" "$answered"
}

rm -f "$events"
mkfifo -m 0600 "$events" || exit 1
# Held open both ways, so that neither a writer nor this reader waits for
# the other to open it.
exec 3<> "$events"
# Every line a Kea adds is a lease handed out, renewed, released or ended --
# each file followed by its name across Kea's cleanup, which moves it aside
# and starts another -- its start, and every reload of Unbound's: told at
# once, and again once Unbound has read its configuration.
# shellcheck disable=SC2086 # a word each, as the networks name them
tail -n 1 -F $leases >&3 2> /dev/null &
echo >&3
while read -r event <&3; do
    # A telling that failed -- Unbound not answering yet -- is tried again
    # every @RETOLD@ seconds until it is told; nothing else waits on a clock.
    until tell; do sleep @RETOLD@; done
    if [ "$event" = again ]; then
        { sleep @RETOLD@ && echo >&3; } &
    fi
done
"#;

/// The module itself, for the registry.
///
/// It contributes no steps: the `networks` block says which networks exist and
/// which hand addresses out, and that module calls this one (§5a). A
/// network's addresses are asked for through [`hand_out`] and [`pool`], by
/// the module that knows which networks there are.
#[derive(Debug)]
pub struct Kea;

impl Module for Kea {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID, unbound::ID]
    }
}

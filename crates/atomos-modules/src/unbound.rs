// SPDX-License-Identifier: Apache-2.0

//! `unbound` — the resolver of every network this machine runs.
//!
//! A base module [§5a]: names for a network this machine *provides*, and for
//! the machine itself, written as one file for the machine and one per
//! network. Every module that wants a network's names answered -- the network
//! block today -- goes through here, so that what a served network is told is
//! decided once ([decision 0047], which put Unbound where dnsmasq was).
//!
//! ## What this module decides, and no caller can
//!
//! - **A network is answered on its own address, bound before it is there.**
//!   Unbound binds the address this machine has on the network, with
//!   `ip-freebind`: a socket gets its network's name and its address from the
//!   network phase, which can be after Unbound starts, and a socket bound to
//!   an address that went and came back is still bound when it is back -- the
//!   fault dnsmasq's `bind-dynamic` had (measurement 0058).
//! - **The machine's own name is its address on the network that asks.** A
//!   view per network, chosen by the asker's address: `/etc/hosts` gives the
//!   machine's name as `127.0.1.1`, which, answered to a client, is the
//!   client.
//! - **The names we serve are ours.** A network's subdomain -- the one it
//!   declares, or, where it hands addresses out, its name (decision 0076) --
//!   is a static zone: a name under it is answered here or refused here, and
//!   never asked of the internet -- which is both faster and one fewer place our names are seen.
//! - **These resolvers and nothing else.** Forwarded, never resolved from the
//!   root by itself (`forward-first: no`): a resolver the operator named
//!   answers, or nobody does. That holds beneath the zones of a policy's
//!   too, which Unbound would otherwise resolve from the root's servers by
//!   itself, in the clear -- it punches a hole in the forwarding at every
//!   authority's zone (`make_auth_holes` in its `iter_fwd.c`), and so it
//!   asked the root's servers for a feed's canary while its resolvers were
//!   out of reach (rootleak, 2026-12-26): each such zone is written beside a
//!   zone forwarded at its very name ([`protect`]).
//! - **Its own names answered here.** Beneath its zones of a policy's, a
//!   name none of them holds -- a feed's canary before the feed is fetched
//!   -- is answered as absent by the last of them, [`ABSENT`], and logged
//!   so: asked of nobody, not even its resolvers.
//! - **Every answer checked** against the root's keys as Debian's
//!   `dns-root-data` ships them, unless the configuration says otherwise in so
//!   many words (Q-151).
//! - **A question in the clear is unpredictable** (RFC 5452): its ID and its
//!   source port Unbound's own draws, the port from those above 1024 IANA
//!   has not assigned -- the ports below written left out
//!   (`atomos_config::schema::dns::QUESTION_PORTS`), which the claim
//!   `dns:unpredictable` holds the questions the world sees to.
//!
//! ## Where a query nobody here can answer goes
//!
//! The operator says, in the `dns` block; a machine with no way out asks
//! nobody and refuses every name it does not serve at once (Q-268).
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [decision 0047]: ../../../docs/decisions/0047-k3s-and-the-cluster-stack.md

use core::net::IpAddr;
use core::net::Ipv4Addr;
use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::schema::dns::{
    Forwarding, ProjectResolver, Resolution, SERVED_CERTIFICATE, SERVED_KEY,
};
use atomos_config::threats;
use atomos_dns::TLS_PORT;
use atomos_dns::message::{CLASS_IN, Data, Record};
use atomos_dns::name::Name;
use atomos_dns::presentation;
use atomos_ip_address::{
    Family, IPV4_MAPPED, IPV6_SITE_LOCAL, LOCAL_NETWORK, Prefix, Reach, Scope,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Capability, Directories, Enforcement, GroupAccess, Kind, Network,
    ProgramManifest, Recovery, Restart, User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("unbound");

/// The configuration Unbound reads: this module's, whole. Debian's names a
/// directory whose files track the root's keys by RFC 5011, which a fragment
/// beside them cannot take back and a static anchor cannot sit beside -- so
/// the file is configuration, and §12a makes it ours to rewrite (Debian's
/// two fragments stay, and nothing reads them).
pub const CONFIGURATION: &str = atomos_unbound_control::CONFIGURATION;

/// The directory of fragments the configuration reads last: a served
/// network's file, and on a test image the world's key and a breaker's
/// moment -- where the client and the reload find it too.
pub const FRAGMENTS: &str = atomos_unbound_control::FRAGMENTS;

/// The root's keys, as Debian's `dns-root-data` ships them.
const ROOT_KEYS: &str = "/usr/share/dns/root.key";

/// What the package is called, and what reads these files.
const PACKAGE: &str = "unbound";

/// The root's keys, which Unbound's package only recommends.
const ANCHORS: &str = "dns-root-data";

/// And what asks, by hand, when somebody needs to know why a name does not
/// resolve.
///
/// The derived expectations ask with `dig` -- whether a resolver answers is a
/// question only a query can settle (§7) -- so the tool that asks is part of
/// what a machine with a resolver has. It is also the first thing anybody
/// reaches for at three in the morning.
const CLIENT: &str = "bind9-dnsutils";

/// All [`resolve`] installs: the resolver, its anchors and what asks it.
pub(crate) const PACKAGES: &[&str] = &[PACKAGE, ANCHORS, CLIENT];

/// Its unit, atomos's own ([`unit()`]): the name the claims ask it by.
pub const UNIT: &str = atomos_config::schema::dns::RESOLVER_UNIT;

/// The resolver itself, which its unit starts.
const PROGRAM: &str = "/usr/sbin/unbound";

/// The resolver as a check of the boot's assessment (Q-383): every name the
/// machine and its networks resolve. It binds each address it serves
/// whether the address is there yet or not (`ip-freebind`), and asks the
/// world only as it is asked: so it starts before any network is up, and
/// needs nothing before it.
const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: UNIT,
    prerequisites: &[],
    passed: None,
};

/// The account it runs as, its package's, and the group whose members
/// reach its control socket: the names of the leases' and the threat feeds'
/// loader's units name it as theirs, and the firewall its questions by.
pub(crate) const ACCOUNT: &str = atomos_config::filtering::RESOLVER_ACCOUNT;

/// How Unbound is started again after it failed: after a second, then
/// waits that grow to a minute, for as long as it fails -- a resolver that
/// serves the networks, as each network's Kea is (the builder's
/// [`Restart::Recovering`]).
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// Unbound's unit, atomos's own (Q-091, the owner, 2026-12-23 07:20): it
/// answers strangers on every network this machine serves and parses what
/// the internet sends, and runs as its own account from its first
/// instruction, with nothing beyond binding port 53 -- no root at any
/// moment, nothing to drop to and nobody to become.
///
/// - **Ready when it says so** (`Type=notify`): Unbound tells systemd once
///   its ports are bound, and what is ordered after it -- the names of the
///   leases, the threat feeds' loader -- finds it answering.
/// - **Started again after every failure**, a second to a minute apart, and
///   never given up ([`Restart::Recovering`]): a passing fault
///   must not leave the networks it serves unanswered for good, nor a
///   version on trial fall back for it.
/// - **Reloaded by atomos's own program** (`atomos-unbound-reload`, as its
///   own account, decision 0313): it tells Unbound `reload` over the
///   control socket, which Unbound answers before it reads anything, and
///   then asks its status, which only the loop that runs with the
///   configuration read again answers -- so the reload is done once Unbound
///   said `RELOADING=1` and `READY=1` and serves the new configuration, by
///   Unbound's code and not a race. What is told it after its
///   configuration is told it again after every reload all the same (the
///   names of the leases are), since a reload forgets it. A configuration
///   Unbound cannot read ends it at the reload, as a signal did, and the
///   reload fails; it is started again as after any failure, and comes up
///   once the configuration is mended (measurement 0225:
///   `Type=notify-reload` is never told the reload it waits for, as Unbound
///   says `RELOADING=1` without the time systemd matches it by; a signal
///   returns before the configuration is read).
/// - **Its control socket its group's** (`RuntimeDirectory=unbound`, mode
///   0750): Unbound makes the socket its own and its group's to write
///   (0660), whatever the umask, and the names of the leases and the feeds'
///   loader reach it as members of the group. The directory goes with each
///   run: Unbound makes the socket anew at every start, and a runtime
///   directory is kept only for a oneshot whose last word is read after it
///   ended.
/// - **IPv4 and the local sockets, and netlink**, over which it lists the
///   machine's addresses (`getifaddrs`) before it binds the ones its
///   configuration names, and refuses to start where it cannot.
/// - It writes nothing: what it keeps across a start is read from its
///   configuration; and where it asks over TLS, `OpenSSL` holds it to the
///   machine's own policy, as it holds every program
///   ([`crate::openssl`]).
/// - **It never waits for the keyring.** Where the machine serves DNS over
///   TLS (Q-634), [`FRONT_UNIT`] does, and waits for the keyring alone: a
///   vault that waits for its passphrase, or a keyring that cannot issue,
///   costs the networks DNS over TLS alone, never the resolver on port 53
///   they are up by (decision 0152 §7). Unbound takes the front's
///   connections on the loopback ([`PROXIED`]).
///
/// The one unit of Unbound's in an image: Debian's, and the helper it ran as
/// root around every start, are not unpacked ([`apt`]'s `NOT_UNPACKED`).
#[must_use]
pub fn unit() -> systemd::Service {
    let program = ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(ACCOUNT.to_owned()),
        capabilities: vec![Capability::BindPrivilegedPort],
        // A /dev of its own, with the pseudo devices alone: it is granted
        // none.
        private_devices: true,
        families: vec![AddressFamily::Netlink],
        restart: Restart::Recovering(RECOVERY),
        reload: vec![atomos_programs::UNBOUND_RELOAD.path.to_owned()],
        directories: Directories {
            runtime: vec![ACCOUNT.to_owned()],
            group_access: GroupAccess::Connect,
            ..Directories::default()
        },
        ..ProgramManifest::new(
            UNIT.trim_end_matches(".service"),
            "Answer names for this machine and the networks it serves",
        )
        .running(&[PROGRAM, "-d", "-p"])
        .reaching(Network::Ipv4)
    };
    systemd::Service {
        after: vec!["network.target".to_owned()],
        before: vec!["nss-lookup.target".to_owned()],
        wants: vec!["nss-lookup.target".to_owned()],
        ..systemd::Service::declared(program)
            .in_layer(Layer::Network)
            .at_boot(
                Stage::MultiUser,
                "names are answered for this machine and its networks from the start",
            )
    }
}

/// Where this machine asks about names it does not serve.
///
/// One file for the whole machine rather than one per network: what a
/// resolver forwards to is a property of the machine, and two networks served
/// by one Unbound do not get to disagree about it (§11c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// Where every name it does not answer itself is asked.
    pub root: Root,
    /// Whether an answer naming an address of a private network is refused:
    /// where every resolver is on the internet, which never answers with one
    /// honestly (`atomos_config::schema::dns::Dns::asks_only_the_internet`).
    pub refuse_rebinding: bool,
    /// Whether every answer's signatures are checked before it is passed on:
    /// unless `dns.dnssec: false` says otherwise (Q-151).
    pub validate: bool,
    /// Whether answers are held to response policy zones -- the threat
    /// feeds' and the names never refused ([`protect`], decision 0089):
    /// wherever the machine asks upstream.
    pub protected: bool,
    /// The zones of the project's names, asked of the project's resolvers
    /// rather than upstream (`atomos_config::schema::Config::project_zones`).
    pub project: Vec<Zone>,
    /// Where the machine serves DNS over TLS on the networks it runs and
    /// serves the DNS of (Q-634), through [`FRONT_UNIT`]: which Unbound
    /// takes the front's connections for ([`PROXIED`]). None where it
    /// serves the DNS of none.
    pub served: Option<Listener>,
    /// Where the image holds the project's root, which the trust module
    /// puts at `atomos_config::project::Trust::FILE`: the one authority the
    /// project's resolvers are checked against where they are the only ones
    /// it asks over TLS. None in an image built before the root was made,
    /// which the configuration warns of.
    pub project_root: Option<String>,
}

/// Where a resolver asks every name it does not answer itself: the root's
/// zone, forwarded -- never resolved from the root's servers by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Root {
    /// Nobody: a machine with no way out (Q-268), which refuses every name
    /// it does not serve at once.
    Refused,
    /// The resolvers its `dns` block names, never none.
    Upstream(Resolvers),
    /// The project's resolvers that run the networks it is on, over TLS
    /// under each one's name there, never none: a machine that names no
    /// resolvers and runs no network (Q-634, roadmap M3.196's first
    /// sentence).
    Project(Vec<ProjectResolver>),
}

impl Root {
    /// As the resolvers `resolvers` say: nobody where they name none.
    #[must_use]
    pub fn of(resolvers: Resolvers) -> Self {
        if resolvers.addresses.is_empty() {
            Self::Refused
        } else {
            Self::Upstream(resolvers)
        }
    }
}

/// DNS over TLS (RFC 7858) as a machine that runs networks serves it, on
/// port 853 beside 53 on every network it runs and serves the DNS of
/// (Q-634): the one listener, [`FRONT_UNIT`]'s, said in one place -- the
/// addresses it is bound to, the networks it is open to, its port, the
/// names its certificate is issued for, the intermediate it is issued from
/// and the credentials the keyring gives it as.
///
/// Unbound itself never serves port 853: it binds its ports only when it
/// starts, and a port of TLS without its key answers in the clear
/// (measured on Unbound 1.26.3, 2026-12-28), while the certificate comes
/// from the keyring, which Unbound must never wait for (decision 0152 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// This machine's names on the networks it runs and serves the DNS of,
    /// under the instance's domain (`atomos_config::schema::dns::served_names`):
    /// each a name, never an address (Q-365).
    pub names: Vec<String>,
    /// The addresses it is bound to: on every network it runs and serves the
    /// DNS of, its own address there, and a pair's virtual address
    /// (`atomos_config::schema::dns::served_addresses`).
    pub addresses: Vec<String>,
    /// The networks it takes connections from, as subnets.
    pub networks: Vec<String>,
    /// Its port, DNS over TLS's.
    pub port: u16,
    /// The credential its certificate is, and the one its key is.
    pub credentials: (&'static str, &'static str),
    /// The vault entry of the machine's issuing intermediate its
    /// certificate is issued from (Q-485).
    pub issuing: String,
}

impl Listener {
    /// The listener for `names` on `addresses`, open to `networks`: on
    /// [`TLS_PORT`], under [`SERVED_CERTIFICATE`] and [`SERVED_KEY`], issued
    /// from the intermediate the vault entry `issuing` holds.
    #[must_use]
    pub fn new(
        names: Vec<String>,
        addresses: Vec<String>,
        networks: Vec<String>,
        issuing: String,
    ) -> Self {
        Self {
            names,
            addresses,
            networks,
            port: TLS_PORT,
            credentials: (SERVED_CERTIFICATE, SERVED_KEY),
            issuing,
        }
    }
}

/// The service that serves DNS over TLS for Unbound (Q-634):
/// `atomos-resolver-tls`.
pub const FRONT_UNIT: &str = atomos_config::schema::dns::SERVED_UNIT;

/// The port of the loopback Unbound takes [`FRONT_UNIT`]'s connections on,
/// each begun with PROXY v2's header, which says the client's address:
/// Unbound's access control and views answer that client as on port 53
/// (`proxy-protocol-port`, measured on Unbound 1.26.3, 2026-12-28). On
/// the loopback alone, which no network reaches -- and Unbound takes the
/// header from whoever connects there (measured the same day), and from
/// whoever sends it a datagram there too: it listens on the port over UDP
/// as well, and answers a datagram whose header names a client of a
/// network as that client (measured 2026-12-29). So the firewall lets
/// [`FRONT_ACCOUNT`]'s datagrams and connections alone reach it
/// ([`FRONT_ONLY`]). Unbound cannot be told to take the port over TCP
/// alone: `do-udp` is the whole server's, port 53's datagrams among them,
/// and none of Unbound 1.26.3's options of an interface says it
/// (`interface-action`, `-view`, `-tag` and the automatic ones).
pub const PROXIED: u16 = atomos_config::schema::dns::SERVED_PROXIED;

/// How many connections [`FRONT_UNIT`] carries at once, and Unbound takes
/// on each of its ports of TCP (`incoming-num-tcp`): one number, so that
/// the front never holds more than Unbound takes.
pub const FRONT_CONNECTIONS: usize = atomos_config::schema::dns::SERVED_CONNECTIONS;

/// The account [`FRONT_UNIT`] runs as: a service account of its own.
pub const FRONT_ACCOUNT: &str = atomos_config::schema::dns::SERVED_ACCOUNT;

/// Who may reach a port of the loopback: the datagrams and connections of
/// one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reserved {
    /// The port, over TCP and UDP.
    pub port: u16,
    /// The account whose datagrams and connections alone reach it.
    pub account: &'static str,
    /// The account whose answers alone leave it: its server's.
    pub server: &'static str,
}

/// [`PROXIED`], [`FRONT_ACCOUNT`]'s alone, and Unbound's answers there
/// its own: what the firewall module writes into the output chain of a
/// machine that serves DNS over TLS, which refuses every other account's
/// datagram and connection to it, root's among them, and drops what
/// another account bound to the port while Unbound is down sends from it.
/// Root can still take the rules away, or read what it wants of Unbound's
/// memory; and root or an account holding `CAP_NET_RAW` -- Kea's, `_kea`,
/// today -- can write a frame by a packet socket, which passes no output
/// hook. Such a frame for `127.0.0.1` is a martian, dropped before input,
/// while `accept_local` and `route_localnet` are 0 on every interface --
/// the guarantee, claimed (`dns:proxied_frames_martian/<setting>`) -- and reaches
/// the port only where both are 1 (measured on Linux 6.12, 2026-12-29):
/// the wall is against every other account of the machine's.
pub const FRONT_ONLY: Reserved = Reserved {
    port: PROXIED,
    account: FRONT_ACCOUNT,
    server: ACCOUNT,
};

/// What the time service asks its servers' names of over TLS itself
/// (decision 0207, "names over TLS"): where this machine's resolver
/// forwards every name to the project's resolvers ([`Root::Project`]) and
/// the image holds the project's root, which it proves them by
/// (`trusted`), those resolvers, each by its address and the name it
/// proves, and that root's file -- the same resolvers, under the same
/// names, proven by the same root, judged by a clock that may not be set
/// yet. None elsewhere, where the time service asks the machine's
/// resolver.
#[must_use]
pub fn names_over_tls(
    config: &atomos_config::schema::Config,
) -> Option<(Vec<ProjectResolver>, &'static str)> {
    let project = matches!(config.resolution(), Resolution::Local(Forwarding::Project));
    let rooted = config
        .trust
        .as_ref()
        .is_some_and(|trust| trust.root.is_some());
    (project && rooted).then(|| {
        (
            config.project_resolvers(),
            atomos_config::project::Trust::FILE,
        )
    })
}

/// [`FRONT_ONLY`] where `config`'s machine serves DNS over TLS -- it serves
/// the DNS of networks under certified names
/// (`atomos_config::schema::dns::served_names`) -- and nothing elsewhere:
/// what the firewall module writes, and where the networks module runs the
/// front.
#[must_use]
pub fn reserved(config: &atomos_config::schema::Config) -> Option<Reserved> {
    atomos_config::schema::dns::served_names(config).map(|_| FRONT_ONLY)
}

/// The variable glibc reads its tunables from as a program starts.
const GLIBC_TUNABLES: atomos_program_manifest::Variable =
    match atomos_program_manifest::Variable::new("GLIBC_TUNABLES") {
        Ok(variable) => variable,
        Err(_) => panic!("GLIBC_TUNABLES is a variable a unit sets"),
    };

/// The front's bound of glibc's arenas: eight, as many as glibc makes
/// before it asks how many processors there are. Each connection is served
/// on a thread of its own, and a thread that allocates takes an arena of
/// its own; past eight, glibc 2.41 bounds them at eight a processor, which
/// it counts from /sys/devices/system/cpu/online (glibc 2.39's
/// `arena_get2`, BZ 30945) -- a read the front's `AppArmor` profile
/// refuses and the machine's `hardening:nothing_refused` says (cut 8's
/// `routed`, 2027-01-01). With a bound given, glibc counts nothing, and
/// the ninth thread on shares an arena, as on a machine of one processor.
/// Measured on Debian's 2.41-12+deb13u6: sixteen threads allocating at
/// once opened the file once, four did not, and sixteen with this bound
/// did not.
pub const FRONT_ARENAS: &str = "glibc.malloc.arena_max=8";

/// [`FRONT_UNIT`] for `listener`: on the sockets systemd binds on its port
/// of each of its addresses, bound whether the machine holds the address
/// yet or not and open to its networks alone (`FreeBind=yes`, as the
/// clock's server's), under the certificate and key the keyring issues at
/// its every start -- it requires the keyring, as the clock's server does,
/// and the keyring's watch starts it again when it issues them anew -- each
/// query handed to Unbound at [`PROXIED`] of the loopback, the only address
/// it reaches, [`FRONT_CONNECTIONS`] at once, shared among the listener's
/// networks. Its own account, [`FRONT_ACCOUNT`], with no capability: it
/// binds nothing, and the firewall names the account ([`FRONT_ONLY`]). It
/// runs under its own `AppArmor` profile, enforced, loaded before it by the
/// one loader of the machine's enforced profiles
/// (`atomos_config::expectations::ENFORCED`).
#[must_use]
pub fn front_unit(listener: &Listener) -> systemd::Service {
    let (certificate, key) = listener.credentials;
    let (unbound, connections) = (
        format!("127.0.0.1:{PROXIED}"),
        FRONT_CONNECTIONS.to_string(),
    );
    // Where Unbound takes its connections, the account whose end of one
    // alone is sent a byte (`atomos_resolver_tls::peer`), how many at once,
    // and the networks that share them, each its share
    // (`atomos_resolver_tls`'s `serve::shares`).
    let arguments: Vec<&str> = [unbound.as_str(), ACCOUNT, connections.as_str()]
        .into_iter()
        .chain(listener.networks.iter().map(String::as_str))
        .collect();
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Exec,
        user: User::Fixed(FRONT_ACCOUNT.to_owned()),
        private_devices: true,
        // The kernel's sockets' diagnostics (`NETLINK_SOCK_DIAG`), asked
        // whose the other end of each connection to Unbound is before a
        // byte of it is sent. `AF_NETLINK` opens every netlink family to
        // `socket(2)`, as systemd holds families and not their protocols;
        // with no capability, what the process may do over it is read: the
        // sockets of the machine's network namespace with their users and
        // inodes, its interfaces, addresses and routes, and the uevents
        // anybody may hear -- changing any, or closing a socket
        // (`SOCK_DESTROY`), wants `CAP_NET_ADMIN`, which it does not hold.
        families: vec![AddressFamily::Netlink],
        credentials: [certificate, key]
            .map(|name| {
                (
                    name.to_owned(),
                    atomos_config::schema::vault::GIVE.to_owned(),
                )
            })
            .to_vec(),
        // What it reads beyond its credentials, said here and never in its
        // profile alone (decision 0411): the account database, which it
        // finds Unbound's uid in as it starts and does not start without
        // (`atomos_resolver_tls::serve::owned_by`); and OpenSSL's
        // configuration, which Debian's libssl reads as the server's TLS is
        // set up, as every service's that links atomos-cryptography -- with
        // `-`: a machine without it starts all the same.
        readable: vec![
            atomos_accounts::Database::Passwd.path().to_owned(),
            format!("-{}", crate::openssl::CONFIGURATION),
        ],
        // It reads what strangers send on port 853 and connects to
        // Unbound's port of the loopback: it runs under its own profile,
        // enforced, from its first start, never unconfined -- a profile
        // built before D-20270101-0213, which keeps it, compiled from this
        // manifest and the sockets its unit is handed (roadmap M4.9).
        apparmor: Enforcement::Enforced,
        // glibc's bound of its arenas given ([`FRONT_ARENAS`]): past eight,
        // glibc 2.41 would count the processors for one by reading
        // /sys/devices/system/cpu/online, which its profile refuses.
        // and UTC for its clock (`systemd::in_utc`): glibc reads no zone
        // file, neither the machine's nor another, which its profile does
        // not name.
        environment: [(GLIBC_TUNABLES, FRONT_ARENAS.to_owned()), systemd::in_utc()]
            .into_iter()
            .collect(),
        ..ProgramManifest::new(
            FRONT_UNIT.trim_end_matches(".service"),
            "Serve the resolver over TLS to the networks this machine runs",
        )
        .program(&atomos_programs::RESOLVER_TLS, &arguments)
        .reaching(Network::Loopback)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "the resolver is served over TLS to the networks from the start",
    );
    service.serving = Some(systemd::Serving {
        addresses: listener.addresses.clone(),
        datagrams: Vec::new(),
        streams: vec![listener.port],
        from: listener.networks.clone(),
    });
    let keyring = atomos_config::schema::vault::KEYRING_UNIT.to_owned();
    service.requires = vec![keyring.clone()];
    service.after = vec![keyring, UNIT.to_owned()];
    service
}

/// How a resolver upstream is asked over TLS: the name it proves, and the
/// store of roots that proof is checked against -- atomos's own, never an
/// organisation's authority the machine's people trust (Q-568;
/// [`atomos_cryptography::tls::trust::ATOMOS`], which the trust module
/// writes on every image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tls {
    /// The name.
    pub name: String,
    /// The store, a file of roots in PEM.
    pub store: String,
}

/// The resolvers every name this machine does not answer itself is asked
/// of: the operator's, in the `dns` block. Said in the step of each module
/// that writes a zone Unbound forwards -- the networks', for the root's,
/// and the threats', for each zone of a policy's -- by [`Resolvers::told`],
/// and read back by [`Resolvers::of_step`]: one spelling in both steps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolvers {
    /// Their addresses, which Unbound asks by their measured round trip.
    pub addresses: Vec<String>,
    /// The name each resolver proves over TLS, where it is asked over TLS
    /// (`dns.tls_name`, or following from resolvers atomos knows): port 853,
    /// TLS 1.3 alone, with the store of roots that proof is checked
    /// against. None only where `tls_name: none` asks in the clear.
    pub tls: Option<Tls>,
}

/// The input of a step that names the resolvers, apart by spaces.
const RESOLVERS: &str = "upstream";

/// The input of a step that names the name they prove over TLS.
const PROVEN: &str = "tls";

/// The input of a step that names the store of roots that proof is
/// checked against ([`Tls::store`]).
const STORE: &str = "trust_store";

impl Resolvers {
    /// As `dns` names them.
    #[must_use]
    pub fn of(dns: &atomos_config::schema::dns::Dns) -> Self {
        Self {
            addresses: dns
                .upstream
                .iter()
                .map(|resolver| resolver.value.clone())
                .collect(),
            tls: dns.proven_name().map(|name| Tls {
                name: name.value,
                store: atomos_cryptography::tls::trust::ATOMOS.to_owned(),
            }),
        }
    }

    /// `step`, told them.
    #[must_use]
    pub fn told(&self, step: Step) -> Step {
        let step = step.with(RESOLVERS, self.addresses.join(" "));
        match &self.tls {
            Some(Tls { name, store }) => step.with(PROVEN, name).with(STORE, store),
            None => step,
        }
    }

    /// How a zone forwarded to them asks them: over TLS under their name,
    /// or in the clear where `tls_name: none` says so.
    fn asked(&self) -> Asked<'_> {
        match &self.tls {
            Some(Tls { name, .. }) => Asked::Tls(
                self.addresses
                    .iter()
                    .map(|address| (address.as_str(), name.as_str()))
                    .collect(),
            ),
            None => Asked::Clear(&self.addresses),
        }
    }

    /// As [`Resolvers::told`] told `step` them; none where it was not.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] where it names a name to prove over TLS and
    /// no store of roots to check it against, which the planner does not
    /// produce: never a default store, where an organisation's authority
    /// the machine's people trust could answer for a resolver (Q-568).
    pub fn of_step(step: &Step) -> Result<Option<Self>, Error> {
        let Some(addresses) = step.inputs.get(RESOLVERS) else {
            return Ok(None);
        };
        let tls = match step.inputs.get(PROVEN) {
            Some(name) => Some(Tls {
                name: name.clone(),
                store: step
                    .inputs
                    .get(STORE)
                    .ok_or_else(|| Error::Unsupported {
                        module: step.module,
                        problem: format!(
                            "a step with no {STORE} in it, which the planner does not \
                             produce"
                        ),
                    })?
                    .clone(),
            }),
            None => None,
        };
        Ok(Some(Self {
            addresses: addresses
                .split(' ')
                .filter(|address| !address.is_empty())
                .map(str::to_owned)
                .collect(),
            tls,
        }))
    }
}

/// A zone asked of resolvers of its own, rather than upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// Its name, without the final dot.
    pub name: String,
    /// The resolvers that answer it: the project's own, on its own
    /// networks, over TLS under each one's name there (Q-634).
    pub resolvers: Vec<ProjectResolver>,
}

/// What no answer from the internet names honestly: an address at which a
/// browser reaches the machine itself, or something behind the firewall --
/// of the blocks of IANA's special-purpose and address space registries
/// the one scope table marks not globally reachable (decision 0364), those
/// of somebody's own network ([`LOCAL_NETWORK`], the same scopes
/// `atomos_config::schema::dns::Dns::asks_only_the_internet` judges a
/// resolver by), "this network", the loopback and the documentation's;
/// IPv4's broadcast address and IANA's own blocks of special purposes but
/// the anycast it routes; and IPv6's IPv4-mapped addresses, which a
/// dual-stack socket reaches over IPv4, and its former site-local block --
/// dnsmasq's guard refused each. Not the benchmarks' networks, multicast
/// or the space the IETF keeps: none is anybody's network, and the test
/// world stands its servers in the benchmarks' (`atomos_engine::world`).
/// IPv6's other special purposes are left as they were (Q-570).
fn unrouted() -> Vec<Prefix> {
    let refused = |scope: Scope| {
        LOCAL_NETWORK.contains(&scope)
            || matches!(
                scope,
                Scope::Unspecified | Scope::Loopback | Scope::Documentation
            )
    };
    let mut networks = atomos_ip_address::blocks(Family::Ipv4, |scope, reach| {
        reach == Reach::Limited
            && (refused(scope) || matches!(scope, Scope::Special | Scope::Broadcast))
    });
    networks.extend(atomos_ip_address::blocks(Family::Ipv6, |scope, reach| {
        reach == Reach::Limited && refused(scope)
    }));
    networks.extend([IPV4_MAPPED, IPV6_SITE_LOCAL]);
    networks
}

/// Install the resolver, and write down where queries go that this machine
/// cannot answer.
///
/// # Errors
///
/// [`Error::Tree`] naming the file, and what [`apt::install`] says when the
/// packages cannot be installed -- in which case nothing is written: a
/// configuration for a program that is not there is a file nothing reads.
pub fn resolve(
    build: &mut Build<'_>,
    upstream: &Upstream,
    failed: systemd::Failed,
) -> Result<(), Error> {
    // The resolver itself, which is in nobody's packages list: a machine that
    // serves a network needs one whether or not anybody wrote it down.
    apt::install(build, &Request::of(PACKAGES)?)?;
    systemd::install(build.image, crate::networks::ID, &unit())?;
    // Every name the machine and its networks resolve (Q-383).
    systemd::boot_check(build.image, crate::networks::ID, &CHECKED, failed)?;
    // DNS over TLS, served by a service of its own, which the keyring
    // issues a certificate for this machine's names on the networks it runs
    // at its every start.
    if let Some(served) = &upstream.served {
        crate::account::install(
            build.image,
            &crate::account::Account::service(&atomos_config::accounts::RESOLVER_FRONT),
        )?;
        systemd::install(build.image, crate::networks::ID, &front_unit(served))?;
        let (certificate, key) = served.credentials;
        crate::keyring::issue(
            build.image,
            crate::networks::ID,
            &crate::keyring::Issue {
                table: &atomos_config::schema::dns::served_table(),
                unit: FRONT_UNIT,
                certificate,
                key,
                issuing: &served.issuing,
                names: &served.names,
                why: "the resolver's service of DNS over TLS is issued a certificate for this \
                      machine's names, and its key, from the machine's issuing intermediate at \
                      every start (Q-634, Q-485)",
            },
        )?;
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: CONFIGURATION.to_owned(),
            contents: configuration(upstream),
            because: match &upstream.root {
                Root::Refused => "a machine with no way out asks nobody (Q-268)",
                Root::Upstream(_) => "dns.upstream, which is the operator's decision",
                Root::Project(_) => {
                    "the networks this machine is on, which machines of its project run, and \
                     whose resolvers it asks over TLS (Q-634)"
                }
            }
            .to_owned(),
        },
    )
}

/// What every Unbound atomos runs is, whatever it forwards to: its sockets,
/// its user, what it says of itself, what it refuses of an answer, and to
/// whom it says why it answered so -- the client that asked, and nobody else.
const SERVER: &str = "server:\n\
     \x20   # The machine asks its own resolver, on the loopback; every network it runs\n\
     \x20   # is answered on its own address, which that network's file binds.\n\
     \x20   interface: 127.0.0.1\n\
     \x20   # Bound before the address is there, and still bound when it comes back.\n\
     \x20   ip-freebind: yes\n\
     \x20   # IPv6 is off as a stack.\n\
     \x20   do-ip6: no\n\
     \x20   # Started as its own user by its unit: nobody to become, and no chroot.\n\
     \x20   username: \"\"\n\
     \x20   chroot: \"\"\n\
     \x20   # Who it is and which version it runs are nobody's business.\n\
     \x20   hide-identity: yes\n\
     \x20   hide-version: yes\n\
     \x20   # Answers no larger than cross any network unfragmented (DNS Flag Day\n\
     \x20   # 2020): Unbound's default since 1.12, said so that no default moves it.\n\
     \x20   edns-buffer-size: 1232\n\
     \x20   # What an answer may not carry, each said so that no default moves it:\n\
     \x20   # records beside it from outside the zone that answers (glue), or of a\n\
     \x20   # kind nobody asked for; a signed zone's answer with its signatures taken\n\
     \x20   # away; a name below one proven not to exist; a query too large to be an\n\
     \x20   # honest one, or an answer shorter than the buffer it was asked with.\n\
     \x20   harden-glue: yes\n\
     \x20   harden-unknown-additional: yes\n\
     \x20   harden-dnssec-stripped: yes\n\
     \x20   harden-below-nxdomain: yes\n\
     \x20   harden-large-queries: yes\n\
     \x20   harden-short-bufsize: yes\n\
     \x20   # Answers nobody asked for are counted, and past ten million the caches are\n\
     \x20   # thrown away -- a poisoning attempt is that many guesses (Unbound's own\n\
     \x20   # advice; its default counts nothing).\n\
     \x20   unwanted-reply-threshold: 10000000\n\
     \x20   # A name proven not to exist proves every name under it absent, and a\n\
     \x20   # signed denial answers for the names between the two it names (RFC 8198).\n\
     \x20   aggressive-nsec: yes\n\
     \x20   # A resolver that failed while the way out was gone is asked again, one\n\
     \x20   # question of the clients' every 13 seconds at most, from the moment the\n\
     \x20   # way is back: probed, though it counts as out of reach, and its timeout\n\
     \x20   # held to 12 seconds -- by default it is asked nothing for up to 15\n\
     \x20   # minutes (infra-host-ttl) and its timeout doubles to two minutes. 12000\n\
     \x20   # is the least cap a reload keeps: Unbound works out the timeout a probe\n\
     \x20   # takes over at anew at each reload from the one it had, and below 12000\n\
     \x20   # the first reload sets it to 12000, which a capped timeout never reaches -- a\n\
     \x20   # resolver at the cap asked nothing for 15 minutes. No flood of probes\n\
     \x20   # (measurement 0440).\n\
     \x20   infra-keep-probing: yes\n\
     \x20   infra-cache-max-rtt: 12000\n\
     \x20   # Why an answer is what it is, said to the client that asked, in the answer\n\
     \x20   # itself (Extended DNS Errors, RFC 8914), and to nobody else: a report of\n\
     \x20   # it (RFC 9567) would tell the agent a zone names what was asked here, so\n\
     \x20   # it is said no, so that no default moves it.\n\
     \x20   ede: yes\n\
     \x20   dns-error-reporting: no\n";

/// Unbound's configuration: the machine's half, the networks' in
/// [`FRAGMENTS`]. Said here, rather than only written, for the tests that run
/// Unbound on it beside the program of another crate's (`atomos-testd`'s
/// world).
#[must_use]
pub fn configuration(upstream: &Upstream) -> String {
    let mut out = String::from(SERVER);
    let _ = writeln!(
        out,
        "    # A question in the clear leaves from a port of its own, drawn from those\n\
         \x20   # above 1024 that IANA has not assigned, so that a forger must guess it\n\
         \x20   # beside the question's ID (RFC 5452, 9.2): the ports below, said so\n\
         \x20   # that no default moves them.\n\
         {}",
        atomos_config::schema::dns::question_ports()
    );
    if upstream.protected {
        let _ = writeln!(
            out,
            "    # Answers held to the response policy zones of {}, before\n\
             \x20   # their signatures are checked (decision 0089).\n\
             \x20   module-config: \"respip {}iterator\"",
            protected_file(),
            if upstream.validate { "validator " } else { "" }
        );
    }
    if upstream.validate {
        let _ = writeln!(
            out,
            "    # Every answer checked against the root's keys before it is passed on\n\
             \x20   # (Q-151): Debian's, which reach a machine with every image.\n\
             \x20   trust-anchor-file: \"{ROOT_KEYS}\""
        );
    } else if upstream.protected {
        out.push_str(
            "    # DNSSEC is off, as the configuration says: answers are passed on unchecked.\n",
        );
    } else {
        out.push_str(
            "    # DNSSEC is off, as the configuration says: answers are passed on unchecked.\n\
             \x20   module-config: \"iterator\"\n",
        );
    }
    if upstream.root == Root::Refused {
        out.push_str(
            "    # No way out, and so no resolver to ask (Q-268): a name this machine does\n\
             \x20   # not serve is refused at once rather than waited for.\n\
             \x20   local-zone: \".\" refuse\n",
        );
    } else if upstream.refuse_rebinding {
        out.push_str(
            "    # Every resolver is on the internet, which never answers with an address\n\
             \x20   # of a network of somebody's own: such an answer is how a page in a\n\
             \x20   # browser here is pointed at something behind the firewall, and refused.\n",
        );
        for network in unrouted() {
            let _ = writeln!(out, "    private-address: {network}");
        }
    } else {
        out.push_str(
            "    # A resolver of a network of its own answers with that network's\n\
             \x20   # addresses, so answers naming a private address are not refused.\n",
        );
    }
    project_held(&mut out, upstream);
    trusted(&mut out, upstream);
    over_tls(&mut out, upstream);
    let _ = writeln!(
        out,
        "\n\
         remote-control:\n\
         \x20   # Driven over a socket of its own, which its account and its group alone open.\n\
         \x20   control-enable: yes\n\
         \x20   control-interface: {}",
        atomos_unbound_control::SOCKET
    );
    match &upstream.root {
        Root::Refused => {}
        Root::Upstream(resolvers) => forwarded(
            &mut out,
            ".",
            "These resolvers and nothing else: never the root's servers, when they\n\
             do not answer.",
            &resolvers.asked(),
        ),
        Root::Project(resolvers) => forwarded(
            &mut out,
            ".",
            "The project's resolvers that run this machine's networks, over TLS under\n\
             their names there, and nothing else: never the root's servers, when they\n\
             do not answer, and never in the clear.",
            &Asked::project(resolvers),
        ),
    }
    project_asked(&mut out, upstream);
    // Nothing anybody but root writes: the names of DHCP's leases are told
    // over the control socket, by a service that reads them (decision 0076).
    let _ = writeln!(
        out,
        "\n\
         # The networks this machine serves, a file each, and on a test image what\n\
         # the test adds.\n\
         include-toplevel: \"{FRAGMENTS}/*.conf\""
    );
    out
}

/// What the resolver holds of the project's zones: answered by no local
/// data and no default zone of its own -- a private network's reverse zone
/// among them -- checked against no key, and let name private addresses.
fn project_held(out: &mut String, upstream: &Upstream) {
    if !upstream.project.is_empty() {
        out.push_str(
            "    # The project's names are its own machines': asked of the machines that\n\
             \x20   # run the networks this machine is on, never of the internet, unsigned, and\n\
             \x20   # with the project's own addresses in their answers.\n",
        );
    }
    for zone in &upstream.project {
        let name = &zone.name;
        let _ = writeln!(
            out,
            "    local-zone: \"{name}.\" transparent\n\
             \x20   domain-insecure: \"{name}.\""
        );
        if upstream.refuse_rebinding {
            let _ = writeln!(out, "    private-domain: \"{name}.\"");
        }
    }
}

/// Where it serves the networks it runs over TLS (Q-634), the port of the
/// loopback it takes [`FRONT_UNIT`]'s connections on ([`PROXIED`]), as
/// many at once as the front carries ([`FRONT_CONNECTIONS`]). The TLS it
/// asks with is the machine's, as every program's ([`trusted`]).
fn over_tls(out: &mut String, upstream: &Upstream) {
    if upstream.served.is_some() {
        let _ = writeln!(
            out,
            "    # DNS over TLS on port {TLS_PORT} of every network this machine runs is\n\
             \x20   # {FRONT_UNIT}'s (Q-634): it hands each query\n\
             \x20   # here, the client's address before it (PROXY v2), which is answered\n\
             \x20   # as that client is on port 53; as many connections at once on each\n\
             \x20   # port of TCP as the service carries.\n\
             \x20   interface: 127.0.0.1@{PROXIED}\n\
             \x20   proxy-protocol-port: {PROXIED}\n\
             \x20   incoming-num-tcp: {FRONT_CONNECTIONS}"
        );
    }
}

/// What its TLS to a resolver is checked against, where it asks one over
/// TLS: atomos's own store where it asks resolvers on the internet over
/// TLS ([`Tls::store`], [`atomos_cryptography::tls::trust::ATOMOS`]) -- the
/// distribution's roots and the project's, one bundle, never an
/// organisation's authority the machine's people trust (Q-568), so that a
/// public authority's certificate for a name the project's domain delegates
/// publicly would be taken for a zone of the project's too, which atomos's
/// own resolver ends with a root for each zone (roadmap M5.132,
/// queue/04-zoneroots) -- and the project's root alone where every resolver
/// it asks over TLS is the project's and the image holds the root: its
/// authority is the only one that may speak for them.
fn trusted(out: &mut String, upstream: &Upstream) {
    let project_alone = match &upstream.root {
        Root::Upstream(Resolvers { tls: Some(_), .. }) => false,
        Root::Project(_) => true,
        Root::Refused | Root::Upstream(Resolvers { tls: None, .. }) => {
            if upstream.project.is_empty() {
                return;
            }
            true
        }
    };
    // An image without the project's root checks against atomos's own
    // store, which then holds no authority a resolver of the project's is
    // certified by -- and never an organisation's, which the machine's
    // people trust for the project's domain (Q-568): every handshake with
    // one fails, and the resolver still starts and answers its own names --
    // where a file that is not there would keep it from starting at all.
    let bundle = match (&upstream.project_root, &upstream.root) {
        (Some(root), _) if project_alone => root.as_str(),
        (
            _,
            Root::Upstream(Resolvers {
                tls: Some(Tls { store, .. }),
                ..
            }),
        ) => store.as_str(),
        _ => atomos_cryptography::tls::trust::ATOMOS,
    };
    let _ = writeln!(
        out,
        "    # Every resolver asked over TLS proves its name against\n\
         \x20   # {bundle}; its version, suites and groups are the machine's\n\
         \x20   # ({}): tls-protocols and tls-ciphersuites hold only\n\
         \x20   # the TLS Unbound serves.\n\
         \x20   tls-cert-bundle: \"{bundle}\"",
        crate::openssl::CONFIGURATION,
    );
}

/// How a zone forwarded asks its resolvers: over TLS on port 853, each by
/// its address and the name it proves there, or in the clear on port 53.
/// One way for the whole zone, as Unbound's `forward-tls-upstream` is the
/// zone's.
enum Asked<'a> {
    /// Over TLS: each resolver's address, and its name.
    Tls(Vec<(&'a str, &'a str)>),
    /// In the clear, where `tls_name: none` says so: each resolver's
    /// address.
    Clear(&'a [String]),
}

impl<'a> Asked<'a> {
    /// The project's `resolvers`, over TLS under their names (Q-634).
    fn project(resolvers: &'a [ProjectResolver]) -> Self {
        Self::Tls(
            resolvers
                .iter()
                .map(|resolver| (resolver.address.as_str(), resolver.name.as_str()))
                .collect(),
        )
    }
}

/// A zone forwarded to `asked` and nothing else, `name` with its final
/// dot, and why, a comment line for each of `why`'s: the root's, each zone
/// of a policy's ([`Policies::zone`]) and each of the project's
/// ([`project_asked`]).
fn forwarded(out: &mut String, name: &str, why: &str, asked: &Asked<'_>) {
    let _ = writeln!(out, "\nforward-zone:\n    name: \"{name}\"");
    for line in why.lines() {
        let _ = writeln!(out, "    # {line}");
    }
    out.push_str("    forward-first: no\n");
    match asked {
        Asked::Tls(resolvers) => {
            out.push_str("    forward-tls-upstream: yes\n");
            for (address, proven) in resolvers {
                // Asked on DNS over TLS's port (RFC 7858 section 3.1).
                let _ = writeln!(out, "    forward-addr: {address}@{TLS_PORT}#{proven}");
            }
        }
        Asked::Clear(addresses) => {
            for address in *addresses {
                let _ = writeln!(out, "    forward-addr: {address}");
            }
        }
    }
}

/// Where the project's zones are asked: of the project's resolvers, on its
/// own networks, over TLS under their names there, and never in the clear
/// (Q-634, D-20261224-0545): a failed handshake is a failed answer.
fn project_asked(out: &mut String, upstream: &Upstream) {
    for zone in &upstream.project {
        let _ = write!(
            out,
            "\n# The project's names under {}, of its machines that run them.",
            zone.name
        );
        forwarded(
            out,
            &format!("{}.", zone.name),
            "",
            &Asked::project(&zone.resolvers),
        );
    }
}

/// The file a served network's names are, which the step that serves it
/// declares it writes (Q-106).
#[must_use]
pub fn served_file(network: &str) -> String {
    format!("{FRAGMENTS}/10-{network}.conf")
}

/// A network this machine serves names on.
///
/// The rich face (§5b): everything Unbound can be told about one network,
/// minus everything this module has already decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The logical name, which names the network's file and its view.
    pub network: String,
    /// This machine's address on it, without its prefix length: what clients
    /// ask, and what this machine's name is answered with there.
    pub address: String,
    /// The network itself, `192.168.10.0/24`: who may ask, and whose view the
    /// answers are.
    pub subnet: String,
    /// This machine's name.
    pub host: String,
    /// Its fully qualified name under the instance's domain, which a machine
    /// that serves a network has (Q-278).
    pub full_name: String,
    /// The domain names on this network live under, if it has one -- its own
    /// subdomain, which every network that hands addresses out has: a zone
    /// answered here.
    pub domain: Option<String>,
    /// The instance's domain, which the project's machines are named under
    /// by their whole names.
    pub instance: String,
    /// The other machines of the project on it with an address of their own,
    /// answered by their names (round 15). One that takes its address by DHCP
    /// is answered by its lease, which [`crate::kea`] names.
    pub neighbours: Vec<Neighbour>,
    /// Where this machine is a member of a router pair that runs the network
    /// (decision 0128): the pair's name, and its virtual address there,
    /// which the network's clients ask -- answered here whenever this
    /// member holds it.
    pub shared: Option<(String, String)>,
}

/// Another machine of the project on a served network, with an address of
/// its own there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its host name.
    pub name: String,
    /// Its address there.
    pub address: String,
}

/// How long a client may keep a name this machine answers: five minutes, so
/// that a machine renumbered is found again within a coffee.
pub const TTL: u32 = 300;

/// Serve a network's names: [`served`] written as its file.
///
/// The interface other modules call (§5a).
///
/// # Errors
///
/// [`Error::Tree`] naming the file.
pub fn serve(build: &mut Build<'_>, served: &Served) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: served_file(&served.network),
            contents: self::served(served)?,
            because: format!("networks.{}, which this machine serves", served.network),
        },
    )?;
    Ok(())
}

/// A served network's file, as [`serve`] writes it: said here, rather than
/// only written, for the tests that run Unbound on it beside the program of
/// another crate's (`atomos-testd`'s world).
///
/// # Errors
///
/// [`Error::Unsupported`] where a name or an address of it is none, which
/// the planner does not produce (`address_record`).
pub fn served(served: &Served) -> Result<String, Error> {
    let Served {
        network,
        address,
        subnet,
        host,
        full_name,
        domain,
        instance,
        neighbours,
        shared,
    } = served;
    let mut out = format!(
        "server:\n\
         \x20   # Answered on this machine's address on {network}, to {network} alone.\n\
         \x20   interface: {address}\n\
         \x20   access-control: {subnet} allow\n"
    );
    if let Some((pair, virtual_address)) = shared {
        // Bound whether or not this member holds it now (`ip-freebind`),
        // and answered whenever it does.
        let _ = writeln!(
            out,
            "    # And on the pair {pair}'s virtual address, whichever member holds it.\n\
             \x20   interface: {virtual_address}"
        );
    }
    if let Some(domain) = domain {
        let _ = writeln!(
            out,
            "    # Its subdomain is ours: a name under it is answered here or refused here,\n\
             \x20   # and never asked of the internet.\n\
             \x20   local-zone: \"{domain}.\" static"
        );
    }

    // What this network is told of this machine and of the project's other
    // machines on it: everybody's, for the machine itself on the loopback,
    // which asks for every one of its addresses -- and this network's own in
    // its view, which answers first.
    let mut records: Vec<(String, &str)> = vec![
        (host.clone(), address.as_str()),
        (full_name.clone(), address.as_str()),
    ];
    if let Some(domain) = domain {
        records.push((format!("{host}.{domain}"), address.as_str()));
    }
    // The pair's name, at its virtual address, as this member's own is at
    // its own.
    if let Some((pair, virtual_address)) = shared {
        records.push((pair.clone(), virtual_address.as_str()));
        records.push((format!("{pair}.{instance}"), virtual_address.as_str()));
        records.extend(
            domain
                .iter()
                .map(|domain| (format!("{pair}.{domain}"), virtual_address.as_str())),
        );
    }
    for neighbour in neighbours {
        records.push((neighbour.name.clone(), neighbour.address.as_str()));
        records.push((
            format!("{}.{instance}", neighbour.name),
            neighbour.address.as_str(),
        ));
    }
    let records = records
        .iter()
        .map(|(name, address)| address_record(name, address))
        .collect::<Result<Vec<String>, Error>>()?;
    for record in &records {
        let _ = writeln!(out, "    local-data: \"{record}\"");
    }
    // An address is answered with the whole name of what has it.
    let _ = writeln!(out, "    local-data-ptr: \"{address} {TTL} {full_name}.\"");
    if let Some((pair, virtual_address)) = shared {
        let _ = writeln!(
            out,
            "    local-data-ptr: \"{virtual_address} {TTL} {pair}.{instance}.\""
        );
    }
    for neighbour in neighbours {
        let _ = writeln!(
            out,
            "    local-data-ptr: \"{} {TTL} {}.{instance}.\"",
            neighbour.address, neighbour.name
        );
    }
    let _ = writeln!(
        out,
        "    # Who asks from {subnet} is answered from {network}'s view first.\n\
         \x20   access-control-view: {subnet} {network}\n\
         \n\
         view:\n\
         \x20   name: \"{network}\"\n\
         \x20   view-first: yes\n\
         \x20   # What a client asks to find a service that would take its traffic\n\
         \x20   # elsewhere, answered absent: Firefox's canary, and a proxy or an\n\
         \x20   # IPv6 router where the network names none (roadmap M5.61)."
    );
    let mut searched: Vec<&str> = domain.as_deref().into_iter().collect();
    searched.push(instance.as_str());
    for absent in atomos_config::egress::answered_absent(&searched) {
        let _ = writeln!(out, "    local-zone: \"{absent}.\" always_nxdomain");
    }
    for record in &records {
        let _ = writeln!(out, "    local-data: \"{record}\"");
    }
    Ok(out)
}

/// The fragment that answers a member of a cluster's pods (roadmap M5.245).
pub const PODS_FILE: &str = "/etc/unbound/atomos.d/20-pods.conf";

/// A member of a cluster whose pods ask this machine's resolver (roadmap
/// M5.245; `atomos_config::schema::Config::pods_resolver`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pods {
    /// The cluster's network, which the member speaks on.
    pub network: String,
    /// The member's address there: what its pods are told to ask.
    pub address: IpAddr,
    /// The pods' addresses, every member's: the askers answered there.
    pub range: Prefix,
    /// Whether the member serves the network, whose file binds the address
    /// already ([`serve`]).
    pub served: bool,
}

/// Answer a member's pods: on its address on the cluster's network -- the
/// one address of the member's a pod reaches -- to the pods' range and to
/// the member itself there, as a pod on the member's own network asks,
/// and to nobody else that comes to that address, as Unbound refuses
/// whoever it is not told to answer -- but, where the member serves that
/// network, the network's clients, whom its own file answers there. What
/// they ask goes where the machine's own questions go: answered here, or
/// forwarded as the `dns` block says, and to nobody when that one does not
/// answer.
///
/// The interface other modules call (§5a): the cluster's, which knows its
/// pods.
///
/// # Errors
///
/// [`Error::Tree`] naming the file.
pub fn answer_pods(build: &mut Build<'_>, pods: &Pods) -> Result<(), Error> {
    let Pods {
        network,
        address,
        range,
        served,
    } = pods;
    let mut out = format!(
        "server:\n\
         \x20   # The cluster's pods ask this member on its address on {network} (roadmap\n\
         \x20   # M5.245), answered as the machine itself is.\n"
    );
    let _ = writeln!(out, "    access-control: {range} allow");
    if *served {
        // The network's own file binds the address and answers the member
        // there, with its view: a line of the member's own address here
        // would be the longer prefix, and take the view from it.
        let _ = writeln!(
            out,
            "    # Bound already, and the member answered, as {network} is served here."
        );
    } else {
        let _ = writeln!(
            out,
            "    interface: {address}\n\
             \x20   # And the member itself there, as a pod on its own network asks.\n\
             \x20   access-control: {} allow",
            Prefix::host(*address)
        );
    }
    systemfile::install(
        build.image,
        &SystemFile {
            path: PODS_FILE.to_owned(),
            contents: out,
            because: "the cluster's pods, which ask this member (roadmap M5.245)".to_owned(),
        },
    )
}

/// The record `local-data` answers `name` with, at `address`, kept for
/// [`TTL`]: `<name>. <ttl> IN A <address>`, as a zone file writes it
/// ([`presentation::record`]).
///
/// # Errors
///
/// [`Error::Unsupported`] where `name` is no name or `address` no IPv4
/// address, which the planner does not produce.
fn address_record(name: &str, address: &str) -> Result<String, Error> {
    let owner = name.parse::<Name>().map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "{name:?} is no name to answer, which the planner does not produce: {}",
            atomos_error::said(&error)
        ),
    })?;
    let address = address.parse::<Ipv4Addr>().map_err(|_| Error::Unsupported {
        module: ID,
        problem: format!(
            "{address:?} is no IPv4 address to answer {name:?} with, which the planner does not \
             produce"
        ),
    })?;
    Ok(presentation::record(&Record {
        name: owner,
        class: CLASS_IN,
        ttl: TTL,
        data: Data::Address4(address),
    }))
}

/// Where the zones that are part of the image are: the names never refused
/// and the names let through, which the build derives.
pub const POLICIES: &str = "/etc/unbound/policies";

/// The fragment that holds the answers to the response policy zones, and
/// says which clients each applies to.
#[must_use]
pub fn protected_file() -> String {
    format!("{FRAGMENTS}/20-threats.conf")
}

/// What the resolver holds answers to (decision 0089), each layer of it in
/// its own order: the names never refused, the names let through, and the
/// feeds. In which order it asks the layers is the protection's to say
/// ([`threats::Layer::ORDER`]), and [`protect`] writes them in it.
///
/// The rich face (§5b): the zones, their files and who each applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    /// The names never refused, each with every name below it, and why.
    pub passed: Vec<(String, String)>,
    /// The names let through, each for its clients.
    pub allowed: Vec<Allowed>,
    /// The feeds' zones, as their fetcher keeps them.
    pub feeds: Vec<Fed>,
    /// The clients the zones let through for are told apart by: each
    /// network, and the tags it carries.
    pub tagged: Vec<Tagged>,
    /// The resolvers the machine asks: what a name beneath a zone of a
    /// policy's that no zone holds would be asked of, were it not answered
    /// here ([`protect`]).
    pub resolvers: Resolvers,
}

/// A name let through, for whom, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// The name, with every name below it.
    pub name: String,
    /// Why, as the configuration says.
    pub because: String,
    /// The tags of the clients it is let through for: none for every client.
    pub tags: Vec<String>,
}

/// A feed's zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fed {
    /// The feed's word, which every refusal is logged with.
    pub word: String,
    /// The zone's name.
    pub zone: String,
    /// The file its fetcher keeps it in.
    pub file: String,
}

/// Clients told apart by tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tagged {
    /// A network, `192.168.10.0/24`.
    pub clients: String,
    /// Its tags.
    pub tags: Vec<String>,
}

/// The zone of the names never refused.
pub(crate) const PASSED: &str = atomos_namespace::domain!("passthru");

/// The zone that answers every name beneath a zone of a policy's that none
/// of them holds -- this one's among them -- as absent, here: the
/// machine's own names, asked of nobody ([`protect`]).
pub const ABSENT: &str = atomos_namespace::domain!("absent");

/// The word the resolver's log names the answers of [`ABSENT`] by.
const ABSENT_WORD: &str = "absent";

/// One of the image's response policy zones: its origin, its file's text, and the tags of
/// the clients it is for -- none for every client.
type PolicyZone = (String, String, Vec<String>);

/// What every file of a zone the image carries says first.
const WRITTEN_BY: &str = "Written by atomos; changes here are replaced on the next build: change \
                          the configuration instead.";

/// What a name of the zones the image carries is, where it cannot be one.
const LET_THROUGH: &str = "a name the check step lets through";

/// A trigger for `name` and every name below it, `name` being `what`.
fn below(name: &str, what: &str) -> Result<atomos_feeds::zone::Trigger, Error> {
    atomos_feeds::name::read(name)
        .map(atomos_feeds::zone::Trigger::Below)
        .map_err(|error| Error::Unsupported {
            module: ID,
            problem: format!("{what}: {}", atomos_error::said(&error)),
        })
}

/// The zone of `passed`, the names never refused: one zone, for every
/// client.
fn passed_zone(passed: &[(String, String)]) -> Result<PolicyZone, Error> {
    use atomos_feeds::zone::{Action, written};
    let mut about = vec![
        WRITTEN_BY.to_owned(),
        "The names never refused, which the build derives (decision 0089):".to_owned(),
    ];
    let mut triggers = Vec::new();
    for (name, why) in passed {
        triggers.push(below(name, LET_THROUGH)?);
        about.push(format!("{name}: {why}"));
    }
    Ok((
        PASSED.to_owned(),
        written(PASSED, &about, Action::Passed, &triggers),
        Vec::new(),
    ))
}

/// A zone for each of `allowed`, the names let through, each for its
/// clients.
fn allowed_zones(allowed: &[Allowed]) -> Result<Vec<PolicyZone>, Error> {
    use atomos_feeds::zone::{Action, written};
    allowed
        .iter()
        .enumerate()
        .map(|(index, allowed)| {
            let origin = format!("allow-{}.{}", index + 1, atomos_feeds::zone::ATOMOS);
            let text = written(
                &origin,
                &[
                    WRITTEN_BY.to_owned(),
                    format!(
                        "Let through by the project's allowances: {}: {}",
                        allowed.name, allowed.because
                    ),
                ],
                Action::Passed,
                &[below(&allowed.name, LET_THROUGH)?],
            );
            Ok((origin, text, allowed.tags.clone()))
        })
        .collect()
}

/// The fragment's zones of a policy's, written as they are asked: the one
/// way a zone of a policy's is written ([`Policies::zone`]), which writes
/// its cover beside it and keeps its origin for [`ABSENT`].
struct Policies<'a> {
    /// The fragment so far.
    out: String,
    /// The origin of each zone written, in order.
    origins: Vec<String>,
    /// What each zone's cover forwards to.
    resolvers: &'a Resolvers,
}

impl Policies<'_> {
    /// The zone `origin`, `clause` its lines after its name, each ending
    /// in a new line -- and its cover: Unbound resolves a name beneath an
    /// authority's zone, a policy's among them, from the root's servers by
    /// itself, in the clear, unless a zone forwarded stands at its very
    /// name (`make_auth_holes` in its `iter_fwd.c`; rootleak, 2026-12-26).
    fn zone(&mut self, origin: &str, clause: &str) {
        let _ = write!(self.out, "\nrpz:\n    name: \"{origin}.\"\n{clause}");
        forwarded(
            &mut self.out,
            &format!("{origin}."),
            "Beneath the zone above, what reaches a resolution is asked of the\n\
             machine's resolvers, as every name: never the root's servers.",
            &self.resolvers.asked(),
        );
        self.origins.push(origin.to_owned());
    }

    /// A zone the image carries itself, its clause and its tags, and its
    /// file.
    fn carried(&mut self, (origin, text, tags): PolicyZone) -> SystemFile {
        let file = format!("{POLICIES}/{origin}.rpz");
        let mut clause = format!("    zonefile: \"{file}\"\n");
        if !tags.is_empty() {
            let _ = writeln!(clause, "    tags: \"{}\"", tags.join(" "));
        }
        self.zone(&origin, &clause);
        SystemFile {
            path: file,
            contents: text,
            because: "dns.allow, and the names the machine needs itself (decision 0089)".to_owned(),
        }
    }

    /// The feeds' zones: first the versions' zone, what the fetcher keeps
    /// of each feed, as local data -- answered, never logged, and asked of
    /// nobody, and before every feed, so that no feed's list refuses what
    /// the machine says of its feeds -- then each feed's zone, as its
    /// fetcher keeps it. A protected machine fetches one feed at the least
    /// -- Feodo Tracker, free for any use -- so there is always a version
    /// to say.
    fn fed(&mut self, feeds: &[Fed]) {
        self.zone(
            atomos_feeds::zone::VERSIONS,
            &format!(
                "    zonefile: \"{}/{}\"\n",
                atomos_feeds::program::DIRECTORY,
                atomos_feeds::kept::VERSIONS
            ),
        );
        for fed in feeds {
            self.zone(
                &fed.zone,
                &format!(
                    "    zonefile: \"{file}\"\n\
                     \x20   # Whatever a zone says, a refusal: NXDOMAIN, logged.\n\
                     \x20   rpz-action-override: nxdomain\n\
                     \x20   # A refusal by the name asked says recursion is unavailable, which\n\
                     \x20   # tells it from a name that does not exist; one by an address in\n\
                     \x20   # the answer cannot (Unbound keeps RA there), and its log line does.\n\
                     \x20   rpz-signal-nxdomain-ra: yes\n\
                     \x20   rpz-log: yes\n\
                     \x20   rpz-log-name: \"{word}\"\n",
                    file = fed.file,
                    word = fed.word
                ),
            );
        }
    }

    /// Last, what none of the zones holds beneath them -- a feed's canary
    /// before the feed is first fetched, a name nobody lists -- answered
    /// here as absent and logged as such: the machine's own names, which
    /// nobody else answers and nobody is asked for. Its clause, and its
    /// file.
    fn absent(&mut self) -> Result<SystemFile, Error> {
        use atomos_feeds::zone::{Action, written};
        let mut triggers = Vec::new();
        for origin in self.origins.iter().map(String::as_str).chain([ABSENT]) {
            triggers.push(below(origin, "a zone of a policy's")?);
        }
        let file = format!("{POLICIES}/{ABSENT}.rpz");
        self.zone(
            ABSENT,
            &format!(
                "    zonefile: \"{file}\"\n\
                 \x20   rpz-log: yes\n\
                 \x20   rpz-log-name: \"{ABSENT_WORD}\"\n"
            ),
        );
        Ok(SystemFile {
            contents: written(
                ABSENT,
                &[
                    WRITTEN_BY.to_owned(),
                    "Every name beneath the machine's own zones of a policy's that none of them \
                     holds: absent, answered here."
                        .to_owned(),
                ],
                Action::Blocked,
                &triggers,
            ),
            path: file,
            because: "the names beneath the zones of the machine's policy, its own".to_owned(),
        })
    }
}

/// What [`protect`] writes for `protected`: the resolver's clauses, the
/// tags first, then a zone's for each layer in the order the protection
/// says ([`threats::Layer::ORDER`]) -- Unbound asks its zones in the order
/// they are written -- each beside its cover, a zone forwarded to the
/// machine's resolvers at its very name, and last [`ABSENT`], which answers
/// what none of them holds beneath them; and the file of each zone the
/// image carries itself.
///
/// # Errors
///
/// [`Error::Unsupported`] where the machine asks no resolver -- a cover
/// forwarded to nobody would be a zone Unbound resolves from the root --
/// and for a name no zone can hold.
pub(crate) fn clauses(protected: &Protected) -> Result<(SystemFile, Vec<SystemFile>), Error> {
    if protected.resolvers.addresses.is_empty() {
        return Err(Error::Unsupported {
            module: ID,
            problem: "zones of a policy's on a machine that asks no resolver: a name beneath \
                      them would be resolved from the root's servers, in the clear"
                .to_owned(),
        });
    }
    let mut out = String::from("server:\n");
    let mut tags: Vec<&str> = protected
        .tagged
        .iter()
        .flat_map(|tagged| tagged.tags.iter().map(String::as_str))
        .collect();
    tags.sort_unstable();
    tags.dedup();
    if !tags.is_empty() {
        let _ = writeln!(
            out,
            "    # The clients a name is let through for are told apart by tags.\n\
             \x20   define-tag: \"{}\"",
            tags.join(" ")
        );
    }
    for tagged in &protected.tagged {
        let _ = writeln!(
            out,
            "    access-control-tag: {} \"{}\"",
            tagged.clients,
            tagged.tags.join(" ")
        );
    }
    let mut policies = Policies {
        out,
        origins: Vec::new(),
        resolvers: &protected.resolvers,
    };
    let mut zones = Vec::new();
    for layer in threats::Layer::ORDER {
        match layer {
            threats::Layer::Passed => {
                zones.push(policies.carried(passed_zone(&protected.passed)?));
            }
            threats::Layer::Allowed => {
                for zone in allowed_zones(&protected.allowed)? {
                    zones.push(policies.carried(zone));
                }
            }
            threats::Layer::Fed => policies.fed(&protected.feeds),
        }
    }
    zones.push(policies.absent()?);
    let written = SystemFile {
        path: protected_file(),
        contents: policies.out,
        because: "the DNS threat feeds, and the names never refused (decision 0089)".to_owned(),
    };
    Ok((written, zones))
}

/// Hold every answer to response policy zones: the names never refused and
/// those let through, written here as zones of the image's, the feeds'
/// zones, which their fetcher keeps (decision 0089), and last [`ABSENT`],
/// which answers what none of them holds beneath them -- each beside its
/// cover, in the order the protection says, as `clauses` writes them.
///
/// The interface the module that derives them calls (§5a).
///
/// # Errors
///
/// [`Error::Unsupported`] where the machine asks no resolver -- a cover
/// forwarded to nobody would be a zone Unbound resolves from the root --
/// and [`Error::Tree`] naming the file.
pub fn protect(build: &mut Build<'_>, protected: &Protected) -> Result<(), Error> {
    let (written, zones) = clauses(protected)?;
    // A zone file's comments begin with `;`: the header `install` writes
    // would be a record the resolver cannot read, so the zone says it.
    for zone in &zones {
        systemfile::install_value(build.image, zone)?;
    }
    systemfile::install(build.image, &written)
}

/// The module itself, for the registry.
///
/// It contributes no steps: the `networks` block says which networks exist and
/// what this machine is on them, and that module calls this one (§5a). A
/// served network's names are asked for through [`serve`], by the module
/// that knows which networks there are.
#[derive(Debug)]
pub struct Unbound;

impl Module for Unbound {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }
}

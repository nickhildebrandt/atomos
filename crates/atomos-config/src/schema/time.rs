// SPDX-License-Identifier: Apache-2.0

//! Where the clock comes from: the project's servers (Q-150).
//!
//! Which servers a project keeps time from is its choice (decision 0100),
//! written in the project's file wherever a machine of it reaches the
//! internet, and where none does, wherever it names servers of its own:
//!
//! ```yaml
//! time:
//!   servers:
//!     - name: ptbtime1.ptb.de
//!     - name: ptbtime4.ptb.de
//!     - name: sth1.nts.netnod.se
//!     - name: sth2.nts.netnod.se
//!     - name: ntppool3.time.nl
//!     - name: ntppool4.time.nl
//!     - name: clock.example.net
//!       addresses: [192.0.2.10]
//! ```
//!
//! **A server stands beside its name.** Its `addresses` are where it is
//! asked where its name gives none -- a router whose resolver asks the
//! world over DNS over TLS cannot judge its upstream's certificate by a
//! clock not set yet, and resolves no name until the clock is set. They
//! are a locator, never a proof: the key exchange is made with the name as
//! the name TLS asks for and its certificate must carry, so an address that
//! answers for another name is no answer. For the servers atomos
//! recommends, atomos ships their addresses itself
//! (`atomos_time_interface::hints`), refreshed by the CI.
//!
//! What atomos recommends is [`crate::choices::TIME_SERVERS`]: two servers
//! each of three operators (decision 0207) -- PTB's, which keeps Germany's
//! legal time, Netnod's, which keeps Sweden's, and SIDN's, which carry
//! the Netherlands'. Agreement is counted per operator, the registrable
//! domain a server is named in: an operator whose servers lie together is
//! outvoted by the other two, and one unreachable leaves two that still
//! set the clock.
//!
//! Every server is asked over NTS (RFC 8915), which proves with TLS who
//! answers: atomos never keeps its own clock over plain NTP (Q-243), which
//! anybody on the path could answer. The servers' names are not checked for
//! whether they speak NTS: what proves it is the handshake, on the machine,
//! and a claim asks whether the clock follows one that did.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The port a client asks this machine's NTS keys on (RFC 8915's NTS-KE),
/// where it serves NTS.
pub const NTS_KE: u16 = 4460;

/// Where `atomos-time`, the time service (decision 0207), is: among the
/// programs atomos writes, in every image. Its units keep the clock on every
/// machine, and on one that serves time ([`serves`]) serve it too; its
/// `wait` is how a unit that judges by the clock asks the kernel whether the
/// clock is set.
pub const PROGRAM: &str = atomos_programs::TIME.path;

/// The command that waits up to `seconds` for the clock to be set, as the
/// kernel says it (`STA_UNSYNC` clear, a second of error at most): `atomos-time
/// wait`, which ends well once it is and with status [`NOT_YET`] once the time
/// is up -- at once, asking once, where `seconds` is 0. What the units that
/// judge by the clock and their claims run: the steerer alone marks the
/// kernel's clock, and only from sources that proved who they are.
#[must_use]
pub fn waited(seconds: u32) -> String {
    format!("{PROGRAM} wait {seconds}")
}

/// The status `atomos-time wait` ends with once its time is up and the clock
/// is not set: the program's own (`atomos_time::program::NOT_YET`, held
/// equal to it by a test of the `updates` module's), apart from 1 -- the
/// kernel would not say how the clock stands.
pub const NOT_YET: u8 = 3;

/// Where the time service says what it knows, which `atomos-time status`
/// reads: the program's own place for it, which a test of the time module
/// holds this to.
pub const STATUS: &str = "/run/atomos-time/status";

/// The account the time service's synchronising process runs as: a service
/// account of its own, as the steerer's socket is owned by it and answers
/// it alone (decision 0207).
pub const ACCOUNT: &str = "atomos-time";

/// The time service's synchronising unit: `atomos-time synchronise`, its
/// own account, the internet and no capability (decision 0207).
pub const SYNCHRONISER_UNIT: &str = "atomos-time.service";

/// Its steering unit: `atomos-time steer`, started by its socket once a
/// boot, holding `CAP_SYS_TIME` and nothing else, with no network.
pub const STEERER_UNIT: &str = "atomos-time-steer.service";

/// The account the steerer runs as: a service account of its own, whose
/// number the journal's retention takes the steerer's records of the clock
/// by (decision 0295) -- a user of the moment's number is handed to the
/// next service that starts, and would name another's lines, or none, in
/// an older boot's journal.
pub const STEERER_ACCOUNT: &str = "atomos-time-steer";

/// What provides `time-sync.target` beside them: `atomos-time wait`, until
/// the kernel says the clock is set.
pub const WAITER_UNIT: &str = "atomos-time-wait.service";

/// The target reached once the time service marks the clock synchronised
/// on a start -- from sources that met its quorum, or the hypervisor's
/// clock -- and never before, however long that takes: what is to happen
/// once the clock is set, whenever it is set, is wanted by it. Unlike
/// `time-sync.target`, which [`WAITER_UNIT`] lets be reached once its
/// wait runs out, so that the calendar's timers start with the clock as it
/// is. Its path unit starts it as the marker appears, once a start.
pub const SYNCHRONISED_TARGET: &str = "atomos-time-synchronised.target";

/// The account the time service's server runs as, `atomos-time serve`
/// (roadmap M5.155): a service account of its own, as it holds the key its
/// certificate is for and the keys its cookies are sealed with, which the
/// synchronising process -- the one that talks to the internet -- never
/// sees (decision 0207, one job per program).
pub const SERVER_ACCOUNT: &str = "atomos-time-serve";

/// The server's unit: `atomos-time serve`, handed its sockets by
/// [`SERVER_SOCKET`], no capability, no network of its own.
pub const SERVER_UNIT: &str = "atomos-time-serve.service";

/// The server's socket unit: a datagram socket on port 123 (RFC 5905) and,
/// where NTS is served, a stream socket on [`NTS_KE`] (RFC 8915), each on
/// each address [`served_addresses`] says.
pub const SERVER_SOCKET: &str = "atomos-time-serve.socket";

/// The keyring's table that lets it issue the server a certificate for this
/// machine's names, and its key, at every start (Q-263): named for the unit
/// it issues them to, as every table is.
#[must_use]
pub fn server_table() -> String {
    format!("{}/atomos-time-serve", atomos_vault::CREDENTIAL_TABLES)
}

/// The port a client asks this machine's clock on (RFC 5905's NTP).
pub const NTP: u16 = 123;

/// The file systemd's PID 1 reads the least time of the clock from as it
/// starts (systemd v257, `clock-epoch`): an empty file whose modification
/// time is the image's date (Q-244, Q-277), so that no machine starts its
/// clock before the date its image was built.
pub const CLOCK_EPOCH: &str = "/usr/lib/clock-epoch";

/// The directory the time service keeps the last time it knew the clock
/// synchronised in, systemd-timesyncd's -- in its file `clock`, in its
/// format, an empty file whose modification time is that time -- and raises
/// the clock to at its next start: a place of the state model
/// ([`crate::state::CLOCK`]) the clock never waits for.
pub const SAVED_TIME: &str = "/var/lib/systemd/timesync";

/// Whether this machine serves time: it runs a network (`role: provider`)
/// whose `without` leaves NTP in ([`super::networks::Served::Ntp`], roadmap
/// M3.172), whose clients the DHCP option points at its clock and which serves NTS
/// where it has names to certify ([`certified_names`]). Every machine keeps
/// its clock with `atomos-time` alone (decision 0207); one that serves time
/// serves it with the same service's own server, `atomos-time serve`, a
/// process under an account of its own, and nothing else disciplines or
/// serves the clock.
#[must_use]
pub fn serves(config: &super::Config) -> bool {
    config
        .networks
        .iter()
        .any(|network| network.serves(super::networks::Served::Ntp))
}

/// The networks this machine serves time on, as the subnets they are
/// (`192.168.10.0/24`): every network it runs and serves time on -- what a time server takes
/// a request from is a range of addresses, not an interface.
#[must_use]
pub fn served_networks(config: &super::Config) -> Vec<String> {
    config
        .networks
        .iter()
        .filter(|network| network.serves(super::networks::Served::Ntp))
        .filter_map(|network| network.address.value.fixed())
        .map(super::networks::Fixed::subnet)
        .collect()
}

/// The addresses this machine serves time on, each once: on every network it
/// runs, its own address there, and where it is a member of a router pair
/// (decision 0128) the pair's virtual address there too -- the one its
/// clients are told, which the member that holds it answers.
#[must_use]
pub fn served_addresses(config: &super::Config) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.serves(super::networks::Served::Ntp))
    {
        // A member of a pair: its own address there, and the pair's.
        let shared = config
            .pair
            .as_ref()
            .and_then(|pair| pair.on(&network.name.value));
        let own = shared.map_or_else(|| network.own_address(), |shared| Some(shared.own.clone()));
        for address in [own, config.served_address(network)].into_iter().flatten() {
            if !out.contains(&address) {
                out.push(address);
            }
        }
    }
    out
}

/// The names this machine's clock is certified under from the internal CA
/// (Q-263), and serves NTS under: where it runs a network and the instance
/// has a domain -- which the internal CA's certificates are for -- its own
/// name under the domain, and under the subdomain of each network it runs
/// that has one, as its resolver answers them. None elsewhere: a machine
/// that runs no network serves no time, and one with no domain has no CA to
/// vouch for it (Q-278), and serves plain NTP alone.
#[must_use]
pub fn certified_names(config: &super::Config) -> Option<Vec<String>> {
    let domain = &config.domain.as_ref()?.value;
    // A member of a pair is asked by the pair's name, which the member that
    // holds the virtual address answers, and by its own.
    let mut hosts = vec![config.served_host()];
    if hosts[0] != config.host_name() {
        hosts.push(config.host_name());
    }
    let mut names = Vec::new();
    for host in hosts {
        for network in &config.networks {
            if !network.serves(super::networks::Served::Ntp) {
                continue;
            }
            let name = match &network.subdomain {
                Some(subdomain) => format!("{host}.{}.{domain}", subdomain.value),
                None => format!("{host}.{domain}"),
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    (!names.is_empty()).then_some(names)
}

/// The clocks of the machines of its project that run the networks this one
/// is on and serve them NTS (Q-243, Q-263): the time servers it asks first,
/// by their names there, each once.
#[must_use]
pub fn routers(config: &super::Config) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for clock in config
        .networks
        .iter()
        .filter_map(|network| network.named_by.as_ref()?.clock.as_deref())
    {
        if !out.contains(&clock) {
            out.push(clock);
        }
    }
    out
}

/// The time servers this machine keeps time from, where it has a way to
/// them: for atomos's own, on the internet, a network the internet is behind
/// (Q-330); for those its configuration names, an address on any network it
/// has, and a name through that way out too -- a name is asked of the
/// world's resolvers, which only it reaches. None on a machine with a way to
/// none: a network it joins whose `internet` is none carries no default
/// route.
#[must_use]
pub fn reached(config: &super::Config) -> Option<Vec<&str>> {
    let way_out = config
        .networks
        .iter()
        .any(|network| network.reaches_internet().is_some());
    // The clock of the machine that runs a network it is on, on that
    // network, whatever else it reaches (Q-243).
    let routers = routers(config);
    let others: Vec<&str> = match &config.time {
        None => Vec::new(),
        Some(time) => time
            .value
            .named()
            .map(|(_, server)| server)
            .filter(|server| {
                if super::networks::parse_octets(server).is_some() {
                    !config.networks.is_empty()
                } else {
                    way_out
                }
            })
            .collect(),
    };
    let reached: Vec<&str> = routers.into_iter().chain(others).collect();
    (!reached.is_empty()).then_some(reached)
}

/// Whether the machine is built to read its hypervisor's clock: a virtual
/// machine, whose clock's keeper reads it where the hypervisor is KVM
/// (round 16, M5.7) -- which only the machine running finds out.
#[must_use]
pub fn reads_the_hypervisor_clock(config: &super::Config) -> bool {
    config.target.value == super::Target::Vm
}

/// Whether anything can set this machine's clock: a time server it has a
/// way to ([`reached`]), or its hypervisor's clock
/// ([`reads_the_hypervisor_clock`]). Where nothing can, the clock is never
/// set, and a wait for it to be is a verdict delayed and never changed:
/// the updater asks the kernel once rather than for minutes (decisions 0067,
/// 0078 and 0098), and the claims hold the machine to what it does without
/// a clock -- no version judged by its day, no minimum raised, every push
/// refused. Judged from the configuration, as [`reached`] is: a server a
/// network without the internet answers by a name of its own is taken for
/// none -- such a machine asks once wherever it would have waited, and
/// still judges by a clock set by then -- and a virtual machine
/// on another hypervisor than KVM, which reads no clock of it, for one --
/// such a machine waits as one whose servers do not answer.
#[must_use]
pub fn settable(config: &super::Config) -> bool {
    reads_the_hypervisor_clock(config) || reached(config).is_some()
}

/// The name this machine is asked for NTS under from `network`, one it runs:
/// under the network's subdomain where it has one.
#[must_use]
pub fn served_name(config: &super::Config, network: &super::networks::Network) -> Option<String> {
    let domain = &config.domain.as_ref()?.value;
    let host = config.served_host();
    Some(match &network.subdomain {
        Some(subdomain) => format!("{host}.{}.{domain}", subdomain.value),
        None => format!("{host}.{domain}"),
    })
}

/// Where the clock comes from: the servers the project's machines keep time
/// from, each over NTS (Q-150).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// The servers to keep time from, one at least -- an empty list is
    /// refused (D1).
    #[serde(default)]
    pub servers: Vec<Spanned<Server>>,
}

/// A server to keep time from: its name, and where it stands beside it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Its name or IPv4 address, asked over NTS: the name its key
    /// exchange's certificate must carry. A name may be written absolute,
    /// with one final dot; it is read through [`Time::named`].
    pub name: Spanned<String>,
    /// Addresses it is asked at where its name gives none (the brief
    /// clockhints, decision 0207): a locator, never a proof -- its key
    /// exchange still proves `name`. Beside the addresses atomos ships
    /// for the servers it recommends (`atomos_time_interface::hints`).
    #[serde(default)]
    pub addresses: Vec<Spanned<String>>,
}

impl Described for Time {
    const BLOCK: &'static Block = {
        let (servers,) = match None::<&Self> {
            Some(Self { servers }) => (Some(servers),),
            None => (None,),
        };
        &Block {
            name: "Time",
            help: "Where the clock comes from: the servers the project's machines keep time from, \
                   each over NTS (Q-150).",
            closed: true,
            fields: &[Field::of(
                servers,
                "servers",
                Kind::List,
                Absence::Nothing(
                    "choice-not-written: where a machine of the project reaches the internet; \
                        PTB's, Netnod's and TimeNL's, two each over NTS, are recommended",
                ),
                "The servers to keep time from, each by its name, one at least -- an empty list \
                    is refused (D1).",
            )],
        }
    };
}

impl Time {
    /// The servers named, each by its `name` beside where it is written:
    /// as it is asked, an IPv4 address as written and a name in its
    /// relative form -- written relative or absolute, with one final dot
    /// (RFC 1034 section 3.1), as an NTS server names itself too (RFC 8915
    /// section 4.1.7) and [`atomos_dns::name::relative_host_name`] reads
    /// both -- so that every reader of the block takes one form of each.
    pub fn named(&self) -> impl Iterator<Item = (&Spanned<String>, &str)> {
        self.servers
            .iter()
            .map(|server| (&server.value.name, server.value.asked()))
    }
}

impl Server {
    /// Its name as it is asked: an IPv4 address as written, a name in its
    /// relative form, however it is written ([`Time::named`]).
    #[must_use]
    pub fn asked(&self) -> &str {
        atomos_dns::name::relative_host_name(&self.name.value).unwrap_or(self.name.value.as_str())
    }
}

impl Described for Server {
    const BLOCK: &'static Block = {
        let (name, addresses) = match None::<&Self> {
            Some(Self { name, addresses }) => (Some(name), Some(addresses)),
            None => (None, None),
        };
        &Block {
            name: "Server",
            help: "A server to keep time from: its name, and where it stands beside it.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the server's name or IPv4 address, which its key exchange proves over \
                            NTS",
                    ),
                    "Its name or IPv4 address, asked over NTS: the name its key exchange's \
                        certificate must carry.",
                ),
                Field::of(
                    addresses,
                    "addresses",
                    Kind::Fact,
                    Absence::Nothing(
                        "none but those atomos ships beside the servers it recommends: the name \
                            alone says where the server stands",
                    ),
                    "Addresses the server is asked at where its name gives none: a locator, never \
                        a proof, as its key exchange still proves its name.",
                ),
            ],
        }
    };
}

/// What to write where a server is written as a text where its entry
/// goes -- `servers: [ptbtime1.ptb.de]`, the list of names it was until the
/// servers took their addresses beside them (the brief clockhints): no old
/// spelling is kept before 1.0 (decision 0082), and the reader's refusal at
/// its line says the new one. None for any other refusal.
pub(crate) fn mend(error: &atomos_yaml::Error) -> Option<String> {
    let atomos_yaml::Kind::Mismatch {
        expected: atomos_yaml::Expected::Mapping,
        found: atomos_yaml::Found::Shaped(atomos_yaml::Shape::Text | atomos_yaml::Shape::Quoted),
    } = error.kind()
    else {
        return None;
    };
    (error.field() == "time.servers").then(|| {
        "a server is an entry: write `- name: <the server's name>` under `servers`, one entry \
         a server, its `addresses` beside the name where it has any (decision 0082: no old \
         spelling is kept before 1.0)"
            .to_owned()
    })
}

/// Check the block on its own terms.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, block: &Spanned<Time>) -> Result<(), Error> {
    let time = &block.value;
    let refuse = |location, field: &str, found: String, problem: &str, remedy: &str| {
        let expected = if field.ends_with("addresses") {
            "the addresses the server answers NTS's key exchange at, such as 192.0.2.10 or \
             2001:db8::10"
        } else {
            "the names or IPv4 addresses of time servers, such as clock.example.net"
        };
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: field.to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    if time.servers.is_empty() {
        // An empty list has no line of its own, so the error points at the
        // block it is in.
        return refuse(
            at(block),
            "time.servers",
            "an empty list".to_owned(),
            "no server to keep time from",
            "name at least one: where the machines keep time from is the project's choice, \
             and a machine with no server keeps the time its own clock says",
        );
    }
    let named: Vec<(&Spanned<String>, &str)> = time.named().collect();
    for (index, (server, (written, name))) in
        time.servers.iter().zip(named.iter().copied()).enumerate()
    {
        let named_by_address = super::networks::parse_octets(&written.value).is_some();
        if atomos_dns::name::relative_host_name(&written.value).is_none() && !named_by_address {
            return refuse(
                at(written),
                "time.servers.name",
                format!("{name:?}"),
                "not a name or an IPv4 address a server could have",
                "a name of letters, digits, hyphens and dots, or four numbers: a port is not \
                 written, as NTS says which one the time is asked on",
            );
        }
        if named[..index]
            .iter()
            .any(|(_, earlier)| earlier.eq_ignore_ascii_case(name))
        {
            return refuse(
                at(written),
                "time.servers.name",
                format!("{name:?}, twice"),
                "the same server named twice",
                "name each once: a server counted twice outvotes the others with one answer",
            );
        }
        validate_addresses(&server.value, named_by_address, &refuse)?;
    }
    Ok(())
}

/// Check `server`'s `addresses`, `named_by_address` where its name is an
/// address itself, refusing through `refuse`.
fn validate_addresses(
    server: &Server,
    named_by_address: bool,
    refuse: &impl Fn(crate::error::Location, &str, String, &str, &str) -> Result<(), Error>,
) -> Result<(), Error> {
    const FIELD: &str = "time.servers.addresses";
    if let (true, Some(first)) = (named_by_address, server.addresses.first()) {
        return refuse(
            at(first),
            FIELD,
            format!("{:?} beside an address", first.value),
            "addresses beside a server named by its address",
            "take `addresses` out: a server named by its address is asked there, and an address \
             beside it locates nothing more",
        );
    }
    for (index, address) in server.addresses.iter().enumerate() {
        let written = address.value.as_str();
        let Ok(parsed) = written.parse::<std::net::IpAddr>() else {
            return refuse(
                at(address),
                FIELD,
                format!("{written:?}"),
                "not an IP address",
                "an IPv4 address of four numbers or an IPv6 address, without a port, a prefix \
                 length or a zone: the key exchange is asked on NTS's own port",
            );
        };
        if !atomos_time_interface::hints::locator(parsed) {
            return refuse(
                at(address),
                FIELD,
                format!("{written:?}"),
                "an address no server can stand at",
                "an address a host's interface may have, reached without a zone: never this \
                 network, the loopback, a multicast group, reserved space, a broadcast or an \
                 IPv6 link-local address",
            );
        }
        if server.addresses[..index]
            .iter()
            .any(|earlier| earlier.value.parse::<std::net::IpAddr>().ok() == Some(parsed))
        {
            return refuse(
                at(address),
                FIELD,
                format!("{written:?}, twice"),
                "the same address written twice",
                "write each address once",
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_is_no_server_is_refused_at_its_line() {
        let refused = |source: &str| crate::recommended::on(source, "").expect_err("refused");
        for (source, said) in [
            ("time:\n  servers: []\n", "no server to keep time from"),
            (
                "time:\n  servers:\n    - name: clock.example.net:4460\n",
                "a port is not written",
            ),
            (
                "time:\n  servers:\n    - name: -clock.example.net\n",
                "not a name or an IPv4 address",
            ),
            (
                "time:\n  servers:\n    - name: clock.example.net\n    - name: Clock.Example.Net\n",
                "the same server named twice",
            ),
            // Plain NTP is no longer a choice (Q-243).
            (
                "time:\n  servers:\n    - name: clock.example.net\n  nts: false\n",
                "unknown field",
            ),
            (
                "time:\n  servers:\n    - name: clock.example.net\n      port: 123\n",
                "unknown field",
            ),
            // A server's entry names it.
            ("time:\n  servers:\n    - addresses: [192.0.2.10]\n", "name"),
        ] {
            let error = refused(source);
            assert!(
                error.to_string().contains(said),
                "{source}: {}",
                atomos_error::said(&error)
            );
        }
        // Where it is wrong, not where the block begins.
        let error = refused("time:\n  servers:\n    - name: a.example\n    - name: a.example\n");
        assert!(
            error.to_string().contains(":4:"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TIME-177. Technique: boundary. Oracle: specification.
    ///
    /// A server's name written relative or absolute (RFC 1034 section 3.1),
    /// by the dots at its end: none and one taken, each read as the
    /// relative form, two refused; a name of a character no host name has
    /// refused with its dot too; and a name written both ways is one
    /// server, named twice.
    #[test]
    fn a_name_is_taken_relative_or_absolute_and_counted_once() {
        for (written, read) in [
            ("clock.example.net", Some("clock.example.net")),
            ("clock.example.net.", Some("clock.example.net")),
            ("clock.example.net..", None),
            ("10.0.0.123", Some("10.0.0.123")),
            ("clock_1.example.net.", None),
        ] {
            let source = format!("time:\n  servers:\n    - name: '{written}'\n");
            match crate::recommended::on(&source, "") {
                Ok(config) => {
                    let time = &config.time.expect("written").value;
                    let named: Vec<&str> = time.named().map(|(_, name)| name).collect();
                    assert_eq!(named, [read.expect("taken")], "{written}");
                }
                Err(error) => {
                    assert_eq!(read, None, "{written}: {}", atomos_error::said(&error));
                    assert!(
                        error.to_string().contains("not a name or an IPv4 address"),
                        "{written}: {}",
                        atomos_error::said(&error)
                    );
                }
            }
        }
        let error = crate::recommended::on(
            "time:\n  servers:\n    - name: clock.example.net\n    - name: clock.example.net.\n",
            "",
        )
        .expect_err("twice");
        assert!(
            error.to_string().contains("the same server named twice"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TIME-278. Technique: partition, boundary. Oracle: specification.
    /// An address beside a server's name is an IP address a server can stand at, written once, and
    /// only beside a name -- each refusal at the address's own line.
    #[test]
    fn an_address_beside_a_server_is_one_it_can_stand_at_refused_at_its_line() {
        let refused = |addresses: &str| {
            let source = format!(
                "time:\n  servers:\n    - name: clock.example.net\n      addresses:\n        \
                 - 192.0.2.10\n        - {addresses}\n"
            );
            let error = crate::recommended::on(&source, "").expect_err("refused");
            let said = error.to_string();
            assert!(said.contains(":6:"), "{addresses}: {said}");
            assert_eq!(error.field(), "time.servers.addresses", "{addresses}");
            said
        };
        for (address, said) in [
            ("clock.example.net", "not an IP address"),
            ("192.0.2.10:4460", "not an IP address"),
            ("192.0.2.0/24", "not an IP address"),
            ("'fe80::1%eth0'", "not an IP address"),
            ("0.0.0.0", "an address no server can stand at"),
            ("127.0.0.1", "an address no server can stand at"),
            ("224.0.0.1", "an address no server can stand at"),
            ("255.255.255.255", "an address no server can stand at"),
            ("'::1'", "an address no server can stand at"),
            ("'fe80::1'", "an address no server can stand at"),
            ("192.0.2.10", "the same address written twice"),
        ] {
            let found = refused(address);
            assert!(found.contains(said), "{address}: {found}");
        }
        // Beside a server named by its address, no address locates more.
        let error = crate::recommended::on(
            "time:\n  servers:\n    - name: 10.0.0.123\n      addresses: [10.0.0.124]\n",
            "",
        )
        .expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("addresses beside a server named by its address"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TIME-281. Technique: partition. Oracle: specification.
    /// A server written as a name where its entry goes -- the list of names it was -- is refused at
    /// its line, the help saying the entry to write and the decision that keeps no old spelling.
    #[test]
    fn a_server_written_as_a_name_is_refused_with_the_entry_to_write() {
        let error = crate::recommended::on("time:\n  servers: [ptbtime1.ptb.de]\n", "")
            .expect_err("refused");
        let said: Vec<String> = error
            .diagnostics()
            .into_iter()
            .filter_map(|diagnostic| diagnostic.help)
            .collect();
        assert!(
            said.iter()
                .any(|help| help.contains("- name: <the server's name>")
                    && help.contains("decision 0082")),
            "{said:?}: {}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains(":2:"),
            "{}",
            atomos_error::said(&error)
        );
        // Anywhere else a text where a table goes says the reader's words alone.
        let other = crate::recommended::on("location: google\n", "").expect_err("refused");
        assert!(
            other
                .diagnostics()
                .iter()
                .filter_map(|diagnostic| diagnostic.help.as_deref())
                .all(|help| !help.contains("decision 0082")),
            "{}",
            atomos_error::said(&other)
        );
    }

    #[test]
    fn names_and_addresses_are_servers() {
        let config = crate::recommended::on(
            "time:\n  servers:\n    - name: clock.example.net\n      addresses: [192.0.2.10, \
             '2001:db8::10']\n    - name: 10.0.0.123\n",
            "",
        )
        .expect("parses");
        let time = &config.time.expect("written").value;
        let servers: Vec<(&str, Vec<&str>)> = time
            .servers
            .iter()
            .map(|server| {
                (
                    server.value.name.value.as_str(),
                    server
                        .value
                        .addresses
                        .iter()
                        .map(|address| address.value.as_str())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            servers,
            [
                ("clock.example.net", vec!["192.0.2.10", "2001:db8::10"]),
                ("10.0.0.123", vec![]),
            ]
        );
    }

    #[test]
    fn a_clock_two_networks_are_named_by_is_asked_once() {
        // Asked twice, one server would count twice in the vote.
        let mut config = crate::recommended::on(
            "networks:\n  - name: lan\n    internet: none\n  - name: lab\n    internet: none\n  \
             - name: guest\n    internet: none\n",
            "networks:\n  - network: lan\n  - network: lab\n  - network: guest\n",
        )
        .expect("parses");
        let named = |clock: Option<&str>| crate::project::NamedBy {
            address: "10.0.0.1".to_owned(),
            resolver: Some("10.0.0.1".to_owned()),
            entered: crate::error::Location { line: 1, column: 1 },
            also: Vec::new(),

            hardware: None,
            domain: None,
            clock: clock.map(str::to_owned),
        };
        config.networks[0].named_by = Some(named(Some("gw.example.com")));
        config.networks[1].named_by = Some(named(Some("gw.example.com")));
        config.networks[2].named_by = Some(named(None));
        assert_eq!(super::routers(&config), ["gw.example.com"]);
    }

    #[test]
    fn a_machine_serves_time_where_it_runs_a_network_and_nowhere_else() {
        let on = |project: &str, machine: &str| {
            crate::recommended::on(project, machine)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let router = on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  \
             - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        );
        let client = on(
            "networks:\n  - name: wan\n    internet: exposed\n",
            "networks:\n  - network: wan\n",
        );
        assert!(super::serves(&router));
        assert!(!super::serves(&client));
        assert!(!super::serves(&on("", "")));
    }

    #[test]
    fn a_router_serves_time_on_its_address_on_each_network_it_runs_to_that_network() {
        let router = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
             vlan: 10\n  - name: guest\n    range: 10.20.16.0/20\n    vlan: 20\n  - name: \
             wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  \
             - network: guest\n    role: provider\n    address: 10.20.30.1\n  - network: \
             wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            super::served_addresses(&router),
            ["192.168.10.1", "10.20.30.1"]
        );
        assert_eq!(
            super::served_networks(&router),
            ["192.168.10.0/24", "10.20.16.0/20"]
        );
        // A machine that runs no network serves on no address.
        let client = crate::recommended::on("", "").expect("parses");
        assert_eq!(super::served_addresses(&client), Vec::<String>::new());
        assert_eq!(super::served_networks(&client), Vec::<String>::new());
    }

    #[test]
    fn the_clock_is_waited_for_by_the_time_service_s_own_command() {
        assert_eq!(super::waited(120), "/usr/lib/atomos/atomos-time wait 120");
        assert_eq!(super::waited(0), "/usr/lib/atomos/atomos-time wait 0");
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- no seconds and the most
    /// a claim waits. Oracle: specification (the words the wait writes;
    /// atomos-time's own tests read the golden by its tree as its `wait`).
    #[test]
    fn the_wait_s_words_are_held_for_the_time_service_s_tree() {
        let mut starts: Vec<Vec<String>> = Vec::new();
        for seconds in [0, u32::MAX] {
            let line = super::waited(seconds);
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(words.first(), Some(&super::PROGRAM), "{line}");
            starts.push(words[1..].iter().map(|word| (*word).to_owned()).collect());
        }
        atomos_testkit::command_line::held_starts(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
            atomos_programs::TIME.name,
            "wait",
            &starts,
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Addresses handed out: the DHCP server the prober runs where the machine joins
//! a network, the lease it takes where the machine runs one, and the claims of
//! what the machine hands out and to whom.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::lookup::{dug, reversed};
use super::world::zone;
use super::{ARRIVING, Prober, RUN, Stand, itself, run};
use crate::answer::{Answer, Ran, output_within, value};
use crate::asked::Service;

/// What a client of the prober's does with the address an exchange of
/// busybox's DHCP client hands it -- which decides the script the client
/// runs and how it asks ([`exchanged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exchange {
    /// Said and taken for nothing (`handed.sh`): which server answers, and
    /// with what.
    Said,
    /// Taken and used (`bound`): first probed by ARP, as RFC 5227 (2.1)
    /// has a host probe an address before it uses it, and declined where
    /// another card answers for it (RFC 2131, 3.1.5) -- the client then
    /// asks again after [`DECLINED_FOR`]. A router that lost its leases, as
    /// one without a pool loses them at every start (decision 0094), hands
    /// an address a client of the prober's still holds -- the prober's own
    /// card, whose lease outlives the router's start -- to the next client
    /// that asks; taken unprobed, the router's neighbour entry for it follows
    /// whichever client spoke last, and the other's connections go
    /// unanswered (line H's project test, 2026-12-23: the card's connection
    /// to the router's resolver timed out after the router's reboot, its
    /// SYN-ACKs sent to the flood claim's client).
    Taken,
    /// The address the client holds asked for again and given back (`-R`)
    /// as the client ends: probed as [`Exchange::Taken`] probes one, since
    /// the client asks for none by name and may be handed another, which it
    /// holds until it gives it back.
    GivenBack,
}

/// How long a client of the prober's listens for another card's answer to
/// its probe of an address it was handed (RFC 5227, 2.1.1): busybox's
/// client sends one probe and no announcement, listened to for as long as
/// atomos's own client probes a lease in all (decision 0137, 4: three
/// probes within 0.45 s).
const PROBED_FOR: Duration = Duration::from_millis(450);

/// How long a client of the prober's that declined an address waits before
/// it asks again: the least RFC 2131 (3.1.5) asks, which atomos's own
/// client holds too (decision 0137, 4).
const DECLINED_FOR: Duration = Duration::from_secs(10);

/// How long one exchange of the prober's own lease may take: five
/// discoveries three seconds apart, an address declined and asked again
/// after [`DECLINED_FOR`], and room besides.
const EXCHANGING: Duration = Duration::from_secs(40);

/// One exchange of the prober's own lease, `argv` run within
/// [`EXCHANGING`]: what the client printed where it was handed an address,
/// and what it said where it was not -- or why it could not be run.
fn exchanged_within(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, EXCHANGING)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(ran.said)
    }
}

/// The command busybox's DHCP client is run by for one `exchange` in
/// `namespace` -- `tries` discoveries at most, `pause` seconds apart --
/// asking for the name `label` where one is given, with the script the
/// exchange runs in [`RUN`]. Every client of the prober's asks through it,
/// so that none takes an address it did not probe first; and asks on the
/// namespace's card `wire`, a name busybox's probe can send on ([`client`]).
fn exchanged(
    namespace: &str,
    exchange: Exchange,
    (tries, pause): (u8, u8),
    label: Option<&str>,
) -> Vec<String> {
    let script = match exchange {
        Exchange::Said => "handed.sh",
        Exchange::Taken | Exchange::GivenBack => "bound",
    };
    let mut argv: Vec<String> = [
        "ip", "netns", "exec", namespace, "busybox", "udhcpc", "-i", "wire", "-n", "-q", "-f",
    ]
    .map(str::to_owned)
    .into();
    if exchange != Exchange::Said {
        argv.extend([
            format!("-a{}", PROBED_FOR.as_millis()),
            "-A".to_owned(),
            DECLINED_FOR.as_secs().to_string(),
        ]);
    }
    if exchange == Exchange::GivenBack {
        argv.push("-R".to_owned());
    }
    argv.extend([
        "-t".to_owned(),
        tries.to_string(),
        "-T".to_owned(),
        pause.to_string(),
    ]);
    if let Some(label) = label {
        argv.extend(["-x".to_owned(), format!("hostname:{label}")]);
    }
    argv.extend([
        "-s".to_owned(),
        Path::new(RUN).join(script).display().to_string(),
    ]);
    argv
}

/// The words of `argv`, as the runners take them.
fn words(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

/// What a client of busybox's says asking once for an address on the wire
/// in `namespace` -- three times at most, two seconds each -- with
/// `handed.sh` as its script, which says what it was handed and takes it
/// for nothing.
pub(super) fn asked_once(namespace: &str) -> Result<Ran, String> {
    output_within(
        &words(&exchanged(namespace, Exchange::Said, (3, 2), None)),
        Duration::from_secs(20),
    )
}

/// The server that hands an address on the network in `namespace` now, by
/// the identifier it hands with it, asked by a client that takes none --
/// none where no server hands one.
fn serving(namespace: &str) -> Option<Ipv4Addr> {
    asked_once(namespace)
        .ok()
        .filter(|ran| ran.worked)
        .and_then(|ran| server_in(&ran.printed))
}

/// The server a DHCP client's script said it was handed its address by:
/// the server identifier that came with it (RFC 2131, 4.3.1, option 54),
/// which busybox's client gives its script as `serverid` -- none where the
/// script said none.
fn server_in(printed: &str) -> Option<Ipv4Addr> {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("server ")?.trim().parse().ok())
}

/// The domain a DHCP client's script said the network named with the
/// address -- none where the script said none, or what is no domain's name.
fn domain_in(printed: &str) -> Option<String> {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("domain "))
        .map(str::trim)
        .filter(|domain| {
            !domain.is_empty()
                && domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-.".contains(&byte))
        })
        .map(str::to_owned)
}

/// What a network's DHCP server handed the prober with its address: the
/// server's identifier and the domain it named, each where it named one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Lease {
    /// The server that handed it.
    pub(super) server: Option<Ipv4Addr>,
    /// The domain a name on the network is under.
    pub(super) domain: Option<String>,
}

impl Lease {
    /// What a DHCP client's script said it was handed.
    fn said(printed: &str) -> Self {
        Self {
            server: server_in(printed),
            domain: domain_in(printed),
        }
    }

    /// `name` as a client on the network asks for it: a name of one label
    /// under the network's domain, as a client's resolver qualifies one by
    /// its search domain -- a name of more than one, or one on a network
    /// that named no domain, as it is.
    pub(super) fn qualified(&self, name: &str) -> String {
        match &self.domain {
            Some(domain) if !name.contains('.') => format!("{name}.{domain}"),
            _ => name.to_owned(),
        }
    }
}

/// What the prober learnt of each network's DHCP since the machine was last
/// asked afresh ([`Prober::unsettled`]), by the network's name.
#[derive(Debug, Default)]
pub(super) struct Settled {
    /// The server that answered a DHCP client afresh, by the identifier it
    /// handed -- none where none did.
    pub(super) serving: std::collections::BTreeMap<String, Option<Ipv4Addr>>,
    /// The address the client that holds a lease before a flood was
    /// leased, once the machine's ingress program has had its time to know
    /// it (`starvation`).
    pub(super) known: std::collections::BTreeMap<String, Ipv4Addr>,
}

/// What the DHCP client runs once it is handed an address: says it, and
/// the server that handed it, and takes it for nothing -- the namespace
/// keeps the address it has.
const HANDED_TO: &str = "#!/bin/sh
\
    if [ \"$1\" = bound ]; then\n\
    \techo \"handed $ip\"\n\
    \techo \"server $serverid\"\n\
    fi\n\
    exit 0\n";

/// What the DHCP client said when it was asked for an address: the address
/// it was handed, none -- busybox's "no lease, failing", the machine's no --
/// or why it was not asked: it could not be started, did not end in time, or
/// failed for a reason of its own.
fn heard(ran: Result<Ran, String>) -> Result<Option<Ipv4Addr>, String> {
    let ran = ran?;
    if ran.worked {
        return Ok(ran
            .printed
            .lines()
            .find_map(|line| line.strip_prefix("handed ")?.trim().parse().ok()));
    }
    if ran
        .said
        .lines()
        .any(|line| line.ends_with("no lease, failing"))
    {
        return Ok(None);
    }
    let said: Vec<&str> = ran.said.lines().filter(|line| !line.is_empty()).collect();
    Err(format!("the DHCP client failed: {}", said.join("; ")))
}

/// Whether an address is within `within`: `any`, or a run of addresses
/// `first-last`, as a test's `dhcp` is read (Q-331) -- none for what is
/// neither.
fn range_of(within: &str) -> Option<Box<dyn Fn(Ipv4Addr) -> bool>> {
    if within == "any" {
        return Some(Box::new(|_| true));
    }
    let (first, last) = within.split_once('-')?;
    let (first, last): (Ipv4Addr, Ipv4Addr) = (first.parse().ok()?, last.parse().ok()?);
    Some(Box::new(move |address| first <= address && address <= last))
}

/// Where the DHCP server the prober runs in `namespace` writes the address
/// once the machine has taken it.
pub(super) fn leases(namespace: &str) -> PathBuf {
    PathBuf::from(RUN).join(format!("{namespace}.leases"))
}

/// What a DHCP client does with the address it is handed: put it on the card,
/// and the router it is told of as the way out -- and say the server that
/// handed it and the domain it named (RFC 2132, 3.17, option 15), which
/// busybox's client gives its script as `domain`: what a client on the
/// network looks a name of it up under.
const BOUND: &str = "#!/bin/sh\n\
    case \"$1\" in\n\
    bound|renew)\n\
    \techo \"server $serverid\"\n\
    \techo \"domain $domain\"\n\
    \tip addr flush dev \"$interface\"\n\
    \tip addr add \"$ip/$mask\" dev \"$interface\"\n\
    \t[ -n \"$router\" ] && ip route replace default via \"${router%% *}\" dev \"$interface\"\n\
    \t;;\n\
    esac\n\
    exit 0\n";

/// The DHCP client's scripts, written into `directory`: `bound`, which takes
/// the address it is handed, and `handed.sh`, which only says it.
///
/// Written once, as the prober reads what it was handed, before the daemon
/// has a thread that forks (§5d rule 36): a fork on another thread carries a
/// copy of each descriptor this process has open until it executes, and a
/// script still held open for writing then would be refused the client as
/// busy (ETXTBSY) -- an address not taken for a reason of the prober's, not
/// the machine's.
#[expect(
    clippy::disallowed_methods,
    reason = "the DHCP client's scripts are written before the daemon has a thread that forks, as \
              said above"
)]
pub(super) fn scripts(directory: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(directory)
        .map_err(|error| format!("{}: {}", directory.display(), atomos_error::said(&error)))?;
    for (name, script) in [("bound", BOUND), ("handed.sh", HANDED_TO)] {
        let path = directory.join(name);
        std::fs::write(&path, script)
            .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)))
            .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))?;
    }
    Ok(())
}

/// How long the router takes at most to give a lease its name, or to
/// refuse it: the service that names the leases reads Kea's file at every
/// line Kea adds and every ten seconds besides -- and five more.
const NAMED_WITHIN: Duration = Duration::from_secs(15);

/// How often the router's resolver is asked whether a name is given yet.
const ASKED_EVERY: Duration = Duration::from_secs(1);

/// What runs a command and hears what it printed, or why it failed: [`run`],
/// or a test's stand-in.
pub(super) type Runner<'a> = &'a dyn Fn(&[&str]) -> Result<String, String>;

/// What waits: [`std::thread::sleep`], or a test's stand-in.
type Waiter<'a> = &'a dyn Fn(Duration);

/// What a name's claim is asked by where no test stands in: each command
/// run as the prober runs one, and the system's own pause.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe's pause, handed in so that its tests run without one: the router let \
              name a lease, and its resolver asked again a second later, neither of which the \
              router says to the prober"
)]
pub(super) const SYSTEM: (Runner<'static>, Waiter<'static>) = (&run, &std::thread::sleep);

/// A client of the prober's own beside its wire: a card of a hardware
/// address the claim names, on the wire's network, in a network namespace
/// of its own -- where the address it is handed, and the route that comes
/// with it, are its alone -- and named `wire` there, as the prober's own
/// card is in each of its namespaces.
pub(super) struct Client {
    /// Its namespace.
    namespace: String,
    /// The name its card is made with beside the wire, before it moves into
    /// its namespace.
    made: String,
}

impl Client {
    /// Its namespace, where what it sends is sent from.
    pub(super) fn namespace(&self) -> &str {
        &self.namespace
    }
}

/// The client asking from `hardware`, beside the wire in `namespace`, made
/// afresh: whatever a run before left of it taken away first. Its card is
/// made, and its namespace named, by its hardware address -- `ask` and its
/// twelve digits, the longest name a card may have -- so that clients asked
/// beside each other are each one of their own; in its namespace the card
/// is `wire`. A name of fifteen characters is one busybox's ARP probe cannot
/// send on: it names the card in a socket address of fourteen bytes
/// (`SOCK_PACKET`'s), finds no such card, and takes the address for free
/// without a word -- a client handed an address another card holds took it,
/// probed or not (2026-12-23, measured).
pub(super) fn client(
    namespace: &str,
    hardware: &str,
    runner: Runner<'_>,
) -> (Client, Result<(), String>) {
    let made = format!("ask{}", hardware.replace(':', ""));
    let client = Client {
        namespace: format!("{namespace}-{made}"),
        made,
    };
    left_nothing(namespace, &client, runner);
    let made = runner(&["ip", "netns", "add", &client.namespace])
        .and_then(|_| {
            runner(&[
                "ip",
                "-n",
                namespace,
                "link",
                "add",
                "link",
                "wire",
                "name",
                &client.made,
                "address",
                hardware,
                "type",
                "macvlan",
                "mode",
                "bridge",
            ])
        })
        .and_then(|_| {
            runner(&[
                "ip",
                "-n",
                namespace,
                "link",
                "set",
                &client.made,
                "netns",
                &client.namespace,
            ])
        })
        .and_then(|_| {
            runner(&[
                "ip",
                "-n",
                &client.namespace,
                "link",
                "set",
                &client.made,
                "name",
                "wire",
            ])
        })
        .and_then(|_| runner(&["ip", "-n", &client.namespace, "link", "set", "wire", "up"]))
        .map(|_| ());
    (client, made)
}

/// Nothing left of `client`: its card, `wire` in its namespace, then its
/// namespace, then its card where it was not moved there yet -- what is not
/// there to take away, not taken ([`taken_away`]).
pub(super) fn left_nothing(namespace: &str, client: &Client, runner: Runner<'_>) {
    taken_away(namespace, &client.namespace, ("wire", &client.made), runner);
}

/// The namespace `own` beside the wire in `namespace` taken away with the
/// card of the wire's it holds: the card, `there` by its name in `own`,
/// deleted first, then the namespace's name, then the card by the name
/// `beside` it was made with in `namespace`, where it was never moved -- each
/// that is not there not taken.
///
/// The card goes before the namespace, never with it. Removing a network
/// namespace's name drops a reference, and the kernel takes the namespace's
/// cards away only once its last reference is gone, later and by a worker of
/// its own (`cleanup_net`, after a grace period of RCU): until then a
/// `macvlan` card that was up in it stays up and keeps its hardware address
/// among the wire's, and a card of the same address made and brought up
/// meanwhile is refused, `EADDRINUSE` (`macvlan_open`). The prober makes the
/// client of the same address claim after claim ([`client`]): QA's effect
/// of 2026-12-27 on line K (`ksucc`) found the next flood's client refused,
/// "link set wire up: RTNETLINK answers: Address already in use", and a run
/// of 500 such clients one after another, each namespace's name removed
/// with its card in it, found 248 refused on a build VM (kernel 6.12.122);
/// deleting the card first, 0 of 1,000. A card deleted is closed under
/// RTNL before `ip` returns, and its address with it. The defender's card
/// ([`defended_beside`]) is given a new hardware address each time, but one
/// left up in a namespace whose name is gone still holds the wire's
/// address, and the filter that kept its answers off the wire is taken away
/// next: until the kernel's worker took the card away, a router's probe of
/// the address would be answered by it as well.
fn taken_away(namespace: &str, own: &str, (there, beside): (&str, &str), runner: Runner<'_>) {
    let _ = runner(&["ip", "-n", own, "link", "del", there]);
    let _ = runner(&["ip", "netns", "del", own]);
    let _ = runner(&["ip", "-n", namespace, "link", "del", beside]);
}

/// The address `client` is handed asking for the name `label`, which it
/// then holds.
pub(super) fn leased(client: &Client, label: &str, runner: Runner<'_>) -> Result<Ipv4Addr, String> {
    runner(&words(&exchanged(
        &client.namespace,
        Exchange::Taken,
        (3, 2),
        Some(label),
    )))?;
    let shown = runner(&[
        "ip",
        "-n",
        &client.namespace,
        "-4",
        "-o",
        "address",
        "show",
        "dev",
        "wire",
    ])?;
    shown
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)
        .and_then(|address| address.split('/').next())
        .and_then(|address| address.parse().ok())
        .ok_or_else(|| format!("{} was handed no address", client.made))
}

/// The card that defends, in the namespace beside the wire's named by it
/// ([`defended_beside`]), the address the wire's card holds.
const DEFENDER: &str = "defender";

/// The address `own` the wire's card in `namespace` holds, defended against
/// a probe of it (RFC 5227, 2.1.1, 2.4) from a client of the prober's beside
/// the wire ([`client`]) as a host of its own defends it. A client is a
/// `macvlan` card of the wire's, and the kernel hands a `macvlan` card's
/// frames to the other cards of the wire and out through it, never to the
/// wire's own stack: the wire's card never hears its clients' probes, and
/// a router that lost its leases hands a client the very address the card
/// holds, unprobed (line H's project test, 2026-12-23; [`Exchange::Taken`]).
/// So a card of its own beside them, [`DEFENDER`], in a namespace named by
/// the wire's and it, holds the address too: alone, as a `/32`, with no
/// subnet route, no IPv6 and nothing listening, its kernel answering a
/// request for it from no address -- a probe -- and, by `arp_ignore` 2,
/// never one from any other address, which no subnet of a `/32` holds: the
/// router asking for the address is answered by the wire's card alone, as
/// before. And nothing it says leaves the machine: every frame whose source
/// is its hardware address is dropped as the wire sends it (`tc`'s
/// `clsact` and `flower`, the only filter on the wire), from before the
/// card comes up, while its answers to the prober's own cards go from card
/// to card and never through the wire. A probe from outside -- a router
/// that probes an address before it offers it -- is answered by the wire's
/// card alone, with its own hardware address: the defender's answer, a
/// second one with another, would move the router's entry for the address
/// to the defender once that entry is older than the kernel's lock time (a
/// second), and the wire's connections would go unanswered as they did
/// (measured 2026-12-23: moved 5 of 5 times unfiltered, 0 of 5 filtered).
/// Whatever a run before left of it is taken away first, its card before
/// its namespace and both before the filter ([`taken_away`]).
pub(super) fn defended_beside(
    namespace: &str,
    own: Ipv4Addr,
    runner: Runner<'_>,
) -> Result<(), String> {
    let beside = format!("{namespace}-{DEFENDER}");
    taken_away(namespace, &beside, (DEFENDER, DEFENDER), runner);
    let _ = runner(&[
        "tc", "-n", namespace, "qdisc", "del", "dev", "wire", "clsact",
    ]);
    let made: [&[&str]; 2] = [
        &["ip", "netns", "add", &beside],
        &[
            "ip", "-n", namespace, "link", "add", "link", "wire", "name", DEFENDER, "type",
            "macvlan", "mode", "bridge",
        ],
    ];
    for step in made {
        runner(step)?;
    }
    let shown = runner(&["ip", "-n", namespace, "-o", "link", "show", DEFENDER])?;
    let hardware = shown
        .split_whitespace()
        .skip_while(|word| *word != "link/ether")
        .nth(1)
        .ok_or_else(|| format!("{DEFENDER} in {namespace} has no hardware address: {shown}"))?;
    let address = format!("{own}/32");
    let silent = format!("net.ipv6.conf.{DEFENDER}.disable_ipv6=1");
    let probes_only = format!("net.ipv4.conf.{DEFENDER}.arp_ignore=2");
    // The daemon itself sets them, in the namespace it is run in.
    let program = super::itself()?;
    let steps: [&[&str]; 6] = [
        &[
            "tc", "-n", namespace, "qdisc", "add", "dev", "wire", "clsact",
        ],
        &[
            "tc", "-n", namespace, "filter", "add", "dev", "wire", "egress", "pref", "1",
            "protocol", "all", "flower", "src_mac", hardware, "action", "drop",
        ],
        &[
            "ip", "-n", namespace, "link", "set", DEFENDER, "netns", &beside,
        ],
        &[
            "ip",
            "netns",
            "exec",
            &beside,
            &program,
            "set-kernel-setting",
            &silent,
            &probes_only,
        ],
        &[
            "ip", "-n", &beside, "address", "add", &address, "dev", DEFENDER,
        ],
        &["ip", "-n", &beside, "link", "set", DEFENDER, "up"],
    ];
    for step in steps {
        runner(step)?;
    }
    Ok(())
}

/// The address the wire's card in `namespace` was handed, defended beside
/// it ([`defended_beside`]) -- or none, where the card holds none.
pub(super) fn defended_on_the_wire(
    namespace: &str,
    runner: Runner<'_>,
) -> Result<Option<Ipv4Addr>, String> {
    let shown = runner(&[
        "ip", "-n", namespace, "-4", "-o", "addr", "show", "dev", "wire",
    ])?;
    let Some(own) = shown
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)
        .and_then(|address| address.split('/').next())
        .and_then(|address| address.parse().ok())
    else {
        return Ok(None);
    };
    defended_beside(namespace, own, runner).map_err(|why| {
        format!("the wire's address {own} in {namespace} is defended by no card beside it: {why}")
    })?;
    Ok(Some(own))
}

/// The lease of `client` given back, asked for again first as a client
/// gives back what it holds -- and the client taken away.
pub(super) fn given_back(namespace: &str, client: &Client, label: &str, runner: Runner<'_>) {
    let _ = runner(&words(&exchanged(
        &client.namespace,
        Exchange::GivenBack,
        (3, 2),
        Some(label),
    )));
    left_nothing(namespace, client, runner);
}

/// The addresses the resolver at `resolver` answers `name` with, asked from
/// `namespace`: none, where it says the name is nobody's.
fn answered_with(
    namespace: &str,
    resolver: Ipv4Addr,
    name: &str,
    runner: Runner<'_>,
) -> Result<Vec<Ipv4Addr>, String> {
    let at = format!("@{resolver}");
    let said = runner(&[
        "ip", "netns", "exec", namespace, "dig", "+time=2", "+tries=2", &at, name, "A",
    ])?;
    dug(&said)
        .map(|answer| answer.addresses)
        .ok_or_else(|| format!("the resolver at {resolver} did not answer {name}"))
}

/// Addresses, as a person reads them.
fn listed(addresses: &[Ipv4Addr]) -> String {
    if addresses.is_empty() {
        return "nothing".to_owned();
    }
    let listed: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    listed.join(", ")
}

/// Whether a client asking DHCP for `name` -- its first label -- on the
/// network in `namespace`, whose resolver is at `resolver`, from the last
/// of `asking`'s hardware addresses, is not given it; where there are two,
/// after a client of the first asked for it first, which keeps it. Every
/// client of the prober's that asked gives its lease back after, whatever
/// was answered.
pub(super) fn name_refused(
    (namespace, resolver): (&str, Ipv4Addr),
    name: &str,
    asking: &[&str],
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Answer {
    let label = name.split('.').next().unwrap_or(name);
    let mut asked = Vec::new();
    let answer = refused_to(
        (namespace, resolver),
        (name, label),
        asking,
        (runner, wait),
        &mut asked,
    );
    for client in &asked {
        given_back(namespace, client, label, runner);
    }
    answer
}

/// [`name_refused`]'s asking, each client it made put in `asked`.
fn refused_to(
    (namespace, resolver): (&str, Ipv4Addr),
    (name, label): (&str, &str),
    asking: &[&str],
    (runner, wait): (Runner<'_>, Waiter<'_>),
    asked: &mut Vec<Client>,
) -> Answer {
    let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
    let mut ask = |hardware: &str| {
        let (client, made) = client(namespace, hardware, runner);
        let leased = made.and_then(|()| leased(&client, label, runner));
        asked.push(client);
        leased
    };
    let (holding, [last]) = asking.split_at(asking.len().saturating_sub(1)) else {
        return unasked(format!("{asking:?} is no hardware address to ask from"));
    };
    // The first client, where the name is to be held, given it.
    let mut first = None;
    if let [holding] = holding {
        let own = match ask(holding) {
            Ok(own) => own,
            Err(why) => return unasked(why),
        };
        let given = given_within(
            (namespace, resolver),
            (name, own, "the first client to ask for it"),
            (runner, wait),
        );
        if let Err(answer) = given {
            return answer;
        }
        first = Some(own);
    }
    // The client that asks for it then.
    let own = match ask(last) {
        Ok(own) => own,
        Err(why) => return unasked(why),
    };
    wait(NAMED_WITHIN);
    let addresses = match answered_with(namespace, resolver, name, runner) {
        Ok(addresses) => addresses,
        Err(why) => return unasked(why),
    };
    match first {
        Some(first) if addresses == [first] => Answer::Ok(value(format!(
            "{name} is answered with {}",
            listed(&addresses)
        ))),
        Some(first) => Answer::Failed(format!(
            "{name} is answered with {}, and not with {first} alone: the client that asked \
             for it first keeps it while its lease lasts, and {own} asked second",
            listed(&addresses)
        )),
        None if !addresses.contains(&own) => Answer::Ok(value(format!(
            "{name} is answered with {}",
            listed(&addresses)
        ))),
        None => Answer::Failed(format!(
            "{name} is given to a client that asked for it, at {own}: {resolver} answers {}",
            listed(&addresses)
        )),
    }
}

/// Wait until the resolver at `resolver`, asked from `namespace` once
/// every [`ASKED_EVERY`], answers `name` with `own`, the address of `who`:
/// within [`NAMED_WITHIN`], or the claim's answer, which says why not.
fn given_within(
    (namespace, resolver): (&str, Ipv4Addr),
    (name, own, who): (&str, Ipv4Addr, &str),
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Result<(), Answer> {
    let mut tries = NAMED_WITHIN.as_secs() / ASKED_EVERY.as_secs();
    loop {
        let addresses = answered_with(namespace, resolver, name, runner)
            .map_err(|why| Answer::Failed(format!("not asked: {why}")))?;
        if addresses.contains(&own) {
            return Ok(());
        }
        if tries == 0 {
            return Err(Answer::Failed(format!(
                "{name} is not given to {who}, at {own}, within {} s: {resolver} answers {}",
                NAMED_WITHIN.as_secs(),
                listed(&addresses)
            )));
        }
        tries -= 1;
        wait(ASKED_EVERY);
    }
}

/// Whether a client asking DHCP for `name` -- its first label -- on the
/// network in `namespace`, whose resolver is at `resolver`, from the
/// hardware address `asking`, is given it: the resolver answers `name` with
/// its address within [`NAMED_WITHIN`]. The lease is kept, and the client
/// with it: the machine reloads its resolver after and asks it the name
/// again (`reloaded` on its line). The claim asked again takes the client
/// away and makes it afresh, from the same address, which Kea hands the
/// lease it holds.
pub(super) fn name_kept(
    (namespace, resolver): (&str, Ipv4Addr),
    name: &str,
    asking: &str,
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Answer {
    let label = name.split('.').next().unwrap_or(name);
    let (client, made) = client(namespace, asking, runner);
    let own = match made.and_then(|()| leased(&client, label, runner)) {
        Ok(own) => own,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    match given_within(
        (namespace, resolver),
        (name, own, "the client that asked for it"),
        (runner, wait),
    ) {
        Ok(()) => Answer::Measured(format!("{name} is answered with {own}, which keeps it")),
        Err(answer) => answer,
    }
}

impl Prober {
    /// The answer to a name's claim -- `name-refused`, `name-held` or
    /// `names-reloaded` -- read from its `kind` and `fields` and asked on
    /// its network as a client the machine hands addresses to there, by
    /// `doing`: or none where they are none of its lines.
    pub(super) fn name_asked(
        &self,
        kind: &str,
        fields: &[&str],
        doing: (Runner<'_>, Waiter<'_>),
    ) -> Option<Answer> {
        Some(match (kind, fields) {
            ("name-refused", [network, name, asking]) => {
                self.as_a_client(network, |at| name_refused(at, name, &[asking], doing))
            }
            ("name-held", [network, name, first, then]) => {
                self.as_a_client(network, |at| name_refused(at, name, &[first, then], doing))
            }
            ("names-reloaded", [network, name, asking]) => {
                self.as_a_client(network, |at| name_kept(at, name, asking, doing))
            }
            _ => return None,
        })
    }

    /// What `ask` answers, asked on `network` as a client the machine hands
    /// addresses to there: from the namespace of the prober's wire on it,
    /// of the resolver the network names.
    pub(super) fn as_a_client(
        &self,
        network: &str,
        ask: impl FnOnce((&str, Ipv4Addr)) -> Answer,
    ) -> Answer {
        match self.approach(network, network) {
            Ok((side, resolver)) if side.stand == Stand::Client => ask((&side.namespace, resolver)),
            Ok(_) => Answer::Failed(format!(
                "not asked: the machine hands the prober no address on {network}"
            )),
            Err(why) => Answer::Failed(format!("not asked: {why}")),
        }
    }

    /// The network a machine is handed an address on, served on
    /// `namespace`'s wire: the prober `own` on it, the DHCP server handing
    /// `target` out, of a network of `prefix`, and the resolver the network
    /// says to ask names of.
    pub(super) fn serve(
        &mut self,
        namespace: &str,
        name: String,
        (own, target, prefix): (Ipv4Addr, Ipv4Addr, u8),
    ) -> Result<(), String> {
        run(&[
            "ip",
            "-n",
            namespace,
            "addr",
            "add",
            &format!("{own}/{prefix}"),
            "dev",
            "wire",
        ])?;
        // The server hears and answers on the wire alone
        // (`crate::dhcp::serve`).
        self.serving(
            Service::Dhcp,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dhcp",
                "wire",
                &own.to_string(),
                &target.to_string(),
                &prefix.to_string(),
                &leases(namespace).to_string_lossy(),
            ],
        )?;
        // And names, which the network says to ask of it: answered
        // as the world answers them.
        self.serving(
            Service::Dns,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dns",
                &own.to_string(),
                &zone(),
            ],
        )?;
        self.own.insert(name.clone(), own);
        self.targets.insert(name, target);
        Ok(())
    }

    /// An address on the wire, from the network's DHCP server, waited for
    /// as the machine that runs the network boots ([`Prober::leased_by`]).
    pub(super) fn lease(&mut self, namespace: &str, name: &str) -> Result<(), String> {
        self.leased_by(
            (namespace, name),
            (&exchanged_within, &run),
            &atomos_monotonic::Monotonic,
        )
    }

    /// An address on the wire in `namespace`, from the DHCP server of the
    /// network `name`, asked for by `exchange` -- each exchange busybox's
    /// client's own tries, one after another -- until one is handed or
    /// [`ARRIVING`] has passed by `clock`. Where one came, it is kept with
    /// what came with it ([`Lease`]) and the prober stands on its address.
    /// Where none came, the machine is absent there, said with what the last
    /// exchange said and the state the prober's card stood in, as `runner`
    /// shows it: every claim asked from or of the network answers with that
    /// ([`Prober::approach`], [`Prober::crossing`], [`Prober::handed`]), and
    /// no route leaves the wire ([`Prober::routed`]). Before, a lease that
    /// never came went unsaid, and the first route from that wire was
    /// refused in its place (2026-12-25, the threat feeds' gateway: "Nexthop
    /// has invalid gateway" from `voice`, whose DHCP server never answered).
    pub(super) fn leased_by(
        &mut self,
        (namespace, name): (&str, &str),
        (exchange, runner): (Runner<'_>, Runner<'_>),
        clock: &impl atomos_monotonic::Clock,
    ) -> Result<(), String> {
        let asked = exchanged(namespace, Exchange::Taken, (5, 3), None);
        let until = clock.now() + ARRIVING;
        let mut exchanges = 0_u32;
        let handed = loop {
            exchanges += 1;
            match exchange(&words(&asked)) {
                Ok(printed) => break Ok(Lease::said(&printed)),
                Err(said) if clock.now() >= until => break Err(said),
                Err(_) => {}
            }
        };
        let card = || {
            runner(&[
                "ip", "-n", namespace, "-br", "address", "show", "dev", "wire",
            ])
            .map_or_else(
                |why| format!("unknown ({why})"),
                |shown| shown.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        };
        match handed {
            Ok(handed) => {
                self.leased.insert(name.to_owned(), handed);
                if let Some(own) = defended_on_the_wire(namespace, runner)? {
                    self.own.insert(name.to_owned(), own);
                } else {
                    self.absent.insert(
                        name.to_owned(),
                        format!(
                            "the machine handed the prober an address on {name}, and its card \
                             there, wire in {namespace}, holds none: it stood as \"{}\"",
                            card()
                        ),
                    );
                }
            }
            Err(said) => {
                let last = said
                    .lines()
                    .rev()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .map_or_else(|| "nothing".to_owned(), |line| format!("\"{line}\""));
                self.absent.insert(
                    name.to_owned(),
                    format!(
                        "the machine handed the prober no address on {name} within {}s: {exchanges} \
                         {} of DHCP brought none, the last saying {last}; the prober's card there, \
                         wire in {namespace}, stood as \"{}\"",
                        ARRIVING.as_secs(),
                        if exchanges == 1 { "exchange" } else { "exchanges" },
                        card()
                    ),
                );
            }
        }
        Ok(())
    }

    /// Whether a client on `network` is handed an address there within
    /// `within` -- `any`, a range or a network -- asked as a client asks,
    /// and whether it should be.
    /// Whether the machine under test and another device of its class on
    /// `network` are answered there as two: the router's name for each
    /// address asked of it, and neither none nor the same.
    pub(super) fn apart(&self, network: &str) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        let (Some(target), Some(other)) = (self.targets.get(network), self.others.get(network))
        else {
            return Answer::Failed(format!(
                "not asked: the two devices were not both found on {network}"
            ));
        };
        let Some(router) = run(&[
            "ip",
            "-n",
            &side.namespace,
            "-4",
            "route",
            "show",
            "default",
        ])
        .ok()
        .and_then(|default| {
            default
                .split_whitespace()
                .skip_while(|word| *word != "via")
                .nth(1)
                .map(str::to_owned)
        }) else {
            return Answer::Failed(format!("not asked: no router on {network}"));
        };
        let named = |address: &Ipv4Addr| {
            output_within(
                &[
                    "ip",
                    "netns",
                    "exec",
                    &side.namespace,
                    "busybox",
                    "nslookup",
                    &address.to_string(),
                    &router,
                ],
                Duration::from_secs(10),
            )
            .ok()
            .and_then(|ran| reversed(&ran.printed))
        };
        told_apart((*target, *other), &router, (named(target), named(other)))
    }

    /// Whether the machine's DHCP server answers at `address` on `network`,
    /// asked as a client asks from `namespace`: the server that handed the
    /// prober its lease there was `address` -- or, asked `afresh` of a
    /// machine broken since, or where the prober took no lease, the server
    /// that hands one now is. Told by the identifier the server hands with
    /// the address, never by an address alone: any server on the link
    /// answers a broadcast.
    ///
    /// Asked afresh once a network for as long as the machine stays as it
    /// is -- a round's pass asks every claim of a network's DHCP of the
    /// same machine -- and again once [`Prober::unsettled`] says it may have
    /// changed, at a pass's start, or [`Prober::unsettled_on`] says the
    /// network may have: a claim of it asked again while the machine
    /// settles, or one a breaker broke. An exchange no server answers waits out the client's
    /// every try, which a pass asked once for each claim.
    pub(super) fn dhcp_answers(
        &self,
        network: &str,
        address: Ipv4Addr,
        namespace: &str,
        afresh: bool,
    ) -> bool {
        let server = match self.leased.get(network) {
            Some(lease) if !afresh => lease.server,
            _ => *self
                .settled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .serving
                .entry(network.to_owned())
                .or_insert_with(|| serving(namespace)),
        };
        server == Some(address)
    }

    /// What DHCP was answered with afresh, and which client the machine
    /// knows, forgotten on every network: the machine may have changed since
    /// it was asked.
    pub(super) fn unsettled(&self) {
        *self
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Settled::default();
    }

    /// What DHCP was answered with afresh, and which client the machine
    /// knows, forgotten on `network` alone: a claim asked from there is
    /// asked again, and what other networks were answered with stands for
    /// the claims asked from them.
    pub(super) fn unsettled_on(&self, network: &str) {
        let mut settled = self
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        settled.serving.remove(network);
        settled.known.remove(network);
    }

    /// Whether a client on `network` is handed an address `within` a range,
    /// and whether it should be.
    ///
    /// Never asked where the machine is absent ([`Prober::leased_by`]): a
    /// client handed nothing says nothing of a machine that is not there,
    /// and a claim that nothing is handed would hold of it unasked.
    pub(super) fn handed(&self, network: &str, within: &str, should: bool) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        if let Some(why) = self.absent.get(network) {
            return Answer::Failed(format!("not asked: {why}"));
        }
        if let Stand::Not(why) = &side.stand {
            return Answer::Failed(format!("not asked: {network}: {why}"));
        }
        let Some(inside) = range_of(within) else {
            return Answer::Failed(format!("not asked: {within:?} is no range"));
        };
        handed_within(
            network,
            (within, &*inside),
            heard(asked_once(&side.namespace)),
            should,
        )
    }
}

/// The answer to whether the router of `network`, asked for each of the two
/// devices' addresses, `target` and `other`, names them apart: the `names` it
/// answered with, none where it answered none. Where it held, both names are
/// its raw answer.
fn told_apart(
    (target, other): (Ipv4Addr, Ipv4Addr),
    router: &str,
    names: (Option<String>, Option<String>),
) -> Answer {
    match names {
        (Some(one), Some(another)) if one != another => {
            Answer::Ok(value(format!("{target} is named {one}, {other} {another}")))
        }
        (Some(one), Some(_)) => Answer::Failed(format!(
            "{router} answers both devices, {target} and {other}, as {one}"
        )),
        (one, another) => Answer::Failed(format!(
            "{router} answers {target} as {} and {other} as {}: a name is one lease's, and \
             the device that asked for it second is given none",
            one.as_deref().unwrap_or("nothing"),
            another.as_deref().unwrap_or("nothing")
        )),
    }
}

/// The answer to whether a client on `network` is handed an address
/// `within` a range, `inside` which says what is in it, by what it was
/// `handed` -- an address, none, or why it was not asked ([`heard`]) -- held
/// to whether it `should` be. Where it held, the address, or that none was
/// handed, is its raw answer.
fn handed_within(
    network: &str,
    (within, inside): (&str, &dyn Fn(Ipv4Addr) -> bool),
    handed: Result<Option<Ipv4Addr>, String>,
    should: bool,
) -> Answer {
    let handed = match handed {
        Ok(handed) => handed,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    match (handed, should) {
        (Some(address), true) if inside(address) => Answer::Ok(value(address.to_string())),
        (Some(address), false) if !inside(address) => Answer::Ok(value(address.to_string())),
        (None, false) => Answer::Ok(value("no address handed")),
        (Some(address), _) => Answer::Failed(format!(
            "{network} hands a client {address}, {} {within}",
            if inside(address) {
                "within"
            } else {
                "not within"
            }
        )),
        (None, true) => Answer::Failed(format!("nothing hands a client an address on {network}")),
    }
}

#[cfg(test)]
mod tests;

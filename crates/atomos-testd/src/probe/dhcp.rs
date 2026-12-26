// SPDX-License-Identifier: Apache-2.0

//! Addresses handed out: the DHCP server the prober runs where the machine joins
//! a network, the lease it takes where the machine runs one, and the claims of
//! what the machine hands out and to whom.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_test_world::answer::Answer;

use super::lookup::{addressed_in, dug, reversed, routed_via};
use super::world::zone;
use super::{ARRIVING, Prober, RUN, Stand, as_argument, itself, run};
use crate::answer::{Ran, output_within};
use crate::asked::Service;

/// What a client of busybox's says asking once for an address on the wire
/// in `namespace` -- three times at most, two seconds each -- with
/// `handed.sh` as its script, which says what it was handed and takes it
/// for nothing.
pub(super) fn asked_once(namespace: &str) -> Result<Ran, String> {
    let script = Path::new(RUN).join("handed.sh").display().to_string();
    output_within(
        &[
            "ip", "netns", "exec", namespace, "busybox", "udhcpc", "-i", "wire", "-n", "-q", "-f",
            "-t", "3", "-T", "2", "-s", &script,
        ],
        Duration::from_secs(20),
    )
}

/// The server that hands an address on the network in `namespace` now, by
/// the identifier it hands with it, asked by a client that takes none --
/// none where no server hands one.
fn serving(namespace: &str) -> Option<Ipv4Addr> {
    served_by(asked_once(namespace))
}

/// The server a DHCP client's one asking was handed an address by
/// ([`server_in`]): none where the client failed, or could not be asked --
/// a server's identifier said beside no address is no server that handed
/// one.
fn served_by(asked: Result<Ran, String>) -> Option<Ipv4Addr> {
    asked
        .ok()
        .filter(|ran| ran.worked)
        .and_then(|ran| server_in(&ran.printed))
}

/// The address `ip -4 -o address show` printed for a card: the first word
/// after `inet`, its prefix length cut off (ip-address(8): one line a
/// card's address, `inet <address>/<prefix>` among its words) -- none where
/// it printed no address, or what is none.
fn address_shown(shown: &str) -> Option<Ipv4Addr> {
    addressed_in(shown)
        .and_then(|address| address.split('/').next())
        .and_then(|address| address.parse().ok())
}

/// The lease a DHCP client's asking took: what its script said it was
/// handed ([`Lease::said`]) -- none where the client failed, or could not
/// be asked.
fn taken(tried: Result<Ran, String>) -> Option<Lease> {
    tried
        .ok()
        .filter(|ran| ran.worked)
        .map(|ran| Lease::said(&ran.printed))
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

/// A client of the prober's own beside its wire: a card of a hardware
/// address the claim names, on the wire's network, in a network namespace
/// of its own -- where the address it is handed, and the route that comes
/// with it, are its alone.
pub(super) struct Client {
    /// Its namespace.
    namespace: String,
    /// Its card there.
    card: String,
}

/// The client asking from `hardware`, beside the wire in `namespace`, made
/// afresh: whatever a run before left of it taken away first. Its card and
/// its namespace are named by its hardware address -- `ask` and its twelve
/// digits, the longest name a card may have -- so that clients asked beside
/// each other are each one of their own.
pub(super) fn client(
    namespace: &str,
    hardware: &str,
    runner: Runner<'_>,
) -> (Client, Result<(), String>) {
    let card = format!("ask{}", hardware.replace(':', ""));
    let client = Client {
        namespace: format!("{namespace}-{card}"),
        card,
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
                &client.card,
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
                &client.card,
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
                &client.card,
                "up",
            ])
        })
        .map(|_| ());
    (client, made)
}

/// Nothing left of `client`: its namespace, and its card where it was not
/// moved there yet -- what is not there to take away, not taken.
pub(super) fn left_nothing(namespace: &str, client: &Client, runner: Runner<'_>) {
    let _ = runner(&["ip", "netns", "del", &client.namespace]);
    let _ = runner(&["ip", "-n", namespace, "link", "del", &client.card]);
}

/// The address `client` is handed asking for the name `label`, which it
/// then holds.
pub(super) fn leased(client: &Client, label: &str, runner: Runner<'_>) -> Result<Ipv4Addr, String> {
    let bound = Path::new(RUN).join("bound").display().to_string();
    runner(&[
        "ip",
        "netns",
        "exec",
        &client.namespace,
        "busybox",
        "udhcpc",
        "-i",
        &client.card,
        "-n",
        "-q",
        "-f",
        "-t",
        "3",
        "-T",
        "2",
        "-x",
        &format!("hostname:{label}"),
        "-s",
        &bound,
    ])?;
    let shown = runner(&[
        "ip",
        "-n",
        &client.namespace,
        "-4",
        "-o",
        "address",
        "show",
        "dev",
        &client.card,
    ])?;
    address_shown(&shown).ok_or_else(|| format!("{} was handed no address", client.card))
}

/// The lease of `client` given back, asked for again first as a client
/// gives back what it holds -- and the client taken away.
fn given_back(namespace: &str, client: &Client, label: &str, runner: Runner<'_>) {
    let bound = Path::new(RUN).join("bound").display().to_string();
    let _ = runner(&[
        "ip",
        "netns",
        "exec",
        &client.namespace,
        "busybox",
        "udhcpc",
        "-i",
        &client.card,
        "-n",
        "-q",
        "-f",
        "-R",
        "-t",
        "3",
        "-T",
        "2",
        "-x",
        &format!("hostname:{label}"),
        "-s",
        &bound,
    ]);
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
        let mut tries = NAMED_WITHIN.as_secs() / ASKED_EVERY.as_secs();
        loop {
            let addresses = match answered_with(namespace, resolver, name, runner) {
                Ok(addresses) => addresses,
                Err(why) => return unasked(why),
            };
            if addresses.contains(&own) {
                break;
            }
            if tries == 0 {
                return Answer::Failed(format!(
                    "{name} is not given to the first client to ask for it, at {own}, within \
                     {} s: {resolver} answers {}",
                    NAMED_WITHIN.as_secs(),
                    listed(&addresses)
                ));
            }
            tries -= 1;
            wait(ASKED_EVERY);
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
        Some(first) if addresses == [first] => Answer::Ok,
        Some(first) => Answer::Failed(format!(
            "{name} is answered with {}, and not with {first} alone: the client that asked \
             for it first keeps it while its lease lasts, and {own} asked second",
            listed(&addresses)
        )),
        None if !addresses.contains(&own) => Answer::Ok,
        None => Answer::Failed(format!(
            "{name} is given to a client that asked for it, at {own}: {resolver} answers {}",
            listed(&addresses)
        )),
    }
}

impl Prober {
    /// Whether a client on `network` asking for `name` from the last of
    /// `asking`'s hardware addresses is not given it -- where there are
    /// two, after a client of the first asked for it first -- asked by
    /// `runner`, waiting by `wait`.
    pub(super) fn refused_name(
        &self,
        (network, name): (&str, &str),
        asking: &[&str],
        doing: (Runner<'_>, Waiter<'_>),
    ) -> Answer {
        match self.approach(network, network) {
            Ok((side, resolver)) if side.stand == Stand::Client => {
                name_refused((&side.namespace, resolver), name, asking, doing)
            }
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
                &as_argument(&itself()?)?,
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
                &as_argument(&itself()?)?,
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
    /// as the machine that runs the network boots: where one came, kept with
    /// the address and what came with it ([`Lease`]).
    pub(super) fn lease(
        &mut self,
        namespace: &str,
        name: &str,
        bound: &Path,
    ) -> Result<(), String> {
        let script = bound.to_string_lossy();
        let started = std::time::Instant::now();
        let handed = loop {
            let tried = output_within(
                &[
                    "ip", "netns", "exec", namespace, "busybox", "udhcpc", "-i", "wire", "-n",
                    "-q", "-f", "-t", "5", "-T", "3", "-s", &script,
                ],
                Duration::from_secs(40),
            );
            if let Some(lease) = taken(tried) {
                break Some(lease);
            }
            if started.elapsed() > ARRIVING {
                break None;
            }
        };
        if let Some(handed) = handed {
            let shown = run(&[
                "ip", "-n", namespace, "-4", "-o", "addr", "show", "dev", "wire",
            ])?;
            self.kept(name, handed, &shown);
        }
        Ok(())
    }

    /// The lease `handed` on `network` kept, and the prober's own address
    /// there, as `ip -4 -o address show` printed its card's -- where it
    /// printed one.
    fn kept(&mut self, network: &str, handed: Lease, shown: &str) {
        self.leased.insert(network.to_owned(), handed);
        if let Some(own) = address_shown(shown) {
            self.own.insert(network.to_owned(), own);
        }
    }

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
        let default = run(&[
            "ip",
            "-n",
            &side.namespace,
            "-4",
            "route",
            "show",
            "default",
        ]);
        let Some(router) = router_of(default) else {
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
        told_apart(&router, (*target, *other), (named(target), named(other)))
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
    pub(super) fn handed(&self, network: &str, within: &str, should: bool) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        if let Stand::Not(why) = &side.stand {
            return Answer::Failed(format!("not asked: {network}: {why}"));
        }
        let Some(inside) = range_of(within) else {
            return Answer::Failed(format!("not asked: {within:?} is no range"));
        };
        let asked = heard(asked_once(&side.namespace));
        judged_handing((network, within), &inside, asked, should)
    }
}

/// The router a network's default route goes by, as `ip -4 route show
/// default` printed it (ip-route(8): `default via <address> dev <card>
/// ...`): the word after `via` -- none where the route could not be shown,
/// or goes by none.
fn router_of(default: Result<String, String>) -> Option<String> {
    default
        .ok()
        .and_then(|default| routed_via(&default).map(str::to_owned))
}

/// Whether the router at `router` answers the machine under test, at
/// `target`, and another device of its class, at `other`, as two: `named`,
/// the name it gives each address -- neither none nor the same.
fn told_apart(
    router: &str,
    (target, other): (Ipv4Addr, Ipv4Addr),
    named: (Option<String>, Option<String>),
) -> Answer {
    match named {
        (Some(one), Some(another)) if one != another => Answer::Ok,
        (Some(one), Some(_)) => Answer::Failed(format!(
            "{router} answers both devices, {target} and {other}, as {one}"
        )),
        (one, another) => Answer::Failed(format!(
            "{router} answers {target} as {} and {other} as {}: a name is one lease's, and the \
             device that asked for it second is given none",
            one.as_deref().unwrap_or("nothing"),
            another.as_deref().unwrap_or("nothing")
        )),
    }
}

/// Whether a client on `network` was handed an address `within` a range --
/// `inside` it -- as `heard` says ([`heard`]), and whether it should be: a
/// client that could not be asked is no answer of the network's.
fn judged_handing(
    (network, within): (&str, &str),
    inside: &dyn Fn(Ipv4Addr) -> bool,
    heard: Result<Option<Ipv4Addr>, String>,
    should: bool,
) -> Answer {
    let handed = match heard {
        Ok(handed) => handed,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    match (handed, should) {
        (Some(address), true) if inside(address) => Answer::Ok,
        (Some(address), false) if !inside(address) => Answer::Ok,
        (None, false) => Answer::Ok,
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
mod tests {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_test_world::answer::Answer;
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::standing_nowhere;
    use super::{
        ASKED_EVERY, BOUND, HANDED_TO, Lease, NAMED_WITHIN, address_shown, heard, judged_handing,
        name_refused, range_of, router_of, scripts, served_by, server_in, taken, told_apart,
    };
    use crate::answer::output_within;

    /// What `dig` prints of an answer of `addresses` for `name` -- none,
    /// and the name is nobody's.
    fn dug_out(name: &str, addresses: &[&str]) -> String {
        let status = if addresses.is_empty() {
            "NXDOMAIN"
        } else {
            "NOERROR"
        };
        let mut out = format!(
            ";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n;; flags: qr rd ra;\n"
        );
        if !addresses.is_empty() {
            out.push_str(";; ANSWER SECTION:\n");
            for address in addresses {
                let _ = writeln!(out, "{name}.\t300\tIN\tA\t{address}");
            }
        }
        out
    }

    /// A stand-in for what the prober runs, as the router of `192.0.2.0/24`
    /// answers it: each client of the prober's handed `.150` and on, the
    /// resolver answering by `answers` -- each time asked, what it
    /// answers -- and nothing there to take away before a client is made.
    /// What it was asked, in order.
    struct World {
        asked: std::cell::RefCell<Vec<String>>,
        answers: Vec<Vec<&'static str>>,
        refusing: Option<&'static str>,
    }

    impl World {
        fn new(answers: Vec<Vec<&'static str>>) -> Self {
            Self {
                asked: std::cell::RefCell::new(Vec::new()),
                answers,
                refusing: None,
            }
        }

        fn run(&self, argv: &[&str]) -> Result<String, String> {
            let line = argv.join(" ");
            self.asked.borrow_mut().push(line.clone());
            if self.refusing.is_some_and(|refused| line.contains(refused)) {
                return Err(format!("{line}: refused"));
            }
            match argv {
                ["ip", "netns", "del", ..] | ["ip", "-n", _, "link", "del", ..] => {
                    Err("Cannot find device".to_owned())
                }
                [.., "address", "show", "dev", card] => {
                    // The client of hardware address `...:4e:01` at .150, and on.
                    let last = u8::from_str_radix(&card[card.len() - 2..], 16).unwrap_or(1);
                    let at = 149 + u16::from(last);
                    Ok(format!(
                        "5: {card}    inet 192.0.2.{at}/24 brd 192.0.2.255 scope global {card}\n"
                    ))
                }
                [.., "dig", _, _, _, name, "A"] => {
                    let asked = self
                        .asked
                        .borrow()
                        .iter()
                        .filter(|line| line.contains(" dig "))
                        .count();
                    let answered = self
                        .answers
                        .get(asked - 1)
                        .or(self.answers.last())
                        .cloned()
                        .unwrap_or_default();
                    Ok(dug_out(name, &answered))
                }
                _ => Ok(String::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    const FIRST: &str = "02:00:00:00:4e:01";
    const SECOND: &str = "02:00:00:00:4e:02";

    fn asked_of(world: &World, name: &str, asking: &[&str]) -> (Answer, Vec<std::time::Duration>) {
        let waited = std::cell::RefCell::new(Vec::new());
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            name,
            asking,
            (&|argv: &[&str]| world.run(argv), &|pause| {
                waited.borrow_mut().push(pause);
            }),
        );
        (answer, waited.into_inner())
    }

    #[test]
    fn a_client_asking_for_a_name_nobody_may_take_is_not_given_it_and_gives_its_lease_back() {
        // Asked from a card of the second address, in a namespace of its
        // own beside the wire, after whatever a run before left is taken
        // away; the name asked of the router after the service that names
        // leases has had its time; the lease given back, the client taken
        // away.
        let world = World::new(vec![vec!["192.0.2.80"]]);
        let (answer, waited) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(answer, Answer::Ok);
        assert_eq!(waited, [NAMED_WITHIN]);
        let bound = format!("{}/bound", super::RUN);
        assert_eq!(
            world.asked(),
            [
                "ip netns del probe1-ask020000004e02".to_owned(),
                "ip -n probe1 link del ask020000004e02".to_owned(),
                "ip netns add probe1-ask020000004e02".to_owned(),
                format!(
                    "ip -n probe1 link add link wire name ask020000004e02 address {SECOND} type macvlan mode bridge"
                ),
                "ip -n probe1 link set ask020000004e02 netns probe1-ask020000004e02".to_owned(),
                "ip -n probe1-ask020000004e02 link set ask020000004e02 up".to_owned(),
                format!(
                    "ip netns exec probe1-ask020000004e02 busybox udhcpc -i ask020000004e02 -n -q -f -t 3 -T 2 -x hostname:wpad -s {bound}"
                ),
                "ip -n probe1-ask020000004e02 -4 -o address show dev ask020000004e02".to_owned(),
                "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 wpad.lan.example.org A"
                    .to_owned(),
                format!(
                    "ip netns exec probe1-ask020000004e02 busybox udhcpc -i ask020000004e02 -n -q -f -R -t 3 -T 2 -x hostname:wpad -s {bound}"
                ),
                "ip netns del probe1-ask020000004e02".to_owned(),
                "ip -n probe1 link del ask020000004e02".to_owned(),
            ]
        );
        // Given it after all: said, with the address it was given at.
        let world = World::new(vec![vec!["192.0.2.80", "192.0.2.151"]]);
        let (answer, _) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(
                "wpad.lan.example.org is given to a client that asked for it, at 192.0.2.151: \
                 192.0.2.1 answers 192.0.2.80, 192.0.2.151"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_name_held_is_kept_by_the_first_client_to_ask_and_not_given_to_the_second() {
        // The first client given the name, asked again each second until it
        // is -- then the second asking, and the first keeping it.
        let world = World::new(vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]]);
        let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(answer, Answer::Ok);
        assert_eq!(waited, [ASKED_EVERY, NAMED_WITHIN]);
        let asked = world.asked();
        let given_back: Vec<&String> = asked.iter().filter(|line| line.contains(" -R ")).collect();
        assert_eq!(given_back.len(), 2, "both leases given back: {asked:?}");
        assert!(
            asked
                .iter()
                .any(|line| line.contains(&format!("name ask020000004e01 address {FIRST} ")))
        );

        // Taken by the second: said.
        let world = World::new(vec![vec!["192.0.2.150"], vec!["192.0.2.151"]]);
        let (answer, _) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(
                "atomos-prober.example.org is answered with 192.0.2.151, and not with \
                 192.0.2.150 alone: the client that asked for it first keeps it while its lease \
                 lasts, and 192.0.2.151 asked second"
                    .to_owned()
            )
        );

        // Never given to the first: said once its time is out.
        let world = World::new(vec![vec![]]);
        let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(
                "atomos-prober.example.org is not given to the first client to ask for it, at \
                 192.0.2.150, within 15 s: 192.0.2.1 answers nothing"
                    .to_owned()
            )
        );
        assert_eq!(waited.len(), 15);
    }

    #[test]
    fn a_client_not_made_or_a_resolver_not_answering_is_not_the_router_s_answer() {
        // A namespace not made: not asked, and what was made taken away.
        let mut world = World::new(vec![vec![]]);
        world.refusing = Some("netns add");
        let (answer, _) = asked_of(&world, "wpad.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Failed("not asked: ip netns add probe1-ask020000004e02: refused".to_owned())
        );
        assert_eq!(
            world.asked().last().map(String::as_str),
            Some("ip -n probe1 link del ask020000004e02")
        );
        // Handed no address, for the first or the second.
        for asking in [&[FIRST, SECOND][..], &[SECOND][..]] {
            let mut world = World::new(vec![vec![]]);
            world.refusing = Some("udhcpc -i ask");
            let (answer, _) = asked_of(&world, "wpad.example.org", asking);
            assert!(
                matches!(&answer, Answer::Failed(why) if why.starts_with("not asked: ip netns exec probe1-ask")),
                "{answer:?}"
            );
        }
        // A card that shows no address.
        let mut world = World::new(vec![vec![]]);
        world.refusing = None;
        let shown = |argv: &[&str]| {
            if argv.ends_with(&["dev", "ask020000004e02"]) && argv.contains(&"show") {
                return Ok(String::new());
            }
            world.run(argv)
        };
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            "wpad.example.org",
            &[SECOND],
            (&shown, &|_| {}),
        );
        assert_eq!(
            answer,
            Answer::Failed("not asked: ask020000004e02 was handed no address".to_owned())
        );
        // The resolver not answering, at first or at last.
        for (asking, after) in [
            (&[FIRST, SECOND][..], 0),
            (&[FIRST, SECOND][..], 1),
            (&[SECOND][..], 0),
        ] {
            let calls = std::cell::Cell::new(0);
            let silent = |argv: &[&str]| {
                if argv.contains(&"dig") {
                    calls.set(calls.get() + 1);
                    if calls.get() > after {
                        return Ok(
                            ";; connection timed out; no servers could be reached\n".to_owned()
                        );
                    }
                    return Ok(dug_out("wpad.example.org", &["192.0.2.150"]));
                }
                world.run(argv)
            };
            let answer = name_refused(
                ("probe1", "192.0.2.1".parse().expect("an address")),
                "wpad.example.org",
                asking,
                (&silent, &|_| {}),
            );
            assert_eq!(
                answer,
                Answer::Failed(
                    "not asked: the resolver at 192.0.2.1 did not answer wpad.example.org"
                        .to_owned()
                ),
                "{asking:?} {after}"
            );
        }
        // Nothing to ask from.
        let world = World::new(vec![vec![]]);
        let (answer, _) = asked_of(&world, "wpad.example.org", &[]);
        assert_eq!(
            answer,
            Answer::Failed("not asked: [] is no hardware address to ask from".to_owned())
        );
        assert_eq!(world.asked(), Vec::<String>::new());
    }

    #[test]
    fn a_name_is_asked_for_only_where_the_machine_hands_the_prober_its_address() {
        use super::super::Wire;
        use super::super::layout::{networks, plan};
        use super::super::tests::{ROUTER, standing};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let networks = networks(ROUTER).expect("read");
        let sides = plan(&networks, &[wire("private"), wire("uplink")], &[]).expect("planned");
        let mut prober = standing(sides);
        let world = World::new(vec![vec![]]);
        let run = |argv: &[&str]| world.run(argv);
        let wait = |_: std::time::Duration| {};
        let ask = |prober: &super::Prober, network: &str| {
            prober.refused_name((network, "wpad.example.org"), &[SECOND], (&run, &wait))
        };
        assert_eq!(
            ask(&prober, "dmz"),
            Answer::Failed("not asked: no wire is on dmz".to_owned())
        );
        assert_eq!(
            ask(&prober, "private"),
            Answer::Failed("not asked: the machine's address on private is not known".to_owned())
        );
        prober.targets.insert(
            "private".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        prober.targets.insert(
            "uplink".to_owned(),
            "198.18.0.10".parse().expect("an address"),
        );
        assert_eq!(
            ask(&prober, "uplink"),
            Answer::Failed(
                "not asked: the machine hands the prober no address on uplink".to_owned()
            )
        );
        assert_eq!(world.asked(), Vec::<String>::new());
        assert_eq!(ask(&prober, "private"), Answer::Ok);
        assert!(
            world.asked().contains(
                &"ip netns exec probe0 dig +time=2 +tries=2 @192.168.10.1 wpad.example.org A"
                    .to_owned()
            ),
            "{:?}",
            world.asked()
        );
    }

    #[test]
    fn an_address_handed_out_is_within_any_or_a_run() {
        let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
        let inside = |within: &str, address: &str| range_of(within).expect("a range")(at(address));
        assert!(inside("any", "10.0.0.1"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.100"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.200"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.99"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.201"));
        // A network's range is no run: the check refuses it in a test, and
        // none reaches the prober.
        for none in ["some", "192.168.10.1-", "192.168.10.0/24", "192.168.10.0/x"] {
            assert!(range_of(none).is_none(), "{none}");
        }
    }

    #[test]
    fn the_dhcp_client_s_script_says_the_address_it_was_handed_and_by_whom_and_takes_nothing() {
        let ran = |event: &str| {
            let out = std::process::Command::new("sh")
                .args(["-c", HANDED_TO, "sh", event])
                .env("ip", "192.168.10.123")
                .env("serverid", "192.168.10.1")
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "{event}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let said = ran("bound");
        assert_eq!(said, "handed 192.168.10.123\nserver 192.168.10.1\n");
        assert_eq!(
            server_in(&said),
            Some("192.168.10.1".parse().expect("an address"))
        );
        assert_eq!(ran("deconfig"), "");
    }

    #[test]
    fn the_client_that_takes_an_address_says_the_server_that_handed_it() {
        // `ip` stood in for by a function of the shell's that does
        // nothing, defined before the script: what is asserted is what the
        // script says, which the lease is kept with.
        let stood_in = format!("ip() {{ :; }}\n{BOUND}");
        let ran = |event: &str| {
            let out = std::process::Command::new("sh")
                .args(["-c", &stood_in, "sh", event])
                .env("interface", "wire")
                .env("ip", "192.168.10.123")
                .env("mask", "24")
                .env("serverid", "192.168.10.1")
                .env("domain", "lan.behind.example.com")
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "{event}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        for event in ["bound", "renew"] {
            assert_eq!(
                Lease::said(&ran(event)),
                Lease {
                    server: Some("192.168.10.1".parse().expect("an address")),
                    domain: Some("lan.behind.example.com".to_owned()),
                },
                "{event}"
            );
        }
        assert_eq!(Lease::said(&ran("deconfig")), Lease::default());
    }

    #[test]
    fn a_name_of_one_label_is_asked_under_the_domain_the_network_named() {
        // Stage 3 at 4ddb22d9: the prober asked the router for `desk`, a
        // name of one label, which no resolver answers -- the router names
        // the desk's lease under its network's domain, which it hands with
        // every address, and a client's resolver qualifies the name with
        // it. busybox's `nslookup` told a server reads no search domain.
        let lease = Lease::said("server 192.168.31.1\ndomain lan.behind.example.com\n");
        assert_eq!(lease.qualified("desk"), "desk.lan.behind.example.com");
        assert_eq!(
            lease.qualified("desk.behind.example.com"),
            "desk.behind.example.com"
        );
        // A network that named no domain, or what is no domain: as it is.
        for printed in ["server 192.168.31.1\ndomain \n", "domain lan example\n", ""] {
            assert_eq!(
                Lease::said(printed).qualified("desk"),
                "desk",
                "{printed:?}"
            );
        }
    }

    #[test]
    fn the_server_is_read_from_the_line_that_names_it_and_nothing_else() {
        assert_eq!(
            server_in("handed 10.0.0.5\nserver 10.0.0.1 \n"),
            Some("10.0.0.1".parse().expect("an address"))
        );
        // A server that named none -- busybox gives the script an empty
        // `serverid` -- and what is no address are no server.
        for none in [
            "handed 10.0.0.5\nserver \n",
            "server nobody\n",
            "",
            "served 10.0.0.1\n",
        ] {
            assert_eq!(server_in(none), None, "{none:?}");
        }
    }

    #[test]
    fn the_server_s_leases_are_written_under_the_run_directory_by_its_namespace() {
        assert_eq!(
            super::leases("atomos-office"),
            std::path::Path::new(super::RUN).join("atomos-office.leases")
        );
    }

    #[test]
    fn dhcp_answers_where_the_machine_handed_the_lease_and_nowhere_else() {
        use super::super::Wire;
        use super::super::layout::{networks, plan};
        use super::super::tests::{ROUTER, standing};

        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
        let namespace = sides[0].namespace.clone();
        let mut prober = standing(sides);
        let machine: std::net::Ipv4Addr = "192.168.10.1".parse().expect("an address");
        let other: std::net::Ipv4Addr = "192.168.10.2".parse().expect("an address");
        let answers = |prober: &super::Prober, afresh: bool| {
            prober.dhcp_answers("private", machine, &namespace, afresh)
        };
        let by = |server: Option<std::net::Ipv4Addr>| super::Lease {
            server,
            domain: None,
        };
        // Handed by the machine: it answers, from the lease.
        prober
            .leased
            .insert("private".to_owned(), by(Some(machine)));
        assert!(answers(&prober, false));
        // Handed by another server on the link: the machine's did not answer.
        prober.leased.insert("private".to_owned(), by(Some(other)));
        assert!(!answers(&prober, false));
        // Handed nothing, or by a server that named itself not.
        prober.leased.insert("private".to_owned(), by(None));
        assert!(!answers(&prober, false));
        // Asked afresh, the lease is not read: the server that hands one
        // now is asked, and none does where no wire is up.
        prober
            .leased
            .insert("private".to_owned(), by(Some(machine)));
        assert!(!answers(&prober, true));
        // Asked afresh once until the machine is unsettled: what was heard
        // is what the next claim of the pass is answered from, and asked
        // again after.
        prober
            .settled
            .lock()
            .expect("not poisoned")
            .serving
            .insert("private".to_owned(), Some(machine));
        assert!(answers(&prober, true));
        prober.unsettled();
        assert!(!answers(&prober, true));
        // Unsettled on one network, what another was answered with stands.
        for network in ["private", "guests"] {
            prober
                .settled
                .lock()
                .expect("not poisoned")
                .serving
                .insert(network.to_owned(), Some(machine));
        }
        prober.unsettled_on("guests");
        assert!(answers(&prober, true), "private's answer stands");
        assert_eq!(
            prober
                .settled
                .lock()
                .expect("not poisoned")
                .serving
                .keys()
                .collect::<Vec<_>>(),
            ["private"]
        );
        prober.unsettled();
        // Nor where no lease was taken.
        prober.leased.clear();
        assert!(!answers(&prober, false));
    }

    #[test]
    fn the_scripts_are_written_executable_and_written_over() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-scripts-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path().join("probe");
        for _ in 0..2 {
            scripts(&directory).expect("written");
            for (name, script) in [("bound", BOUND), ("handed.sh", HANDED_TO)] {
                let path = directory.join(name);
                assert_eq!(std::fs::read_to_string(&path).expect("read"), script);
                let mode = std::fs::metadata(&path)
                    .expect("there")
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o755, "{name}");
            }
        }
    }

    #[test]
    fn scripts_that_cannot_be_written_say_where() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-scripts-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path().join("probe");
        std::fs::create_dir_all(directory.join("bound")).expect("a directory in the way");
        let why = scripts(&directory).expect_err("not written");
        assert!(
            why.starts_with(&format!("{}: ", directory.join("bound").display())),
            "{why}"
        );
        let file = temporary.path().join("a-file");
        std::fs::write(&file, "").expect("a file in the way");
        let why = scripts(&file.join("probe")).expect_err("no directory");
        assert!(
            why.starts_with(&format!("{}: ", file.join("probe").display())),
            "{why}"
        );
    }

    #[test]
    fn the_client_s_address_is_heard_and_a_lease_not_had_is_a_no() {
        let ran = |script: &str| {
            heard(output_within(
                &["sh", "-c", script],
                Timeout::Start.duration(),
            ))
        };
        assert_eq!(
            ran("echo 'udhcpc: started'; echo 'handed 192.0.2.7'"),
            Ok(Some("192.0.2.7".parse().expect("an address")))
        );
        assert_eq!(ran("echo 'udhcpc: lease obtained'"), Ok(None));
        assert_eq!(
            ran("echo 'udhcpc: no lease, failing' >&2; exit 1"),
            Ok(None)
        );
    }

    #[test]
    fn a_client_that_failed_or_never_ran_is_not_the_machine_s_answer() {
        let failed = heard(output_within(
            &[
                "sh",
                "-c",
                "echo 'exec of \"busybox\" failed: No such file or directory' >&2; exit 255",
            ],
            Timeout::Start.duration(),
        ))
        .expect_err("not asked");
        assert_eq!(
            failed,
            "the DHCP client failed: exec of \"busybox\" failed: No such file or directory"
        );
        let why = heard(output_within(
            &["/nonexistent/ip", "netns"],
            Timeout::Start.duration(),
        ))
        .expect_err("not asked");
        assert!(why.starts_with("/nonexistent/ip could not be run"), "{why}");
    }

    /// What a client of busybox's that ran as `script` printed, how it
    /// ended among it: `sh` stands for it, saying what its scripts say.
    fn client_ran(script: &str) -> Result<crate::answer::Ran, String> {
        output_within(&["sh", "-c", script], Timeout::Start.duration())
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The machine's DHCP server is told by the identifier it hands with an address (RFC 2131
    /// 4.3.1, option 54), never by a client that failed.
    ///
    /// The cases: a client that was handed an address with an identifier, without one, one that
    /// failed and one that could not be started.
    ///
    /// Decided by: `handed.sh`'s `server` line, as busybox's client gives the script
    /// `serverid`.
    #[test]
    fn the_server_that_hands_an_address_is_heard_only_from_a_client_handed_one() {
        let server = "192.0.2.1"
            .parse::<std::net::Ipv4Addr>()
            .expect("an address");
        assert_eq!(
            served_by(client_ran(
                "echo 'handed 192.0.2.7'; echo 'server 192.0.2.1'"
            )),
            Some(server)
        );
        assert_eq!(served_by(client_ran("echo 'handed 192.0.2.7'")), None);
        assert_eq!(
            served_by(client_ran(
                "echo 'server 192.0.2.1'; echo 'udhcpc: no lease, failing' >&2; exit 1"
            )),
            None
        );
        assert_eq!(served_by(Err("ip could not be run".to_owned())), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A lease the prober takes on a network another machine runs is what the client's `bound`
    /// script said it was handed: the server and the domain (RFC 2132 3.17).
    ///
    /// The cases: handed, failed, never asked.
    ///
    /// Decided by: `bound`'s lines, read by `Lease::said`.
    #[test]
    fn a_lease_is_taken_only_from_a_client_that_was_handed_one() {
        assert_eq!(
            taken(client_ran(
                "echo 'server 192.168.31.1'; echo 'domain lan.behind.example.com'"
            )),
            Some(Lease {
                server: Some("192.168.31.1".parse().expect("an address")),
                domain: Some("lan.behind.example.com".to_owned()),
            })
        );
        assert_eq!(
            taken(client_ran("echo 'server 192.168.31.1'; exit 1")),
            None
        );
        assert_eq!(taken(Err("ip could not be run".to_owned())), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober's own address on a card is what `ip -4 -o address show` prints for it
    /// (ip-address(8): `inet <address>/<prefix>` on the card's one line).
    ///
    /// The cases: an address, none, a word that is no address, `inet` as the last word.
    ///
    /// Decided by: iproute2's one-line form.
    #[test]
    fn the_card_s_address_is_the_word_after_inet_without_its_prefix() {
        assert_eq!(
            address_shown(
                "2: wire    inet 192.0.2.150/24 brd 192.0.2.255 scope global dynamic wire\\       \
                 valid_lft 86399sec preferred_lft 86399sec\n"
            ),
            Some("192.0.2.150".parse().expect("an address"))
        );
        for none in [
            "",
            "2: wire    inet nowhere/24 scope global wire\n",
            "2: wire inet",
        ] {
            assert_eq!(address_shown(none), None, "{none:?}");
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// What a lease on a network another machine runs handed the prober is kept with its own
    /// address there, where its card shows one.
    ///
    /// The cases: a card with an address, one without.
    ///
    /// Decided by: the lease and the address shown.
    #[test]
    fn a_lease_is_kept_with_the_prober_s_own_address_where_its_card_shows_one() {
        let mut prober = standing_nowhere();
        let lease = Lease {
            server: Some("192.168.31.1".parse().expect("an address")),
            domain: None,
        };
        prober.kept(
            "uplink",
            lease.clone(),
            "2: wire    inet 192.168.31.150/24 scope global wire\n",
        );
        assert_eq!(prober.leased.get("uplink"), Some(&lease));
        assert_eq!(
            prober.own.get("uplink"),
            Some(&"192.168.31.150".parse().expect("an address"))
        );
        prober.kept("guests", Lease::default(), "");
        assert_eq!(prober.leased.get("guests"), Some(&Lease::default()));
        assert_eq!(prober.own.get("guests"), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The router a class's devices are asked of is the one the network's default route goes by
    /// (ip-route(8): `default via <address> dev <card>`).
    ///
    /// The cases: a route by a router, no default route, a route that could not be shown.
    ///
    /// Decided by: iproute2's form of a route.
    #[test]
    fn the_router_is_the_word_after_via_of_the_default_route() {
        assert_eq!(
            router_of(Ok(
                "default via 192.168.10.1 dev wire proto dhcp src 192.168.10.150 metric 1024\n"
                    .to_owned()
            )),
            Some("192.168.10.1".to_owned())
        );
        assert_eq!(router_of(Ok(String::new())), None);
        assert_eq!(
            router_of(Ok("default dev wire scope link\n".to_owned())),
            None
        );
        assert_eq!(router_of(Err("ip: no namespace".to_owned())), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The machine under test and another device of its class are answered as two -- a name is
    /// one lease's (Q-273).
    ///
    /// The cases: of the two names (two, the same, one or both missing).
    ///
    /// Decided by: the claim's definition.
    #[test]
    fn two_devices_are_apart_only_where_the_router_names_each_its_own() {
        let target = "192.168.10.150".parse().expect("an address");
        let other = "192.168.10.151".parse().expect("an address");
        let apart = |one: Option<&str>, another: Option<&str>| {
            told_apart(
                "192.168.10.1",
                (target, other),
                (one.map(str::to_owned), another.map(str::to_owned)),
            )
        };
        assert_eq!(apart(Some("desk"), Some("desk-2")), Answer::Ok);
        assert_eq!(
            apart(Some("desk"), Some("desk")),
            Answer::Failed(
                "192.168.10.1 answers both devices, 192.168.10.150 and 192.168.10.151, as desk"
                    .to_owned()
            )
        );
        assert_eq!(
            apart(Some("desk"), None),
            Answer::Failed(
                "192.168.10.1 answers 192.168.10.150 as desk and 192.168.10.151 as nothing: a \
                 name is one lease's, and the device that asked for it second is given none"
                    .to_owned()
            )
        );
        assert_eq!(
            apart(None, None),
            Answer::Failed(
                "192.168.10.1 answers 192.168.10.150 as nothing and 192.168.10.151 as nothing: \
                 a name is one lease's, and the device that asked for it second is given none"
                    .to_owned()
            )
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Two devices are asked apart only once both were found on the network.
    ///
    /// The cases: neither found, the machine alone.
    ///
    /// Decided by: the claim's "not asked", asking nothing of a network.
    #[test]
    fn devices_are_not_asked_apart_until_both_were_found() {
        use super::super::Wire;
        use super::super::layout::{networks, plan};
        use super::super::tests::{ROUTER, standing};

        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
        let mut prober = standing(sides);
        let unfound =
            Answer::Failed("not asked: the two devices were not both found on private".to_owned());
        assert_eq!(prober.apart("private"), unfound);
        prober.targets.insert(
            "private".to_owned(),
            "192.168.10.150".parse().expect("an address"),
        );
        assert_eq!(prober.apart("private"), unfound);
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A network hands a client an address within the range a test's `dhcp` names, or none, as
    /// the claim says it should (Q-331).
    ///
    /// The cases: (handed within, handed outside, handed nothing, each where it should and
    /// should not be) and a client that could not be asked.
    ///
    /// Decided by: the claim's definition.
    #[test]
    fn an_address_handed_is_judged_by_its_range_and_whether_it_should_be() {
        let inside = range_of("192.168.10.100-192.168.10.200").expect("a range");
        let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
        let judged = |heard: Result<Option<std::net::Ipv4Addr>, String>, should: bool| {
            judged_handing(
                ("private", "192.168.10.100-192.168.10.200"),
                &inside,
                heard,
                should,
            )
        };
        assert_eq!(judged(Ok(Some(at("192.168.10.150"))), true), Answer::Ok);
        assert_eq!(judged(Ok(Some(at("192.168.10.50"))), false), Answer::Ok);
        assert_eq!(judged(Ok(None), false), Answer::Ok);
        assert_eq!(
            judged(Ok(Some(at("192.168.10.150"))), false),
            Answer::Failed(
                "private hands a client 192.168.10.150, within 192.168.10.100-192.168.10.200"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(Ok(Some(at("192.168.10.50"))), true),
            Answer::Failed(
                "private hands a client 192.168.10.50, not within 192.168.10.100-192.168.10.200"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(Ok(None), true),
            Answer::Failed("nothing hands a client an address on private".to_owned())
        );
        assert_eq!(
            judged(
                Err("the DHCP client failed: busybox: not found".to_owned()),
                true
            ),
            Answer::Failed("not asked: the DHCP client failed: busybox: not found".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// An address is asked for only where the prober stands on the network and the range is
    /// one.
    ///
    /// The cases: a network not stood on, a range that is none.
    ///
    /// Decided by: the claim's "not asked", asking nothing of a network.
    #[test]
    fn an_address_is_not_asked_for_where_the_prober_does_not_stand_or_no_range_is_named() {
        use super::super::layout::networks;
        use super::super::tests::{ROUTER, standing};
        use super::super::{Side, Stand};

        let network = networks(ROUTER)
            .expect("read")
            .into_iter()
            .find(|network| network.name == "private")
            .expect("private");
        let side = |stand: Stand| Side {
            network: network.clone(),
            wire: None,
            namespace: "probe0".to_owned(),
            stand,
            named: None,
            another: None,
        };
        let prober = standing(vec![side(Stand::Not("no wire is on it"))]);
        assert_eq!(
            prober.handed("private", "any", true),
            Answer::Failed("not asked: private: no wire is on it".to_owned())
        );
        let prober = standing(vec![side(Stand::Client)]);
        assert_eq!(
            prober.handed("private", "192.168.10.0/24", true),
            Answer::Failed("not asked: \"192.168.10.0/24\" is no range".to_owned())
        );
    }
}

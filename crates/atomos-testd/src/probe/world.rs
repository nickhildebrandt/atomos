// SPDX-License-Identifier: Apache-2.0

//! The world beyond the machine's way out: what it is to the machine, read from
//! what the prober is handed -- its resolvers, its zone, its pages and its
//! clock -- the servers the prober runs for it there, and the internet between
//! the ways out.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_test_world::Kind;

use super::clock::SERVED_AT;
use super::{
    Address, HANDED, INTERNET, Internet, Network, Prober, RUN, Side, Stand, as_argument, itself,
    run,
};
use crate::answer::{output_within, start};
use crate::asked::Service;

/// A resolver the machine forwards to, as the world stands for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolver {
    /// Where it answers.
    pub(crate) address: Ipv4Addr,
    /// The name it proves over TLS (RFC 7858), where the machine asks it so:
    /// the world answers on port 853 there too, with its certificate.
    pub(crate) proven: Option<String>,
}

/// What the world beyond the way out is to the machine.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Beyond {
    /// The resolvers it forwards to.
    pub(crate) resolvers: Vec<Resolver>,
    /// The time servers it keeps its clock from, by name or address.
    pub(crate) clocks: Vec<String>,
    /// The pages the project's tests ask it for over HTTPS, which the world
    /// serves as they are to be answered (M1.7).
    pub(crate) pages: Vec<crate::page::Stood>,
    /// The networks of its own `WireGuard` makes, which the world joins
    /// through the tunnel: no wire is on them, and the prober stands on each
    /// as a device does (Q-159).
    pub(crate) tunnels: Vec<Network>,
    /// Each way out the machine is on at a fixed address, with the
    /// provider's router it leaves through (Q-275): where the prober stands
    /// on it as the world.
    pub(crate) gateways: Vec<(String, Ipv4Addr)>,
}

/// What the world beyond the way out is to the machine: the resolvers
/// it forwards to, a line each, `resolver`, the address and the name it
/// proves over TLS or `-`, and the time
/// servers it keeps its clock from, `clock` and the name or the address, and
/// the pages the project's tests ask it for, `page` and where it is and how
/// it is answered (M1.7). A `provider` line names the account a provider lets in, which the provider
/// in front of the network checks, and a `vault` line what its hypervisor or
/// its console hands it: neither is the prober's to stand for.
///
/// # Errors
///
/// The first line that is none of them.
pub(crate) fn world(text: &str) -> Result<Beyond, String> {
    let mut out = Beyond::default();
    let lines = atomos_test_world::read(text).map_err(|error| said(&error))?;
    for (index, line) in lines.into_iter().enumerate() {
        match (line.kind, &line.fields[..]) {
            (Kind::Resolver, [address, proven]) => out.resolvers.push(Resolver {
                address: address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
                proven: (proven != "-").then(|| proven.clone()),
            }),
            (Kind::Clock, [server]) if !server.is_empty() => {
                out.clocks.push(server.clone());
            }
            (Kind::Page, page) => {
                out.pages
                    .push(crate::page::Stood::read(page).ok_or_else(|| {
                        format!(
                            "world, line {}: a page is its host, port, path, status and what it \
                         holds",
                            index + 1
                        )
                    })?);
            }
            // Its port and the address set aside for the test's own device
            // are the test's, which hands the prober the device's line.
            (Kind::Tunnel, [name, written, _, _]) => {
                let Some(Some((address, prefix))) =
                    written.split_once('/').map(|(address, prefix)| {
                        Some((
                            address.parse::<Ipv4Addr>().ok()?,
                            prefix.parse::<u8>().ok()?,
                        ))
                    })
                else {
                    return Err(format!(
                        "world, line {}: {written:?} is no address with a prefix",
                        index + 1
                    ));
                };
                out.tunnels.push(Network {
                    name: name.clone(),
                    provider: true,
                    address: Address::Static { address, prefix },
                    vlan: None,
                    internet: Internet::None,
                    range: None,
                    subnet: None,
                });
            }
            (Kind::Gateway, [network, address]) => out.gateways.push((
                network.clone(),
                address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
            )),
            (Kind::Vault, [way]) if matches!(way.as_str(), "hypervisor" | "passphrase") => {}
            // Not the prober's to stand for, each by its kind alone -- how
            // many fields it has is the world's format's to say, and was
            // read so: a provider in front of the network, which checks the
            // account it names; the backup hub that pulls it (Q-454), which
            // the test hands with its keys; a name an operator's test asks
            // for, which the world's zone has; a file system it mounts
            // (M3.24) and a pool on disks of its own (Q-370), which the test
            // stands disks of the machine's own in for, or on a partition of
            // its own disk, which the test lays there (decision 0141); the
            // domain's
            // provider, which the test hands as `provider`; a WLAN's access
            // point, in the machine's own air, which its daemon stands for;
            // a DNS threat feed, whose page the test hands as a `page`
            // line; the receiver the machine ships its journal to,
            // which a test of its own stands up (roadmap M7.5); and a file
            // an operator's test places, which the machine's own daemon
            // places (roadmap M3.151).
            (
                Kind::Provider
                | Kind::Hub
                | Kind::Name
                | Kind::Mount
                | Kind::Pool
                | Kind::Partition
                | Kind::Dyndns
                | Kind::Radio
                | Kind::Feed
                | Kind::Telemetry
                | Kind::Fixture,
                _,
            ) => {}
            // A clock with no server, or a vault that opens in no way a
            // test hands it.
            (kind, fields) => {
                return Err(format!(
                    "world, line {}: {:?} is no `{}` line a test hands the prober",
                    index + 1,
                    fields.join("\t"),
                    kind.word()
                ));
            }
        }
    }
    Ok(out)
}

/// Where the world's zone is that the prober was handed beside the rest:
/// signed by the machine that runs the test, and served as it is.
pub(super) fn zone() -> String {
    Path::new(HANDED)
        .join("zone")
        .join("raw")
        .display()
        .to_string()
}

/// The world's zone, as the prober was handed it.
pub(super) fn the_world_s_zone() -> Result<crate::dns::Zone, String> {
    the_zone_in(Path::new(&zone()))
}

/// The world's zone, as the file at `path` holds it.
fn the_zone_in(path: &Path) -> Result<crate::dns::Zone, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("the world's zone: {}", said(&error)))
        .and_then(|text| crate::dns::Zone::read(&text))
}

/// The addresses the world has its time servers `clocks` at, in their
/// order: each where it is written as one, or where `zone` gives its name.
fn clocks_at(zone: &crate::dns::Zone, clocks: &[String]) -> Result<Vec<Ipv4Addr>, String> {
    clocks
        .iter()
        .map(|clock| {
            where_the_world_has(zone, clock)
                .ok_or_else(|| format!("the world has no address for the time server {clock}"))
        })
        .collect()
}

/// Where the internet between the ways out joins the side at `index` of
/// those it joins: its own address on the internet's bridge, out of the
/// shared address space RFC 6598 keeps for a provider's own -- out of the
/// way of any network a configuration names.
fn along(index: usize) -> String {
    format!("100.64.0.{}", index + 1)
}

/// The routes along the internet between `worlds`, each the namespace it
/// is laid in, where it goes and the address it goes via: every side
/// routing the others' networks along the internet to the side each is,
/// and everything else to the first side the world's servers answer on --
/// one the prober hands the machine its address on, or stands beyond its
/// provider on -- as one internet has one of each.
fn routes_along(worlds: &[&Side]) -> Vec<(String, String, String)> {
    let served = worlds
        .iter()
        .position(|side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }));
    let mut routes = Vec::new();
    for (index, side) in worlds.iter().enumerate() {
        let others = worlds
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .filter_map(|(other, theirs)| Some((theirs.subnet()?, along(other))));
        for (subnet, via) in others {
            routes.push((side.namespace.clone(), subnet, via));
        }
        if let Some(served) = served.filter(|served| *served != index) {
            routes.push((side.namespace.clone(), "default".to_owned(), along(served)));
        }
    }
    routes
}

/// Where the world has `host`: at the address it is written as, or at the
/// one `zone` gives the name.
pub(super) fn where_the_world_has(zone: &crate::dns::Zone, host: &str) -> Option<Ipv4Addr> {
    host.parse().ok().or_else(|| zone.address_of(host))
}

/// How long each wait for the prober's own chrony may run: more than it
/// takes to read the hypervisor's clock for three samples of four seconds
/// and select it, on a host busy with other machines.
const FOLLOWING: Duration = Duration::from_mins(1);

/// How many times `chronyc waitsync` asks, one each half second: 55 s, the
/// last answer in before [`FOLLOWING`] is up.
const TRIES: &str = "110";

/// The prober's own clock on the host's, before the world's time servers
/// serve it (`clocked`): they serve the clock of the kernel they run on.
/// That clock starts from the emulated real-time clock, which counts whole
/// seconds, so up to a second behind the host's; chrony, once it selects
/// the hypervisor's clock, slews the rest at its fastest -- a twelfth of a
/// second each second, for up to twelve seconds. A machine that asks the
/// world meanwhile hears its servers run away from its own hypervisor's
/// clock and from each other, and follows none of them. So chrony -- asked
/// by `chronyc`, the program -- is waited for to follow the hypervisor's
/// clock, told to step at once what is left to correct, and waited for
/// again until less than a millisecond is.
pub(super) fn on_the_host_s_time(chronyc: &str) -> Result<(), String> {
    let asked = |argv: &[&str]| {
        let ran = output_within(argv, FOLLOWING)?;
        if ran.worked {
            Ok(())
        } else {
            Err(format!(
                "the prober's own clock, which the world's time servers serve, is not the \
                 hypervisor's within {} s: {}: {}",
                FOLLOWING.as_secs(),
                argv.join(" "),
                ran.said.trim()
            ))
        }
    };
    asked(&[chronyc, "waitsync", TRIES, "0", "0", "0.5"])?;
    asked(&[chronyc, "makestep"])?;
    asked(&[chronyc, "waitsync", TRIES, "0.001", "0", "0.5"])
}

/// The world's clock kept from now on ([`super::clock`]): the machine's
/// where the harness answers it at `port`, on the virtual clock -- the
/// prober's own chrony stopped by `run`, which would set the prober's clock
/// back to the host's, the prober's clock set by `setting`, and the world's
/// answered at `socket`; and otherwise the prober's own, as without a
/// harness's port it always was: the host's before the world's time servers
/// serve it -- asked of `chronyc` ([`on_the_host_s_time`]) -- where the
/// world has any (`clocks`).
pub(super) fn timekept(
    clocks: &[String],
    (port, socket, setting): super::clock::Keeping,
    (run, chronyc): (super::dhcp::Runner<'_>, &str),
) -> Result<(), String> {
    if let Some(port) = super::clock::opened(Path::new(port))? {
        run(&["systemctl", "stop", "chrony.service"])?;
        return super::clock::kept(port, Path::new(socket), setting);
    }
    if clocks.is_empty() {
        return Ok(());
    }
    on_the_host_s_time(chronyc)
}

/// `address` on the loopback of `namespace`: where a server the world
/// stands for answers, the prober being the way to it.
pub(super) fn on_the_loopback(namespace: &str, address: Ipv4Addr) -> Result<(), String> {
    let address = format!("{address}/32");
    run(&[
        "ip", "-n", namespace, "addr", "replace", &address, "dev", "lo",
    ])
    .map(drop)
}

/// The configuration of a world's time server whose files are in `own`,
/// serving with `certificate` and `key`: where it is `relayed`, at
/// [`SERVED_AT`] alone, behind `serve-time`; otherwise at every address of
/// its namespace.
fn served(own: &Path, (certificate, key): (&Path, &Path), relayed: bool) -> String {
    let bound = if relayed {
        format!("bindaddress {SERVED_AT}\n")
    } else {
        String::new()
    };
    format!(
        "local stratum 1\nallow\n{bound}ntsservercert {}\nntsserverkey {}\n\
         ntsdumpdir {own}\npidfile {own}/chronyd.pid\nbindcmdaddress {own}/chronyd.sock\n\
         cmdport 0\n",
        certificate.display(),
        key.display(),
        own = own.display()
    )
}

/// How `serve-time` is started in `namespace` for the world's time servers
/// at `addresses` there (decision 0132): this program run again, what it
/// says -- why a request went unanswered -- on the prober's console.
pub(super) fn relayed(namespace: &str, addresses: &[Ipv4Addr]) -> Result<Vec<String>, String> {
    let mut argv = [
        "sh",
        "-c",
        "exec \"$@\" 2>/dev/console",
        "serve-time",
        "ip",
        "netns",
        "exec",
        namespace,
    ]
    .map(str::to_owned)
    .to_vec();
    argv.extend([as_argument(&itself()?)?, "serve-time".to_owned()]);
    argv.extend(addresses.iter().map(ToString::to_string));
    Ok(argv)
}

/// `certified`, a certificate and after it its key, PEM, written apart
/// into `directory`, which only root reads: the certificate's path and the
/// key's -- for `what`, which says it was handed none.
pub(super) fn certified_apart(
    directory: &Path,
    certified: &str,
    what: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let key_at = certified
        .find("-----BEGIN PRIVATE KEY-----")
        .ok_or_else(|| format!("{what} was handed no certificate and key"))?;
    crate::restricted::directory(directory)?;
    let written = |name: &str, contents: &str| {
        let path = directory.join(name);
        crate::restricted::file(&path, contents.as_bytes()).map(|()| path)
    };
    Ok((
        written("certificate.pem", &certified[..key_at])?,
        written("key.pem", &certified[key_at..])?,
    ))
}

/// The certificate the world's resolvers answer over TLS with, and its key,
/// written apart into `directory` from `certified` -- where any of
/// `resolvers` proves a name; none where every one is asked in the clear.
fn resolvers_certified(
    resolvers: &[Resolver],
    certified: &str,
    directory: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    resolvers
        .iter()
        .any(|resolver| resolver.proven.is_some())
        .then(|| certified_apart(directory, certified, "the world's resolvers"))
        .transpose()
}

/// What runs the world's resolver at `address` in `namespace`: the daemon
/// at `myself`, `serve-dns`, answering from the world's zone -- over TLS
/// too, with the certificate and the key `tls` names, where given.
fn resolver(
    namespace: &str,
    myself: &str,
    address: Ipv4Addr,
    tls: Option<&(PathBuf, PathBuf)>,
) -> Vec<String> {
    let mut argv: Vec<String> = [
        "ip",
        "netns",
        "exec",
        namespace,
        myself,
        "serve-dns",
        &address.to_string(),
        &zone(),
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some((certificate, key)) = tls {
        argv.push(certificate.display().to_string());
        argv.push(key.display().to_string());
    }
    argv
}

/// Where the world's `resolvers` answer, each address once, and whether
/// over TLS too: where any of its lines has it prove a name -- the
/// machine's own and a neighbour's may name one resolver both ways.
fn answering_at(resolvers: &[Resolver]) -> Vec<(Ipv4Addr, bool)> {
    let mut out: Vec<(Ipv4Addr, bool)> = Vec::new();
    for resolver in resolvers {
        let tls = resolver.proven.is_some();
        match out
            .iter_mut()
            .find(|(address, _)| *address == resolver.address)
        {
            Some((_, over_tls)) => *over_tls |= tls,
            None => out.push((resolver.address, tls)),
        }
    }
    out
}

/// Where the world's `pages` are listened for: an address and a port each,
/// one listener for every page at the same place.
fn listened_at(
    pages: &[crate::page::Stood],
    zone: &crate::dns::Zone,
) -> Result<Vec<(Ipv4Addr, u16)>, String> {
    let mut places = Vec::new();
    for page in pages {
        let address = where_the_world_has(zone, &page.host)
            .ok_or_else(|| format!("the world has no address for the page's {}", page.host))?;
        if !places.contains(&(address, page.port)) {
            places.push((address, page.port));
        }
    }
    Ok(places)
}

/// What socat is told to serve the world's pages at `place` with: holding
/// the TLS with `certificate` and its `key`, and handing every request to
/// the daemon at `myself`, which answers it from the pages `served` holds.
fn page_server(
    (address, port): (Ipv4Addr, u16),
    (certificate, key): (&Path, &Path),
    (myself, served): (&str, &Path),
) -> (String, String) {
    (
        format!(
            "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},verify=0",
            certificate.display(),
            key.display()
        ),
        format!("EXEC:{myself} serve-page {}", served.display()),
    )
}

impl Prober {
    /// The world beyond the machine's way out, where the prober is its
    /// network: the resolvers the machine forwards to, answering on their
    /// own addresses, which the machine reaches through the prober -- each
    /// address once, over UDP and TCP, and over TLS too where any line of
    /// the world has it prove a name, with the certificate the run's world
    /// was handed, `certified`, which is for every such name.
    pub(super) fn worldly(
        &mut self,
        resolvers: &[Resolver],
        certified: &str,
    ) -> Result<(), String> {
        let Some(namespace) = self.the_world_s_side().map(|side| side.namespace.clone()) else {
            return Ok(());
        };
        let tls = resolvers_certified(resolvers, certified, &Path::new(RUN).join("resolvers"))?;
        for (address, over_tls) in answering_at(resolvers) {
            on_the_loopback(&namespace, address)?;
            let argv = resolver(
                &namespace,
                &as_argument(&itself()?)?,
                address,
                tls.as_ref().filter(|_| over_tls),
            );
            self.serving(
                Service::Dns,
                &argv.iter().map(String::as_str).collect::<Vec<_>>(),
            )?;
        }
        Ok(())
    }

    /// The world's clock, wherever the prober is the machine's way out -- on
    /// each network it hands the machine an address on, and beyond each
    /// provider it dials: the time servers the machine keeps time from,
    /// answering at their addresses -- the world's names' or their own --
    /// over NTS, with the certificate the run's world was handed. chronyd is
    /// the server, a namespace's own, which serves this machine's clock and
    /// sets none -- on the virtual clock listening at
    /// [`super::clock::SERVED_AT`] alone, behind this daemon run again as
    /// `serve-time`, which has the world's clock set before it hands a time
    /// request on (decision 0132).
    pub(super) fn clocked(&mut self, clocks: &[String], certified: &str) -> Result<(), String> {
        if clocks.is_empty() {
            return Ok(());
        }
        let addresses = clocks_at(&the_world_s_zone()?, clocks)?;
        let directory = Path::new(RUN).join("clock");
        let (certificate, key) = certified_apart(&directory, certified, "the world's clock")?;
        let relaying = super::clock::on_the_machine_s(Path::new(super::clock::PORT));
        for namespace in self.worlds() {
            for address in &addresses {
                on_the_loopback(&namespace, *address)?;
            }
            let own = directory.join(&namespace);
            crate::restricted::directory(&own)?;
            let configuration = own.join("chrony.conf");
            std::fs::write(&configuration, served(&own, (&certificate, &key), relaying))
                .map_err(|error| said(&error))?;
            self.running.push(start(&[
                "ip",
                "netns",
                "exec",
                &namespace,
                "/usr/sbin/chronyd",
                "-d",
                "-x",
                "-u",
                "root",
                "-f",
                &configuration.to_string_lossy(),
                "-l",
                &own.join("chronyd.log").to_string_lossy(),
            ])?);
            if relaying {
                let relayed = relayed(&namespace, &addresses)?;
                self.running.push(start(
                    &relayed.iter().map(String::as_str).collect::<Vec<_>>(),
                )?);
            }
        }
        Ok(())
    }

    /// The pages the project's tests ask the machine for (M1.7), on every
    /// side the prober is the world on, at the address the world's zone
    /// gives each host or the one it is written as: socat holding the TLS
    /// with the certificate the world's clock is served with, for every
    /// address and port one listener, and this daemon answering behind it
    /// each page its request names, as the test asks it to be answered.
    pub(super) fn paged(
        &mut self,
        pages: &[crate::page::Stood],
        certified: &str,
    ) -> Result<(), String> {
        if pages.is_empty() {
            return Ok(());
        }
        let places = listened_at(pages, &the_world_s_zone()?)?;
        let directory = Path::new(RUN).join("pages");
        let (certificate, key) = certified_apart(&directory, certified, "the world's pages")?;
        let served = directory.join("pages");
        std::fs::write(
            &served,
            pages
                .iter()
                .map(crate::page::Stood::line)
                .collect::<String>(),
        )
        .map_err(|error| format!("{}: {}", served.display(), said(&error)))?;
        let myself = as_argument(&itself()?)?;
        for namespace in self.worlds() {
            for &(address, port) in &places {
                on_the_loopback(&namespace, address)?;
                let (listening, answering) =
                    page_server((address, port), (&certificate, &key), (&myself, &served));
                self.running.push(start(&[
                    "ip", "netns", "exec", &namespace, "socat", &listening, &answering,
                ])?);
            }
        }
        Ok(())
    }

    /// The namespaces of the sides the prober is the world on: where it
    /// hands the machine its address on a way out, or stands beyond
    /// its provider or the router it goes out by.
    fn worlds(&self) -> Vec<String> {
        self.sides
            .iter()
            .filter(|side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }))
            .map(|side| side.namespace.clone())
            .collect()
    }

    /// Where the prober is the machine's way to the internet: the namespace
    /// of the side of a network the internet is behind, where it hands the
    /// machine its address or stands beyond its provider, and the machine's
    /// address there.
    pub(super) fn way_out(&self) -> Option<(String, Ipv4Addr)> {
        self.sides.iter().find_map(|side| {
            side.network
                .way_out()
                .then(|| side.target())
                .flatten()
                .filter(|_| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }))
                .map(|target| (side.namespace.clone(), target))
        })
    }

    /// The internet between the ways out it stands on as the world
    /// -- each a provider's, as two sites of a project are on two (round 15,
    /// a link between sites): a namespace of its own with a bridge in it, a
    /// cable into it from each, every one forwarding, each routing the
    /// others' networks along it -- and everything else to the one the
    /// world's servers answer on, as one internet has one of each.
    pub(super) fn internet(&self) -> Result<(), String> {
        let worlds = self.ways_out();
        if worlds.len() < 2 {
            return Ok(());
        }
        run(&["ip", "netns", "add", INTERNET])?;
        run(&[
            "ip", "-n", INTERNET, "link", "add", "between", "type", "bridge",
        ])?;
        run(&["ip", "-n", INTERNET, "link", "set", "between", "up"])?;
        for (index, side) in worlds.iter().enumerate() {
            let (inside, outside) = (format!("inet{index}"), format!("from{index}"));
            run(&[
                "ip",
                "link",
                "add",
                &inside,
                "netns",
                &side.namespace,
                "type",
                "veth",
                "peer",
                "name",
                &outside,
                "netns",
                INTERNET,
            ])?;
            run(&[
                "ip", "-n", INTERNET, "link", "set", &outside, "master", "between", "up",
            ])?;
            run(&[
                "ip",
                "-n",
                &side.namespace,
                "addr",
                "add",
                &format!("{}/24", along(index)),
                "dev",
                &inside,
            ])?;
            run(&["ip", "-n", &side.namespace, "link", "set", &inside, "up"])?;
            run(&[
                "ip",
                "netns",
                "exec",
                &side.namespace,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ])?;
        }
        for (namespace, to, via) in routes_along(&worlds) {
            run(&["ip", "-n", &namespace, "route", "replace", &to, "via", &via])?;
        }
        Ok(())
    }

    /// The sides of the ways out the internet between them joins: those of
    /// a network the internet is behind, where the prober hands the machine
    /// its address, stands beside it or stands beyond its provider.
    fn ways_out(&self) -> Vec<&Side> {
        self.sides
            .iter()
            .filter(|side| {
                side.network.way_out()
                    && matches!(
                        side.stand,
                        Stand::Server { .. } | Stand::Beside { .. } | Stand::Beyond { .. }
                    )
            })
            .collect()
    }

    /// The side the world's servers answer on: the first of a network the
    /// internet is behind where the prober hands the machine its address or
    /// stands beyond its provider.
    fn the_world_s_side(&self) -> Option<&Side> {
        self.sides.iter().find(|side| {
            side.network.way_out()
                && matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. })
        })
    }

    /// An address of the world's, where the prober is the machine's way to
    /// the internet: its own there.
    pub(super) fn world(&self) -> Option<Ipv4Addr> {
        self.the_world_s_side()
            .and_then(|side| self.own.get(&side.network.name).copied())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use atomos_test_world::Kind;

    use crate::probe::{Address, Internet, Network, Side, Stand};

    #[test]
    fn a_world_not_handed_to_this_machine_is_no_zone_and_says_so() {
        // The prober is handed the world over QEMU's firmware configuration;
        // a machine no test started has none.
        assert!(
            !Path::new(super::HANDED).exists(),
            "this is a machine under test"
        );
        let Err(why) = super::the_world_s_zone() else {
            panic!("a zone read from nowhere");
        };
        assert!(
            why.starts_with("the world's zone: ") && why.ends_with("(os error 2)"),
            "{why}"
        );
    }

    #[test]
    fn the_world_s_pages_are_listened_for_where_it_has_each_once_a_place() {
        // As `atomos test` signs the world: the page's host among the
        // servers it stands for, at the next of RFC 2544's addresses.
        let world = atomos_engine::world::signed(
            std::time::SystemTime::now(),
            &["status.example.net".to_owned()],
        )
        .expect("signed");
        let zone = crate::dns::Zone::read(&world.zone).expect("read");
        let at = super::where_the_world_has(&zone, "status.example.net").expect("placed");
        assert_eq!(
            super::where_the_world_has(&zone, "203.0.113.7"),
            Some(Ipv4Addr::new(203, 0, 113, 7)),
            "an address is where it is written"
        );
        assert_eq!(super::where_the_world_has(&zone, "wiki.example.org"), None);
        let page = |host: &str, port: u16, path: &str| crate::page::Stood {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            status: 200,
            contains: String::new(),
        };
        assert_eq!(
            super::listened_at(
                &[
                    page("status.example.net", 443, "/"),
                    page("STATUS.example.net", 443, "/health"),
                    page("status.example.net", 8443, "/"),
                    page("203.0.113.7", 443, "/"),
                ],
                &zone
            ),
            Ok(vec![
                (at, 443),
                (at, 8443),
                (Ipv4Addr::new(203, 0, 113, 7), 443)
            ])
        );
        assert_eq!(
            super::listened_at(&[page("wiki.example.org", 443, "/")], &zone),
            Err("the world has no address for the page's wiki.example.org".to_owned())
        );
        assert_eq!(
            super::page_server(
                (at, 8443),
                (
                    Path::new("/run/p/certificate.pem"),
                    Path::new("/run/p/key.pem")
                ),
                ("/usr/bin/atomos-testd", Path::new("/run/p/pages"))
            ),
            (
                format!(
                    "OPENSSL-LISTEN:8443,bind={at},reuseaddr,fork,cert=/run/p/certificate.pem,\
                     key=/run/p/key.pem,verify=0"
                ),
                "EXEC:/usr/bin/atomos-testd serve-page /run/p/pages".to_owned()
            )
        );
    }

    #[test]
    fn each_resolver_answers_once_and_over_tls_where_any_line_has_it_prove_a_name() {
        // The machine's own Quad9 over TLS, a neighbour's line for the same
        // address in the clear, and a resolver asked in the clear alone.
        let resolver = |address: [u8; 4], proven: Option<&str>| super::Resolver {
            address: Ipv4Addr::from(address),
            proven: proven.map(str::to_owned),
        };
        assert_eq!(
            super::answering_at(&[
                resolver([9, 9, 9, 9], None),
                resolver([192, 0, 2, 53], None),
                resolver([9, 9, 9, 9], Some("dns.quad9.net")),
                resolver([149, 112, 112, 112], Some("dns.quad9.net")),
            ]),
            [
                (Ipv4Addr::new(9, 9, 9, 9), true),
                (Ipv4Addr::new(192, 0, 2, 53), false),
                (Ipv4Addr::new(149, 112, 112, 112), true),
            ]
        );
        assert_eq!(super::answering_at(&[]), []);
    }

    #[test]
    fn a_resolver_is_served_over_tls_with_the_world_s_certificate_where_one_proves_a_name() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-resolvers-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path().join("resolvers");
        let certified = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                         -----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n";
        let resolver = |proven: Option<&str>| super::Resolver {
            address: Ipv4Addr::new(9, 9, 9, 9),
            proven: proven.map(str::to_owned),
        };
        // Every resolver in the clear: no certificate written, none named.
        assert_eq!(
            super::resolvers_certified(&[resolver(None)], certified, &directory),
            Ok(None)
        );
        assert!(!directory.exists(), "nothing written");
        // One proving a name: the certificate and key apart, for root alone.
        let tls = super::resolvers_certified(
            &[resolver(None), resolver(Some("dns.quad9.net"))],
            certified,
            &directory,
        )
        .expect("written")
        .expect("over TLS");
        assert_eq!(
            tls,
            (directory.join("certificate.pem"), directory.join("key.pem"))
        );
        assert_eq!(
            super::resolvers_certified(&[resolver(Some("dns.quad9.net"))], "", &directory),
            Err("the world's resolvers was handed no certificate and key".to_owned())
        );
        // And the daemon run in the namespace: over TLS with both files, or
        // in the clear without.
        let zone = super::zone();
        let served = |tls| {
            super::resolver(
                "world0",
                "/usr/lib/atomos/atomos-testd",
                Ipv4Addr::new(9, 9, 9, 9),
                tls,
            )
        };
        let plain = [
            "ip",
            "netns",
            "exec",
            "world0",
            "/usr/lib/atomos/atomos-testd",
            "serve-dns",
            "9.9.9.9",
            &zone,
        ];
        assert_eq!(served(None), plain);
        let certificate = tls.0.display().to_string();
        let key = tls.1.display().to_string();
        assert_eq!(
            served(Some(&tls)),
            [&plain[..], &[certificate.as_str(), key.as_str()]].concat()
        );
    }

    #[test]
    fn a_certificate_and_its_key_are_written_apart_for_root_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-certified-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path().join("pages");
        let certified = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                         -----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n";
        let (certificate, key) =
            super::certified_apart(&directory, certified, "the world's pages").expect("written");
        assert_eq!(
            std::fs::read_to_string(&certificate).expect("the certificate"),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(&key).expect("the key"),
            "-----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n"
        );
        let mode =
            |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
        assert_eq!(
            [mode(&directory), mode(&certificate), mode(&key)],
            [0o700, 0o600, 0o600]
        );
        assert_eq!(
            super::certified_apart(&directory, "-----BEGIN CERTIFICATE-----\n", "the clock"),
            Err("the clock was handed no certificate and key".to_owned())
        );
    }

    #[test]
    fn the_world_is_the_resolvers_and_what_the_vault_is_handed() {
        // The lines of docs/boot/testd.md, as they are written there.
        assert_eq!(
            super::world(
                "resolver\t9.9.9.9\tdns.quad9.net\nresolver\t149.112.112.112\t-\nprovider\tuplink\t\
                 office@isp.example\tisp\nclock\tptbtime1.ptb.de\nclock\t10.0.0.123\n\
                 page\tstatus.example.net\t443\t/health\t200\tall well\n\
                 mount\tlabel\tatomos-work\t-\t/srv/work\npool\tdata\t2\t536870912\n\
                 tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\n\
                 dyndns\trfc2136\tns1.example.net\toffice.example.com\t\
                 office-update.example.net\ttsig\t-\nradio\tshop\tShop Floor\tshop_wifi\n\
                 gateway\tuplink\t198.51.100.1\nfeed\turlhaus\tabuse-ch\n\
                 hub\tlab\tkeeper\t10.9.0.2\t10.9.0.20\tfiles\nvault\thypervisor\n"
            )
            .expect("read"),
            super::Beyond {
                resolvers: vec![
                    super::Resolver {
                        address: Ipv4Addr::new(9, 9, 9, 9),
                        proven: Some("dns.quad9.net".to_owned()),
                    },
                    super::Resolver {
                        address: Ipv4Addr::new(149, 112, 112, 112),
                        proven: None,
                    },
                ],
                clocks: vec!["ptbtime1.ptb.de".to_owned(), "10.0.0.123".to_owned()],
                pages: vec![crate::page::Stood {
                    host: "status.example.net".to_owned(),
                    port: 443,
                    path: "/health".to_owned(),
                    status: 200,
                    contains: "all well".to_owned(),
                }],
                tunnels: vec![crate::probe::Network {
                    name: "vpn".to_owned(),
                    provider: true,
                    address: Address::Static {
                        address: Ipv4Addr::new(10, 99, 0, 1),
                        prefix: 24,
                    },
                    vlan: None,
                    internet: Internet::None,
                    range: None,
                    subnet: None,
                }],
                gateways: vec![("uplink".to_owned(), Ipv4Addr::new(198, 51, 100, 1))],
            },
            "neither the vault, the domain's provider -- which comes with its secret, from \
             the test -- a disk stood in for a mount, which is the machine's own, a WLAN's \
             access point, which the machine's daemon stands for, a DNS threat feed, whose \
             page the test hands with its key, nor a backup hub, which the test hands with its \
             keys, is the prober's to stand for"
        );
        assert_eq!(super::world("").expect("nothing"), super::Beyond::default());
        assert!(super::world("resolver\tnine\t-").is_err());
        assert!(
            super::world("resolver\t9.9.9.9").is_err(),
            "a resolver is its address and the name it proves"
        );
        assert!(super::world("clock").is_err());
        assert!(super::world("clock\t").is_err());
        assert!(super::world("gateway\tuplink\trouter").is_err());
        assert!(super::world("page\tstatus.example.net\t443\t/\tOK\t").is_err());
        assert!(super::world("time\t10.0.0.1").is_err());
        assert!(
            super::world("hub\tlab\tkeeper\t10.9.0.2").is_err(),
            "a hub is five fields"
        );
        assert!(
            super::world("vault\ttpm").is_err(),
            "a TPM is nothing a test hands"
        );
    }

    #[test]
    fn every_world_the_build_writes_the_prober_reads() {
        // Stage 3 at 4ddb22d9: the build wrote a pool with the least bytes
        // its members hold, and the prober, which took a pool's name and
        // disks alone, refused the world and stood on no wire. The world as
        // the build writes it for a machine with pools, read here.
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
             path: /srv\n",
        )
        .expect("parses");
        let written = atomos_config::expectations::wire::world(&config);
        assert_eq!(written, "pool\tdata\t2\t536870912\n");
        assert_eq!(super::world(&written), Ok(super::Beyond::default()));
        // And a line of every kind the world's format has, as the format
        // writes it: the match names each kind, so that a kind added to the
        // format is one this test is told of, and the prober with it.
        for kind in Kind::ALL {
            let fields: &[&str] = match kind {
                Kind::Resolver => &["192.0.2.53", "dns.example.net"],
                Kind::Clock => &["ptbtime1.ptb.de"],
                Kind::Page => &["status.example.net", "443", "/health", "200", "all well"],
                Kind::Tunnel => &["vpn", "10.99.0.1/24", "51820", "-"],
                Kind::Gateway => &["uplink", "198.51.100.1"],
                Kind::Vault => &["passphrase"],
                Kind::Provider => &["uplink", "office@isp.example", "isp"],
                Kind::Name => &["wiki.example.org", "-"],
                Kind::Mount => &["label", "atomos-work", "-", "/srv/work"],
                Kind::Pool => &["data", "2", "536870912"],
                Kind::Partition => &["data", "8589934592"],
                Kind::Dyndns => &[
                    "rfc2136",
                    "ns1.example.net",
                    "office.example.com",
                    "office-update.example.net",
                    "tsig",
                    "-",
                ],
                Kind::Radio => &["shop", "Shop Floor", "shop_wifi"],
                Kind::Feed => &["urlhaus", "abuse-ch"],
                Kind::Hub => &["lab", "keeper", "10.9.0.2", "10.9.0.20", "gw"],
                Kind::Telemetry => &["https://telemetry.example.com:4318"],
                Kind::Fixture => &["tests:imported", "/srv/import/readings.csv", "-", "root"],
            };
            let line = atomos_test_world::written(kind, fields);
            assert!(super::world(&line).is_ok(), "{line}");
        }
    }

    #[test]
    fn the_world_s_clock_is_served_once_the_prober_s_own_is_the_host_s_and_never_before() {
        // A chrony that answers each question: synchronised, stepped, and
        // within a millisecond.
        super::on_the_host_s_time("true").expect("the prober's clock is the host's");
        // One that never follows the hypervisor's clock: said, and nothing
        // served.
        let why = super::on_the_host_s_time("false").expect_err("a clock that follows nothing");
        assert!(
            why.starts_with(
                "the prober's own clock, which the world's time servers serve, is not the \
                 hypervisor's within 60 s: false waitsync 110 0 0 0.5"
            ),
            "{why}"
        );
        assert!(super::on_the_host_s_time("/nonexistent/chronyc").is_err());
    }

    #[test]
    fn the_world_s_clock_is_kept_the_machine_s_where_the_harness_answers_it() {
        use std::cell::RefCell;

        use super::timekept;

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        // Leaked: the daemon's socket and port outlive the test's own names.
        let leaked = |name: &str| -> &'static str { Box::leak(at(name).into_boxed_str()) };
        let ran = RefCell::new(Vec::new());
        let run = |argv: &[&str]| {
            ran.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        let never = |_| Err("the test sets no clock".to_owned());
        // No port, no world's time servers: the prober's own, nothing run.
        assert_eq!(
            timekept(
                &[],
                (leaked("absent"), leaked("own.sock"), never),
                (&run, "chronyc")
            ),
            Ok(())
        );
        assert!(ran.borrow().is_empty());
        // No port, and time servers: the prober's own clock asked to be the
        // host's, here of a chronyc that is not there.
        assert!(
            timekept(
                &["ntp.example".to_owned()],
                (leaked("absent"), leaked("host.sock"), never),
                (&run, "/nonexistent/chronyc")
            )
            .is_err_and(|why| why.starts_with("/nonexistent/chronyc could not be run"))
        );
        // A port: the prober's chrony stopped, and the machine's clock kept
        // -- here a port the harness closed at once.
        std::fs::write(at("port"), "").expect("a port");
        assert_eq!(
            timekept(
                &["ntp.example".to_owned()],
                (leaked("port"), leaked("machine.sock"), never),
                (&run, "/nonexistent/chronyc")
            ),
            Ok(())
        );
        assert_eq!(*ran.borrow(), ["systemctl stop chrony.service"]);
        // A chrony that would not stop, and a port that cannot be opened.
        let refused = |_: &[&str]| Err("refused".to_owned());
        assert_eq!(
            timekept(
                &[],
                (leaked("port"), leaked("refused.sock"), never),
                (&refused, "chronyc")
            ),
            Err("refused".to_owned())
        );
        assert!(
            timekept(
                &[],
                (leaked(""), leaked("directory.sock"), never),
                (&run, "chronyc")
            )
            .is_err()
        );
    }

    #[test]
    fn the_world_s_time_servers_are_reached_through_this_program_run_again() {
        let relayed = super::relayed(
            "world-1",
            &[
                Ipv4Addr::new(192, 0, 2, 123),
                Ipv4Addr::new(198, 51, 100, 7),
            ],
        )
        .expect("this program");
        let itself = super::itself().expect("this program").display().to_string();
        assert_eq!(
            relayed,
            [
                "sh",
                "-c",
                "exec \"$@\" 2>/dev/console",
                "serve-time",
                "ip",
                "netns",
                "exec",
                "world-1",
                &itself,
                "serve-time",
                "192.0.2.123",
                "198.51.100.7",
            ]
        );
    }

    #[test]
    fn an_address_is_put_on_no_namespace_that_is_not_there() {
        assert!(
            super::on_the_loopback("atomos-no-such-world", Ipv4Addr::new(192, 0, 2, 1)).is_err()
        );
    }

    #[test]
    fn a_world_s_time_server_is_bound_behind_the_relay_on_the_virtual_clock_alone() {
        let own = Path::new("/run/atomos-probe/clock/world-1");
        let files = (Path::new("/c.pem"), Path::new("/k.pem"));
        let common = "ntsservercert /c.pem\nntsserverkey /k.pem\n\
                      ntsdumpdir /run/atomos-probe/clock/world-1\n\
                      pidfile /run/atomos-probe/clock/world-1/chronyd.pid\n\
                      bindcmdaddress /run/atomos-probe/clock/world-1/chronyd.sock\ncmdport 0\n";
        assert_eq!(
            super::served(own, files, true),
            format!("local stratum 1\nallow\nbindaddress 127.0.0.123\n{common}")
        );
        assert_eq!(
            super::served(own, files, false),
            format!("local stratum 1\nallow\n{common}")
        );
    }

    /// The prober's side on `name`, in a namespace of its own named for it:
    /// what the internet is to the network, how the prober stands there and
    /// how the machine is addressed.
    fn side(name: &str, internet: Internet, stand: Stand, address: Address) -> Side {
        Side {
            network: Network {
                name: name.to_owned(),
                provider: false,
                address,
                vlan: None,
                internet,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: format!("ns-{name}"),
            stand,
            named: None,
            another: None,
        }
    }

    /// A network the prober hands the machine its address on, as the
    /// internet: at `own`, the machine at `target`, of a /24.
    fn server(own: [u8; 4], target: [u8; 4]) -> Stand {
        Stand::Server {
            own: Ipv4Addr::from(own),
            target: Ipv4Addr::from(target),
            prefix: 24,
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober serves the world's zone as the machine that runs the test signed it
    /// (docs/boot/testd.md).
    ///
    /// The cases: a signed zone, a file that is no zone, no file.
    ///
    /// Decided by: the zone `atomos test` signs answers its server's name; the reader's and the
    /// kernel's refusals are said.
    #[test]
    fn the_world_s_zone_is_read_from_the_file_it_was_handed_in() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("zone");
        let world = atomos_engine::world::signed(
            std::time::SystemTime::now(),
            &["status.example.net".to_owned()],
        )
        .expect("signed");
        std::fs::write(&path, &world.zone).expect("handed");
        let zone = super::the_zone_in(&path).expect("read");
        assert!(super::where_the_world_has(&zone, "status.example.net").is_some());
        std::fs::write(&path, "no zone at all\n").expect("handed");
        assert_eq!(
            super::the_zone_in(&path).map(drop),
            Err(
                "zone, line 1: a record is its owner, its type, how long it is kept and its \
                 data in hex"
                    .to_owned()
            )
        );
        let why = super::the_zone_in(&directory.path().join("absent")).expect_err("no file");
        assert!(
            why.starts_with("the world's zone: ") && why.ends_with("(os error 2)"),
            "{why}"
        );
    }

    /// Technique: partition. Oracle: relation.
    ///
    /// The world's clock answers at the addresses the machine is configured to keep time from
    /// (decision 0132).
    ///
    /// The cases: an address, a name the zone has, a name it has not.
    ///
    /// Decided by: the zone as `atomos test` signs it, and the order the configuration gives.
    #[test]
    fn each_time_server_is_at_its_written_address_or_where_the_zone_names_it() {
        let world = atomos_engine::world::signed(
            std::time::SystemTime::now(),
            &["ptbtime1.ptb.de".to_owned()],
        )
        .expect("signed");
        let zone = crate::dns::Zone::read(&world.zone).expect("read");
        let named = super::where_the_world_has(&zone, "ptbtime1.ptb.de").expect("placed");
        assert_eq!(
            super::clocks_at(
                &zone,
                &["10.0.0.123".to_owned(), "ptbtime1.ptb.de".to_owned()]
            ),
            Ok(vec![Ipv4Addr::new(10, 0, 0, 123), named])
        );
        assert_eq!(super::clocks_at(&zone, &[]), Ok(Vec::new()));
        assert_eq!(
            super::clocks_at(
                &zone,
                &["ptbtime1.ptb.de".to_owned(), "ntp.example.org".to_owned()]
            ),
            Err("the world has no address for the time server ntp.example.org".to_owned())
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// Two sites of a project, each behind its provider, reach each other over one internet,
    /// which also has the world's servers (round 15, a link between sites).
    ///
    /// The cases: the stands -- the world handed out (server), a neighbour (beside), beyond a
    /// provider, and a network no internet is behind.
    ///
    /// Decided by: each side's routes name every other way out's network via that side's
    /// address on the bridge, and everything else via the first side the world answers on.
    #[test]
    fn the_internet_routes_each_way_out_s_network_to_its_side_and_the_rest_to_the_world() {
        let sides = vec![
            side(
                "office",
                Internet::None,
                server([10, 1, 0, 1], [10, 1, 0, 10]),
                Address::Dhcp,
            ),
            side(
                "site-b",
                Internet::Outbound,
                Stand::Beside {
                    own: Ipv4Addr::new(192, 0, 2, 2),
                },
                Address::Static {
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    prefix: 28,
                },
            ),
            side(
                "uplink",
                Internet::Exposed,
                server([198, 18, 0, 1], [198, 18, 0, 10]),
                Address::Dhcp,
            ),
            side(
                "isp",
                Internet::Exposed,
                Stand::Beyond {
                    own: Ipv4Addr::new(203, 0, 113, 254),
                    target: Ipv4Addr::new(203, 0, 113, 2),
                },
                Address::Pppoe,
            ),
            side("lab", Internet::Exposed, Stand::Client, Address::Dhcp),
        ];
        let prober = crate::probe::tests::standing(sides);
        let ways_out = prober.ways_out();
        assert_eq!(
            ways_out
                .iter()
                .map(|side| side.network.name.as_str())
                .collect::<Vec<_>>(),
            ["site-b", "uplink", "isp"]
        );
        let route = |namespace: &str, to: &str, via: &str| {
            (namespace.to_owned(), to.to_owned(), via.to_owned())
        };
        assert_eq!(
            super::routes_along(&ways_out),
            [
                route("ns-site-b", "198.18.0.0/24", "100.64.0.2"),
                route("ns-site-b", "203.0.113.0/24", "100.64.0.3"),
                route("ns-site-b", "default", "100.64.0.2"),
                route("ns-uplink", "192.0.2.0/28", "100.64.0.1"),
                route("ns-uplink", "203.0.113.0/24", "100.64.0.3"),
                route("ns-isp", "192.0.2.0/28", "100.64.0.1"),
                route("ns-isp", "198.18.0.0/24", "100.64.0.2"),
                route("ns-isp", "default", "100.64.0.2"),
            ]
        );
        // One way out has no internet between it and another: nothing is
        // laid, and no namespace is made for it.
        let alone = crate::probe::tests::standing(vec![side(
            "uplink",
            Internet::Exposed,
            server([198, 18, 0, 1], [198, 18, 0, 10]),
            Address::Dhcp,
        )]);
        assert_eq!(alone.ways_out().len(), 1);
        assert_eq!(alone.internet(), Ok(()));
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The world's servers answer where the prober is the machine's way to the internet
    /// (Q-330).
    ///
    /// The cases: the stands and what the internet is to the network.
    ///
    /// Decided by: the first side of a way out handed out on or stood beyond is the world's; a
    /// neighbour's, a client's and one of a network no internet is behind are not.
    #[test]
    fn the_world_stands_where_the_prober_hands_out_or_stands_beyond_a_way_out() {
        let mut prober = crate::probe::tests::standing(vec![
            side(
                "office",
                Internet::None,
                server([10, 1, 0, 1], [10, 1, 0, 10]),
                Address::Dhcp,
            ),
            side(
                "site-b",
                Internet::Outbound,
                Stand::Beside {
                    own: Ipv4Addr::new(192, 0, 2, 2),
                },
                Address::Static {
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    prefix: 28,
                },
            ),
            side(
                "isp",
                Internet::Exposed,
                Stand::Beyond {
                    own: Ipv4Addr::new(203, 0, 113, 254),
                    target: Ipv4Addr::new(203, 0, 113, 2),
                },
                Address::Pppoe,
            ),
            side(
                "uplink",
                Internet::Outbound,
                server([198, 18, 0, 1], [198, 18, 0, 10]),
                Address::Dhcp,
            ),
        ]);
        assert_eq!(prober.worlds(), ["ns-office", "ns-isp", "ns-uplink"]);
        assert_eq!(
            prober.way_out(),
            Some(("ns-isp".to_owned(), Ipv4Addr::new(203, 0, 113, 2)))
        );
        assert_eq!(
            prober
                .the_world_s_side()
                .map(|side| side.network.name.as_str()),
            Some("isp")
        );
        // Its own address there, once it has one.
        assert_eq!(prober.world(), None);
        prober
            .own
            .insert("isp".to_owned(), Ipv4Addr::new(203, 0, 113, 254));
        assert_eq!(prober.world(), Some(Ipv4Addr::new(203, 0, 113, 254)));
        // No way out at all: no world.
        let inward = crate::probe::tests::standing(vec![side(
            "office",
            Internet::None,
            server([10, 1, 0, 1], [10, 1, 0, 10]),
            Address::Dhcp,
        )]);
        assert_eq!(inward.way_out(), None);
        assert_eq!(inward.the_world_s_side(), None);
        assert_eq!(inward.world(), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober serves the world only where it is the machine's way out, and says why it
    /// cannot serve it (§6).
    ///
    /// The cases: nothing asked of the world, no way out, a way out whose namespace is not
    /// there, a world handed no zone.
    ///
    /// Decided by: nothing asked is nothing done; each refusal names what refused it.
    #[test]
    fn the_world_s_servers_wait_for_a_way_out_and_a_zone_and_say_what_is_missing() {
        let resolvers = [super::Resolver {
            address: Ipv4Addr::new(9, 9, 9, 9),
            proven: None,
        }];
        let mut nowhere = crate::probe::tests::standing(Vec::new());
        assert_eq!(nowhere.worldly(&resolvers, ""), Ok(()));
        let mut world = side(
            "uplink",
            Internet::Exposed,
            server([198, 18, 0, 1], [198, 18, 0, 10]),
            Address::Dhcp,
        );
        world.namespace = "atomos-no-such-world".to_owned();
        let mut prober = crate::probe::tests::standing(vec![world]);
        assert_eq!(prober.worldly(&[], ""), Ok(()));
        let why = prober.worldly(&resolvers, "").expect_err("no namespace");
        assert!(why.starts_with("ip "), "{why}");
        assert!(prober.served.is_empty(), "no resolver started");
        // The clock and the pages: nothing to serve is nothing done; a
        // world handed no zone (this is no machine under test) is said.
        assert_eq!(prober.clocked(&[], ""), Ok(()));
        assert_eq!(prober.paged(&[], ""), Ok(()));
        let unzoned =
            |why: Result<(), String>| why.is_err_and(|why| why.starts_with("the world's zone: "));
        assert!(unzoned(prober.clocked(&["ptbtime1.ptb.de".to_owned()], "")));
        let page = crate::page::Stood {
            host: "status.example.net".to_owned(),
            port: 443,
            path: "/".to_owned(),
            status: 200,
            contains: String::new(),
        };
        assert!(unzoned(prober.paged(&[page], "")));
        assert!(prober.running.is_empty(), "nothing started");
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// A refusal says what was refused (§6).
    ///
    /// The cases: the certificate's name taken by a directory.
    ///
    /// Decided by: the kernel's refusal, after the path it refused.
    #[test]
    fn a_certificate_that_cannot_be_written_is_said_with_its_path() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let directory = temporary.path().join("pages");
        std::fs::create_dir_all(directory.join("certificate.pem")).expect("in the way");
        let certified = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                         -----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n";
        let why = super::certified_apart(&directory, certified, "the world's pages")
            .expect_err("a directory in the way");
        assert!(
            why.starts_with(&format!(
                "{}: ",
                directory.join("certificate.pem").display()
            )) && why.ends_with("(os error 21)"),
            "{why}"
        );
        assert!(!directory.join("key.pem").exists(), "nothing written after");
    }
}

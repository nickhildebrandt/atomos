// SPDX-License-Identifier: Apache-2.0

//! The world beyond the machine's way out: what it is to the machine, read from
//! what the prober is handed -- its resolvers, its zone, its pages and its
//! clock -- the servers the prober runs for it there, and the internet between
//! the ways out.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_error::said;
use atomos_test_world::Kind;

use super::clock::SERVED_AT;
use super::{
    Address, INTERNET, Internet, Network, Prober, RUN, Side, Stand, as_argument, itself, run,
};
use crate::answer::start;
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
    /// How far the world's time is ahead of the true clock, in nanoseconds:
    /// a test's, which dates the world later than the host (decision 0207's
    /// saved time); nought where the world says none.
    pub(crate) offset: i64,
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
    /// Each prefix a tunnel of the machine carries: what the prober's DHCP
    /// server aims its routes at, where a disturbance has it answer as a
    /// hostile server would (attack-r7-1).
    pub(crate) carried: Vec<atomos_ip_address::Prefix>,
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
            (Kind::Offset, [ahead]) => {
                out.offset = atomos_test_world::offset(ahead).ok_or_else(|| {
                    format!(
                        "world, line {}: {ahead:?} is no count of nanoseconds",
                        index + 1
                    )
                })?;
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
            // Its port, the address set aside for the test's own device and
            // the profile it is let in by are the test's, which hands the
            // prober the device's line.
            (Kind::Tunnel, [name, written, _, _, _]) => {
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
            (Kind::Carried, [_, prefix]) => out.carried.push(prefix.parse().map_err(|_| {
                format!(
                    "world, line {}: {prefix:?} is no prefix a tunnel carries",
                    index + 1
                )
            })?),
            // The TPM's too: the passphrase it seals is handed by the test,
            // which stands in for atomos Setup (decision 0258).
            (Kind::Vault, [way]) if matches!(way.as_str(), "hypervisor" | "passphrase" | "tpm") => {
            }
            // Not the prober's to stand for, each by its kind alone -- how many
            // fields it has is the world's format's to say, and was read so: a
            // provider in front of the network, which checks the account it
            // names; the backup hub that pulls it (Q-454), a machine of the
            // project the test boots beside it; a name an operator's test asks
            // for, which the world's zone has; a file system it mounts (M3.24)
            // and a pool on disks of its own (Q-370), which the test stands
            // disks of the machine's own in for, or on a partition of its own
            // disk, which the test lays there (decision 0141); what the
            // machine is held to at least (Q-513), which the test boots it on;
            // the domain's provider, which the test hands as `provider`; a WLAN's access
            // point, in the machine's own air, which its daemon stands for; a
            // DNS threat feed, whose page the test hands as a `page` line; the
            // receiver the machine ships its journal to, which a test of its
            // own stands up (roadmap M7.5); a file an operator's test places,
            // which the machine's own daemon places (roadmap M3.151); a screen
            // the machine shows on, which the test gives it a display adapter
            // for; and another member of its cluster, which the test boots
            // beside it (decision 0148).
            (
                Kind::Provider
                | Kind::Hub
                | Kind::Name
                | Kind::Mount
                | Kind::Pool
                | Kind::Partition
                | Kind::Floor
                | Kind::Dyndns
                | Kind::Radio
                | Kind::Feed
                | Kind::Telemetry
                | Kind::Fixture
                | Kind::Member,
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

/// The name of the world's zone among what the prober writes as it runs.
pub(super) const ZONE: &str = "zone";

/// Where the world's zone is that the prober was handed beside the rest,
/// unpacked as it was read ([`super::read_handed`]): signed by the machine
/// that runs the test, and served as it is.
pub(super) fn zone() -> String {
    Path::new(RUN).join(ZONE).display().to_string()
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
/// and everything else to the side the world's servers answer on, in the
/// namespace `the_world` ([`Prober::the_world`]), where it is one of them
/// -- as one internet has one of each.
fn routes_along(worlds: &[&Side], the_world: Option<&str>) -> Vec<(String, String, String)> {
    let served = worlds
        .iter()
        .position(|side| Some(side.namespace.as_str()) == the_world);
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

/// The prober's own keepers of its clock, which the daemon stops before it
/// keeps the clock itself, so that the clock has one keeper: the time
/// service would steer it too, towards the hypervisor's at a slew's pace,
/// after a second of error the kernel's start leaves -- through its
/// steerer, which its socket starts again where it is asked.
const OWN_KEEPERS: [&str; 3] = [
    "atomos-time.service",
    "atomos-time-steer.socket",
    "atomos-time-steer.service",
];

/// The world's clock kept from now on ([`super::clock`]), as `keeping`
/// says, from the true clock the prober has -- the harness's on the virtual
/// clock, the hypervisor's on the real one -- once `run` stopped the
/// prober's own keepers of its clock. A prober with neither keeps its own
/// clock as every machine does, where the world serves no time (`clocks`);
/// a world that serves time with no true clock to serve is refused, as
/// its servers would serve a clock up to a second off.
pub(super) fn timekept(
    clocks: &[String],
    keeping: &super::clock::Keeping,
    run: super::dhcp::Runner<'_>,
) -> Result<(), String> {
    let Some(truth) = keeping.truth()? else {
        if clocks.is_empty() {
            return Ok(());
        }
        return Err(format!(
            "the world serves time, and the prober has no true clock to serve: neither the \
             harness's port {} nor the hypervisor's clock {}",
            keeping.port, keeping.hypervisor
        ));
    };
    run(&[&["systemctl", "stop"][..], &OWN_KEEPERS].concat())?;
    super::clock::kept(
        (truth, keeping.ahead),
        (Path::new(keeping.socket), Path::new(keeping.record)),
        (Arc::new(keeping.step), Arc::new(keeping.wall)),
    )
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

/// The world's time server.
const TIME_SERVER: &str = "/usr/lib/atomos/atomos-time";

/// How the world's time server is started in `namespace`, answering at
/// each of `addresses` -- NTP on 123, NTS's key exchange on 4460 -- with
/// `certificate` and `key`, from the record at `record`: `atomos-time serve
/// RECORD`, atomos's own, as a transient service of systemd's with a
/// transient socket, as a machine that serves time runs it -- its sockets
/// from systemd, bound in the namespace (`NetworkNamespacePath=` on the
/// socket, systemd.exec(5)), its certificate and key systemd's credentials
/// -- under an account made for it alone, and saying on the prober's
/// console what goes wrong.
fn served(
    namespace: &str,
    addresses: &[Ipv4Addr],
    (certificate, key): (&Path, &Path),
    record: &str,
) -> Vec<String> {
    let inside = format!("NetworkNamespacePath=/run/netns/{namespace}");
    let mut argv = vec![
        "systemd-run".to_owned(),
        format!("--unit=atomos-world-clock-{namespace}"),
        "--collect".to_owned(),
        format!("--socket-property={inside}"),
    ];
    for address in addresses {
        argv.push(format!(
            "--socket-property=ListenDatagram={address}:{}",
            super::clock::NTP
        ));
        argv.push(format!(
            "--socket-property=ListenStream={address}:{}",
            super::clock::NTS_KE
        ));
    }
    argv.extend([
        format!("--property={inside}"),
        format!(
            "--property=LoadCredential=nts.pem:{}",
            certificate.display()
        ),
        format!("--property=LoadCredential=nts.key:{}", key.display()),
        "--property=DynamicUser=yes".to_owned(),
        "--property=StandardOutput=journal+console".to_owned(),
        "--property=StandardError=journal+console".to_owned(),
        TIME_SERVER.to_owned(),
        "serve".to_owned(),
        record.to_owned(),
    ]);
    argv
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

/// The name a certificate is written apart under, in the directory of the
/// server that presents it ([`certified_apart`]): what the provider's
/// servers read beside its terms, and the world's pages' beside them.
pub(crate) const CERTIFICATE: &str = "certificate.pem";

/// The name the certificate's key is written apart under, beside it.
pub(crate) const KEY: &str = "key.pem";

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
        written(CERTIFICATE, &certified[..key_at])?,
        written(KEY, &certified[key_at..])?,
    ))
}

/// What the world's pages are served from, laid in `directory`: the
/// certificate and the key of `certified`, apart ([`certified_apart`]),
/// and beside them the file of `pages` ([`crate::page::PAGES`]), a line
/// each ([`crate::page::Stood::line`]) -- the file's path, or which of them
/// could not be written and why.
fn pages_laid(
    directory: &Path,
    pages: &[crate::page::Stood],
    certified: &str,
) -> Result<PathBuf, String> {
    certified_apart(directory, certified, "the world's pages")?;
    let served = directory.join(crate::page::PAGES);
    std::fs::write(
        &served,
        pages
            .iter()
            .map(crate::page::Stood::line)
            .collect::<String>(),
    )
    .map_err(|error| format!("{}: {}", served.display(), said(&error)))?;
    Ok(served)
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
pub(super) fn resolver(
    namespace: &str,
    myself: &str,
    address: Ipv4Addr,
    tls: Option<&(PathBuf, PathBuf)>,
) -> Vec<String> {
    let mut argv: Vec<String> = ["ip", "netns", "exec", namespace, myself, "serve-dns"]
        .map(str::to_owned)
        .to_vec();
    if let Some((certificate, key)) = tls {
        argv.push(format!("--certificate={}", certificate.display()));
        argv.push(format!("--key={}", key.display()));
    }
    argv.extend([address.to_string(), zone()]);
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

/// What the daemon at `myself`, its path as an argument ([`as_argument`]),
/// is told to serve the world's pages at `place` with: the directory the
/// pages and the world's certificate and its key are written into, under
/// which it holds the TLS itself.
fn page_server((address, port): (Ipv4Addr, u16), myself: &str, directory: &Path) -> [String; 4] {
    [
        myself.to_owned(),
        "serve-page".to_owned(),
        format!("{address}:{port}"),
        directory.display().to_string(),
    ]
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
        let Some(namespace) = self.the_world().map(|side| side.namespace.clone()) else {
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
    /// over NTS, with the certificate the run's world was handed. atomos's
    /// own server is the server, a namespace's own ([`served`]), which
    /// serves the prober's clock as this daemon keeps it and records it
    /// ([`super::clock::RECORD`]) -- on the virtual clock listening at
    /// [`super::clock::SERVED_AT`] alone, behind this daemon run again as
    /// `serve-time`, which has the world's clock set before it hands a time
    /// request on (decision 0132).
    pub(super) fn clocked(&mut self, clocks: &[String], certified: &str) -> Result<(), String> {
        if clocks.is_empty() {
            return Ok(());
        }
        let addresses = clocks_at(&the_world_s_zone()?, clocks)?;
        // The key apart, for root alone, which systemd hands the server as
        // its credential; the record beside it, for the server to read.
        let (certificate, key) = certified_apart(
            &Path::new(RUN).join("clock").join("certified"),
            certified,
            "the world's clock",
        )?;
        let relaying = super::clock::on_the_machine_s(Path::new(super::clock::PORT));
        for namespace in self.worlds() {
            for address in &addresses {
                on_the_loopback(&namespace, *address)?;
            }
            let at: &[Ipv4Addr] = if relaying { &[SERVED_AT] } else { &addresses };
            let argv = served(&namespace, at, (&certificate, &key), super::clock::RECORD);
            run(&argv.iter().map(String::as_str).collect::<Vec<_>>())?;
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
    /// gives each host or the one it is written as: this daemon holding the
    /// TLS with the certificate the world's clock is served with, as a
    /// server of the outside speaks it, for every address and port one
    /// listener, and answering each page its request names, as the test
    /// asks it to be answered.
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
        pages_laid(&directory, pages, certified)?;
        let myself = as_argument(&itself()?)?;
        for namespace in self.worlds() {
            for &(address, port) in &places {
                on_the_loopback(&namespace, address)?;
                let [daemon, command, at, written] =
                    page_server((address, port), &myself, &directory);
                self.running.push(start(&[
                    "ip", "netns", "exec", &namespace, &daemon, &command, &at, &written,
                ])?);
            }
        }
        Ok(())
    }

    /// The namespaces of the sides the prober is the world on
    /// ([`Self::world_sides`]).
    fn worlds(&self) -> Vec<String> {
        self.world_sides()
            .map(|side| side.namespace.clone())
            .collect()
    }

    /// The sides the prober is the world on: where it hands the machine its
    /// address, or stands beyond its provider -- and, where it does either
    /// on no way out, on each way out it stands at the router of, beside a
    /// fixed address (Q-275), as what the machine sends anywhere else
    /// arrives there and nothing else stands behind it.
    pub(super) fn world_sides(&self) -> impl Iterator<Item = &Side> {
        let handed =
            |side: &Side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. });
        let routed = !self
            .sides
            .iter()
            .any(|side| side.network.way_out() && handed(side));
        self.sides.iter().filter(move |side| {
            handed(side)
                || (routed && side.network.way_out() && matches!(side.stand, Stand::Beside { .. }))
        })
    }

    /// The side the world's servers answer on, as one internet has one of
    /// each: the first way out among [`Self::world_sides`].
    pub(super) fn the_world(&self) -> Option<&Side> {
        self.world_sides().find(|side| side.network.way_out())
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
        // The daemon itself sets each one forwarding, in its namespace.
        let program = as_argument(&itself()?)?;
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
                &program,
                "set-kernel-setting",
                "net.ipv4.ip_forward=1",
            ])?;
        }
        let the_world = self.the_world().map(|side| side.namespace.as_str());
        for (namespace, to, via) in routes_along(&worlds, the_world) {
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

    /// An address of the world's, where the prober is the machine's way to
    /// the internet: its own there.
    pub(super) fn world(&self) -> Option<Ipv4Addr> {
        self.the_world()
            .and_then(|side| self.own.get(&side.network.name).copied())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use atomos_test_world::Kind;

    use crate::probe::tests::side;
    use crate::probe::{Address, Internet, Side, Stand};

    #[test]
    fn the_world_answers_behind_a_fixed_way_out_where_no_way_out_is_handed() {
        // Q-275: a machine whose every way out is a fixed address sends what
        // is for anywhere else to the router the prober stands as there, so
        // the world's servers answer there -- and not on a network the
        // internet is not behind. Beside a way out the prober hands the
        // machine an address on, they answer on that one alone.
        use crate::probe::Wire;
        use crate::probe::layout::{at_the_gateways, networks, plan};

        let fixed = "office\tconsumer\t192.168.43.10/24\t-\toutbound\t-\t52:54:00:00:43:01\t\
                     untagged\t-\t-\n";
        let lab = "lab\tconsumer\t10.9.0.20/24\t-\t-\t-\t52:54:00:00:43:02\tuntagged\t-\t-\n";
        let lte = "lte\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:43:03\tuntagged\t-\t2\n";
        let stood = |text: &str, names: &[&str]| {
            let wires: Vec<Wire> = names
                .iter()
                .enumerate()
                .map(|(index, network)| Wire {
                    network: (*network).to_owned(),
                    mac: format!("52:54:00:a1:00:0{index}"),
                    tagged: false,
                })
                .collect();
            let mut sides = plan(&networks(text).expect("read"), &wires, &[]).expect("planned");
            at_the_gateways(
                &mut sides,
                &[("office".to_owned(), Ipv4Addr::new(192, 168, 43, 1))],
            );
            crate::probe::tests::standing(sides)
        };
        let alone = stood(&format!("{fixed}{lab}"), &["office", "lab"]);
        assert_eq!(
            alone.the_world().map(|side| side.network.name.as_str()),
            Some("office")
        );
        assert_eq!(alone.worlds(), ["probe0"]);
        let handed = stood(&format!("{fixed}{lte}"), &["office", "lte"]);
        assert_eq!(
            handed.the_world().map(|side| side.network.name.as_str()),
            Some("lte")
        );
        assert_eq!(handed.worlds(), ["probe1"]);
    }

    #[test]
    fn a_world_not_handed_to_this_machine_is_no_zone_and_says_so() {
        // The prober is handed the world over QEMU's firmware configuration,
        // and writes its zone where it runs; a machine no test started has
        // none.
        assert!(
            !Path::new(&super::zone()).exists(),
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
            super::page_server((at, 8443), "/usr/bin/atomos-testd", Path::new("/run/p")),
            [
                "/usr/bin/atomos-testd".to_owned(),
                "serve-page".to_owned(),
                format!("{at}:8443"),
                "/run/p".to_owned()
            ]
        );
        // Read by the daemon's tree as the server of pages it starts.
        assert_eq!(
            crate::program::tests::reached(
                &super::page_server((at, 8443), "/usr/bin/atomos-testd", Path::new("/run/p")),
                "/usr/bin/atomos-testd"
            ),
            ["serve-page"]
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
        let daemon = [
            "ip",
            "netns",
            "exec",
            "world0",
            "/usr/lib/atomos/atomos-testd",
            "serve-dns",
        ];
        let answering = ["9.9.9.9", zone.as_str()];
        assert_eq!(served(None), [&daemon[..], &answering[..]].concat());
        let certificate = format!("--certificate={}", tls.0.display());
        let key = format!("--key={}", tls.1.display());
        assert_eq!(
            served(Some(&tls)),
            [
                &daemon[..],
                &[certificate.as_str(), key.as_str()],
                &answering[..]
            ]
            .concat()
        );
        // Each read by the daemon's tree as the resolver it starts.
        for argv in [served(None), served(Some(&tls))] {
            assert_eq!(
                crate::program::tests::reached(&argv, "/usr/lib/atomos/atomos-testd"),
                ["serve-dns"]
            );
        }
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
                 tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t-\n\
                 dyndns\trfc2136\tns1.example.net\toffice.example.com\t\
                 office-update.example.net\ttsig\t-\nradio\tshop\tShop Floor\tshop_wifi\t\
                 networks.wifi.passphrase:6:19\n\
                 gateway\tuplink\t198.51.100.1\nfeed\turlhaus\tabuse-ch\t-\n\
                 hub\tkeeper\tfiles\nvault\thypervisor\n"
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
                carried: Vec::new(),
                offset: 0,
            },
            "neither the vault, the domain's provider -- which comes with its secret, from \
             the test -- a disk stood in for a mount, which is the machine's own, a WLAN's \
             access point, which the machine's daemon stands for, a DNS threat feed, whose \
             page the test hands with its key, nor a backup hub, which the test boots beside \
             the machine, is the prober's to stand for"
        );
        assert_eq!(super::world("").expect("nothing"), super::Beyond::default());
        assert!(super::world("resolver\tnine\t-").is_err());
        assert!(
            super::world("resolver\t9.9.9.9").is_err(),
            "a resolver is its address and the name it proves"
        );
        assert!(super::world("clock").is_err());
        assert!(super::world("clock\t").is_err());
        // The world dated ahead of the host by a test, and behind; a count
        // that is none refused, naming its line.
        for (written, ahead) in [("7862400000000000", 7_862_400_000_000_000), ("-1", -1)] {
            assert_eq!(
                super::world(&format!("clock\tntp.example\noffset\t{written}\n"))
                    .map(|beyond| beyond.offset),
                Ok(ahead)
            );
        }
        assert_eq!(
            super::world("offset\tsoon\n"),
            Err("world, line 1: \"soon\" is no count of nanoseconds".to_owned())
        );
        assert!(super::world("gateway\tuplink\trouter").is_err());
        assert!(super::world("page\tstatus.example.net\t443\t/\tOK\t").is_err());
        assert!(super::world("time\t10.0.0.1").is_err());
        assert!(super::world("hub\tkeeper").is_err(), "a hub is two fields");
        assert!(
            super::world("vault\tpin").is_err(),
            "a PIN is nothing a test hands"
        );
        // The passphrase the TPM's seal holds is, the test standing in for
        // atomos Setup (decision 0258).
        assert!(super::world("vault\ttpm").is_ok());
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
        assert_eq!(written, "pool\tdata\t2\t671088640\n");
        assert_eq!(super::world(&written), Ok(super::Beyond::default()));
        // And a line of every kind the world's format has, as the format
        // writes it: the match names each kind, so that a kind added to the
        // format is one this test is told of, and the prober with it.
        for kind in Kind::ALL {
            let fields: &[&str] = match kind {
                Kind::Resolver => &["192.0.2.53", "dns.example.net"],
                Kind::Clock => &["ptbtime1.ptb.de"],
                Kind::Offset => &["7862400000000000"],
                Kind::Page => &["status.example.net", "443", "/health", "200", "all well"],
                Kind::Tunnel => &["vpn", "10.99.0.1/24", "51820", "-", "-"],
                Kind::Gateway => &["uplink", "198.51.100.1"],
                Kind::Vault => &["passphrase"],
                Kind::Provider => &["uplink", "office@isp.example", "isp"],
                Kind::Name => &["wiki.example.org", "-"],
                Kind::Mount => &["label", "atomos-work", "-", "/srv/work"],
                Kind::Pool => &["data", "2", "536870912"],
                Kind::Partition => &["data", "8589934592"],
                Kind::Floor => &["17179869184", "256000000000"],
                Kind::Dyndns => &[
                    "rfc2136",
                    "ns1.example.net",
                    "office.example.com",
                    "office-update.example.net",
                    "tsig",
                    "-",
                ],
                Kind::Radio => &[
                    "shop",
                    "Shop Floor",
                    "shop_wifi",
                    "networks.wifi.passphrase:6:19",
                ],
                Kind::Feed => &["urlhaus", "abuse-ch", "-"],
                Kind::Hub => &["keeper", "gw"],
                Kind::Telemetry => &["https://telemetry.example.com:4318", "metrics"],
                Kind::Fixture => &["tests:imported", "/srv/import/readings.csv", "-", "root"],
                Kind::Member => &["node2"],
                Kind::Carried => &["ber-ham", "192.168.39.0/24"],
            };
            let line = atomos_test_world::written(kind, fields);
            assert!(super::world(&line).is_ok(), "{line}");
        }
        // What a tunnel carries, the prefix the prober's hostile DHCP
        // server aims at; and a prefix that is none, refused at its line.
        let carried = atomos_test_world::written(Kind::Carried, &["ber-ham", "192.168.39.0/24"]);
        assert_eq!(
            super::world(&carried).map(|beyond| beyond.carried),
            Ok(vec!["192.168.39.0/24".parse().expect("a prefix")])
        );
        let none = atomos_test_world::written(Kind::Carried, &["ber-ham", "lan-ham"]);
        assert_eq!(
            super::world(&none).map(|beyond| beyond.carried),
            Err("world, line 1: \"lan-ham\" is no prefix a tunnel carries".to_owned())
        );
    }

    #[test]
    fn the_world_s_clock_is_kept_by_the_daemon_from_whichever_true_clock_the_prober_has() {
        use std::cell::RefCell;

        use super::timekept;
        use crate::probe::clock::Keeping;

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        // Leaked: the daemon's socket and port outlive the test's own names.
        let leaked = |name: &str| -> &'static str { Box::leak(at(name).into_boxed_str()) };
        let keeping = |port: &str, hypervisor: &str, socket: &str| Keeping {
            port: leaked(port),
            hypervisor: leaked(hypervisor),
            socket: leaked(socket),
            record: leaked("status"),
            step: |_| Err("the test steps no clock".to_owned()),
            wall: || Err(atomos_syscall_process::Errno::PERM),
            ahead: 0,
        };
        let ran = RefCell::new(Vec::new());
        let run = |argv: &[&str]| {
            ran.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        // No true clock, no world's time servers: the prober's own keeper
        // keeps it, as every machine's does.
        assert_eq!(
            timekept(&[], &keeping("absent", "no-clock", "own.sock"), &run),
            Ok(())
        );
        assert!(ran.borrow().is_empty());
        // No true clock, and time servers: refused, nothing stopped.
        assert_eq!(
            timekept(
                &["ntp.example".to_owned()],
                &keeping("absent", "no-clock", "host.sock"),
                &run
            ),
            Err(format!(
                "the world serves time, and the prober has no true clock to serve: neither the \
                 harness's port {} nor the hypervisor's clock {}",
                at("absent"),
                at("no-clock")
            ))
        );
        assert!(ran.borrow().is_empty());
        // The hypervisor's clock, on the real clock: the prober's own
        // keeper stopped, and the clock kept -- whether the world serves
        // time or not, as certificates are judged by it too.
        std::fs::write(at("ptp"), "").expect("a clock");
        assert_eq!(
            timekept(&[], &keeping("absent", "ptp", "real.sock"), &run),
            Ok(())
        );
        assert_eq!(
            *ran.borrow(),
            [
                "systemctl stop atomos-time.service atomos-time-steer.socket atomos-time-steer.service"
            ]
        );
        assert!(Path::new(&at("real.sock")).exists(), "answered");
        // A port, on the virtual clock: the same, the harness's clock kept
        // -- here a port the harness closed at once.
        std::fs::write(at("port"), "").expect("a port");
        assert_eq!(
            timekept(
                &["ntp.example".to_owned()],
                &keeping("port", "ptp", "machine.sock"),
                &run
            ),
            Ok(())
        );
        assert_eq!(ran.borrow().len(), 2);
        // A keeper that would not stop, and a port that cannot be opened.
        let refused = |_: &[&str]| Err("refused".to_owned());
        assert_eq!(
            timekept(&[], &keeping("port", "ptp", "refused.sock"), &refused),
            Err("refused".to_owned())
        );
        assert!(timekept(&[], &keeping("", "ptp", "directory.sock"), &run).is_err());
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
        assert_eq!(
            crate::program::tests::reached(&relayed, &itself),
            ["serve-time"]
        );
    }

    #[test]
    fn an_address_is_put_on_no_namespace_that_is_not_there() {
        assert!(
            super::on_the_loopback("atomos-no-such-world", Ipv4Addr::new(192, 0, 2, 1)).is_err()
        );
    }

    #[test]
    fn a_world_s_time_server_is_atomos_s_own_with_its_sockets_bound_in_the_namespace() {
        let files = (Path::new("/c.pem"), Path::new("/k.pem"));
        let served = |addresses: &[Ipv4Addr]| {
            super::served("probe0", addresses, files, "/run/atomos-probe/clock/status")
        };
        let head = [
            "systemd-run",
            "--unit=atomos-world-clock-probe0",
            "--collect",
            "--socket-property=NetworkNamespacePath=/run/netns/probe0",
        ];
        let tail = [
            "--property=NetworkNamespacePath=/run/netns/probe0",
            "--property=LoadCredential=nts.pem:/c.pem",
            "--property=LoadCredential=nts.key:/k.pem",
            "--property=DynamicUser=yes",
            "--property=StandardOutput=journal+console",
            "--property=StandardError=journal+console",
            "/usr/lib/atomos/atomos-time",
            "serve",
            "/run/atomos-probe/clock/status",
        ];
        // Behind the relay, on the virtual clock: at 127.0.0.123 alone.
        assert_eq!(
            served(&[super::SERVED_AT]),
            [
                &head[..],
                &[
                    "--socket-property=ListenDatagram=127.0.0.123:123",
                    "--socket-property=ListenStream=127.0.0.123:4460"
                ],
                &tail
            ]
            .concat()
        );
        // At each server's address itself, on the real clock.
        assert_eq!(
            served(&[
                Ipv4Addr::new(192, 53, 103, 108),
                Ipv4Addr::new(194, 58, 207, 69)
            ]),
            [
                &head[..],
                &[
                    "--socket-property=ListenDatagram=192.53.103.108:123",
                    "--socket-property=ListenStream=192.53.103.108:4460",
                    "--socket-property=ListenDatagram=194.58.207.69:123",
                    "--socket-property=ListenStream=194.58.207.69:4460"
                ],
                &tail
            ]
            .concat()
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition (the words the world's
    /// time server is started with). Oracle: specification (the time
    /// service's tree, `atomos_time::command_line::COMMAND_LINE`, reads
    /// them as its `serve` of the record named).
    #[test]
    fn a_world_s_time_server_s_words_are_read_by_the_time_service_s_tree() {
        use atomos_time::command_line::{COMMAND_LINE, SERVE};
        let argv = super::served(
            "probe0",
            &[super::SERVED_AT],
            (Path::new("/c.pem"), Path::new("/k.pem")),
            "/run/atomos-probe/clock/status",
        );
        let at = argv
            .iter()
            .position(|word| word == super::TIME_SERVER)
            .unwrap_or_else(|| panic!("no time server in {argv:?}"));
        let invocation = atomos_testkit::command_line::started(&COMMAND_LINE, &argv[at + 1..])
            .unwrap_or_else(|why| panic!("{why}"));
        assert!(
            std::ptr::eq(invocation.command(), &raw const SERVE),
            "{argv:?}"
        );
        assert_eq!(
            invocation.operands,
            [std::ffi::OsString::from("/run/atomos-probe/clock/status")]
        );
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
        // The one name the world was signed with: placed at the first
        // address of RFC 2544's testing network.
        assert_eq!(
            super::where_the_world_has(&zone, "status.example.net"),
            Some(Ipv4Addr::new(198, 19, 0, 1))
        );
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
    /// address on the bridge, and everything else via the side the world answers on
    /// (`Prober::the_world`) -- a neighbour's, where the prober hands out on no way out (Q-275).
    #[test]
    fn the_internet_routes_each_way_out_s_network_to_its_side_and_the_rest_to_the_world() {
        let sides = vec![
            side(
                "office",
                server([10, 1, 0, 1], [10, 1, 0, 10]),
                Address::Dhcp,
                Internet::None,
            ),
            side(
                "site-b",
                Stand::Beside {
                    own: Ipv4Addr::new(192, 0, 2, 2),
                },
                Address::Static {
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    prefix: 28,
                },
                Internet::Outbound,
            ),
            side(
                "uplink",
                server([198, 18, 0, 1], [198, 18, 0, 10]),
                Address::Dhcp,
                Internet::Exposed,
            ),
            side(
                "isp",
                Stand::Beyond {
                    own: Ipv4Addr::new(203, 0, 113, 254),
                    target: Ipv4Addr::new(203, 0, 113, 2),
                },
                Address::Pppoe,
                Internet::Exposed,
            ),
            side("lab", Stand::Client, Address::Dhcp, Internet::Exposed),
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
        let the_world = prober.the_world().map(|side| side.namespace.as_str());
        assert_eq!(the_world, Some("ns-uplink"));
        assert_eq!(
            super::routes_along(&ways_out, the_world),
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
            server([198, 18, 0, 1], [198, 18, 0, 10]),
            Address::Dhcp,
            Internet::Exposed,
        )]);
        assert_eq!(alone.ways_out().len(), 1);
        assert_eq!(alone.internet(), Ok(()));
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Two sites beside their routers, the prober handing out on no way out (Q-275): the world
    /// answers behind the first, and the other's default route goes there; where the world
    /// answers on none of them, no default is laid.
    ///
    /// The cases: two neighbours beside two ways out, the world behind the first or behind
    /// none.
    ///
    /// Decided by: each side's routes name the other way out's network via that side's address
    /// on the bridge, and the default via the side the world answers on (`Prober::the_world`).
    #[test]
    fn two_sites_beside_their_routers_reach_the_world_behind_the_first() {
        let route = |namespace: &str, to: &str, via: &str| {
            (namespace.to_owned(), to.to_owned(), via.to_owned())
        };
        let beside = |name: &str, own: [u8; 4], fixed: [u8; 4]| {
            side(
                name,
                Stand::Beside {
                    own: Ipv4Addr::from(own),
                },
                Address::Static {
                    address: Ipv4Addr::from(fixed),
                    prefix: 28,
                },
                Internet::Outbound,
            )
        };
        let sites = crate::probe::tests::standing(vec![
            beside("site-a", [192, 0, 2, 2], [192, 0, 2, 1]),
            beside("site-b", [192, 0, 2, 18], [192, 0, 2, 17]),
        ]);
        let the_world = sites.the_world().map(|side| side.namespace.as_str());
        assert_eq!(the_world, Some("ns-site-a"));
        assert_eq!(
            super::routes_along(&sites.ways_out(), the_world),
            [
                route("ns-site-a", "192.0.2.16/28", "100.64.0.2"),
                route("ns-site-b", "192.0.2.0/28", "100.64.0.1"),
                route("ns-site-b", "default", "100.64.0.1"),
            ]
        );
        // Where the world answers on none of them, each reaches the other
        // and nothing else.
        assert_eq!(
            super::routes_along(&sites.ways_out(), None),
            [
                route("ns-site-a", "192.0.2.16/28", "100.64.0.2"),
                route("ns-site-b", "192.0.2.0/28", "100.64.0.1"),
            ]
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The world's servers answer where the prober is the machine's way to the internet
    /// (Q-330).
    ///
    /// The cases: the stands and what the internet is to the network.
    ///
    /// Decided by: the first side of a way out handed out on or stood beyond is the world's; a
    /// client's and one of a network no internet is behind are not, nor a neighbour's beside a
    /// way out handed out on.
    #[test]
    fn the_world_stands_where_the_prober_hands_out_or_stands_beyond_a_way_out() {
        let mut prober = crate::probe::tests::standing(vec![
            side(
                "office",
                server([10, 1, 0, 1], [10, 1, 0, 10]),
                Address::Dhcp,
                Internet::None,
            ),
            side(
                "site-b",
                Stand::Beside {
                    own: Ipv4Addr::new(192, 0, 2, 2),
                },
                Address::Static {
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    prefix: 28,
                },
                Internet::Outbound,
            ),
            side(
                "isp",
                Stand::Beyond {
                    own: Ipv4Addr::new(203, 0, 113, 254),
                    target: Ipv4Addr::new(203, 0, 113, 2),
                },
                Address::Pppoe,
                Internet::Exposed,
            ),
            side(
                "uplink",
                server([198, 18, 0, 1], [198, 18, 0, 10]),
                Address::Dhcp,
                Internet::Outbound,
            ),
        ]);
        assert_eq!(prober.worlds(), ["ns-office", "ns-isp", "ns-uplink"]);
        assert_eq!(
            prober.way_out(),
            Some(("ns-isp".to_owned(), Ipv4Addr::new(203, 0, 113, 2)))
        );
        assert_eq!(
            prober.the_world().map(|side| side.network.name.as_str()),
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
            server([10, 1, 0, 1], [10, 1, 0, 10]),
            Address::Dhcp,
            Internet::None,
        )]);
        assert_eq!(inward.way_out(), None);
        assert_eq!(inward.the_world(), None);
        assert_eq!(inward.world(), None);
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober serves the world only where it is the machine's way out, and says why it
    /// cannot serve it (§6).
    ///
    /// The cases: nothing asked of the world, no way out, a way out whose namespace is not
    /// there.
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
        let world = Side {
            namespace: "atomos-no-such-world".to_owned(),
            ..side(
                "uplink",
                server([198, 18, 0, 1], [198, 18, 0, 10]),
                Address::Dhcp,
                Internet::Exposed,
            )
        };
        let mut prober = crate::probe::tests::standing(vec![world]);
        assert_eq!(prober.worldly(&[], ""), Ok(()));
        let why = prober.worldly(&resolvers, "").expect_err("no namespace");
        assert!(why.starts_with("ip "), "{why}");
        assert!(prober.served.is_empty(), "no resolver started");
        // The clock and the pages: nothing to serve is nothing done.
        assert_eq!(prober.clocked(&[], ""), Ok(()));
        assert_eq!(prober.paged(&[], ""), Ok(()));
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

    /// Technique: partition. Oracle: specification.
    ///
    /// The world's pages are served from a file of their lines beside the
    /// certificate and its key, and a file that cannot be written is said
    /// with its path (§6).
    ///
    /// The cases: the file of the pages written; its name taken by a
    /// directory.
    ///
    /// Decided by: `Stood::line`'s line for each page; the kernel's
    /// refusal, after the path it refused.
    #[test]
    fn the_pages_are_laid_beside_their_certificate_or_their_file_is_said() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let certified = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                         -----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n";
        let page = crate::page::Stood {
            host: "status.example.net".to_owned(),
            port: 443,
            path: "/health".to_owned(),
            status: 200,
            contains: "all well".to_owned(),
        };
        let laid = temporary.path().join("laid");
        let served =
            super::pages_laid(&laid, std::slice::from_ref(&page), certified).expect("laid");
        assert_eq!(served, laid.join("pages"));
        assert_eq!(
            std::fs::read_to_string(laid.join("certificate.pem")).expect("the certificate"),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(laid.join("key.pem")).expect("the key"),
            "-----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(&served).expect("the pages"),
            "page\tstatus.example.net\t443\t/health\t200\tall well\n"
        );
        let refused = temporary.path().join("refused");
        std::fs::create_dir_all(refused.join("pages")).expect("in the way");
        let why = super::pages_laid(&refused, &[page], certified).expect_err("a directory");
        assert!(
            why.starts_with(&format!("{}: ", refused.join("pages").display()))
                && why.ends_with("(os error 21)"),
            "{why}"
        );
    }
}

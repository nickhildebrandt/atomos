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
use super::{Address, HANDED, INTERNET, Internet, Network, Prober, RUN, Side, Stand, itself, run};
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
            // The TPM's too: its staged seal is handed by the test, which
            // stands in for atomos Setup (decision 0258).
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
            // disk, which the test lays there (decision 0141); the domain's
            // provider, which the test hands as `provider`; a WLAN's access
            // point, in the machine's own air, which its daemon stands for; a
            // DNS threat feed, whose page the test hands as a `page` line; the
            // receiver the machine ships its journal to, which a test of its
            // own stands up (roadmap M7.5); a file an operator's test places,
            // which the machine's own daemon places (roadmap M3.151); and a
            // screen the machine shows on, which the test gives it a display
            // adapter for.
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
                | Kind::Fixture
                | Kind::Screen,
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
    std::fs::read_to_string(zone())
        .map_err(|error| format!("the world's zone: {}", said(&error)))
        .and_then(|text| crate::dns::Zone::read(&text))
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
    argv.extend([itself()?, "serve-time".to_owned()]);
    argv.extend(addresses.iter().map(ToString::to_string));
    Ok(argv)
}

/// The name a certificate is written apart under, in the directory of the
/// server that presents it ([`certified_apart`]): what the provider's zone
/// server reads beside its terms.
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
    std::fs::create_dir_all(directory).map_err(|error| said(&error))?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    let written = |name: &str, contents: &str| {
        let path = directory.join(name);
        std::fs::write(&path, contents)
            .map_err(|error| format!("{}: {}", path.display(), said(&error)))?;
        run(&["chmod", "0600", &path.to_string_lossy()]).map(|_| path)
    };
    Ok((
        written(CERTIFICATE, &certified[..key_at])?,
        written(KEY, &certified[key_at..])?,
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
    (myself, served): (&Path, &Path),
) -> (String, String) {
    (
        format!(
            "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},verify=0",
            certificate.display(),
            key.display()
        ),
        format!("EXEC:{} serve-page {}", myself.display(), served.display()),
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
        let Some(namespace) = self.the_world().map(|side| side.namespace.clone()) else {
            return Ok(());
        };
        let tls = resolvers_certified(resolvers, certified, &Path::new(RUN).join("resolvers"))?;
        for (address, over_tls) in answering_at(resolvers) {
            on_the_loopback(&namespace, address)?;
            let argv = resolver(
                &namespace,
                &itself()?,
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
        let zone = the_world_s_zone()?;
        let addresses = clocks
            .iter()
            .map(|clock| {
                where_the_world_has(&zone, clock)
                    .ok_or_else(|| format!("the world has no address for the time server {clock}"))
            })
            .collect::<Result<Vec<Ipv4Addr>, String>>()?;
        let directory = Path::new(RUN).join("clock");
        let (certificate, key) = certified_apart(&directory, certified, "the world's clock")?;
        let relaying = super::clock::on_the_machine_s(Path::new(super::clock::PORT));
        let private = |path: &Path| run(&["chmod", "0700", &path.to_string_lossy()]);
        for namespace in self.worlds() {
            for address in &addresses {
                on_the_loopback(&namespace, *address)?;
            }
            let own = directory.join(&namespace);
            std::fs::create_dir_all(&own).map_err(|error| said(&error))?;
            private(&own)?;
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
        let myself = std::env::current_exe()
            .map_err(|error| format!("the daemon's own path: {}", said(&error)))?;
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
        let worlds: Vec<&Side> = self
            .sides
            .iter()
            .filter(|side| {
                side.network.way_out()
                    && matches!(
                        side.stand,
                        Stand::Server { .. } | Stand::Beside { .. } | Stand::Beyond { .. }
                    )
            })
            .collect();
        if worlds.len() < 2 {
            return Ok(());
        }
        // Out of the way of any network a configuration names: the shared
        // address space RFC 6598 keeps for a provider's own.
        let along = |index: usize| format!("100.64.0.{}", index + 1);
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
        let the_world = self.the_world().map(|side| side.namespace.as_str());
        let served = worlds
            .iter()
            .position(|side| Some(side.namespace.as_str()) == the_world);
        for (index, side) in worlds.iter().enumerate() {
            for (other, theirs) in worlds.iter().enumerate() {
                if let Some(subnet) = theirs.subnet().filter(|_| other != index) {
                    run(&[
                        "ip",
                        "-n",
                        &side.namespace,
                        "route",
                        "replace",
                        &subnet,
                        "via",
                        &along(other),
                    ])?;
                }
            }
            if let Some(served) = served.filter(|served| *served != index) {
                run(&[
                    "ip",
                    "-n",
                    &side.namespace,
                    "route",
                    "replace",
                    "default",
                    "via",
                    &along(served),
                ])?;
            }
        }
        Ok(())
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

    use crate::probe::{Address, Internet};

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
                (
                    Path::new("/usr/bin/atomos-testd"),
                    Path::new("/run/p/pages")
                )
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
        assert!(super::world("gateway\tuplink\trouter").is_err());
        assert!(super::world("page\tstatus.example.net\t443\t/\tOK\t").is_err());
        assert!(super::world("time\t10.0.0.1").is_err());
        assert!(super::world("hub\tkeeper").is_err(), "a hub is two fields");
        assert!(
            super::world("vault\tpin").is_err(),
            "a PIN is nothing a test hands"
        );
        // The TPM's staged seal is, the test standing in for atomos Setup
        // (decision 0258).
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
                Kind::Feed => &["urlhaus", "abuse-ch", "-"],
                Kind::Hub => &["keeper", "gw"],
                Kind::Telemetry => &["https://telemetry.example.com:4318", "metrics"],
                Kind::Fixture => &["tests:imported", "/srv/import/readings.csv", "-", "root"],
                Kind::Screen => &["kiosk"],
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
        let itself = super::itself().expect("this program");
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
}

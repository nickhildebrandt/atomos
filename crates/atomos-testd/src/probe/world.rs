// SPDX-License-Identifier: Apache-2.0

//! The world beyond the machine's way out: what it is to the machine, read from
//! what the prober is handed -- its resolvers, its zone, its pages and its
//! clock -- the servers the prober runs for it there, and the internet between
//! the ways out.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_journal::said;

use super::{Address, HANDED, INTERNET, Internet, Network, Prober, RUN, Side, Stand, itself, run};
use crate::answer::{output_within, start};
use crate::asked::Service;
use crate::claim::unescape;

/// What the world beyond the way out is to the machine.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Beyond {
    /// The resolvers it forwards to.
    pub(crate) resolvers: Vec<Ipv4Addr>,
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
/// it forwards to, a line each, `resolver` and the address, and the time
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
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        match &fields[..] {
            [kind, address] if kind == "resolver" => out.resolvers.push(
                address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
            ),
            [kind, server] if kind == "clock" && !server.is_empty() => {
                out.clocks.push(server.clone());
            }
            [kind, page @ ..] if kind == "page" => {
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
            [kind, name, written, _, _] if kind == "tunnel" => {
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
            [kind, network, address] if kind == "gateway" => out.gateways.push((
                network.clone(),
                address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
            )),
            [kind, way]
                if kind == "vault" && matches!(way.as_str(), "hypervisor" | "passphrase") => {}
            [kind, _network, _account, _entry] if kind == "provider" => {}
            // A name an operator's test asks for: the world's zone, signed
            // by the machine that runs the test, has it.
            [kind, _name, _address] if kind == "name" => {}
            // A file system it mounts: the disk a test stands in for it is
            // the machine's own, beside its system disk (M3.24).
            [kind, _by, _name, _subvolume, _path] if kind == "mount" => {}
            // A pool: the disks a test stands in for it are the machine's
            // own, which it creates the pool on (Q-370).
            [kind, _name, _disks] if kind == "pool" => {}
            // The domain's provider: what it holds to comes from the test,
            // with the secret, as `provider`.
            [kind, _, _, _, _, _, _] if kind == "dyndns" => {}
            // A WLAN's access point: in the machine's own air, which the
            // machine's daemon stands for, and no wire of the prober's.
            [kind, _network, _ssid, _entry] if kind == "radio" => {}
            // A DNS threat feed: the test hands its page, with the key the
            // test's copy of the vault holds, as a `page` line.
            [kind, _word, _entry] if kind == "feed" => {}
            // A backup hub that pulls it: what it holds to comes from the
            // test, with its keys, as `hub` (Q-454).
            [kind, _, _, _, _, _] if kind == "hub" => {}
            _ => {
                return Err(format!(
                    "world, line {}: a line is `resolver` and an address, `clock` and a time \
                     server, `page` and a page, `tunnel` and a network and its address, \
                     `provider` and its network, account and entry, `dyndns` and the domain's \
                     provider, `name` and a name a test asks for, \
                     `mount` and a file system it mounts, `pool` and a pool it creates, \
                     `radio` and a WLAN, `feed` and a DNS threat feed, `hub` and the backup hub \
                     that pulls it, or `vault` and how it opens",
                    index + 1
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

/// `address` on the loopback of `namespace`: where a server the world
/// stands for answers, the prober being the way to it.
pub(super) fn on_the_loopback(namespace: &str, address: Ipv4Addr) -> Result<(), String> {
    let address = format!("{address}/32");
    run(&[
        "ip", "-n", namespace, "addr", "replace", &address, "dev", "lo",
    ])
    .map(drop)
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
    std::fs::create_dir_all(directory).map_err(|error| said(&error))?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    let written = |name: &str, contents: &str| {
        let path = directory.join(name);
        std::fs::write(&path, contents)
            .map_err(|error| format!("{}: {}", path.display(), said(&error)))?;
        run(&["chmod", "0600", &path.to_string_lossy()]).map(|_| path)
    };
    Ok((
        written("certificate.pem", &certified[..key_at])?,
        written("key.pem", &certified[key_at..])?,
    ))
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
    /// own addresses, which the machine reaches through the prober.
    pub(super) fn worldly(&mut self, resolvers: &[Ipv4Addr]) -> Result<(), String> {
        let Some(namespace) = self
            .sides
            .iter()
            .find(|side| {
                side.network.way_out()
                    && matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. })
            })
            .map(|side| side.namespace.clone())
        else {
            return Ok(());
        };
        for resolver in resolvers {
            run(&[
                "ip",
                "-n",
                &namespace,
                "addr",
                "add",
                &format!("{resolver}/32"),
                "dev",
                "lo",
            ])?;
            self.serving(
                Service::Dns,
                &[
                    "ip",
                    "netns",
                    "exec",
                    &namespace,
                    &itself()?,
                    "serve-dns",
                    &resolver.to_string(),
                    &zone(),
                ],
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
    /// sets none.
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
        let private = |path: &Path| run(&["chmod", "0700", &path.to_string_lossy()]);
        for namespace in self.worlds() {
            for address in &addresses {
                on_the_loopback(&namespace, *address)?;
            }
            let own = directory.join(&namespace);
            std::fs::create_dir_all(&own).map_err(|error| said(&error))?;
            private(&own)?;
            let configuration = own.join("chrony.conf");
            std::fs::write(
                &configuration,
                format!(
                    "local stratum 1\nallow\nntsservercert {}\nntsserverkey {}\n\
                     ntsdumpdir {own}\npidfile {own}/chronyd.pid\n\
                     bindcmdaddress {own}/chronyd.sock\ncmdport 0\n",
                    certificate.display(),
                    key.display(),
                    own = own.display()
                ),
            )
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
        let served = worlds
            .iter()
            .position(|side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }));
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
        self.sides
            .iter()
            .find(|side| {
                side.network.way_out()
                    && matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. })
            })
            .and_then(|side| self.own.get(&side.network.name).copied())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use crate::probe::{Address, Internet};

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
                "resolver\t9.9.9.9\nresolver\t149.112.112.112\nprovider\tuplink\t\
                 office@isp.example\tisp\nclock\tptbtime1.ptb.de\nclock\t10.0.0.123\n\
                 page\tstatus.example.net\t443\t/health\t200\tall well\n\
                 mount\tlabel\tatomos-work\t-\t/srv/work\npool\tdata\t2\n\
                 tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\n\
                 dyndns\trfc2136\tns1.example.net\toffice.example.com\t\
                 office-update.example.net\ttsig\t-\nradio\tshop\tShop Floor\tshop_wifi\n\
                 gateway\tuplink\t198.51.100.1\nfeed\turlhaus\tabuse-ch\n\
                 hub\tlab\tkeeper\t10.9.0.2\t10.9.0.20\tfiles\nvault\thypervisor\n"
            )
            .expect("read"),
            super::Beyond {
                resolvers: vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)],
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
        assert!(super::world("resolver\tnine").is_err());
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
}

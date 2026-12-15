// SPDX-License-Identifier: Apache-2.0

//! Which ports answer: how nmap is asked, what it printed, and a port asked from
//! a network's wire.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::crossing::echoed;
use super::{ECHO, Prober, run};
use crate::answer::{Answer, output_within};

/// What a probe of one port found, from what `nmap -oG -` printed.
///
/// `open` is open. `closed` -- something said no -- and `filtered` --
/// nothing said anything -- are both not reachable, and for UDP so is
/// `open|filtered`: a port that never answers a question in its own protocol
/// is not one a client can use.
pub(crate) fn open_in(greppable: &str, port: u16, protocol: &str) -> Result<bool, String> {
    let wanted = format!("{port}/");
    let found = greppable
        .lines()
        .filter_map(|line| line.split_once("Ports: ").map(|(_, ports)| ports))
        .flat_map(|ports| ports.split(", "))
        .find(|entry| entry.starts_with(&wanted) && entry.split('/').nth(2) == Some(protocol));
    match found.and_then(|entry| entry.split('/').nth(1)) {
        Some(state) => Ok(state == "open"),
        None => Err(format!(
            "nmap said nothing about {port}/{protocol}: {}",
            greppable.trim()
        )),
    }
}

/// The UDP ports scanned beside those a test names: the ones a service
/// answers on that a scanner can tell answering -- the resolver, TFTP, the
/// clock, `NetBIOS`, SNMP, IKE, syslog, RIP, `OpenVPN`, SSDP, `IPsec` over
/// NAT, SIP, mDNS, memcached, `WireGuard`'s default.
const UDP_SCANNED: [u16; 16] = [
    53, 69, 123, 137, 138, 161, 500, 514, 520, 1194, 1900, 4500, 5060, 5353, 11211, 51820,
];

/// DHCP's server port, which no scanner can tell answering: a server answers
/// a client that is not relayed at the client's port, 68 -- to the address
/// it hands, or broadcast (RFC 2131, 4.1) -- and never at the port the
/// question came from, which is where nmap's DHCPINFORM listens for one.
/// Asked as a client asks instead, on the network the machine serves it on.
const DHCP: &str = "udp/67";

/// What nmap is asked to scan, as its `-p` says it: every TCP port, and of
/// UDP the ports `listed` names and those [`UDP_SCANNED`] adds -- but not
/// DHCP's, which is not asked of a scanner ([`DHCP`]).
fn scan_spec(listed: &[&str]) -> String {
    let mut udp: Vec<u16> = listed
        .iter()
        .filter(|port| **port != DHCP)
        .filter_map(|port| port.strip_prefix("udp/")?.parse().ok())
        .chain(UDP_SCANNED)
        .collect();
    udp.sort_unstable();
    udp.dedup();
    let udp: Vec<String> = udp.iter().map(ToString::to_string).collect();
    format!("T:1-65535,U:{}", udp.join(","))
}

/// What a scan found answering -- `open`, as [`open_ports`] reads it --
/// with DHCP, where its server answers ([`Prober::dhcp_answers`]), held to
/// `listed`: the ports that answer `asked` are those and no others, or,
/// where not `should`, none of them.
fn scan_verdict(
    mut open: Vec<String>,
    dhcp: bool,
    (listed, should): (&[&str], bool),
    asked: &str,
) -> Answer {
    if dhcp {
        open.push(DHCP.to_owned());
        open.sort();
    }
    if should {
        let mut wanted: Vec<String> = listed.iter().map(|port| (*port).to_owned()).collect();
        wanted.sort();
        if open == wanted {
            Answer::Ok
        } else {
            Answer::Failed(format!(
                "{} answer {asked}, where {} are to",
                said_of(&open),
                said_of(&wanted)
            ))
        }
    } else {
        let answering: Vec<String> = listed
            .iter()
            .filter(|port| open.iter().any(|open| open == *port))
            .map(|port| (*port).to_owned())
            .collect();
        if answering.is_empty() {
            Answer::Ok
        } else {
            Answer::Failed(format!("{} answer {asked}", answering.join(", ")))
        }
    }
}

/// How long a scan of every port has: a machine that drops what it does not
/// answer is scanned at the rate given, and each port asked twice.
const SCANNING: Duration = Duration::from_mins(6);

/// How nmap is asked which ports answer: `scans` -- `-sT`, `-sU` -- of the
/// ports `spec` names at `target`, each asked twice, its findings in the form
/// a line each that the prober reads. Fifteen thousand a second: a machine
/// that drops what it does not answer leaves nearly every port to be asked
/// again, and the rate is the scan's time -- 14 s a network rather than 28 at
/// 5,000, finding the same (measurement 0060).
pub(super) fn nmap_scanning<'a>(scans: &[&'a str], spec: &'a str, target: &'a str) -> Vec<&'a str> {
    let mut argv = vec!["nmap", "-n", "-Pn"];
    argv.extend(scans);
    argv.extend([
        "-p",
        spec,
        "--max-retries",
        "1",
        "--min-rate",
        "15000",
        "--host-timeout",
        "5m",
        "-oG",
        "-",
        target,
    ]);
    argv
}

/// The ports nmap's greppable output says are open, `tcp/22`, in order.
pub(super) fn open_ports(greppable: &str) -> Vec<String> {
    let mut open: Vec<String> = greppable
        .lines()
        .filter_map(|line| line.split_once("Ports: ").map(|(_, ports)| ports))
        .flat_map(|ports| ports.split(", "))
        .filter_map(|entry| {
            let mut fields = entry.split('/');
            let (number, state, protocol) = (fields.next()?, fields.next()?, fields.next()?);
            (state == "open").then(|| format!("{protocol}/{}", number.trim()))
        })
        .collect();
    open.sort();
    open
}

/// Ports as a sentence names them: `none` for none.
fn said_of(ports: &[String]) -> String {
    if ports.is_empty() {
        "none".to_owned()
    } else {
        ports.join(", ")
    }
}

impl Prober {
    /// Whether a TCP or UDP port answers at `address`, from inside
    /// `namespace` -- or, for [`ECHO`], an echo.
    pub(super) fn reachable(
        namespace: &str,
        address: Ipv4Addr,
        port: &str,
    ) -> Result<bool, String> {
        if port == ECHO {
            return Ok(echoed(namespace, address));
        }
        let (protocol, number) = port
            .split_once('/')
            .and_then(|(protocol, number)| Some((protocol, number.parse::<u16>().ok()?)))
            .ok_or_else(|| format!("{port:?} is no port"))?;
        let scan = match protocol {
            "tcp" => "-sT",
            "udp" => "-sU",
            other => return Err(format!("{other:?} is no protocol")),
        };
        let printed = run(&[
            "ip",
            "netns",
            "exec",
            namespace,
            "nmap",
            "-n",
            "-Pn",
            scan,
            "-p",
            &number.to_string(),
            "--max-retries",
            "2",
            "--host-timeout",
            "20s",
            "-oG",
            "-",
            &address.to_string(),
        ])?;
        open_in(&printed, number, protocol)
    }

    /// Whether `port` answers at the machine's address on `on`, asked from
    /// `network`, and whether it should -- asked `afresh` where DHCP's
    /// would otherwise be answered from the lease the prober took.
    pub(super) fn approached(
        &self,
        (network, on): (&str, &str),
        port: &str,
        should: bool,
        afresh: bool,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        // DHCP is asked as a client asks: whether the machine's server
        // hands the prober an address on the network it runs.
        let reached = if port == DHCP && network == on {
            Ok(self.dhcp_answers(network, address, &from.namespace, afresh))
        } else {
            Self::reachable(&from.namespace, address, port)
        };
        match reached {
            Ok(reached) if reached == should => Answer::Ok,
            Ok(reached) => Answer::Failed(format!(
                "{port} at {address} {} from {network}",
                if reached {
                    "answers"
                } else {
                    "does not answer"
                }
            )),
            Err(why) => Answer::Failed(why),
        }
    }

    /// Whether the ports that answer at the machine's address on `on`, asked
    /// from `network` -- every TCP port, the UDP ones a scanner can tell,
    /// and DHCP's where the prober stood on `network` as the machine's
    /// client, asked as a client asks -- are `ports` and no others, or,
    /// where not `should`, none of them. DHCP's is answered as
    /// [`Prober::dhcp_answers`] answers it, `afresh` where asked so.
    pub(super) fn scanned(
        &self,
        (network, on): (&str, &str),
        ports: &str,
        should: bool,
        afresh: bool,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let listed: Vec<&str> = ports.split(',').filter(|port| *port != "-").collect();
        let spec = scan_spec(&listed);
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_scanning(&["-sT", "-sU"], &spec, &target));
        let printed = match output_within(&argv, SCANNING) {
            Ok(ran) if ran.worked => ran.printed,
            Ok(ran) => return Answer::Failed(format!("nmap failed: {}", ran.said.trim())),
            Err(why) => return Answer::Failed(why),
        };
        // A DHCP server answers a client on its own link alone, and the
        // prober asks it where it stood there as one -- never beside the
        // scan otherwise, whose wire a client of its own would share.
        let dhcp = network == on && self.dhcp_answers(network, address, &from.namespace, afresh);
        scan_verdict(
            open_ports(&printed),
            dhcp,
            (&listed, should),
            &format!("at {address} from {network}"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{open_in, open_ports, scan_spec, scan_verdict};
    use crate::answer::Answer;

    #[test]
    fn dhcp_is_never_asked_of_the_scanner() {
        // A server answers nmap's DHCPINFORM at the client's port, 68, and
        // nmap waits at its own: the scan would call the port silent
        // whatever the server does. Listed or not, it is not scanned; a
        // port a test names is, once.
        assert_eq!(
            scan_spec(&["tcp/22", "udp/67", "udp/53", "udp/5000"]),
            "T:1-65535,U:53,69,123,137,138,161,500,514,520,1194,1900,4500,5000,5060,5353,\
             11211,51820"
        );
        assert_eq!(scan_spec(&[]), scan_spec(&["udp/67"]));
    }

    #[test]
    fn dhcp_answers_a_scan_where_the_machine_s_server_answers() {
        let found = || vec!["tcp/22".to_owned(), "udp/53".to_owned()];
        let asked = "at 192.168.10.1 from lan";
        let listed = ["tcp/22", "udp/53", "udp/67"];
        // Handed one: the ports are the listed ones, in their order.
        assert_eq!(
            scan_verdict(found(), true, (&listed, true), asked),
            Answer::Ok
        );
        // Handed none: DHCP is missing, and said to be.
        assert_eq!(
            scan_verdict(found(), false, (&listed, true), asked),
            Answer::Failed(
                "tcp/22, udp/53 answer at 192.168.10.1 from lan, where tcp/22, udp/53, udp/67 \
                 are to"
                    .to_owned()
            )
        );
        // Handed one where nothing was to answer: DHCP among the extra.
        assert_eq!(
            scan_verdict(found(), true, (&["tcp/22", "udp/53"], true), asked),
            Answer::Failed(
                "tcp/22, udp/53, udp/67 answer at 192.168.10.1 from lan, where tcp/22, udp/53 \
                 are to"
                    .to_owned()
            )
        );
        assert_eq!(
            scan_verdict(Vec::new(), false, (&[], true), asked),
            Answer::Ok
        );
        assert_eq!(
            scan_verdict(vec!["tcp/80".to_owned()], false, (&[], true), asked),
            Answer::Failed("tcp/80 answer at 192.168.10.1 from lan, where none are to".to_owned())
        );
        // Where none of the listed is to answer: DHCP's answer is one.
        assert_eq!(
            scan_verdict(found(), true, (&["udp/67", "tcp/443"], false), asked),
            Answer::Failed("udp/67 answer at 192.168.10.1 from lan".to_owned())
        );
        assert_eq!(
            scan_verdict(found(), false, (&["udp/67", "tcp/443"], false), asked),
            Answer::Ok
        );
    }

    #[test]
    fn the_open_ports_are_read_from_what_nmap_greps() {
        let greppable = "# Nmap 7.95 scan\n\
            Host: 192.168.10.1 ()\tStatus: Up\n\
            Host: 192.168.10.1 ()\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///, \
            53/open/udp//domain///, 69/open|filtered/udp//tftp///, 23/closed/tcp//telnet///\t\
            Ignored State: filtered (65530)\n";
        assert_eq!(open_ports(greppable), ["tcp/22", "tcp/443", "udp/53"]);
        assert_eq!(
            open_ports("Host: 10.0.0.1 ()\tStatus: Up\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_port_is_open_when_nmap_says_open_and_nothing_else() {
        let line = |state: &str, protocol: &str| {
            format!(
                "# Nmap 7.95 scan\nHost: 10.0.0.1 ()\tStatus: Up\nHost: 10.0.0.1 ()\tPorts: 22/{state}/{protocol}//ssh///\n"
            )
        };
        assert_eq!(open_in(&line("open", "tcp"), 22, "tcp"), Ok(true));
        for state in ["closed", "filtered", "open|filtered"] {
            assert_eq!(
                open_in(&line(state, "tcp"), 22, "tcp"),
                Ok(false),
                "{state}"
            );
        }
        // Another port, or the other protocol, is not this one.
        assert!(open_in(&line("open", "tcp"), 23, "tcp").is_err());
        assert!(open_in(&line("open", "udp"), 22, "tcp").is_err());
        assert!(open_in("# Nmap done: 1 IP address (0 hosts up)", 22, "tcp").is_err());
        // Several ports on one line.
        let several = "Host: 10.0.0.1 ()\tPorts: 53/closed/udp//domain///, 123/open/udp//ntp///\n";
        assert_eq!(open_in(several, 123, "udp"), Ok(true));
        assert_eq!(open_in(several, 53, "udp"), Ok(false));
    }
}

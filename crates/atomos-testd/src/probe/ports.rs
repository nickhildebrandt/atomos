// SPDX-License-Identifier: Apache-2.0

//! Which ports answer: how nmap is asked, what it printed, and a port asked from
//! a network's wire.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::crossing::echoed;
use super::dhcp::offered;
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
/// answers on that a scanner can tell answering -- the resolver, DHCP, TFTP,
/// the clock, `NetBIOS`, SNMP, IKE, syslog, RIP, `OpenVPN`, SSDP, `IPsec`
/// over NAT, SIP, mDNS, memcached, `WireGuard`'s default.
const UDP_SCANNED: [u16; 17] = [
    53, 67, 69, 123, 137, 138, 161, 500, 514, 520, 1194, 1900, 4500, 5060, 5353, 11211, 51820,
];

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
        // DHCP is asked as a client asks: whether the machine handed the
        // prober an address on the network it runs.
        let reached = if port == "udp/67" && network == on {
            Ok(self
                .leased
                .get(network)
                .copied()
                .filter(|_| !afresh)
                .unwrap_or_else(|| offered(&from.namespace)))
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
    /// from `network` -- every TCP port, and the UDP ones a scanner can tell
    /// -- are `ports` and no others, or, where not `should`, none of them.
    pub(super) fn scanned(&self, (network, on): (&str, &str), ports: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let listed: Vec<&str> = ports.split(',').filter(|port| *port != "-").collect();
        let mut udp: Vec<u16> = listed
            .iter()
            .filter_map(|port| port.strip_prefix("udp/")?.parse().ok())
            .chain(UDP_SCANNED)
            .collect();
        udp.sort_unstable();
        udp.dedup();
        let udp: Vec<String> = udp.iter().map(ToString::to_string).collect();
        let spec = format!("T:1-65535,U:{}", udp.join(","));
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_scanning(&["-sT", "-sU"], &spec, &target));
        let printed = match output_within(&argv, SCANNING) {
            Ok(ran) if ran.worked => ran.printed,
            Ok(ran) => return Answer::Failed(format!("nmap failed: {}", ran.said.trim())),
            Err(why) => return Answer::Failed(why),
        };
        let open = open_ports(&printed);
        let asked = format!("at {address} from {network}");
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
}

#[cfg(test)]
mod tests {
    use super::{open_in, open_ports};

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

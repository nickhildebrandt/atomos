// SPDX-License-Identifier: Apache-2.0

//! Which ports answer: how nmap is asked, what it printed, and a port asked from
//! a network's wire.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::clock::emulated;
use super::crossing::echoed;
use super::{ECHO, PATIENCE, Prober};
use crate::answer::{Answer, output_within, value};

/// What a port, or an echo, asked of an address met.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    /// It answered: the port is open, the echo came back.
    Answered,
    /// It was turned away: a reset, or an ICMP port unreachable for UDP --
    /// nmap's `closed`.
    TurnedAway,
    /// Nothing came back: nmap's `filtered`, and for UDP `open|filtered`;
    /// an echo with no reply.
    Unanswered,
}

impl From<bool> for Reached {
    /// Answered where something `answered`; else nothing came back -- an
    /// echo, or a DHCP client, which nothing turns away.
    fn from(answered: bool) -> Self {
        if answered {
            Self::Answered
        } else {
            Self::Unanswered
        }
    }
}

/// What a probe of one port found, from what `nmap -oG -` printed.
///
/// `open` is open. `closed` -- something said no -- and `filtered` --
/// nothing said anything -- are both not reachable, and for UDP so is
/// `open|filtered`: a port that never answers a question in its own protocol
/// is not one a client can use. nmap tells an ICMP error other than a UDP
/// port's unreachable from nothing at all only in the reasons its
/// greppable form leaves out: both are `filtered`, unanswered here.
pub(crate) fn open_in(greppable: &str, port: u16, protocol: &str) -> Result<Reached, String> {
    let wanted = format!("{port}/");
    let found = greppable
        .lines()
        .filter_map(|line| line.split_once("Ports: ").map(|(_, ports)| ports))
        .flat_map(|ports| ports.split(", "))
        .find(|entry| entry.starts_with(&wanted) && entry.split('/').nth(2) == Some(protocol));
    match found.and_then(|entry| entry.split('/').nth(1)) {
        Some("open") => Ok(Reached::Answered),
        Some("closed") => Ok(Reached::TurnedAway),
        Some(_) => Ok(Reached::Unanswered),
        None => Err(format!(
            "nmap said nothing about {port}/{protocol}: {}",
            greppable.trim()
        )),
    }
}

/// The UDP ports scanned beside those a test names: the ones a service
/// answers on that a scanner can tell answering -- the resolver, TFTP, the
/// clock, `NetBIOS`, SNMP, IKE, syslog, RIP, `OpenVPN`, SSDP, `IPsec` over
/// NAT, SIP, NAT-PMP and PCP, mDNS, memcached, `WireGuard`'s default. SSDP's
/// and NAT-PMP's are `UPnP`'s and its kin's (RFC 6886, RFC 6887): a port
/// mapping service is never offered (STD-SEC-67), so one answering unlisted
/// fails the scan.
const UDP_SCANNED: [u16; 17] = [
    53, 69, 123, 137, 138, 161, 500, 514, 520, 1194, 1900, 4500, 5060, 5351, 5353, 11211, 51820,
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

/// What a scan found answering -- `open`, as [`open_ports`] reads it from
/// what nmap printed, `greppable` -- with DHCP, where its server answers
/// ([`Prober::dhcp_answers`]), held to `listed`: the ports that answer
/// `asked` are those and no others, or, where not `should`, none of them.
/// Where the only fault is ports listed that did not answer, it is what
/// they met: refused where each was turned away, no answer where none
/// answered at all -- DHCP's server among them -- and otherwise another
/// answer.
fn scan_verdict(
    (greppable, dhcp): (&str, bool),
    (listed, should): (&[&str], bool),
    asked: &str,
) -> Answer {
    let mut open = open_ports(greppable);
    if dhcp {
        open.push(DHCP.to_owned());
        open.sort();
    }
    if should {
        let mut wanted: Vec<String> = listed.iter().map(|port| (*port).to_owned()).collect();
        wanted.sort();
        if open == wanted {
            return Answer::Ok(value(said_of(&open)));
        }
        let why = format!(
            "{} answer {asked}, where {} are to",
            said_of(&open),
            said_of(&wanted)
        );
        let missed: Vec<Option<Reached>> = wanted
            .iter()
            .filter(|port| !open.contains(port))
            .map(|port| {
                if port == DHCP {
                    Some(Reached::Unanswered)
                } else {
                    unopened(greppable, port)
                }
            })
            .collect();
        let extra = open.iter().any(|port| !wanted.contains(port));
        if extra || missed.is_empty() {
            Answer::Failed(why)
        } else if missed.iter().all(|met| *met == Some(Reached::TurnedAway)) {
            Answer::Refused(why)
        } else if missed.iter().all(|met| *met == Some(Reached::Unanswered)) {
            Answer::Silent(why)
        } else {
            Answer::Failed(why)
        }
    } else {
        let answering: Vec<String> = listed
            .iter()
            .filter(|port| open.iter().any(|open| open == *port))
            .map(|port| (*port).to_owned())
            .collect();
        if answering.is_empty() {
            Answer::Ok(value(said_of(&open)))
        } else {
            Answer::Failed(format!("{} answer {asked}", answering.join(", ")))
        }
    }
}

/// How long a scan of every port has: a machine that drops what it does not
/// answer is scanned at the rate given, and each port asked twice.
const SCANNING: Duration = Duration::from_mins(6);

/// How nmap is asked which ports answer: TCP's by SYNs it sends and hears
/// itself (`-sS`), and UDP's too where `udp`, of the ports `spec` names at
/// `target`, each asked twice, its findings in the form a line each that the
/// prober reads. Fifteen thousand a second: a machine that drops what it does
/// not answer leaves nearly every port to be asked again, and the rate is the
/// scan's time -- 14 s a network rather than 28 at 5,000, finding the same
/// (measurement 0060).
///
/// By SYNs on either clock, because a probe by connecting (`-sT`) holds a
/// socket until it is answered or given up, and nmap watches at most 1,014
/// (`FD_SETSIZE` less ten): the scan's rate is then those sockets over the
/// time a probe waits, not the rate asked for. Where an answer comes slowly
/// -- an emulated machine's, each probe waited for as [`waits`] says
/// (measurement 0120), or across a link the `delay` disturbance holds every
/// frame on (M3.175) -- a scan by connecting ran at a thousand ports a
/// second: 124 to 140 s for a desk's network under the delay against 13 s on
/// a clear link (measurement 0199, its amendment of 2026-12-23). A SYN nmap
/// sends holds no socket, and the scan keeps its rate.
pub(super) fn nmap_scanning<'a>(
    udp: bool,
    spec: &'a str,
    target: &'a str,
    emulated: bool,
) -> Vec<&'a str> {
    let mut argv = vec!["nmap", "-n", "-Pn", "-sS"];
    argv.extend(waits(emulated));
    if udp {
        argv.push("-sU");
    }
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

/// How long nmap waits for each probe's answer, on the clock the prober
/// keeps -- the virtual clock where the machine's processor is `emulated`.
///
/// nmap counts each wait by `gettimeofday` alone, the prober's wall clock,
/// which on the virtual clock is set to the machine's ([`super::clock`]):
/// its waits are the machine's seconds. nmap learns from the first answers
/// to give up on a probe after 100 ms, and an emulated router's answer came
/// up to 0.75 s of the host's late -- its own work on the lan, and its QEMU
/// paused for the world's clock -- about a second of the prober's clock,
/// which ran some 1.4 times the host's pace while the router worked
/// (decision 0132, item 6). So each probe is waited for two seconds at the
/// least (`--min-rtt-timeout`), and nmap raises its first wait
/// (`--initial-rtt-timeout`, a second by default) to it: nmap 7.95's timing
/// report says "init 2000, min 2000". On the real clock nmap keeps its own
/// timing.
///
/// What no wait on nmap's clock bounds: where the machine idles, its clock
/// leaps, up to a minute in a second of the host's (measurement 0120), and
/// the prober's is set to it every second -- a leap set while a probe waits
/// ends that wait, or the whole probe, at once.
fn waits(emulated: bool) -> &'static [&'static str] {
    if emulated {
        &["--min-rtt-timeout", "2s"]
    } else {
        &[]
    }
}

/// How nmap is asked whether the port `number` of `protocol` answers at
/// `target`, each probe waited for on the clock the prober keeps
/// ([`waits`]): asked three times, by connecting for TCP's -- one port
/// holds one socket -- and given up on after twenty seconds of nmap's
/// clock, which hold three waits of two seconds on the virtual clock and the
/// backing off between them.
pub(super) fn reaching(
    protocol: &str,
    number: u16,
    target: Ipv4Addr,
    emulated: bool,
) -> Result<Vec<String>, String> {
    let scan = match protocol {
        "tcp" => "-sT",
        "udp" => "-sU",
        other => return Err(format!("{other:?} is no protocol")),
    };
    let mut argv = vec!["nmap", "-n", "-Pn", scan];
    argv.extend(waits(emulated));
    let (number, target) = (number.to_string(), target.to_string());
    argv.extend([
        "-p",
        &number,
        "--max-retries",
        "2",
        "--host-timeout",
        "20s",
        "-oG",
        "-",
        &target,
    ]);
    Ok(argv.into_iter().map(str::to_owned).collect())
}

/// What `port` (`tcp/22`) met where nmap's greppable output does not say it
/// is open: the state of its own entry, or of the ports it left unlisted
/// (`Ignored State: filtered (65530)`) -- none where it says neither.
fn unopened(greppable: &str, port: &str) -> Option<Reached> {
    let (protocol, number) = port.split_once('/')?;
    let reached = if let Ok(reached) = open_in(greppable, number.parse().ok()?, protocol) {
        reached
    } else {
        let ignored = greppable.lines().find_map(|line| {
            let (_, ignored) = line.split_once("Ignored State: ")?;
            ignored.split_whitespace().next()
        })?;
        match ignored {
            "open" => Reached::Answered,
            "closed" => Reached::TurnedAway,
            _ => Reached::Unanswered,
        }
    };
    (reached != Reached::Answered).then_some(reached)
}

/// How nmap is asked which IP protocols answer at `target`: a packet of
/// each of the 256 sent (`-sO`), each asked twice, at a thousand a second
/// -- under a second a network on the gateway's four -- waited for on the clock
/// the prober keeps ([`waits`]), its findings a line each.
pub(super) fn nmap_protocols(target: &str, emulated: bool) -> Vec<&str> {
    let mut argv = vec!["nmap", "-n", "-Pn", "-sO"];
    argv.extend(waits(emulated));
    argv.extend([
        "--max-retries",
        "1",
        "--min-rate",
        "1000",
        "--host-timeout",
        "5m",
        "-oG",
        "-",
        target,
    ]);
    argv
}

/// What nmap's protocol scan says when nothing came back for a protocol:
/// silence, which is no answer. Every other state is one -- `open`, an
/// answer in the protocol; `closed`, the kernel's protocol unreachable;
/// `filtered`, another ICMP unreachable -- since something said the
/// machine is there.
const SILENT: &str = "open|filtered";

/// The protocols that answered, as nmap's greppable output of a protocol
/// scan says them -- each listed in a state other than [`SILENT`] -- by
/// number and the name nmap gives it, ascending; or why it cannot say:
/// no line of the protocols, an entry that is none, or the protocols it
/// left unlisted in a state that answers.
pub(super) fn protocols_answering(greppable: &str) -> Result<Vec<(u8, String)>, String> {
    let fields: Vec<&str> = greppable
        .lines()
        .find(|line| line.contains("\tProtocols: "))
        .ok_or_else(|| format!("nmap said nothing of the protocols: {}", greppable.trim()))?
        .split('\t')
        .collect();
    if let Some(ignored) = fields
        .iter()
        .find_map(|field| field.strip_prefix("Ignored State: "))
        .filter(|ignored| !ignored.starts_with(&format!("{SILENT} ")))
    {
        return Err(format!(
            "nmap left protocols unlisted that answer: {ignored}"
        ));
    }
    let listed = fields
        .iter()
        .find_map(|field| field.strip_prefix("Protocols: "))
        .unwrap_or_default();
    let mut out = Vec::new();
    for entry in listed.split(", ").filter(|entry| !entry.trim().is_empty()) {
        let mut parts = entry.split('/');
        let (Some(Ok(number)), Some(state)) = (parts.next().map(str::parse), parts.next()) else {
            return Err(format!("{entry:?} is no protocol nmap lists"));
        };
        if state != SILENT {
            out.push((number, parts.next().unwrap_or_default().to_owned()));
        }
    }
    out.sort();
    Ok(out)
}

/// The protocols that answered a scan, `answering`, held to `wanted` -- a
/// claim's list, numbers joined by commas or `-` for none -- leaving TCP
/// and UDP to the scans of their ports, asked of `asked`.
fn protocols_verdict(answering: &[(u8, String)], wanted: &str, asked: &str) -> Answer {
    let numbers: Result<Vec<u8>, _> = wanted
        .split(',')
        .filter(|number| *number != "-")
        .map(str::parse)
        .collect();
    let Ok(mut wanted) = numbers else {
        return Answer::Failed(format!("not asked: {wanted:?} is no list of protocols"));
    };
    wanted.sort_unstable();
    let beyond: Vec<&(u8, String)> = answering
        .iter()
        .filter(|(number, _)| {
            ![atomos_packet::protocol::TCP, atomos_packet::protocol::UDP].contains(number)
        })
        .collect();
    let said = |protocols: &[&(u8, String)]| {
        if protocols.is_empty() {
            "none".to_owned()
        } else {
            protocols
                .iter()
                .map(|(number, name)| format!("{number}/{name}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    if beyond
        .iter()
        .map(|(number, _)| *number)
        .eq(wanted.iter().copied())
    {
        Answer::Ok(value(said(&beyond)))
    } else {
        let wanted: Vec<String> = wanted.iter().map(ToString::to_string).collect();
        Answer::Failed(format!(
            "{} answer {asked}, where {} are to",
            said(&beyond),
            if wanted.is_empty() {
                "none".to_owned()
            } else {
                wanted.join(", ")
            }
        ))
    }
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
    /// What a TCP or UDP port at `address` met, asked from inside
    /// `namespace` -- or, for [`ECHO`], an echo -- or, where it could not
    /// be asked, the claim's failure: nmap killed at its patience is no
    /// answer.
    pub(super) fn reachable(
        namespace: &str,
        address: Ipv4Addr,
        port: &str,
    ) -> Result<Reached, Answer> {
        if port == ECHO {
            return Ok(echoed(namespace, address).into());
        }
        let (protocol, number) =
            super::port(port).ok_or_else(|| Answer::Failed(format!("{port:?} is no port")))?;
        let reached = reaching(protocol, number, address, emulated()).map_err(Answer::Failed)?;
        let mut argv = vec!["ip", "netns", "exec", namespace];
        argv.extend(reached.iter().map(String::as_str));
        let ran = output_within(&argv, PATIENCE)?;
        let said = ran.said.trim();
        if !ran.worked {
            return Err(Answer::Failed(format!("{}: {said}", argv.join(" "))));
        }
        open_in(&ran.printed, number, protocol).map_err(Answer::Failed)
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
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        // DHCP is asked as a client asks: whether the machine's server
        // hands the prober an address on the network it runs.
        let reached = if port == DHCP && network == on {
            let answered = self.dhcp_answers(network, address, &from.namespace, afresh);
            Ok(answered.into())
        } else {
            Self::reachable(&from.namespace, address, port)
        };
        port_answered((port, address, network), reached, should)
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
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let listed: Vec<&str> = ports.split(',').filter(|port| *port != "-").collect();
        let spec = scan_spec(&listed);
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_scanning(true, &spec, &target, emulated()));
        let printed = match output_within(&argv, SCANNING) {
            Ok(ran) if ran.worked => ran.printed,
            Ok(ran) => return Answer::Failed(format!("nmap failed: {}", ran.said.trim())),
            Err(why) => return why.into(),
        };
        // A DHCP server answers a client on its own link alone, and the
        // prober asks it where it stood there as one -- never beside the
        // scan otherwise, whose wire a client of its own would share.
        let dhcp = network == on && self.dhcp_answers(network, address, &from.namespace, afresh);
        scan_verdict(
            (&printed, dhcp),
            (&listed, should),
            &format!("at {address} from {network}"),
        )
    }

    /// Whether the IP protocols that answer at the machine's address on
    /// `network`, asked from there by nmap's scan of every protocol, run by
    /// `scan` -- [`scanning`] -- are `wanted` and no others, TCP and UDP
    /// left to the scans of their ports ([`protocols_verdict`]).
    pub(super) fn protocols_answered(
        &self,
        network: &str,
        wanted: &str,
        scan: &impl Fn(&[&str]) -> Result<String, String>,
    ) -> Answer {
        let (from, address) = match self.approach(network, network) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_protocols(&target, emulated()));
        match scan(&argv).and_then(|printed| protocols_answering(&printed)) {
            Ok(answering) => {
                protocols_verdict(&answering, wanted, &format!("at {address} from {network}"))
            }
            Err(why) => Answer::Failed(why),
        }
    }
}

/// `argv`, a scan, run within the time a scan has ([`SCANNING`]): what it
/// printed, or why it printed nothing to read.
pub(super) fn scanning(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, SCANNING)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("nmap failed: {}", ran.said.trim()))
    }
}

/// The answer to whether `port` at `address`, asked from `network`,
/// answered as it `should`, by what it met -- `reached`, or the answer of an
/// asking that could not be made: where it held, whether it answers is its
/// raw answer; where it should and did not, refused where it was turned
/// away and no answer where nothing came back; where it should not and did,
/// another answer (M3.226).
fn port_answered(
    (port, address, network): (&str, Ipv4Addr, &str),
    reached: Result<Reached, Answer>,
    should: bool,
) -> Answer {
    let asked = format!("{port} at {address}");
    match (reached, should) {
        (Err(unasked), _) => unasked,
        (Ok(Reached::Answered), true) => Answer::Ok(value("answers")),
        (Ok(Reached::TurnedAway | Reached::Unanswered), false) => {
            Answer::Ok(value("does not answer"))
        }
        (Ok(Reached::Answered), false) => Answer::Failed(format!("{asked} answers from {network}")),
        (Ok(Reached::TurnedAway), true) => Answer::Refused(format!(
            "{asked} does not answer from {network}: the asker is turned away"
        )),
        (Ok(Reached::Unanswered), true) => {
            Answer::Silent(format!("{asked} does not answer from {network}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{
        Reached, nmap_protocols, nmap_scanning, open_in, open_ports, port_answered,
        protocols_answering, protocols_verdict, reaching, scan_spec, scan_verdict, scanning,
        unopened,
    };
    use crate::answer::{Answer, value};

    /// Verifies: M0.268 (a passing claim keeps its evidence), `port-open`
    /// and `port-closed`. Technique: decision table of whether the port
    /// should answer and whether it did, and an asking that failed. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held answer carries whether
    /// it answers; a failed one names the port, the address and the network.
    #[test]
    fn whether_a_port_answers_is_said_and_held_to_whether_it_should() {
        let at = |reached, should| {
            port_answered(
                ("tcp/22", Ipv4Addr::new(192, 168, 10, 1), "lan"),
                reached,
                should,
            )
        };
        assert_eq!(
            at(Ok(Reached::Answered), true),
            Answer::Ok(value("answers"))
        );
        for unreached in [Reached::TurnedAway, Reached::Unanswered] {
            assert_eq!(
                at(Ok(unreached), false),
                Answer::Ok(value("does not answer"))
            );
        }
        // A breaking run tells a port turned away from one that never
        // answered and from one answering where it should not (M3.226).
        assert_eq!(
            at(Ok(Reached::TurnedAway), true),
            Answer::Refused(
                "tcp/22 at 192.168.10.1 does not answer from lan: the asker is turned away"
                    .to_owned()
            )
        );
        assert_eq!(
            at(Ok(Reached::Unanswered), true),
            Answer::Silent("tcp/22 at 192.168.10.1 does not answer from lan".to_owned())
        );
        assert_eq!(
            at(Ok(Reached::Answered), false),
            Answer::Failed("tcp/22 at 192.168.10.1 answers from lan".to_owned())
        );
        for should in [true, false] {
            assert_eq!(
                at(
                    Err(Answer::Silent(
                        "nmap did not answer within 30 seconds".to_owned()
                    )),
                    should
                ),
                Answer::Silent("nmap did not answer within 30 seconds".to_owned())
            );
        }
    }

    /// Requirement: M3.226 -- what a port unlisted by nmap met is the
    /// state it says the ports it left unlisted are in; an echo or a DHCP
    /// client met an answer or nothing. Technique: partition by nmap's
    /// ignored states. Oracle: nmap(1)'s port states.
    #[test]
    fn a_port_nmap_left_unlisted_met_what_its_ignored_state_says() {
        let ignored =
            |state: &str| format!("Host: 192.168.10.1 ()\tIgnored State: {state} (65530)\n");
        assert_eq!(unopened(&ignored("open"), "tcp/443"), None);
        assert_eq!(
            unopened(&ignored("closed"), "tcp/443"),
            Some(Reached::TurnedAway)
        );
        assert_eq!(
            unopened(&ignored("filtered"), "tcp/443"),
            Some(Reached::Unanswered)
        );
        assert_eq!(Reached::from(true), Reached::Answered);
        assert_eq!(Reached::from(false), Reached::Unanswered);
    }

    #[test]
    fn one_port_is_asked_on_the_clock_the_prober_keeps() {
        let target = Ipv4Addr::new(192, 168, 10, 1);
        let asked = [
            "-p",
            "443",
            "--max-retries",
            "2",
            "--host-timeout",
            "20s",
            "-oG",
            "-",
            "192.168.10.1",
        ];
        // The real clock: nmap's own timing, by connecting.
        let real = reaching("tcp", 443, target, false).expect("TCP's");
        assert_eq!(real[..4], ["nmap", "-n", "-Pn", "-sT"]);
        assert_eq!(real[4..], asked);
        // The virtual clock: by connecting still, each probe waited for two
        // seconds at the least -- the scan's waits, for one port.
        let emulated = reaching("tcp", 443, target, true).expect("TCP's");
        assert_eq!(
            emulated[..6],
            ["nmap", "-n", "-Pn", "-sT", "--min-rtt-timeout", "2s"]
        );
        assert_eq!(emulated[6..], asked);
        assert_eq!(
            nmap_scanning(false, "T:443", "192.168.10.1", true)[4..6],
            emulated[4..6]
        );
        // UDP's: waited for as TCP's are, on each clock.
        let udp = reaching("udp", 443, target, true).expect("UDP's");
        assert_eq!(udp[3..6], ["-sU", "--min-rtt-timeout", "2s"]);
        assert_eq!(udp[6..], asked);
        let udp = reaching("udp", 443, target, false).expect("UDP's");
        assert_eq!(udp[3..], [&["-sU"][..], &asked[..]].concat());
        assert_eq!(
            reaching("sctp", 443, target, true),
            Err("\"sctp\" is no protocol".to_owned())
        );
    }

    #[test]
    fn every_port_is_scanned_by_syns_and_an_emulated_machine_given_two_seconds_for_each_answer() {
        // Requirement: a scan keeps its rate however long an answer takes
        // (decision 0132 item 6, amended 2026-12-23). Technique:
        // example-based over both clocks and both protocols; oracle: nmap's
        // documented options.
        let real = nmap_scanning(false, "T:22", "192.168.10.1", false);
        assert_eq!(
            real,
            [
                "nmap",
                "-n",
                "-Pn",
                "-sS",
                "-p",
                "T:22",
                "--max-retries",
                "1",
                "--min-rate",
                "15000",
                "--host-timeout",
                "5m",
                "-oG",
                "-",
                "192.168.10.1"
            ]
        );
        let emulated = nmap_scanning(false, "T:22", "192.168.10.1", true);
        assert_eq!(emulated[3..6], ["-sS", "--min-rtt-timeout", "2s"]);
        assert_eq!(emulated[6..], real[4..]);
        // And UDP's beside, on either clock.
        assert_eq!(
            nmap_scanning(true, "T:22", "192.168.10.1", false)[3..5],
            ["-sS", "-sU"]
        );
        assert_eq!(nmap_scanning(true, "T:22", "192.168.10.1", true)[6], "-sU");
    }

    #[test]
    fn dhcp_is_never_asked_of_the_scanner() {
        // A server answers nmap's DHCPINFORM at the client's port, 68, and
        // nmap waits at its own: the scan would call the port silent
        // whatever the server does. Listed or not, it is not scanned; a
        // port a test names is, once.
        assert_eq!(
            scan_spec(&["tcp/22", "udp/67", "udp/53", "udp/5000"]),
            "T:1-65535,U:53,69,123,137,138,161,500,514,520,1194,1900,4500,5000,5060,5351,\
             5353,11211,51820"
        );
        assert_eq!(scan_spec(&[]), scan_spec(&["udp/67"]));
    }

    #[test]
    fn dhcp_answers_a_scan_where_the_machine_s_server_answers() {
        let found = "Host: 192.168.10.1 ()\tPorts: 22/open/tcp//ssh///, 53/open/udp//domain///\t\
                     Ignored State: filtered (65547)\n";
        let asked = "at 192.168.10.1 from lan";
        let listed = ["tcp/22", "udp/53", "udp/67"];
        // Handed one: the ports are the listed ones, in their order.
        assert_eq!(
            scan_verdict((found, true), (&listed, true), asked),
            Answer::Ok(value("tcp/22, udp/53, udp/67"))
        );
        // Handed none: DHCP is missing, and said to be -- its server did not
        // answer.
        assert_eq!(
            scan_verdict((found, false), (&listed, true), asked),
            Answer::Silent(
                "tcp/22, udp/53 answer at 192.168.10.1 from lan, where tcp/22, udp/53, udp/67 \
                 are to"
                    .to_owned()
            )
        );
        // Handed one where nothing was to answer: DHCP among the extra.
        assert_eq!(
            scan_verdict((found, true), (&["tcp/22", "udp/53"], true), asked),
            Answer::Failed(
                "tcp/22, udp/53, udp/67 answer at 192.168.10.1 from lan, where tcp/22, udp/53 \
                 are to"
                    .to_owned()
            )
        );
        assert_eq!(
            scan_verdict(("", false), (&[], true), asked),
            Answer::Ok(value("none"))
        );
        assert_eq!(
            scan_verdict(
                (
                    "Host: 192.168.10.1 ()\tPorts: 80/open/tcp//http///\n",
                    false
                ),
                (&[], true),
                asked
            ),
            Answer::Failed("tcp/80 answer at 192.168.10.1 from lan, where none are to".to_owned())
        );
        // Where none of the listed is to answer: DHCP's answer is one.
        assert_eq!(
            scan_verdict((found, true), (&["udp/67", "tcp/443"], false), asked),
            Answer::Failed("udp/67 answer at 192.168.10.1 from lan".to_owned())
        );
        assert_eq!(
            scan_verdict((found, false), (&["udp/67", "tcp/443"], false), asked),
            Answer::Ok(value("tcp/22, udp/53"))
        );
    }

    #[test]
    fn a_listed_port_a_scan_missed_is_refused_or_unanswered_as_nmap_found_it() {
        // Requirement: a breaking run tells a port turned away from one
        // that never answered and from one answering besides (M3.226).
        // Technique: partition of what a listed port that is not open met --
        // its own entry closed or filtered, or left among the ignored ports
        // of either state -- and a fault beside it. Oracle: nmap's port
        // states, `closed` a reset or a UDP port's unreachable, `filtered`
        // nothing or another ICMP error.
        let asked = "at 192.168.10.1 from lan";
        let listed = ["tcp/22", "tcp/443"];
        let scanned = |ports: &str, ignored: &str| {
            format!(
                "Host: 192.168.10.1 ()\tPorts: 22/open/tcp//ssh///{ports}\t\
                 Ignored State: {ignored} (65530)\n"
            )
        };
        let closed = scanned(", 443/closed/tcp//https///", "filtered");
        assert!(matches!(
            scan_verdict((&closed, false), (&listed, true), asked),
            Answer::Refused(_)
        ));
        assert!(matches!(
            scan_verdict((&scanned("", "closed"), false), (&listed, true), asked),
            Answer::Refused(_)
        ));
        let filtered = scanned(", 443/filtered/tcp//https///", "closed");
        assert!(matches!(
            scan_verdict((&filtered, false), (&listed, true), asked),
            Answer::Silent(_)
        ));
        assert!(matches!(
            scan_verdict((&scanned("", "filtered"), false), (&listed, true), asked),
            Answer::Silent(_)
        ));
        // One turned away and one unanswered, or one missing and another
        // answering: another answer.
        assert!(matches!(
            scan_verdict(
                (&scanned(", 443/closed/tcp//https///", "filtered"), false),
                (&["tcp/22", "tcp/443", "tcp/80"], true),
                asked
            ),
            Answer::Failed(_)
        ));
        assert!(matches!(
            scan_verdict(
                (&scanned(", 80/open/tcp//http///", "filtered"), false),
                (&listed, true),
                asked
            ),
            Answer::Failed(_)
        ));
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

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn every_protocol_is_scanned_on_the_clock_the_prober_keeps() {
        // Requirement: TR-03148-P's scan of the internet layer, on either
        // clock. Technique: example-based. Oracle: nmap's documented
        // options.
        let real = nmap_protocols("198.18.0.10", false);
        assert_eq!(
            real,
            [
                "nmap",
                "-n",
                "-Pn",
                "-sO",
                "--max-retries",
                "1",
                "--min-rate",
                "1000",
                "--host-timeout",
                "5m",
                "-oG",
                "-",
                "198.18.0.10"
            ]
        );
        let emulated = nmap_protocols("198.18.0.10", true);
        assert_eq!(emulated[3..6], ["-sO", "--min-rtt-timeout", "2s"]);
        assert_eq!(emulated[6..], real[4..]);
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn what_answers_a_protocol_scan_is_every_state_but_silence() {
        // Technique: partition of nmap's states of a protocol scan, as
        // nmap 7.95 greps them. Oracle:
        // nmap's documentation of `-sO`: open, closed (protocol
        // unreachable) and filtered (another unreachable) each came back;
        // open|filtered is silence.
        let uplink = "# Nmap 7.95 scan initiated\n\
            Host: 198.18.0.10 ()\tStatus: Up\n\
            Host: 198.18.0.10 ()\tProtocols: \tIgnored State: open|filtered (256)\n\
            # Nmap done\n";
        assert_eq!(protocols_answering(uplink), Ok(Vec::new()));
        let served = "Host: 192.168.10.1 ()\tProtocols: 1/open/icmp/, 2/filtered/igmp/, \
            253/closed/experimental/, 47/open|filtered/gre/\tIgnored State: open|filtered \
            (252)\n";
        assert_eq!(
            protocols_answering(served),
            Ok(vec![
                (1, "icmp".to_owned()),
                (2, "igmp".to_owned()),
                (253, "experimental".to_owned())
            ])
        );
        // Every protocol answering alike, which nmap leaves unlisted: said.
        assert_eq!(
            protocols_answering("Host: 10.0.0.1 ()\tProtocols: \tIgnored State: closed (256)\n"),
            Err("nmap left protocols unlisted that answer: closed (256)".to_owned())
        );
        // No line of the protocols, or an entry that is none.
        assert!(
            protocols_answering("Host: 10.0.0.1 ()\tStatus: Down\n")
                .is_err_and(|why| why.starts_with("nmap said nothing of the protocols: "))
        );
        assert_eq!(
            protocols_answering("Host: 10.0.0.1 ()\tProtocols: icmp/open\n"),
            Err("\"icmp/open\" is no protocol nmap lists".to_owned())
        );
    }

    /// Verifies: M3.384. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_protocols_that_answer_are_held_to_the_claim_s_beside_tcp_and_udp() {
        // Technique: decision table -- the protocols wanted, and those
        // that answered with and without TCP and UDP. Oracle: the claim's
        // row in docs/boot/testd.md.
        let asked = "at 192.168.10.1 from private";
        let icmp = (1, "icmp".to_owned());
        let tcp = (6, "tcp".to_owned());
        let udp = (17, "udp".to_owned());
        let experimental = (253, "experimental".to_owned());
        assert_eq!(
            protocols_verdict(&[icmp.clone(), tcp.clone(), udp], "1", asked),
            Answer::Ok(value("1/icmp"))
        );
        assert_eq!(
            protocols_verdict(&[], "-", asked),
            Answer::Ok(value("none"))
        );
        assert_eq!(
            protocols_verdict(&[tcp], "-", asked),
            Answer::Ok(value("none")),
            "TCP is its ports' scan's"
        );
        assert_eq!(
            protocols_verdict(&[icmp.clone(), experimental], "1", asked),
            Answer::Failed(
                "1/icmp, 253/experimental answer at 192.168.10.1 from private, where 1 are to"
                    .to_owned()
            )
        );
        assert_eq!(
            protocols_verdict(&[icmp], "-", asked),
            Answer::Failed(
                "1/icmp answer at 192.168.10.1 from private, where none are to".to_owned()
            )
        );
        assert_eq!(
            protocols_verdict(&[], "1", asked),
            Answer::Failed("none answer at 192.168.10.1 from private, where 1 are to".to_owned())
        );
        assert_eq!(
            protocols_verdict(&[], "icmp", asked),
            Answer::Failed("not asked: \"icmp\" is no list of protocols".to_owned())
        );
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_protocols_are_scanned_from_the_network_asked_at_the_machine_s_address_there() {
        // Technique: equivalence partitions -- a wire the prober stands
        // on, the machine's address there known (scanned in the side's
        // namespace at that address, and judged by what nmap printed); a
        // network it stands on nowhere; a scan that failed. Oracle:
        // docs/boot/testd.md's `protocols` row.
        let mut prober = standing(vec![Side {
            network: Network {
                name: "private".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe1".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        let asked = std::cell::RefCell::new(Vec::new());
        let answering = |argv: &[&str]| -> Result<String, String> {
            asked.borrow_mut().push(argv.join(" "));
            Ok(
                "Host: 192.168.10.1 ()\tProtocols: 1/open/icmp/, 6/open/tcp/\tIgnored State: \
                open|filtered (254)\n"
                    .to_owned(),
            )
        };
        assert_eq!(
            prober.protocols_answered("private", "1", &answering),
            Answer::Ok(value("1/icmp"))
        );
        assert_eq!(
            *asked.borrow(),
            [format!(
                "ip netns exec probe1 {}",
                nmap_protocols("192.168.10.1", crate::probe::clock::emulated()).join(" ")
            )]
        );
        assert_eq!(
            prober.protocols_answered("private", "-", &answering),
            Answer::Failed(
                "1/icmp answer at 192.168.10.1 from private, where none are to".to_owned()
            )
        );
        assert_eq!(
            prober.protocols_answered("uplink", "-", &answering),
            Answer::Failed("not asked: no wire is on uplink".to_owned())
        );
        assert_eq!(
            asked.borrow().len(),
            2,
            "a network stood on nowhere is not scanned"
        );
        let failing = |_: &[&str]| -> Result<String, String> { Err("nmap failed: no".to_owned()) };
        assert_eq!(
            prober.protocols_answered("private", "1", &failing),
            Answer::Failed("nmap failed: no".to_owned())
        );
        let unread = |_: &[&str]| -> Result<String, String> { Ok(String::new()) };
        assert_eq!(
            prober.protocols_answered("private", "1", &unread),
            Answer::Failed("nmap said nothing of the protocols: ".to_owned())
        );
    }

    /// A machine of the test's own in a network namespace of its own, its
    /// ruleset atomos's in what the claim asks of it -- nothing in but an
    /// echo -- scanned as the prober scans it (`$@`, after the directory
    /// the scans are written to), then broken as the `protocols` breaker
    /// breaks it, protocol 253 let in ahead of the rules, and scanned again.
    const GUARDED: &str = r#"
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
out="$1"; shift
ip link set lo up
nft -f - <<'RULES'
table inet atomos {
    chain input {
        type filter hook input priority filter; policy drop;
        icmp type echo-request accept
    }
}
RULES
"$@" > "$out/guarded"
nft insert rule inet atomos input iifname lo meta l4proto 253 accept
"$@" > "$out/broken"
"#;

    /// Verifies: M3.384. Technique: scenario. Oracle: observation.
    #[test]
    #[ignore = "an oracle: needs unshare, ip, nft and nmap, and the mechanism stage runs it"]
    fn the_protocols_that_answer_are_read_as_nmap_finds_them_guarded_and_broken() {
        // Oracle: nmap 7.95's own scan of every protocol, as the prober's
        // arguments ask it, against the kernel's answers -- an echo
        // answered, every protocol dropped silent, and one let in told
        // unreachable.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let out = temporary.path();
        let mut argv = vec![
            "--user",
            "--map-root-user",
            "--net",
            "--fork",
            "--kill-child",
            "timeout",
        ];
        let seconds = atomos_testkit::timeout::Timeout::Start
            .duration()
            .as_secs()
            .to_string();
        argv.extend([seconds.as_str(), "sh", "-c", GUARDED, "sh"]);
        let directory = out.to_string_lossy();
        argv.push(&directory);
        argv.extend(nmap_protocols("127.0.0.1", false));
        let ran = atomos_testkit::run::command("unshare")
            .args(&argv)
            .output()
            .expect("unshare runs");
        assert!(
            ran.status.success(),
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        let read = |name: &str| {
            let said = std::fs::read_to_string(out.join(name)).expect("nmap's findings");
            protocols_answering(&said).unwrap_or_else(|why| panic!("{name}: {why}"))
        };
        let numbers = |answering: &[(u8, String)]| -> Vec<u8> {
            answering.iter().map(|(number, _)| *number).collect()
        };
        let guarded = read("guarded");
        assert_eq!(numbers(&guarded), [1], "{guarded:?}");
        assert_eq!(
            protocols_verdict(&guarded, "1", "at 127.0.0.1"),
            Answer::Ok(value("1/icmp"))
        );
        let broken = read("broken");
        assert_eq!(numbers(&broken), [1, 253], "{broken:?}");
        assert!(protocols_verdict(&broken, "1", "at 127.0.0.1").fails());
    }

    /// Verifies: M3.384. Technique: partition. Oracle: observation.
    #[test]
    fn a_scan_is_what_its_program_printed_or_why_it_failed() {
        // Technique: one program that works and one that fails. Oracle:
        // the exit statuses of true(1) and false(1).
        assert_eq!(scanning(&["true"]), Ok(String::new()));
        assert_eq!(scanning(&["false"]), Err("nmap failed: ".to_owned()));
        assert!(scanning(&[]).is_err(), "a scan of no program");
    }

    #[test]
    fn a_port_is_open_when_nmap_says_open_and_nothing_else() {
        let line = |state: &str, protocol: &str| {
            format!(
                "# Nmap 7.95 scan\nHost: 10.0.0.1 ()\tStatus: Up\nHost: 10.0.0.1 ()\tPorts: 22/{state}/{protocol}//ssh///\n"
            )
        };
        assert_eq!(
            open_in(&line("open", "tcp"), 22, "tcp"),
            Ok(Reached::Answered)
        );
        // Not open: turned away where something said no, unanswered where
        // nothing said anything.
        assert_eq!(
            open_in(&line("closed", "tcp"), 22, "tcp"),
            Ok(Reached::TurnedAway)
        );
        for state in ["filtered", "open|filtered"] {
            assert_eq!(
                open_in(&line(state, "tcp"), 22, "tcp"),
                Ok(Reached::Unanswered),
                "{state}"
            );
        }
        // Another port, or the other protocol, is not this one.
        assert!(open_in(&line("open", "tcp"), 23, "tcp").is_err());
        assert!(open_in(&line("open", "udp"), 22, "tcp").is_err());
        assert!(open_in("# Nmap done: 1 IP address (0 hosts up)", 22, "tcp").is_err());
        // Several ports on one line.
        let several = "Host: 10.0.0.1 ()\tPorts: 53/closed/udp//domain///, 123/open/udp//ntp///\n";
        assert_eq!(open_in(several, 123, "udp"), Ok(Reached::Answered));
        assert_eq!(open_in(several, 53, "udp"), Ok(Reached::TurnedAway));
    }
}

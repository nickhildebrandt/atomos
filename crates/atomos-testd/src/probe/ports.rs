// SPDX-License-Identifier: Apache-2.0

//! Which ports answer: how nmap is asked, what it printed, and a port asked from
//! a network's wire.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};

use super::clock::emulated;
use super::crossing::echoed;
use super::{Asked, PATIENCE, Prober};
use crate::answer::{Answer, Ran, Unran, output_within, value};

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
pub(crate) fn open_in(greppable: &str, asked: Port) -> Result<Reached, String> {
    let (port, protocol) = (asked.number, asked.protocol.word());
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
const DHCP: Port = Port::udp(67);

/// What nmap is asked to scan, as its `-p` says it: every TCP port, and of
/// UDP the ports `listed` names and those [`UDP_SCANNED`] adds -- but not
/// DHCP's, which is not asked of a scanner ([`DHCP`]).
fn scan_spec(listed: &[Port]) -> String {
    let mut udp: Vec<u16> = listed
        .iter()
        .filter(|port| port.protocol == Protocol::Udp && **port != DHCP)
        .map(|port| port.number.get())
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
    (listed, should): (&[Port], bool),
    asked: &str,
) -> Answer {
    let mut open = open_ports(greppable);
    if dhcp {
        open.push(DHCP.written());
        open.sort();
    }
    if should {
        let mut wanted: Vec<String> = listed.iter().map(|port| port.written()).collect();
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
                if **port == DHCP.written() {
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
            .map(|port| port.written())
            .filter(|port| open.contains(port))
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

/// How nmap is asked whether `port` answers at
/// `target`, each probe waited for on the clock the prober keeps
/// ([`waits`]): asked three times, by connecting for TCP's -- one port
/// holds one socket -- and given up on after twenty seconds of nmap's
/// clock, which hold three waits of two seconds on the virtual clock and the
/// backing off between them.
pub(super) fn reaching(port: Port, target: Ipv4Addr, emulated: bool) -> Vec<String> {
    let scan = match port.protocol {
        Protocol::Tcp => "-sT",
        Protocol::Udp => "-sU",
    };
    let mut argv = vec!["nmap", "-n", "-Pn", scan];
    argv.extend(waits(emulated));
    let (number, target) = (port.number.to_string(), target.to_string());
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
    argv.into_iter().map(str::to_owned).collect()
}

/// What `port` (`tcp/22`) met where nmap's greppable output does not say it
/// is open: the state of its own entry, or of the ports it left unlisted
/// (`Ignored State: filtered (65530)`) -- none where it says neither.
fn unopened(greppable: &str, port: &str) -> Option<Reached> {
    let reached = if let Ok(reached) = open_in(greppable, Port::read(port)?) {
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
    /// `namespace` -- or an echo -- or, where it could not
    /// be asked, the claim's failure: nmap killed at its patience is no
    /// answer.
    pub(super) fn reachable(
        namespace: &str,
        address: Ipv4Addr,
        asked: Asked,
    ) -> Result<Reached, Answer> {
        let port = match asked {
            Asked::Port(port) => port,
            Asked::Echo => return Ok(echoed(namespace, address).into()),
        };
        let reached = reaching(port, address, emulated());
        let mut argv = vec!["ip", "netns", "exec", namespace];
        argv.extend(reached.iter().map(String::as_str));
        let ran = output_within(&argv, PATIENCE)?;
        let said = ran.said.trim();
        if !ran.worked {
            return Err(Answer::Failed(format!("{}: {said}", argv.join(" "))));
        }
        open_in(&ran.printed, port).map_err(Answer::Failed)
    }

    /// Whether `asked` -- a port, an echo -- answers at the machine's
    /// address on `on`, asked from `network`, and whether it should -- asked
    /// `afresh` where DHCP's would otherwise be answered from the lease the
    /// prober took.
    pub(super) fn approached(
        &self,
        (network, on): (&str, &str),
        asked: Asked,
        should: bool,
        afresh: bool,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        // DHCP is asked as a client asks: whether the machine's server
        // hands the prober an address on the network it runs.
        let reached = if asked == Asked::Port(DHCP) && network == on {
            let answered = self.dhcp_answers(network, address, &from.namespace, afresh);
            Ok(answered.into())
        } else {
            Self::reachable(&from.namespace, address, asked)
        };
        port_answered((asked, address, network), reached, should)
    }

    /// Whether the ports that answer at the machine's address on `on`, asked
    /// from `network` -- every TCP port, the UDP ones a scanner can tell,
    /// and DHCP's where the prober stood on `network` as the machine's
    /// client, asked as a client asks -- are `ports` and no others, or,
    /// where not `should`, none of them. DHCP's is answered as
    /// [`Prober::dhcp_answers`] answers it, `afresh` where asked so; nmap
    /// run by `scan` ([`Scan`]).
    pub(super) fn scanned(
        &self,
        (network, on): (&str, &str),
        ports: &[Port],
        (should, afresh): (bool, bool),
        scan: Scan<'_>,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let spec = scan_spec(ports);
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_scanning(true, &spec, &target, emulated()));
        let printed = match nmap_printed(scan(&argv, SCANNING)) {
            Ok(printed) => printed,
            Err(failed) => return failed,
        };
        // A DHCP server answers a client on its own link alone, and the
        // prober asks it where it stood there as one -- never beside the
        // scan otherwise, whose wire a client of its own would share.
        let dhcp = network == on && self.dhcp_answers(network, address, &from.namespace, afresh);
        scan_verdict(
            (&printed, dhcp),
            (ports, should),
            &format!("at {address} from {network}"),
        )
    }
}

/// The answer to whether `port` at `address`, asked from `network`,
/// answered as it `should`, by what it met -- `reached`, or the answer of an
/// asking that could not be made: where it held, whether it answers is its
/// raw answer; where it should and did not, refused where it was turned
/// away and no answer where nothing came back; where it should not and did,
/// another answer (M3.226).
fn port_answered(
    (asked, address, network): (Asked, Ipv4Addr, &str),
    reached: Result<Reached, Answer>,
    should: bool,
) -> Answer {
    let asked = format!("{asked} at {address}");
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

/// What runs nmap within its bound and says how it ended:
/// [`crate::answer::output_within`], or a test's stand-in.
pub(super) type Scan<'a> = &'a dyn Fn(&[&str], Duration) -> Result<Ran, Unran>;

/// What nmap printed where its run `scanned` worked; where it failed, or
/// could not be run or ended in its time, the claim failed, saying why.
fn nmap_printed(scanned: Result<Ran, Unran>) -> Result<String, Answer> {
    match scanned {
        Ok(ran) if ran.worked => Ok(ran.printed),
        Ok(ran) => Err(Answer::Failed(format!("nmap failed: {}", ran.said.trim()))),
        Err(why) => Err(why.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_port::Port;

    use super::super::Asked;
    use super::{
        Reached, nmap_printed, nmap_scanning, open_in, open_ports, port_answered, reaching,
        scan_spec, scan_verdict, unopened,
    };
    use crate::answer::{Answer, Ran, Unran, value};

    /// The ports `written` names, as a claim writes them.
    fn ports(written: &[&str]) -> Vec<Port> {
        written
            .iter()
            .map(|port| Port::read(port).expect("a port"))
            .collect()
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `port-open`
    /// and `port-closed`. Technique: decision table of whether the port
    /// should answer and whether it did, and an asking that failed. Oracle:
    /// docs/boot/testd.md ("What it says") -- a held answer carries whether
    /// it answers; a failed one names the port, the address and the network.
    #[test]
    fn whether_a_port_answers_is_said_and_held_to_whether_it_should() {
        let at = |reached, should| {
            port_answered(
                (
                    Asked::Port(Port::tcp(22)),
                    Ipv4Addr::new(192, 168, 10, 1),
                    "lan",
                ),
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
        // An echo is held to the same table.
        let echo = |reached, should| {
            port_answered(
                (Asked::Echo, Ipv4Addr::new(10, 1, 0, 1), "wan"),
                reached,
                should,
            )
        };
        assert_eq!(
            echo(Ok(Reached::Unanswered), false),
            Answer::Ok(value("does not answer"))
        );
        assert_eq!(
            echo(Ok(Reached::Unanswered), true),
            Answer::Silent("icmp at 10.1.0.1 does not answer from wan".to_owned())
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A scan's ports are read from what nmap printed only where its run
    /// worked; one that failed fails the claim with what nmap said, and
    /// one that could not be run, or did not end in its time, with why --
    /// no answer where it did not end ([`crate::answer::Unran`]).
    ///
    /// The cases: a run that worked; one that failed, having printed
    /// before it complained; one that could not be run.
    ///
    /// Decided by: `nmap_printed`'s three arms; and `Prober::scanned`,
    /// which says nmap's failure as the claim's and asks nothing more.
    #[test]
    fn a_scan_is_read_only_where_nmap_worked_and_failed_with_what_it_said() {
        let prober = crate::probe::tests::beside_on_lab();
        let asked = std::cell::RefCell::new(Vec::new());
        let scan = |argv: &[&str], _: std::time::Duration| {
            asked.borrow_mut().push(argv.join(" "));
            Err(Unran::Unanswered(
                "nmap did not end within 360 s".to_owned(),
            ))
        };
        assert_eq!(
            prober.scanned(("lab", "lab"), &[Port::tcp(22)], (true, false), &scan),
            Answer::Silent("nmap did not end within 360 s".to_owned())
        );
        let asked = asked.into_inner();
        assert!(
            asked.len() == 1 && asked[0].contains(" nmap ") && asked[0].ends_with(" 10.9.0.20"),
            "{asked:?}"
        );
        let printed = "Host: 192.0.2.1 ()\tPorts: 22/open/tcp//ssh///\n";
        assert_eq!(
            nmap_printed(Ok(Ran::stood_in(true, printed, ""))),
            Ok(printed.to_owned())
        );
        assert_eq!(
            nmap_printed(Ok(Ran::stood_in(
                false,
                "Starting Nmap\n",
                "Failed to resolve \"nowhere\".\n"
            ))),
            Err(Answer::Failed(
                "nmap failed: Starting Nmap\nFailed to resolve \"nowhere\".".to_owned()
            ))
        );
        assert_eq!(
            nmap_printed(Err(Unran::Unanswered(
                "nmap did not end within 300 s".to_owned()
            ))),
            Err(Answer::Silent("nmap did not end within 300 s".to_owned()))
        );
        assert_eq!(
            nmap_printed(Err(Unran::Unstarted(
                "nmap could not be started".to_owned()
            ))),
            Err(Answer::Failed("nmap could not be started".to_owned()))
        );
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
        let real = reaching(Port::tcp(443), target, false);
        assert_eq!(real[..4], ["nmap", "-n", "-Pn", "-sT"]);
        assert_eq!(real[4..], asked);
        // The virtual clock: by connecting still, each probe waited for two
        // seconds at the least -- the scan's waits, for one port.
        let emulated = reaching(Port::tcp(443), target, true);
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
        let udp = reaching(Port::udp(443), target, true);
        assert_eq!(udp[3..6], ["-sU", "--min-rtt-timeout", "2s"]);
        assert_eq!(udp[6..], asked);
        let udp = reaching(Port::udp(443), target, false);
        assert_eq!(udp[3..], [&["-sU"][..], &asked[..]].concat());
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
            scan_spec(&ports(&["tcp/22", "udp/67", "udp/53", "udp/5000"])),
            "T:1-65535,U:53,69,123,137,138,161,500,514,520,1194,1900,4500,5000,5060,5351,\
             5353,11211,51820"
        );
        assert_eq!(scan_spec(&[]), scan_spec(&ports(&["udp/67"])));
    }

    #[test]
    fn dhcp_answers_a_scan_where_the_machine_s_server_answers() {
        let found = "Host: 192.168.10.1 ()\tPorts: 22/open/tcp//ssh///, 53/open/udp//domain///\t\
                     Ignored State: filtered (65547)\n";
        let asked = "at 192.168.10.1 from lan";
        let listed = ports(&["tcp/22", "udp/53", "udp/67"]);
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
            scan_verdict((found, true), (&ports(&["tcp/22", "udp/53"]), true), asked),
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
            scan_verdict(
                (found, true),
                (&ports(&["udp/67", "tcp/443"]), false),
                asked
            ),
            Answer::Failed("udp/67 answer at 192.168.10.1 from lan".to_owned())
        );
        assert_eq!(
            scan_verdict(
                (found, false),
                (&ports(&["udp/67", "tcp/443"]), false),
                asked
            ),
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
        let listed = ports(&["tcp/22", "tcp/443"]);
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
                (&ports(&["tcp/22", "tcp/443", "tcp/80"]), true),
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

    #[test]
    fn a_port_is_open_when_nmap_says_open_and_nothing_else() {
        let line = |state: &str, protocol: &str| {
            format!(
                "# Nmap 7.95 scan\nHost: 10.0.0.1 ()\tStatus: Up\nHost: 10.0.0.1 ()\tPorts: 22/{state}/{protocol}//ssh///\n"
            )
        };
        assert_eq!(
            open_in(&line("open", "tcp"), Port::tcp(22)),
            Ok(Reached::Answered)
        );
        // Not open: turned away where something said no, unanswered where
        // nothing said anything.
        assert_eq!(
            open_in(&line("closed", "tcp"), Port::tcp(22)),
            Ok(Reached::TurnedAway)
        );
        for state in ["filtered", "open|filtered"] {
            assert_eq!(
                open_in(&line(state, "tcp"), Port::tcp(22)),
                Ok(Reached::Unanswered),
                "{state}"
            );
        }
        // Another port, or the other protocol, is not this one.
        assert!(open_in(&line("open", "tcp"), Port::tcp(23)).is_err());
        assert!(open_in(&line("open", "udp"), Port::tcp(22)).is_err());
        assert!(open_in("# Nmap done: 1 IP address (0 hosts up)", Port::tcp(22)).is_err());
        // Several ports on one line.
        let several = "Host: 10.0.0.1 ()\tPorts: 53/closed/udp//domain///, 123/open/udp//ntp///\n";
        assert_eq!(open_in(several, Port::udp(123)), Ok(Reached::Answered));
        assert_eq!(open_in(several, Port::udp(53)), Ok(Reached::TurnedAway));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Handshakes from forged sources, sent as an attacker sends them, against
//! the firewall's guards: a flood of SYNs that the kernel's SYN proxy
//! answers in a real client's stead (`synproxied`), and below whose
//! threshold a listening socket answers an honest SYN itself, announcing
//! the proxy's window scale (`window-scaled`); a SYN whose source is an
//! address of another network of the machine's (`unspoofed`); one whose
//! source no internet sender has (`bogon-refused`); and one from afar to a
//! way out of several, answered by it (`answered-afar`) -- the
//! specification's rows of each (docs/boot/testd.md).
//!
//! Each SYN is made by hand ([`atomos_testd::segment`]) and sent on a raw
//! socket, whose packet says its own source, and what answers it is seen
//! on a packet socket, which the kernel hands every IPv4 packet as it
//! arrives on a card of its namespace's: this daemon again, inside a
//! network's namespace, as `send-syn`, `watch-segments` and `flood-syns`.
//! Both need `CAP_NET_RAW`, which the prober has; every wait is `poll`'s,
//! with what is left of its bound, never a socket's timeout (§5d rule 38).

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketType, Waiting, eth, ipproto, sockopt};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testd::segment::{self, Segment};

use super::dhcp::Runner;
use super::{Prober, Side, Stand, itself, run};
use crate::answer::{Answer, value};

/// How long what answers a SYN is waited for, once it is sent: a machine on
/// the next wire answers within a millisecond, and the first time it sends
/// its answer again is a second later.
pub(crate) const ANSWERED_WITHIN: Duration = Duration::from_secs(3);

/// The claim's flood (docs/boot/testd.md, `synproxied`): five seconds of
/// forged SYNs at 10,000 a second, and ten connections of a real client's
/// while it lasts, about 300 ms apart, each made within three seconds; what
/// answers is watched for until [`ANSWERED_WITHIN`] after the five seconds.
///
/// The rate is fixed, not as fast as a thread sends: unpaced, a prober
/// under QEMU sent 154,000 a second, which a machine under QEMU on a loaded
/// host could take only a third of, so its card dropped an honest SYN with
/// the forged ones, and the claim measured the host, not the proxy. 10,000 a
/// second is still about 150 times a port's threshold, and five seconds of
/// it 50,000 SYNs -- six times the most a flood may leave in a table of
/// 131,072 ([`atomos_config::filtering::FLOOD_SHARE`]), so the table's count
/// tells a proxy from none. What a machine takes at most is G7's
/// measurement, not a claim's.
pub(crate) const FLOOD: Flood = Flood {
    lasting: Duration::from_secs(5),
    rate: 10_000,
    connections: 10,
    apart: Duration::from_millis(300),
    within: Duration::from_secs(3),
    answered_within: ANSWERED_WITHIN,
    clients: FLOOD_CLIENTS,
};

/// The first address the flood's connections are made from, one each,
/// 5.1.255.81 to 5.1.255.90 for [`FLOOD`], which the prober holds on its
/// wire for the flood's while: a guard that counts what one address begins
/// -- SSH's, five attempts at once and thirty a minute (§12) -- drops the
/// SYN the proxy sends the server in a client's stead once that address
/// has spent its allowance. Of the internet's, globally reachable and of no
/// network the test world has, apart from [`AFAR`]; no forged SYN is sent
/// from one ([`forgery`]).
const FLOOD_CLIENTS: Ipv4Addr = Ipv4Addr::new(5, 1, 255, 81);

/// The largest window scale there is (RFC 7323, 2.3): a shift of 14, a
/// window of up to 2^30 bytes.
const LARGEST_SCALE: u8 = 14;

/// The source a SYN no internet sender has is sent from: of TEST-NET-1
/// (RFC 5737), which IANA's registry of special-purpose addresses lists as
/// reachable nowhere.
const BOGON: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);

/// The source a handshake from afar is sent from (`answered-afar`): an
/// address of the internet's, globally reachable and of no network the test
/// world has -- beyond the provider, where only the machine's default route
/// for the way out it arrived by leads.
const AFAR: Ipv4Addr = Ipv4Addr::new(5, 1, 255, 66);

/// The bytes one forged SYN is drawn from: its source's address and port,
/// and its sequence number.
const DRAWN: usize = 10;

/// How many forged SYNs are drawn at once, from one read of the kernel's
/// randomness.
const DRAWN_AT_ONCE: usize = 256;

/// The sequence number a SYN of `send-syn` begins at: nothing is ever sent
/// after it, so no other is needed.
const SEQUENCE: u32 = 1;

/// How a flood is sent, and how a client connects while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flood {
    /// How long forged SYNs are sent.
    lasting: Duration,
    /// How many are sent a second, evenly.
    rate: u64,
    /// How many connections the kernel's own client makes meanwhile.
    connections: u32,
    /// How long after the one before each begins.
    apart: Duration,
    /// How long each may take before it is none.
    within: Duration,
    /// How long after the flood what answers it is still watched for.
    answered_within: Duration,
    /// The first address its connections are made from ([`FLOOD_CLIENTS`]).
    clients: Ipv4Addr,
}

impl Flood {
    /// The address the connection `index` is made from: one of its own.
    fn connecting(&self, index: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.clients).saturating_add(index))
    }

    /// Every address its connections are made from: what the prober holds
    /// on its wire for the while.
    fn held(&self) -> Vec<Ipv4Addr> {
        (0..self.connections)
            .map(|index| self.connecting(index))
            .collect()
    }

    /// Whether `address` is one its connections are made from.
    fn holds(&self, address: Ipv4Addr) -> bool {
        let first = u32::from(self.clients);
        (first..first.saturating_add(self.connections)).contains(&u32::from(address))
    }
}

/// The SYN-ACKs a flood was answered with, as the prober's wire carried
/// them: how many offered a window of 0 -- the SYN proxy's, which can take
/// no data before the server's own connection exists -- and the scale the
/// first of them announced; and how many offered a window -- a listening
/// socket's, for a SYN below the proxy's threshold, which is tracked and
/// answered by the socket itself. A count is a least: what a full receive
/// buffer dropped is not in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct SynAcks {
    proxied: u64,
    scale: Option<u8>,
    listened: u64,
}

impl SynAcks {
    /// `answer` counted, where it is a SYN-ACK from `machine`.
    fn count(&mut self, answer: &Segment, machine: SocketAddrV4) {
        if answer.source != machine || !answer.is_syn_ack() {
            return;
        }
        if answer.window != 0 {
            self.listened += 1;
            return;
        }
        if self.proxied == 0 {
            self.scale = answer.scale;
        }
        self.proxied += 1;
    }
}

/// What a flood came to: how many of its client's connections were made,
/// how many forged SYNs were sent, how long that took, the SYN-ACKs that
/// answered, and when each connection was handed on to the server. Said by
/// `flood-syns` as six words: the three numbers, the time in microseconds;
/// the SYN proxy's SYN-ACKs and a listening socket's; and the scale of the
/// proxy's first, or `-` -- and a seventh where there were connections,
/// `handed:` and for each, in order, the milliseconds from its first SYN
/// until it was heard handed on ([`hand_on`]), or `-` where it was not
/// heard: not made, never handed on, or its hand-on dropped with what a
/// full receive buffer dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Flooded {
    connected: u32,
    sent: u64,
    took: Duration,
    answered: SynAcks,
    handed: Vec<Option<u64>>,
}

impl std::fmt::Display for Flooded {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let SynAcks {
            proxied,
            scale,
            listened,
        } = self.answered;
        let scale = scale.map_or_else(|| "-".to_owned(), |scale| scale.to_string());
        write!(
            out,
            "{} {} {} {proxied} {listened} {scale}",
            self.connected,
            self.sent,
            self.took.as_micros()
        )?;
        if self.handed.is_empty() {
            return Ok(());
        }
        let handed: Vec<String> = self
            .handed
            .iter()
            .map(|after| after.map_or_else(|| "-".to_owned(), |after| after.to_string()))
            .collect();
        write!(out, " handed:{}", handed.join(","))
    }
}

/// The milliseconds each connection was handed on after, as `flood-syns`
/// says them after `handed:`, `written` -- `-` for one not heard -- or none
/// where one is neither.
fn hand_ons(written: &str) -> Option<Vec<Option<u64>>> {
    written
        .split(',')
        .map(|after| match after {
            "-" => Some(None),
            after => after.parse().ok().map(Some),
        })
        .collect()
}

/// What `flood-syns` said, read back -- or why it is no count of
/// connections, SYNs, microseconds and SYN-ACKs with a scale.
fn flooded(printed: &str) -> Result<Flooded, String> {
    let unread = || {
        format!(
            "flood-syns said {:?}, which is no count of connections, SYNs, microseconds and \
             SYN-ACKs with a scale",
            printed.trim()
        )
    };
    let mut words: Vec<&str> = printed.split_whitespace().collect();
    let handed = match words.last().and_then(|last| last.strip_prefix("handed:")) {
        Some(written) => {
            let handed = hand_ons(written).ok_or_else(unread)?;
            words.pop();
            handed
        }
        None => Vec::new(),
    };
    let [connected, sent, micros, proxied, listened, scale] = words[..] else {
        return Err(unread());
    };
    let scale = match scale {
        "-" => Ok(None),
        number => number.parse().map(Some),
    };
    match (
        (connected.parse(), sent.parse(), micros.parse()),
        (proxied.parse(), listened.parse(), scale),
    ) {
        ((Ok(connected), Ok(sent), Ok(micros)), (Ok(proxied), Ok(listened), Ok(scale))) => {
            Ok(Flooded {
                connected,
                sent,
                took: Duration::from_micros(micros),
                answered: SynAcks {
                    proxied,
                    scale,
                    listened,
                },
                handed,
            })
        }
        _ => Err(unread()),
    }
}

/// The window scale a claim names, `written`: a shift of 0 to
/// [`LARGEST_SCALE`] -- or why it is none.
fn window_scale(written: &str) -> Result<u8, String> {
    written
        .parse()
        .ok()
        .filter(|scale| *scale <= LARGEST_SCALE)
        .ok_or_else(|| format!("{written} is no window scale, 0 to {LARGEST_SCALE}"))
}

/// What `watch-segments` said it saw, read back: the segment, or none --
/// or why what it said is neither.
fn seen(printed: &str) -> Result<Option<Segment>, String> {
    let printed = printed.trim();
    if printed == "none" {
        return Ok(None);
    }
    let unread = |why: String| format!("watch-segments said {printed:?}: {why}");
    let packet = atomos_hexadecimal::decode::<Vec<u8>>(printed)
        .map_err(|error| unread(atomos_error::said(&error)))?;
    segment::read(&packet)
        .map(Some)
        .map_err(|error| unread(atomos_error::said(&error)))
}

/// A port a SYN of the prober's own is sent from, by the moment it is
/// chosen at: from 1024 up, below the ports Linux's own clients take
/// (32768 and up), the next one free for a second SYN -- and another each
/// time a claim is asked again, so that a late answer to the last is never
/// taken for this one's.
pub(super) fn source_port(at: SystemTime) -> u16 {
    let nanoseconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    1024 + u16::try_from(nanoseconds % 30_000).unwrap_or(0)
}

/// The command that sees what answers a SYN from `source` to `machine`:
/// this daemon, `program`, watching in `watcher`'s namespace, which sends
/// the SYN from `sender`'s once it watches.
fn watching(
    program: &str,
    (watcher, sender): (&str, &str),
    source: SocketAddrV4,
    machine: SocketAddrV4,
) -> Vec<String> {
    let mut argv: Vec<String> = ["ip", "netns", "exec", watcher, program, "watch-segments"]
        .map(str::to_owned)
        .to_vec();
    argv.extend([source.ip().to_string(), source.port().to_string()]);
    if sender != watcher {
        argv.extend(["ip", "netns", "exec", sender].map(str::to_owned));
    }
    argv.extend([program.to_owned(), "send-syn".to_owned()]);
    argv.extend([source.ip().to_string(), source.port().to_string()]);
    argv.extend([machine.ip().to_string(), machine.port().to_string()]);
    argv
}

/// What answered the SYN [`watching`] sends, asked by `runner`.
fn answered(runner: Runner<'_>, argv: &[String]) -> Result<Option<Segment>, String> {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    runner(&argv).and_then(|printed| seen(&printed))
}

/// Whether the claim's flood held: answered by the SYN proxy -- a SYN-ACK
/// of window 0 seen, which cannot take data before the server's connection
/// exists, where a listening socket offers its receive window -- announcing
/// the window scale `scale`, and every connection made, with forged SYNs
/// sent.
fn synproxy_held(machine: SocketAddrV4, flooded: Flooded, scale: u8) -> Answer {
    let mut wrong = Vec::new();
    let SynAcks {
        proxied,
        scale: announced,
        listened,
    } = flooded.answered;
    match (proxied, announced) {
        (0, _) => wrong.push(
            "no SYN-ACK of window 0 was seen: the SYN proxy did not answer under the flood"
                .to_owned(),
        ),
        (_, Some(announced)) if announced == scale => {}
        (_, Some(announced)) => wrong.push(format!(
            "the SYN proxy announces a window scale of {announced}, not {scale}"
        )),
        (_, None) => wrong.push(format!(
            "the SYN proxy announces no window scale, not {scale}"
        )),
    }
    if flooded.connected < FLOOD.connections {
        wrong.push(format!(
            "{} of {} connections were made during the flood",
            flooded.connected, FLOOD.connections
        ));
    }
    if flooded.sent == 0 {
        wrong.push("no forged SYN could be sent".to_owned());
    }
    if wrong.is_empty() {
        // What `flood-syns` said, its six words and the hand-ons.
        return Answer::Ok(value(flooded.to_string()));
    }
    // When each connection was handed on is said, never judged: here the
    // SYN proxy answers with a window of none, and a connection whose last
    // ACK was lost is never handed on (measurement 0354).
    let handed = flooded
        .to_string()
        .split_whitespace()
        .find_map(|word| word.strip_prefix("handed:").map(str::to_owned))
        .map_or_else(String::new, |handed| {
            format!("; each connection was handed on after {handed} ms")
        });
    Answer::Failed(format!(
        "tcp/{} at {}: {}; {} forged SYNs were sent in {:.1} s, and {proxied} SYN-ACKs of the \
         SYN proxy's and {listened} of a listening socket's were seen{handed}",
        machine.port(),
        machine.ip(),
        wrong.join("; "),
        flooded.sent,
        flooded.took.as_secs_f64()
    ))
}

impl Prober {
    /// Where the prober stands on `network`, its own address there, the
    /// machine's at the port `written`, and this daemon, which runs there --
    /// or why it cannot ask from there.
    fn facing(
        &self,
        network: &str,
        written: &str,
    ) -> Result<(&Side, Ipv4Addr, SocketAddrV4, String), String> {
        let (side, machine) = self.approach(network, network)?;
        let Some(own) = self.own.get(network).copied() else {
            return Err(format!("the prober has no address of its own on {network}"));
        };
        let Some(port) = written
            .strip_prefix("tcp/")
            .and_then(|number| number.parse().ok())
        else {
            return Err(format!("{written} is no TCP port"));
        };
        Ok((side, own, SocketAddrV4::new(machine, port), itself()?))
    }

    /// Whether the port at the machine's address on `network` answers an
    /// honest SYN, from the prober's own address there at port `from` --
    /// as a control, so that a port that answers nothing never passes a
    /// claim that a forged SYN is not answered.
    fn honest(
        runner: Runner<'_>,
        (program, namespace): (&str, &str),
        own: SocketAddrV4,
        machine: SocketAddrV4,
    ) -> Result<(), String> {
        let argv = watching(program, (namespace, namespace), own, machine);
        match answered(runner, &argv)? {
            Some(_) => Ok(()),
            None => Err(format!(
                "tcp/{} at {} did not answer an honest SYN from {}",
                machine.port(),
                machine.ip(),
                own.ip()
            )),
        }
    }

    /// Whether the machine, at `port` of its address on `network`, answers
    /// a flood of forged SYNs through its SYN proxy, announcing the window
    /// scale `scale`, and the flood keeps no real client out -- asked by
    /// `runner`. Under no flood a listening socket answers
    /// (`window-scaled`), so the proxy is seen in what answers the flood.
    pub(super) fn synproxied(
        &self,
        network: &str,
        port: &str,
        scale: &str,
        runner: Runner<'_>,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let scale = match window_scale(scale) {
            Ok(scale) => scale,
            Err(why) => return unasked(why),
        };
        let (side, own, machine, program) = match self.facing(network, port) {
            Ok(facing) => facing,
            Err(why) => return unasked(why),
        };
        let namespace = side.namespace.as_str();
        let (own, address, number) = (
            own.to_string(),
            machine.ip().to_string(),
            machine.port().to_string(),
        );
        let flood = [
            "ip",
            "netns",
            "exec",
            namespace,
            &program,
            "flood-syns",
            &own,
            &address,
            &number,
        ];
        let held: Vec<String> = FLOOD
            .held()
            .iter()
            .map(|address| format!("{address}/32"))
            .collect();
        if let Err(why) = holding(runner, namespace, &held, "replace") {
            // Whatever was held before the refusal is taken away again.
            let _ = holding(runner, namespace, &held, "del");
            return unasked(why);
        }
        let came = runner(&flood).and_then(|printed| flooded(&printed));
        match (came, holding(runner, namespace, &held, "del")) {
            (_, Err(why)) => Answer::Failed(format!(
                "the flood's connections' addresses could not be taken off the prober's wire on \
                 {network} again: {why}"
            )),
            (Ok(flooded), Ok(())) => synproxy_held(machine, flooded, scale),
            (Err(why), Ok(())) => Answer::Failed(why),
        }
    }

    /// Whether the machine, at `port` of its address on `network`, answers
    /// an honest SYN under no flood by a listening socket -- below the SYN
    /// proxy's threshold the SYN is tracked, and the socket answers it with
    /// its receive window, where the proxy offers none -- announcing the
    /// window scale `scale`, the proxy's: the proxy does not rewrite the
    /// server's scale, so a connection it hands over would read its windows
    /// wrong. Asked by `runner`, from port `from`.
    pub(super) fn window_scaled(
        &self,
        network: &str,
        port: &str,
        scale: &str,
        (runner, from): (Runner<'_>, u16),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let scale = match window_scale(scale) {
            Ok(scale) => scale,
            Err(why) => return unasked(why),
        };
        let (side, own, machine, program) = match self.facing(network, port) {
            Ok(facing) => facing,
            Err(why) => return unasked(why),
        };
        let namespace = side.namespace.as_str();
        let honest = SocketAddrV4::new(own, from);
        let argv = watching(&program, (namespace, namespace), honest, machine);
        let answer = match answered(runner, &argv) {
            Ok(Some(answer)) => answer,
            Ok(None) => {
                return Answer::Failed(format!(
                    "tcp/{} at {} did not answer an honest SYN from {own} within {} s",
                    machine.port(),
                    machine.ip(),
                    ANSWERED_WITHIN.as_secs()
                ));
            }
            Err(why) => return Answer::Failed(why),
        };
        let wrong = if !answer.is_syn_ack() {
            format!("an honest SYN was answered with {answer}, not a SYN-ACK")
        } else if answer.window == 0 {
            "the SYN proxy answered a SYN under no flood: the port has no threshold".to_owned()
        } else {
            match answer.scale {
                Some(announced) if announced == scale => {
                    return Answer::Ok(value(answer.to_string()));
                }
                Some(announced) => format!(
                    "its listening socket announces a window scale of {announced}, not the SYN \
                     proxy's {scale}"
                ),
                None => format!(
                    "its listening socket announces no window scale, not the SYN proxy's {scale}"
                ),
            }
        };
        Answer::Failed(format!(
            "tcp/{} at {}: {wrong}",
            machine.port(),
            machine.ip()
        ))
    }

    /// Whether a SYN sent from `network` to `port` at the machine's address
    /// there, whose source is the prober's own address on `posed`, another
    /// network of the machine's, is dropped as it arrives: nothing is seen
    /// on `posed` that answers it -- once an honest SYN was answered, and
    /// the machine told the prober's card there. Asked by `runner`, from
    /// ports `from` and the one after it.
    pub(super) fn unspoofed(
        &self,
        (network, posed): (&str, &str),
        port: &str,
        (runner, from): (Runner<'_>, u16),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (side, own, machine, program) = match self.facing(network, port) {
            Ok(facing) => facing,
            Err(why) => return unasked(why),
        };
        let (Some(watcher), Some(forged), Some(beside)) = (
            self.side(posed),
            self.own.get(posed).copied(),
            self.targets.get(posed),
        ) else {
            return unasked(format!(
                "the prober stands on {posed} with no address of its own, or the machine's \
                 there is not known"
            ));
        };
        let namespace = side.namespace.as_str();
        let honest = SocketAddrV4::new(own, from);
        if let Err(why) = Self::honest(runner, (&program, namespace), honest, machine) {
            return unasked(why);
        }
        // The machine told the prober's card on `posed` by an ARP request
        // from the forged address: an answer it sends there needs no ARP of
        // its own, which asks with its address on `network` as the sender
        // and which a namespace with no route back to that address ignores
        // -- an answer never sent, and a claim that held for the wrong
        // reason.
        let (forged_at, beside) = (forged.to_string(), beside.to_string());
        let told = [
            "ip",
            "netns",
            "exec",
            &watcher.namespace,
            "busybox",
            "arping",
            "-f",
            "-c",
            "3",
            "-w",
            "5",
            "-I",
            "wire",
            "-s",
            &forged_at,
            &beside,
        ];
        if let Err(why) = runner(&told) {
            return unasked(format!(
                "the machine does not answer for {beside} on {posed}: {why}"
            ));
        }
        let source = SocketAddrV4::new(forged, from + 1);
        let argv = watching(&program, (&watcher.namespace, namespace), source, machine);
        match answered(runner, &argv) {
            Ok(None) => Answer::Ok(value(format!(
                "no answer on {posed} within {} s",
                ANSWERED_WITHIN.as_secs()
            ))),
            Ok(Some(answer)) => Answer::Failed(format!(
                "a SYN sent from {network} to tcp/{} at {} as {forged}, the prober's own address \
                 on {posed}, was answered on {posed}: {answer}",
                machine.port(),
                machine.ip()
            )),
            Err(why) => Answer::Failed(why),
        }
    }

    /// Whether a SYN from [`BOGON`], which no internet sender has, to
    /// `port` at the machine's address on `network` -- one the internet
    /// reaches into, where the prober stands for the internet -- goes
    /// unanswered, once an honest SYN was answered. Asked by `runner`, from
    /// ports `from` and the one after it.
    pub(super) fn bogon_refused(
        &self,
        network: &str,
        port: &str,
        (runner, from): (Runner<'_>, u16),
    ) -> Answer {
        let exposed = |side: &Side| side.network.exposed();
        match self.held(
            (network, port),
            (runner, from),
            (
                BOGON,
                &exposed,
                "where the machine answers a source it does not know",
            ),
        ) {
            Err(answer) => answer,
            Ok((None, _)) => Answer::Ok(value(format!(
                "no answer within {} s",
                ANSWERED_WITHIN.as_secs()
            ))),
            Ok((Some(segment), machine)) => Answer::Failed(format!(
                "a SYN from {BOGON}, which no internet sender has, to tcp/{} at {} was \
                 answered: {segment}",
                machine.port(),
                machine.ip()
            )),
        }
    }

    /// Whether a SYN from [`AFAR`] to `port` at the machine's address on
    /// `network` -- one of its several ways out, where the prober stands for
    /// the provider and the internet behind it -- is answered there with a
    /// SYN-ACK, once an honest SYN was answered: the reverse-path check asks
    /// the table of the way out it arrived by, and the answer leaves by that
    /// one, whichever way out is first (Q-272). Asked by `runner`, from
    /// ports `from` and the one after it.
    pub(super) fn answered_afar(
        &self,
        network: &str,
        port: &str,
        (runner, from): (Runner<'_>, u16),
    ) -> Answer {
        let anywhere = |_: &Side| true;
        match self.held(
            (network, port),
            (runner, from),
            (
                AFAR,
                &anywhere,
                "which the machine answers a source from afar through",
            ),
        ) {
            Err(answer) => answer,
            Ok((Some(segment), _)) if segment.is_syn_ack() => {
                Answer::Ok(value(segment.to_string()))
            }
            Ok((Some(segment), machine)) => Answer::Failed(format!(
                "a SYN from {AFAR}, an address of the internet's, to tcp/{} at {} was answered \
                 on {network} with {segment}, not a SYN-ACK",
                machine.port(),
                machine.ip()
            )),
            Ok((None, machine)) => Answer::Failed(format!(
                "a SYN from {AFAR}, an address of the internet's, to tcp/{} at {} was not \
                 answered on {network} within {} s: dropped as it arrived, or answered by \
                 another way out",
                machine.port(),
                machine.ip(),
                ANSWERED_WITHIN.as_secs()
            )),
        }
    }

    /// What answered a SYN from `source` to `port` at the machine's address
    /// on `network`, seen on the prober's wire there, and the machine's
    /// address and port -- once an honest SYN was answered, and only where
    /// the prober stands for the internet on a network `stands` holds of,
    /// which an answer to a source the machine does not know goes out by:
    /// elsewhere, `unreached` says why it is not asked. The source is the
    /// prober's on its wire for the while, and taken away again whatever
    /// came of it. Asked by `runner`, from ports `from` and the one after it.
    fn held(
        &self,
        (network, port): (&str, &str),
        (runner, from): (Runner<'_>, u16),
        (source, stands, unreached): HeldSource<'_>,
    ) -> Result<(Option<Segment>, SocketAddrV4), Answer> {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (side, own, machine, program) = self.facing(network, port).map_err(unasked)?;
        // The machine answers a source it does not know by its way out:
        // only where the prober is that does the answer reach it.
        let way_out = matches!(
            side.stand,
            Stand::Server { .. } | Stand::Beyond { .. } | Stand::Beside { .. }
        );
        if !stands(side) || !way_out {
            return Err(unasked(format!(
                "the prober does not stand for the internet on {network}, {unreached}"
            )));
        }
        let namespace = side.namespace.as_str();
        let honest = SocketAddrV4::new(own, from);
        Self::honest(runner, (&program, namespace), honest, machine).map_err(unasked)?;
        let held = format!("{source}/32");
        let address =
            |verb: &'static str| ["ip", "-n", namespace, "address", verb, &held, "dev", "wire"];
        runner(&address("replace")).map_err(unasked)?;
        let argv = watching(
            &program,
            (namespace, namespace),
            SocketAddrV4::new(source, from + 1),
            machine,
        );
        let seen = answered(runner, &argv);
        match (seen, runner(&address("del"))) {
            (_, Err(why)) => Err(Answer::Failed(format!(
                "{source} could not be taken off the prober's wire on {network} again: {why}"
            ))),
            (Ok(seen), Ok(_)) => Ok((seen, machine)),
            (Err(why), Ok(_)) => Err(Answer::Failed(why)),
        }
    }
}

/// What [`Prober::held`] sends a SYN from: the source the prober holds on
/// its wire for the while, which networks it stands on for that, and why it
/// is not asked elsewhere.
type HeldSource<'a> = (Ipv4Addr, &'a dyn Fn(&Side) -> bool, &'a str);

/// Each of `held`, an address with its prefix, given to the prober's wire
/// in `namespace` or taken off it, as `verb` says (`replace`, `del`), by
/// `runner`, and the first refusal said: a giving ends there, a taking off
/// asks every one all the same.
fn holding(runner: Runner<'_>, namespace: &str, held: &[String], verb: &str) -> Result<(), String> {
    let mut refused = None;
    for address in held {
        let asked = [
            "ip",
            "-n",
            namespace,
            "address",
            verb,
            address.as_str(),
            "dev",
            "wire",
        ];
        if let Err(why) = runner(&asked) {
            refused.get_or_insert(format!("{address}: {why}"));
            if verb == "replace" {
                break;
            }
        }
    }
    refused.map_or(Ok(()), Err)
}

/// A raw socket that sends an IPv4 packet whole, as it was made: its
/// source is whatever the packet says. Closed on `exec`, as `watch-segments`
/// starts a command. Needs `CAP_NET_RAW`.
pub(crate) fn raw_sender() -> Result<OwnedFd, std::io::Error> {
    Ok(atomos_syscall::net::socket(
        AddressFamily::INET,
        SocketType::RAW,
        Some(ipproto::RAW),
    )?)
}

/// A packet socket that is handed every IPv4 packet as it arrives on a
/// card of its namespace's, without its link's header: before the
/// namespace's own routing, whose reverse-path filter drops an answer from
/// an address it has no route to, and whether or not the packet is for an
/// address of its own -- what the machine sent, as it reached the wire.
/// Closed on `exec`, as `watch-segments` starts a command. Needs
/// `CAP_NET_RAW`.
pub(crate) fn packet_receiver() -> Result<OwnedFd, std::io::Error> {
    Ok(atomos_syscall::net::socket(
        AddressFamily::PACKET,
        SocketType::DGRAM,
        Some(eth::IP),
    )?)
}

/// `address` and `port` as one end of a connection, where they are one.
fn endpoint(address: &str, port: &str) -> Option<SocketAddrV4> {
    Some(SocketAddrV4::new(address.parse().ok()?, port.parse().ok()?))
}

/// `send-syn <source> <source port> <address> <port>`: one SYN, from the
/// source and its port to the address and port, on the socket `open`
/// gives -- [`raw_sender`]'s.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn send_syn(
    arguments: &[String],
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
) -> ExitCode {
    let [source, from, address, port] = arguments else {
        eprintln!("send-syn <source> <source port> <address> <port>");
        return ExitCode::FAILURE;
    };
    let (Some(source), Some(machine)) = (endpoint(source, from), endpoint(address, port)) else {
        eprintln!("send-syn: {source}:{from} and {address}:{port} are no addresses and ports");
        return ExitCode::FAILURE;
    };
    let packet = segment::syn(source, machine, SEQUENCE);
    match open().and_then(|socket| sent(socket, &packet, machine)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("send-syn: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// `packet` sent on `socket` to `to`: a raw socket's goes to the address
/// alone, as the packet says the port.
fn sent(socket: impl AsFd, packet: &[u8], to: SocketAddrV4) -> Result<(), std::io::Error> {
    atomos_syscall::net::sendto(socket, packet, &to)?;
    Ok(())
}

/// `watch-segments <address> <port> <command>...`: the command run once the
/// socket `open` gives -- [`packet_receiver`]'s -- sees what arrives, and then
/// the first TCP segment that arrives for the address and port, said whole
/// in hexadecimal on a line of its own: or `none`, once `within` has passed
/// after the command without one.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn watch_segments(
    arguments: &[String],
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    within: Duration,
) -> ExitCode {
    let Some(([address, port], command)) = arguments.split_first_chunk::<2>() else {
        eprintln!("watch-segments <address> <port> <command>...");
        return ExitCode::FAILURE;
    };
    let (Some(watched), false) = (endpoint(address, port), command.is_empty()) else {
        eprintln!("watch-segments: {address}:{port} is no address and port, or no command follows");
        return ExitCode::FAILURE;
    };
    let command: Vec<&str> = command.iter().map(String::as_str).collect();
    let came = open()
        .map_err(|error| format!("a packet socket: {}", atomos_error::said(&error)))
        .and_then(|socket| first_for(socket, watched, within, || run(&command)));
    match came {
        Ok(Some(packet)) => {
            println!("{}", atomos_hexadecimal::encode(packet));
            ExitCode::SUCCESS
        }
        Ok(None) => {
            println!("none");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("watch-segments: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Each packet `socket` is handed, given to `each` until it says it was the
/// last wanted -- or until `until`, once nothing more has come, or until the
/// socket is shut for reading and what was queued is read: whether one was.
/// Every wait is `poll`'s, with what is left until `until`. A packet is
/// never empty: a read of nothing is the socket's end (shutdown(2)), which
/// `poll` says ready at every ask after, so the wait ends there.
pub(super) fn handed_until(
    socket: impl AsFd,
    until: Instant,
    mut each: impl FnMut(&[u8]) -> bool,
) -> Result<bool, std::io::Error> {
    let mut packet = vec![0_u8; usize::from(u16::MAX)];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let timeout = Timespec::from(left);
        let mut ready = [PollFd::new(&socket, PollFlags::IN)];
        let woke = poll(&mut ready, Some(&timeout))?;
        if woke > 0 {
            let (_, length) =
                atomos_syscall::net::recv(&socket, &mut packet[..], RecvFlags::empty())?;
            if length == 0 {
                return Ok(false);
            }
            if each(&packet[..length]) {
                return Ok(true);
            }
        }
        // Nothing more came, and no time is left: what had come is read.
        if woke == 0 && left.is_zero() {
            return Ok(false);
        }
    }
}

/// The first packet `socket` is handed that holds a TCP segment for
/// `watched`, once `then` is done -- waited for until `within` after it --
/// or none. What arrived while `then` ran is read too: the socket was
/// there before it.
fn first_for(
    socket: impl AsFd,
    watched: SocketAddrV4,
    within: Duration,
    then: impl FnOnce() -> Result<String, String>,
) -> Result<Option<Vec<u8>>, String> {
    then()?;
    let mut first = None;
    handed_until(socket, Instant::now() + within, |packet| {
        let for_it = segment::read(packet).is_ok_and(|segment| segment.destination == watched);
        if for_it {
            first = Some(packet.to_vec());
        }
        for_it
    })
    .map_err(|error| atomos_error::said(&error))?;
    Ok(first)
}

/// `flood-syns <own> <address> <port>`: forged SYNs sent to the address and
/// port on the socket `sending` gives -- [`raw_sender`]'s -- for as long as
/// `flood` says, while the kernel's own client connects there as it says,
/// and what the machine answers seen on the one `receiving` gives --
/// [`packet_receiver`]'s, opened before the first SYN is sent. Said as how
/// many connections were made, how many SYNs were sent, in how many
/// microseconds, how many SYN-ACKs of the SYN proxy's and of a listening
/// socket's were seen, and the scale of the proxy's first ([`Flooded`]).
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn flood_syns(
    arguments: &[String],
    (sending, receiving): (
        impl FnOnce() -> Result<OwnedFd, std::io::Error>,
        impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    ),
    flood: &Flood,
) -> ExitCode {
    let [own, address, port] = arguments else {
        eprintln!("flood-syns <own address> <address> <port>");
        return ExitCode::FAILURE;
    };
    let (Ok(own), Some(machine)) = (own.parse::<Ipv4Addr>(), endpoint(address, port)) else {
        eprintln!("flood-syns: {own}, {address}:{port} are no address, address and port");
        return ExitCode::FAILURE;
    };
    let came = sending().and_then(|sender| {
        let receiver = receiving()?;
        flooded_from(
            (sender, receiver),
            (own, machine),
            atomos_syscall_process::random::Source,
            flood,
        )
    });
    match came {
        Ok(flooded) => {
            println!("{flooded}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("flood-syns: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// Forged SYNs sent to `machine` on `sender` for as long as `flood` says,
/// each drawn from `randomness`, while the kernel's own client connects
/// there as it says, beside it, each connection from an address of its own
/// -- and what the machine answers counted from `receiver` meanwhile, and
/// when it handed each connection on, on a thread of its own, until `flood`
/// says after the flood: read as it comes, as a receive buffer left to fill
/// drops what comes after. Each connection's socket is kept open until
/// then.
fn flooded_from(
    (sender, receiver): (OwnedFd, OwnedFd),
    (own, machine): (Ipv4Addr, SocketAddrV4),
    mut randomness: impl Read + Send,
    flood: &Flood,
) -> Result<Flooded, std::io::Error> {
    let until = Instant::now() + flood.lasting + flood.answered_within;
    std::thread::scope(|scope| {
        let pace = (flood.lasting, flood.rate);
        let hearing = scope.spawn(move || syn_acks(&receiver, (machine, flood), until));
        let flooding = scope.spawn(move || forged(&sender, (own, machine), &mut randomness, pace));
        let made = connected(machine, flood);
        let (sent, took) = flooding
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        let (answered, heard) = hearing
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        // Each connection's sockets close only now, once the hearing is
        // over; when each was handed on is counted from its first SYN.
        let made = made?;
        let connected: u32 = made
            .iter()
            .map(|(_, _, socket)| u32::from(socket.is_some()))
            .sum();
        let handed: Vec<Option<u64>> = made
            .iter()
            .map(|(from, begun, _)| {
                let after = heard.get(from)?.saturating_duration_since(*begun);
                Some(u64::try_from(after.as_millis()).unwrap_or(u64::MAX))
            })
            .collect();
        Ok(Flooded {
            connected,
            sent,
            took,
            answered,
            handed,
        })
    })
}

/// The SYN-ACKs from `machine` that `socket` is handed until `until`,
/// counted. A packet socket is handed what the prober sends as well as
/// what it receives: its own SYNs, which are from another source, are
/// passed over.
///
/// And when the machine first handed each of `flood`'s connections on to
/// the server, by its address ([`hand_on`]): a least too, from the same
/// socket.
fn syn_acks(
    socket: impl AsFd,
    (machine, flood): (SocketAddrV4, &Flood),
    until: Instant,
) -> Result<(SynAcks, BTreeMap<Ipv4Addr, Instant>), std::io::Error> {
    let mut counted = SynAcks::default();
    let mut handed = BTreeMap::new();
    handed_until(socket, until, |packet| {
        if let Ok(answer) = segment::read(packet) {
            counted.count(&answer, machine);
            if let Some(to) = hand_on(&answer, machine).filter(|to| flood.holds(*to)) {
                handed.entry(to).or_insert_with(Instant::now);
            }
        }
        false
    })?;
    Ok((counted, handed))
}

/// The address `segment` hands on to the server, where it does: from
/// `machine`, offering a window -- a listening socket's SYN-ACK, which
/// answered a SYN below the proxy's threshold itself and is the server; or
/// an acknowledgement alone, neither a SYN nor a reset, the SYN proxy's
/// window update, which tells the client the server's window once the
/// server answered the SYN the proxy sent in its stead. The proxy's own
/// SYN-ACK offers none.
fn hand_on(segment: &Segment, machine: SocketAddrV4) -> Option<Ipv4Addr> {
    let acknowledged = segment.flags & (segment::SYN | segment::RST | segment::ACK);
    let handing = segment.source == machine
        && segment.window > 0
        && (segment.is_syn_ack() || acknowledged == segment::ACK);
    handing.then_some(*segment.destination.ip())
}

/// SYNs sent to `machine` on `socket` at `rate` a second, each when it is
/// due, until `lasting` has passed -- each from a source drawn from
/// `randomness`, globally reachable and neither `own` nor the machine, at a
/// port and a sequence number drawn too: how many were sent, and in how
/// long. One the kernel would not send -- its queue full -- is not counted.
fn forged(
    socket: impl AsFd,
    (own, machine): (Ipv4Addr, SocketAddrV4),
    randomness: &mut impl Read,
    (lasting, rate): (Duration, u64),
) -> Result<(u64, Duration), std::io::Error> {
    let started = Instant::now();
    let mut drawn = vec![0_u8; DRAWN * DRAWN_AT_ONCE];
    let (mut sent, mut rounds) = (0_u64, 0_u64);
    // One round of draws at least, however short the flood is to be.
    while rounds == 0 || started.elapsed() < lasting {
        rounds += 1;
        randomness.read_exact(&mut drawn)?;
        for draw in drawn.as_chunks::<DRAWN>().0 {
            let Some((source, sequence)) = forgery(draw, own, *machine.ip()) else {
                continue;
            };
            let due = Duration::from_micros(sent.saturating_mul(1_000_000) / rate.max(1));
            #[expect(
                clippy::disallowed_methods,
                reason = "the flood's pace: each forged SYN sent at its due time for the rate \
                          asked, the time itself what is measured"
            )]
            std::thread::sleep(due.saturating_sub(started.elapsed()));
            let packet = segment::syn(source, machine, sequence);
            sent += u64::from(sent_once(&socket, &packet, machine));
        }
    }
    Ok((sent, started.elapsed()))
}

/// Whether `packet` was sent on `socket` to `to`.
fn sent_once(socket: impl AsFd, packet: &[u8], to: SocketAddrV4) -> bool {
    sent(socket, packet, to).is_ok()
}

/// The source and the sequence number of a forged SYN, drawn from `draw`'s
/// [`DRAWN`] bytes -- none where the address is not globally reachable, or
/// is `own` or the `machine`'s: a draw for another.
fn forgery(draw: &[u8; DRAWN], own: Ipv4Addr, machine: Ipv4Addr) -> Option<(SocketAddrV4, u32)> {
    let [a, b, c, d, port @ .., s0, s1, s2, s3] = *draw;
    let address = Ipv4Addr::new(a, b, c, d);
    // Never a source no internet sender has (IANA's special-purpose
    // registries, the one scope table): a machine may drop it as no
    // internet sender's, and the flood is to reach the SYN proxy, not a
    // guard before it.
    // Nor one the flood's own connections are made from, whose hand-ons
    // would be taken for theirs.
    if !atomos_ip_address::globally_reachable(address.into())
        || address == own
        || address == machine
        || FLOOD.holds(address)
    {
        return None;
    }
    // Port 0 is no port a client sends from.
    let port = u16::from_be_bytes(port).max(1);
    Some((
        SocketAddrV4::new(address, port),
        u32::from_be_bytes([s0, s1, s2, s3]),
    ))
}

/// Each of `flood`'s connections of the kernel's own client to `to`, made
/// from an address of its own ([`Flood::connecting`]), begun about `apart`
/// after the one before: the address, when it was begun, and its socket
/// where it was made -- open until the caller has heard whether it was
/// handed on. Or why one could not be begun: an address the prober does
/// not hold.
fn connected(
    to: SocketAddrV4,
    flood: &Flood,
) -> Result<Vec<(Ipv4Addr, Instant, Option<OwnedFd>)>, std::io::Error> {
    let started = Instant::now();
    let mut made = Vec::new();
    for index in 0..flood.connections {
        let at = started + flood.apart * index;
        #[expect(
            clippy::disallowed_methods,
            reason = "the flood's pace: each connection begun `apart` after the one before, as \
                      the rate asked, the time itself what is measured"
        )]
        std::thread::sleep(at.saturating_duration_since(Instant::now()));
        let from = flood.connecting(index);
        let begun = Instant::now();
        let socket = connection(SocketAddrV4::new(from, 0), to, flood.within)?;
        made.push((from, begun, socket));
    }
    Ok(made)
}

/// A connection from `from` to `to`, made within `within`: none where it
/// was refused or not made in time; an error where no socket could be
/// begun at `from`.
fn connection(
    from: SocketAddrV4,
    to: SocketAddrV4,
    within: Duration,
) -> Result<Option<OwnedFd>, std::io::Error> {
    let socket = atomos_syscall::net::socket_waiting(
        AddressFamily::INET,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )?;
    atomos_syscall::net::bind(&socket, &from)?;
    match atomos_syscall::net::connect(&socket, &to) {
        Ok(()) => {}
        Err(errno) if errno == Errno::INPROGRESS => {
            let timeout = Timespec::from(within);
            let mut ready = [PollFd::new(&socket, PollFlags::OUT)];
            let woke = poll(&mut ready, Some(&timeout))?;
            if woke == 0 || sockopt::socket_error(&socket)?.is_some() {
                return Ok(None);
            }
        }
        Err(_) => return Ok(None),
    }
    Ok(Some(socket))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_ip_address::globally_reachable;
    use atomos_testd::segment::{self, ACK, RST, SYN, Segment};
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Prober, Side, Stand};
    use super::{
        AFAR, ANSWERED_WITHIN, BOGON, FLOOD, Flood, Flooded, SynAcks, connected, endpoint,
        first_for, flood_syns, flooded, flooded_from, forged, forgery, hand_on, packet_receiver,
        raw_sender, seen, send_syn, sent_once, source_port, synproxy_held, watch_segments,
        watching, window_scale,
    };
    use crate::answer::{Answer, value};

    /// The prober's own address on the uplink, and the machine's.
    const OWN: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const MACHINE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);
    /// The prober's own address on the office, and the machine's there.
    const OFFICE_OWN: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 9);
    const OFFICE_MACHINE: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 5);

    fn exit(code: ExitCode) -> String {
        format!("{code:?}")
    }

    /// A socket of the loopback's, as a test's stand-in for a raw one: what
    /// it sends goes to a port, and what it receives is the datagram alone,
    /// as a packet socket's is the packet.
    fn datagrams() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket of the loopback");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        (socket, at)
    }

    /// An answer of `flags` and `window` from `from` to `to`, as the kernel
    /// hands it a packet socket.
    fn answer(from: SocketAddrV4, to: SocketAddrV4, flags: u8, window: u16) -> Vec<u8> {
        let mut packet = segment::syn(from, to, 7).to_vec();
        packet[33] = flags;
        packet[34..36].copy_from_slice(&window.to_be_bytes());
        packet
    }

    /// `packet`, an [`answer`], with the window scale its options announce
    /// made `scale` -- or its options ended before the scale.
    fn scaled(mut packet: Vec<u8>, scale: Option<u8>) -> Vec<u8> {
        match scale {
            Some(scale) => packet[59] = scale,
            None => packet[57..60].copy_from_slice(&[0, 0, 0]),
        }
        packet
    }

    /// A network the internet reaches into, which the prober stands for as
    /// `stand`, and the office, where it is a client.
    fn prober(stand: Stand) -> Prober {
        let network = |name: &str, internet| Network {
            name: name.to_owned(),
            provider: false,
            address: Address::Dhcp,
            vlan: None,
            internet,
            range: None,
            subnet: None,
        };
        let side = |name: &str, internet, namespace: &str, stand| Side {
            network: network(name, internet),
            wire: None,
            namespace: namespace.to_owned(),
            stand,
            named: None,
            another: None,
        };
        let mut prober = standing(vec![
            side("uplink", Internet::Exposed, "probe0", stand),
            side("office", Internet::None, "probe1", Stand::Client),
        ]);
        prober.targets.insert("uplink".to_owned(), MACHINE);
        prober.targets.insert("office".to_owned(), OFFICE_MACHINE);
        prober.own.insert("uplink".to_owned(), OWN);
        prober.own.insert("office".to_owned(), OFFICE_OWN);
        prober
    }

    const SERVING: Stand = Stand::Server {
        own: OWN,
        target: MACHINE,
        prefix: 24,
    };

    /// A stand-in for what the prober runs: each command it is asked to
    /// run, in order, answered by `answering` -- the command as one line.
    struct Ran<F> {
        asked: std::cell::RefCell<Vec<String>>,
        answering: F,
    }

    impl<F: Fn(&str) -> Result<String, String>> Ran<F> {
        fn new(answering: F) -> Self {
            Self {
                asked: std::cell::RefCell::new(Vec::new()),
                answering,
            }
        }

        fn run(&self, argv: &[&str]) -> Result<String, String> {
            let line = argv.join(" ");
            self.asked.borrow_mut().push(line.clone());
            (self.answering)(&line)
        }

        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    /// The answer `watch-segments` says for a SYN-ACK of `window` to
    /// `source` from the uplink's machine at 443, or for nothing.
    fn watched(source: SocketAddrV4, window: Option<u16>) -> String {
        window.map_or_else(
            || "none\n".to_owned(),
            |window| {
                let machine = SocketAddrV4::new(MACHINE, 443);
                atomos_hexadecimal::encode(answer(machine, source, SYN | ACK, window)) + "\n"
            },
        )
    }

    #[test]
    fn what_the_prober_runs_says_is_read_back_or_said_unreadable() {
        let read_back = Flooded {
            connected: 10,
            sent: 81_234,
            took: Duration::new(5, 3_117_000),
            answered: SynAcks {
                proxied: 812,
                scale: Some(7),
                listened: 340,
            },
            handed: Vec::new(),
        };
        assert_eq!(
            flooded("10 81234 5003117 812 340 7\n"),
            Ok(read_back.clone())
        );
        assert_eq!(read_back.to_string(), "10 81234 5003117 812 340 7");
        let unscaled = Flooded {
            connected: 9,
            sent: 12,
            took: Duration::new(0, 7_000),
            answered: SynAcks::default(),
            handed: vec![Some(12), None],
        };
        assert_eq!(unscaled.to_string(), "9 12 7 0 0 - handed:12,-");
        assert_eq!(flooded("9 12 7 0 0 - handed:12,-"), Ok(unscaled));
        for unreadable in [
            "",
            "10 81234 5003117",
            "ten 81234 5003117 812 340 7",
            "10 81234 5003117 812 340 7 1",
            "10 81234 5003117 812 340 seven",
            "10 81234 5003117 many 340 7",
            "10 81234 5003117 812 340 256",
            "10 81234 5003117 812 340 7 handed:12,x",
            "handed:12",
        ] {
            assert_eq!(
                flooded(unreadable),
                Err(format!(
                    "flood-syns said {unreadable:?}, which is no count of connections, SYNs, \
                     microseconds and SYN-ACKs with a scale"
                ))
            );
        }
        let (from, to) = (
            SocketAddrV4::new(MACHINE, 443),
            SocketAddrV4::new(OWN, 2000),
        );
        assert_eq!(seen("none\n"), Ok(None));
        assert_eq!(
            seen(&atomos_hexadecimal::encode(answer(from, to, SYN | ACK, 0))),
            Ok(Some(Segment {
                source: from,
                destination: to,
                flags: SYN | ACK,
                window: 0,
                scale: Some(segment::SCALE),
            }))
        );
        assert_eq!(
            seen("nothing"),
            Err(
                "watch-segments said \"nothing\": 7 hexadecimal digits are no whole number of bytes"
                    .to_owned()
            )
        );
        assert_eq!(
            seen("no"),
            Err(
                "watch-segments said \"no\": the character at byte 0 is no hexadecimal digit"
                    .to_owned()
            )
        );
        assert_eq!(
            seen("4500"),
            Err(
                "watch-segments said \"4500\": 2 bytes, fewer than the headers they say they hold"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_port_of_the_prober_s_own_is_below_linux_s_and_another_each_moment() {
        use std::time::UNIX_EPOCH;

        let at = |nanoseconds| UNIX_EPOCH + Duration::new(1_765_000_000, nanoseconds);
        assert_eq!(source_port(at(0)), 1024);
        assert_eq!(source_port(at(29_999)), 31_023);
        assert_eq!(source_port(at(30_000)), 1024);
        assert_ne!(source_port(at(1_000_000)), source_port(at(1_000_001)));
        // And the next one, for a second SYN, is still below them.
        assert!((1024..32_767).contains(&source_port(at(999_999_999))));
        assert_eq!(source_port(UNIX_EPOCH - Duration::new(1, 0)), 1024);
    }

    #[test]
    fn the_watcher_sends_its_syn_from_the_namespace_it_is_told_once_it_watches() {
        let (source, machine) = (
            SocketAddrV4::new(OWN, 2000),
            SocketAddrV4::new(MACHINE, 443),
        );
        assert_eq!(
            watching("/testd", ("probe0", "probe0"), source, machine).join(" "),
            "ip netns exec probe0 /testd watch-segments 198.18.0.1 2000 /testd send-syn \
             198.18.0.1 2000 198.18.0.10 443"
        );
        assert_eq!(
            watching("/testd", ("probe1", "probe0"), source, machine).join(" "),
            "ip netns exec probe1 /testd watch-segments 198.18.0.1 2000 ip netns exec probe0 \
             /testd send-syn 198.18.0.1 2000 198.18.0.10 443"
        );
    }

    #[test]
    fn a_window_scale_is_a_shift_of_0_to_14_or_not_asked_for() {
        assert_eq!(window_scale("0"), Ok(0));
        assert_eq!(window_scale("7"), Ok(7));
        assert_eq!(window_scale("14"), Ok(14));
        for written in ["15", "-1", "seven", "", "256"] {
            assert_eq!(
                window_scale(written),
                Err(format!("{written} is no window scale, 0 to 14"))
            );
        }
    }

    #[test]
    fn a_syn_ack_from_the_machine_is_counted_as_the_proxy_s_or_a_listening_socket_s() {
        let machine = SocketAddrV4::new(MACHINE, 443);
        let forged = SocketAddrV4::new(Ipv4Addr::new(45, 1, 2, 3), 0x3039);
        let read = |packet: Vec<u8>| segment::read(&packet).expect("a segment");
        let mut counted = SynAcks::default();
        for packet in [
            // The proxy's first, whose scale is kept, and another, whose
            // is not.
            scaled(answer(machine, forged, SYN | ACK, 0), Some(7)),
            scaled(answer(machine, forged, SYN | ACK, 0), Some(9)),
            // A listening socket's.
            answer(machine, forged, SYN | ACK, 64_240),
            // A reset, and what the prober sent itself, is no SYN-ACK of
            // the machine's.
            answer(machine, forged, RST | ACK, 0),
            answer(forged, machine, SYN | ACK, 0),
            answer(forged, machine, SYN, segment::WINDOW),
        ] {
            counted.count(&read(packet), machine);
        }
        assert_eq!(
            counted,
            SynAcks {
                proxied: 2,
                scale: Some(7),
                listened: 1,
            }
        );
        // The first one's scale, or none, whatever a later one announces.
        let mut unscaled = SynAcks::default();
        for scale in [None, Some(7)] {
            unscaled.count(
                &read(scaled(answer(machine, forged, SYN | ACK, 0), scale)),
                machine,
            );
        }
        assert_eq!(
            unscaled,
            SynAcks {
                proxied: 2,
                scale: None,
                listened: 0,
            }
        );
    }

    #[test]
    fn a_syn_proxy_answers_the_flood_with_its_scale_and_lets_every_client_in_through_it() {
        let machine = SocketAddrV4::new(MACHINE, 443);
        let flood = |connected, sent, (proxied, scale, listened)| Flooded {
            connected,
            sent,
            took: Duration::new(5, 12_000_000),
            answered: SynAcks {
                proxied,
                scale,
                listened,
            },
            handed: Vec::new(),
        };
        assert_eq!(
            synproxy_held(machine, flood(10, 81_234, (812, Some(7), 340)), 7),
            Answer::Ok(value("10 81234 5012000 812 340 7"))
        );
        // No SYN-ACK of the proxy's, a client kept out, and nothing sent:
        // each said, and how many were sent in how long, and what answered.
        assert_eq!(
            synproxy_held(machine, flood(7, 0, (0, None, 0)), 7),
            Answer::Failed(
                "tcp/443 at 198.18.0.10: no SYN-ACK of window 0 was seen: the SYN proxy did not \
                 answer under the flood; 7 of 10 connections were made during the flood; no \
                 forged SYN could be sent; 0 forged SYNs were sent in 5.0 s, and 0 SYN-ACKs of \
                 the SYN proxy's and 0 of a listening socket's were seen"
                    .to_owned()
            )
        );
        // A listening socket's alone, as where the port has no proxy.
        assert_eq!(
            synproxy_held(machine, flood(10, 12, (0, None, 340)), 7),
            Answer::Failed(
                "tcp/443 at 198.18.0.10: no SYN-ACK of window 0 was seen: the SYN proxy did not \
                 answer under the flood; 12 forged SYNs were sent in 5.0 s, and 0 SYN-ACKs of \
                 the SYN proxy's and 340 of a listening socket's were seen"
                    .to_owned()
            )
        );
        // The proxy's scale another, or none.
        assert_eq!(
            synproxy_held(machine, flood(10, 12, (3, Some(9), 340)), 7),
            Answer::Failed(
                "tcp/443 at 198.18.0.10: the SYN proxy announces a window scale of 9, not 7; 12 \
                 forged SYNs were sent in 5.0 s, and 3 SYN-ACKs of the SYN proxy's and 340 of a \
                 listening socket's were seen"
                    .to_owned()
            )
        );
        assert_eq!(
            synproxy_held(machine, flood(10, 12, (3, None, 0)), 7),
            Answer::Failed(
                "tcp/443 at 198.18.0.10: the SYN proxy announces no window scale, not 7; 12 \
                 forged SYNs were sent in 5.0 s, and 3 SYN-ACKs of the SYN proxy's and 0 of a \
                 listening socket's were seen"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_syn_proxy_is_asked_with_a_flood_alone_from_the_network_s_namespace() {
        let prober = prober(SERVING);
        let ran = Ran::new(|_: &str| Ok("10 81234 5003117 812 340 7\n".to_owned()));
        assert_eq!(
            prober.synproxied("uplink", "tcp/443", "7", &|argv: &[&str]| ran.run(argv)),
            Answer::Ok(value("10 81234 5003117 812 340 7"))
        );
        let program = super::itself().expect("the test's own program");
        // The connections' addresses are held on the wire for the flood,
        // and taken off again.
        let held = |verb: &str| {
            (81..=90)
                .map(|host| format!("ip -n probe0 address {verb} 5.1.255.{host}/32 dev wire"))
                .collect::<Vec<_>>()
        };
        let mut expected = held("replace");
        expected.push(format!(
            "ip netns exec probe0 {program} flood-syns 198.18.0.1 198.18.0.10 443"
        ));
        expected.extend(held("del"));
        assert_eq!(ran.asked(), expected);
        // The claim's scale is the one held to.
        assert_eq!(
            prober.synproxied("uplink", "tcp/443", "9", &|argv: &[&str]| ran.run(argv)),
            Answer::Failed(
                "tcp/443 at 198.18.0.10: the SYN proxy announces a window scale of 7, not 9; \
                 81234 forged SYNs were sent in 5.0 s, and 812 SYN-ACKs of the SYN proxy's and \
                 340 of a listening socket's were seen"
                    .to_owned()
            )
        );
        // What could not be asked, or was said unreadably, is said.
        for (said, why) in [
            (
                Err("a raw socket: Operation not permitted".to_owned()),
                "a raw socket: Operation not permitted",
            ),
            (
                Ok("10 81234 5003117\n".to_owned()),
                "flood-syns said \"10 81234 5003117\", which is no count of connections, SYNs, \
                 microseconds and SYN-ACKs with a scale",
            ),
        ] {
            let failing = Ran::new(move |line: &str| {
                if line.contains("flood-syns") {
                    said.clone()
                } else {
                    Ok(String::new())
                }
            });
            assert_eq!(
                prober.synproxied("uplink", "tcp/443", "7", &|argv: &[&str]| failing.run(argv)),
                Answer::Failed(why.to_owned())
            );
        }
        for (network, port, scale, why) in [
            ("lab", "tcp/443", "7", "no wire is on lab"),
            ("uplink", "udp/443", "7", "udp/443 is no TCP port"),
            ("uplink", "tcp/https", "7", "tcp/https is no TCP port"),
            ("uplink", "tcp/443", "15", "15 is no window scale, 0 to 14"),
        ] {
            assert_eq!(
                prober.synproxied(network, port, scale, &|argv: &[&str]| ran.run(argv)),
                Answer::Failed(format!("not asked: {why}"))
            );
        }
        let mut ownless = super::super::tests::standing(prober.sides.clone());
        ownless.targets.clone_from(&prober.targets);
        assert_eq!(
            ownless.synproxied("uplink", "tcp/443", "7", &|argv: &[&str]| ran.run(argv)),
            Answer::Failed("not asked: the prober has no address of its own on uplink".to_owned())
        );
    }

    /// What `watch-segments` says for an answer of `flags` and `window`,
    /// announcing `scale`, to the prober's own SYN from 2000 on the
    /// uplink.
    fn scaled_watched(flags: u8, window: u16, scale: Option<u8>) -> String {
        let (machine, own) = (
            SocketAddrV4::new(MACHINE, 443),
            SocketAddrV4::new(OWN, 2000),
        );
        atomos_hexadecimal::encode(scaled(answer(machine, own, flags, window), scale)) + "\n"
    }

    #[test]
    fn an_honest_syn_under_no_flood_is_answered_by_a_listening_socket_with_the_proxy_s_scale() {
        let prober = prober(SERVING);
        let program = super::itself().expect("the test's own program");
        let listened = Ran::new(|_: &str| Ok(scaled_watched(SYN | ACK, 64_240, Some(7))));
        // Its raw answer: the SYN-ACK the listening socket sent.
        assert_eq!(
            prober.window_scaled(
                "uplink",
                "tcp/443",
                "7",
                (&|argv: &[&str]| listened.run(argv), 2000)
            ),
            Answer::Ok(value(
                "a SYN-ACK from 198.18.0.10:443 to 198.18.0.1:2000, window 64240, scale 7"
            ))
        );
        assert_eq!(
            listened.asked(),
            [format!(
                "ip netns exec probe0 {program} watch-segments 198.18.0.1 2000 {program} \
                 send-syn 198.18.0.1 2000 198.18.0.10 443"
            )]
        );
        let at = "tcp/443 at 198.18.0.10";
        for (said, why) in [
            (
                Ok(scaled_watched(SYN | ACK, 64_240, Some(9))),
                format!(
                    "{at}: its listening socket announces a window scale of 9, not the SYN \
                     proxy's 7"
                ),
            ),
            (
                Ok(scaled_watched(SYN | ACK, 64_240, None)),
                format!(
                    "{at}: its listening socket announces no window scale, not the SYN proxy's 7"
                ),
            ),
            (
                Ok(scaled_watched(SYN | ACK, 0, Some(7))),
                format!(
                    "{at}: the SYN proxy answered a SYN under no flood: the port has no threshold"
                ),
            ),
            (
                Ok(scaled_watched(RST | ACK, 0, None)),
                format!(
                    "{at}: an honest SYN was answered with a reset from 198.18.0.10:443 to \
                     198.18.0.1:2000, not a SYN-ACK"
                ),
            ),
            (
                Ok("none\n".to_owned()),
                format!("{at} did not answer an honest SYN from 198.18.0.1 within 3 s"),
            ),
            (
                Err("watch-segments: a packet socket: Operation not permitted".to_owned()),
                "watch-segments: a packet socket: Operation not permitted".to_owned(),
            ),
        ] {
            let answering = Ran::new(move |_: &str| said.clone());
            assert_eq!(
                prober.window_scaled(
                    "uplink",
                    "tcp/443",
                    "7",
                    (&|argv: &[&str]| answering.run(argv), 2000)
                ),
                Answer::Failed(why)
            );
        }
        for (network, port, scale, why) in [
            ("lab", "tcp/443", "7", "no wire is on lab"),
            ("uplink", "tcp/https", "7", "tcp/https is no TCP port"),
            (
                "uplink",
                "tcp/443",
                "seven",
                "seven is no window scale, 0 to 14",
            ),
        ] {
            assert_eq!(
                prober.window_scaled(
                    network,
                    port,
                    scale,
                    (&|argv: &[&str]| listened.run(argv), 2000)
                ),
                Answer::Failed(format!("not asked: {why}"))
            );
        }
    }

    /// What the prober runs for `unspoofed` from the uplink as the office,
    /// answered: the honest SYN at 2000 on the uplink, the machine's card
    /// on the office told by ARP where `told`, and the forged SYN at 2001,
    /// as the prober's address on the office, answered there where
    /// `forged_answered`.
    fn unspoofed_ran(
        told: bool,
        forged_answered: bool,
    ) -> Ran<impl Fn(&str) -> Result<String, String>> {
        Ran::new(move |line: &str| {
            if line.contains("watch-segments 198.18.0.1 2000") {
                Ok(watched(SocketAddrV4::new(OWN, 2000), Some(64_240)))
            } else if line.contains("arping") && !told {
                Err("no reply".to_owned())
            } else if line.contains("arping") {
                Ok(String::new())
            } else if forged_answered {
                Ok(watched(SocketAddrV4::new(OFFICE_OWN, 2001), Some(64_240)))
            } else {
                Ok("none\n".to_owned())
            }
        })
    }

    #[test]
    fn a_syn_from_another_network_s_address_is_watched_for_there_after_an_honest_one() {
        let prober = prober(SERVING);
        let program = super::itself().expect("the test's own program");
        let dropped = unspoofed_ran(true, false);
        assert_eq!(
            prober.unspoofed(
                ("uplink", "office"),
                "tcp/443",
                (&|argv: &[&str]| dropped.run(argv), 2000)
            ),
            Answer::Ok(value("no answer on office within 3 s"))
        );
        assert_eq!(
            dropped.asked(),
            [
                format!(
                    "ip netns exec probe0 {program} watch-segments 198.18.0.1 2000 {program} \
                     send-syn 198.18.0.1 2000 198.18.0.10 443"
                ),
                "ip netns exec probe1 busybox arping -f -c 3 -w 5 -I wire -s 10.20.0.9 10.20.0.5"
                    .to_owned(),
                format!(
                    "ip netns exec probe1 {program} watch-segments 10.20.0.9 2001 ip netns exec \
                     probe0 {program} send-syn 10.20.0.9 2001 198.18.0.10 443"
                ),
            ]
        );
        let answered = unspoofed_ran(true, true);
        assert_eq!(
            prober.unspoofed(
                ("uplink", "office"),
                "tcp/443",
                (&|argv: &[&str]| answered.run(argv), 2000)
            ),
            Answer::Failed(
                "a SYN sent from uplink to tcp/443 at 198.18.0.10 as 10.20.0.9, the prober's own \
                 address on office, was answered on office: a SYN-ACK from 198.18.0.10:443 to \
                 10.20.0.9:2001, window 64240, scale 7"
                    .to_owned()
            )
        );
        let broken = Ran::new(|line: &str| {
            if line.contains("watch-segments 10.20.0.9") {
                Err("watch-segments: a packet socket: Operation not permitted".to_owned())
            } else {
                Ok(watched(SocketAddrV4::new(OWN, 2000), Some(0)))
            }
        });
        assert_eq!(
            prober.unspoofed(
                ("uplink", "office"),
                "tcp/443",
                (&|argv: &[&str]| broken.run(argv), 2000)
            ),
            Answer::Failed("watch-segments: a packet socket: Operation not permitted".to_owned())
        );
    }

    #[test]
    fn a_syn_from_another_network_s_address_is_not_asked_where_no_answer_could_be_seen() {
        let prober = prober(SERVING);
        // A port that answers nothing honest: it would pass.
        let dead = Ran::new(|_: &str| Ok("none\n".to_owned()));
        assert_eq!(
            prober.unspoofed(
                ("uplink", "office"),
                "tcp/443",
                (&|argv: &[&str]| dead.run(argv), 2000)
            ),
            Answer::Failed(
                "not asked: tcp/443 at 198.18.0.10 did not answer an honest SYN from 198.18.0.1"
                    .to_owned()
            )
        );
        assert_eq!(dead.asked().len(), 1);
        // A machine that does not learn the prober's card there: its
        // answer would wait for an ARP of its own, which may go unanswered.
        let untold = unspoofed_ran(false, true);
        assert_eq!(
            prober.unspoofed(
                ("uplink", "office"),
                "tcp/443",
                (&|argv: &[&str]| untold.run(argv), 2000)
            ),
            Answer::Failed(
                "not asked: the machine does not answer for 10.20.0.5 on office: no reply"
                    .to_owned()
            )
        );
        assert_eq!(untold.asked().len(), 2);
        for (posed, port, why) in [
            (
                "lab",
                "tcp/443",
                "the prober stands on lab with no address of its own, or the machine's there is \
                 not known",
            ),
            ("office", "tcp/0x1bb", "tcp/0x1bb is no TCP port"),
        ] {
            assert_eq!(
                prober.unspoofed(
                    ("uplink", posed),
                    port,
                    (&|argv: &[&str]| dead.run(argv), 2000)
                ),
                Answer::Failed(format!("not asked: {why}"))
            );
        }
    }

    #[test]
    fn a_syn_from_a_source_no_internet_sender_has_is_sent_from_an_address_held_for_the_while() {
        let program = super::itself().expect("the test's own program");
        let honest = watched(SocketAddrV4::new(OWN, 2000), Some(0));
        let ran = |bogon: Option<u16>, taken_off: bool| {
            let honest = honest.clone();
            Ran::new(move |line: &str| {
                if line.contains("watch-segments 198.18.0.1 2000") {
                    Ok(honest.clone())
                } else if line.contains("watch-segments") {
                    Ok(watched(SocketAddrV4::new(BOGON, 2001), bogon))
                } else if line.ends_with("del 192.0.2.66/32 dev wire") && !taken_off {
                    Err("RTNETLINK answers: Cannot assign requested address".to_owned())
                } else {
                    Ok(String::new())
                }
            })
        };
        let prober = prober(SERVING);
        let refused = ran(None, true);
        assert_eq!(
            prober.bogon_refused(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| refused.run(argv), 2000)
            ),
            Answer::Ok(value("no answer within 3 s"))
        );
        assert_eq!(
            refused.asked(),
            [
                format!(
                    "ip netns exec probe0 {program} watch-segments 198.18.0.1 2000 {program} \
                     send-syn 198.18.0.1 2000 198.18.0.10 443"
                ),
                "ip -n probe0 address replace 192.0.2.66/32 dev wire".to_owned(),
                format!(
                    "ip netns exec probe0 {program} watch-segments 192.0.2.66 2001 {program} \
                     send-syn 192.0.2.66 2001 198.18.0.10 443"
                ),
                "ip -n probe0 address del 192.0.2.66/32 dev wire".to_owned(),
            ]
        );
        let answered = ran(Some(29_200), true);
        assert_eq!(
            prober.bogon_refused(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| answered.run(argv), 2000)
            ),
            Answer::Failed(
                "a SYN from 192.0.2.66, which no internet sender has, to tcp/443 at \
                 198.18.0.10 was answered: a SYN-ACK from 198.18.0.10:443 to 192.0.2.66:2001, \
                 window 29200, scale 7"
                    .to_owned()
            )
        );
        // Taken away whatever came of it, and said where it could not be.
        let kept = ran(Some(0), false);
        assert_eq!(
            prober.bogon_refused("uplink", "tcp/443", (&|argv: &[&str]| kept.run(argv), 2000)),
            Answer::Failed(
                "192.0.2.66 could not be taken off the prober's wire on uplink again: RTNETLINK \
                 answers: Cannot assign requested address"
                    .to_owned()
            )
        );
        let unwatched = Ran::new(|line: &str| {
            if line.contains("watch-segments 192.0.2.66") {
                Err("watch-segments: no command".to_owned())
            } else if line.contains("watch-segments") {
                Ok(honest.clone())
            } else {
                Ok(String::new())
            }
        });
        assert_eq!(
            prober.bogon_refused(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| unwatched.run(argv), 2000)
            ),
            Answer::Failed("watch-segments: no command".to_owned())
        );
        assert!(
            unwatched
                .asked()
                .last()
                .is_some_and(|line| line.contains(" del "))
        );
    }

    #[test]
    fn a_source_no_internet_sender_has_is_not_asked_where_nothing_would_answer_it() {
        let prober = prober(SERVING);
        let honest = watched(SocketAddrV4::new(OWN, 2000), Some(0));
        // The address not held: nothing is sent from it.
        let unheld = Ran::new(|line: &str| {
            if line.contains("replace") {
                Err("RTNETLINK answers: Operation not permitted".to_owned())
            } else {
                Ok(honest.clone())
            }
        });
        assert_eq!(
            prober.bogon_refused(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| unheld.run(argv), 2000)
            ),
            Answer::Failed("not asked: RTNETLINK answers: Operation not permitted".to_owned())
        );
        let dead = Ran::new(|_: &str| Ok("none\n".to_owned()));
        assert_eq!(
            prober.bogon_refused("uplink", "tcp/443", (&|argv: &[&str]| dead.run(argv), 2000)),
            Answer::Failed(
                "not asked: tcp/443 at 198.18.0.10 did not answer an honest SYN from 198.18.0.1"
                    .to_owned()
            )
        );
        // Where the prober is not the internet, the machine's answer would
        // not reach it, and a claim that holds would prove nothing.
        let elsewhere = "not asked: the prober does not stand for the internet on {network}, \
                         where the machine answers a source it does not know";
        for (prober, network) in [
            (self::prober(Stand::Client), "uplink"),
            (self::prober(SERVING), "office"),
        ] {
            assert_eq!(
                prober.bogon_refused(network, "tcp/443", (&|argv: &[&str]| dead.run(argv), 2000)),
                Answer::Failed(elsewhere.replace("{network}", network))
            );
        }
        assert_eq!(
            prober.bogon_refused("lab", "tcp/443", (&|argv: &[&str]| dead.run(argv), 2000)),
            Answer::Failed("not asked: no wire is on lab".to_owned())
        );
    }

    #[test]
    fn a_syn_from_afar_is_answered_with_a_syn_ack_by_the_way_out_it_came_in_by() {
        let program = super::itself().expect("the test's own program");
        let honest = watched(SocketAddrV4::new(OWN, 2000), Some(0));
        let from_afar = SocketAddrV4::new(AFAR, 2001);
        let ran = |seen: String| {
            let honest = honest.clone();
            Ran::new(move |line: &str| {
                if line.contains("watch-segments 198.18.0.1 2000") {
                    Ok(honest.clone())
                } else if line.contains("watch-segments") {
                    Ok(seen.clone())
                } else {
                    Ok(String::new())
                }
            })
        };
        let prober = prober(SERVING);
        let answered = ran(watched(from_afar, Some(29_200)));
        // Its raw answer: the SYN-ACK the machine sent back by that way.
        assert_eq!(
            prober.answered_afar(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| answered.run(argv), 2000)
            ),
            Answer::Ok(value(
                "a SYN-ACK from 198.18.0.10:443 to 5.1.255.66:2001, window 29200, scale 7"
            ))
        );
        assert_eq!(
            answered.asked(),
            [
                format!(
                    "ip netns exec probe0 {program} watch-segments 198.18.0.1 2000 {program} \
                     send-syn 198.18.0.1 2000 198.18.0.10 443"
                ),
                "ip -n probe0 address replace 5.1.255.66/32 dev wire".to_owned(),
                format!(
                    "ip netns exec probe0 {program} watch-segments 5.1.255.66 2001 {program} \
                     send-syn 5.1.255.66 2001 198.18.0.10 443"
                ),
                "ip -n probe0 address del 5.1.255.66/32 dev wire".to_owned(),
            ]
        );
        // A reset is an answer, but not one that opens the connection.
        let machine = SocketAddrV4::new(MACHINE, 443);
        let reset =
            ran(atomos_hexadecimal::encode(answer(machine, from_afar, RST | ACK, 0)) + "\n");
        assert_eq!(
            prober.answered_afar(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| reset.run(argv), 2000)
            ),
            Answer::Failed(
                "a SYN from 5.1.255.66, an address of the internet's, to tcp/443 at 198.18.0.10 \
                 was answered on uplink with a reset from 198.18.0.10:443 to 5.1.255.66:2001, \
                 scale 7, not a SYN-ACK"
                    .to_owned()
            )
        );
        let silent = ran("none\n".to_owned());
        assert_eq!(
            prober.answered_afar(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| silent.run(argv), 2000)
            ),
            Answer::Failed(format!(
                "a SYN from 5.1.255.66, an address of the internet's, to tcp/443 at 198.18.0.10 \
                 was not answered on uplink within {} s: dropped as it arrived, or answered by \
                 another way out",
                ANSWERED_WITHIN.as_secs()
            ))
        );
        // Asked of a way out alone, which a prober that is the internet's
        // stands on: as a client, the machine's answer is no way out's.
        let dead = Ran::new(|_: &str| Ok("none\n".to_owned()));
        assert_eq!(
            self::prober(Stand::Client).answered_afar(
                "uplink",
                "tcp/443",
                (&|argv: &[&str]| dead.run(argv), 2000)
            ),
            Answer::Failed(
                "not asked: the prober does not stand for the internet on uplink, which the \
                 machine answers a source from afar through"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_forged_source_is_globally_reachable_and_neither_end_s_own() {
        for special in [
            "0.1.2.3",
            "10.9.8.7",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.66",
            "192.88.99.2",
            "192.168.10.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.2",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
        ] {
            assert!(
                !globally_reachable(special.parse().expect("an address")),
                "{special}"
            );
        }
        for global in [
            "1.1.1.1",
            "9.9.9.9",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.0.9",
            "192.0.1.255",
            "192.0.3.0",
            "192.88.99.1",
            "192.88.99.3",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
        ] {
            assert!(
                globally_reachable(global.parse().expect("an address")),
                "{global}"
            );
        }
        let draw = [9, 9, 9, 9, 0x12, 0x34, 0, 0, 0, 7];
        let nobody = Ipv4Addr::new(1, 1, 1, 1);
        assert_eq!(
            forgery(&draw, nobody, nobody),
            Some((SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 0x1234), 7))
        );
        let nine = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(forgery(&draw, nine, nobody), None, "the prober's own");
        assert_eq!(forgery(&draw, nobody, nine), None, "the machine's own");
        assert_eq!(
            forgery(&[10, 0, 0, 1, 1, 1, 0, 0, 0, 1], nobody, nobody),
            None
        );
        let port_zero = forgery(&[9, 9, 9, 9, 0, 0, 0, 0, 0, 1], nobody, nobody);
        assert_eq!(port_zero.map(|(source, _)| source.port()), Some(1));
    }

    /// The kernel's randomness, as a test draws it: one round of draws,
    /// every fourth a private source, which is drawn again.
    fn drawn() -> Vec<u8> {
        let mut randomness: Vec<u8> = Vec::new();
        for index in 0..super::DRAWN_AT_ONCE {
            let first = if index % 4 == 0 { 10 } else { 45 };
            randomness.extend([first, 1, 2, 3, 0x30, 0x39, 0, 0, 0, 1]);
        }
        randomness
    }

    /// A port of the loopback's that is listened on, and where.
    fn listening() -> (TcpListener, SocketAddrV4) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        (listener, at)
    }

    /// A machine on the loopback that a flood is sent to: a port listened
    /// on, for the flood's client, and the same port's datagrams held, for
    /// its SYNs -- which a socket of the loopback's, standing in for a raw
    /// one, sends as datagrams to the port the client connects to. A port's
    /// datagrams nobody holds are another socket's as soon as the kernel
    /// gives it the port: a test's client of this binary was handed such a
    /// SYN and failed on it (stage 2, 2026-12-21: "index 284 of 60"). The
    /// datagrams' socket is bound first, at a port the kernel chooses, and
    /// the listener at the same number; where that port is a TCP socket's
    /// already, both are given up unused and another is drawn.
    fn machine() -> (TcpListener, UdpSocket, SocketAddrV4) {
        let mut taken = Vec::new();
        for _ in 0..MACHINE_ATTEMPTS {
            let (datagrams, at) = datagrams();
            match TcpListener::bind(at) {
                Ok(listener) => return (listener, datagrams, at),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    taken.push(at.port());
                }
                Err(error) => panic!("listening at {at}: {}", atomos_error::said(&error)),
            }
        }
        panic!("every port the kernel gave a datagram socket was a TCP socket's: {taken:?}");
    }

    /// How many ports [`machine`] tries: each a port of the ephemeral range,
    /// where a TCP socket of another's at the same number is rare.
    const MACHINE_ATTEMPTS: usize = 16;

    /// That `machine`'s datagrams' socket is handed a SYN for it: the
    /// flood's SYNs reach the socket the test holds. What is none -- a
    /// datagram of another test's, sent to a port it does not hold, which
    /// may be this one's -- is passed over, all of it within an answer's
    /// bound.
    fn reached(datagrams: &UdpSocket, machine: SocketAddrV4) {
        let mut datagram = [0_u8; 64];
        let until = std::time::Instant::now() + Timeout::Answer.duration();
        loop {
            let left = until.saturating_duration_since(std::time::Instant::now());
            assert!(
                !left.is_zero(),
                "no SYN for the machine within an answer's bound"
            );
            let length = Uninterrupted::new(datagrams, left)
                .received(|socket| socket.recv(&mut datagram))
                .expect("a SYN for the machine");
            if segment::read(&datagram[..length])
                .is_ok_and(|syn| syn.destination == machine && syn.flags == SYN)
            {
                return;
            }
        }
    }

    /// A flood that sends one round of draws, while its client connects
    /// twice at once, and watches for nothing after it.
    const QUICK: Flood = Flood {
        lasting: Duration::ZERO,
        rate: FLOOD.rate,
        connections: 2,
        apart: Duration::ZERO,
        within: FLOOD.within,
        answered_within: Duration::ZERO,
        clients: Ipv4Addr::new(127, 0, 0, 2),
    };

    #[test]
    fn the_flood_s_connections_are_made_each_from_an_address_of_its_own_never_forged() {
        let held = FLOOD.held();
        assert_eq!(held.len(), 10);
        assert_eq!(held.first(), Some(&Ipv4Addr::new(5, 1, 255, 81)));
        assert_eq!(held.last(), Some(&Ipv4Addr::new(5, 1, 255, 90)));
        assert!(held.iter().all(|address| FLOOD.holds(*address)));
        assert!(!FLOOD.holds(Ipv4Addr::new(5, 1, 255, 80)));
        assert!(!FLOOD.holds(Ipv4Addr::new(5, 1, 255, 91)));
        assert!(!FLOOD.holds(AFAR));
        let draw = [5, 1, 255, 85, 0x30, 0x39, 0, 0, 0, 1];
        assert_eq!(forgery(&draw, OWN, MACHINE), None);
    }

    /// A connection is handed on by the server's own answer -- a listening
    /// socket's SYN-ACK -- or by the SYN proxy's window update, an
    /// acknowledgement alone with the server's window; never by the proxy's
    /// own SYN-ACK of no window, a reset, or what another sends.
    #[test]
    fn a_connection_is_handed_on_by_the_server_s_answer_or_the_proxy_s_window_update() {
        let machine = SocketAddrV4::new(MACHINE, 443);
        let client = SocketAddrV4::new(Ipv4Addr::new(5, 1, 255, 81), 40_000);
        let read = |packet: Vec<u8>| segment::read(&packet).expect("a segment");
        let to_client = Some(*client.ip());
        assert_eq!(
            hand_on(&read(answer(machine, client, SYN | ACK, 64_240)), machine),
            to_client
        );
        assert_eq!(
            hand_on(&read(answer(machine, client, ACK, 64_240)), machine),
            to_client
        );
        let elsewhere = SocketAddrV4::new(OWN, 443);
        for packet in [
            answer(machine, client, SYN | ACK, 0),
            answer(machine, client, ACK, 0),
            answer(machine, client, RST | ACK, 64_240),
            answer(elsewhere, client, ACK, 64_240),
            answer(client, machine, ACK, 64_240),
        ] {
            assert_eq!(hand_on(&read(packet), machine), None);
        }
    }

    #[test]
    fn a_flood_is_sent_from_forged_sources_while_a_client_connects_beside_it() {
        let (receiver, at) = datagrams();
        let randomness = drawn();
        let (sender, _) = datagrams();
        let own = Ipv4Addr::new(198, 18, 0, 1);
        let (sent, _) = forged(
            &sender,
            (own, at),
            &mut randomness.as_slice(),
            (Duration::ZERO, u64::MAX),
        )
        .expect("one round of draws");
        assert_eq!(sent, 192, "three of every four");
        let mut datagram = [0_u8; 64];
        let length = receiver.recv(&mut datagram).expect("a SYN");
        assert_eq!(
            segment::read(&datagram[..length]),
            Ok(Segment {
                source: SocketAddrV4::new(Ipv4Addr::new(45, 1, 2, 3), 0x3039),
                destination: at,
                flags: SYN,
                window: segment::WINDOW,
                scale: Some(segment::SCALE),
            })
        );
        // Randomness that runs out ends the flood, and says why.
        let short = forged(
            &sender,
            (own, at),
            &mut [0_u8; 3].as_slice(),
            (Duration::ZERO, u64::MAX),
        );
        assert_eq!(
            short.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::UnexpectedEof)
        );
        // A packet the kernel will not send is not counted.
        let refusing = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        assert!(!sent_once(
            &refusing,
            &[0; 44],
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
        ));

        // And beside it, the client: each connection made, or not, each
        // from an address of its own.
        let (listener, listening) = listening();
        let made = connected(listening, &QUICK).expect("begun");
        let from: Vec<Ipv4Addr> = made.iter().map(|(from, _, _)| *from).collect();
        assert_eq!(
            from,
            [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)]
        );
        assert!(made.iter().all(|(_, _, socket)| socket.is_some()));
        // Port 0, which no connection is made to.
        let unmade = connected(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), &QUICK).expect("begun");
        assert!(unmade.iter().all(|(_, _, socket)| socket.is_none()));
        drop(made);
        drop((listener, receiver));
    }

    #[test]
    fn what_answers_a_flood_is_counted_beside_it_and_a_failure_of_either_ends_it() {
        let (listener, machine_datagrams, listening) = machine();
        let (randomness, own, quick) = (drawn(), OWN, QUICK);
        let (sender, _) = datagrams();
        // What answers is counted from a socket of its own: what had come
        // for it is there to read once the flood is over.
        let (hearer, heard_at) = datagrams();
        let (answering, _) = datagrams();
        let forged_source = SocketAddrV4::new(Ipv4Addr::new(45, 1, 2, 3), 0x3039);
        // What is no TCP segment is passed over.
        for packet in [
            scaled(answer(listening, forged_source, SYN | ACK, 0), Some(7)),
            b"no packet".to_vec(),
            answer(listening, forged_source, SYN | ACK, 64_240),
        ] {
            answering.send_to(&packet, heard_at).expect("sent");
        }
        let flooded = flooded_from(
            (OwnedFd::from(sender), OwnedFd::from(hearer)),
            (own, listening),
            randomness.as_slice(),
            &quick,
        )
        .expect("flooded");
        assert_eq!((flooded.connected, flooded.sent), (2, 192));
        reached(&machine_datagrams, listening);
        assert_eq!(
            flooded.answered,
            SynAcks {
                proxied: 1,
                scale: Some(7),
                listened: 1,
            }
        );
        // Randomness that runs out ends it too, after its client's tries.
        let (another, _) = datagrams();
        let (unheard, _) = datagrams();
        let short = flooded_from(
            (OwnedFd::from(another), OwnedFd::from(unheard)),
            (own, listening),
            [0_u8; 3].as_slice(),
            &quick,
        );
        assert_eq!(
            short.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::UnexpectedEof)
        );
        // And a socket the kernel says a failure on ends it as well: a peer
        // that refused what it was sent.
        let (refusing, refusing_at) = datagrams();
        let (third, third_at) = datagrams();
        refusing.connect(third_at).expect("connected elsewhere");
        let (refused, _) = datagrams();
        refused.connect(refusing_at).expect("connected");
        refused.send(b"refused").expect("sent");
        let (yet_another, _) = datagrams();
        let failed = flooded_from(
            (OwnedFd::from(yet_another), OwnedFd::from(refused)),
            (own, listening),
            randomness.as_slice(),
            &quick,
        );
        assert_eq!(
            failed.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
        drop((listener, machine_datagrams, refusing, third));
    }

    #[test]
    fn what_comes_for_the_watched_end_is_seen_once_the_command_is_done_and_nothing_else() {
        let (receiver, at) = datagrams();
        let (sender, _) = datagrams();
        let machine = SocketAddrV4::new(MACHINE, 443);
        let watched = SocketAddrV4::new(OWN, 2000);
        let elsewhere = answer(machine, SocketAddrV4::new(OWN, 2001), SYN | ACK, 0);
        let for_it = answer(machine, watched, RST | ACK, 0);
        let send = |packet: &[u8]| {
            sender.send_to(packet, at).expect("sent");
        };
        // What came before the command, while the socket was there, and
        // what is no segment or is for another, are passed over.
        send(&elsewhere);
        send(b"no packet");
        let came = first_for(&receiver, watched, ANSWERED_WITHIN, || {
            send(&for_it);
            Ok(String::new())
        });
        assert_eq!(came, Ok(Some(for_it.clone())));
        // Nothing for it: none, once the time is up.
        send(&elsewhere);
        assert_eq!(
            first_for(&receiver, watched, Duration::ZERO, || Ok(String::new())),
            Ok(None)
        );
        // A socket the kernel says a failure on is said: a peer that refused
        // what it was sent -- a socket whose port takes from another alone.
        let (refusing, refusing_at) = datagrams();
        let (third, third_at) = datagrams();
        refusing.connect(third_at).expect("connected elsewhere");
        let (refused, _) = datagrams();
        refused.connect(refusing_at).expect("connected");
        refused.send(b"refused").expect("sent");
        assert_eq!(
            first_for(&refused, watched, ANSWERED_WITHIN, || Ok(String::new())),
            Err("Connection refused (os error 111)".to_owned())
        );
        drop((refusing, third));
        // A command that failed is said, and nothing is watched for.
        assert_eq!(
            first_for(&receiver, watched, Duration::ZERO, || Err(
                "not sent".to_owned()
            )),
            Err("not sent".to_owned())
        );
    }

    #[test]
    fn a_raw_socket_is_made_or_refused_for_want_of_the_capability() {
        // The tests run as whoever runs them: with CAP_NET_RAW the socket
        // is made, without it the kernel refuses it, and either is said.
        for made in [raw_sender(), packet_receiver()] {
            if let Err(error) = made {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{}",
                    atomos_error::said(&error)
                );
            }
        }
    }

    /// Words as a command's arguments.
    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// A socket of the loopback's, handed over as a raw one is.
    fn loopback() -> std::io::Result<OwnedFd> {
        Ok(OwnedFd::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?))
    }

    /// No socket, as the kernel refuses a raw one without `CAP_NET_RAW`.
    fn refused() -> std::io::Result<OwnedFd> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    #[test]
    fn send_syn_sends_the_syn_as_made_and_says_how_it_is_called() {
        let failure = exit(ExitCode::FAILURE);
        assert_eq!(
            endpoint("10.0.0.1", "443"),
            Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 443))
        );
        assert_eq!(endpoint("10.0.0.1", "https"), None);
        let (receiver, at) = datagrams();
        let syn = strings(&["198.18.0.1", "2000", "127.0.0.1", &at.port().to_string()]);
        assert_eq!(exit(send_syn(&syn, loopback)), exit(ExitCode::SUCCESS));
        let mut datagram = [0_u8; 64];
        let length = receiver.recv(&mut datagram).expect("a SYN");
        assert_eq!(
            datagram[..length],
            segment::syn(SocketAddrV4::new(OWN, 2000), at, super::SEQUENCE)
        );
        assert_eq!(exit(send_syn(&syn, refused)), failure);
        assert_eq!(exit(send_syn(&syn[..3], loopback)), failure);
        assert_eq!(
            exit(send_syn(&strings(&["a", "b", "c", "d"]), loopback)),
            failure
        );
    }

    #[test]
    fn watch_segments_runs_its_command_then_says_what_came_or_none() {
        let (success, failure) = (exit(ExitCode::SUCCESS), exit(ExitCode::FAILURE));
        let (socket, at) = datagrams();
        let came = answer(
            SocketAddrV4::new(MACHINE, 443),
            SocketAddrV4::new(OWN, 2000),
            SYN | ACK,
            0,
        );
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|sender| sender.send_to(&came, at))
            .expect("sent");
        let watch = strings(&["198.18.0.1", "2000", "true"]);
        let handed = std::cell::Cell::new(Some(socket));
        let given = || -> std::io::Result<OwnedFd> {
            Ok(OwnedFd::from(handed.take().expect("handed once")))
        };
        let zero = Duration::ZERO;
        assert_eq!(
            exit(watch_segments(&watch, given, ANSWERED_WITHIN)),
            success
        );
        assert_eq!(exit(watch_segments(&watch, loopback, zero)), success);
        let failing = strings(&["198.18.0.1", "2000", "false"]);
        assert_eq!(exit(watch_segments(&failing, loopback, zero)), failure);
        assert_eq!(exit(watch_segments(&watch, refused, zero)), failure);
        assert_eq!(exit(watch_segments(&watch[..2], loopback, zero)), failure);
        assert_eq!(exit(watch_segments(&watch[..1], loopback, zero)), failure);
        let nowhere = strings(&["here", "2000", "true"]);
        assert_eq!(exit(watch_segments(&nowhere, loopback, zero)), failure);
    }

    #[test]
    fn a_flood_sends_each_syn_when_it_is_due_at_its_rate() {
        let (_receiver, at) = datagrams();
        let randomness = drawn();
        let (sender, _) = datagrams();
        // 192 SYNs at 2,000 a second: the last is due 191 half-milliseconds
        // after the first, however fast the thread could send them.
        let (sent, took) = forged(
            &sender,
            (Ipv4Addr::new(198, 18, 0, 1), at),
            &mut randomness.as_slice(),
            (Duration::ZERO, 2_000),
        )
        .expect("one round of draws");
        assert_eq!(sent, 192);
        assert!(took >= Duration::from_micros(95_500), "{took:?}");
    }

    #[test]
    fn flood_syns_floods_while_its_client_connects_and_says_how_it_is_called() {
        let failure = exit(ExitCode::FAILURE);
        let (listener, machine_datagrams, at) = machine();
        let port = at.port();
        let quick = Flood {
            lasting: Duration::ZERO,
            rate: FLOOD.rate,
            connections: 1,
            apart: Duration::ZERO,
            within: FLOOD.within,
            answered_within: Duration::ZERO,
            clients: Ipv4Addr::new(127, 0, 0, 2),
        };
        let flood = strings(&["198.18.0.1", "127.0.0.1", &port.to_string()]);
        assert_eq!(
            exit(flood_syns(&flood, (loopback, loopback), &quick)),
            exit(ExitCode::SUCCESS)
        );
        reached(&machine_datagrams, at);
        // Without either socket nothing is sent.
        assert_eq!(
            exit(flood_syns(&flood, (refused, loopback), &quick)),
            failure
        );
        assert_eq!(
            exit(flood_syns(&flood, (loopback, refused), &quick)),
            failure
        );
        assert_eq!(
            exit(flood_syns(&flood[..2], (loopback, loopback), &quick)),
            failure
        );
        let ownless = strings(&["own", "127.0.0.1", "1"]);
        assert_eq!(
            exit(flood_syns(&ownless, (loopback, loopback), &quick)),
            failure
        );
        drop((listener, machine_datagrams));
    }

    #[test]
    fn the_five_kinds_are_the_prober_s_and_asked_from_the_network_they_name() {
        let prober = standing(Vec::new());
        for (kind, fields) in [
            ("synproxied", &["lan", "tcp/443", "7"][..]),
            ("window-scaled", &["lan", "tcp/443", "7"][..]),
            ("unspoofed", &["lan", "office", "tcp/22"][..]),
            ("bogon-refused", &["lan", "tcp/443"][..]),
            ("answered-afar", &["lan", "tcp/443"][..]),
        ] {
            let claim = crate::claim::Claim {
                id: kind.to_owned(),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{kind}"
            );
        }
    }
}

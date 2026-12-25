// SPDX-License-Identifier: Apache-2.0

//! A sender's ceiling spent by nothing sent in its name (attack-r9-1): the
//! prober, at its own address, sends what anybody may send in that
//! address's name, far past the ceiling -- over TCP, SYNs it never
//! completes, made by hand and sent on a raw socket as `flood-syns` sends
//! its own (`syns-in-its-name`); at a `WireGuard` port, handshake
//! initiations no key made, once the machine has answered the device it
//! stands as (`initiations-in-its-name`) -- and meanwhile its honest client
//! connects, or the device makes its handshake anew, and does
//! (docs/boot/testd.md, `proven`). The machine counts a connection once its
//! handshake completed, and a sender it has answered on what it answers it,
//! so neither is spent by what claims the address alone.

use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testd::segment;

use super::dhcp::Runner;
use super::forged::sent_once;
use super::{Joined, Prober, itself};
use crate::answer::{Answer, value};

/// How what is sent in a sender's name is paced, and when its honest
/// client begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InItsName {
    /// How long it is sent.
    lasting: Duration,
    /// How many are sent a second, evenly.
    rate: u64,
    /// How many are sent before the honest client begins.
    lead: u64,
    /// How long the honest client has.
    within: Duration,
}

impl InItsName {
    /// When the one after `sent` is due, from the first: `sent` at the
    /// rate.
    fn due(&self, sent: u64) -> Duration {
        Duration::from_micros(sent.saturating_mul(1_000_000) / self.rate.max(1))
    }
}

/// SYNs in the prober's own name: 150 a second for eight seconds, its
/// client connecting once 450 are sent -- three seconds in -- with four
/// seconds to. SSH's ceiling of connections -- 30 a minute and 5 at once,
/// the lowest a TCP opening has, which the claim is made of where no SYN
/// proxy answers -- would be passed by a count of SYNs at the sixth, within
/// the first thirtieth of a second, and the 450 before the client are 90
/// times its burst; such a count then lets about one SYN in 300 through:
/// the client's three in four seconds, sent again after one second and
/// three, are all held but about once in 100 asks, by chance -- which a
/// breaker of the claim leaves no room for, counting one a minute
/// (`atomos_config::expectations`). 1,200 SYNs over eight seconds stay within the
/// handshakes one address may begin
/// (`atomos_config::openings::HANDSHAKES_BEGUN`, 68 a second and 1,024 at
/// once), which the connections are counted beside: the client's are never
/// held by that guard.
pub(crate) const SYNS: InItsName = InItsName {
    lasting: Duration::from_secs(8),
    rate: 150,
    lead: 450,
    within: Duration::from_secs(4),
};

/// Handshake initiations in a device's own name: 10,000 a second for
/// fourteen seconds, the device's handshake begun anew once 20,000 are due
/// -- two seconds in -- with the ten seconds the prober gives any
/// handshake. The initiations are sent by another process, in the
/// namespace the internet is in, which the prober hears from only once it
/// ended: the device begins after the time the lead takes at the rate
/// ([`InItsName::due`]), not on a word of the sender's. A `WireGuard` port's
/// ceiling is 60 a second and 256 at once: spent within the first
/// fortieth of a second, after which a counter of what arrives lets about
/// one initiation in 170 through -- so that the device's two in ten seconds,
/// five apart as `WireGuard` sends them again, are both held, were they
/// sent at random against the initiations, but about once in 85 asks. They
/// are not -- one of two asks let the second through (2027-01-01) --, so a
/// breaker of the claim counts one a minute, which lets none through. An
/// initiation no key made is dropped by `WireGuard` as soon as it reads its
/// first MAC; its queue of handshakes would have to stand
/// still for a twentieth of a second to reach the 512 at which it answers
/// with cookies and holds each address to its own small rate -- the
/// device's as well, which the residue of a line-rate flood is
/// (docs/modules/wireguard.md), not what this claim asks.
pub(crate) const INITIATIONS: InItsName = InItsName {
    lasting: Duration::from_secs(14),
    rate: 10_000,
    lead: 20_000,
    within: Duration::from_secs(10),
};

/// A handshake initiation's length: message type 1, three reserved zeros,
/// and the 144 bytes after them (the protocol's whitepaper, section
/// 5.4.2), here drawn from the kernel's randomness -- which no key made, so
/// that its MAC is no MAC.
const INITIATION: usize = 148;

/// How long the honest client waits for its server's first words: SSH's
/// server speaks at once, and only on a connection its handshake's last
/// packet reached.
const SPOKEN: Duration = Duration::from_secs(2);

/// Whether the server spoke first on the connection `stream` within
/// `within`: where the client's last packet of the handshake went over its
/// sender's ceiling, the machine answered it with a reset, and the client,
/// connected on its side, reads no words but the reset -- its server never
/// spoke. The wait is `poll`'s.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn spoke(stream: &TcpStream, within: Duration) -> bool {
    let timeout = Timespec::from(within);
    let mut ready = [PollFd::new(stream, PollFlags::IN)];
    let mut first = [0_u8; 1];
    poll(&mut ready, Some(&timeout)).is_ok_and(|woke| woke > 0)
        && matches!((&mut &*stream).read(&mut first), Ok(1))
}

/// What is sent each round, `send` called for each when it is due at
/// `pace`'s rate, until its `lasting` has passed -- once at least, and
/// `led` called as soon as `send` said it sent `pace`'s lead: how many
/// `send` said it sent, and in how long. Where the lead is never sent,
/// `led` is dropped uncalled as the sending ends.
fn paced(
    pace: &InItsName,
    led: impl FnOnce(),
    mut send: impl FnMut() -> Result<bool, std::io::Error>,
) -> Result<(u64, Duration), std::io::Error> {
    let started = Instant::now();
    let (mut delivered, mut asked) = (0_u64, 0_u64);
    let mut led = Some(led);
    while asked == 0 || started.elapsed() < pace.lasting {
        let due = pace.due(asked);
        #[expect(
            clippy::disallowed_methods,
            reason = "test subject: the pace of what is sent in a sender's name, each when it \
                      is due for the rate asked, the time itself what is measured"
        )]
        std::thread::sleep(due.saturating_sub(started.elapsed()));
        asked += 1;
        delivered += u64::from(send()?);
        if delivered >= pace.lead
            && let Some(led) = led.take()
        {
            led();
        }
    }
    Ok((delivered, started.elapsed()))
}

/// A SYN from `own`, at a port and with a sequence number drawn from
/// `randomness`, to `machine`, sent on `socket`: whether it was. The port
/// is below Linux's own clients' (32768 and up), so that it is never the
/// honest client's.
fn syn_in_its_name(
    socket: impl AsFd,
    (own, machine): (Ipv4Addr, SocketAddrV4),
    randomness: &mut impl Read,
) -> Result<bool, std::io::Error> {
    let mut drawn = [0_u8; 6];
    randomness.read_exact(&mut drawn)?;
    let [p0, p1, s0, s1, s2, s3] = drawn;
    let port = 1024 + u16::from_be_bytes([p0, p1]) % 31_744;
    let packet = segment::syn(
        SocketAddrV4::new(own, port),
        machine,
        u32::from_be_bytes([s0, s1, s2, s3]),
    );
    Ok(sent_once(socket, &packet, machine))
}

/// `syns-in-its-name <own> <address> <port>`: SYNs from the address `own`
/// sent to the address and port on the socket `sending` gives --
/// `forged::raw_sender`'s -- as `pace` says, while the kernel's own client
/// connects there once, as soon as `pace`'s lead of SYNs is sent (or the
/// sending ended short of it). Said as whether it connected (`connected` or
/// `unconnected`), how many SYNs were sent, and in how many microseconds.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn syns_in_its_name(
    (own, machine): (Ipv4Addr, SocketAddrV4),
    sending: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    pace: &InItsName,
) -> ExitCode {
    let came = sending().and_then(|sender| {
        let mut randomness = atomos_syscall_process::random::Source;
        std::thread::scope(|scope| {
            let (tell, told) = std::sync::mpsc::channel();
            let connecting = scope.spawn(move || {
                // The lead sent, or the sending ended and its word with it.
                let _ = told.recv();
                TcpStream::connect_timeout(&machine.into(), pace.within)
                    .is_ok_and(|stream| spoke(&stream, SPOKEN))
            });
            let led = move || {
                let _ = tell.send(());
            };
            let sent = paced(pace, led, || {
                syn_in_its_name(&sender, (own, machine), &mut randomness)
            })?;
            let connected = connecting
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            Ok((connected, sent))
        })
    });
    match came {
        Ok((connected, (sent, took))) => {
            println!(
                "{} {sent} {}",
                if connected {
                    "connected"
                } else {
                    "unconnected"
                },
                took.as_micros()
            );
            ExitCode::SUCCESS
        }
        Err(error) => crate::program::exited("syns-in-its-name", Err(atomos_error::said(&error))),
    }
}

/// `initiations-in-its-name <address> <port>`: handshake initiations no
/// key made ([`INITIATION`]) sent to the address and port from a port of
/// this namespace's own address, as `pace` says, each drawn from
/// `randomness`. Said as how many were sent, and in how many microseconds.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn initiations_in_its_name(
    machine: SocketAddrV4,
    mut randomness: impl Read,
    pace: &InItsName,
) -> ExitCode {
    let came = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|socket| {
        socket.connect(machine)?;
        let mut initiation = [0_u8; INITIATION];
        // The lead is the prober's to keep, which hears this process only
        // once it ended (`InItsName::due`).
        paced(
            pace,
            || {},
            || {
                randomness.read_exact(&mut initiation[4..])?;
                initiation[..4].copy_from_slice(&[1, 0, 0, 0]);
                Ok(socket.send(&initiation).is_ok())
            },
        )
    });
    match came {
        Ok((sent, took)) => {
            println!("{sent} {}", took.as_micros());
            ExitCode::SUCCESS
        }
        Err(error) => {
            crate::program::exited("initiations-in-its-name", Err(atomos_error::said(&error)))
        }
    }
}

/// How many were sent, and in how long, read from what `printed` says
/// after `words` words of its own -- or why it is no count.
fn sent_in(printed: &str, words: usize) -> Option<(u64, Duration)> {
    let said: Vec<&str> = printed.split_whitespace().skip(words).collect();
    match said[..] {
        [sent, took] => Some((
            sent.parse().ok()?,
            Duration::from_micros(took.parse().ok()?),
        )),
        _ => None,
    }
}

/// Whether the honest client connected to `machine` while SYNs in its name
/// were sent, by what `syns-in-its-name` `printed`. Where none was sent the
/// claim was not asked, which a breaking run never takes for its fault.
fn connected_held(machine: SocketAddrV4, printed: &str) -> Answer {
    let whether = printed.split_whitespace().next();
    let Some((sent, took)) =
        sent_in(printed, 1).filter(|_| matches!(whether, Some("connected" | "unconnected")))
    else {
        return Answer::Unasked(format!(
            "not asked: syns-in-its-name said {printed:?}, which is no connection and count of SYNs"
        ));
    };
    let seconds = took.as_secs_f64();
    let at = format!("tcp/{} at {}", machine.port(), machine.ip());
    match (whether, sent) {
        (_, 0) => Answer::Unasked(format!(
            "not asked: {at}: no SYN could be sent in the prober's own name"
        )),
        (Some("connected"), _) => Answer::Ok(value(format!(
            "{at} connected while {sent} SYNs in the prober's own name were sent in {seconds:.1} s"
        ))),
        _ => Answer::Failed(format!(
            "{at} did not connect while {sent} SYNs in the prober's own name were sent in \
             {seconds:.1} s: its ceiling was spent by what anybody may send in its name"
        )),
    }
}

/// Why no handshake was made, by what its asking came to: nothing where it
/// was made, [`Answer::Ok`], and only there. Every other answer is written
/// out, so that a new one is placed here before it is read, never taken for
/// a handshake.
fn unmade(asked: Answer) -> Option<String> {
    match asked {
        Answer::Ok(_) => None,
        Answer::Measured(why)
        | Answer::Failed(why)
        | Answer::Refused(why)
        | Answer::Silent(why)
        | Answer::Stopped(why)
        | Answer::Unasked(why)
        | Answer::Unbuilt(why)
        | Answer::Unjudged(why)
        | Answer::Skipped(why) => Some(why),
        Answer::Compared(compared) => Some(compared.why),
        Answer::Reported(suite) => unmade(suite.answer),
        Answer::Elsewhere(whose) => Some(whose.to_owned()),
    }
}

/// Whether the device's handshake was `made` anew at `machine` while
/// initiations in its name were sent, as `initiations-in-its-name` said
/// it was `flooded`. It fails where none came in time, which the asking
/// says as [`Answer::Silent`]. Any other answer is the prober's own fault,
/// as is a flood that was not sent: the claim was not asked, which a
/// breaking run never takes for its fault.
fn handshake_held(machine: SocketAddrV4, made: Answer, flooded: Result<String, String>) -> Answer {
    let printed = match flooded {
        Ok(printed) => printed,
        Err(why) => return Answer::Unasked(format!("not asked: {why}")),
    };
    let Some((sent, took)) = sent_in(&printed, 0) else {
        return Answer::Unasked(format!(
            "not asked: initiations-in-its-name said {printed:?}, which is no count of initiations"
        ));
    };
    let seconds = took.as_secs_f64();
    let at = format!("udp/{} at {}", machine.port(), machine.ip());
    match (made, sent) {
        (_, 0) => Answer::Unasked(format!(
            "not asked: {at}: no initiation could be sent in the device's own name"
        )),
        (Answer::Silent(why), _) => Answer::Failed(format!(
            "{at}: no handshake was made anew while {sent} initiations in the device's own name \
             were sent in {seconds:.1} s -- its ceiling spent by what anybody may send in its \
             name: {why}"
        )),
        (made, _) => match unmade(made) {
            None => Answer::Ok(value(format!(
                "{at}: a handshake made anew while {sent} initiations in the device's own name \
                 were sent in {seconds:.1} s"
            ))),
            Some(why) => Answer::Unasked(format!(
                "not asked: {at}: the device's handshake was not asked for anew: {why}"
            )),
        },
    }
}

/// What makes a device's handshake with the machine anew
/// (`tunnels::handshaken`), and what waits ([`std::thread::sleep`]) -- or
/// a test's stand-ins.
pub(super) type Handshaking<'a> = (
    &'a (dyn Fn(&Joined) -> Answer + Sync),
    &'a (dyn Fn(Duration) + Sync),
);

impl Prober {
    /// Whether the sender's ceiling at `port` of the machine's address on
    /// `network` is spent by nothing sent in the prober's own name, asked
    /// by `runner` -- over UDP, as the device the prober stands as there,
    /// by `handshaking`.
    pub(super) fn proven(
        &self,
        network: &str,
        port: &str,
        (runner, handshaking): (Runner<'_>, Handshaking<'_>),
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        match port.split_once('/') {
            Some(("tcp", _)) => match self.facing(network, port) {
                Ok((side, own, machine, program)) => {
                    let (own, address, number) = (
                        own.to_string(),
                        machine.ip().to_string(),
                        machine.port().to_string(),
                    );
                    let argv = [
                        "ip",
                        "netns",
                        "exec",
                        side.namespace.as_str(),
                        &program,
                        "syns-in-its-name",
                        &own,
                        &address,
                        &number,
                    ];
                    match runner(&argv) {
                        Ok(printed) => connected_held(machine, &printed),
                        Err(why) => unasked(why),
                    }
                }
                Err(why) => unasked(why),
            },
            Some(("udp", number)) => match number.parse() {
                Ok(number) => self.answered_in_its_name(network, number, (runner, handshaking)),
                Err(_) => unasked(format!("{port} is no port")),
            },
            _ => unasked(format!("{port} is no port")),
        }
    }

    /// Whether the device the prober stands as at the `WireGuard` port
    /// `number` makes its handshake anew -- once made before anything was
    /// sent, so that the machine has answered it -- while initiations in
    /// its own name are sent from the side the internet is, asked by
    /// `runner`.
    fn answered_in_its_name(
        &self,
        network: &str,
        number: u16,
        (runner, (handshake, pause)): (Runner<'_>, Handshaking<'_>),
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let joined = match &self.joined {
            Ok(joined) => joined,
            Err(why) => return unasked(why.clone()),
        };
        let Some(joined) = joined.iter().find(|joined| joined.device.port == number) else {
            return unasked(format!(
                "the prober stands as no device at udp/{number} on {network}: `atomos test` \
                 hands it one whose pair the build made, or its own (Q-159, Q-251)"
            ));
        };
        let (Some((public, _)), Ok(machine), Ok(program)) = (
            self.way_out(),
            joined.endpoint.parse::<SocketAddrV4>(),
            itself(),
        ) else {
            return unasked(format!(
                "the device at udp/{number} joins from the internet at {}, which the prober \
                 is not the machine's way to",
                joined.endpoint
            ));
        };
        // None before the flood says nothing of the ceiling: the claim was
        // not asked, which a breaking run never takes for its fault.
        if let Some(why) = unmade(handshake(joined)) {
            return Answer::Unasked(format!(
                "udp/{number}: no handshake before anything was sent in the device's own name: \
                 {why}"
            ));
        }
        let (address, port) = (machine.ip().to_string(), machine.port().to_string());
        let argv = [
            "ip",
            "netns",
            "exec",
            public.as_str(),
            &program,
            "initiations-in-its-name",
            &address,
            &port,
        ];
        let (made, flooded) = std::thread::scope(|scope| {
            let making = scope.spawn(|| {
                pause(INITIATIONS.due(INITIATIONS.lead));
                handshake(joined)
            });
            let flooded = runner(&argv);
            let made = making
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            (made, flooded)
        });
        handshake_held(machine, made, flooded)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::super::tests::standing;
    use super::super::{Address, Device, Internet, Joined, Network, Side, Stand};
    use super::{
        INITIATION, InItsName, connected_held, handshake_held, initiations_in_its_name, paced,
        sent_in, syn_in_its_name, syns_in_its_name,
    };
    use crate::answer::{Answer, value};

    /// The prober's own address on the uplink, and the machine's.
    const OWN: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
    const MACHINE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

    fn exit(code: ExitCode) -> String {
        format!("{code:?}")
    }

    /// A pace that sends once and lets its client begin at once.
    const QUICK: InItsName = InItsName {
        lasting: Duration::ZERO,
        rate: 1_000,
        lead: 0,
        within: Timeout::Answer.duration(),
    };

    /// A socket of the loopback's, handed over as a raw one is.
    fn loopback() -> std::io::Result<OwnedFd> {
        Ok(OwnedFd::from(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?))
    }

    /// No socket, as the kernel refuses a raw one without `CAP_NET_RAW`.
    fn refused() -> std::io::Result<OwnedFd> {
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }

    /// A port of the loopback's, its datagrams held -- what a SYN sent on a
    /// stand-in for a raw socket reaches -- and where.
    fn datagrams() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket of the loopback");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        (socket, at)
    }

    /// The uplink, which the internet reaches into and the prober stands
    /// for as its server, its address handed by it -- and the machine's.
    fn uplink() -> super::super::Prober {
        let mut prober = standing(vec![Side {
            network: Network {
                name: "uplink".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::Exposed,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand: Stand::Server {
                own: OWN,
                target: MACHINE,
                prefix: 24,
            },
            named: None,
            another: None,
        }]);
        prober.targets.insert("uplink".to_owned(), MACHINE);
        prober.own.insert("uplink".to_owned(), OWN);
        prober
    }

    /// The device `sensor` on `vpn`, joined at the machine's uplink address
    /// at `port`.
    fn joined(port: u16) -> Joined {
        Joined {
            namespace: "device0".to_owned(),
            interface: "join0".to_owned(),
            endpoint: format!("{MACHINE}:{port}"),
            device: Device {
                network: "vpn".to_owned(),
                name: "sensor".to_owned(),
                own: Ipv4Addr::new(10, 99, 0, 2),
                target: Ipv4Addr::new(10, 99, 0, 1),
                private: "private".to_owned(),
                server: "server".to_owned(),
                port,
                allowed: vec!["10.99.0.0/24".to_owned()],
            },
        }
    }

    /// Whether `socket` has something to read within `within`: the wait is
    /// `poll`'s.
    fn readable(socket: &impl std::os::fd::AsFd, within: Duration) -> bool {
        atomos_testkit::peers::readable_within(socket, within)
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_is_taken_where_its_server_speaks_first_and_never_where_it_is_reset() {
        use std::io::Write as _;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let at = listener.local_addr().expect("its address");
        for (case, held) in [("spoken", true), ("ended", false), ("reset", false)] {
            let mut client = std::net::TcpStream::connect(at).expect("connected");
            let (mut server, _) = listener.accept().expect("accepted");
            match case {
                // Spoken first, as SSH's server does.
                "spoken" => server.write_all(b"SSH-2.0-x\r\n").expect("said"),
                // Ended at once, as a connection refused is.
                "ended" => server.shutdown(std::net::Shutdown::Both).expect("ended"),
                // Reset, as the machine answers a client's last packet of
                // the handshake over its sender's ceiling: a socket closed
                // with what it was sent unread is reset (tcp(7)).
                _ => {
                    client.write_all(b"x").expect("sent");
                    assert!(readable(&server, Timeout::Answer.duration()), "arrived");
                    drop(server);
                }
            }
            assert_eq!(
                super::spoke(&client, Timeout::Answer.duration()),
                held,
                "{case}"
            );
        }
        // Silent: nothing to read is no word spoken, read at once.
        let client = std::net::TcpStream::connect(at).expect("connected");
        let (server, _) = listener.accept().expect("accepted");
        assert!(!super::spoke(&client, Duration::ZERO));
        drop(server);
    }

    #[test]
    fn what_is_sent_in_its_name_is_paced_at_its_rate_and_sent_once_at_least() {
        // 20 at 2,000 a second: the last is due 19 half-milliseconds after
        // the first, and none is sent ahead of its time -- the one due as
        // the sending's time ends is the last -- however late a loaded
        // machine wakes the sender, which then sends fewer; a pace of none
        // sends once all the same.
        let (count, rate) = (20_u64, 2_000_u64);
        let pace = InItsName {
            lasting: Duration::from_micros(count * 1_000_000 / rate),
            rate,
            ..QUICK
        };
        let mut tries = 0_u64;
        let (sent, took) = paced(
            &pace,
            || {},
            || {
                tries += 1;
                Ok(tries % 2 == 0)
            },
        )
        .expect("sent");
        assert!((1..=count + 1).contains(&tries), "{tries}");
        assert_eq!(sent, tries / 2);
        assert!(
            took.as_micros() >= u128::from((count - 1) * 1_000_000 / rate),
            "{took:?}"
        );
        // Told as soon as the fifth was sent: at the tenth try, every other
        // of which sends -- the sending ended by its failure at the
        // thirteenth, never by its time.
        let endless = InItsName {
            lasting: Timeout::Answer.duration(),
            rate: 1_000_000,
            lead: 5,
            ..QUICK
        };
        let tries = std::cell::Cell::new(0_u64);
        let led = std::cell::Cell::new(None);
        let ended = paced(
            &endless,
            || led.set(Some(tries.get())),
            || {
                tries.set(tries.get() + 1);
                match tries.get() {
                    13.. => Err(std::io::Error::other("ended")),
                    try_number => Ok(try_number % 2 == 0),
                }
            },
        );
        assert!(ended.is_err());
        assert_eq!(led.get(), Some(10));
        let mut once = 0;
        assert_eq!(
            paced(
                &QUICK,
                || {},
                || {
                    once += 1;
                    Ok(true)
                }
            )
            .map(|(sent, _)| sent)
            .ok(),
            Some(1)
        );
        // A lead never sent is never told.
        let unled = InItsName { lead: 2, ..QUICK };
        let told = std::cell::Cell::new(false);
        assert!(paced(&unled, || told.set(true), || Ok(true)).is_ok());
        assert!(!told.get());
        let failed = paced(&QUICK, || {}, || Err(std::io::Error::other("refused")));
        assert!(failed.is_err());
    }

    #[test]
    fn a_lead_is_due_at_its_count_at_the_rate() {
        // The device's handshake begins two seconds in: 20,000 at 10,000 a
        // second.
        assert_eq!(
            super::INITIATIONS.due(super::INITIATIONS.lead).as_millis(),
            2_000
        );
        // The client's, three seconds in: 450 at 150 a second.
        assert_eq!(super::SYNS.due(super::SYNS.lead).as_millis(), 3_000);
        assert_eq!(QUICK.due(0), Duration::ZERO);
    }

    #[test]
    fn a_syn_in_its_name_is_from_its_own_address_at_a_port_no_client_of_its_takes() {
        let (receiver, at) = datagrams();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let drawn = [0xFF_u8, 0xFF, 0, 0, 0, 7];
        assert_eq!(
            syn_in_its_name(&sender, (OWN, at), &mut drawn.as_slice()).ok(),
            Some(true)
        );
        let mut datagram = [0_u8; 64];
        let length = receiver.recv(&mut datagram).expect("the SYN");
        let syn = atomos_testd::segment::read(&datagram[..length]).expect("a segment");
        assert_eq!(*syn.source.ip(), OWN);
        assert!((1024..32_768).contains(&syn.source.port()), "{syn:?}");
        assert_eq!(syn.destination, at);
        // Nothing drawn, nothing sent.
        assert!(syn_in_its_name(&sender, (OWN, at), &mut [0_u8; 2].as_slice()).is_err());
    }

    #[test]
    fn syns_in_its_name_are_sent_while_its_client_connects_and_say_how_it_is_called() {
        let failure = exit(ExitCode::FAILURE);
        // The port listened on, its datagrams held: what the stand-in for
        // a raw socket sends there reaches the test's own socket, never
        // another's that the kernel gave the port to.
        let (held, listener) = (0..16)
            .find_map(|_| {
                let (held, at) = datagrams();
                TcpListener::bind(at).ok().map(|listener| (held, listener))
            })
            .expect("a port of both kinds");
        let port = listener.local_addr().expect("its address").port();
        let asked = (OWN, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        assert_eq!(
            exit(syns_in_its_name(asked, loopback, &QUICK)),
            exit(ExitCode::SUCCESS)
        );
        assert_eq!(exit(syns_in_its_name(asked, refused, &QUICK)), failure);
        drop((listener, held));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_honest_client_connects_once_its_lead_of_syns_is_sent() {
        // Three SYNs before the client, at 1,000 a second, sent for a
        // hundred times as long as the lead takes, so that a loaded
        // machine's late wakes still send the lead within it. Oracle: the
        // SYNs that arrived by the time the server took the client's
        // connection.
        let (lead, rate) = (3_u64, 1_000_u64);
        let pace = InItsName {
            lasting: Duration::from_micros(100 * lead * 1_000_000 / rate),
            rate,
            lead,
            ..QUICK
        };
        let (held, listener) = (0..16)
            .find_map(|_| {
                let (held, at) = datagrams();
                TcpListener::bind(at).ok().map(|listener| (held, listener))
            })
            .expect("a port of both kinds");
        let port = listener.local_addr().expect("its address").port();
        let asked = (OWN, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        held.set_nonblocking(true).expect("read without a wait");
        let ended = std::thread::scope(|scope| {
            let sending = scope.spawn(|| exit(syns_in_its_name(asked, loopback, &pace)));
            assert!(
                readable(&listener, Timeout::Answer.duration()),
                "the client connected"
            );
            let (mut server, _) = listener.accept().expect("accepted");
            // Each SYN the stand-in sends is a datagram of the loopback's,
            // there as soon as it is sent.
            let mut datagram = [0_u8; 64];
            let before = std::iter::from_fn(|| held.recv(&mut datagram).ok()).count();
            assert!(before >= 3, "{before} SYNs before the client");
            std::io::Write::write_all(&mut server, b"SSH-2.0-x\r\n").expect("said");
            sending.join().expect("ended")
        });
        assert_eq!(ended, exit(ExitCode::SUCCESS));
    }

    #[test]
    fn initiations_in_its_name_are_no_key_s_and_say_how_they_are_called() {
        let failure = exit(ExitCode::FAILURE);
        let (receiver, at) = datagrams();
        let asked = SocketAddrV4::new(Ipv4Addr::LOCALHOST, at.port());
        let randomness = atomos_syscall_process::random::Source;
        assert_eq!(
            exit(initiations_in_its_name(asked, randomness, &QUICK)),
            exit(ExitCode::SUCCESS)
        );
        let mut datagram = [0_u8; 256];
        let length = receiver.recv(&mut datagram).expect("an initiation");
        assert_eq!(length, INITIATION);
        assert_eq!(datagram[..4], [1, 0, 0, 0]);
        // No randomness: nothing sent.
        assert_eq!(
            exit(initiations_in_its_name(asked, std::io::empty(), &QUICK)),
            failure
        );
    }

    #[test]
    fn what_was_sent_in_its_name_is_read_back_or_said_unreadable() {
        let micros =
            |read: Option<(u64, Duration)>| read.map(|(sent, took)| (sent, took.as_micros()));
        assert_eq!(
            micros(sent_in("connected 800 8000123\n", 1)),
            Some((800, 8_000_123))
        );
        assert_eq!(micros(sent_in("2 3", 0)), Some((2, 3)));
        assert_eq!(sent_in("2", 0), None);
        assert_eq!(sent_in("two 3", 0), None);
        assert_eq!(sent_in("2 three", 0), None);
        let machine = SocketAddrV4::new(MACHINE, 22);
        assert_eq!(
            connected_held(machine, "connected 800 8000123"),
            Answer::Ok(value(
                "tcp/22 at 198.18.0.10 connected while 800 SYNs in the prober's own name were \
                 sent in 8.0 s"
            ))
        );
        assert_eq!(
            connected_held(machine, "unconnected 800 8000123"),
            Answer::Failed(
                "tcp/22 at 198.18.0.10 did not connect while 800 SYNs in the prober's own name \
                 were sent in 8.0 s: its ceiling was spent by what anybody may send in its name"
                    .to_owned()
            )
        );
        assert_eq!(
            connected_held(machine, "connected 0 8000123"),
            Answer::Unasked(
                "not asked: tcp/22 at 198.18.0.10: no SYN could be sent in the prober's own name"
                    .to_owned()
            )
        );
        for unreadable in ["maybe 800 8000123", "connected 800", ""] {
            assert_eq!(
                connected_held(machine, unreadable),
                Answer::Unasked(format!(
                    "not asked: syns-in-its-name said {unreadable:?}, which is no connection and count of \
                     SYNs"
                ))
            );
        }
    }

    #[test]
    fn a_handshake_made_anew_under_initiations_in_its_name_holds_and_none_fails() {
        let machine = SocketAddrV4::new(MACHINE, 51820);
        let made = || Answer::Ok(value("made"));
        assert_eq!(
            handshake_held(machine, made(), Ok("280000 14000000".to_owned())),
            Answer::Ok(value(
                "udp/51820 at 198.18.0.10: a handshake made anew while 280000 initiations in the \
                 device's own name were sent in 14.0 s"
            ))
        );
        // Silent is what the asking says where none came in time.
        assert_eq!(
            handshake_held(
                machine,
                Answer::Silent("none".to_owned()),
                Ok("280000 14000000".to_owned())
            ),
            Answer::Failed(
                "udp/51820 at 198.18.0.10: no handshake was made anew while 280000 initiations \
                 in the device's own name were sent in 14.0 s -- its ceiling spent by what \
                 anybody may send in its name: none"
                    .to_owned()
            )
        );
        // No other answer is a handshake either, nor the ceiling's fault:
        // the device could not ask for one, each by its own words.
        for other in [
            Answer::Failed("other".to_owned()),
            Answer::Measured("other".to_owned()),
            Answer::Refused("other".to_owned()),
            Answer::Stopped("other".to_owned()),
            Answer::Unasked("other".to_owned()),
            Answer::Unbuilt("other".to_owned()),
            Answer::Unjudged("other".to_owned()),
            Answer::Elsewhere("other"),
            Answer::compared(true, "other".to_owned(), String::new(), String::new()),
        ] {
            let answer = handshake_held(machine, other, Ok("280000 14000000".to_owned()));
            // Not asked is a red of the claim where nothing is broken, and
            // no outcome of a fault's where its breaker broke it.
            assert!(answer.fails() && !answer.holds(), "{answer:?}");
            assert_eq!((answer.word(), answer.outcome()), ("failed", None));
            assert_eq!(
                answer,
                Answer::Unasked(
                    "not asked: udp/51820 at 198.18.0.10: the device's handshake was not asked \
                     for anew: other"
                        .to_owned()
                )
            );
        }
        assert_eq!(
            handshake_held(machine, made(), Ok("0 14000000".to_owned())),
            Answer::Unasked(
                "not asked: udp/51820 at 198.18.0.10: no initiation could be sent in the device's own name"
                    .to_owned()
            )
        );
        assert_eq!(
            handshake_held(machine, made(), Ok("many".to_owned())),
            Answer::Unasked(
                "not asked: initiations-in-its-name said \"many\", which is no count of initiations"
                    .to_owned()
            )
        );
        assert_eq!(
            handshake_held(machine, made(), Err("refused".to_owned())),
            Answer::Unasked("not asked: refused".to_owned())
        );
    }

    #[test]
    fn a_tcp_port_is_asked_with_syns_from_the_prober_s_own_address_on_its_network() {
        let prober = uplink();
        let asked = std::cell::RefCell::new(Vec::new());
        let runner = |argv: &[&str]| {
            asked.borrow_mut().push(argv.join(" "));
            Ok("connected 800 8000123".to_owned())
        };
        let never = |_: &Joined| Answer::Failed("not asked".to_owned());
        let still = |_: Duration| {};
        assert!(matches!(
            prober.proven("uplink", "tcp/22", (&runner, (&never, &still))),
            Answer::Ok(_)
        ));
        let asked = asked.into_inner();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0].starts_with("ip netns exec probe0 ")
                && asked[0].ends_with(" syns-in-its-name 198.18.0.1 198.18.0.10 22"),
            "{asked:?}"
        );
        let refused = |_: &[&str]| Err("refused".to_owned());
        assert_eq!(
            prober.proven("uplink", "tcp/22", (&refused, (&never, &still))),
            Answer::Unasked("not asked: refused".to_owned())
        );
        assert_eq!(
            prober.proven("office", "tcp/22", (&refused, (&never, &still))),
            Answer::Unasked("not asked: no wire is on office".to_owned())
        );
        for port in ["22", "sctp/22", "udp/many"] {
            assert_eq!(
                prober.proven("uplink", port, (&refused, (&never, &still))),
                Answer::Unasked(format!("not asked: {port} is no port"))
            );
        }
    }

    #[test]
    fn a_wireguard_port_is_asked_as_its_device_once_answered_and_again_under_initiations() {
        let mut prober = uplink();
        let flooded = |argv: &[&str]| {
            assert!(
                argv.join(" ").starts_with("ip netns exec probe0 ")
                    && argv
                        .join(" ")
                        .ends_with(" initiations-in-its-name 198.18.0.10 51820"),
                "{argv:?}"
            );
            Ok("280000 14000000".to_owned())
        };
        let made = |_: &Joined| Answer::Ok(value("made"));
        let still = |_: Duration| {};
        // No device handed, and none at the port.
        prober.joined = Err("no device handed".to_owned());
        assert_eq!(
            prober.proven("uplink", "udp/51820", (&flooded, (&made, &still))),
            Answer::Unasked("not asked: no device handed".to_owned())
        );
        prober.joined = Ok(vec![joined(51821)]);
        assert!(matches!(
            prober.proven("uplink", "udp/51820", (&flooded, (&made, &still))),
            Answer::Unasked(why) if why.contains("stands as no device at udp/51820 on uplink")
        ));
        prober.joined = Ok(vec![joined(51821), joined(51820)]);
        // The device begins anew once the lead is due: two seconds in.
        let paused = std::sync::Mutex::new(Vec::new());
        let lead = |pause: Duration| paused.lock().expect("held").push(pause.as_millis());
        assert!(matches!(
            prober.proven("uplink", "udp/51820", (&flooded, (&made, &lead))),
            Answer::Ok(_)
        ));
        assert_eq!(paused.into_inner().expect("held"), [2_000]);
        // A handshake that is never made fails before anything is sent.
        let never = |_: &Joined| Answer::Silent("none".to_owned());
        let unsent = |_: &[&str]| -> Result<String, String> { panic!("nothing is sent") };
        assert_eq!(
            prober.proven("uplink", "udp/51820", (&unsent, (&never, &still))),
            Answer::Unasked(
                "udp/51820: no handshake before anything was sent in the device's own name: none"
                    .to_owned()
            )
        );
        // One made before and none after.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let once = |_: &Joined| {
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                Answer::Ok(value("made"))
            } else {
                Answer::Silent("none".to_owned())
            }
        };
        assert!(matches!(
            prober.proven("uplink", "udp/51820", (&flooded, (&once, &still))),
            Answer::Failed(why) if why.contains("no handshake was made anew")
        ));
        // An endpoint that is none, and no way out.
        let mut unreached = joined(51820);
        unreached.endpoint = "vpn.example.org:51820".to_owned();
        prober.joined = Ok(vec![unreached]);
        assert!(matches!(
            prober.proven("uplink", "udp/51820", (&flooded, (&made, &still))),
            Answer::Unasked(why) if why.contains("which the prober is not the machine's way to")
        ));
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What crosses the machine, and what answers on a wire: the listeners in every
//! namespace, echoes, the hardware address that answers for an address, and a
//! connection from one network through the machine to another.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};

use super::dhcp::Runner;
use super::{Asked, Prober, run};
use crate::answer::{Answer, output_within};

/// Whether `address` answers an echo sent from inside `namespace`: three, a
/// second apart, each given two seconds -- one answer is enough.
pub(super) fn echoed(namespace: &str, address: Ipv4Addr) -> bool {
    output_within(
        &[
            "ip",
            "netns",
            "exec",
            namespace,
            "busybox",
            "ping",
            "-c",
            "3",
            "-W",
            "2",
            &address.to_string(),
        ],
        Duration::from_secs(20),
    )
    .is_ok_and(|ran| ran.worked)
}

/// Listen at `address` on every one of `ports` until stopped -- each
/// `tcp/<port>` or `udp/<port>` -- taking each connection and closing it, and
/// sending each datagram back: what a probe asks is whether it gets an
/// answer, and a UDP port that never answers is not open to a scanner. Every
/// port is had before any is answered on, so that nothing answers where one
/// of them could not be had.
///
/// # Errors
///
/// A port that is not one, or could not be had.
pub(crate) fn listen(address: Ipv4Addr, ports: &[String]) -> Result<(), String> {
    let answering = ports
        .iter()
        .map(|written| bound(address, written))
        .collect::<Result<Vec<_>, _>>()?;
    std::thread::scope(|scope| {
        for socket in &answering {
            scope.spawn(|| socket.answer());
        }
    });
    Ok(())
}

/// A port [`listen`] has, and answers on.
enum Answering {
    /// A stream port, by the name it is said by where a connection to it
    /// cannot be accepted.
    Stream(std::net::TcpListener, String),
    /// A datagram port.
    Datagrams(std::net::UdpSocket),
}

/// The port `written` at `address`, had: or why it is no port, or could not
/// be had.
fn bound(address: Ipv4Addr, written: &str) -> Result<Answering, String> {
    let held =
        |error: std::io::Error| format!("{address}:{written}: {}", atomos_error::said(&error));
    match Port::read(written) {
        Some(Port {
            protocol: Protocol::Tcp,
            number,
        }) => Ok(Answering::Stream(
            std::net::TcpListener::bind((address, number.get())).map_err(held)?,
            format!("{address}:{written}"),
        )),
        Some(Port {
            protocol: Protocol::Udp,
            number,
        }) => Ok(Answering::Datagrams(
            std::net::UdpSocket::bind((address, number.get())).map_err(held)?,
        )),
        None => Err(format!("{written:?} is no port")),
    }
}

impl Answering {
    /// Each connection taken and closed, or each datagram sent back to its
    /// sender, for as long as the port is had.
    fn answer(&self) {
        match self {
            Self::Stream(listener, socket) => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the accept loop's backoff (atomos_journal::accepting): a process \
                              out of descriptors is let time pass before it accepts again, and \
                              nothing says when a descriptor is closed"
                )]
                taken(listener.incoming(), socket, std::thread::sleep);
            }
            Self::Datagrams(socket) => {
                let mut datagram = [0_u8; 2048];
                while let Ok((length, sender)) = socket.recv_from(&mut datagram) {
                    let _ = socket.send_to(&datagram[..length], sender);
                }
            }
        }
    }
}

/// Each of `connections` taken and closed, for as long as they come: one
/// that could not be accepted waited out by `pause` and said, as
/// [`atomos_journal::accepting`] has it -- never asked again at once, which
/// spins at a whole core while the process is out of descriptors.
fn taken<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    pause: impl FnMut(Duration),
) {
    atomos_journal::accepting::serve(connections, socket, drop, pause, crate::say);
}

/// How many packets `namespace`'s wire has received, as the kernel counts
/// them: none where it cannot be asked.
pub(super) fn received(namespace: &str) -> u64 {
    packets_received(
        &run(&["ip", "-n", namespace, "-s", "link", "show", "dev", "wire"]).unwrap_or_default(),
    )
}

/// The packets received, as `ip -s link show` says them: the second count
/// under its `RX:` heading.
fn packets_received(shown: &str) -> u64 {
    let mut lines = shown.lines();
    lines
        .by_ref()
        .find(|line| line.trim_start().starts_with("RX:"))
        .and_then(|_| lines.next())
        .and_then(|counts| counts.split_whitespace().nth(1))
        .and_then(|packets| packets.parse().ok())
        .unwrap_or(0)
}

impl Prober {
    /// Whether a connection from `from` to the prober's own address on `to`,
    /// at `port`, gets through the machine, and whether it should.
    pub(super) fn crossing(&self, from: &str, to: &str, asked: Asked, should: bool) -> Answer {
        let (Some(source), Some(own)) = (self.side(from), self.own.get(to)) else {
            return Answer::Failed(format!(
                "not asked: the prober stands on {from} and {to} not both"
            ));
        };
        let reached = Self::reachable(&source.namespace, *own, asked);
        crossed((from, to, *own), asked, reached, should)
    }
}

/// What a connection from `from` to the prober's own address `own` on `to`
/// -- or an echo -- that `reached` across the machine, or did not, or could
/// not be sent, answers where it `should` get through or not.
fn crossed(
    (from, to, own): (&str, &str, Ipv4Addr),
    asked: Asked,
    reached: Result<bool, String>,
    should: bool,
) -> Answer {
    let sent = match asked {
        Asked::Echo => format!("an echo from {from} to {own} on {to}"),
        Asked::Port(_) => format!("a connection from {from} to {own} on {to}, port {asked},"),
    };
    match reached {
        Ok(crossed) if crossed == should => Answer::Ok,
        Ok(crossed) => Answer::Failed(format!(
            "{sent} {}",
            if crossed {
                "got through"
            } else {
                "did not get through"
            }
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// Whether the machine, at `own` on the wire in `namespace`, answers there
/// for `address` -- with the hardware address it answers for its own, as a
/// host on the wire would be told -- and whether it should.
pub(super) fn answering(namespace: &str, own: Ipv4Addr, address: &str, should: bool) -> Answer {
    answered_for(own, address, should, |asked| neighbour(namespace, asked))
}

/// Whether the hardware address that answers for `address`, as `answers`
/// finds the one that answers for an address on the wire, is the one that
/// answers for the machine's own address `own` -- and whether it should be:
/// [`answering`]'s verdict, the wire asked by `answers`.
fn answered_for(
    own: Ipv4Addr,
    address: &str,
    should: bool,
    answers: impl Fn(&str) -> Result<Option<String>, String>,
) -> Answer {
    let machine = match answers(&own.to_string()) {
        Ok(Some(machine)) => machine,
        Ok(None) => {
            return Answer::Failed(format!(
                "nothing answers for the machine's own address {own}"
            ));
        }
        Err(why) => return Answer::Failed(why),
    };
    match answers(address) {
        Ok(Some(answered)) if answered == machine => {
            if should {
                Answer::Ok
            } else {
                Answer::Failed(format!("the machine answers for {address}, as {machine}"))
            }
        }
        Ok(answered) if should => Answer::Failed(match answered {
            Some(other) => {
                format!("{address} is answered by {other}, and the machine is {machine}")
            }
            None => format!("nothing answers for {address}"),
        }),
        Ok(_) => Answer::Ok,
        Err(why) => Answer::Failed(why),
    }
}

/// What a client sends the machine it reaches ([`reached_apart`]): a line,
/// whose bytes the machine's kernel is to acknowledge, whatever the service
/// makes of them.
const SENT: &str = "atomos-reached\r\n";

/// How long a client in the prober's namespace keeps a neighbour's answer
/// against a later one, in hundredths of a second: Linux's `locktime`.
const LOCKTIME: &str = "/proc/sys/net/ipv4/neigh/wire/locktime";

impl Prober {
    /// Whether a client on the wire the prober stands on in `network`
    /// reaches the machine at its address there on `port` (`tcp/<port>`)
    /// and has what it sends acknowledged (Q-492, the coordinator's decision
    /// of 2026-12-22) -- asked as a client asks that takes the latest answer
    /// to its question for a neighbour, as Windows and macOS do, where Linux
    /// keeps the first for `locktime`: the namespace's `locktime` 0 for the
    /// while, the neighbour forgotten, asked for, and a moment longer waited
    /// than any proxy's answer waits (`proxy_delay`, 0.8 s), so that a later
    /// answer stands. Then a connection, a line sent, and the kernel's count
    /// of the bytes the machine acknowledged read while it lasts (`ss`'s
    /// `bytes_acked`): a provider that answered for the machine would take
    /// the client's packets one way through itself, the machine's answers
    /// coming back past it, and its tracking would drop what the client
    /// sends after the handshake -- which a scan, seeing the handshake
    /// answered, never tells. Each step run by `runner`.
    pub(super) fn reached_apart(&self, network: &str, port: Port, runner: Runner<'_>) -> Answer {
        let (side, address) = match self.approach(network, network) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        if port.protocol != Protocol::Tcp {
            return Answer::Failed(format!("not asked: {} is no TCP port", port.written()));
        }
        let number = port.number.to_string();
        let script = reaching(address, &number);
        match runner(&["ip", "netns", "exec", &side.namespace, "sh", "-c", &script]) {
            Ok(printed) => acknowledged(&printed, address, &number),
            Err(why) => Answer::Failed(why),
        }
    }
}

/// The steps of [`reached_apart`], for `sh` in the prober's namespace: the
/// `locktime` it found set back, and the neighbour forgotten again, however
/// the connection went.
fn reaching(address: Ipv4Addr, port: &str) -> String {
    format!(
        "held=$(cat {LOCKTIME}); echo 0 > {LOCKTIME}; ip neigh flush to {address} dev wire; \
         busybox ping -c 1 -W 1 {address} >/dev/null 2>&1; sleep 1.5; \
         (printf '{}'; sleep 3) | socat -T 5 - TCP:{address}:{port},connect-timeout=3 \
         >/dev/null 2>&1 & i=0; while [ $i -lt 40 ]; do ss -tinH dst {address}:{port}; \
         sleep 0.05; i=$((i + 1)); done; wait; echo \"$held\" > {LOCKTIME}; \
         ip neigh flush to {address} dev wire",
        SENT.replace('\r', "\\r").replace('\n', "\\n")
    )
}

/// What `ss` said of the connection, judged: held where the machine
/// acknowledged every byte sent -- the count can hold the handshake's one
/// besides -- and otherwise what it acknowledged, or that no connection was
/// seen.
fn acknowledged(printed: &str, address: Ipv4Addr, port: &str) -> Answer {
    let most = printed
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("bytes_acked:"))
        .filter_map(|count| count.parse::<usize>().ok())
        .max();
    match most {
        Some(count) if count >= SENT.len() => Answer::Ok,
        Some(count) => Answer::Failed(format!(
            "a connection to {address} on tcp/{port} was made, and of the {} bytes sent the \
             machine acknowledged {} -- what a client meets whose packets reach the machine one \
             way and its answers another: {}",
            SENT.len(),
            count.saturating_sub(1),
            printed.trim()
        )),
        None => Answer::Failed(format!(
            "no connection to {address} on tcp/{port} was seen: {}",
            printed.trim()
        )),
    }
}

/// The hardware address that answers for `address` on the wire in
/// `namespace`, asked as a host there asks for a neighbour -- `arping`, the
/// first reply -- or None when nothing does. Patient enough for an answer the
/// kernel delays, as it delays one it gives for a neighbour (`proxy_delay`).
fn neighbour(namespace: &str, address: &str) -> Result<Option<String>, String> {
    let ran = output_within(
        &[
            "ip", "netns", "exec", namespace, "busybox", "arping", "-f", "-c", "3", "-w", "5",
            "-I", "wire", address,
        ],
        Duration::from_secs(20),
    )?;
    Ok(replied(&ran.printed))
}

/// The hardware address in the first reply `arping` printed: `Unicast reply
/// from 192.168.10.30 [52:54:0:0:30:2] 0.512ms`.
fn replied(printed: &str) -> Option<String> {
    printed.lines().find_map(|line| {
        let (_, after) = line.split_once(" reply from ")?;
        let (_, bracketed) = after.split_once('[')?;
        let (hardware, _) = bracketed.split_once(']')?;
        Some(hardware.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_port::Port;
    use atomos_testkit::listening;
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::standing;
    use super::super::{Address, Asked, Internet, Network, Side, Stand};
    use super::{SENT, acknowledged, answered_for, crossed, listen, reaching, replied, taken};
    use crate::answer::Answer;

    #[test]
    fn a_client_reaches_a_machine_apart_where_every_byte_it_sent_is_acknowledged() {
        // Equivalence partitions of what `ss` says: every byte acknowledged
        // (held, the handshake's count beside); the handshake's alone, the
        // client's bytes dropped on the way (failed, saying so); nothing
        // seen. The boundary: one byte short of the line.
        let address = Ipv4Addr::new(192, 168, 30, 20);
        let all = format!(
            "ESTAB 0 0 192.168.30.100:41234 192.168.30.20:22\n\t cubic wscale:7,7 rto:204 \
             bytes_sent:{} bytes_acked:{} segs_out:4",
            SENT.len(),
            SENT.len() + 1
        );
        assert_eq!(acknowledged(&all, address, "22"), Answer::Ok);
        let Answer::Failed(why) = acknowledged(
            "ESTAB 0 16 192.168.30.100:41234 192.168.30.20:22\n\t bytes_sent:16 \
             bytes_acked:1 unacked:1",
            address,
            "22",
        ) else {
            panic!("a handshake alone held");
        };
        assert!(why.contains("acknowledged 0"), "{why}");
        let short = format!("bytes_acked:{}", SENT.len() - 1);
        assert!(matches!(
            acknowledged(&short, address, "22"),
            Answer::Failed(_)
        ));
        let Answer::Failed(why) = acknowledged("", address, "22") else {
            panic!("nothing seen held");
        };
        assert!(why.starts_with("no connection"), "{why}");
    }

    #[test]
    fn a_client_apart_takes_the_latest_answer_and_waits_past_a_proxy_s() {
        // What the steps say, as `sh` reads them: the locktime set to 0 and
        // set back, the neighbour forgotten before and after, a wait longer
        // than a proxy's 0.8 s, the line sent escaped for `printf`.
        let steps = reaching(Ipv4Addr::new(192, 168, 30, 20), "22");
        for told in [
            "echo 0 > /proc/sys/net/ipv4/neigh/wire/locktime",
            "echo \"$held\" > /proc/sys/net/ipv4/neigh/wire/locktime",
            "sleep 1.5",
            "printf 'atomos-reached\\r\\n'",
            "TCP:192.168.30.20:22,connect-timeout=3",
            "ss -tinH dst 192.168.30.20:22",
        ] {
            assert!(steps.contains(told), "{told}: {steps}");
        }
        assert_eq!(
            steps
                .matches("ip neigh flush to 192.168.30.20 dev wire")
                .count(),
            2
        );
    }

    #[test]
    fn a_client_apart_is_asked_in_the_namespace_it_stands_in_and_only_for_tcp() {
        // Equivalence partitions of the claim: a wire the prober stands on
        // as a client, the machine's address there known (asked, in the
        // side's namespace, at that address, and judged by what `ss` said);
        // a network it stands on nowhere; a port not TCP's; a step that
        // could not run (failed, saying why).
        let mut prober = standing(vec![Side {
            network: Network {
                name: "lan".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober
            .targets
            .insert("lan".to_owned(), Ipv4Addr::new(192, 168, 46, 20));
        let asked = std::cell::RefCell::new(Vec::new());
        let every_byte = format!("ESTAB 0 0 bytes_acked:{}", SENT.len() + 1);
        let answering = |argv: &[&str]| -> Result<String, String> {
            asked.borrow_mut().push(argv[..5].join(" "));
            assert!(argv[6].contains("TCP:192.168.46.20:445,"), "{}", argv[6]);
            Ok(every_byte.clone())
        };
        assert_eq!(
            prober.reached_apart("lan", Port::tcp(445), &answering),
            Answer::Ok
        );
        assert_eq!(*asked.borrow(), ["ip netns exec probe0 sh"]);
        let Answer::Failed(why) = prober.reached_apart("office", Port::tcp(445), &answering) else {
            panic!("a network the prober stands on nowhere asked");
        };
        assert!(why.starts_with("not asked: no wire is on office"), "{why}");
        let Answer::Failed(why) = prober.reached_apart("lan", Port::udp(53), &answering) else {
            panic!("a UDP port asked");
        };
        assert!(why.starts_with("not asked"), "{why}");
        assert_eq!(asked.borrow().len(), 1, "nothing run for what is not asked");
        let refused = |_: &[&str]| -> Result<String, String> {
            Err("ip: Cannot open network namespace".to_owned())
        };
        assert_eq!(
            prober.reached_apart("lan", Port::tcp(445), &refused),
            Answer::Failed("ip: Cannot open network namespace".to_owned())
        );
    }

    #[test]
    fn what_a_wire_received_is_the_kernel_s_count() {
        let shown = "4: wire@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue\n    \
                     link/ether 52:54:00:00:31:01 brd ff:ff:ff:ff:ff:ff\n    \
                     RX:  bytes packets errors dropped  missed   mcast\n            \
                     1286      17      0       0       0       0\n    \
                     TX:  bytes packets errors dropped carrier collsns\n             \
                     866       9      0       0       0       0\n";
        assert_eq!(super::packets_received(shown), 17);
        assert_eq!(
            super::packets_received(""),
            0,
            "nothing said, nothing counted"
        );
    }

    #[test]
    fn a_listener_takes_a_connection_and_sends_a_datagram_back() {
        use std::time::Instant;
        // Ports drawn for the listener to take (`listening::candidate`) --
        // and held by a program of the machine, now and then, or by another
        // test that drew the same. A listener that could not take
        // its ports says so at once, and is started again on others; one
        // that could is proven by its echo before its connection is asked
        // (`asked`).
        let started = Instant::now();
        let answer = loop {
            assert!(
                started.elapsed() < Timeout::Start.duration(),
                "no listener answered"
            );
            let tcp = listening::candidate();
            let udp = listening::candidate();
            let ports = vec![format!("tcp/{tcp}"), format!("udp/{udp}")];
            let (told, heard) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = told.send(listen(Ipv4Addr::LOCALHOST, &ports));
            });
            if let Some(answer) = asked((tcp, udp), &heard) {
                break answer;
            }
        };
        assert_eq!(answer, b"atomos");
        assert!(listen(Ipv4Addr::LOCALHOST, &["sctp/9".to_owned()]).is_err());
    }

    #[test]
    fn a_port_is_read_as_a_claim_writes_one_and_no_other_way() {
        // Boundary: port 0, which binds whatever the kernel picks, and a
        // number with a sign, which `str::parse` takes -- each before a
        // protocol that is none, so a reader that took the first would
        // name the second instead; oracle: `Port::read`'s refusal, the
        // first word named.
        for written in ["tcp/0", "udp/0", "tcp/+7"] {
            assert_eq!(
                listen(
                    Ipv4Addr::LOCALHOST,
                    &[written.to_owned(), "sctp/9".to_owned()]
                ),
                Err(format!("{written:?} is no port"))
            );
        }
    }

    #[test]
    fn a_port_another_holds_is_refused_and_named() {
        // The error a listener gives where its port is had already: on every
        // run, not only when another test took the candidate in between.
        let holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let number = holder.local_addr().expect("its address").port();
        let why =
            listen(Ipv4Addr::LOCALHOST, &[format!("tcp/{number}")]).expect_err("the port is held");
        assert!(
            why.starts_with(&format!("127.0.0.1:tcp/{number}: ")),
            "{why}"
        );
    }

    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_taken_and_closed() {
        use std::io::Read as _;
        // Out of descriptors three times, then a connection, then once more:
        // each failure waited out, twice as long as the one before, a run
        // begun again after the connection between -- and the connection
        // taken and closed, its other end reading the end at once.
        let (accepted, mut client) = std::os::unix::net::UnixStream::pair().expect("a pair");
        let out_of_descriptors = || Err(std::io::Error::from_raw_os_error(24));
        let mut paused = Vec::new();
        taken(
            vec![
                out_of_descriptors(),
                out_of_descriptors(),
                out_of_descriptors(),
                Ok(accepted),
                out_of_descriptors(),
            ],
            "127.0.0.1:tcp/80",
            |pause| paused.push(pause.as_millis()),
        );
        assert_eq!(paused, [10, 20, 40, 10]);
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).expect("the end"), 0);
    }

    /// The datagram sent back from `udp` -- sent again until it is -- and
    /// then a connection taken on `tcp`; or nothing, once the listener says
    /// it could not take them or five seconds have passed. In that order,
    /// because the echo proves whose both ports are: no program but the
    /// listener echoes here, and the listener binds the stream port before
    /// the datagram port and answers on neither until it has both. A
    /// connection asked first could be taken by a foreign listener on a
    /// stream port taken in between, and would prove nothing.
    fn asked(
        (tcp, udp): (u16, u16),
        heard: &std::sync::mpsc::Receiver<Result<(), String>>,
    ) -> Option<Vec<u8>> {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let asking = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let mut waiting =
            atomos_cryptography::tls::Uninterrupted::new(&asking, Duration::from_millis(200));
        let mut answer = [0_u8; 16];
        // Each datagram waits up to 200 ms for its echo, the event: one sent
        // before the listener bound its port is lost, and the socket, not
        // connected, is told no refusal (Linux reports a port unreachable
        // to a connected datagram socket alone), so the next is sent once
        // the wait for the echo is over, never at once.
        while started.elapsed() < Duration::from_secs(5) {
            if heard.try_recv().is_ok() {
                return None;
            }
            asking.send_to(b"atomos", ("127.0.0.1", udp)).expect("sent");
            if let Ok((length, _)) = waiting.received(|socket| socket.recv_from(&mut answer)) {
                return std::net::TcpStream::connect(("127.0.0.1", tcp))
                    .ok()
                    .map(|_| answer[..length].to_vec());
            }
        }
        None
    }

    #[test]
    fn a_neighbour_is_the_hardware_address_of_the_first_reply() {
        // As busybox's arping printed it, asked from one namespace for a veth
        // in another; and as it prints nothing answering.
        let answered = "ARPING 10.9.0.2 from 10.9.0.1 va\n\
                        Unicast reply from 10.9.0.2 [BA:09:2b:3d:06:dc] 0.007ms\n\
                        Sent 1 probe(s) (0 broadcast(s))\n\
                        Received 1 response(s) (0 request(s), 0 broadcast(s))\n";
        assert_eq!(replied(answered).as_deref(), Some("ba:09:2b:3d:06:dc"));
        let unanswered = "ARPING 10.9.0.77 from 10.9.0.1 va\n\
                          Sent 2 probe(s) (0 broadcast(s))\n\
                          Received 0 response(s) (0 request(s), 0 broadcast(s))\n";
        assert_eq!(replied(unanswered), None);
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A route claim holds where a connection, or an echo, from one network to the prober's
    /// address on another gets through the machine exactly where the claim says it should
    /// (Q-144, Q-255).
    ///
    /// The cases: what was asked (a port, an echo), whether it got through, whether it should,
    /// and a probe that could not be sent.
    ///
    /// Decided by: the claim's meaning -- held where the two agree, else a failure that names
    /// what was sent and what came of it.
    #[test]
    fn a_crossing_holds_where_it_got_through_as_it_should_and_says_what_was_sent() {
        let own = Ipv4Addr::new(10, 1, 0, 2);
        let port = Asked::Port(Port::tcp(80));
        let at = ("lan", "wan", own);
        assert_eq!(crossed(at, port, Ok(true), true), Answer::Ok);
        assert_eq!(crossed(at, Asked::Echo, Ok(false), false), Answer::Ok);
        assert_eq!(
            crossed(at, port, Ok(true), false),
            Answer::Failed(
                "a connection from lan to 10.1.0.2 on wan, port tcp/80, got through".to_owned()
            )
        );
        assert_eq!(
            crossed(at, Asked::Echo, Ok(false), true),
            Answer::Failed("an echo from lan to 10.1.0.2 on wan did not get through".to_owned())
        );
        assert_eq!(
            crossed(at, port, Err("nmap failed".to_owned()), true),
            Answer::Failed("nmap failed".to_owned())
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A claim that the machine answers on the wire for an address (a proxied neighbour) holds
    /// where the hardware address answering for it is the one answering for the machine's own
    /// address, and the claim that it does not holds where another, or nothing, answers.
    ///
    /// The cases: what answers for the machine's own address (its card, nothing, a failed ask)
    /// and for the address (the machine, another, nothing, a failed ask), each way the claim
    /// may say it should.
    ///
    /// Decided by: the claim's meaning, and the failure naming who answered.
    #[test]
    fn an_address_is_answered_for_by_the_machine_where_its_own_hardware_answers() {
        const MACHINE: &str = "52:54:00:00:30:02";
        let own = Ipv4Addr::new(192, 168, 10, 1);
        let wire = |address: &'static str, answer: Result<Option<&'static str>, &'static str>| {
            move |asked: &str| -> Result<Option<String>, String> {
                if asked == "192.168.10.1" {
                    return Ok(Some(MACHINE.to_owned()));
                }
                assert_eq!(asked, address, "only the claim's address is asked");
                answer
                    .map(|found| found.map(str::to_owned))
                    .map_err(str::to_owned)
            }
        };
        let by_machine = wire("192.168.10.30", Ok(Some(MACHINE)));
        assert_eq!(
            answered_for(own, "192.168.10.30", true, by_machine),
            Answer::Ok
        );
        assert_eq!(
            answered_for(own, "192.168.10.30", false, by_machine),
            Answer::Failed(format!(
                "the machine answers for 192.168.10.30, as {MACHINE}"
            ))
        );
        let by_another = wire("192.168.10.31", Ok(Some("52:54:00:00:31:01")));
        assert_eq!(
            answered_for(own, "192.168.10.31", true, by_another),
            Answer::Failed(format!(
                "192.168.10.31 is answered by 52:54:00:00:31:01, and the machine is {MACHINE}"
            ))
        );
        assert_eq!(
            answered_for(own, "192.168.10.31", false, by_another),
            Answer::Ok
        );
        let by_nobody = wire("192.168.10.32", Ok(None));
        assert_eq!(
            answered_for(own, "192.168.10.32", true, by_nobody),
            Answer::Failed("nothing answers for 192.168.10.32".to_owned())
        );
        let unasked = wire("192.168.10.33", Err("arping ended"));
        assert_eq!(
            answered_for(own, "192.168.10.33", false, unasked),
            Answer::Failed("arping ended".to_owned())
        );
        // The machine's own address unanswered, or not asked: nothing to
        // compare with, and the claim's address is never asked.
        let silent = |asked: &str| -> Result<Option<String>, String> {
            assert_eq!(asked, "192.168.10.1", "the machine's own address first");
            Ok(None)
        };
        assert_eq!(
            answered_for(own, "192.168.10.30", true, silent),
            Answer::Failed("nothing answers for the machine's own address 192.168.10.1".to_owned())
        );
        let failing = |_: &str| -> Result<Option<String>, String> { Err("no wire".to_owned()) };
        assert_eq!(
            answered_for(own, "192.168.10.30", false, failing),
            Answer::Failed("no wire".to_owned())
        );
    }
}

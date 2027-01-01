// SPDX-License-Identifier: Apache-2.0

//! What crosses the machine, and what answers on a wire: the listeners in every
//! namespace, echoes, the hardware address that answers for an address, and a
//! connection from one network through the machine to another.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_testd::values::Listened;

use super::dhcp::Runner;
use super::ports::Reached;
use super::{ECHO, Prober, run};
use crate::answer::{Answer, Unran, output_within, value};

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

/// Listen at `address` on every one of `ports` until stopped -- each a
/// TCP or a UDP port -- taking each connection and closing it, and sending
/// each datagram back: what a probe asks is whether it gets an answer, and
/// a UDP port that never answers is not open to a scanner. Each LLDP agent
/// among them, `lldp/<network>`, is started on the side's card
/// ([`super::announcing`]). Where `clear`, each connection is answered in
/// plaintext before it is closed ([`in_the_clear`]). Each `held/<port>` is
/// a UDP echo that answers as a server does, out of memory of its own
/// taken for the request ([`answered_holding`]): the runaway's sibling
/// (`exhaustion:runaway_service`, taken off until it is typed: roadmap
/// M4.331).
///
/// # Errors
///
/// A port, or an agent's socket, that could not be had.
pub(crate) fn listen(address: Ipv4Addr, ports: &[Listened], clear: bool) -> Result<(), String> {
    let agents: Vec<String> = ports
        .iter()
        .filter_map(|listened| match listened {
            Listened::Agent(written) => Some(written.clone()),
            Listened::Port { .. } | Listened::Held { .. } => None,
        })
        .collect();
    let (mut answering, _) = super::announcing::announced(&agents)?;
    for listened in ports {
        let unbound = |written: &str, error: std::io::Error| {
            format!("{address}:{written}: {}", atomos_error::said(&error))
        };
        let (written, tcp, number) = match listened {
            Listened::Agent(_) => continue,
            Listened::Held { written, number } => {
                let socket = std::net::UdpSocket::bind((address, *number))
                    .map_err(|error| unbound(written, error))?;
                answering.push(std::thread::spawn(move || {
                    let mut datagram = [0_u8; 2048];
                    while let Ok((length, sender)) = socket.recv_from(&mut datagram) {
                        let _ = socket.send_to(&answered_holding(&datagram[..length]), sender);
                    }
                }));
                continue;
            }
            Listened::Port {
                written,
                tcp,
                number,
            } => (written, tcp, number),
        };
        let held = |error: std::io::Error| unbound(written, error);
        if *tcp {
            let listener = std::net::TcpListener::bind((address, *number)).map_err(held)?;
            let socket = format!("{address}:{written}");
            answering.push(std::thread::spawn(move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the accept loop's backoff (atomos_serving::accepting): a \
                              process out of descriptors is let time pass before it accepts \
                              again, and nothing says when a descriptor is closed"
                )]
                taken(
                    listener.incoming(),
                    &socket,
                    if clear { in_the_clear } else { drop },
                    std::thread::sleep,
                );
            }));
        } else {
            let socket = std::net::UdpSocket::bind((address, *number)).map_err(held)?;
            answering.push(std::thread::spawn(move || {
                let mut datagram = [0_u8; 2048];
                while let Ok((length, sender)) = socket.recv_from(&mut datagram) {
                    let _ = socket.send_to(&datagram[..length], sender);
                }
            }));
        }
    }
    for thread in answering {
        let _ = thread.join();
    }
    Ok(())
}

/// How much memory a held echo takes for each request it answers
/// ([`answered_holding`]), in bytes: 64 MiB, above the most the C library
/// ever serves from its heap (`M_MMAP_THRESHOLD`'s ceiling, 32 MiB on a
/// 64-bit machine; mallopt(3)), so that each request's is mapped afresh and
/// unmapped once answered -- charged to the echo's group anew each time,
/// never a page a request before it left behind.
pub(crate) const REQUEST_HELD: usize = 64 << 20;

/// `datagram`'s echo, made in [`REQUEST_HELD`] bytes of memory taken for it,
/// every page of it written before the answer is: what a server does that
/// reads a request into working memory of its own. A group over its
/// throttle -- its own or one above it -- makes the echo wait for every
/// page it takes (the kernel's `memory.high`: cgroup-v2.rst), as a server
/// beside a runaway waits; an echo that takes nothing would answer however
/// throttled its group stood (the gateway's QEMU run of
/// `exhaustion:runaway_service`'s breaker, 2026-12-31: the runaway's own
/// throttle lifted, the workload holding 11.66 GB, over its throttle, and the
/// plain echo answered every request).
fn answered_holding(datagram: &[u8]) -> Vec<u8> {
    let mut held = vec![0xa5_u8; REQUEST_HELD.max(datagram.len())];
    held[..datagram.len()].copy_from_slice(datagram);
    std::hint::black_box(&mut held);
    held.truncate(datagram.len());
    held
}

/// What a server that speaks no TLS says to whoever connects.
const CLEAR: &[u8] = b"HTTP/1.0 400 Bad Request\r\n\r\n";

/// How much of what its client says such a server reads, and how long it
/// waits for more.
const HEARD: u64 = 1 << 20;
const HEARD_WITHIN: Duration = Duration::from_secs(2);

/// `stream` answered in plaintext, whatever its client says, and closed
/// once the client did: closed with its client's hello unread, the kernel
/// resets the connection, and the client may meet the reset before the
/// answer.
fn in_the_clear(mut stream: std::net::TcpStream) {
    use std::io::Write as _;

    let answered = stream
        .write_all(CLEAR)
        .and_then(|()| stream.shutdown(std::net::Shutdown::Write));
    if answered.is_ok() {
        let heard = atomos_cryptography::tls::Uninterrupted::new(stream, HEARD_WITHIN);
        let _ = std::io::copy(&mut std::io::Read::take(heard, HEARD), &mut std::io::sink());
    }
}

/// Each of `connections` taken and answered by `answer` -- closed, where
/// that is [`drop`] --, for as long as they come: one
/// that could not be accepted waited out by `pause` and said, as
/// [`atomos_serving::accepting`] has it -- never asked again at once, which
/// spins at a whole core while the process is out of descriptors.
fn taken<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    answer: impl FnMut(S),
    pause: impl FnMut(Duration),
) {
    atomos_serving::accepting::serve(connections, socket, answer, pause, |priority, _, line| {
        crate::program::say(priority, line);
    });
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
    /// at `port`, gets through the machine, and whether it should -- never
    /// asked where the machine is absent on either: a crossing that cannot
    /// get through says nothing of a machine that is not there, and a
    /// claim that nothing crosses would hold of it unasked.
    pub(super) fn crossing(&self, from: &str, to: &str, port: &str, should: bool) -> Answer {
        if let Some(why) = self.absent.get(from).or_else(|| self.absent.get(to)) {
            return Answer::Unasked(format!("not asked: {why}"));
        }
        let (Some(source), Some(own)) = (self.side(from), self.own.get(to)) else {
            return Answer::Unasked(format!(
                "not asked: the prober stands on {from} and {to} not both"
            ));
        };
        let sent = if port == ECHO {
            format!("an echo from {from} to {own} on {to}")
        } else {
            format!("a connection from {from} to {own} on {to}, port {port},")
        };
        got_through(
            &sent,
            Self::reachable(&source.namespace, *own, port),
            should,
        )
    }
}

/// The answer to whether what was `sent` across the machine -- an echo or a
/// connection, as a person reads it -- got through as it `should`, having
/// met `reached` on the far side's listener, or why that could not be asked:
/// where it held, whether it got through is its raw answer. Where it should
/// and did not, refused where it was turned away -- the listener takes every
/// connection, so a reset came from the machine -- and no answer where
/// nothing came back; where it should not and did, another answer.
fn got_through(sent: &str, reached: Result<Reached, Answer>, should: bool) -> Answer {
    match (reached, should) {
        (Ok(Reached::Answered), true) => Answer::Ok(value(format!("{sent} got through"))),
        (Ok(Reached::TurnedAway | Reached::Unanswered), false) => {
            Answer::Ok(value(format!("{sent} did not get through")))
        }
        (Ok(Reached::Answered), false) => Answer::Failed(format!("{sent} got through")),
        (Ok(Reached::TurnedAway), true) => {
            Answer::Refused(format!("{sent} did not get through: it was turned away"))
        }
        (Ok(Reached::Unanswered), true) => Answer::Silent(format!("{sent} did not get through")),
        (Err(unasked), _) => unasked,
    }
}

/// Whether the machine, at `own` on the wire in `namespace`, answers there
/// for `address` -- with the hardware address it answers for its own, as a
/// host on the wire would be told -- and whether it should.
pub(super) fn answering(namespace: &str, own: Ipv4Addr, address: &str, should: bool) -> Answer {
    let machine = match neighbour(namespace, &own.to_string()) {
        Ok(Some(machine)) => machine,
        Ok(None) => {
            return Answer::Silent(format!(
                "nothing answers for the machine's own address {own}"
            ));
        }
        Err(why) => return why.into(),
    };
    match neighbour(namespace, address) {
        Ok(answered) => answered_for((address, &machine), answered, should),
        Err(why) => why.into(),
    }
}

/// The answer to whether the machine, whose hardware address is `machine`,
/// answers for `address` as it `should`, the first reply having come from
/// `answered`: another answer where another card answered, or the machine
/// where it should not; no answer where nothing answered. Where it held,
/// who answered or that none did is its raw answer.
fn answered_for(
    (address, machine): (&str, &str),
    answered: Option<String>,
    should: bool,
) -> Answer {
    match answered {
        Some(answered) if answered == machine => {
            if should {
                Answer::Ok(value(format!("{address} is answered by {answered}")))
            } else {
                Answer::Failed(format!("the machine answers for {address}, as {machine}"))
            }
        }
        Some(other) if should => Answer::Failed(format!(
            "{address} is answered by {other}, and the machine is {machine}"
        )),
        None if should => Answer::Silent(format!("nothing answers for {address}")),
        Some(other) => Answer::Ok(value(format!("{address} is answered by {other}"))),
        None => Answer::Ok(value(format!("nothing answers for {address}"))),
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
    pub(super) fn reached_apart(&self, network: &str, port: &str, runner: Runner<'_>) -> Answer {
        let (side, address) = match self.approach(network, network) {
            Ok(approached) => approached,
            Err(why) => return Answer::Unasked(format!("not asked: {why}")),
        };
        let Some(number) = port
            .strip_prefix("tcp/")
            .filter(|number| number.parse::<u16>().is_ok())
        else {
            return Answer::Unasked(format!("not asked: {port:?} is no TCP port"));
        };
        let script = reaching(address, number);
        match runner(&["ip", "netns", "exec", &side.namespace, "sh", "-c", &script]) {
            Ok(printed) => acknowledged(&printed, address, number),
            Err(why) => Answer::Failed(why),
        }
    }
}

/// The steps of [`reached_apart`], for `sh` in the prober's namespace: the
/// `locktime` it found set back, and the neighbour forgotten again, however
/// the connection went. What socat complained of is printed beside what
/// `ss` says: why a connection was not made.
fn reaching(address: Ipv4Addr, port: &str) -> String {
    format!(
        "held=$(cat {LOCKTIME}); echo 0 > {LOCKTIME}; ip neigh flush to {address} dev wire; \
         busybox ping -c 1 -W 1 {address} >/dev/null 2>&1; sleep 1.5; \
         (printf '{}'; sleep 3) | socat -T 5 - TCP:{address}:{port},connect-timeout=3 \
         2>&1 >/dev/null & i=0; while [ $i -lt 40 ]; do ss -tinH dst {address}:{port}; \
         sleep 0.05; i=$((i + 1)); done; wait; echo \"$held\" > {LOCKTIME}; \
         ip neigh flush to {address} dev wire",
        SENT.replace('\r', "\\r").replace('\n', "\\n")
    )
}

/// What `ss` said of the connection, judged: held where the machine
/// acknowledged every byte sent -- the count can hold the handshake's one
/// besides -- and otherwise what it acknowledged, or that no connection was
/// seen: refused where socat's connect was turned away -- a reset, or an
/// ICMP error -- and no answer where it timed out.
fn acknowledged(printed: &str, address: Ipv4Addr, port: &str) -> Answer {
    let most = printed
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("bytes_acked:"))
        .filter_map(|count| count.parse::<usize>().ok())
        .max();
    match most {
        Some(count) if count >= SENT.len() => {
            Answer::Ok(value(format!("{count} bytes acknowledged")))
        }
        Some(count) => Answer::Failed(format!(
            "a connection to {address} on tcp/{port} was made, and of the {} bytes sent the \
             machine acknowledged {} -- what a client meets whose packets reach the machine one \
             way and its answers another: {}",
            SENT.len(),
            count.saturating_sub(1),
            printed.trim()
        )),
        None => {
            let why = format!(
                "no connection to {address} on tcp/{port} was seen: {}",
                printed.trim()
            );
            // socat's warnings and errors, as socat 1.8 says them, each
            // ending in the system's own words for the error: `socat[7] W
            // connect(5, AF=2 10.0.0.1:22, 16): Connection refused`, or
            // `socat[7] W connecting to AF=2 10.0.0.1:22: Connection timed
            // out` before its error line says `Operation now in progress`.
            let errors: Vec<&str> = printed
                .lines()
                .filter(|line| line.contains("] W ") || line.contains("] E "))
                .filter_map(|line| Some(line.rsplit_once(": ")?.1.trim()))
                .collect();
            let said = |words: &[&str]| errors.iter().any(|error| words.contains(error));
            if said(&[
                "Connection refused",
                "No route to host",
                "Network is unreachable",
            ]) {
                Answer::Refused(why)
            } else if said(&["Connection timed out"]) {
                Answer::Silent(why)
            } else {
                Answer::Failed(why)
            }
        }
    }
}

/// The hardware address that answers for `address` on the wire in
/// `namespace`, asked as a host there asks for a neighbour -- `arping`, the
/// first reply -- or None when nothing does. Patient enough for an answer the
/// kernel delays, as it delays one it gives for a neighbour (`proxy_delay`).
fn neighbour(namespace: &str, address: &str) -> Result<Option<String>, Unran> {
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

    use atomos_testkit::listening;
    use atomos_testkit::timeout::Timeout;

    use super::super::ports::Reached;
    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{SENT, acknowledged, answered_for, got_through, listen, reaching, replied, taken};
    use crate::answer::{Answer, value};

    /// Verifies: M0.268 (a passing claim keeps its evidence), `routes`,
    /// `no-route`, `echoed` and `not-echoed`. Technique: decision table of
    /// whether it should cross and whether it did, and an asking that failed.
    /// Oracle: docs/boot/testd.md ("What it says") -- a held answer carries
    /// what was sent and whether it got through, as a person reads it; a
    /// failed one says the same as its reason; one not asked, why.
    #[test]
    fn what_crossed_the_machine_is_said_as_it_was_sent_and_held_to_whether_it_should() {
        let sent = "a connection from lan to 192.168.30.100 on dmz, port tcp/80,";
        assert_eq!(
            got_through(sent, Ok(Reached::Answered), true),
            Answer::Ok(value(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, got through"
            ))
        );
        assert_eq!(
            got_through(sent, Ok(Reached::Unanswered), false),
            Answer::Ok(value(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, did not get through"
            ))
        );
        assert_eq!(
            got_through(sent, Ok(Reached::TurnedAway), false),
            Answer::Ok(value(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, did not get through"
            ))
        );
        // Shut where it should be open: refused where it was turned away,
        // no answer where nothing came back (M3.226).
        assert_eq!(
            got_through(sent, Ok(Reached::TurnedAway), true),
            Answer::Refused(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, did not get \
                 through: it was turned away"
                    .to_owned()
            )
        );
        assert_eq!(
            got_through(sent, Ok(Reached::Unanswered), true),
            Answer::Silent(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, did not get through"
                    .to_owned()
            )
        );
        assert_eq!(
            got_through(sent, Ok(Reached::Answered), false),
            Answer::Failed(
                "a connection from lan to 192.168.30.100 on dmz, port tcp/80, got through"
                    .to_owned()
            )
        );
        for should in [true, false] {
            assert_eq!(
                got_through(
                    sent,
                    Err(Answer::Unasked(
                        "not asked: \"tcp/x\" is no port".to_owned()
                    )),
                    should
                ),
                Answer::Unasked("not asked: \"tcp/x\" is no port".to_owned())
            );
        }
    }

    /// Verifies: M0.268 (a passing claim keeps its evidence), `answers-for`
    /// and `answers-not-for`. Technique: equivalence partitions of what
    /// answered for the address -- the machine, another, none, an asking
    /// that failed -- each where it should and should not be the machine.
    /// Oracle: docs/boot/testd.md ("What it says") -- a held answer carries
    /// who answered, or that none did; a failed one says whom it found.
    #[test]
    fn who_answers_for_an_address_is_said_and_held_to_whether_it_should_be_the_machine() {
        let machine = "52:54:00:00:30:02";
        let other = || Some("52:54:00:00:31:07".to_owned());
        let at = |answered, should| answered_for(("192.168.30.40", machine), answered, should);
        assert_eq!(
            at(Some(machine.to_owned()), true),
            Answer::Ok(value("192.168.30.40 is answered by 52:54:00:00:30:02"))
        );
        assert_eq!(
            at(Some(machine.to_owned()), false),
            Answer::Failed(
                "the machine answers for 192.168.30.40, as 52:54:00:00:30:02".to_owned()
            )
        );
        assert_eq!(
            at(other(), true),
            Answer::Failed(
                "192.168.30.40 is answered by 52:54:00:00:31:07, and the machine is \
                 52:54:00:00:30:02"
                    .to_owned()
            )
        );
        assert_eq!(
            at(None, true),
            Answer::Silent("nothing answers for 192.168.30.40".to_owned())
        );
        assert_eq!(
            at(other(), false),
            Answer::Ok(value("192.168.30.40 is answered by 52:54:00:00:31:07"))
        );
        assert_eq!(
            at(None, false),
            Answer::Ok(value("nothing answers for 192.168.30.40"))
        );
    }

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
        assert_eq!(
            acknowledged(&all, address, "22"),
            Answer::Ok(value(format!("{} bytes acknowledged", SENT.len() + 1)))
        );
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
    fn a_client_apart_that_made_no_connection_was_refused_or_unanswered_as_socat_says() {
        // Requirement: a connection turned away is told from one nobody
        // answered (M3.226). Technique: partition of socat 1.8's
        // complaints, as it printed them connecting to a closed port, to an
        // address with no route and to one that drops: refused, an ICMP
        // error, a timed-out connect. Oracle: socat's own lines.
        let address = Ipv4Addr::new(192, 168, 30, 20);
        for complaint in ["Connection refused", "No route to host"] {
            let said = format!(
                "2026/12/27 08:21:17 socat[1727598] W connect(5, AF=2 192.168.30.20:22, 16): \
                 {complaint}\n2026/12/27 08:21:17 socat[1727598] E TCP:192.168.30.20:22: \
                 {complaint}\n"
            );
            let Answer::Refused(why) = acknowledged(&said, address, "22") else {
                panic!("{complaint}: not refused");
            };
            assert!(why.starts_with("no connection"), "{why}");
        }
        let timed_out = "2026/12/27 08:21:44 socat[1746847] W connecting to AF=2 \
                         192.168.30.20:22: Connection timed out\n\
                         2026/12/27 08:21:44 socat[1746847] E TCP:192.168.30.20:22: Operation \
                         now in progress\n";
        assert!(matches!(
            acknowledged(timed_out, address, "22"),
            Answer::Silent(_)
        ));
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
            prober.reached_apart("lan", "tcp/445", &answering),
            Answer::Ok(value(format!("{} bytes acknowledged", SENT.len() + 1)))
        );
        assert_eq!(*asked.borrow(), ["ip netns exec probe0 sh"]);
        let Answer::Unasked(why) = prober.reached_apart("office", "tcp/445", &answering) else {
            panic!("a network the prober stands on nowhere asked");
        };
        assert!(why.starts_with("not asked: no wire is on office"), "{why}");
        let Answer::Unasked(why) = prober.reached_apart("lan", "udp/53", &answering) else {
            panic!("a UDP port asked");
        };
        assert!(why.starts_with("not asked"), "{why}");
        assert_eq!(asked.borrow().len(), 1, "nothing run for what is not asked");
        let refused = |_: &[&str]| -> Result<String, String> {
            Err("ip: Cannot open network namespace".to_owned())
        };
        assert_eq!(
            prober.reached_apart("lan", "tcp/445", &refused),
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
        assert_eq!(answering(false).1, b"atomos");
    }

    /// Verifies: M3.226. Technique: scenario. Oracle: specification (the
    /// client reads the whole answer and its end, and no reset, whatever it
    /// sent first).
    #[test]
    fn a_connection_answered_in_the_clear_is_read_to_its_end_past_what_was_sent() {
        use std::io::{Read as _, Write as _};
        let (port, _) = answering(true);
        let mut client =
            std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connected");
        client.write_all(&[0x16; 4096]).expect("its hello");
        let mut client =
            atomos_cryptography::tls::Uninterrupted::new(client, Timeout::Answer.duration());
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).expect("no reset");
        assert_eq!(heard, super::CLEAR);
    }

    /// The TCP port a listener took, answering `clear` or not, and what its
    /// UDP port sent back.
    fn answering(clear: bool) -> (u16, Vec<u8>) {
        use std::time::Instant;
        // Ports drawn for the listener to take (`listening::candidate`) --
        // and held by a program of the machine, now and then, or by another
        // test that drew the same. A listener that could not take
        // its ports says so at once, and is started again on others; one
        // that could is proven by its echo before its connection is asked
        // (`asked`).
        let started = Instant::now();
        loop {
            assert!(
                started.elapsed() < Timeout::Start.duration(),
                "no listener answered"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "the listener binds its ports by number; one that cannot is started again on others (CONTRIBUTING.md §5d rule 37)"
            )]
            let (tcp, udp) = (listening::candidate(), listening::candidate());
            let ports = vec![
                listened(&format!("tcp/{tcp}")),
                listened(&format!("udp/{udp}")),
            ];
            let (told, heard) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = told.send(listen(Ipv4Addr::LOCALHOST, &ports, clear));
            });
            if let Some(answer) = asked((tcp, udp), &heard) {
                break (tcp, answer);
            }
        }
    }

    /// The port or agent `written` names, as the tree reads `listen`'s.
    fn listened(written: &str) -> super::Listened {
        <super::Listened as atomos_arguments::FromArgument>::from_argument(std::ffi::OsStr::new(
            written,
        ))
        .expect("a port or an agent")
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- a TCP port, a UDP
    /// port, a held echo's port, an LLDP agent, and each class of word that
    /// is none. Oracle: specification (`listen`'s word, `tcp/NUMBER`,
    /// `udp/NUMBER` or `held/NUMBER`, a number up to 65535, or
    /// `lldp/NETWORK`).
    #[test]
    fn a_port_listened_on_is_read_by_its_protocol_and_number() {
        assert_eq!(
            listened("tcp/443"),
            super::Listened::Port {
                written: "tcp/443".to_owned(),
                tcp: true,
                number: 443
            }
        );
        assert!(matches!(
            listened("udp/53"),
            super::Listened::Port { tcp: false, .. }
        ));
        assert_eq!(
            listened("lldp/lan"),
            super::Listened::Agent("lldp/lan".to_owned())
        );
        assert_eq!(
            listened("held/5353"),
            super::Listened::Held {
                written: "held/5353".to_owned(),
                number: 5353
            }
        );
        for none in [
            "sctp/9",
            "tcp/none",
            "tcp/70000",
            "443",
            "",
            "lldp/",
            "held/port",
            "held/70000",
            "held/",
        ] {
            assert!(
                <super::Listened as atomos_arguments::FromArgument>::from_argument(
                    std::ffi::OsStr::new(none)
                )
                .is_err(),
                "{none}"
            );
        }
    }

    /// Verifies: `exhaustion:runaway_service`'s sibling, a held echo.
    /// Technique: the listener asked on a `held/` port as the claim asks it,
    /// the answer's making held to the memory it took, and a held port
    /// written wrong or had already. Oracle: [`super::REQUEST_HELD`] -- a
    /// held echo answers what it was sent, out of that much memory of its
    /// own, every page written.
    #[test]
    fn a_held_echo_answers_out_of_memory_taken_for_the_request() {
        use std::time::Instant;
        let started = Instant::now();
        // Drawn ports until a listener takes them: one another holds is
        // refused at once, and the next drawn (`listening::candidate`).
        let answer = std::iter::repeat_with(|| {
            assert!(
                started.elapsed() < Timeout::Start.duration(),
                "no held echo answered"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "the listener binds its ports by number; one that cannot is started again on others (CONTRIBUTING.md §5d rule 37)"
            )]
            let (tcp, udp) = (listening::candidate(), listening::candidate());
            let ports = vec![
                listened(&format!("tcp/{tcp}")),
                listened(&format!("held/{udp}")),
            ];
            let (told, heard) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = told.send(listen(Ipv4Addr::LOCALHOST, &ports, false));
            });
            asked((tcp, udp), &heard)
        })
        .find_map(std::convert::identity);
        assert_eq!(answer.as_deref(), Some(&b"atomos"[..]));
        let made = super::answered_holding(b"ask");
        assert_eq!(made, b"ask");
        assert!(
            made.capacity() >= super::REQUEST_HELD,
            "the answer was made in {} bytes, not the request's {}",
            made.capacity(),
            super::REQUEST_HELD
        );
        let holder = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let number = holder.local_addr().expect("its address").port();
        let why = listen(
            Ipv4Addr::LOCALHOST,
            &[listened(&format!("held/{number}"))],
            false,
        )
        .expect_err("the port is held");
        assert!(
            why.starts_with(&format!("127.0.0.1:held/{number}: ")),
            "{why}"
        );
    }

    /// What the workload held beside the runaway of `exhaustion:runaway_service`
    /// between its sibling's requests, the runaway at its own throttle, in bytes:
    /// the held echo at rest, and the kernel's for the two units -- measurement
    /// 0570 ("The runaway's sibling"), read on the gateway's QEMU run of the
    /// claim of 2026-12-31. With [`super::REQUEST_HELD`] the most the sibling takes
    /// beside a service at its bound, which the room an image keeps for a
    /// service's siblings is sized from (`SERVICE_SIBLINGS_ROOM`).
    const SIBLING_AT_REST: u64 = 1_933_312;

    /// Verifies: the room an image's least memory keeps beside a service at
    /// its bound (`SERVICE_SIBLINGS_ROOM`) is the runaway's sibling's most
    /// with a quarter to spare, as a measured unit's throttle is, and the
    /// measurement it is read in says so. Technique: specification. Oracle:
    /// measurement 0570 ("The runaway's sibling") -- a request's memory
    /// ([`super::REQUEST_HELD`]) and what the workload held beside the
    /// runaway between requests ([`SIBLING_AT_REST`]) -- and the rule
    /// a measured unit is throttled by (`atomos_program_manifest::spared`).
    #[test]
    fn a_held_echo_fits_the_room_left_beside_a_service_at_its_bound() {
        const MEASURED: &str = include_str!(
            "../../../../docs/measurements/0570-each-long-running-unit-s-peak-and-its-bound.md"
        );
        let held = u64::try_from(super::REQUEST_HELD).expect("a size");
        let most = held + SIBLING_AT_REST;
        let room = atomos_config::schema::services::SERVICE_SIBLINGS_ROOM;
        assert_eq!(atomos_program_manifest::spared(most), room, "{most}");
        let section = section(MEASURED, "## The runaway's sibling")
            .expect("measurement 0570 reads the runaway's sibling");
        for figure in [SIBLING_AT_REST, held, most, room] {
            let written = thousands(figure);
            assert!(section.contains(&written), "{written} in:\n{section}");
        }
    }

    /// The section of the Markdown `text` under the heading `heading` -- from
    /// the line after it to the next heading of its level or above, or the
    /// end -- and none where `text` has no such heading: a figure the test
    /// asks of a section is the section's, never a later one's.
    fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
        let (_, after) = text.split_once(&format!("{heading}\n"))?;
        let level = heading.chars().take_while(|mark| *mark == '#').count();
        let ends = |line: &str| {
            let marks = line.chars().take_while(|mark| *mark == '#').count();
            (1..=level).contains(&marks) && line[marks..].starts_with(' ')
        };
        let end = after
            .split_inclusive('\n')
            .scan(0, |at, line| {
                let start = *at;
                *at += line.len();
                Some((start, line))
            })
            .find(|(_, line)| ends(line))
            .map_or(after.len(), |(start, _)| start);
        Some(&after[..end])
    }

    /// Verifies: the section a figure of measurement 0570 is asked of is the
    /// section alone. Technique: partition -- a figure in the section, one
    /// only below the next heading of its level, one under a deeper heading
    /// within it, and a heading that is not there. Oracle: CommonMark's ATX
    /// headings, a section running to the next heading of its level or above.
    #[test]
    fn a_section_ends_at_the_next_heading_of_its_level() {
        let text = "# 0570\n\n## The runaway's sibling\n\n1,933,312 bytes.\n\n\
                    ### At rest\n\n69,042,176\n\n## Conclusion\n\n87,031,808 bytes.\n";
        let read = section(text, "## The runaway's sibling").expect("the section");
        assert!(read.contains("1,933,312"), "{read}");
        assert!(read.contains("69,042,176"), "{read}");
        assert!(!read.contains("87,031,808"), "{read}");
        assert!(!read.contains("Conclusion"), "{read}");
        assert_eq!(section(text, "## The runaway's sibling twice"), None);
        assert_eq!(
            section("## Last\nall of it\n", "## Last"),
            Some("all of it\n")
        );
    }

    /// `figure` as the measurements write a count of bytes: its thousands
    /// set apart by commas.
    fn thousands(figure: u64) -> String {
        let digits = figure.to_string();
        let mut written = String::new();
        for (at, digit) in digits.chars().enumerate() {
            if at > 0 && (digits.len() - at) % 3 == 0 {
                written.push(',');
            }
            written.push(digit);
        }
        written
    }

    #[test]
    fn a_port_another_holds_is_refused_and_named() {
        // The error a listener gives where its port is had already: on every
        // run, not only when another test took the candidate in between.
        let holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let number = holder.local_addr().expect("its address").port();
        let why = listen(
            Ipv4Addr::LOCALHOST,
            &[listened(&format!("tcp/{number}"))],
            false,
        )
        .expect_err("the port is held");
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
            drop,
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
}

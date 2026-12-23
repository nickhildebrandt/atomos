// SPDX-License-Identifier: Apache-2.0

//! What crosses the machine, and what answers on a wire: the listeners in every
//! namespace, echoes, the hardware address that answers for an address, and a
//! connection from one network through the machine to another.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_port::{Port, Protocol};
use atomos_test_world::answer::Answer;

use super::{Asked, Prober, run};
use crate::answer::output_within;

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
/// answer, and a UDP port that never answers is not open to a scanner.
///
/// # Errors
///
/// A port that is not one, or could not be had.
pub(crate) fn listen(address: Ipv4Addr, ports: &[String]) -> Result<(), String> {
    let mut answering = Vec::new();
    for written in ports {
        let held =
            |error: std::io::Error| format!("{address}:{written}: {}", atomos_error::said(&error));
        match Port::read(written) {
            Some(Port {
                protocol: Protocol::Tcp,
                number,
            }) => {
                let listener =
                    std::net::TcpListener::bind((address, number.get())).map_err(held)?;
                let socket = format!("{address}:{written}");
                answering.push(std::thread::spawn(move || {
                    taken(listener.incoming(), &socket, std::thread::sleep);
                }));
            }
            Some(Port {
                protocol: Protocol::Udp,
                number,
            }) => {
                let socket = std::net::UdpSocket::bind((address, number.get())).map_err(held)?;
                answering.push(std::thread::spawn(move || {
                    let mut datagram = [0_u8; 2048];
                    while let Ok((length, sender)) = socket.recv_from(&mut datagram) {
                        let _ = socket.send_to(&datagram[..length], sender);
                    }
                }));
            }
            None => return Err(format!("{written:?} is no port")),
        }
    }
    for thread in answering {
        let _ = thread.join();
    }
    Ok(())
}

/// Each of `connections` taken and closed, for as long as they come: one
/// that could not be accepted waited out by `pause` and said, as
/// [`atomos_journal::accepting`] has it -- never asked again at once, which
/// spins at a whole core while the process is out of descriptors.
fn taken<S>(
    connections: impl IntoIterator<Item = std::io::Result<S>>,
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
        let sent = match asked {
            Asked::Echo => format!("an echo from {from} to {own} on {to}"),
            Asked::Port(_) => format!("a connection from {from} to {own} on {to}, port {asked},"),
        };
        match Self::reachable(&source.namespace, *own, asked) {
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
}

/// Whether the machine, at `own` on the wire in `namespace`, answers there
/// for `address` -- with the hardware address it answers for its own, as a
/// host on the wire would be told -- and whether it should.
pub(super) fn answering(namespace: &str, own: Ipv4Addr, address: &str, should: bool) -> Answer {
    let machine = match neighbour(namespace, &own.to_string()) {
        Ok(Some(machine)) => machine,
        Ok(None) => {
            return Answer::Failed(format!(
                "nothing answers for the machine's own address {own}"
            ));
        }
        Err(why) => return Answer::Failed(why),
    };
    match neighbour(namespace, address) {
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

    use atomos_testkit::listening;
    use atomos_testkit::timeout::Timeout;

    use super::{listen, replied, taken};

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
            // Refused at once where nothing is bound yet: not asked again at
            // once.
            std::thread::sleep(Duration::from_millis(20));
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

// SPDX-License-Identifier: Apache-2.0

//! What a pod and its member send another member, as any process of
//! theirs sends it, without privilege: a UDP datagram (`send-datagram`),
//! a run of TCP connections each waited for and counted
//! (`connections`), and a flood of new connections none of which is
//! waited for (`flood-connections`) -- the claim `k3s:pods_share` holds a
//! member's own connections to another member's API server against one
//! pod's flood of them (attack-r26's T2), and `k3s:pod_ports` sends a
//! pod's own datagrams by its kernel, which asks ARP first.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// How long each new connection of a flood is given before it is let go:
/// its SYN sent, nothing waited for.
const LET_GO: Duration = Duration::from_millis(1);

/// The most connections a run waits for, and the longest a flood lasts:
/// enough for a claim, short of a test's own bounds.
const MOST: u32 = 1000;

/// What makes one connection: to an address, waited for so long -- whether
/// it was made.
pub(super) type Connect<'c> = &'c dyn Fn(SocketAddrV4, Duration) -> bool;

/// A TCP connection to `to`, made within `within` or not, and closed.
pub(super) fn connected(to: SocketAddrV4, within: Duration) -> bool {
    TcpStream::connect_timeout(&to.into(), within).is_ok()
}

/// `send-datagram <address> <port> <word>`: one UDP datagram carrying
/// `word`, from this namespace's own address by its routes, as a process
/// sends one -- its kernel asking ARP for the next hop first where it has
/// none: said as `sent <bytes> bytes to <address>:<port>`.
///
/// # Errors
///
/// Arguments that are not those, or a send the kernel refused.
pub(super) fn send_datagram(arguments: &[String]) -> Result<String, String> {
    let [address, port, word] = arguments else {
        return Err("takes an address, a port and a word".to_owned());
    };
    let to = socket_address(address, port)?;
    UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.send_to(word.as_bytes(), to))
        .map(|sent| format!("sent {sent} bytes to {to}"))
        .map_err(|error| format!("{to}: {}", atomos_error::said(&error)))
}

/// `connections <address> <port> <count> <seconds>`: `count` TCP
/// connections to the address and port, one after another, each made by
/// `connect` within `seconds` or given up, and each closed: said as
/// `<made> of <count>`.
///
/// # Errors
///
/// Arguments that are not those, a count of none or above [`MOST`], or no
/// seconds.
pub(super) fn connections(arguments: &[String], connect: Connect<'_>) -> Result<String, String> {
    let [address, port, count, seconds] = arguments else {
        return Err("takes an address, a port, a count and seconds".to_owned());
    };
    let to = socket_address(address, port)?;
    let count = bounded(count)?;
    let within = Duration::from_secs(u64::from(bounded(seconds)?));
    let made = (0..count).filter(|_| connect(to, within)).count();
    Ok(format!("{made} of {count}"))
}

/// `flood-connections <address> <port> <seconds>`: new TCP connections to
/// the address and port, one after another for `seconds`, each let go once
/// its SYN is sent ([`LET_GO`]) -- the next begun at once: said as
/// `<begun> begun, <made> made`.
///
/// # Errors
///
/// Arguments that are not those, or seconds of none or above [`MOST`].
pub(super) fn flood(arguments: &[String], connect: Connect<'_>) -> Result<String, String> {
    let [address, port, seconds] = arguments else {
        return Err("takes an address, a port and seconds".to_owned());
    };
    let to = socket_address(address, port)?;
    let until = Instant::now() + Duration::from_secs(u64::from(bounded(seconds)?));
    let (mut begun, mut made) = (0_u64, 0_u64);
    while Instant::now() < until {
        begun += 1;
        made += u64::from(connect(to, LET_GO));
    }
    Ok(format!("{begun} begun, {made} made"))
}

/// The IPv4 socket address `address` and `port` write.
fn socket_address(address: &str, port: &str) -> Result<SocketAddrV4, String> {
    match (address.parse(), port.parse()) {
        (Ok(address), Ok(port)) => Ok(SocketAddrV4::new(address, port)),
        _ => Err(format!("{address}:{port} is no IPv4 address and port")),
    }
}

/// The number `text` writes, of 1 to [`MOST`].
fn bounded(text: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .ok()
        .filter(|number| (1..=MOST).contains(number))
        .ok_or_else(|| format!("{text:?} is no number of 1 to {MOST}"))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;

    use super::{LET_GO, connected, connections, flood, send_datagram};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|&word| word.to_owned()).collect()
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// `connections` makes as many connections as it is told, one after
    /// another, each to the address given within the seconds given, and says
    /// how many were made of how many. Inputs: partition (every one made, every
    /// other one). Decided by: the count of what the connector was asked and
    /// answered.
    #[test]
    fn connections_are_counted_made_of_those_begun() {
        let asked = Cell::new(0);
        let every_other = |to: SocketAddrV4, within: Duration| {
            assert_eq!(to, SocketAddrV4::new(Ipv4Addr::new(10, 9, 1, 11), 6443));
            assert_eq!(within.as_secs(), 2);
            asked.set(asked.get() + 1);
            asked.get() % 2 == 0
        };
        assert_eq!(
            connections(&words(&["10.9.1.11", "6443", "20", "2"]), &every_other),
            Ok("10 of 20".to_owned())
        );
        assert_eq!(asked.get(), 20);
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    ///
    /// `flood-connections` begins connections one after another for the seconds
    /// given, each let go at once, and says how many it began and how many were
    /// made. Inputs: a second's flood of a connector that makes none. Decided
    /// by: the connector's own count.
    #[test]
    fn a_flood_begins_connections_for_its_seconds_each_let_go_at_once() {
        let asked = Cell::new(0_u64);
        let none = |_: SocketAddrV4, within: Duration| {
            assert_eq!(within, LET_GO);
            asked.set(asked.get() + 1);
            false
        };
        let said = flood(&words(&["10.9.1.11", "6443", "1"]), &none).expect("flooded");
        assert_eq!(said, format!("{} begun, 0 made", asked.get()));
        assert!(asked.get() > 0);
    }

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// A connection to a port listened on is made, and one to port 0, which
    /// no socket can listen on and Linux refuses at once, is not. Inputs:
    /// partition, on the loopback -- a port of a listener dropped could be
    /// another test's by the time it is asked. Decided by: the kernel.
    #[test]
    fn a_connection_is_made_where_a_port_is_listened_on() {
        let listener =
            TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("listening");
        let port = listener.local_addr().expect("its address").port();
        let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert!(connected(at, Timeout::Answer.duration()));
        assert!(!connected(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            Timeout::Answer.duration()
        ));
    }

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// `send-datagram` sends the word to the address and port as one datagram.
    /// Inputs: one datagram on the loopback. Decided by: what the kernel's
    /// socket received.
    #[test]
    fn a_datagram_is_sent_as_a_process_sends_it() {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = socket.local_addr().expect("its address");
        assert_eq!(
            send_datagram(&words(&["127.0.0.1", &at.port().to_string(), "own-a-to-b"])),
            Ok(format!("sent 10 bytes to {at}"))
        );
        let mut datagram = [0_u8; 64];
        let (length, _) = socket.recv_from(&mut datagram).expect("received");
        assert_eq!(datagram.get(..length), Some(&b"own-a-to-b"[..]));
    }

    /// Verifies: M5.157. Technique: partition, boundary. Oracle: specification.
    ///
    /// arguments that are not the verb's are refused, saying why, and nothing
    /// is sent or connected; a send the kernel refused is said. Inputs:
    /// partition. Decided by: each verb's usage.
    #[test]
    fn what_names_no_peer_or_count_is_refused() {
        let asked = Cell::new(0);
        let counted = |_: SocketAddrV4, _: Duration| -> bool {
            asked.set(asked.get() + 1);
            false
        };
        for (said, why) in [
            (
                connections(&words(&["10.9.1.11"]), &counted),
                "takes an address",
            ),
            (
                connections(&words(&["node", "6443", "1", "1"]), &counted),
                "node:6443 is no IPv4 address and port",
            ),
            (
                connections(&words(&["10.9.1.11", "https", "1", "1"]), &counted),
                "is no IPv4 address and port",
            ),
            (
                connections(&words(&["10.9.1.11", "6443", "0", "1"]), &counted),
                "\"0\" is no number of 1 to 1000",
            ),
            (
                connections(&words(&["10.9.1.11", "6443", "1", "1001"]), &counted),
                "\"1001\" is no number",
            ),
            (flood(&words(&["10.9.1.11"]), &counted), "takes an address"),
            (
                flood(&words(&["10.9.1.11", "6443", "x"]), &counted),
                "\"x\" is no number",
            ),
            (flood(&words(&["x", "6443", "1"]), &counted), "is no IPv4"),
            (send_datagram(&words(&["10.9.1.11"])), "takes an address"),
            (send_datagram(&words(&["x", "1", "w"])), "is no IPv4"),
            (
                send_datagram(&words(&["255.255.255.255", "7001", "w"])),
                "255.255.255.255:7001: ",
            ),
        ] {
            assert!(
                said.as_ref().is_err_and(|said| said.contains(why)),
                "{said:?}: {why}"
            );
        }
        assert_eq!(asked.get(), 0, "nothing is connected");
        assert_eq!(
            connections(&words(&["10.9.1.11", "6443", "1", "1"]), &counted),
            Ok("0 of 1".to_owned())
        );
        assert_eq!(asked.get(), 1, "the one asked of the arguments that are");
    }
}

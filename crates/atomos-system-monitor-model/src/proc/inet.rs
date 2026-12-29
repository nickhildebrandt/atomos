// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/<pid>/net/tcp`, `tcp6`, `udp` and `udp6` (`proc_net_tcp(5)`): the
//! internet sockets of a process's network namespace, each by its inode --
//! what a socket among a process's open files is named by -- with its local
//! and remote address. Read through the process's own directory, they are
//! its namespace's, not the reader's: a container's process shows its own
//! sockets, where libgtop read the reader's `/proc/net/tcp`.
//!
//! The kernel writes an address as its bytes in the machine's own order,
//! each 32-bit word with `%08X` (`net/ipv4/tcp_ipv4.c`, `get_tcp4_sock`;
//! `net/ipv6/tcp_ipv6.c`, `get_tcp6_sock`), and the port in hexadecimal.
//! So the words are read back in the machine's order here, on the machine
//! that wrote them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::{Error, fields, hexadecimal, lines, number};

/// The file, as an error names it.
const FILE: &str = "/proc/<pid>/net/tcp";

/// One internet socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inet {
    /// Its inode: the number its descriptor's link names it by
    /// (`socket:[inode]`).
    pub inode: u64,
    /// Its own address.
    pub local: SocketAddr,
    /// The address it is connected to; the unspecified address and port
    /// nought where it is connected to none (a listening socket, a datagram
    /// socket that only receives).
    pub remote: SocketAddr,
}

impl Inet {
    /// Whether it is connected to a remote address.
    #[must_use]
    pub(crate) fn is_connected(&self) -> bool {
        !self.remote.ip().is_unspecified() || self.remote.port() != 0
    }
}

/// Reads one of the files: a header line, then a socket a line.
///
/// # Errors
///
/// [`Error::Malformed`] where a socket's line is not one the kernel writes.
pub fn read(written: &[u8]) -> Result<Vec<Inet>, Error> {
    lines(written)
        .skip(1)
        .map(|line| {
            socket(line).ok_or(Error::Malformed {
                file: FILE,
                why: "a socket's line is not its addresses and inode",
            })
        })
        .collect()
}

/// A socket's line: `sl local remote st queues timer retransmits uid
/// timeout inode ...`.
fn socket(line: &[u8]) -> Option<Inet> {
    let parts: Vec<&[u8]> = fields(line).collect();
    if parts.len() < 10 || !parts[0].ends_with(b":") {
        return None;
    }
    Some(Inet {
        inode: number(parts[9])?,
        local: address(parts[1])?,
        remote: address(parts[2])?,
    })
}

/// An address and port, `ADDRESS:PORT` in hexadecimal: eight digits for an
/// IPv4 address, thirty-two for an IPv6 one.
fn address(field: &[u8]) -> Option<SocketAddr> {
    let colon = field.iter().position(|byte| *byte == b':')?;
    let (host, port) = (&field[..colon], &field[colon + 1..]);
    let port = u16::try_from(hexadecimal(port).filter(|_| port.len() == 4)?).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for word in host.chunks(8) {
        let value = u32::try_from(hexadecimal(word).filter(|_| word.len() == 8)?).ok()?;
        bytes.extend_from_slice(&value.to_ne_bytes());
    }
    let ip = match <[u8; 4]>::try_from(bytes.as_slice()) {
        Ok(four) => IpAddr::V4(Ipv4Addr::from(four)),
        Err(_) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.as_slice()).ok()?)),
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Inet, read};

    /// `address` as the kernel writes it on this machine.
    fn written(ip: IpAddr, port: u16) -> String {
        let octets = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let words: Vec<String> = octets
            .chunks(4)
            .map(|word| {
                let mut four = [0_u8; 4];
                four.copy_from_slice(word);
                format!("{:08X}", u32::from_ne_bytes(four))
            })
            .collect();
        let words = words.concat();
        format!("{words}:{port:04X}")
    }

    fn line(local: &str, remote: &str, inode: u64) -> String {
        format!(
            "   0: {local} {remote} 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
        )
    }

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn sockets_of_both_families_are_read_with_their_addresses() {
        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 631);
        let peer = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            443,
        );
        let mine = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 51_234);
        let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let file = format!(
            "{HEADER}{}{}",
            line(
                &written(loopback.ip(), 631),
                &written(unspecified.ip(), 0),
                1234
            ),
            line(&written(mine.ip(), 51_234), &written(peer.ip(), 443), 99),
        );
        let sockets = read(file.as_bytes()).expect("a file");
        assert_eq!(
            sockets,
            [
                Inet {
                    inode: 1234,
                    local: loopback,
                    remote: unspecified,
                },
                Inet {
                    inode: 99,
                    local: mine,
                    remote: peer,
                }
            ]
        );
        assert!(!sockets[0].is_connected());
        assert!(sockets[1].is_connected());
        let port_only = Inet {
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9),
            ..sockets[0]
        };
        assert!(port_only.is_connected());
        assert_eq!(read(HEADER.as_bytes()).expect("none"), []);
        assert_eq!(read(b"").expect("none"), []);
    }

    #[test]
    fn a_line_the_kernel_would_not_write_is_refused() {
        let good = written(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        for (local, inode) in [
            ("0100007F", "1"),
            ("0100007F:01", "1"),
            ("0100007F:0001", "x"),
            ("0100007:0001", "1"),
            ("0100007G:0001", "1"),
            ("0100007F0100007F0100007F:0001", "1"),
        ] {
            let file = format!("{HEADER}   0: {local} {good} 0A 0:0 0:0 0 0 0 {inode} 1\n");
            assert_eq!(
                read(file.as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/<pid>/net/tcp",
                    why: "a socket's line is not its addresses and inode",
                }),
                "{local}"
            );
        }
        for file in [
            format!("{HEADER}   0: {good} {good} 0A\n"),
            format!("{HEADER}   0 {good} {good} 0A 0:0 0:0 0 0 0 1 1\n"),
        ] {
            assert!(read(file.as_bytes()).is_err(), "{file}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn an_address_written_is_read_back(
            v4 in any::<[u8; 4]>(),
            v6 in any::<[u8; 16]>(),
            port in any::<u16>(),
            inode in any::<u64>(),
        ) {
            let one = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(v4)), port);
            let other = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(v6)), port);
            let file = format!("{HEADER}{}", line(&written(one.ip(), port), &written(other.ip(), port), inode));
            let sockets = read(file.as_bytes()).expect("a file");
            prop_assert_eq!(sockets, vec![Inet { inode, local: one, remote: other }]);
        }

        #[test]
        fn any_socket_table_bytes_are_read_or_refused(bytes in vec(any::<u8>(), 0..256)) {
            let _ = read(&bytes);
        }
    }
}

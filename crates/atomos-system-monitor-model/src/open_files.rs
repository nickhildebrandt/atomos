// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/open-file.cpp`, `src/openfiles.cpp`; ported to Rust,
//! no name looked up and what the socket tables do not name still listed.
//!
//! A process's open files, as upstream's Open Files window lists them
//! (`src/openfiles.cpp`, `src/open-file.cpp`): each descriptor, what kind of
//! thing it is open on, and which.
//!
//! The kernel names what a descriptor is open on by its link under
//! `/proc/<pid>/fd` ([`target`]): a file by its path, a pipe and a socket by
//! their inode. A socket's inode is found in the process's own namespace's
//! socket tables ([`crate::proc::inet`], [`crate::proc::unix`]) for its
//! addresses ([`described`]). Two things are done otherwise than upstream:
//!
//! - **No name is looked up.** Upstream asked the resolver for each
//!   socket's peer by name (`getnameinfo`) on the window's thread, so that
//!   the window waited on the network and the network learned which peers
//!   were being looked at. An address is shown as written by RFC 3986's
//!   authority (`192.0.2.1:443`, `[2001:db8::1]:443`), the socket's own
//!   first and its peer after an arrow where it has one.
//! - **What the tables do not name is still listed**: a socket of a family
//!   they do not hold (netlink), or one ended between the two reads, is of
//!   an unknown type and shows its link's text, where upstream left it out.

use atomos_gettext::Message;

use crate::proc::inet::Inet;
use crate::proc::unix::Local;

/// What a descriptor is open on, as its link names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A file, by its path (a deleted one with the kernel's ` (deleted)`).
    File(String),
    /// A pipe.
    Pipe,
    /// A socket, by its inode.
    Socket(u64),
    /// Anything else, by the link's text: an event, a timer, a namespace.
    Other(String),
}

/// What the link `link` of a descriptor names. Every link has a meaning, so
/// this is no parser that can fail (§5d rule 17).
#[must_use]
pub fn target(link: &[u8]) -> Target {
    let text = || String::from_utf8_lossy(link).into_owned();
    if link.starts_with(b"/") {
        return Target::File(text());
    }
    if link.starts_with(b"pipe:[") {
        return Target::Pipe;
    }
    link.strip_prefix(b"socket:[")
        .and_then(|rest| rest.strip_suffix(b"]"))
        .and_then(crate::proc::number::<u64>)
        .map_or_else(|| Target::Other(text()), Target::Socket)
}

/// The kind of thing a descriptor is open on, as upstream's Type column
/// says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A file.
    File,
    /// A pipe.
    Pipe,
    /// An IPv4 socket.
    Ipv4,
    /// An IPv6 socket.
    Ipv6,
    /// A local socket.
    LocalSocket,
    /// Anything else.
    Unknown,
}

/// The type of a file.
pub(crate) const FILE: Message = Message::new("file");
/// Of a pipe.
pub(crate) const PIPE: Message = Message::new("pipe");
/// Of an IPv6 socket.
pub(crate) const IPV6: Message = Message::new("IPv6 network connection");
/// Of an IPv4 socket.
pub(crate) const IPV4: Message = Message::new("IPv4 network connection");
/// Of a local socket.
pub(crate) const LOCAL_SOCKET: Message = Message::new("local socket");
/// Of anything else.
pub(crate) const UNKNOWN: Message = Message::new("unknown type");

impl Kind {
    /// Upstream's word for it.
    #[must_use]
    pub const fn title(self) -> Message {
        match self {
            Self::File => FILE,
            Self::Pipe => PIPE,
            Self::Ipv4 => IPV4,
            Self::Ipv6 => IPV6,
            Self::LocalSocket => LOCAL_SOCKET,
            Self::Unknown => UNKNOWN,
        }
    }
}

/// Every message of this module.
pub(crate) fn messages() -> Vec<Message> {
    vec![FILE, PIPE, IPV6, IPV4, LOCAL_SOCKET, UNKNOWN]
}

/// One open file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFile {
    /// Its descriptor.
    pub descriptor: u32,
    /// What kind of thing it is open on.
    pub kind: Kind,
    /// Which: a path, a socket's addresses, a pipe's or another thing's
    /// link.
    pub object: String,
}

/// The open files of `links` -- each descriptor and its link's bytes --
/// their sockets found in `inet` and `local`, in the order of their
/// descriptors.
#[must_use]
pub fn described(links: Vec<(u32, Vec<u8>)>, inet: &[Inet], local: &[Local]) -> Vec<OpenFile> {
    let mut files: Vec<OpenFile> = links
        .into_iter()
        .map(|(descriptor, link)| {
            let (kind, object) = match target(&link) {
                Target::File(path) => (Kind::File, path),
                Target::Socket(inode) => socket(inode, inet, local).unwrap_or_else(|| {
                    (Kind::Unknown, String::from_utf8_lossy(&link).into_owned())
                }),
                Target::Pipe => (Kind::Pipe, String::from_utf8_lossy(&link).into_owned()),
                Target::Other(text) => (Kind::Unknown, text),
            };
            OpenFile {
                descriptor,
                kind,
                object,
            }
        })
        .collect();
    files.sort_by_key(|file| file.descriptor);
    files
}

/// The socket of `inode`, where a table holds it.
fn socket(inode: u64, inet: &[Inet], local: &[Local]) -> Option<(Kind, String)> {
    if let Some(socket) = inet.iter().find(|socket| socket.inode == inode) {
        let kind = if socket.local.is_ipv4() {
            Kind::Ipv4
        } else {
            Kind::Ipv6
        };
        let object = if socket.is_connected() {
            format!("{} \u{2192} {}", socket.local, socket.remote)
        } else {
            socket.local.to_string()
        };
        return Some((kind, object));
    }
    local
        .iter()
        .find(|socket| socket.inode == inode)
        .map(|socket| (Kind::LocalSocket, socket.path.clone().unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert, proptest};

    use super::{Kind, OpenFile, Target, described, messages, target};
    use crate::proc::inet::Inet;
    use crate::proc::unix::Local;

    #[test]
    fn a_link_names_what_its_descriptor_is_open_on() {
        assert_eq!(
            target(b"/home/ada/a b (deleted)"),
            Target::File("/home/ada/a b (deleted)".to_owned())
        );
        assert_eq!(target(b"pipe:[12]"), Target::Pipe);
        assert_eq!(target(b"socket:[34]"), Target::Socket(34));
        assert_eq!(
            target(b"socket:[x]"),
            Target::Other("socket:[x]".to_owned())
        );
        assert_eq!(
            target(b"anon_inode:[eventfd]"),
            Target::Other("anon_inode:[eventfd]".to_owned())
        );
    }

    #[test]
    fn each_open_file_is_described_by_its_kind_and_object() {
        let mine = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 51_234);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 443);
        let listening = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 631);
        let nowhere = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let inet = [
            Inet {
                inode: 1,
                local: mine,
                remote: peer,
            },
            Inet {
                inode: 2,
                local: listening,
                remote: nowhere,
            },
        ];
        let local = [
            Local {
                inode: 3,
                path: Some("/run/user/1000/bus".to_owned()),
            },
            Local {
                inode: 4,
                path: None,
            },
        ];
        let links = [
            (9, "socket:[5]"),
            (0, "/dev/pts/1"),
            (1, "pipe:[77]"),
            (3, "socket:[1]"),
            (4, "socket:[2]"),
            (5, "socket:[3]"),
            (6, "socket:[4]"),
            (7, "anon_inode:[eventfd]"),
        ]
        .into_iter()
        .map(|(descriptor, link)| (descriptor, link.as_bytes().to_vec()))
        .collect();
        let file = |descriptor, kind, object: &str| OpenFile {
            descriptor,
            kind,
            object: object.to_owned(),
        };
        assert_eq!(
            described(links, &inet, &local),
            [
                file(0, Kind::File, "/dev/pts/1"),
                file(1, Kind::Pipe, "pipe:[77]"),
                file(3, Kind::Ipv4, "192.0.2.1:51234 \u{2192} 203.0.113.5:443"),
                file(4, Kind::Ipv6, "[::1]:631"),
                file(5, Kind::LocalSocket, "/run/user/1000/bus"),
                file(6, Kind::LocalSocket, ""),
                file(7, Kind::Unknown, "anon_inode:[eventfd]"),
                file(9, Kind::Unknown, "socket:[5]"),
            ]
        );
    }

    #[test]
    fn each_kind_has_upstream_s_word() {
        for (kind, word) in [
            (Kind::File, "file"),
            (Kind::Pipe, "pipe"),
            (Kind::Ipv4, "IPv4 network connection"),
            (Kind::Ipv6, "IPv6 network connection"),
            (Kind::LocalSocket, "local socket"),
            (Kind::Unknown, "unknown type"),
        ] {
            assert_eq!(kind.title().identifier, word);
        }
        assert_eq!(messages().len(), 6);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_links_are_described_in_the_order_of_their_descriptors(
            links in vec((any::<u32>(), vec(any::<u8>(), 0..24)), 0..12),
        ) {
            let count = links.len();
            let files = described(links, &[], &[]);
            prop_assert!(files.len() == count);
            prop_assert!(files.windows(2).all(|pair| pair[0].descriptor <= pair[1].descriptor));
        }
    }
}

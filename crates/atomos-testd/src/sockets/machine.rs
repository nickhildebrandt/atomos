// SPDX-License-Identifier: Apache-2.0

//! What the machine says of its sockets, its control groups, its socket
//! units, its bus names and its network, read at one moment
//! ([`super::Facts`]): the kernel's diagnostics and route netlink on
//! atomos-netlink's one layer (decision 0312) over sockets of
//! atomos-syscall's (decision 0125), the process and control group trees
//! under [`Roots`], and systemd's and the bus's own words by `systemctl`
//! and `busctl`, run as the daemon runs every command.
//!
//! **Nothing is waited for on netlink.** The kernel answers a request to
//! its own netlink socket within the `sendto` that sends it and queues each
//! further part of a dump within the `recv` that takes the one before, so
//! every part is read without waiting; one that has not come is an answer
//! that never ended (CONTRIBUTING §5d rule 38).

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_netlink::diagnostics::{Asked, Diagnostics, KernelSocket};
use atomos_netlink::{
    AddressMessage, Answer, Heard, LinkMessage, NLM_F_ACK, NetlinkDeserializable,
    NetlinkSerializable, Requests, RouteNetlinkMessage,
};
use atomos_syscall::net::netlink::{ROUTE, SOCK_DIAG, SocketAddrNetlink};
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};

use super::{BusName, Facts, Holder, Listening};

/// `NLM_F_DUMP`: every object of a kind (netlink(7)).
const DUMP: u16 = 0x300;

/// Room for one part of a dump: the kernel makes none longer than 32 KiB
/// (`netlink_dump`).
pub(super) const PART: usize = 64 * 1024;

/// Where the processes and the control groups are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Roots {
    /// The processes, `/proc` on a machine.
    pub(crate) processes: PathBuf,
    /// The cgroup v2 file system, `/sys/fs/cgroup` on a machine.
    pub(crate) groups: PathBuf,
}

/// The machine's processes -- in the daemon's own tests, a place no
/// machine has, so that a test never reads the machine it runs on.
#[cfg(not(test))]
const PROCESSES: &str = "/proc";
#[cfg(test)]
const PROCESSES: &str = "/nonexistent/proc";

/// The machine's control groups, as [`PROCESSES`] is chosen.
#[cfg(not(test))]
const GROUPS: &str = "/sys/fs/cgroup";
#[cfg(test)]
const GROUPS: &str = "/nonexistent/sys/fs/cgroup";

/// The machine's own roots.
fn machine_roots() -> Roots {
    Roots {
        processes: PathBuf::from(PROCESSES),
        groups: PathBuf::from(GROUPS),
    }
}

/// What the machine says now.
///
/// # Errors
///
/// What could not be read, said.
pub(crate) fn read() -> Result<Facts, String> {
    read_under(&machine_roots(), crate::evidence::listed)
}

/// What the machine says now, its processes and groups read under
/// `roots`, systemd and the bus asked by `run`.
///
/// # Errors
///
/// What could not be read, said.
pub(crate) fn read_under(
    roots: &Roots,
    run: impl Fn(&[&str]) -> Result<String, String>,
) -> Result<Facts, String> {
    let before = (groups(&roots.groups)?, processes(&roots.processes)?);
    let ephemeral = ephemeral(
        &std::fs::read_to_string(roots.processes.join("sys/net/ipv4/ip_local_port_range"))
            .map_err(|error| {
                format!("the ephemeral ports' range: {}", atomos_error::said(&error))
            })?,
    )?;
    let sockets = every_socket()?;
    let links = every_link()?;
    let addresses = every_address()?;
    let units = run(&[
        "systemctl",
        "list-units",
        "--type=socket",
        "--all",
        "--plain",
        "--no-legend",
        "--no-pager",
        "--full",
    ])?;
    let units: Vec<&str> = units
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let listening = if units.is_empty() {
        Vec::new()
    } else {
        let mut asked = vec![
            "systemctl",
            "show",
            "--property=Id",
            "--property=Listen",
            "--property=Triggers",
            "--",
        ];
        asked.extend(units);
        listening(&run(&asked)?)
    };
    let names = names(&run(&[
        "busctl",
        "--system",
        "list",
        "--acquired",
        "--no-legend",
        "--no-pager",
        "--full",
    ])?);
    // What started while the rest was read -- a socket, a group, a bus
    // name's process --: the groups and the processes read again, each
    // socket held by whoever held it at either moment.
    let (mut groups, earlier) = before;
    groups.extend(self::groups(&roots.groups)?);
    let Processes {
        holders,
        groups: processes,
    } = earlier.and(processes(&roots.processes)?);
    Ok(Facts {
        sockets,
        groups,
        holders,
        processes,
        listening,
        names,
        ephemeral,
        links: links
            .into_iter()
            .map(|link| (link.index, link.name))
            .collect(),
        addresses: addresses
            .into_iter()
            .map(|address| (address.local.address(), address.link))
            .collect(),
    })
}

/// Every socket of the namespace, each family's dump in turn.
fn every_socket() -> Result<Vec<KernelSocket>, String> {
    Asked::EVERY
        .iter()
        .map(|asked| {
            dumped(
                SOCK_DIAG,
                || asked.request(),
                |message: Diagnostics| asked.socket(&message),
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|dumps| dumps.into_iter().flatten().collect())
}

/// Every link of the namespace.
pub(crate) fn every_link() -> Result<Vec<atomos_netlink::route::KernelLink>, String> {
    dumped(
        ROUTE,
        || RouteNetlinkMessage::GetLink(LinkMessage::default()),
        link,
    )
}

/// Every address of the namespace.
fn every_address() -> Result<Vec<atomos_netlink::route::KernelAddress>, String> {
    dumped(
        ROUTE,
        || RouteNetlinkMessage::GetAddress(AddressMessage::default()),
        address,
    )
}

/// A link of a route dump's message, none for a message of another kind.
fn link(message: RouteNetlinkMessage) -> Option<atomos_netlink::route::KernelLink> {
    match message {
        RouteNetlinkMessage::NewLink(link) => atomos_netlink::route::link(&link),
        _ => None,
    }
}

/// An address of a route dump's message, none for a message of another
/// kind.
fn address(message: RouteNetlinkMessage) -> Option<atomos_netlink::route::KernelAddress> {
    match message {
        RouteNetlinkMessage::NewAddress(address) => atomos_netlink::route::address(&address),
        _ => None,
    }
}

/// Every control group under `root` by its directory's inode -- the id
/// the kernel says a socket's group by --: its path from the root, `/`
/// for the root itself.
///
/// # Errors
///
/// A root that cannot be read; a group that goes while it is read is
/// passed over.
pub(crate) fn groups(root: &Path) -> Result<BTreeMap<u64, String>, String> {
    let inode = std::fs::metadata(root)
        .map_err(|error| format!("{}: {}", root.display(), atomos_error::said(&error)))?
        .ino();
    let mut groups = BTreeMap::from([(inode, "/".to_owned())]);
    let mut below = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, path)) = below.pop() {
        // A group that goes while it is read is passed over.
        let entries = std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten();
        for (metadata, entry) in entries.filter_map(|entry| Some((entry.metadata().ok()?, entry))) {
            if !metadata.is_dir() {
                continue;
            }
            let path = format!("{path}/{}", entry.file_name().to_string_lossy());
            groups.insert(metadata.ino(), path.clone());
            below.push((entry.path(), path));
        }
    }
    Ok(groups)
}

/// What the processes under a root hold and where they run.
#[derive(Debug, Default)]
pub(crate) struct Processes {
    /// Each socket held by a process, by its inode: the processes that
    /// hold it, each with its control group's path.
    pub(crate) holders: BTreeMap<u32, Vec<Holder>>,
    /// Each process's control group's path.
    pub(crate) groups: BTreeMap<u32, String>,
}

impl Processes {
    /// What either read says: each socket's holders at either moment, once
    /// each, and each process's group as `later` says it where it does.
    fn and(mut self, later: Self) -> Self {
        for (inode, held) in later.holders {
            let holders = self.holders.entry(inode).or_default();
            holders.extend(held);
            holders.sort_by_key(|holder| holder.pid);
            holders.dedup_by_key(|holder| holder.pid);
        }
        self.groups.extend(later.groups);
        self
    }
}

/// What the processes under `processes` hold and where they run. A process
/// that ends while it is read is passed over.
///
/// # Errors
///
/// A root that cannot be listed.
pub(crate) fn processes(processes: &Path) -> Result<Processes, String> {
    let entries = std::fs::read_dir(processes)
        .map_err(|error| format!("{}: {}", processes.display(), atomos_error::said(&error)))?;
    let mut holders: BTreeMap<u32, Vec<Holder>> = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(group) = std::fs::read_to_string(entry.path().join("cgroup"))
            .ok()
            .and_then(|text| {
                atomos_peer::unit::group(&text)
                    .ok()
                    .map(|group| group.path().to_owned())
            })
        else {
            continue;
        };
        let Ok(descriptors) = std::fs::read_dir(entry.path().join("fd")) else {
            groups.insert(pid, group);
            continue;
        };
        for descriptor in descriptors.flatten() {
            let Some(inode) = std::fs::read_link(descriptor.path())
                .ok()
                .and_then(|link| socket_inode(&link.to_string_lossy()))
            else {
                continue;
            };
            let held = holders.entry(inode).or_default();
            if !held.iter().any(|holder| holder.pid == pid) {
                held.push(Holder {
                    pid,
                    group: group.clone(),
                });
            }
        }
        groups.insert(pid, group);
    }
    // In the processes' order, whichever order they were listed in.
    for held in holders.values_mut() {
        held.sort_by_key(|holder| holder.pid);
    }
    Ok(Processes { holders, groups })
}

/// The inode a descriptor's link names where it is a socket's:
/// `socket:[<inode>]`.
fn socket_inode(link: &str) -> Option<u32> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The ephemeral ports' range as the kernel writes it: the first and the
/// last, apart by white space.
///
/// # Errors
///
/// A text that is no such pair.
pub(crate) fn ephemeral(text: &str) -> Result<std::ops::RangeInclusive<u16>, String> {
    let mut ports = text.split_whitespace().map(str::parse::<u16>);
    match (ports.next(), ports.next(), ports.next()) {
        (Some(Ok(first)), Some(Ok(last)), None) => Ok(first..=last),
        _ => Err(format!("{text:?} is no range of ports")),
    }
}

/// Every address a socket unit listens on, as `systemctl show
/// --property=Id --property=Listen --property=Triggers` says them: a unit
/// a block, apart by empty lines; each address as `Listen=<address>
/// (<type>)`.
pub(crate) fn listening(shown: &str) -> Vec<Listening> {
    let mut found = Vec::new();
    for block in shown.split("\n\n") {
        let mut unit = None;
        let mut activates = Vec::new();
        let mut addresses = Vec::new();
        for line in block.lines() {
            match line.split_once('=') {
                Some(("Id", id)) => unit = Some(id.to_owned()),
                Some(("Triggers", triggers)) => {
                    activates = triggers.split_whitespace().map(str::to_owned).collect();
                }
                Some(("Listen", listen)) => addresses.push(
                    listen
                        .rsplit_once(" (")
                        .map_or(listen, |(address, _)| address)
                        .to_owned(),
                ),
                _ => {}
            }
        }
        if let Some(unit) = unit {
            found.extend(addresses.into_iter().map(|address| Listening {
                unit: unit.clone(),
                activates: activates.clone(),
                address,
            }));
        }
    }
    found
}

/// The well-known names `busctl list --acquired` lists, each with its
/// owner's process ID: the first two columns of a line, the name and the
/// ID, `-` for none. The unique names (`:1.42`) are the connections, no
/// name a program claims.
pub(crate) fn names(listed: &str) -> Vec<BusName> {
    listed
        .lines()
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let name = columns.next()?;
            (!name.starts_with(':')).then(|| BusName {
                name: name.to_owned(),
                pid: columns.next().and_then(|pid| pid.parse().ok()),
            })
        })
        .collect()
}

/// What a dump of `protocol`'s family answers to the request `asked`
/// makes, each message read by `read`, asked again where the kernel changed
/// it meanwhile.
fn dumped<Q: NetlinkSerializable, A: NetlinkDeserializable, T>(
    protocol: Protocol,
    asked: impl Fn() -> Q,
    read: impl Fn(A) -> Option<T>,
) -> Result<Vec<T>, String> {
    let socket = netlink(protocol).map_err(|error| atomos_error::said(&error))?;
    let mut requests = Requests::default();
    let mut buffer = vec![0u8; PART];
    let dumped = atomos_netlink::redumped(|| -> Result<(Vec<T>, Answer), std::io::Error> {
        let request = requests.framed(asked(), DUMP);
        atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        let mut answer = request.answer();
        let mut found = Vec::new();
        loop {
            let (copied, whole) = atomos_syscall::net::recv(
                &socket,
                &mut buffer,
                RecvFlags::DONTWAIT | RecvFlags::TRUNC,
            )?;
            let copied = held_whole(copied, whole)?;
            let heard = answer
                .read(&buffer[..copied], |message: A| found.extend(read(message)))
                .map_err(std::io::Error::other)?;
            if heard != Heard::Continues {
                return Ok((found, answer));
            }
        }
    });
    dumped.map_err(|error| atomos_error::said(&error))
}

/// What the kernel answers to the one request `asked` of `protocol`'s
/// family, each message up to its acknowledgement: the kernel answers a
/// request of the route family before the request returns, so that
/// nothing is waited for; its refusal, said.
pub(crate) fn answered<Q: NetlinkSerializable, A: NetlinkDeserializable>(
    protocol: Protocol,
    asked: Q,
) -> Result<Vec<A>, String> {
    let socket = netlink(protocol).map_err(|error| atomos_error::said(&error))?;
    let request = Requests::default().framed(asked, NLM_F_ACK);
    let sent = atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0));
    sent.map_err(|error| atomos_error::said(&error))?;
    let mut answer = request.answer();
    let mut buffer = vec![0u8; PART];
    let mut found = Vec::new();
    loop {
        let read =
            atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::DONTWAIT | RecvFlags::TRUNC);
        let (copied, whole) = read.map_err(|error| atomos_error::said(&error))?;
        let copied = held_whole(copied, whole).map_err(|error| atomos_error::said(&error))?;
        let heard = answer
            .read(&buffer[..copied], |message: A| found.push(message))
            .map_err(|refused| atomos_error::said(&refused))?;
        if heard != Heard::Continues {
            return Ok(found);
        }
    }
}

/// A datagram's length where all of it was read: `copied` of `whole`
/// bytes.
///
/// # Errors
///
/// A datagram longer than what it was read into.
pub(super) fn held_whole(copied: usize, whole: usize) -> Result<usize, std::io::Error> {
    if whole > copied {
        return Err(std::io::Error::other(format!(
            "a netlink datagram of {whole} bytes, longer than the {copied} it was read into"
        )));
    }
    Ok(copied)
}

/// A netlink socket of `protocol`'s family, bound.
pub(super) fn netlink(protocol: Protocol) -> Result<OwnedFd, std::io::Error> {
    let socket = atomos_syscall::net::netlink::socket(protocol, Waiting::Blocks)?;
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0))?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    use atomos_netlink::diagnostics::{KernelSocket, Transport};

    use super::{
        BusName, Holder, Listening, Roots, ephemeral, groups, listening, names, read_under,
    };

    /// A machine's trees laid out under a test's directory: control groups
    /// `paths`, and processes `(pid, group, links of its descriptors)`.
    fn laid(paths: &[&str], processes: &[(u32, &str, &[&str])]) -> (tempfile::TempDir, Roots) {
        let scratch = tempfile::tempdir().expect("a directory");
        let roots = Roots {
            processes: scratch.path().join("proc"),
            groups: scratch.path().join("cgroup"),
        };
        std::fs::create_dir_all(&roots.groups).expect("the groups' root");
        for path in paths {
            std::fs::create_dir_all(roots.groups.join(path)).expect("a group");
        }
        let range = roots.processes.join("sys/net/ipv4");
        std::fs::create_dir_all(&range).expect("the range's directory");
        std::fs::write(range.join("ip_local_port_range"), "32768\t60999\n").expect("the range");
        for (pid, group, links) in processes {
            let process = roots.processes.join(pid.to_string());
            std::fs::create_dir_all(process.join("fd")).expect("a process");
            std::fs::write(process.join("cgroup"), format!("0::{group}\n")).expect("its group");
            for (number, link) in links.iter().enumerate() {
                std::os::unix::fs::symlink(link, process.join("fd").join(number.to_string()))
                    .expect("a descriptor");
            }
        }
        (scratch, roots)
    }

    // Requirement: every control group is known by the inode the kernel
    // names a socket's group by (roadmap M3.170). Technique:
    // partition (the root, a slice, a unit, a group below a unit).
    // Oracle: the directories' own inodes, read back.
    #[test]
    fn every_group_is_known_by_its_directory_s_inode() {
        let (_scratch, roots) = laid(
            &[
                "system.slice/sshd.service",
                "system.slice/x.service/delegated",
            ],
            &[],
        );
        std::fs::write(roots.groups.join("cgroup.procs"), "").expect("a group's file");
        let found = groups(&roots.groups).expect("the groups");
        let inode = |path: &str| {
            std::fs::metadata(roots.groups.join(path.trim_start_matches('/')))
                .expect("a group")
                .ino()
        };
        for path in [
            "/system.slice",
            "/system.slice/sshd.service",
            "/system.slice/x.service",
            "/system.slice/x.service/delegated",
        ] {
            assert_eq!(found.get(&inode(path)).map(String::as_str), Some(path));
        }
        assert_eq!(found.get(&inode("/")).map(String::as_str), Some("/"));
        assert_eq!(found.len(), 5, "a group's files are no groups");
        assert!(groups(&roots.groups.join("none")).is_err());
    }

    // Requirement: a socket's holders are the processes whose descriptors
    // name it, each with its group (roadmap M3.170). Technique:
    // partition (a socket held by two processes, a descriptor of no socket,
    // a process without a group file, a name that is no process).
    // Oracle: the links laid out.
    #[test]
    fn a_socket_s_holders_are_the_processes_whose_descriptors_name_it() {
        let (_scratch, roots) = laid(
            &[],
            &[
                (
                    1,
                    "/init.scope",
                    &["socket:[10]", "/dev/null", "socket:[10]"],
                ),
                (
                    7,
                    "/system.slice/sshd.service",
                    &["socket:[10]", "socket:[11]"],
                ),
            ],
        );
        std::fs::create_dir_all(roots.processes.join("9")).expect("a process without its files");
        std::fs::create_dir_all(roots.processes.join("self")).expect("no process's name");
        std::fs::create_dir_all(roots.processes.join("12")).expect("a process");
        std::fs::write(
            roots.processes.join("12/cgroup"),
            "0::/system.slice/kernel.service\n",
        )
        .expect("its group, and no descriptors");
        let super::Processes { holders, groups } =
            super::processes(&roots.processes).expect("the processes");
        assert_eq!(
            holders.get(&10),
            Some(&vec![
                Holder {
                    pid: 1,
                    group: "/init.scope".to_owned()
                },
                Holder {
                    pid: 7,
                    group: "/system.slice/sshd.service".to_owned()
                },
            ])
        );
        assert_eq!(holders.get(&11).map(Vec::len), Some(1));
        assert_eq!(holders.len(), 2);
        assert_eq!(
            groups.keys().copied().collect::<Vec<_>>(),
            [1, 7, 12],
            "each process with a group, held or not"
        );
        assert!(super::processes(&roots.processes.join("none")).is_err());
        assert_eq!(super::socket_inode("socket:[42]"), Some(42));
        assert_eq!(super::socket_inode("pipe:[42]"), None);
        assert_eq!(super::socket_inode("socket:[x]"), None);
    }

    // Requirement: what started while the machine was read is not taken for
    // unknown: a socket is held by whoever held it at the first read or the
    // second, each process once, and a process's group is the one the later
    // read says (roadmap M3.170). Technique: partition (a holder at
    // both reads, one at the first, one at the second; a socket held at one
    // read alone). Oracle: the union of the two reads.
    #[test]
    fn two_reads_of_the_processes_hold_what_either_saw() {
        let holder = |pid: u32, group: &str| Holder {
            pid,
            group: group.to_owned(),
        };
        let earlier = super::Processes {
            holders: [
                (10, vec![holder(7, "/a.service"), holder(1, "/init.scope")]),
                (11, vec![holder(7, "/a.service")]),
            ]
            .into(),
            groups: [(7, "/a.service".to_owned())].into(),
        };
        let later = super::Processes {
            holders: [
                (10, vec![holder(9, "/b.service"), holder(7, "/a.service")]),
                (12, vec![holder(9, "/b.service")]),
            ]
            .into(),
            groups: [(9, "/b.service".to_owned()), (7, "/c.service".to_owned())].into(),
        };
        let both = earlier.and(later);
        assert_eq!(
            both.holders.get(&10),
            Some(&vec![
                holder(1, "/init.scope"),
                holder(7, "/a.service"),
                holder(9, "/b.service")
            ])
        );
        assert_eq!(both.holders.get(&11).map(Vec::len), Some(1));
        assert_eq!(both.holders.get(&12).map(Vec::len), Some(1));
        assert_eq!(
            both.groups.get(&7).map(String::as_str),
            Some("/c.service"),
            "the later read's"
        );
        assert_eq!(both.groups.len(), 2);
    }

    // Requirement: a route dump's message of another kind than the one
    // asked is passed over; a datagram cut short is refused, never read in
    // part. Technique: partition. Oracle: netlink(7), `MSG_TRUNC`.
    #[test]
    fn a_dump_s_other_messages_are_passed_over_and_a_cut_datagram_refused() {
        use atomos_netlink::{AddressMessage, LinkMessage, RouteNetlinkMessage};
        assert_eq!(
            super::link(RouteNetlinkMessage::NewAddress(AddressMessage::default())),
            None
        );
        assert_eq!(
            super::address(RouteNetlinkMessage::NewLink(LinkMessage::default())),
            None
        );
        assert_eq!(super::held_whole(64, 64).ok(), Some(64));
        let cut = super::held_whole(64, 65).expect_err("a datagram cut short");
        assert_eq!(
            cut.to_string(),
            "a netlink datagram of 65 bytes, longer than the 64 it was read into"
        );
    }

    // Requirement: a range of the ephemeral ports the kernel would never
    // write fails the reading whole, never read as some range (roadmap
    // M3.170). Technique: error guessing.
    // Oracle: the reading's refusal.
    #[test]
    fn a_reading_with_no_range_of_ports_is_refused() {
        let (_scratch, roots) = laid(&[], &[]);
        std::fs::write(
            roots.processes.join("sys/net/ipv4/ip_local_port_range"),
            "none\n",
        )
        .expect("a range that is none");
        let why = read_under(&roots, |_| Ok(String::new())).expect_err("no range");
        assert!(why.contains("is no range of ports"), "{why}");
    }

    // Requirement: the ports a client is given are the kernel's range
    // (ip-sysctl.rst, `ip_local_port_range`). Technique: boundary.
    // Oracle: the kernel's format, two ports apart by white space.
    #[test]
    fn the_ephemeral_range_is_the_kernel_s_two_ports() {
        assert_eq!(ephemeral("32768\t60999\n"), Ok(32768..=60999));
        assert_eq!(ephemeral("1 65535"), Ok(1..=65535));
        for wrong in ["", "32768", "1 2 3", "1 65536", "a b"] {
            assert!(ephemeral(wrong).is_err(), "{wrong:?}");
        }
    }

    // Requirement: a socket-activated listener is its socket unit's, by the
    // unit's listen list (roadmap M3.170). Technique: partition (a
    // unit of several addresses, a unit activating nothing, a block without
    // an id). Oracle: systemctl(1)'s `show` format, `Listen=<address>
    // (<type>)`.
    #[test]
    fn each_address_a_socket_unit_listens_on_is_read_with_its_unit() {
        let shown = "Id=sshd.socket\nAccept=yes\nListen=[::]:22 (Stream)\nListen=0.0.0.0:2222 (Stream)\n\
                     Triggers=sshd@.service\n\nId=dbus.socket\n\
                     Listen=/run/dbus/system_bus_socket (Stream)\nTriggers=\n\n\
                     Listen=@lost (Stream)\n\nId=none.socket\n";
        let found = listening(shown);
        let at = |unit: &str, activates: &[&str], address: &str| Listening {
            unit: unit.to_owned(),
            activates: activates.iter().map(|unit| (*unit).to_owned()).collect(),
            address: address.to_owned(),
        };
        assert_eq!(
            found,
            [
                at("sshd.socket", &["sshd@.service"], "[::]:22"),
                at("sshd.socket", &["sshd@.service"], "0.0.0.0:2222"),
                at("dbus.socket", &[], "/run/dbus/system_bus_socket"),
            ]
        );
    }

    // Requirement: the bus names owned on the system bus are recorded with
    // their owners' processes (roadmap M3.170). Technique: partition
    // (a well-known name, a unique one, a name with no process).
    // Oracle: busctl(1)'s `list`, a name then its process's ID.
    #[test]
    fn the_well_known_names_are_read_with_their_owners_processes() {
        let listed = ":1.0 1 systemd root :1.0 init.scope - -\n\
                      org.freedesktop.DBus 1 systemd root - init.scope - -\n\
                      org.freedesktop.login1 412 systemd-logind root :1.4 systemd-logind.service - -\n\
                      org.example.Gone - - - - - - -\n";
        assert_eq!(
            names(listed),
            [
                BusName {
                    name: "org.freedesktop.DBus".to_owned(),
                    pid: Some(1)
                },
                BusName {
                    name: "org.freedesktop.login1".to_owned(),
                    pid: Some(412)
                },
                BusName {
                    name: "org.example.Gone".to_owned(),
                    pid: None
                },
            ]
        );
    }

    // Requirement: the facts are read whole -- the sockets of every family
    // of the namespace, the links and addresses, the groups, the holders,
    // the socket units and the bus names -- and what cannot be read is
    // said (roadmap M3.170). Technique: scenario, on the test's own
    // network namespace and laid-out trees. Oracle: this process's own
    // listener and datagram socket, found by the inodes its descriptors
    // name, and the loopback's address on its link.
    #[test]
    fn the_facts_are_read_whole_from_the_kernel_the_trees_and_the_manager() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let datagram = UdpSocket::bind("127.0.0.1:0").expect("a datagram socket");
        let inode = |descriptor: i32| {
            std::fs::read_link(format!("/proc/self/fd/{descriptor}"))
                .ok()
                .and_then(|link| super::socket_inode(&link.to_string_lossy()))
                .expect("a socket's inode")
        };
        let (listener_s, datagram_s) = (inode(listener.as_raw_fd()), inode(datagram.as_raw_fd()));
        let (_scratch, roots) = laid(
            &["system.slice/a.service"],
            &[(
                3,
                "/system.slice/a.service",
                &[&format!("socket:[{listener_s}]")],
            )],
        );
        let asked = std::cell::RefCell::new(Vec::new());
        let facts = read_under(&roots, |argv| {
            asked.borrow_mut().push(argv[..2].join(" "));
            Ok(match argv[1] {
                "list-units" => "a.socket loaded active listening A\n".to_owned(),
                "show" => {
                    "Id=a.socket\nListen=127.0.0.1:1 (Stream)\nTriggers=a.service\n".to_owned()
                }
                _ => "org.example.A 3 a root :1.9 a.service - -\n".to_owned(),
            })
        })
        .expect("the facts");
        assert_eq!(
            *asked.borrow(),
            ["systemctl list-units", "systemctl show", "busctl --system"]
        );
        let found = |inode: u32| {
            facts.sockets.iter().find_map(|socket| match socket {
                KernelSocket::Inet(transport, inet) if inet.inode == inode => Some(*transport),
                _ => None,
            })
        };
        assert_eq!(found(listener_s), Some(Transport::Tcp));
        assert_eq!(found(datagram_s), Some(Transport::Udp));
        assert_eq!(facts.holders.get(&listener_s).map(Vec::len), Some(1));
        assert_eq!(facts.listening.len(), 1);
        assert_eq!(facts.names.len(), 1);
        assert_eq!(
            facts.processes.get(&3).map(String::as_str),
            Some("/system.slice/a.service")
        );
        assert_eq!(facts.ephemeral, 32768..=60999);
        let lo = facts
            .links
            .iter()
            .find_map(|(index, name)| (name == "lo").then_some(*index))
            .expect("the loopback");
        assert!(
            facts
                .addresses
                .contains(&(IpAddr::V4(Ipv4Addr::LOCALHOST), lo)),
            "{:?}",
            facts.addresses
        );
        assert!(
            facts
                .addresses
                .iter()
                .all(|(address, _)| !address.is_unspecified())
        );

        // No socket unit at all asks no unit's list; a command that fails,
        // a range or a tree that cannot be read, is said.
        let facts = read_under(&roots, |argv| {
            assert_ne!(argv[1], "show", "nothing to show");
            Ok(String::new())
        })
        .expect("the facts");
        assert_eq!(facts.listening, Vec::new());
        assert_eq!(
            read_under(&roots, |_| Err("refused".to_owned())),
            Err("refused".to_owned())
        );
        std::fs::remove_file(roots.processes.join("sys/net/ipv4/ip_local_port_range"))
            .expect("the range taken away");
        assert!(read_under(&roots, |_| Ok(String::new())).is_err());
        assert!(super::read().is_err(), "the daemon's tests read no machine");
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Where the machine's network stack makes work wait or drops it, read
//! from proc(5) (roadmap M7.93): connections a listening socket's queue
//! had no room for and those it dropped, retransmissions and timeouts
//! ([`Tcp`], `/proc/net/netstat` and `/proc/net/snmp`), the packets each
//! processor's backlog dropped or left for later ([`Softnet`],
//! `/proc/net/softnet_stat`), and how full the connection tracking table
//! is ([`Conntrack`]). Each count is the machine's since it started, read
//! in the network namespace of the reader.

use std::path::Path;

use crate::kernel_file::{self, Error, Unlike};
use crate::sysfs;

/// The most `/proc/net/netstat` or `/proc/net/snmp` says.
const COUNTERS_BOUND: usize = 64 << 10;

/// The most `/proc/net/softnet_stat` says: a line of 15 columns of nine
/// bytes per processor on Linux 6.12 (135 bytes), for up to 8,192
/// processors, with room for columns a later kernel adds.
const SOFTNET_BOUND: usize = 2 << 20;

/// The most a connection tracking count says.
const CONNTRACK_BOUND: usize = 32;

/// A file of the network stack's counters as `/proc/net/netstat` and
/// `/proc/net/snmp` write them: two lines a section, the first its names,
/// the second its values, each beginning with the section's name and a
/// colon; a section of more counters than a line holds is said in several
/// pairs of lines, read as one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Counters(Vec<(String, Vec<(String, i64)>)>);

impl Counters {
    /// The value of `name` in `section`, where it is said.
    #[must_use]
    pub fn value(&self, section: &str, name: &str) -> Option<i64> {
        let (_, values) = self.0.iter().find(|(said, _)| said == section)?;
        values
            .iter()
            .find(|(said, _)| said == name)
            .map(|(_, value)| *value)
    }

    /// The count `name` in `section` holds: a value of nought or more.
    fn count(&self, section: &str, name: &str) -> Result<u64, Unlike> {
        self.value(section, name)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| Unlike::from(format!("it says no `{section}: {name}` as a count")))
    }
}

/// The counters `text` says ([`Counters`]); a value may be negative, as
/// snmp's `MaxConn` of `-1`.
///
/// # Errors
///
/// A section whose two lines do not name it alike or do not hold as many
/// values as names, or a value that is no integer.
pub fn read_counters(text: &str) -> Result<Counters, Unlike> {
    let mut sections = Vec::new();
    let mut lines = text.lines();
    while let Some(names) = lines.next() {
        let values = lines
            .next()
            .ok_or_else(|| format!("`{}` has no line of values", names.escape_debug()))?;
        let (section, names) = names
            .split_once(": ")
            .ok_or_else(|| format!("`{}` names no section", names.escape_debug()))?;
        let values = values
            .strip_prefix(section)
            .and_then(|values| values.strip_prefix(": "))
            .ok_or_else(|| format!("`{}` holds no values of `{section}`", values.escape_debug()))?;
        let names: Vec<&str> = names.split(' ').collect();
        let values = values
            .split(' ')
            .map(|value| {
                kernel_file::integer(value)
                    .ok_or_else(|| format!("`{}` is no integer", value.escape_debug()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if names.len() != values.len() {
            return Err(format!(
                "`{section}` names {} counters and holds {} values",
                names.len(),
                values.len()
            )
            .into());
        }
        let pairs = names.into_iter().map(str::to_owned).zip(values);
        // A section said again goes on: snmp writes `IcmpMsg` sixteen
        // counters a pair of lines (net/ipv4/proc.c, `icmpmsg_put`).
        match sections
            .iter_mut()
            .find(|(said, _): &&mut (String, Vec<_>)| said == section)
        {
            Some((_, said)) => said.extend(pairs),
            None => sections.push((section.to_owned(), pairs.collect())),
        }
    }
    Ok(Counters(sections))
}

/// What waited or was dropped in the machine's TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tcp {
    /// Connections a listening socket's accept queue had no room for
    /// (`TcpExt: ListenOverflows`): a service that does not accept fast
    /// enough.
    pub listen_overflows: u64,
    /// Connections a listening socket dropped, its overflows among them
    /// (`TcpExt: ListenDrops`).
    pub listen_drops: u64,
    /// Retransmission timeouts (`TcpExt: TCPTimeouts`).
    pub timeouts: u64,
    /// Segments sent again (`Tcp: RetransSegs`).
    pub retransmitted: u64,
}

/// The machine's TCP waits (`/proc/net/netstat` and `/proc/net/snmp`,
/// under `root`).
///
/// # Errors
///
/// What reading either file met; [`Error::Malformed`] where one is not
/// [`read_counters`]' form or lacks a count.
pub fn tcp(root: &Path) -> Result<Tcp, Error> {
    let counters = |file: &str| -> Result<(std::path::PathBuf, Counters), Error> {
        let path = root.join("proc/net").join(file);
        let counters = read_counters(&kernel_file::read(&path, COUNTERS_BOUND)?)
            .map_err(|why| Error::malformed(&path, why))?;
        Ok((path, counters))
    };
    let (netstat_path, netstat) = counters("netstat")?;
    let (snmp_path, snmp) = counters("snmp")?;
    let extended = |name: &str| {
        netstat
            .count("TcpExt", name)
            .map_err(|why| Error::malformed(&netstat_path, why))
    };
    Ok(Tcp {
        listen_overflows: extended("ListenOverflows")?,
        listen_drops: extended("ListenDrops")?,
        timeouts: extended("TCPTimeouts")?,
        retransmitted: snmp
            .count("Tcp", "RetransSegs")
            .map_err(|why| Error::malformed(&snmp_path, why))?,
    })
}

/// What every processor's backlog of received packets did, together
/// (`/proc/net/softnet_stat`). Each processor counts in an `unsigned int`
/// (include/linux/netdevice.h, `softnet_data`), which wraps; the sums are
/// kept in 32 bits as well, wrapping alike, so that [`Softnet::since`]
/// says what was counted between two readings while it stays below 2^32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Softnet {
    /// Packets processed.
    pub processed: u32,
    /// Packets dropped, the backlog full.
    pub dropped: u32,
    /// Times the processing stopped with work left, its budget or time
    /// spent (`time_squeeze`).
    pub squeezed: u32,
}

impl Softnet {
    /// What was counted between `earlier` and this reading.
    #[must_use]
    pub const fn since(self, earlier: Self) -> Self {
        Self {
            processed: self.processed.wrapping_sub(earlier.processed),
            dropped: self.dropped.wrapping_sub(earlier.dropped),
            squeezed: self.squeezed.wrapping_sub(earlier.squeezed),
        }
    }
}

/// What `text` says as `/proc/net/softnet_stat`: a line a processor, its
/// counts in eight hexadecimal digits each, of which the first three are
/// read.
///
/// # Errors
///
/// A line with fewer than three counts, or a count not of eight
/// hexadecimal digits.
pub fn read_softnet(text: &str) -> Result<Softnet, Unlike> {
    let mut softnet = Softnet::default();
    for line in text.lines() {
        let counts = line
            .split(' ')
            .take(3)
            .map(|count| {
                Some(count)
                    .filter(|count| {
                        count.len() == 8 && count.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
                    .and_then(|count| u32::from_str_radix(count, 16).ok())
                    .ok_or_else(|| {
                        format!(
                            "`{}` is no count of eight hexadecimal digits",
                            count.escape_debug()
                        )
                    })
            })
            .collect::<Result<Vec<u32>, String>>()?;
        let [processed, dropped, squeezed] = counts.as_slice() else {
            return Err(format!("`{}` holds fewer than three counts", line.escape_debug()).into());
        };
        softnet.processed = softnet.processed.wrapping_add(*processed);
        softnet.dropped = softnet.dropped.wrapping_add(*dropped);
        softnet.squeezed = softnet.squeezed.wrapping_add(*squeezed);
    }
    Ok(softnet)
}

/// What the machine's processors' backlogs did (`/proc/net/softnet_stat`,
/// under `root`).
///
/// # Errors
///
/// What reading it met; [`Error::Malformed`] where it is not
/// [`read_softnet`]'s form.
pub fn softnet(root: &Path) -> Result<Softnet, Error> {
    let path = root.join("proc/net/softnet_stat");
    read_softnet(&kernel_file::read(&path, SOFTNET_BOUND)?)
        .map_err(|why| Error::malformed(&path, why))
}

/// How full the connection tracking table is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conntrack {
    /// The connections tracked now (`nf_conntrack_count`).
    pub entries: u64,
    /// The most it tracks (`nf_conntrack_max`): a new connection past it
    /// is dropped.
    pub most: u64,
}

/// How full the machine's connection tracking table is
/// (`/proc/sys/net/netfilter/nf_conntrack_{count,max}`, under `root`):
/// none where the kernel tracks no connections.
///
/// # Errors
///
/// What reading either file met but their absence;
/// [`Error::Malformed`] where one is no count.
pub fn conntrack(root: &Path) -> Result<Option<Conntrack>, Error> {
    let count = |file: &str| -> Result<u64, Error> {
        let path = root.join("proc/sys/net/netfilter").join(file);
        let text = kernel_file::read(&path, CONNTRACK_BOUND)?;
        sysfs::count(&text).ok_or_else(|| {
            Error::malformed(&path, format!("`{}` is no count", text.escape_debug()))
        })
    };
    let entries = match count("nf_conntrack_count") {
        Ok(entries) => entries,
        Err(error) if error.is_gone() => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(Conntrack {
        entries,
        most: count("nf_conntrack_max")?,
    }))
}

#[cfg(test)]
mod tests {
    //! The readers held to the kernel's forms (proc(5);
    //! net/ipv4/proc.c's tables, net/core/net-procfs.c's softnet lines) on
    //! texts and stand-in trees.

    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{Conntrack, Softnet, Tcp, conntrack, read_counters, read_softnet, softnet, tcp};
    use crate::kernel_file::Error;

    /// `/proc/net/netstat`'s first section, cut to the counters read and a
    /// few beside them, as Linux 6.12 writes it.
    const NETSTAT: &str = "TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPTimeouts\n\
                           TcpExt: 0 731 740 12\n\
                           IpExt: InNoRoutes InTruncatedPkts\n\
                           IpExt: 0 0\n";

    /// `/proc/net/snmp`'s TCP section, with its negative `MaxConn`.
    const SNMP: &str = "Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens RetransSegs\n\
                        Tcp: 1 200 120000 -1 3000 4242\n";

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification (proc(5): a section's names and values on two lines;
    /// net/ipv4/proc.c, `icmpmsg_put`: `IcmpMsg` in pairs of sixteen).
    #[test]
    fn the_counters_are_read_by_section_and_name() {
        let icmp = read_counters(
            "IcmpMsg: InType0 InType3\nIcmpMsg: 5 7\nIcmpMsg: OutType0\nIcmpMsg: 9\n",
        )
        .expect("read");
        assert_eq!(
            [
                icmp.value("IcmpMsg", "InType3"),
                icmp.value("IcmpMsg", "OutType0")
            ],
            [Some(7), Some(9)]
        );
        let counters = read_counters(SNMP).expect("read");
        assert_eq!(counters.value("Tcp", "MaxConn"), Some(-1));
        assert_eq!(counters.value("Tcp", "RetransSegs"), Some(4242));
        assert_eq!(counters.value("Udp", "InDatagrams"), None);
        assert_eq!(counters.value("Tcp", "Absent"), None);
        assert_eq!(read_counters(""), Ok(super::Counters::default()));
    }

    /// Verifies: REQ-OBSERVE-383. Technique: syntax. Oracle: specification
    /// (what the kernel never writes is refused, said).
    #[test]
    fn counters_not_of_the_kernel_s_form_are_refused() {
        for (unread, why) in [
            ("Tcp: A B\n", "`Tcp: A B` has no line of values"),
            ("Tcp A\nTcp: 1\n", "`Tcp A` names no section"),
            ("Tcp: A\nUdp: 1\n", "`Udp: 1` holds no values of `Tcp`"),
            ("Tcp: A\nTcp: x\n", "`x` is no integer"),
            ("Tcp: A\nTcp: +1\n", "`+1` is no integer"),
            (
                "Tcp: A B\nTcp: 1\n",
                "`Tcp` names 2 counters and holds 1 values",
            ),
        ] {
            assert_eq!(read_counters(unread), Err(why.into()), "{unread:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (the counters read from the two files; a
    /// count missing or negative refused with its file).
    #[test]
    fn the_machine_s_tcp_waits_are_read_from_its_two_files() {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join("proc/net");
        std::fs::create_dir_all(&at).expect("made");
        assert!(tcp(root.path()).is_err_and(|error| error.is_gone()));
        std::fs::write(at.join("netstat"), NETSTAT).expect("laid");
        std::fs::write(at.join("snmp"), SNMP).expect("laid");
        assert_eq!(
            tcp(root.path()).ok(),
            Some(Tcp {
                listen_overflows: 731,
                listen_drops: 740,
                timeouts: 12,
                retransmitted: 4242,
            })
        );
        std::fs::write(at.join("snmp"), "Tcp: RetransSegs\nTcp: -1\n").expect("laid");
        let refused = tcp(root.path()).expect_err("negative");
        assert_eq!(
            refused.to_string(),
            format!(
                "{}: it says no `Tcp: RetransSegs` as a count",
                at.join("snmp").display()
            )
        );
        std::fs::write(at.join("netstat"), "TcpExt: ListenOverflows\nTcpExt: 1\n").expect("laid");
        assert!(
            matches!(tcp(root.path()), Err(Error::Malformed { path, .. }) if path == at.join("netstat"))
        );
        std::fs::write(at.join("netstat"), "TcpExt: A\n").expect("laid");
        assert!(matches!(tcp(root.path()), Err(Error::Malformed { .. })));
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, syntax. Oracle:
    /// specification (net-procfs.c: eight hexadecimal digits a count, a
    /// line a processor, the first three processed, dropped, squeezed).
    #[test]
    fn every_processor_s_backlog_is_summed_and_a_line_not_of_its_form_refused() {
        let text = "0000a000 00000002 00000010 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n\
                    00000100 00000001 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000001\n";
        assert_eq!(
            read_softnet(text),
            Ok(Softnet {
                processed: 0xa100,
                dropped: 3,
                squeezed: 16,
            })
        );
        assert_eq!(
            read_softnet("00000001 00000002\n"),
            Err("`00000001 00000002` holds fewer than three counts".into())
        );
        assert_eq!(
            read_softnet("1 00000002 00000003\n"),
            Err("`1` is no count of eight hexadecimal digits".into())
        );
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("proc/net")).expect("made");
        std::fs::write(root.path().join("proc/net/softnet_stat"), text).expect("laid");
        assert_eq!(
            softnet(root.path()).map(|softnet| softnet.dropped).ok(),
            Some(3)
        );
        std::fs::write(root.path().join("proc/net/softnet_stat"), "x\n").expect("laid");
        assert!(matches!(softnet(root.path()), Err(Error::Malformed { .. })));
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification (netdevice.h: each processor's counts an `unsigned
    /// int`, which wraps; between two readings across one wrap, what was
    /// counted).
    #[test]
    fn a_backlog_s_counts_between_two_readings_are_counted_across_their_wrap() {
        let earlier =
            read_softnet("fffffffe 00000001 00000000\n00000001 00000000 00000000\n").expect("read");
        assert_eq!(earlier.processed, u32::MAX);
        let later =
            read_softnet("00000003 00000001 00000000\n00000002 00000000 00000000\n").expect("read");
        assert_eq!(
            later.since(earlier),
            Softnet {
                processed: 6,
                dropped: 0,
                squeezed: 0,
            }
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification (`nf_conntrack`'s sysctls; none without the
    /// module).
    #[test]
    fn the_tracking_table_s_fill_is_its_two_counts_or_none_without_it() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(conntrack(root.path()).ok(), Some(None));
        let at = root.path().join("proc/sys/net/netfilter");
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("nf_conntrack_count"), "1200\n").expect("laid");
        std::fs::write(at.join("nf_conntrack_max"), "262144\n").expect("laid");
        assert_eq!(
            conntrack(root.path()).ok(),
            Some(Some(Conntrack {
                entries: 1200,
                most: 262_144,
            }))
        );
        std::fs::write(at.join("nf_conntrack_max"), "many\n").expect("laid");
        assert!(matches!(
            conntrack(root.path()),
            Err(Error::Malformed { .. })
        ));
        std::fs::remove_file(at.join("nf_conntrack_count")).expect("removed");
        std::fs::create_dir(at.join("nf_conntrack_count")).expect("made");
        assert!(matches!(conntrack(root.path()), Err(Error::File { .. })));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-383. Technique: property. Oracle:
        /// specification (any backlog counts the kernel could write are
        /// summed as written).
        #[test]
        fn any_softnet_counts_the_kernel_could_write_are_summed(
            lines in proptest::collection::vec(any::<[u32; 3]>(), 0..16),
        ) {
            let mut text = String::new();
            for counts in &lines {
                writeln!(text, "{:08x} {:08x} {:08x} 00000000", counts[0], counts[1], counts[2])
                    .expect("written");
            }
            let sum = |at: usize| lines.iter().fold(0_u32, |sum, counts| sum.wrapping_add(counts[at]));
            prop_assert_eq!(read_softnet(&text), Ok(Softnet {
                processed: sum(0),
                dropped: sum(1),
                squeezed: sum(2),
            }));
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! `attack-surface`: the idle desktop's attack surface, counted by facts the
//! kernel keeps, the same way on atomos and on GNOME (roadmap M22.353,
//! measurement 0337).
//!
//! - **What runs with a person's rights**: the processes whose real user is
//!   a person's -- 1000 to 60513, the range decision 0122 counts people in.
//! - **What listens**: TCP sockets listening and UDP sockets bound, each
//!   by whether it answers the loopback alone or any address
//!   (`/proc/net/{tcp,tcp6,udp,udp6}`, the machine's own network namespace,
//!   the one the harness runs in), and the Unix sockets that accept
//!   connections (`/proc/net/unix`). No address is said: a global address
//!   would name the machine, and whether a socket answers the loopback or
//!   the network is the fact that counts.
//! - **What is confined**: each process's seccomp filter, `NoNewPrivs`, a
//!   mount or user namespace of its own (not PID 1's), and effective
//!   capabilities (`/proc/<pid>/status` and `/proc/<pid>/ns`), counted in
//!   the session and in the system ([`crate::accounting`]'s partitions).
//!
//! What is not comparable is said by measurement 0337, not counted here:
//! how strong a filter or a namespace is, and the share of memory-safe
//! code, which needs each program's object read (an ELF reader atomos does
//! not have yet). The claim records; its bound is the comparison.

use std::collections::BTreeSet;

use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::accounting::{self, Partition};
use crate::command::Settings;
use crate::machine::Machine;

/// The claim's word.
pub const CLAIM: &str = "attack-surface";

/// The requirements it traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.353", "M22.33", "0263"];

/// TCP's listening state in `/proc/net/tcp`.
const LISTEN: &str = "0A";

/// UDP's state of a socket bound and not connected.
const UNCONNECTED: &str = "07";

/// A Unix socket's flag that it accepts connections (`__SO_ACCEPTCON`).
const ACCEPTING: u32 = 0x0001_0000;

/// Where a socket answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The loopback alone.
    Loopback,
    /// Any address, or one of the machine's on a network.
    Network,
}

/// Where a socket bound to `address` -- as `/proc/net` writes it, the
/// address's bytes in hexadecimal as the kernel holds them, a colon and
/// the port -- answers; none where it does not read.
#[must_use]
pub fn reach(address: &str) -> Option<Reach> {
    let (host, _port) = address.split_once(':')?;
    let loopback = match host.len() {
        // IPv4 in the host's order on little-endian machines: 127.x.x.x
        // ends in 7F.
        8 => host.ends_with("7F"),
        // IPv6 as four words in the host's order: ::1 is 0...0 01000000,
        // and ::ffff:127.x.x.x carries 7F in its last word.
        32 => {
            host == "00000000000000000000000001000000"
                || host.starts_with("0000000000000000FFFF0000") && host.ends_with("7F")
        }
        _ => return None,
    };
    Some(if loopback {
        Reach::Loopback
    } else {
        Reach::Network
    })
}

/// The sockets of a `/proc/net/{tcp,udp}` `text` in `state`, by where each
/// answers.
#[must_use]
pub fn sockets(text: &str, state: &str) -> Vec<Reach> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.get(3) == Some(&state))
                .then(|| reach(fields.get(1)?))
                .flatten()
        })
        .collect()
}

/// The Unix sockets of a `/proc/net/unix` `text` that accept connections.
#[must_use]
pub fn accepting(text: &str) -> usize {
    text.lines()
        .skip(1)
        .filter(|line| {
            line.split_whitespace()
                .nth(3)
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & ACCEPTING != 0)
        })
        .count()
}

/// What `/proc/<pid>/status` says of a process's confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Confinement {
    /// Its real user id.
    pub user: Option<u32>,
    /// A seccomp filter holds it (`Seccomp: 2`).
    pub filtered: bool,
    /// It cannot gain privileges (`NoNewPrivs: 1`).
    pub no_new_privileges: bool,
    /// It holds effective capabilities.
    pub capable: bool,
}

/// A status `text` read for its confinement.
#[must_use]
pub fn confinement(text: &str) -> Confinement {
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    };
    Confinement {
        user: field("Uid")
            .and_then(|ids| ids.split_whitespace().next())
            .and_then(|id| id.parse().ok()),
        filtered: field("Seccomp") == Some("2"),
        no_new_privileges: field("NoNewPrivs") == Some("1"),
        capable: field("CapEff")
            .and_then(|mask| u64::from_str_radix(mask, 16).ok())
            .is_some_and(|mask| mask != 0),
    }
}

/// A partition's counts of confinement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Counts {
    processes: i64,
    filtered: i64,
    no_new_privileges: i64,
    own_mounts: i64,
    own_users: i64,
    capable: i64,
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let mut record = Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    processes(machine, &mut record);
    listening(machine, &mut record);
    if record.measures.is_empty() {
        record.verdict = Verdict::Unmet;
    }
    record
}

/// The namespace `kind` of process `pid`, as its link names it.
fn namespace(machine: &Machine, pid: &str, kind: &str) -> Option<std::path::PathBuf> {
    std::fs::read_link(machine.path(&format!("/proc/{pid}/ns/{kind}"))).ok()
}

/// The processes counted into `record`: a person's, and each partition's
/// confinement.
fn processes(machine: &Machine, record: &mut Conclusion) {
    let excluded = accounting::own_group(machine);
    let (init_mounts, init_users) = (
        namespace(machine, "1", "mnt"),
        namespace(machine, "1", "user"),
    );
    let mut counts = [Counts::default(); 2];
    let mut people = 0;
    let mut programs = BTreeSet::new();
    for pid in machine
        .names("/proc")
        .iter()
        .filter(|name| name.parse::<u32>().is_ok())
    {
        let (Ok(stat), Ok(cgroup), Ok(status)) = (
            machine.text(&format!("/proc/{pid}/stat")),
            machine.text(&format!("/proc/{pid}/cgroup")),
            machine.text(&format!("/proc/{pid}/status")),
        ) else {
            continue;
        };
        let Some(partition) = accounting::stat(&stat)
            .and_then(|stat| Partition::of(accounting::group(&cgroup)?, stat.flags, &excluded))
        else {
            continue;
        };
        let index = match partition {
            Partition::Session => 0,
            Partition::System => 1,
            Partition::Kernel => continue,
        };
        let confined = confinement(&status);
        if confined
            .user
            .is_some_and(|user| atomos_accounts::person::Rule::Systemd.counts(user))
        {
            people += 1;
            if let Ok(name) = machine.text(&format!("/proc/{pid}/comm")) {
                programs.insert(name.trim_end().to_owned());
            }
        }
        // A namespace of its own only where both links were read: one
        // that could not be read is not counted as different.
        let own = |kind: &str, init: &Option<std::path::PathBuf>| {
            init.as_ref().is_some_and(|init| {
                namespace(machine, pid, kind).is_some_and(|namespace| namespace != *init)
            })
        };
        let count = &mut counts[index];
        count.processes += 1;
        count.filtered += i64::from(confined.filtered);
        count.no_new_privileges += i64::from(confined.no_new_privileges);
        count.own_mounts += i64::from(own("mnt", &init_mounts));
        count.own_users += i64::from(own("user", &init_users));
        count.capable += i64::from(confined.capable);
    }
    if counts.iter().all(|count| count.processes == 0) {
        record
            .evidence
            .push("no process of the machine could be read".to_owned());
        return;
    }
    record
        .measures
        .push(Measure::new("person-processes", people, Unit::Count));
    for (partition, count) in [Partition::Session, Partition::System]
        .into_iter()
        .zip(counts)
    {
        let word = partition.word();
        for (name, value) in [
            ("processes", count.processes),
            ("seccomp-filtered", count.filtered),
            ("no-new-privileges", count.no_new_privileges),
            ("own-mount-namespace", count.own_mounts),
            ("own-user-namespace", count.own_users),
            ("with-capabilities", count.capable),
        ] {
            record
                .measures
                .push(Measure::new(&format!("{word}-{name}"), value, Unit::Count));
        }
    }
    if !programs.is_empty() {
        let programs: Vec<String> = programs.into_iter().collect();
        record.evidence.push(format!(
            "the programs running with a person's rights: {}",
            programs.join(", ")
        ));
    }
}

/// The machine's listening sockets counted into `record`.
fn listening(machine: &Machine, record: &mut Conclusion) {
    for (protocol, files, state) in [
        ("tcp-listening", ["/proc/net/tcp", "/proc/net/tcp6"], LISTEN),
        (
            "udp-bound",
            ["/proc/net/udp", "/proc/net/udp6"],
            UNCONNECTED,
        ),
    ] {
        let texts: Vec<String> = files
            .iter()
            .filter_map(|file| machine.text(file).ok())
            .collect();
        if texts.is_empty() {
            record
                .evidence
                .push(format!("{} could not be read", files.join(" and ")));
            continue;
        }
        let found: Vec<Reach> = texts.iter().flat_map(|text| sockets(text, state)).collect();
        let on = |reach: Reach| {
            i64::try_from(found.iter().filter(|&&r| r == reach).count()).unwrap_or(i64::MAX)
        };
        record.measures.push(Measure::new(
            &format!("{protocol}-network"),
            on(Reach::Network),
            Unit::Count,
        ));
        record.measures.push(Measure::new(
            &format!("{protocol}-loopback"),
            on(Reach::Loopback),
            Unit::Count,
        ));
    }
    match machine.text("/proc/net/unix") {
        Ok(text) => record.measures.push(Measure::new(
            "unix-accepting",
            i64::try_from(accepting(&text)).unwrap_or(i64::MAX),
            Unit::Count,
        )),
        Err(error) => record.evidence.push(atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_record::Verdict;

    use super::{Reach, accepting, confinement, reach, run, sockets};
    use crate::command::Settings;
    use crate::machine::Machine;

    #[test]
    fn a_socket_s_reach_is_the_loopback_or_the_network() {
        assert_eq!(reach("0100007F:0277"), Some(Reach::Loopback));
        assert_eq!(reach("3500007F:0035"), Some(Reach::Loopback));
        assert_eq!(reach("00000000:0016"), Some(Reach::Network));
        assert_eq!(reach("AB01A8C0:0016"), Some(Reach::Network));
        assert_eq!(
            reach("00000000000000000000000001000000:0277"),
            Some(Reach::Loopback)
        );
        assert_eq!(
            reach("0000000000000000FFFF00000100007F:0277"),
            Some(Reach::Loopback)
        );
        assert_eq!(
            reach("00000000000000000000000000000000:0016"),
            Some(Reach::Network)
        );
        assert_eq!(reach("0100007F"), None);
        assert_eq!(reach("7F:1"), None);
    }

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1\n   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1\n   2: AB01A8C0:0016 0501A8C0:D431 01 00000000:00000000 02:000A7B2D 00000000     0        0 2003 4\n";

    #[test]
    fn listening_sockets_are_found_by_their_state_alone() {
        assert_eq!(sockets(TCP, "0A"), [Reach::Network, Reach::Loopback]);
        assert_eq!(sockets(TCP, "07"), Vec::<Reach>::new());
        let unix = "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 20001 /run/systemd/private\n0000000000000000: 00000003 00000000 00000000 0001 03 20002\n0000000000000000: 00000002 00000000 00010000 0005 01 20003 @/tmp/.X11-unix/X0\n";
        assert_eq!(accepting(unix), 2);
    }

    #[test]
    fn confinement_is_read_from_the_status_fields() {
        let confined = confinement(
            "Name:\tgjs\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
        );
        assert_eq!(confined.user, Some(1_000));
        assert!(confined.filtered && confined.no_new_privileges && !confined.capable);
        let open = confinement(
            "Uid:\t0\t0\t0\t0\nCapEff:\t000001ffffffffff\nNoNewPrivs:\t0\nSeccomp:\t0\n",
        );
        assert_eq!(open.user, Some(0));
        assert!(!open.filtered && !open.no_new_privileges && open.capable);
        assert_eq!(confinement(""), super::Confinement::default());
    }

    fn lay(machine: &Machine, pid: &str, cgroup: &str, status: &str, mnt: &str) {
        let base = format!("/proc/{pid}");
        std::fs::create_dir_all(machine.path(&format!("{base}/ns"))).expect("laid out");
        machine
            .write(
                &format!("{base}/stat"),
                &format!("{pid} (p) S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 5 1 1\n"),
            )
            .expect("written");
        machine
            .write(&format!("{base}/cgroup"), &format!("0::{cgroup}\n"))
            .expect("written");
        machine
            .write(&format!("{base}/status"), status)
            .expect("written");
        machine
            .write(&format!("{base}/comm"), "program\n")
            .expect("written");
        std::os::unix::fs::symlink(mnt, machine.path(&format!("{base}/ns/mnt"))).expect("linked");
        std::os::unix::fs::symlink(
            "user:[4026531837]",
            machine.path(&format!("{base}/ns/user")),
        )
        .expect("linked");
    }

    #[test]
    fn the_surface_is_counted_by_partition_and_says_no_address() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/proc/net")).expect("laid out");
        lay(
            &machine,
            "1",
            "/init.scope",
            "Uid:\t0\t0\t0\t0\nCapEff:\t1ff\n",
            "mnt:[1]",
        );
        lay(
            &machine,
            "2000",
            "/user.slice/user-1000.slice/session-2.scope",
            "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n",
            "mnt:[2]",
        );
        lay(
            &machine,
            "3000",
            "/user.slice/user-1000.slice/app.scope",
            "Uid:\t1000\n",
            "mnt:[1]",
        );
        // A process whose namespace links cannot be read -- it ended, or
        // they are not the harness's to read -- is not counted as having
        // namespaces of its own.
        lay(
            &machine,
            "4000",
            "/system.slice/a.service",
            "Uid:\t0\n",
            "mnt:[1]",
        );
        for kind in ["mnt", "user"] {
            std::fs::remove_file(machine.path(&format!("/proc/4000/ns/{kind}"))).expect("removed");
        }
        machine.write("/proc/net/tcp", TCP).expect("written");
        machine.write("/proc/net/udp", "header\n").expect("written");
        let record = run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded);
        let value = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        assert_eq!(value("person-processes"), Some(2));
        assert_eq!(value("session-processes"), Some(2));
        assert_eq!(value("session-seccomp-filtered"), Some(1));
        assert_eq!(value("session-no-new-privileges"), Some(1));
        assert_eq!(value("session-own-mount-namespace"), Some(1));
        assert_eq!(value("session-own-user-namespace"), Some(0));
        assert_eq!(value("system-with-capabilities"), Some(1));
        assert_eq!(value("system-processes"), Some(2));
        assert_eq!(value("system-own-mount-namespace"), Some(0));
        assert_eq!(value("system-own-user-namespace"), Some(0));
        assert_eq!(value("tcp-listening-network"), Some(1));
        assert_eq!(value("tcp-listening-loopback"), Some(1));
        assert_eq!(value("udp-bound-network"), Some(0));
        assert_eq!(value("unix-accepting"), None);
        assert!(
            record
                .evidence
                .contains(&"the programs running with a person's rights: program".to_owned())
        );
        assert!(record.evidence.iter().all(|line| !line.contains("A8C0")));
    }

    #[test]
    fn what_is_not_a_partition_s_is_passed_over_and_unix_sockets_are_counted() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for directory in ["/proc/self", "/proc/net"] {
            std::fs::create_dir_all(machine.path(directory)).expect("laid out");
        }
        machine
            .write("/proc/self/cgroup", "0::/system.slice/harness.service\n")
            .expect("written");
        lay(&machine, "1", "/init.scope", "Uid:\t0\n", "mnt:[1]");
        // The harness's own process, a kernel thread, and a process that
        // ended while it was read: none counted.
        lay(
            &machine,
            "900",
            "/system.slice/harness.service",
            "Uid:\t0\n",
            "mnt:[1]",
        );
        lay(&machine, "2", "/", "Uid:\t0\n", "mnt:[1]");
        machine
            .write(
                "/proc/2/stat",
                "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 2 0 0\n",
            )
            .expect("written");
        // A person's process whose name could not be read: counted, unnamed.
        lay(
            &machine,
            "4000",
            "/user.slice/user-1000.slice/app.scope",
            "Uid:\t1000\n",
            "mnt:[1]",
        );
        std::fs::remove_file(machine.path("/proc/4000/comm")).expect("removed");
        std::fs::create_dir_all(machine.path("/proc/3000")).expect("laid out");
        machine
            .write(
                "/proc/3000/stat",
                "3000 (gone) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 9 1 1\n",
            )
            .expect("written");
        machine
            .write(
                "/proc/net/unix",
                "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 20001 /run/systemd/private\n",
            )
            .expect("written");
        let record = run(&machine, &Settings::default());
        let value = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        assert_eq!(value("system-processes"), Some(1), "{record:?}");
        assert_eq!(value("session-processes"), Some(1));
        assert_eq!(value("person-processes"), Some(1));
        assert_eq!(value("unix-accepting"), Some(1));
    }

    #[test]
    fn an_empty_machine_leaves_the_surface_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence[0],
            "no process of the machine could be read"
        );
    }
}

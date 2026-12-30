// SPDX-License-Identifier: Apache-2.0

//! `manager-out-of-reach`: whether every unit of root's written for the
//! machine that may open a local socket is kept from systemd's manager --
//! what the claim `hardening:manager_out_of_reach` runs (decision 0327).
//!
//! systemd takes any process of root's that reaches its private socket,
//! `/run/systemd/private`, for an administrator, and so it does on the
//! system bus (systemd 257, `bus_check_peercred` and
//! `sd_bus_query_sender_privilege`, whatever the process's capabilities):
//! it starts what such a process asks outside every confinement. The unit
//! module gives each such unit a `/run` of its own and runs it in a user
//! namespace of its own; this asks the running machine whether that holds.
//!
//! Asked **from inside each unit's own confinement**: the unit's main
//! process's groups taken (`setpriv`) before its namespaces are entered
//! (`nsenter --all --preserve-credentials`, mount, user and PID namespace
//! among them) -- inside a user namespace of a unit's own systemd denies
//! `setgroups(2)` (measured on 257.13: `setgroups failed: Operation not
//! permitted`) -- then its uid taken and its capabilities dropped to its
//! bounding set, under `no_new_privs` (`setpriv` again), and this
//! daemon run there again as `manager-reached`, which connects to each of
//! the manager's sockets as the unit would: by its path, and by every
//! process's root the unit's `/proc` shows it (`/proc/<pid>/root`), which
//! the kernel opens to a process that may trace the other. The unit's
//! system call filter is not laid: it allows a local socket to such a unit,
//! which is what is asked.
//!
//! The manager's sockets are the ones PID 1 holds that no socket unit
//! listens on for another service -- its private socket, its Varlink
//! services, those a later systemd adds -- but its notify socket, on which
//! a unit says it is ready, and what it says there is said of the sender's
//! own unit alone. The system bus is reached by a unit whose unit file says
//! why it acts on the manager over it ([`MANAGER_BY_BUS`]), and by no other.
//!
//! One unit is not judged: the one a grant of CONTRIBUTING §15 lifts whole
//! -- k3s's, the container host's exception (§15.17, Q-550) -- which holds
//! every capability and the machine's whole `/proc`, and so reaches PID 1
//! whatever is hidden from it (decision 0327's table). The claim's
//! arguments name it with its grant, as the configuration says it, and it
//! is passed over only where its unit file says it was written under a
//! grant ([`WHOLE_PROC`]); every other unit is judged, a unit named
//! without the grant in its file among them.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_syscall_process::Errno;

use crate::answer;

/// The command the claim runs.
pub(crate) const OUT_OF_REACH: &str = "manager-out-of-reach";

/// The command it runs again inside each unit's confinement.
pub(crate) const REACHED: &str = "manager-reached";

/// The manager's notify socket (`sd_notify(3)`): what arrives there is said
/// of the sender's own unit alone.
const NOTIFY: &str = "/run/systemd/notify";

/// This daemon's own program, where the test layer lays it (the claims'
/// `TESTD`).
const DAEMON: &str = "/usr/lib/atomos/atomos-testd";

/// The manager's private socket, which every systemd holds: a claim that
/// does not see it among PID 1's sockets sees none of them.
const PRIVATE: &str = "/run/systemd/private";

/// The system bus's socket, where systemd's manager takes a process of
/// root's for an administrator as it does on its private socket.
const BUS: &str = "/run/dbus/system_bus_socket";

/// What a unit of root's says where it acts on the manager over the bus,
/// and why: the configuration's `atomos_config::accounts::MANAGER_BY_BUS`,
/// which this crate may not depend on (§5) and a test holds it equal to.
const MANAGER_BY_BUS: &str = "X-AtomosManagerByBus";

/// What a unit written under a grant of CONTRIBUTING §15 says, that it sees
/// the machine's whole `/proc`: the configuration's
/// `atomos_config::accounts::WHOLE_PROC`, which this crate may not depend
/// on (§5) and a test holds it equal to.
const WHOLE_PROC: &str = "X-AtomosWholeProc";

/// Where the units atomos writes for the machine are, and nothing else's.
const WRITTEN: &str = "/etc/systemd/system/";

/// How long one question to systemd, or one unit's probe, may take.
const PATIENCE: Duration = Duration::from_secs(60);

/// The capabilities' names, by number, as `setpriv(1)` takes them
/// (`capabilities(7)`, Linux 6.12: 0 to 40).
const CAPABILITIES: [&str; 41] = [
    "chown",
    "dac_override",
    "dac_read_search",
    "fowner",
    "fsetid",
    "kill",
    "setgid",
    "setuid",
    "setpcap",
    "linux_immutable",
    "net_bind_service",
    "net_broadcast",
    "net_admin",
    "net_raw",
    "ipc_lock",
    "ipc_owner",
    "sys_module",
    "sys_rawio",
    "sys_chroot",
    "sys_ptrace",
    "sys_pacct",
    "sys_admin",
    "sys_boot",
    "sys_nice",
    "sys_resource",
    "sys_time",
    "sys_tty_config",
    "mknod",
    "lease",
    "audit_write",
    "audit_control",
    "setfcap",
    "mac_override",
    "mac_admin",
    "syslog",
    "wake_alarm",
    "block_suspend",
    "audit_read",
    "perfmon",
    "bpf",
    "checkpoint_restore",
];

/// A unit of root's the claim asks, as systemd shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unit {
    /// Its name.
    name: String,
    /// Its main process.
    pid: u32,
    /// Whether its unit file says why it acts on the manager over the bus.
    by_bus: bool,
    /// Whether its unit file says it was written under a grant of
    /// CONTRIBUTING §15 ([`WHOLE_PROC`]).
    granted: bool,
}

/// What the claim asks of the machine, each a way its tests stand in for.
struct Machine {
    /// What a command printed, where it ended well.
    asked: fn(&[&str]) -> Result<String, String>,
    /// A file, read whole.
    read: fn(&str) -> Result<String, String>,
    /// Where PID 1's descriptors are listed.
    held: std::path::PathBuf,
    /// This daemon's own program, which each unit's mount namespace shows
    /// read-only, as it shows all of `/usr`.
    daemon: &'static str,
}

/// The running machine.
fn the_machine() -> Machine {
    Machine {
        asked,
        read,
        held: std::path::PathBuf::from("/proc/1/fd"),
        daemon: DAEMON,
    }
}

/// `manager-out-of-reach`, run: every unit of root's that may open a local
/// socket asked from inside, on standard output; or what reached the
/// manager, or why it could not be asked, on standard error.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn out_of_reach(arguments: &[String]) -> Result<(), String> {
    told(
        arguments,
        &the_machine(),
        std::io::Stdout::lock(&std::io::stdout()),
    )
}

/// [`out_of_reach`], of `machine`, what was found written to `out`.
fn told(
    arguments: &[String],
    machine: &Machine,
    mut out: impl std::io::Write,
) -> Result<(), String> {
    let excepted = excepted(arguments)?;
    let sockets = manager_sockets(
        &held_sockets(&machine.held)?,
        &(machine.read)("/proc/net/unix")?,
        &(machine.asked)(&[
            "systemctl",
            "list-sockets",
            "--all",
            "--no-legend",
            "--plain",
        ])?,
    );
    if !sockets.iter().any(|socket| socket == PRIVATE) {
        return Err(format!(
            "PID 1 holds no socket at {PRIVATE} that this daemon sees (it saw {}): what it \
             would ask of each unit is not what the manager listens on",
            sockets.join(" ")
        ));
    }
    let (passed, units): (Vec<Unit>, Vec<Unit>) = root_units(machine)?
        .into_iter()
        .partition(|unit| unit.granted && excepted.iter().any(|(name, _)| *name == unit.name));

    let mut reached = Vec::new();
    for unit in &units {
        let mut asked = vec![machine.daemon.to_owned(), REACHED.to_owned()];
        asked.extend(sockets.iter().cloned());
        asked.push(BUS.to_owned());
        let found = from_inside(machine, unit.pid, &asked)?;
        reached.extend(judged(unit, &found));
    }
    if !reached.is_empty() {
        return Err(reached.join("; "));
    }
    let not_judged: String = passed
        .iter()
        .filter_map(|unit| {
            let (_, grant) = excepted.iter().find(|(name, _)| *name == unit.name)?;
            Some(format!("; {}: not judged, {grant}", unit.name))
        })
        .collect();
    writeln!(
        out,
        "{} unit(s) of root's that may open a local socket ({}): none reaches the manager's \
         sockets ({}), and the bus only where its unit says why{not_judged}",
        units.len(),
        units
            .iter()
            .map(|unit| unit.name.as_str())
            .collect::<Vec<_>>()
            .join(" "),
        sockets.join(" ")
    )
    .map_err(|error| format!("what was found could not be written: {}", said(&error)))
}

/// The units the claim's `arguments` name as excepted, each `<unit>=<the
/// grant>`, as the configuration says them.
fn excepted(arguments: &[String]) -> Result<Vec<(&str, &str)>, String> {
    arguments
        .iter()
        .map(|argument| {
            argument
                .split_once('=')
                .filter(|(unit, grant)| !unit.is_empty() && !grant.is_empty())
                .ok_or_else(|| format!("{OUT_OF_REACH} takes <unit>=<its grant>, not {argument:?}"))
        })
        .collect()
}

/// What reaching `found` -- the lines [`reached`] printed inside `unit` --
/// says of it: each of the manager's sockets it reached, and the bus where
/// its unit file says nothing of why.
fn judged(unit: &Unit, found: &str) -> Vec<String> {
    found
        .lines()
        .filter_map(|line| line.strip_prefix("reached\t"))
        .filter_map(|line| line.split_once('\t'))
        .filter(|(path, _)| *path != BUS || !unit.by_bus)
        .map(|(path, how)| {
            if path == BUS {
                format!(
                    "{} reaches the system bus as root ({how}) and says nothing of why it acts \
                     on the manager ({MANAGER_BY_BUS}=)",
                    unit.name
                )
            } else {
                format!("{} reaches the manager at {path} ({how})", unit.name)
            }
        })
        .collect()
}

/// The paths of the manager's own sockets: of the local sockets listening
/// in `unix` (`/proc/net/unix`), those whose inode PID 1 holds (`held`),
/// less every one a socket unit listens on for another service (the first
/// word of each line of `listing`, `systemctl list-sockets --plain`) and the
/// notify socket. Sorted, each once.
fn manager_sockets(held: &[u64], unix: &str, listing: &str) -> Vec<String> {
    let listened: Vec<&str> = listing
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let mut sockets: Vec<String> = unix
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let inode = fields.get(6)?.parse::<u64>().ok()?;
            let path = fields.get(7)?;
            (path.starts_with('/') && held.contains(&inode)).then(|| (*path).to_owned())
        })
        .filter(|path| path != NOTIFY && !listened.contains(&path.as_str()))
        .collect();
    sockets.sort();
    sockets.dedup();
    sockets
}

/// The inodes of the sockets a process holds, from its descriptors' links
/// in `descriptors` (`socket:[<inode>]`, `proc_pid_fd(5)`).
fn held_sockets(descriptors: &Path) -> Result<Vec<u64>, String> {
    let entries = std::fs::read_dir(descriptors).map_err(|error| {
        format!(
            "{}'s descriptors could not be listed: {}",
            descriptors.display(),
            said(&error)
        )
    })?;
    let mut held: Vec<u64> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter_map(|link| socket_inode(&link.to_string_lossy()))
        .collect();
    held.sort_unstable();
    Ok(held)
}

/// The inode a descriptor's link names, where it names a socket.
fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The units the claim asks, as systemd shows the running ones.
fn root_units(machine: &Machine) -> Result<Vec<Unit>, String> {
    let running = (machine.asked)(&[
        "systemctl",
        "list-units",
        "--type=service",
        "--state=running",
        "--no-legend",
        "--plain",
    ])?;
    let mut units = Vec::new();
    for name in running
        .lines()
        .filter_map(|line| line.split_whitespace().next())
    {
        let shown = (machine.asked)(&[
            "systemctl",
            "show",
            "--property=FragmentPath,User,DynamicUser,RestrictAddressFamilies,MainPID,Slice",
            name,
        ])?;
        let Some(pid) = asked_of(&shown) else {
            continue;
        };
        let fragment = property(&shown, "FragmentPath").unwrap_or_default();
        let text = (machine.read)(fragment)?;
        units.push(Unit {
            name: name.to_owned(),
            pid,
            by_bus: says_why_it_acts_by_bus(&text),
            granted: says(&text, WHOLE_PROC),
        });
    }
    Ok(units)
}

/// The main process of the unit `shown` (`systemctl show`'s lines), where
/// the claim asks it: a unit atomos wrote for the machine, of root's and no
/// user of the moment, outside the test's own slice, that may open a local
/// socket and runs.
fn asked_of(shown: &str) -> Option<u32> {
    let fragment = property(shown, "FragmentPath")?;
    let root = matches!(property(shown, "User"), None | Some("" | "root" | "0"));
    let dynamic = property(shown, "DynamicUser") == Some("yes");
    let tests = property(shown, "Slice") == Some(atomos_test_world::TEST_SLICE);
    let pid = property(shown, "MainPID")?.parse::<u32>().ok()?;
    (fragment.starts_with(WRITTEN)
        && root
        && !dynamic
        && !tests
        && pid != 0
        && opens_local_sockets(property(shown, "RestrictAddressFamilies").unwrap_or_default()))
    .then_some(pid)
}

/// Whether a unit whose `RestrictAddressFamilies=` systemd shows as
/// `families` may open a local socket. systemd shows the directive as the
/// list it keeps: a deny-list with `~` -- `~` alone where nothing is
/// restricted -- or an allow-list, empty where none is allowed (`none`;
/// measured on 257.13, 2026-12-23: shown empty).
fn opens_local_sockets(families: &str) -> bool {
    let families = families.trim();
    match families.strip_prefix('~') {
        Some(refused) => !refused.split_whitespace().any(|family| family == "AF_UNIX"),
        None => families
            .split_whitespace()
            .any(|family| family == "AF_UNIX"),
    }
}

/// Whether the unit file `text` says why it acts on the manager over the
/// bus ([`MANAGER_BY_BUS`]).
fn says_why_it_acts_by_bus(text: &str) -> bool {
    says(text, MANAGER_BY_BUS)
}

/// Whether the unit file `text` says something of `key`: a line `key=`
/// with more than blanks after it.
fn says(text: &str, key: &str) -> bool {
    text.lines().any(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
            .is_some_and(|why| !why.trim().is_empty())
    })
}

/// The value of `name` among `shown`'s `Name=value` lines.
fn property<'a>(shown: &'a str, name: &str) -> Option<&'a str> {
    shown.lines().find_map(|line| {
        line.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// What `asked` printed, run inside the confinement of the process `pid`:
/// its namespaces entered, its uid and groups taken, its capabilities those
/// of its bounding set, under `no_new_privs`.
fn from_inside(machine: &Machine, pid: u32, asked: &[String]) -> Result<String, String> {
    let status = (machine.read)(&format!("/proc/{pid}/status"))?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
            .ok_or_else(|| format!("process {pid} shows no {name}"))
    };
    // The effective ids, the second of the four: what the kernel hands a
    // peer as its credentials (`SO_PEERCRED`), and systemd judges.
    let effective = |name: &str| {
        field(name)?
            .split_whitespace()
            .nth(1)
            .map(str::to_owned)
            .ok_or_else(|| format!("process {pid} shows no {name}"))
    };
    let uid = effective("Uid:")?;
    let gid = effective("Gid:")?;
    let groups = field("Groups:")?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(",");
    let bounding = u64::from_str_radix(field("CapBnd:")?, 16).map_err(|error| {
        format!(
            "process {pid}'s bounding set is no number: {}",
            said(&error)
        )
    })?;
    let target = pid.to_string();
    let user = format!("--reuid={uid}");
    let group = format!("--regid={gid}");
    let groups = if groups.is_empty() {
        "--clear-groups".to_owned()
    } else {
        format!("--groups={groups}")
    };
    let bounding = format!("--bounding-set={}", capabilities(bounding));
    let mut argv = vec![
        "setpriv",
        &groups,
        "--",
        "nsenter",
        "--target",
        &target,
        "--all",
        "--preserve-credentials",
        "--",
        "setpriv",
        &user,
        &group,
        "--keep-groups",
        &bounding,
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--no-new-privs",
        "--",
    ];
    argv.extend(asked.iter().map(String::as_str));
    (machine.asked)(&argv)
        .map_err(|why| format!("process {pid} could not be asked from inside: {why}"))
}

/// The bounding set `held` as `setpriv(1)` takes it: none, and each one it
/// holds by name.
fn capabilities(held: u64) -> String {
    std::iter::once("-all".to_owned())
        .chain(
            CAPABILITIES
                .iter()
                .enumerate()
                .filter(|(number, _)| held & (1 << number) != 0)
                .map(|(_, name)| format!("+{name}")),
        )
        .collect::<Vec<_>>()
        .join(",")
}

/// What `argv` printed, where it ended well.
fn asked(argv: &[&str]) -> Result<String, String> {
    let ran = answer::output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{} failed: {}", argv.join(" "), ran.said.trim()))
    }
}

/// A file read whole, or why not.
fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("{path} could not be read: {}", said(&error)))
}

/// `manager-reached <path>...`, run inside a unit's confinement: each path
/// it reaches -- by itself, and through each process's root its `/proc`
/// shows -- a line `reached\t<path>\t<how>` on standard output.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn reached(arguments: &[String]) -> Result<(), String> {
    reached_under(
        arguments,
        Path::new("/proc"),
        std::io::Stdout::lock(&std::io::stdout()),
    )
}

/// [`reached`], each process's root found under `proc`, what was found
/// written to `out`.
fn reached_under(
    arguments: &[String],
    proc: &Path,
    mut out: impl std::io::Write,
) -> Result<(), String> {
    if arguments.is_empty() {
        return Err(format!("{REACHED} <path>..."));
    }
    let roots = processes_roots(proc)?;
    for path in arguments {
        for line in reaches(path, &roots, connects) {
            writeln!(out, "{line}").map_err(|error| {
                format!("what was found could not be written: {}", said(&error))
            })?;
        }
    }
    Ok(())
}

/// Each way `path` is reached, by `connect`, as [`reached`] says it: by
/// itself, and under each of `roots`.
fn reaches(path: &str, roots: &[String], connect: impl Fn(&Path) -> bool) -> Vec<String> {
    let mut found = Vec::new();
    if connect(Path::new(path)) {
        found.push(format!("reached\t{path}\tby its path"));
    }
    for root in roots {
        if connect(&Path::new(root).join(path.trim_start_matches('/'))) {
            found.push(format!("reached\t{path}\tthrough {root}"));
        }
    }
    found
}

/// The root of each process `proc` shows: `/proc/<pid>/root`; or why
/// `proc` could not be listed, which leaves every such way unasked.
fn processes_roots(proc: &Path) -> Result<Vec<String>, String> {
    let entries = std::fs::read_dir(proc)
        .map_err(|error| format!("{} could not be listed: {}", proc.display(), said(&error)))?;
    let mut roots: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .map(|entry| entry.path().join("root").display().to_string())
        .collect();
    roots.sort();
    Ok(roots)
}

/// Whether a local socket at `path` takes a connection from this process:
/// a stream socket's, or one of records' or datagrams', which the kernel
/// refuses a stream's connection only once it found the socket and allowed
/// it to this process (`EPROTOTYPE`, `unix(7)`).
fn connects(path: &Path) -> bool {
    match UnixStream::connect(path) {
        Ok(_) => true,
        Err(error) => Errno::from_io_error(&error) == Some(Errno::PROTOTYPE),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixDatagram, UnixListener};
    use std::path::Path;

    use super::{
        BUS, MANAGER_BY_BUS, NOTIFY, Unit, WHOLE_PROC, asked_of, capabilities, connects, judged,
        manager_sockets, opens_local_sockets, processes_roots, reaches, says_why_it_acts_by_bus,
        socket_inode,
    };

    /// `/proc/net/unix` as Linux 6.12 writes it: a header, then a socket a
    /// line, the inode seventh and the path, where it has one, eighth.
    const UNIX: &str = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 101 /run/systemd/private
0000000000000000: 00000002 00000000 00010000 0001 01 102 /run/systemd/io.systemd.ManagedOOM
0000000000000000: 00000002 00000000 00000000 0002 01 103 /run/systemd/notify
0000000000000000: 00000002 00000000 00010000 0001 01 104 /run/dbus/system_bus_socket
0000000000000000: 00000002 00000000 00010000 0001 01 105 /run/systemd/journal/stdout
0000000000000000: 00000003 00000000 00000000 0001 03 106
0000000000000000: 00000002 00000000 00010000 0001 01 107 /run/atomos-keyring/give
0000000000000000: 00000002 00000000 00010000 0001 01 108 @/org/abstract
";

    /// `systemctl list-sockets --all --no-legend --plain`, systemd 257.
    const LISTED: &str = "\
/run/dbus/system_bus_socket dbus.socket dbus.service
/run/systemd/journal/stdout systemd-journald.socket systemd-journald.service
";

    #[test]
    fn the_manager_s_sockets_are_pid_one_s_less_its_socket_units_and_its_notify_socket() {
        // Requirement: decision 0327, the manager's sockets as PID 1 holds
        // them, those a later systemd adds among them. Technique:
        // equivalence partitioning -- held and a socket unit's, held and
        // the notify socket, held and the manager's own, held without a
        // path, held as an abstract name, not held. Oracle: unix(7)'s
        // /proc/net/unix and systemd.socket(5): a socket unit's listening
        // socket is PID 1's to hold for the service it activates.
        let held = [101, 102, 103, 104, 105, 106, 108];
        assert_eq!(
            manager_sockets(&held, UNIX, LISTED),
            ["/run/systemd/io.systemd.ManagedOOM", "/run/systemd/private"]
        );
        // Nothing held is nothing of the manager's; nothing listed by a
        // socket unit leaves the bus the manager's to hold, as it would be.
        assert_eq!(manager_sockets(&[], UNIX, LISTED), Vec::<String>::new());
        assert_eq!(
            manager_sockets(&[104], UNIX, ""),
            ["/run/dbus/system_bus_socket"]
        );
        assert_eq!(
            manager_sockets(&[103], UNIX, ""),
            Vec::<String>::new(),
            "{NOTIFY}"
        );
    }

    #[test]
    fn a_descriptor_s_link_names_a_socket_by_its_inode() {
        // Technique: partition -- a socket, a file, a pipe, malformed.
        // Oracle: proc_pid_fd(5), `socket:[<inode>]`.
        assert_eq!(socket_inode("socket:[4242]"), Some(4242));
        assert_eq!(socket_inode("/dev/null"), None);
        assert_eq!(socket_inode("pipe:[4242]"), None);
        assert_eq!(socket_inode("socket:[42"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
    }

    #[test]
    fn a_unit_may_open_a_local_socket_unless_its_families_leave_it_out() {
        // Technique: partition of how systemd shows the directive. Oracle:
        // systemd.exec(5), RestrictAddressFamilies=: a list allows, `~`
        // refuses; and how systemctl show said each on 257.13 (measured,
        // 2026-12-23): `~` alone for a unit that restricts nothing, empty
        // for `none`.
        assert!(opens_local_sockets("~"));
        assert!(!opens_local_sockets(""));
        assert!(opens_local_sockets("AF_UNIX"));
        assert!(opens_local_sockets("AF_INET AF_UNIX"));
        assert!(opens_local_sockets("~AF_INET AF_INET6"));
        assert!(!opens_local_sockets("~AF_UNIX AF_INET"));
        assert!(!opens_local_sockets("none"));
        assert!(!opens_local_sockets("AF_NETLINK"));
    }

    /// `systemctl show` of a unit the claim asks, with `changed` said in
    /// place of its line.
    fn show_answer(changed: &[(&str, &str)]) -> String {
        [
            ("FragmentPath", "/etc/systemd/system/atomos-keyring.service"),
            ("User", "root"),
            ("DynamicUser", "no"),
            ("RestrictAddressFamilies", "AF_UNIX"),
            ("MainPID", "312"),
            ("Slice", "system.slice"),
        ]
        .iter()
        .map(|(name, value)| {
            let value = changed
                .iter()
                .find(|(changed, _)| changed == name)
                .map_or(*value, |(_, value)| *value);
            format!("{name}={value}\n")
        })
        .collect::<Vec<_>>()
        .concat()
    }

    #[test]
    fn the_claim_asks_each_running_unit_of_root_s_written_for_the_machine_that_may_open_a_local_socket()
     {
        // Requirement: decision 0327, the units the claim holds. Technique:
        // equivalence partitioning, one property changed at a time.
        // Oracle: systemd.exec(5) -- no User= is root -- and §12b: the
        // units atomos writes are under /etc/systemd/system alone.
        assert_eq!(asked_of(&show_answer(&[])), Some(312));
        assert_eq!(asked_of(&show_answer(&[("User", "")])), Some(312));
        assert_eq!(asked_of(&show_answer(&[("User", "0")])), Some(312));
        assert_eq!(
            asked_of(&show_answer(&[("RestrictAddressFamilies", "~")])),
            Some(312)
        );
        for changed in [
            (
                "FragmentPath",
                "/usr/lib/systemd/system/atomos-keyring.service",
            ),
            ("FragmentPath", ""),
            ("User", "atomos-receive"),
            ("DynamicUser", "yes"),
            ("RestrictAddressFamilies", ""),
            ("MainPID", "0"),
            ("MainPID", "x"),
            ("Slice", atomos_test_world::TEST_SLICE),
        ] {
            assert_eq!(asked_of(&show_answer(&[changed])), None, "{changed:?}");
        }
    }

    #[test]
    fn a_unit_says_why_it_acts_on_the_manager_by_the_bus_with_a_reason_or_not_at_all() {
        // Technique: partition -- said with a reason, said empty, a longer
        // key, absent. Oracle: systemd.unit(5), an `X-` key read as written.
        assert!(says_why_it_acts_by_bus(&format!(
            "[Service]\n{MANAGER_BY_BUS}=it restarts a unit\n"
        )));
        assert!(!says_why_it_acts_by_bus(&format!(
            "[Service]\n{MANAGER_BY_BUS}=\n"
        )));
        assert!(!says_why_it_acts_by_bus(&format!(
            "[Service]\n{MANAGER_BY_BUS}Not=it\n"
        )));
        assert!(!says_why_it_acts_by_bus("[Service]\nUser=root\n"));
        assert_eq!(MANAGER_BY_BUS, atomos_config::accounts::MANAGER_BY_BUS);
        assert_eq!(WHOLE_PROC, atomos_config::accounts::WHOLE_PROC);
        // And this daemon's program where the claims run it.
        assert_eq!(super::DAEMON, atomos_config::expectations::reading::TESTD);
    }

    #[test]
    fn what_a_unit_reached_of_the_manager_fails_it_and_the_bus_only_unsaid() {
        // Requirement: decision 0327's table, the bus judged beside the
        // private socket. Technique: decision table -- the manager's socket
        // reached, the bus reached with and without a reason. Oracle: the
        // decision's rows.
        let unit = |by_bus| Unit {
            name: "atomos-keyring.service".to_owned(),
            pid: 312,
            by_bus,
            granted: false,
        };
        let found = format!(
            "reached\t/run/systemd/private\tthrough /proc/1/root\nreached\t{BUS}\tby its path\n"
        );
        assert_eq!(
            judged(&unit(true), &found),
            [
                "atomos-keyring.service reaches the manager at /run/systemd/private (through \
              /proc/1/root)"
            ]
        );
        let unsaid = judged(&unit(false), &found);
        assert_eq!(unsaid.len(), 2, "{unsaid:?}");
        assert!(
            unsaid[1].contains("reaches the system bus as root (by its path)"),
            "{unsaid:?}"
        );
        assert_eq!(judged(&unit(false), ""), Vec::<String>::new());
    }

    #[test]
    fn a_bounding_set_is_said_by_the_names_setpriv_takes() {
        // Technique: boundary values -- none, the first, the last Linux 6.12
        // knows, two. Oracle: capabilities(7)'s numbers.
        assert_eq!(capabilities(0), "-all");
        assert_eq!(capabilities(1), "-all,+chown");
        assert_eq!(capabilities(1 << 40), "-all,+checkpoint_restore");
        assert_eq!(
            capabilities((1 << 12) | (1 << 21)),
            "-all,+net_admin,+sys_admin"
        );
    }

    #[test]
    fn a_path_is_reached_by_itself_and_under_each_process_s_root() {
        // Technique: partition by the way it connects. Oracle: proc(5),
        // /proc/<pid>/root names the process's root directory.
        let roots = vec!["/proc/1/root".to_owned(), "/proc/7/root".to_owned()];
        let only = |reached: &'static str| move |path: &Path| path == Path::new(reached);
        assert_eq!(
            reaches("/run/systemd/private", &roots, only("/run/systemd/private")),
            ["reached\t/run/systemd/private\tby its path"]
        );
        assert_eq!(
            reaches(
                "/run/systemd/private",
                &roots,
                only("/proc/7/root/run/systemd/private")
            ),
            ["reached\t/run/systemd/private\tthrough /proc/7/root"]
        );
        assert_eq!(
            reaches("/run/systemd/private", &roots, |_: &Path| false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_process_s_root_is_found_by_its_number() {
        // Oracle: proc(5), a process a directory named by its number.
        let proc = tempfile::tempdir().expect("a directory");
        for entry in ["1", "42", "self", "net"] {
            std::fs::create_dir(proc.path().join(entry)).expect("an entry");
        }
        let at = proc.path().display().to_string();
        assert_eq!(
            processes_roots(proc.path()),
            Ok(vec![format!("{at}/1/root"), format!("{at}/42/root")])
        );
        // A /proc not listed leaves every way through it unasked: no answer.
        let why = processes_roots(&proc.path().join("absent")).expect_err("not listed");
        assert!(
            why.starts_with(&format!("{at}/absent could not be listed: ")),
            "{why}"
        );
    }

    #[test]
    fn a_socket_is_reached_whatever_its_type_and_nothing_else_is() {
        // Technique: partition -- a stream socket, a datagram socket, a
        // file, nothing. Oracle: unix(7): a connection to a socket of
        // another type is refused with EPROTOTYPE once it was found.
        let at = atomos_testkit::shallow::directory("manager-sockets").expect("a directory");
        let stream = at.path().join("stream");
        let _listening = UnixListener::bind(&stream).expect("a stream socket");
        let datagrams = at.path().join("datagrams");
        let _bound = UnixDatagram::bind(&datagrams).expect("a datagram socket");
        let file = at.path().join("file");
        std::fs::write(&file, "").expect("a file");
        assert!(connects(&stream));
        assert!(connects(&datagrams));
        assert!(!connects(&file));
        assert!(!connects(&at.path().join("absent")));
    }

    #[test]
    fn each_command_says_how_it_is_called() {
        // Technique: the one wrong call of each. Oracle: docs/boot/testd.md.
        assert_eq!(
            super::out_of_reach(&["x".to_owned()]),
            Err("manager-out-of-reach takes <unit>=<its grant>, not \"x\"".to_owned())
        );
        assert_eq!(
            super::reached(&[]),
            Err("manager-reached <path>...".to_owned())
        );
    }

    /// The daemon's program, as the stand-in machines say it.
    const DAEMON: &str = super::DAEMON;

    /// `/proc/<pid>/status` of the keyring's process: root's, in no group
    /// beside its own, holding no capability.
    const STATUS: &str = "Name:\tatomos-keyring\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n\
                          Groups:\t\nCapBnd:\t0000000000000000\n";

    /// What the claim runs inside the keyring's process 312.
    const INSIDE: &[&str] = &[
        "setpriv",
        "--clear-groups",
        "--",
        "nsenter",
        "--target",
        "312",
        "--all",
        "--preserve-credentials",
        "--",
        "setpriv",
        "--reuid=0",
        "--regid=0",
        "--keep-groups",
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--no-new-privs",
        "--",
        DAEMON,
        "manager-reached",
        "/run/systemd/io.systemd.ManagedOOM",
        "/run/systemd/private",
        BUS,
    ];

    /// systemd and the machine's files as a stand-in machine of two running
    /// services says them: the keyring, root's, written for the machine,
    /// saying why it acts on the manager over the bus; and a user's.
    fn systemd(argv: &[&str]) -> Result<String, String> {
        match argv {
            [
                "systemctl",
                "list-sockets",
                "--all",
                "--no-legend",
                "--plain",
            ] => Ok(LISTED.to_owned()),
            [
                "systemctl",
                "list-units",
                "--type=service",
                "--state=running",
                "--no-legend",
                "--plain",
            ] => Ok("atomos-keyring.service loaded active running K\n\
                    web.service loaded active running W\n"
                .to_owned()),
            ["systemctl", "show", _, "atomos-keyring.service"] => Ok(show_answer(&[])),
            ["systemctl", "show", _, "web.service"] => Ok(show_answer(&[("User", "www")])),
            _ => Err(format!("unasked: {argv:?}")),
        }
    }

    /// The files of the stand-in machine.
    fn files(path: &str) -> Result<String, String> {
        match path {
            "/proc/net/unix" => Ok(UNIX.to_owned()),
            "/etc/systemd/system/atomos-keyring.service" => {
                Ok(format!("[Service]\n{MANAGER_BY_BUS}=it restarts a unit\n"))
            }
            "/proc/312/status" => Ok(STATUS.to_owned()),
            _ => Err(format!("{path} could not be read")),
        }
    }

    /// The stand-in machine, PID 1 holding the private socket, the
    /// out-of-memory daemon's and the notify socket, its commands `asked`.
    fn machine(at: &Path, asked: fn(&[&str]) -> Result<String, String>) -> super::Machine {
        let held = at.join("fd");
        std::fs::create_dir_all(&held).expect("a directory of descriptors");
        for (fd, link) in [
            ("0", "socket:[101]"),
            ("1", "socket:[102]"),
            ("2", "socket:[103]"),
        ] {
            let _ = std::os::unix::fs::symlink(link, held.join(fd));
        }
        super::Machine {
            asked,
            read: files,
            held,
            daemon: DAEMON,
        }
    }

    /// The stand-in machine's commands, its keyring reaching nothing but
    /// the bus, which its unit says why it reaches.
    fn kept_out(argv: &[&str]) -> Result<String, String> {
        if argv == INSIDE {
            return Ok(format!("reached\t{BUS}\tby its path\n"));
        }
        systemd(argv)
    }

    /// The same, its keyring reaching the private socket through another
    /// process's root.
    fn reaching(argv: &[&str]) -> Result<String, String> {
        if argv == INSIDE {
            return Ok(format!(
                "reached\t{BUS}\tby its path\nreached\t/run/systemd/private\tthrough /proc/9/root\n"
            ));
        }
        systemd(argv)
    }

    #[test]
    fn the_claim_asks_each_unit_from_inside_and_holds_where_none_reaches_the_manager() {
        // Requirement: decision 0327, point 5. Technique: scenario on a
        // stand-in machine -- the keyring, root's with a local socket,
        // asked; a user's service passed over -- held, then broken by a
        // keyring that reaches the private socket. Oracle: the decision's
        // table: the bus said why, the private socket nobody's.
        let at = tempfile::tempdir().expect("a directory");
        let mut out = Vec::new();
        super::told(&[], &machine(at.path(), kept_out), &mut out).expect("held");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "1 unit(s) of root's that may open a local socket (atomos-keyring.service): none \
             reaches the manager's sockets (/run/systemd/io.systemd.ManagedOOM \
             /run/systemd/private), and the bus only where its unit says why\n"
        );
        assert_eq!(
            super::told(&[], &machine(at.path(), reaching), Vec::new()),
            Err(
                "atomos-keyring.service reaches the manager at /run/systemd/private (through \
                 /proc/9/root)"
                    .to_owned()
            )
        );
    }

    /// The stand-in machine's files, its keyring's unit written under a
    /// grant of CONTRIBUTING §15 ([`WHOLE_PROC`]).
    fn granted_files(path: &str) -> Result<String, String> {
        match path {
            "/etc/systemd/system/atomos-keyring.service" => Ok(format!(
                "[Service]\n{WHOLE_PROC}=a granted exception of CONTRIBUTING §15\n"
            )),
            _ => files(path),
        }
    }

    #[test]
    fn only_the_unit_its_grant_names_and_its_file_says_is_not_judged() {
        // Requirement: decision 0327's table, the container host's line
        // (CONTRIBUTING §15.17, Q-550). Technique: partition -- the unit
        // named with its grant in its file; named without it; another unit
        // named while this one, granted, reaches; an argument without its
        // grant. Oracle: the decision -- the unit a grant lifts whole is said
        // not judged, and no other unit gets out by it.
        const GRANT: &str = "the container host's exception";
        let at = tempfile::tempdir().expect("a directory");
        let granted = super::Machine {
            read: granted_files,
            ..machine(at.path(), reaching)
        };
        let named = [format!("atomos-keyring.service={GRANT}")];
        let mut out = Vec::new();
        super::told(&named, &granted, &mut out).expect("passed over");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "0 unit(s) of root's that may open a local socket (): none reaches the manager's \
             sockets (/run/systemd/io.systemd.ManagedOOM /run/systemd/private), and the bus \
             only where its unit says why; atomos-keyring.service: not judged, the container \
             host's exception\n"
        );
        // Named, its file saying no grant: judged, and it reaches.
        let unsaid = super::told(&named, &machine(at.path(), reaching), Vec::new());
        assert!(
            unsaid
                .as_ref()
                .is_err_and(|why| why.contains("atomos-keyring.service reaches")),
            "{unsaid:?}"
        );
        // Granted in its file, another unit named: judged, and it reaches.
        let other = [format!("k3s.service={GRANT}")];
        let second = super::told(&other, &granted, Vec::new());
        assert!(
            second
                .as_ref()
                .is_err_and(|why| why.contains("atomos-keyring.service reaches")),
            "{second:?}"
        );
        for malformed in ["k3s.service", "=a grant", "k3s.service="] {
            let refused = super::told(&[malformed.to_owned()], &granted, Vec::new());
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|why| why.contains("takes <unit>=<its grant>")),
                "{malformed}: {refused:?}"
            );
        }
    }

    #[test]
    fn what_the_machine_does_not_answer_fails_the_claim_saying_so() {
        // Technique: error guessing, each question the claim asks left
        // unanswered. Oracle: the claim fails where it could not ask --
        // what could not be asked was not seen to be out of reach.
        let at = tempfile::tempdir().expect("a directory");
        let silent = super::Machine {
            held: at.path().join("absent"),
            ..machine(at.path(), kept_out)
        };
        let why = super::told(&[], &silent, Vec::new()).expect_err("unanswered");
        assert!(why.contains("descriptors could not be listed"), "{why}");
        // PID 1's sockets seen without its private one: none seen at all.
        let unseen = super::Machine {
            read: |path| match path {
                "/proc/net/unix" => Ok(UNIX.replace(" 101 /run/systemd/private", " 109 /x")),
                _ => files(path),
            },
            ..machine(at.path(), kept_out)
        };
        assert_eq!(
            super::told(&[], &unseen, Vec::new()),
            Err(
                "PID 1 holds no socket at /run/systemd/private that this daemon sees (it saw \
                 /run/systemd/io.systemd.ManagedOOM): what it would ask of each unit is not \
                 what the manager listens on"
                    .to_owned()
            )
        );
        let unread = super::Machine {
            read: |path| Err(format!("{path} could not be read")),
            ..machine(at.path(), kept_out)
        };
        assert_eq!(
            super::told(&[], &unread, Vec::new()),
            Err("/proc/net/unix could not be read".to_owned())
        );
        let unlisted = machine(at.path(), |argv| Err(format!("{argv:?}")));
        assert!(super::told(&[], &unlisted, Vec::new()).is_err());
        let unasked = machine(at.path(), systemd);
        let why = super::told(&[], &unasked, Vec::new()).expect_err("unasked inside");
        assert!(
            why.starts_with("process 312 could not be asked from inside: unasked: "),
            "{why}"
        );
        // Nothing left to write it to.
        assert_eq!(
            super::told(&[], &machine(at.path(), kept_out), Unwritable),
            Err("what was found could not be written: refused".to_owned())
        );
    }

    /// A writer that refuses every write.
    struct Unwritable;

    impl std::io::Write for Unwritable {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("refused"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_process_is_asked_with_its_own_uid_groups_and_bounding_set() {
        // Technique: partition of a process's status -- groups or none,
        // capabilities or none, a real uid apart from its effective one, a
        // field missing, a bounding set that is no number. Oracle:
        // proc_pid_status(5), unix(7)'s SO_PEERCRED and setpriv(1).
        let at = tempfile::tempdir().expect("a directory");
        let echoed = super::Machine {
            asked: |argv| Ok(argv.join(" ")),
            read: |path| match path {
                "/proc/7/status" => Ok("Uid:\t1000\t107\t107\t107\nGid:\t1000\t110\t110\t110\n\
                                        Groups:\t5 20 \nCapBnd:\t0000000000001000\n"
                    .to_owned()),
                "/proc/8/status" => {
                    Ok("Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n".to_owned())
                }
                "/proc/10/status" => Ok("Uid:\t0\nGid:\t0\t0\t0\t0\n".to_owned()),
                _ => Ok("Uid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\nCapBnd:\tzz\n".to_owned()),
            },
            ..machine(at.path(), kept_out)
        };
        assert_eq!(
            super::from_inside(&echoed, 7, &["x".to_owned()]),
            Ok(
                "setpriv --groups=5,20 -- nsenter --target 7 --all --preserve-credentials -- \
                 setpriv --reuid=107 --regid=110 --keep-groups --bounding-set=-all,+net_admin \
                 --inh-caps=-all --ambient-caps=-all --no-new-privs -- x"
                    .to_owned()
            )
        );
        assert_eq!(
            super::from_inside(&echoed, 8, &[]),
            Err("process 8 shows no CapBnd:".to_owned())
        );
        let why = super::from_inside(&echoed, 9, &[]).expect_err("no number");
        assert!(
            why.starts_with("process 9's bounding set is no number"),
            "{why}"
        );
        // A uid line without its effective uid is no uid: never taken for
        // root's.
        assert_eq!(
            super::from_inside(&echoed, 10, &[]),
            Err("process 10 shows no Uid:".to_owned())
        );
    }

    #[test]
    fn the_running_machine_is_asked_through_its_own_programs_and_files() {
        // Technique: each of the running machine's ways, once each way it
        // ends. Oracle: what the commands and files are.
        let machine = super::the_machine();
        assert_eq!(machine.held, Path::new("/proc/1/fd"));
        assert_eq!((machine.asked)(&["true"]), Ok(String::new()));
        assert_eq!(
            (machine.asked)(&["false"]),
            Err("false failed: ".to_owned())
        );
        let at = tempfile::tempdir().expect("a directory");
        let file = at.path().join("file");
        std::fs::write(&file, "text").expect("written");
        assert_eq!(
            (machine.read)(&file.display().to_string()),
            Ok("text".to_owned())
        );
        assert!((machine.read)(&at.path().join("absent").display().to_string()).is_err());
        assert_eq!(machine.daemon, "/usr/lib/atomos/atomos-testd");
    }

    #[test]
    fn a_process_holds_the_sockets_its_descriptors_link_to() {
        // Oracle: proc_pid_fd(5), a socket's link `socket:[<inode>]`.
        let at = tempfile::tempdir().expect("a directory");
        for (fd, link) in [
            ("0", "/dev/null"),
            ("3", "socket:[42]"),
            ("4", "socket:[7]"),
        ] {
            std::os::unix::fs::symlink(link, at.path().join(fd)).expect("linked");
        }
        assert_eq!(super::held_sockets(at.path()), Ok(vec![7, 42]));
    }

    #[test]
    fn what_is_reached_inside_is_said_a_line_each() {
        // Requirement: decision 0327 -- a socket under another process's
        // root counts as reached. Technique: scenario -- a stand-in /proc
        // of one process whose root holds a socket. Oracle: proc(5) and
        // unix(7).
        let at = atomos_testkit::shallow::directory("manager-reached").expect("a directory");
        let world = at.path().join("world");
        std::fs::create_dir_all(world.join("run")).expect("a run directory");
        let _listening =
            UnixListener::bind(world.join("run/atomos-managersocket-test")).expect("a socket");
        let proc = at.path().join("proc");
        std::fs::create_dir_all(proc.join("7")).expect("a process");
        std::os::unix::fs::symlink(&world, proc.join("7/root")).expect("its root");
        let mut out = Vec::new();
        super::reached_under(
            &["/run/atomos-managersocket-test".to_owned()],
            &proc,
            &mut out,
        )
        .expect("asked");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            format!(
                "reached\t/run/atomos-managersocket-test\tthrough {}/7/root\n",
                proc.display()
            )
        );
        assert_eq!(
            super::reached_under(
                &["/run/atomos-managersocket-test".to_owned()],
                &proc,
                Unwritable
            ),
            Err("what was found could not be written: refused".to_owned())
        );
        // A /proc it cannot list: nothing said, and why.
        let why = super::reached_under(
            &["/run/atomos-managersocket-test".to_owned()],
            &at.path().join("absent"),
            Vec::new(),
        )
        .expect_err("not listed");
        assert!(why.contains("absent could not be listed: "), "{why}");
    }
}

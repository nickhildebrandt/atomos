// SPDX-License-Identifier: Apache-2.0

//! What makes a program the sandbox runs a program action (roadmap M15.93,
//! the study `foreignsoftware`'s S-1, S-16, D-17 and D-22): the loopback of
//! its network up, the confinement `atomos_confinement::program` lays --
//! limits, a Landlock domain over the tree and the deny filter -- its fixed
//! environment, and what it leaves running ended with it and written down.
//!
//! The runner, the programs' first process, does each: the loopback while
//! it may still change its network, the confinement last of the layers, on
//! itself, so that every program it starts inherits it.

use std::io::Write as _;
use std::path::Path;

use atomos_netlink::Heard;
use atomos_syscall_process::process::{WaitId, WaitIdOptions};
use atomos_terminal_text::Foreign;

use super::{Error, OrUnavailable as _};

/// The confinement of a program action laid on this process (roadmap
/// M15.93), every program it starts after inheriting it: the limits of
/// [`PROGRAM_ACTION`], a Landlock domain in which it may write the whole
/// tree -- the root, after the pivot -- and the deny filter, which hands
/// `answered` to the listener it answers with: the calls the sandbox
/// answers for the machine a recipe's build sees (roadmap M24.72), none for
/// the package path's.
pub(super) fn confine(
    answered: &[atomos_syscall::seccomp::SystemCall],
) -> Result<Option<std::os::fd::OwnedFd>, Error> {
    atomos_confinement::program::confine(&atomos_confinement::program::Profile {
        limits: PROGRAM_ACTION,
        writable: &[Path::new("/")],
        answered,
    })
    .or_unavailable("the programs could not be confined")
}

/// The limits of every program action of the sandbox (roadmap M15.93),
/// which may write the whole tree -- dpkg's scripts, a recipe's tools and
/// the cache builders write where their packages and programs say: each
/// of its processes may hold at most 16 GiB of data, make a file
/// of at most 16 GiB and be one of at most 8192 processes and threads of
/// its user. Bounds, not budgets: far above what any program action of a
/// build needs -- the largest file of an image is its kernel's firmware or
/// a locale's archive, a compiler's process holds a few gibibytes -- and
/// far below what would take a build machine down. A project's command
/// (roadmap M3.147) writes beneath what it claims, and its grants raise
/// time and memory.
const PROGRAM_ACTION: atomos_confinement::program::Limits = atomos_confinement::program::Limits {
    data: 16 << 30,
    file_size: 16 << 30,
    processes: 8192,
    // The pair systemd gives every service and session since v240
    // (`DefaultLimitNOFILE=1024:524288`): select(2)'s `FD_SETSIZE` as the
    // soft limit, which a program that needs more raises to the hard one,
    // the same everywhere. A build sees it whatever the soft limit it was
    // started with -- 1024 on a build VM, 524288 on a workstation -- and a
    // machine whose hard limit is lower refuses the build by name (roadmap
    // M24.72).
    descriptors: atomos_syscall::process::Rlimit {
        current: Some(1024),
        maximum: Some(1 << 19),
    },
    // The kernel's pair for every process, which systemd leaves as it is:
    // 8 MiB, Linux's and the C library's default for a main thread, raised
    // by a test suite's `ulimit -s` as far as it likes.
    stack: atomos_syscall::process::Rlimit {
        current: Some(8 << 20),
        maximum: None,
    },
};

/// The loopback of the programs' network up, through route netlink: the
/// one card a new network namespace has, down until it is brought up,
/// and with it the addresses of this machine alone, `127.0.0.1` and
/// `::1`, which the kernel gives it as it comes up.
pub(super) fn loopback_up() -> Result<(), Error> {
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::ROUTE,
        atomos_syscall::net::Waiting::Blocks,
    )
    .or_unavailable("the programs' network could not be spoken to")?;
    let index = atomos_syscall::net::netdevice::name_to_index(&socket, "lo")
        .or_unavailable("the programs' network has no loopback")?;
    let request = atomos_netlink::Requests::default().framed(
        atomos_netlink::route::brought_up(index),
        atomos_netlink::ACKNOWLEDGED,
    );
    atomos_syscall::net::send(&socket, request.bytes())
        .or_unavailable("the loopback could not be asked up")?;
    let mut answer = request.answer();
    let mut datagram = vec![0; 1 << 16];
    while heard(&socket, &mut answer, &mut datagram)? != Heard::Acknowledged {}
    Ok(())
}

/// What the kernel's next datagram on `socket` says to `answer`.
fn heard(
    socket: &std::os::fd::OwnedFd,
    answer: &mut atomos_netlink::Answer,
    datagram: &mut [u8],
) -> Result<Heard, Error> {
    let (received, _) =
        atomos_syscall::net::recv(socket, datagram, atomos_syscall::net::RecvFlags::empty())
            .or_unavailable("the kernel's answer to the loopback could not be read")?;
    answer
        .read::<atomos_netlink::RouteNetlinkMessage>(&datagram[..received], drop)
        .or_unavailable("the loopback could not be brought up")
}

/// The environment every program action has, over whatever its grant says
/// (roadmap M15.93, the study's D-22): the time in UTC and one
/// locale, so that nothing a program writes or sorts depends on the build
/// machine's. `SOURCE_DATE_EPOCH` is the build's moment, which the grant
/// carries where the build has one (`Grant::dated`, Q-277), and the umask
/// Debian's, which the first process sets ([`super::first_process`]).
const FIXED: [(&str, &str); 3] = [("TZ", "UTC"), ("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8")];

/// What `program` left running in the programs' PID namespace as it
/// ended, written down in `left` and ended with it (roadmap M15.93, the
/// study's D-17): `SIGKILL` to every process of the namespace but this one, which
/// the kernel sends to all of them at once -- none a signalled one was
/// starting escapes it -- and each reaped, as this process, the
/// namespace's first, is the parent every orphan is given. So no process a
/// program started outlives it into the next program, or into the tree
/// read back.
pub(super) fn ended_with_it(program: &str, left: &mut std::fs::File) {
    for process in running_besides_this() {
        // Each quoted, so that no tab or line feed of a command line ends
        // its field or its line, and read back as it was ([`said_left`]).
        let _ = writeln!(
            left,
            "{}\t{}",
            Foreign::from(program).quoted(),
            Foreign::from(process.as_str()).quoted()
        );
    }
    // Whatever the listing saw: an ended process waiting to be reaped is
    // reaped below, and the signal finds what the listing could not.
    let _ = atomos_syscall_process::process::kill_every_process(
        atomos_syscall_process::process::Signal::KILL,
    );
    // Until no child is left: each ended one reaped, and one that ends
    // later -- given to this process as its parent ended -- waited for.
    while !matches!(
        atomos_syscall_process::process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Err(error) if error != atomos_syscall_process::Errno::INTR
    ) {}
}

/// The processes of this process's PID namespace that run besides it, each
/// said by its command line, in the order of their IDs. One that has ended
/// and waits to be reaped runs no more, but for a process whose first
/// thread has ended while others of it run on: proc(5) shows it as ended,
/// and its other threads under its `task`. Nor does one that is ending: it
/// has given its memory back, and its command line with it, before proc(5)
/// shows it ended -- a process without a command line is otherwise a
/// kernel's thread, and none is in the namespace. Whether a process that
/// was ending is still seen is chance, so it is never a finding.
fn running_besides_this() -> Vec<String> {
    let own = std::process::id();
    let mut running: Vec<(u32, String)> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            let (_, rest) = stat.split_once(" (")?.1.rsplit_once(") ")?;
            let ended = matches!(rest.chars().next(), Some('Z' | 'X'))
                && !threads_besides_the_first(&entry.path(), pid);
            if pid == own || ended {
                return None;
            }
            let line = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
            Some((pid, said_by(&line)?))
        })
        .collect();
    running.sort();
    running.into_iter().map(|(_, said)| said).collect()
}

/// A process said by its command line -- proc(5)'s `cmdline`, each word
/// ended by a nought -- its words joined by spaces; none where it has no
/// word, as a process that is ending has none
/// ([`running_besides_this`]).
fn said_by(line: &[u8]) -> Option<String> {
    let words: Vec<String> = line
        .split(|&byte| byte == 0)
        .filter(|word| !word.is_empty())
        .map(|word| String::from_utf8_lossy(word).into_owned())
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// Whether the process at `place` in /proc has a thread running but its
/// first, whose ID is the process's.
fn threads_besides_the_first(place: &Path, pid: u32) -> bool {
    std::fs::read_dir(place.join("task")).is_ok_and(|tasks| {
        tasks.flatten().any(|task| {
            task.file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
                .is_some_and(|tid| tid != pid)
        })
    })
}

/// The environment [`FIXED`] gives every program, as the runner's start
/// takes it.
pub(super) fn fixed() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    FIXED
        .iter()
        .map(|&(name, value)| (name.into(), value.into()))
        .collect()
}

/// What the runner wrote down of the processes the programs left running
/// ([`ended_with_it`]), each said in a sentence and as a notice: the
/// program, and the process. A line it did not write is passed over.
pub(super) fn said_left(written: &str) -> Vec<String> {
    written
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter_map(|(program, process)| {
            Some((
                atomos_terminal_text::unquoted(program)?,
                atomos_terminal_text::unquoted(process)?,
            ))
        })
        .map(|(program, process)| {
            let said = format!(
                "{} left {} running, which ended with it",
                Foreign::from(program.as_slice()).escaped(),
                Foreign::from(process.as_slice()).quoted()
            );
            tracing::debug!("{said}");
            said
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{said_by, said_left};

    /// Verifies: REQ-PERM-192. Technique: partition -- a command line of
    /// words, an empty one, and one of noughts alone. Oracle: proc(5)'s
    /// `cmdline`, each word ended by a nought, and empty once the process
    /// has given its memory back as it ends.
    #[test]
    fn a_process_is_said_by_its_command_line_and_one_ending_not_at_all() {
        assert_eq!(
            said_by(b"busybox\x00sleep\x001000\x00").as_deref(),
            Some("busybox sleep 1000")
        );
        assert_eq!(said_by(b""), None);
        assert_eq!(said_by(b"\x00\x00"), None);
    }

    /// Verifies: REQ-PERM-192. Technique: round trip -- a program and a
    /// command line with a tab and a line feed in it, as the runner writes
    /// them down, and a line it did not write. Oracle: one sentence for
    /// each line written, the command line in it as it was, on one line.
    #[test]
    fn what_was_left_is_read_back_one_sentence_a_process_whatever_it_holds() {
        use atomos_terminal_text::Foreign;

        let written = format!(
            "{}\t{}\nnot written by the runner\n",
            Foreign::from("/usr/bin/busybox").quoted(),
            Foreign::from("sh -c a\tb\nc").quoted()
        );
        let said = said_left(&written);
        assert_eq!(
            said,
            [r#"/usr/bin/busybox left "sh -c a\tb\nc" running, which ended with it"#]
        );
    }
}

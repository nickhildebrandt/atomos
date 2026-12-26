// SPDX-License-Identifier: Apache-2.0

//! The calls whose effect is the whole process's, each held in a process of
//! its own (§5d rule 36): its signals' handlers, its mask of permissions,
//! the orphans it takes in, the end of its parent it hears, the user and
//! network namespaces it enters, whose loopback it brings up, and the
//! descriptors a program it becomes inherits. A test of
//! a harness runs beside others on threads of one process; this is a
//! program of its own, run once, that panics on the first claim that fails.

use std::io::{BufRead as _, BufReader, Read as _};
use std::net::UdpSocket;
use std::os::unix::fs::MetadataExt as _;
use std::process::Stdio;
use std::time::Duration;

use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::{self, InterfaceFlags};
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, note_signals, noted_signal,
};
use atomos_syscall_process::thread::{self, UnshareFlags};

/// What a child of this program is to be: the role it is started in.
const ROLE: &str = "ATOMOS_SYSCALL_PROCESS_ROLE";

/// How long a process a claim waits for may take: far beyond what it
/// takes, short beside a run's deadline.
const WITHIN: Duration = Duration::from_secs(30);

fn main() {
    if std::env::var_os(ROLE).is_some_and(|role| role == "heir") {
        heir();
        return;
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "namespaced") {
        namespaced();
        return;
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "inheritor") {
        inheritor();
        return;
    }
    a_noted_signal_is_kept_rather_than_ending_the_process();
    the_mask_is_set_and_the_one_before_handed_back();
    the_signal_a_parent_s_end_sends_is_set_and_taken_away();
    a_network_of_its_own_has_its_loopback_brought_up_by_its_flags();
    a_program_it_becomes_inherits_the_standard_streams_alone();
    an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end();
}

/// The role of a child that enters a user and a network namespace of its
/// own, as the CI's driver starts a test program (decision 0200): one
/// thread, as a program is at its start, the one a user namespace is
/// granted to. Its user and group mapped to themselves, it holds
/// `CAP_NET_ADMIN` in the network it made, whose loopback is down -- the
/// network has no route, so nothing reaches the loopback's address --
/// until its flags are set with `UP`; then a datagram sent to that address
/// arrives. It panics on the first claim that fails, and its status says
/// so.
fn namespaced() {
    // Read before the user namespace is entered, where they are unmapped.
    let ours = std::fs::metadata("/proc/self").expect("this process");
    let (user, group) = (ours.uid(), ours.gid());
    thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET).expect("unshared");
    std::fs::write("/proc/self/setgroups", "deny").expect("setgroups denied");
    std::fs::write("/proc/self/uid_map", format!("{user} {user} 1")).expect("user mapped");
    std::fs::write("/proc/self/gid_map", format!("{group} {group} 1")).expect("group mapped");
    let ours = std::fs::metadata("/proc/self").expect("this process");
    assert_eq!(
        (ours.uid(), ours.gid()),
        (user, group),
        "mapped to themselves"
    );

    let socket = UdpSocket::bind("0.0.0.0:0").expect("a socket");
    let down = netdevice::interface_flags(&socket, "lo").expect("its flags");
    assert_eq!(down, InterfaceFlags::LOOPBACK, "made down");
    let unreached = socket
        .send_to(b"atomos", "127.0.0.1:9")
        .expect_err("no route while it is down");
    assert_eq!(
        Errno::from_io_error(&unreached),
        Some(Errno::from_raw_os_error(libc::ENETUNREACH))
    );
    assert_eq!(
        netdevice::set_interface_flags(&socket, "atomos-none", down | InterfaceFlags::UP),
        Err(Errno::NODEV)
    );

    netdevice::set_interface_flags(&socket, "lo", down | InterfaceFlags::UP).expect("set");
    let up = netdevice::interface_flags(&socket, "lo").expect("its flags");
    assert!(
        up.contains(InterfaceFlags::LOOPBACK | InterfaceFlags::UP),
        "{up:?}"
    );
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("its address once it is up");
    let to = receiver.local_addr().expect("its port");
    // The datagram read by a thread of its own and handed over, waited for
    // until the claim's deadline: a process that ends on a failed claim
    // ends the thread with it.
    let (handed, arrival) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut arrived = [0; 16];
        let _ = handed.send(
            receiver
                .recv_from(&mut arrived)
                .map(|(length, from)| (arrived[..length].to_vec(), from)),
        );
    });
    let sender = UdpSocket::bind("127.0.0.1:0").expect("its address");
    sender.send_to(b"atomos", to).expect("sent");
    let (arrived, from) = arrival
        .recv_timeout(WITHIN)
        .expect("arrived within the deadline")
        .expect("read");
    assert_eq!(
        (arrived.as_slice(), from),
        (&b"atomos"[..], sender.local_addr().expect("its port"))
    );

    // And down again, by the set it read: the flag taken away.
    netdevice::set_interface_flags(&socket, "lo", up - InterfaceFlags::UP).expect("set");
    assert!(
        !netdevice::interface_flags(&socket, "lo")
            .expect("its flags")
            .contains(InterfaceFlags::UP)
    );
}

/// The descriptor a child in the role of the inheritor is started with,
/// not closed on exec, as a jobserver's are handed down.
const INHERITED: &str = "7";

/// The flags of this process's descriptor `number`, as the kernel says them
/// (`/proc/self/fdinfo`), octal as it writes them.
fn flags_of(number: &str) -> u32 {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{number}"))
        .expect("the flags of a descriptor open");
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .unwrap_or_else(|| panic!("descriptor {number} said no flags: {info}"));
    u32::from_str_radix(flags.trim(), 8).expect("octal flags")
}

/// The role of a child started with [`INHERITED`] open and not closed on
/// exec: every descriptor above the standard streams marked close-on-exec
/// -- its own and the inherited one -- and none closed, the inherited one
/// still open after; and a program it starts then lists the standard
/// streams alone, and the directory it lists them by. It panics on the
/// first claim that fails, and its status says so.
fn inheritor() {
    let close_on_exec = libc::O_CLOEXEC.cast_unsigned();
    assert_eq!(
        flags_of(INHERITED) & close_on_exec,
        0,
        "inherited open on exec"
    );
    let ours = std::fs::File::open("/proc/self/status").expect("opened");
    process::close_range_on_exec(3).expect("marked");
    let numbers: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|number| number.parse::<u32>().is_ok_and(|number| number > 2))
        .collect();
    let ours_number = std::os::fd::AsRawFd::as_raw_fd(&ours).to_string();
    for wanted in [INHERITED, ours_number.as_str()] {
        assert!(
            numbers.iter().any(|number| number == wanted),
            "{wanted} of {numbers:?}"
        );
    }
    for number in &numbers {
        // The directory read for the list is closed by now: its number,
        // where it is still listed, has no flags to read.
        if std::path::Path::new(&format!("/proc/self/fdinfo/{number}")).exists() {
            assert_eq!(
                flags_of(number) & close_on_exec,
                close_on_exec,
                "descriptor {number}"
            );
        }
    }
    let listed = atomos_testkit::run::command("/bin/ls")
        .arg("/proc/self/fd")
        .stdin(Stdio::null())
        .output()
        .expect("ran");
    assert!(listed.status.success(), "{listed:?}");
    assert_eq!(String::from_utf8_lossy(&listed.stdout), "0\n1\n2\n3\n");
}

fn a_program_it_becomes_inherits_the_standard_streams_alone() {
    // This program again, in the role of the inheritor, given a descriptor
    // open on exec by the shell that becomes it, as the CI's job hands its
    // test programs the run's jobserver (roadmap M0.438).
    let program = std::env::current_exe().expect("this program");
    let output = atomos_testkit::run::command("/bin/sh")
        .args(["-c", "exec 7</dev/null; exec \"$0\""])
        .arg(&program)
        .env(ROLE, "inheritor")
        .stdin(Stdio::null())
        .output()
        .expect("ran");
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn a_network_of_its_own_has_its_loopback_brought_up_by_its_flags() {
    // This program again, in the role of the child: a process of one
    // thread, which this one, with its threads, cannot be.
    let program = std::env::current_exe().expect("this program");
    let output = atomos_testkit::run::command(&program)
        .env(ROLE, "namespaced")
        .stdin(Stdio::null())
        .output()
        .expect("ran");
    assert!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The role of a grandchild: the end of the shell that started it heard as
/// `SIGKILL`. Once its signal is set it says so with its own ID, `set
/// <pid>`: the one line of a pipe no other process writes, so the first
/// line the claim reads is this one, in one `write` of fewer than
/// `PIPE_BUF` bytes (pipe(7)). Otherwise it runs until the claim lets go
/// of its standard input, a pipe the claim holds -- the claim failed by its
/// deadline, or ended -- and ends with 3.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn heir() {
    process::set_parent_process_death_signal(Some(Signal::KILL)).expect("set");
    println!("set {}", std::process::id());
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
    std::process::exit(3);
}

fn a_noted_signal_is_kept_rather_than_ending_the_process() {
    let ours = Pid::from_child(std::process::id()).expect("our own ID");
    assert_eq!(noted_signal(), None);
    assert_eq!(process::times_noted(), 0);
    note_signals(&[Signal::TERM, Signal::INT, Signal::HUP]).expect("noted");
    kill_process(ours, Signal::HUP).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::HUP));
    kill_process(ours, Signal::TERM).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::TERM));
    // The same signal again is counted again: whoever hands each on can
    // tell a second from the first.
    kill_process(ours, Signal::TERM).expect("sent");
    assert_eq!(noted_signal(), Some(Signal::TERM));
    assert_eq!(process::times_noted(), 3);
    // One no handler may catch is refused.
    assert_eq!(note_signals(&[Signal::KILL]), Err(Errno::INVAL));
}

fn the_mask_is_set_and_the_one_before_handed_back() {
    let before = process::umask(0o027);
    assert_eq!(process::umask(before), 0o027);
}

fn the_signal_a_parent_s_end_sends_is_set_and_taken_away() {
    use linux_raw_sys::prctl as kernel;
    assert_eq!(
        libc::PR_SET_PDEATHSIG.cast_unsigned(),
        kernel::PR_SET_PDEATHSIG
    );
    assert_eq!(
        libc::PR_GET_PDEATHSIG.cast_unsigned(),
        kernel::PR_GET_PDEATHSIG
    );
    // What this program was started with: ci/test-programs.py, which runs
    // it in the CI, sets SIGKILL, and an exec keeps it (prctl(2)); a run by
    // hand sets none. Each is given back as it was found.
    let started = process::parent_process_death_signal().expect("read");
    process::set_parent_process_death_signal(None).expect("taken away");
    assert_eq!(process::parent_process_death_signal(), Ok(None));
    process::set_parent_process_death_signal(Some(Signal::TERM)).expect("set");
    assert_eq!(
        process::parent_process_death_signal(),
        Ok(Some(Signal::TERM))
    );
    process::set_parent_process_death_signal(None).expect("taken away");
    assert_eq!(process::parent_process_death_signal(), Ok(None));
    // No signal has these numbers.
    for number in [-1, 99] {
        assert_eq!(
            process::set_parent_process_death_signal(Some(Signal::from_raw(number))),
            Err(Errno::INVAL)
        );
    }
    process::set_parent_process_death_signal(started).expect("given back");
    assert_eq!(process::parent_process_death_signal(), Ok(started));
}

/// The ID the heir's one line says: `set `, a positive decimal integer and
/// the line's end, nothing else. Any other line, an empty one at the end of
/// the output among them, fails the claim, naming the line it read.
fn pid_said(line: &str) -> Pid {
    line.strip_prefix("set ")
        .and_then(|id| id.strip_suffix('\n'))
        .filter(|id| id.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|id| id.parse().ok())
        .and_then(Pid::from_raw)
        .unwrap_or_else(|| panic!("the heir said {line:?}, not `set <positive ID>`"))
}

fn an_orphan_is_handed_to_its_reaper_and_hears_its_parent_s_end() {
    process::set_child_subreaper().expect("made the reaper");
    // A shell that starts this program as the heir and waits for it: the
    // heir's parent is the shell, and the heir the one writer of the pipe.
    // The heir is handed the shell's standard input, a pipe this claim
    // holds until it ends, in place of the `/dev/null` a shell gives a
    // command it runs behind it.
    let program = std::env::current_exe().expect("this program");
    let mut shell = atomos_testkit::run::command("/bin/sh")
        .args([
            "-c",
            "exec 3<&0; \"$0\" <&3 3<&- & wait",
            program.to_str().expect("UTF-8"),
        ])
        .env(ROLE, "heir")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let _holding = shell.stdin.take().expect("its input");
    let mut output = BufReader::new(shell.stdout.take().expect("its output"));
    let mut said = String::new();
    output.read_line(&mut said).expect("read");
    let heir = pid_said(&said);
    // The heir's end, said by the end of its output: the pipe, which the
    // heir alone holds once the shell is gone, read to its end by a thread
    // of its own.
    let (ended, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = ended.send(output.lines().count());
    });
    // The shell ended: the heir hears it as `SIGKILL`, and it is handed to
    // this process, which reaps it -- or it runs on, and the deadline
    // fails the claim.
    shell.kill().expect("killed");
    shell.wait().expect("reaped");
    assert_eq!(end.recv_timeout(WITHIN), Ok(0), "the heir never ended");
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Ok(Some(heir)),
        "the orphan was this process's to reap"
    );
    // None is left: no child at all.
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Err(Errno::CHILD)
    );
}

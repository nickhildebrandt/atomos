// SPDX-License-Identifier: MIT OR Apache-2.0

//! The calls whose effect is the whole process's, each held in a process of
//! its own (§5d rule 36): its signals' handlers, its mask of permissions,
//! the descriptors it hands on, the orphans it takes in, the end of its
//! parent it hears, and the user and network namespaces it enters, whose
//! loopback it brings up -- and the processor time and the most memory the
//! kernel accounts to the control group it is in. A test of a harness runs
//! beside others on threads of one process; this is a program of its own,
//! run once, that panics on the first claim that fails.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::UdpSocket;
use std::os::unix::fs::MetadataExt as _;
use std::process::Stdio;
use std::time::Duration;

use atomos_interface_name::InterfaceName;
use atomos_syscall_process::Errno;
use atomos_syscall_process::control_group::{Group, Hierarchy};
use atomos_syscall_process::memory::{self, Secret};
use atomos_syscall_process::netdevice::{self, InterfaceFlags};
use atomos_syscall_process::process::{
    self, Pid, Signal, WaitId, WaitIdOptions, kill_process, note_signals, noted_signal,
};
use atomos_syscall_process::random::Seeded;
use atomos_syscall_process::thread::{self, UnshareFlags};

/// What a child of this program is to be: the role it is started in.
const ROLE: &str = "ATOMOS_SYSCALL_PROCESS_ROLE";

/// How long a process a claim waits for may take: far beyond what it
/// takes, short beside a run's deadline.
const WITHIN: Duration = Duration::from_secs(30);

fn main() {
    match std::env::var_os(ROLE) {
        Some(role) if role == "heir" => return heir(),
        Some(role) if role == "spinner" => return spinner(),
        Some(role) if role == "inheritor" => return inheritor(),
        Some(role) if role == "locked" => return locked(),
        Some(role) if role == "piped" => return piped(),
        Some(role) if role == "grouped" => return grouped(),
        _ => {}
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "namespaced") {
        namespaced();
        return;
    }
    if std::env::var_os(ROLE).is_some_and(|role| role == "waiter") {
        waiter();
        return;
    }
    a_noted_signal_is_kept_rather_than_ending_the_process();
    a_noted_signal_ends_a_wait_for_a_program_and_its_group();
    a_signal_s_disposition_is_set_read_and_handed_back();
    a_process_ended_by_sigpipe_at_its_default_says_its_number();
    a_process_put_in_a_group_of_its_own_leads_it();
    the_mask_is_set_and_the_one_before_handed_back();
    the_signal_a_parent_s_end_sends_is_set_and_taken_away();
    every_descriptor_from_the_first_is_closed_at_the_next_exec_and_none_now();
    a_network_of_its_own_has_its_loopback_brought_up_by_its_flags();
    a_group_s_processor_time_counts_what_a_reaped_child_in_it_spent();
    a_group_s_peak_is_never_below_what_it_held_before();
    secret_memory_is_refused_by_the_lock_limit_s_name();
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
    let down = netdevice::interface_flags(&socket, &InterfaceName::LOOPBACK).expect("its flags");
    assert_eq!(down, InterfaceFlags::LOOPBACK, "made down");
    let unreached = socket
        .send_to(b"atomos", "127.0.0.1:9")
        .expect_err("no route while it is down");
    assert_eq!(Errno::from_io_error(&unreached), Some(Errno::NETUNREACH));
    assert_eq!(
        netdevice::set_interface_flags(
            &socket,
            &InterfaceName::read(b"atomos-none").expect("a name"),
            down | InterfaceFlags::UP
        ),
        Err(Errno::NODEV)
    );

    netdevice::set_interface_flags(&socket, &InterfaceName::LOOPBACK, down | InterfaceFlags::UP)
        .expect("set");
    let up = netdevice::interface_flags(&socket, &InterfaceName::LOOPBACK).expect("its flags");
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

    // Its MTU set and read back, and set again as it was.
    let mtu = netdevice::interface_mtu(&socket, &InterfaceName::LOOPBACK).expect("its MTU");
    netdevice::set_interface_mtu(&socket, &InterfaceName::LOOPBACK, 1280).expect("set");
    assert_eq!(
        netdevice::interface_mtu(&socket, &InterfaceName::LOOPBACK),
        Ok(1280)
    );
    netdevice::set_interface_mtu(&socket, &InterfaceName::LOOPBACK, mtu).expect("set again");
    assert_eq!(
        netdevice::interface_mtu(&socket, &InterfaceName::LOOPBACK),
        Ok(mtu)
    );

    // And down again, by the set it read: the flag taken away.
    netdevice::set_interface_flags(&socket, &InterfaceName::LOOPBACK, up - InterfaceFlags::UP)
        .expect("set");
    assert!(
        !netdevice::interface_flags(&socket, &InterfaceName::LOOPBACK)
            .expect("its flags")
            .contains(InterfaceFlags::UP)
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

/// The role of a child started with a memory-lock limit of nought
/// (`RLIMIT_MEMLOCK`, the limit secret memory is counted against): its
/// first secret is refused by the limit's name, as its region's pages are
/// made -- never by a signal when a page is touched later, which a kernel
/// that counts secret memory as it is touched sends (Linux 6.12.113 and
/// newer). A limit above nought is no fixed oracle there: the kernel counts
/// the pages of every process of the user, every test beside this one.
fn locked() {
    assert_eq!(
        Secret::new(1).map(drop),
        Err(memory::Error::Unlocked {
            length: memory::REGION
        })
    );
}

/// What a memory-lock limit that leaves no room makes of a program's first
/// secret: the child of [`locked`] ends 0 only where its claim held.
fn secret_memory_is_refused_by_the_lock_limit_s_name() {
    let program = std::env::current_exe().expect("this program");
    let ran = atomos_testkit::run::command("prlimit")
        .arg("--memlock=0:0")
        .arg(program)
        .env(ROLE, "locked")
        .output()
        .expect("started");
    assert!(ran.status.success(), "{ran:?}");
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

/// The descriptor an inheritor is started with open, as a shell leaves a
/// descriptor it opened open across the `execve` it starts a program with.
const INHERITED: u32 = 7;

/// Whether this process's descriptor `descriptor` closes at the next
/// `execve(2)`: its `O_CLOEXEC`, as `/proc/self/fdinfo` says its flags, in
/// octal.
fn closes_at_exec(descriptor: u32) -> bool {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{descriptor}"))
        .expect("the descriptor is open");
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok())
        .expect("its flags");
    flags & libc::O_CLOEXEC.cast_unsigned() != 0
}

/// The role of an inheritor: its descriptor [`INHERITED`] open across the
/// `execve` that started it, then marked with every one from 3 on to close
/// at the next, and still open. Says `marked` once it is; a claim that
/// fails ends it with a panic, and says nothing.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn inheritor() {
    assert!(!closes_at_exec(INHERITED), "the shell left it open");
    process::close_on_exec_from(3).expect("marked");
    assert!(
        closes_at_exec(INHERITED),
        "marked to close at the next execve"
    );
    println!("marked");
}

/// Verifies: REQ-CI-613. Technique: state-transition. Oracle: observation.
/// A descriptor inherited open, then marked: the kernel's `fdinfo`.
fn every_descriptor_from_the_first_is_closed_at_the_next_exec_and_none_now() {
    let program = std::env::current_exe().expect("this program");
    let script = format!("exec \"$0\" {INHERITED}</dev/null");
    let mut inheritor = atomos_testkit::run::command("/bin/sh")
        .args([
            std::ffi::OsStr::new("-c"),
            script.as_ref(),
            program.as_os_str(),
        ])
        .env(ROLE, "inheritor")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut output = inheritor.stdout.take().expect("its output");
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        let _ = said.send(text);
    });
    assert_eq!(
        heard.recv_timeout(WITHIN).as_deref(),
        Ok("marked\n"),
        "the inheritor's claims failed, or it never ended"
    );
    assert!(inheritor.wait().expect("reaped").success());
}

/// The role of a child a group's claim reaps: it waits for a byte on its
/// standard input and spends the processor on a fixed count of steps, then
/// ends.
fn spinner() {
    let mut go = [0u8; 1];
    std::io::stdin().read_exact(&mut go).expect("told to go on");
    let mut stream = Seeded::new(0x2545_f491_4f6c_dd1d);
    for _ in 0..20_000_000_u32 {
        std::hint::black_box(stream.draw());
    }
}

/// Verifies: REQ-SYSCALL-7. Technique: differential. Oracle: specification,
/// observation -- the kernel's accounting by two interfaces, cgroup-v2.rst's
/// "cpu.stat" of the group this program is in, and wait4(2)'s of a reaped
/// child.
///
/// A child spends the processor in this program's own group and is reaped:
/// the group's count grew by no less than what `wait4` says the child spent
/// all its life -- the group counts this program's own and every other
/// process's in it besides. Nothing is made or written, so the claim holds
/// in whatever group the program runs, an SSH session's scope, which is
/// root's, among them.
fn a_group_s_processor_time_counts_what_a_reaped_child_in_it_spent() {
    let own = Hierarchy::system()
        .own_group()
        .expect("this program's group");
    let micros = |group: &Group| group.processor_time().expect("read").total().as_micros();
    let program = std::env::current_exe().expect("this program");
    let before = micros(&own);
    let spent = spun(&program);
    let after = micros(&own);
    assert!(spent > 0, "the child spent nothing");
    // Each count is rounded down to the microsecond on its own: the user
    // and system counts of each reading, and the child's two.
    assert!(
        after + 4 >= before + spent,
        "the group said {before} us, then {after} us; its child spent {spent} us"
    );
}

/// Verifies: REQ-SYSCALL-7. Technique: property. Oracle: specification
/// -- cgroup-v2.rst's "memory.peak", "the max memory usage recorded for
/// the cgroup and its descendants since [its] creation", and what the group
/// holds, `memory.current` less what the kernel can take back, never above
/// `memory.current`.
///
/// The kernel's most of a group read back from the group this program runs
/// in, after what it holds: the most it ever held is never below what it
/// held a moment before, and above nought, as this program's own memory is
/// charged to it. Nothing is made or written; the claim asks of the
/// program's group what only a group the memory controller is handed to
/// has (`memory.current`, `memory.stat`, `memory.peak`): a group other than
/// the root -- whose files these are not -- whose parent hands `memory`
/// down, as systemd's accounting of memory does for every unit and scope
/// where it is on (systemd.resource-control(5), `DefaultMemoryAccounting=`,
/// on in the build VMs' systemd), an SSH session's scope among them. A
/// group without them fails the claim by the file it could not read.
fn a_group_s_peak_is_never_below_what_it_held_before() {
    let own = Hierarchy::system()
        .own_group()
        .expect("this program's group");
    let held = own
        .memory_held()
        .expect("what it holds read: the program's group must be handed `memory`");
    let peak = own
        .memory_peak()
        .expect("its most read: the program's group must be handed `memory`");
    assert!(
        peak >= held,
        "the group's most is {peak} bytes, below the {held} it held"
    );
    assert!(
        peak > 0,
        "this program's own memory is charged to its group"
    );
}

/// The microseconds of the processor a spinner spent all its life, by
/// `wait4`: started from `program`, told to go on, and reaped.
#[expect(
    clippy::zombie_processes,
    reason = "reaped by wait4, whose account of the child is the claim's oracle, rather than the standard library's wait"
)]
fn spun(program: &std::path::Path) -> u128 {
    let mut child = atomos_testkit::run::command(program)
        .env(ROLE, "spinner")
        .stdin(Stdio::piped())
        .spawn()
        .expect("started");
    child
        .stdin
        .take()
        .expect("its input")
        .write_all(b"g")
        .expect("told to go on");
    let reaped = process::wait4(Pid::from_child(child.id()).expect("its ID")).expect("reaped");
    assert_eq!(reaped.status, 0, "the spinner ended well");
    reaped.processor.total().as_micros()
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

/// The shell a claim of the runner's starts, given only a path.
#[expect(
    clippy::disallowed_methods,
    reason = "the runner's own claims start the programs they hold it to (decision 0200, roadmap M0.294)"
)]
fn shell(script: &str) -> atomos_syscall_process::supervision::Program {
    use atomos_syscall_process::supervision::{Environment, Program};
    Program::new("/bin/sh", Environment::only([("PATH", "/usr/bin:/bin")])).args(["-c", script])
}

/// The role of a waiter: `SIGTERM` noted, a program followed on a thread of
/// its own while this process's first thread waits for that one -- so that
/// the kernel hands the signal the program sends to the first thread
/// (signal(7): a process's signal goes to any thread that does not block
/// it, its first one where that one does not), and only the noted signals'
/// descriptor can end the wait. The program says it runs; once the wait
/// has heard that, it is told to go on, and sends its parent -- this
/// process -- `SIGTERM`. Says how the wait ended.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn waiter() {
    use std::io::Write as _;

    use atomos_syscall_process::supervision::{Deadline, Error, Streams};
    note_signals(&[Signal::TERM]).expect("noted");
    let waited = std::thread::spawn(|| {
        let mut started = shell("echo running; read go; kill -TERM \"$PPID\"; exec sleep 60")
            .input_kept()
            .start(Streams::Piped, |_| {})
            .expect("started");
        let mut input = started.take_input();
        let mut answer = |said: &[u8]| {
            if said == b"running\n"
                && let Some(mut input) = input.take()
            {
                input.write_all(b"go\n").expect("told to go on");
            }
        };
        started.output_answered(&mut Deadline::within(WITHIN), None, &mut answer)
    })
    .join()
    .expect("the wait's thread");
    match waited {
        Err(Error::Interrupted { signal, .. }) => println!("interrupted {signal}"),
        other => println!("{other:?}"),
    }
}

/// Verifies: REQ-CI-359. Technique: state-transition. Oracle: specification.
/// A signal this process noted ends a wait for a program at once, and the
/// program's group with it, whichever thread the kernel gave the signal to
/// (decision 0200). Inputs: a signal noted before the wait, after
/// [`a_noted_signal_is_kept_rather_than_ending_the_process`] noted one; one
/// that comes during the wait, to another thread, in a waiter of its own.
/// Decided by: the wait's verdict, within a bound far short of the
/// program's.
fn a_noted_signal_ends_a_wait_for_a_program_and_its_group() {
    use atomos_syscall_process::supervision::{Bound, Error};
    let began = std::time::Instant::now();
    match shell("exec sleep 60").output(Bound::Within(WITHIN), None) {
        Err(Error::Interrupted { signal, .. }) => assert_eq!(signal, Signal::TERM.as_raw()),
        other => panic!("not ended by the noted signal: {other:?}"),
    }
    assert!(began.elapsed() < WITHIN);

    let began = std::time::Instant::now();
    let mut waiter = atomos_testkit::run::command(std::env::current_exe().expect("this program"))
        .env(ROLE, "waiter")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut output = waiter.stdout.take().expect("its output");
    let (said, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        let _ = said.send(text);
    });
    assert_eq!(
        heard.recv_timeout(WITHIN).as_deref(),
        Ok(format!("interrupted {}\n", Signal::TERM.as_raw()).as_str()),
        "the waiter's wait did not end by the signal, or never ended"
    );
    assert!(waiter.wait().expect("reaped").success());
    assert!(began.elapsed() < WITHIN);
}

/// Verifies: REQ-SYSCALL-123, M24.63 (a signal's disposition set and read, `raise`).
/// Technique: state transition -- the default, ignored, caught, the default
/// again -- and boundary values for what cannot be set (signal 0, 65, `SIGKILL`). Oracle:
/// sigaction(2) and raise(3); `SigIgn` of `/proc/self/status` (proc(5));
/// the standard library ignores `SIGPIPE` before `main` runs.
fn a_signal_s_disposition_is_set_read_and_handed_back() {
    use process::{Disposition, SignalAction, raise, set_signal_action, signal_disposition};
    let ignored = || {
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        status
            .lines()
            .find_map(|line| line.strip_prefix("SigIgn:"))
            .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
            .expect("its ignored signals")
    };
    // SIGWINCH, bit 27.
    let winch = 1 << 27;
    assert_eq!(signal_disposition(Signal::WINCH), Ok(Disposition::Default));
    assert_eq!(ignored() & winch, 0);
    assert_eq!(
        set_signal_action(Signal::WINCH, SignalAction::Ignore),
        Ok(Disposition::Default)
    );
    assert_eq!(signal_disposition(Signal::WINCH), Ok(Disposition::Ignored));
    assert_eq!(ignored() & winch, winch);
    // Raised while ignored, nothing comes of it.
    let before = process::times_noted();
    raise(Signal::WINCH).expect("raised");
    note_signals(&[Signal::WINCH]).expect("noted");
    assert_eq!(signal_disposition(Signal::WINCH), Ok(Disposition::Caught));
    assert_eq!(process::times_noted(), before);
    // Raised while caught, the handler took it before `raise` returned.
    raise(Signal::WINCH).expect("raised");
    assert_eq!(noted_signal(), Some(Signal::WINCH));
    assert_eq!(process::times_noted(), before + 1);
    assert_eq!(
        set_signal_action(Signal::WINCH, SignalAction::Default),
        Ok(Disposition::Caught)
    );
    assert_eq!(signal_disposition(Signal::WINCH), Ok(Disposition::Default));
    assert_eq!(signal_disposition(Signal::PIPE), Ok(Disposition::Ignored));
    // What cannot be set is refused, and nothing is.
    assert_eq!(
        set_signal_action(Signal::KILL, SignalAction::Ignore),
        Err(Errno::INVAL)
    );
    assert_eq!(signal_disposition(Signal::KILL), Ok(Disposition::Default));
    assert_eq!(signal_disposition(Signal::from_raw(0)), Err(Errno::INVAL));
    assert_eq!(raise(Signal::from_raw(65)), Err(Errno::INVAL));
}

/// The role of a command that ends as a write to a closed pipe ends a
/// program: `SIGPIPE` at its default, and raised.
fn piped() {
    process::set_signal_action(Signal::PIPE, process::SignalAction::Default).expect("its default");
    process::raise(Signal::PIPE).expect("raised");
    panic!("SIGPIPE did not end the process");
}

/// Verifies: M24.63 (a command ends by `SIGPIPE` as GNU's do). Technique:
/// state transition, the default set and the signal raised. Oracle:
/// signal(7): `SIGPIPE`'s default ends the process, and its parent's wait
/// says the signal, 13.
fn a_process_ended_by_sigpipe_at_its_default_says_its_number() {
    use std::os::unix::process::ExitStatusExt as _;
    let program = std::env::current_exe().expect("this program");
    let status = atomos_testkit::run::command(program)
        .env(ROLE, "piped")
        .status()
        .expect("ran");
    assert_eq!(status.signal(), Some(13), "{status:?}");
}

/// The role of a process that leads a group of its own: put in one, and
/// read back by both calls.
fn grouped() {
    let pid = Pid::from_child(std::process::id()).expect("its ID");
    assert_ne!(process::getpgrp(), Ok(pid), "no leader yet");
    process::setpgid(None, None).expect("a group of its own");
    assert_eq!(process::getpgrp(), Ok(pid));
    assert_eq!(process::getpgid(None), Ok(pid));
    assert_eq!(process::getpgid(Some(pid)), Ok(pid));
}

/// Verifies: M24.63 (process groups). Technique: state transition, a
/// process put in a group of its own. Oracle: setpgid(2): `setpgid(0, 0)`
/// makes the caller its group's leader, the group's ID its own.
fn a_process_put_in_a_group_of_its_own_leads_it() {
    let program = std::env::current_exe().expect("this program");
    let status = atomos_testkit::run::command(program)
        .env(ROLE, "grouped")
        .status()
        .expect("ran");
    assert!(status.success(), "{status:?}");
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
    // What this program was started with: the CI's runner of test
    // programs (atomos_ci::programs) sets SIGKILL, and an exec keeps it
    // (prctl(2)); a run by hand sets none. Each is given back as found.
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
        process::waitid(WaitId::All, WaitIdOptions::EXITED)
            .map(|ended| ended.map(|ended| ended.pid)),
        Ok(Some(heir)),
        "the orphan was this process's to reap"
    );
    // None is left: no child at all.
    assert_eq!(
        process::waitid(WaitId::All, WaitIdOptions::EXITED),
        Err(Errno::CHILD)
    );
}

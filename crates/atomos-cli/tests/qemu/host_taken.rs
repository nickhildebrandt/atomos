// SPDX-License-Identifier: Apache-2.0

//! What the machine's host took from a claim, said first in its failed
//! answer (docs/boot/testd.md, "What the host took"; roadmap M0.649): a
//! claim asked on the daemon's line while the machine's QEMU is stopped,
//! and while it shares one host processor with threads spinning beside it
//! -- measurement 0520's two kinds of a busy host, planted -- and the same
//! claim held, which says nothing of its host.

use std::path::Path;
use std::time::Duration;

use atomos_qemu::machine::Display;
use atomos_syscall::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};
use atomos_test_world::answer::{Answer, Taken, Verdict};
use atomos_testkit::qemu::{self, Machine, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::login::{a_machine_to_log_in_to, logged_in_as};

/// The claim asked: what the time service says over its interface, asked
/// by `atomos-time status`, which its breaker stops the service and its
/// socket for.
const CLAIM: &str = "time:kept";

/// The time service's interface, which the claim asks: while the claim is
/// broken, a socket of a unit of the moment, [`SILENT`], is laid there,
/// whose process takes it and never answers, so that the claim's ask waits
/// out its client's bound for the first answer
/// (`atomos_time_interface::client::ANSWERED_WITHIN`, ten seconds) -- an
/// ask long enough for the host to take from. It was a pipe with no writer
/// laid at the status record until the record went (decision 0207, amended
/// 2026-12-30): a wait of the interface's client always has its end.
const INTERFACE: &str = atomos_namespace::varlink_socket!("atomos-time", "Time");

/// The unit of the moment that listens at [`INTERFACE`] and never answers.
const SILENT: &str = "atomos-time-silent";

/// How long into the ask its QEMU is stopped, and for how long: well
/// within the ten seconds the claim's ask waits for an answer, so that the
/// stop begins inside the ask, which ends only after it; and below the
/// kernel's twenty seconds of a soft lockup and its RCU stall's
/// twenty-one, so that the guest's kernel says nothing of it on the line
/// the answer comes on.
const STOPPED: (Duration, Duration) = (Duration::from_secs(4), Duration::from_secs(12));

/// Threads spinning on the host processor QEMU is held to while the
/// throttled claim is asked.
const SPINNING: usize = 2;

/// Every processor of the machine kept busy until [`STILL`], a process
/// held to each: a processor idle when its host stops it is accounted idle
/// (measurement 0520), so only a busy machine's standstill is unaccounted.
const BUSY: &str = "for i in $(seq 0 $(( $(nproc) - 1 ))); do systemd-run --quiet --collect \
                    --property=CPUAffinity=$i --unit=atomos-busy-$i bash -c 'while :; do :; done' \
                    || exit 1; done";

/// [`BUSY`]'s processes stopped.
const STILL: &str = "systemctl stop 'atomos-busy-*'";

/// [`SILENT`] laid at [`INTERFACE`]: a socket of the moment whose service
/// takes it at the first connection and sleeps.
fn silent() -> String {
    format!(
        "mkdir -p {} && rm -f {INTERFACE} && systemd-run --quiet --collect --unit={SILENT} \
         --socket-property=ListenStream={INTERFACE} sleep infinity",
        INTERFACE
            .rsplit_once('/')
            .map_or("/", |(directory, _)| directory)
    )
}

/// Requirement: REQ-TEST-894 -- a failed answer on a virtual machine says
/// first what the machine's host took while it was asked, as the values
/// `steal=` and `unaccounted=` and in the reason's first words, and a held
/// one says nothing of it. Technique: fault injection on the host, both
/// kinds of measurement 0520 planted -- QEMU stopped by `SIGSTOP` inside a
/// broken claim's ask, and QEMU held to one host processor beside spinning
/// threads for another -- and the claim mended and asked again. Oracle:
/// the length of the stop, unaccounted within a tick of each processor;
/// steal of at least a quarter of an ask whose processors ran a third of
/// the time at most; and the one form, read back by the harness's reader.
#[test]
fn a_failed_answer_says_first_what_its_host_took_stopped_or_throttled() {
    // The machine to log in to, as its build's record raises it at most.
    let raised = crate::acceptance::login::MEMORY.max(image_at_most());
    let _machines = qemu::declared(Machines::of(1, raised, Display::OF_A_MACHINE));
    let at = workspace();
    let (mut machine, port, _) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    let as_root = |script: &str| {
        let (ran, said) = logged_in_as("root", port, &root, script);
        assert!(ran, "{script}: {said}");
        said
    };
    let patience = Timeout::Scenario.duration();

    let held = answer_read(&machine.asked_once(CLAIM, patience));
    assert_eq!(
        (held.verdict, held.taken),
        (Verdict::Ok, None),
        "a held claim said its host: {held:?}"
    );

    let broke = machine.broke(CLAIM, patience);
    // Its breaker plans another answer (expectations/time.rs).
    assert_eq!(
        broke.trim_end(),
        format!(
            "TESTD broke {CLAIM} {}",
            atomos_test_world::answer::Outcome::Otherwise.word()
        )
    );
    as_root(&format!("{} && {BUSY}", silent()));
    let standstill = stopped_later(&machine);
    let stopped = answer_read(&machine.asked_once(CLAIM, patience));
    let how = standstill.join().expect("the stopping thread ended");
    let taken = said_first(&stopped);
    assert!(
        taken.unaccounted >= (STOPPED.1.as_secs() - 1) * 1000,
        "a stop of {:?} ({how}) left {} ms unaccounted: {stopped:?}",
        STOPPED.1,
        taken.unaccounted
    );

    let throttled = {
        let _held = HeldToOne::beside(&machine, SPINNING);
        answer_read(&machine.asked_once(CLAIM, patience))
    };
    let taken = said_first(&throttled);
    let took = throttled.took.expect("an answer says how long it took");
    assert!(
        taken.steal >= took / 4,
        "{SPINNING} threads beside QEMU on one processor left {} ms of steal in {took} ms: \
         {throttled:?}",
        taken.steal
    );

    as_root(&format!(
        "{STILL}; systemctl stop {SILENT}.socket {SILENT}.service; rm -f {INTERFACE}"
    ));
    let mended = machine.mended(CLAIM, patience);
    assert_eq!(mended.trim_end(), format!("TESTD mended {CLAIM}"));
    // Asked until the service answers again, as the breaking run asks a
    // mended claim.
    let until = std::time::Instant::now() + patience;
    let again = loop {
        let again = answer_read(&machine.asked_once(CLAIM, patience));
        if again.verdict == Verdict::Ok || std::time::Instant::now() > until {
            break again;
        }
    };
    assert_eq!(
        (again.verdict, again.taken),
        (Verdict::Ok, None),
        "the mended claim: {again:?}"
    );
}

/// `line`, the end of the machine's line taken off, read as the harness
/// reads an answer.
///
/// # Panics
///
/// Where it is no answer.
fn answer_read(line: &str) -> Answer {
    Answer::read(line.trim_end()).unwrap_or_else(|| panic!("no answer: {line}"))
}

/// What the host took from the failed `answer`, held to the one form: its
/// values, and their sentence the first words of its reason.
///
/// # Panics
///
/// Where it did not fail, says no values, or its reason does not begin
/// with them.
fn said_first(answer: &Answer) -> Taken {
    assert_eq!(answer.verdict, Verdict::Failed, "{answer:?}");
    let taken = answer
        .taken
        .unwrap_or_else(|| panic!("a failed answer on a virtual machine said no host: {answer:?}"));
    assert!(
        answer.reason.starts_with(&format!("{}; ", taken.said())),
        "the host's take is not the reason's first words: {answer:?}"
    );
    taken
}

/// The machine's QEMU stopped [`STOPPED`]`.0` from now for [`STOPPED`]`.1`,
/// on a thread of its own that holds QEMU by a descriptor and two timers:
/// said as how each went.
///
/// # Panics
///
/// Where QEMU's process cannot be named by a descriptor, or a timer cannot
/// be made -- each before QEMU is stopped.
fn stopped_later(machine: &Machine) -> std::thread::JoinHandle<String> {
    let process = Pid::from_child(machine.pid())
        .and_then(|pid| pidfd_open(pid, PidfdFlags::empty()).ok())
        .expect("QEMU's process named by a descriptor");
    let (after, length) = STOPPED;
    let (before, standstill) = (timer(), timer());
    timer_set(&before, after).expect("the stop's timer set");
    std::thread::spawn(move || {
        let began = expired(before);
        // The standstill's timer set before the stop, so that nothing
        // between the stop and the continuation can leave QEMU stopped;
        // where it cannot be set, QEMU is not stopped.
        let set = timer_set(&standstill, length);
        if set.is_err() {
            return format!("began {began:?}, not stopped: its timer {set:?}");
        }
        let stopped = pidfd_send_signal(&process, Signal::STOP);
        let waited = expired(standstill);
        let continued = pidfd_send_signal(&process, Signal::CONT);
        format!("began {began:?}, stopped {stopped:?}, waited {waited:?}, continued {continued:?}")
    })
}

/// A timer of the monotonic clock, unset.
///
/// # Panics
///
/// Where it cannot be made.
fn timer() -> std::os::fd::OwnedFd {
    use atomos_syscall::time::{TimerfdClockId, TimerfdFlags, timerfd_create};
    timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty()).expect("a timer for the stop")
}

/// `timer` set to expire after `length`, from now.
fn timer_set(timer: &std::os::fd::OwnedFd, length: Duration) -> Result<(), Errno> {
    use atomos_syscall::time::{Itimerspec, TimerfdTimerFlags, Timespec, timerfd_settime};
    timerfd_settime(
        timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: Timespec::from(Duration::ZERO),
            it_value: Timespec::from(length),
        },
    )
}

/// `timer` waited for until it expires.
fn expired(timer: std::os::fd::OwnedFd) -> std::io::Result<()> {
    use std::io::Read as _;
    let mut expirations = [0_u8; 8];
    std::fs::File::from(timer).read_exact(&mut expirations)
}

/// QEMU's every thread held to one host processor, the first it may run
/// on, beside threads spinning on that processor alone, until it is
/// dropped -- at the ask's end or as a panic unwinds -- which stops the
/// spinners and gives every thread of QEMU back the processors it had.
struct HeldToOne {
    qemu: u32,
    had: Vec<usize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    spinners: Vec<std::thread::JoinHandle<()>>,
}

impl HeldToOne {
    /// The machine's QEMU held to one processor beside `spinning` threads.
    ///
    /// # Panics
    ///
    /// Where QEMU's processors cannot be read, or one of its threads cannot
    /// be held.
    fn beside(machine: &Machine, spinning: usize) -> Self {
        use atomos_syscall::process::sched_getaffinity;
        let qemu = machine.pid();
        let had = Pid::from_child(qemu)
            .and_then(|pid| sched_getaffinity(pid).ok())
            .expect("the processors QEMU may run on");
        let one = *had.first().expect("QEMU may run on a processor");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spinners = (0..spinning)
            .map(|_| {
                let stop = std::sync::Arc::clone(&stop);
                std::thread::spawn(move || {
                    let held = atomos_syscall::thread::gettid()
                        .and_then(|me| atomos_syscall::process::sched_setaffinity(me, &[one]));
                    assert_eq!(held, Ok(()), "a spinner held to processor {one}");
                    // Ordering: Relaxed -- a spinner's stop flag, read alone; it
                    // publishes nothing, and the thread is joined after it.
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        let held = Self {
            qemu,
            had,
            stop,
            spinners,
        };
        let unheld = held.every_thread(&[one]);
        assert!(
            unheld.is_empty(),
            "QEMU held to processor {one}: {unheld:?}"
        );
        held
    }

    /// Every thread of QEMU's, as `/proc` lists them now, held to
    /// `processors`: what could not be, by the thread or the list.
    fn every_thread(&self, processors: &[usize]) -> Vec<String> {
        let tasks = Path::new("/proc").join(self.qemu.to_string()).join("task");
        let threads = match std::fs::read_dir(&tasks) {
            Ok(threads) => threads,
            Err(why) => return vec![format!("{}: {why}", tasks.display())],
        };
        threads
            .flatten()
            .filter_map(|thread| {
                thread
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse().ok())
                    .and_then(Pid::from_raw)
            })
            .filter_map(|pid| {
                // A thread that ended meanwhile is held to nothing.
                match atomos_syscall::process::sched_setaffinity(pid, processors) {
                    Ok(()) | Err(Errno::SRCH) => None,
                    Err(why) => Some(format!("{pid:?}: {why:?}")),
                }
            })
            .collect()
    }
}

impl Drop for HeldToOne {
    #[expect(
        clippy::disallowed_macros,
        clippy::print_stderr,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn drop(&mut self) {
        // Ordering: Relaxed -- the spinners' stop flag; it publishes
        // nothing, and each spinner is joined after it.
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for spinner in self.spinners.drain(..) {
            // A spinner only loads a flag: it ends once it reads it set.
            let _ended = spinner.join();
        }
        // Said, never panicked on: a panic here may already be unwinding.
        let had = std::mem::take(&mut self.had);
        let unheld = self.every_thread(&had);
        if !unheld.is_empty() {
            eprintln!("QEMU's threads not given back {had:?}: {unheld:?}");
        }
    }
}

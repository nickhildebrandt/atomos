// SPDX-License-Identifier: Apache-2.0

//! Traffic running over the open tunnel of a device the prober stands as
//! (02-removedpeer; docs/boot/testd.md, "Asked on its line"): an echo
//! through the device's tunnel to the machine's address on its network,
//! one a second as `busybox ping` sends them, from `flow` until `flowed`,
//! across whatever is done to the machine meanwhile -- a version pushed and
//! started, the device taken out of it -- and which of the echoes were
//! answered, by their numbers. The tunnel is left as it is, never asked for
//! a handshake, so that what the echoes meet is the tunnel the device holds
//! open; the device's own claim is not asked meanwhile, as its ask sets the
//! device's peer anew and an echo sent in between finds no peer, which ends
//! the ping. Whoever asked for the flow tells when each echo went by its
//! number: the first before the flow was said started, the n-th no sooner
//! than n seconds after it -- ping waits its second after each echo it
//! sent.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, Read as _};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::{Joined, Prober};
use crate::answer::Running;
use crate::asked::{Awaited, Command, Device};

/// How often an echo goes, in seconds, as `busybox ping -i` is told it:
/// ping's own one a second, within the ten a second the machine answers one
/// client (`atomos_config::openings::ECHO`).
const EVERY: &str = "1";

/// How long a ping interrupted is given to say what it counted and end: it
/// says it at once (ping(8)'s `SIGINT`), so a second would do on an idle
/// machine, and the prober's is busy with what it asks meanwhile.
const ENDING: Duration = Duration::from_secs(10);

/// What starts a flow's ping: a program started to be talked to, its
/// standard output piped to the daemon ([`crate::answer::talk_to`]); in the
/// tests, a stand-in.
type Start<'a> = &'a dyn Fn(&[&str]) -> Result<Running, String>;

/// What ends a flow's ping, by its process's id: an interrupt, as a person
/// ends ping ([`interrupted`]); in the tests, a stand-in.
type Interrupt<'a> = &'a dyn Fn(u32) -> Result<(), String>;

/// A flow: its ping, and the thread that reads what it says to its end.
struct Flowing {
    /// The ping.
    running: Running,
    /// What it said, once it ends.
    said: std::thread::JoinHandle<String>,
    /// The number of each echo answered, as the ping says it; closed once
    /// it said its last.
    answered: Receiver<u32>,
}

/// The flows running, by the device each runs through.
#[derive(Default)]
pub(super) struct Flows(BTreeMap<Device, Flowing>);

impl Flows {
    /// What `command` asks of the flows, answered, the prober standing where
    /// `prober` stands, and the line that answers it said into `transcript`:
    /// `flow` starts one, its ping started to be talked to
    /// ([`crate::answer::talk_to`]); `flowed` ends it by an interrupt
    /// ([`interrupted`]); `awaited` waits for an answer to one of its
    /// echoes. Any other command is none of the flows', and nothing is said
    /// of it.
    pub(super) fn answer(
        &mut self,
        prober: &Prober,
        command: Command,
        transcript: &crate::transcript::Transcript,
    ) {
        let said = match command {
            Command::Flow(device) => {
                let joined = prober.stood_as(&device.network, &device.name);
                self.started(device, joined, &crate::answer::talk_to)
            }
            Command::Flowed(device) => self.stopped(&device, &interrupted),
            Command::Awaited(awaited) => self.awaited(&awaited),
            _ => return,
        };
        transcript.say(&said);
    }

    /// `flow <network> <name>`: a flow through `device`'s tunnel, the
    /// prober stood as it where `joined` says -- or why not -- started by
    /// `start`. The line that says so: `TESTD probed flow <network> <name>`,
    /// and after a tab why there is no flow.
    fn started(
        &mut self,
        device: Device,
        joined: Result<&Joined, String>,
        start: Start<'_>,
    ) -> String {
        let line = format!("TESTD probed flow {} {}", device.network, device.name);
        if self.0.contains_key(&device) {
            return format!("{line}\ta flow of it runs already");
        }
        match joined.and_then(|joined| flowing(joined, start)) {
            Ok(flowing) => {
                self.0.insert(device, flowing);
                line
            }
            Err(why) => format!("{line}\t{why}"),
        }
    }

    /// `flowed <network> <name>`: the flow through `device`'s tunnel ended
    /// by `interrupt`. The line that says what it sent and which of its
    /// echoes were answered, `TESTD probed flowed <network> <name> <sent>
    /// <answered>` ([`counted`]), or after a tab why not.
    fn stopped(&mut self, device: &Device, interrupt: Interrupt<'_>) -> String {
        let line = format!("TESTD probed flowed {} {}", device.network, device.name);
        let Some(flowing) = self.0.remove(device) else {
            return format!("{line}\tno flow of it runs");
        };
        match ended(flowing, interrupt) {
            Ok(flowed) => format!("{line} {flowed}"),
            Err(why) => format!("{line}\t{why}"),
        }
    }

    /// `awaited <network> <name> <from> <seconds>`: the first answer to an
    /// echo of the flow through `awaited`'s device numbered from its
    /// `from`, waited for its seconds. The line that says its number,
    /// `TESTD probed awaited <network> <name> <from> <number>`, or `-` for
    /// none within them, or after a tab why not.
    fn awaited(&self, awaited: &Awaited) -> String {
        let Awaited {
            device,
            from,
            within,
        } = awaited;
        let line = format!(
            "TESTD probed awaited {} {} {from}",
            device.network, device.name
        );
        let Some(flowing) = self.0.get(device) else {
            return format!("{line}\tno flow of it runs");
        };
        match first_answered(&flowing.answered, *from, Duration::from_secs(*within)) {
            Ok(Some(number)) => format!("{line} {number}"),
            Ok(None) => format!("{line} -"),
            Err(why) => format!("{line}\t{why}"),
        }
    }
}

/// The first number from `from` on that `answered` says within `within`,
/// those before it passed over; none where none comes within it.
///
/// # Errors
///
/// `within` reaches past what the clock can count, or `answered` closes
/// -- its ping ended -- before such a number came.
fn first_answered(
    answered: &Receiver<u32>,
    from: u32,
    within: Duration,
) -> Result<Option<u32>, String> {
    let until = Instant::now()
        .checked_add(within)
        .ok_or_else(|| format!("{} seconds reach past the clock", within.as_secs()))?;
    loop {
        match answered.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(number) if number >= from => return Ok(Some(number)),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => return Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "the ping ended before an echo from {from} on was answered"
                ));
            }
        }
    }
}

/// The words of the ping through `joined`'s tunnel: inside the device's
/// namespace, where what it sends leaves through the tunnel, to the
/// machine's address on the network, one echo each [`EVERY`] seconds.
fn argv(joined: &Joined) -> [String; 9] {
    [
        "ip".to_owned(),
        "netns".to_owned(),
        "exec".to_owned(),
        joined.namespace.clone(),
        "busybox".to_owned(),
        "ping".to_owned(),
        "-i".to_owned(),
        EVERY.to_owned(),
        joined.device.target.to_string(),
    ]
}

/// A flow through `joined`'s tunnel, its ping started by `start`, and a
/// thread of its own reading what it says to the end, so that the ping is
/// never held up by a full pipe, and handing on the number of each echo
/// answered as it is said.
///
/// # Errors
///
/// Why the ping could not be started, or has no standard output.
fn flowing(joined: &Joined, start: Start<'_>) -> Result<Flowing, String> {
    let argv = argv(joined);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut running = start(&argv)?;
    let output = running
        .output()
        .ok_or("the ping has no standard output to say what was answered on")?;
    let (answers, answered) = std::sync::mpsc::channel();
    let said = std::thread::spawn(move || {
        let mut output = std::io::BufReader::new(output);
        let (mut said, mut line) = (Vec::new(), 0);
        // What it said up to a failure is what it said.
        while let Ok(1..) = output.read_until(b'\n', &mut said) {
            if let Some(number) = answered_number(&String::from_utf8_lossy(
                said.get(line..).unwrap_or_default(),
            )) {
                // Nobody waiting for it any more is no fault of the flow's.
                let _ = answers.send(number);
            }
            line = said.len();
        }
        String::from_utf8_lossy(&said).into_owned()
    });
    Ok(Flowing {
        running,
        said,
        answered,
    })
}

/// `flowing` ended by `interrupt`, given [`ENDING`] to end, and what it
/// counted ([`counted`]).
///
/// # Errors
///
/// It could not be interrupted, or said no count of what it sent -- it
/// ended before it was stopped, or did not end within [`ENDING`] and was
/// killed --, with what it complained of.
fn ended(flowing: Flowing, interrupt: Interrupt<'_>) -> Result<String, String> {
    let Flowing {
        mut running, said, ..
    } = flowing;
    let errors = running.errors();
    interrupt(running.id())?;
    let how = running
        .waited(ENDING)
        .map_or_else(|| "killed".to_owned(), |status| status.to_string());
    let said = said
        .join()
        .map_err(|_| "the thread that read what the ping said ended in a panic".to_owned())?;
    counted(&said).ok_or_else(|| {
        let complained = errors.map_or_else(String::new, |mut errors| {
            let mut complained = String::new();
            // What it complained of up to a failure is what it complained
            // of.
            let _ = errors.read_to_string(&mut complained);
            complained
        });
        format!(
            "the ping said no count of the echoes it sent ({how}): {}",
            complained.trim()
        )
    })
}

/// What `said`, the whole of what a ping said, counts: how many echoes it
/// sent -- its statistics' `<n> packets transmitted`, which it says as it
/// is interrupted -- and which were answered, by their numbers
/// (`seq=<n>` of each reply, a duplicate not counted twice), each run of
/// them as `<first>-<last>`, comma-separated, or `-` for none. None where
/// it says no count of what it sent.
fn counted(said: &str) -> Option<String> {
    let sent: u32 = said.lines().find_map(|line| {
        line.split_once(" packets transmitted")
            .and_then(|(count, _)| count.trim().parse().ok())
    })?;
    let answered: BTreeSet<u32> = said.lines().filter_map(answered_number).collect();
    Some(format!("{sent} {}", runs(&answered)))
}

/// The number of the echo `line` says answered -- a reply's `seq=<n>` --
/// where it is a reply.
fn answered_number(line: &str) -> Option<u32> {
    if !line.contains(" bytes from ") {
        return None;
    }
    let (_, number) = line.split_once(" seq=")?;
    let digits = number
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(number.len());
    number[..digits].parse().ok()
}

/// `numbers` as runs of consecutive ones, each `<first>-<last>`,
/// comma-separated; `-` for none.
fn runs(numbers: &BTreeSet<u32>) -> String {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for &number in numbers {
        match runs.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(number) => *last = number,
            _ => runs.push((number, number)),
        }
    }
    if runs.is_empty() {
        return "-".to_owned();
    }
    runs.iter()
        .map(|(first, last)| format!("{first}-{last}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The process of `id` interrupted, as a person interrupts ping: `SIGINT`,
/// on which it says what it counted and ends (ping(8)).
///
/// # Errors
///
/// An id no process can have, or what the kernel answered the signal.
fn interrupted(id: u32) -> Result<(), String> {
    use atomos_syscall_process::process::{Pid, Signal, kill_process};

    let pid = Pid::from_child(id).ok_or_else(|| format!("{id} is no process's id"))?;
    kill_process(pid, Signal::INT).map_err(|error| {
        format!(
            "the ping was not interrupted: {}",
            atomos_error::said(&error)
        )
    })
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Write as _;

    use atomos_testkit::timeout::Timeout;

    use super::{Flowing, Flows, counted, ended, interrupted, runs};
    use crate::answer::{Running, talk_to};
    use crate::asked::{Awaited, Command, Device};
    use crate::probe::tunnels::tests::the_sensor;

    /// What `busybox ping` says of a flow of five echoes, the third and the
    /// fourth unanswered, one reply a duplicate, interrupted: as `busybox`
    /// 1.37's ping writes it (networking/ping.c), which the QEMU scenario
    /// of 02-removedpeer reads from the real program.
    const SAID: &str = "PING 10.99.0.1 (10.99.0.1): 56 data bytes\n\
                        64 bytes from 10.99.0.1: seq=0 ttl=64 time=1.204 ms\n\
                        64 bytes from 10.99.0.1: seq=1 ttl=64 time=0.911 ms\n\
                        64 bytes from 10.99.0.1: seq=1 ttl=64 time=0.913 ms (DUP!)\n\
                        64 bytes from 10.99.0.1: seq=4 ttl=64 time=0.870 ms\n\
                        \n\
                        --- 10.99.0.1 ping statistics ---\n\
                        5 packets transmitted, 3 packets received, 1 duplicates, 40% packet loss\n\
                        round-trip min/avg/max = 0.870/0.974/1.204 ms\n";

    /// The sensor, as a line names it.
    fn sensor() -> Device {
        Device {
            network: "vpn".to_owned(),
            name: "sensor-hall".to_owned(),
        }
    }

    /// Technique: partition of what a ping said -- runs of answers with a
    /// gap and a duplicate, none answered, no statistics. Oracle: ping(8)
    /// and `busybox ping`'s output: a reply names its echo by `seq=`, a
    /// duplicate says `(DUP!)` under the same number, and the statistics
    /// count what was sent.
    #[test]
    fn a_flow_counts_what_it_sent_and_the_runs_of_its_echoes_answered() {
        assert_eq!(counted(SAID).as_deref(), Some("5 0-1,4-4"));
        assert_eq!(
            counted(
                "PING 10.99.0.1 (10.99.0.1): 56 data bytes\n\n--- 10.99.0.1 ping statistics ---\n\
                 212 packets transmitted, 0 packets received, 100% packet loss\n"
            )
            .as_deref(),
            Some("212 -")
        );
        assert_eq!(counted("PING 10.99.0.1 (10.99.0.1): 56 data bytes\n"), None);
        assert_eq!(runs(&[7].into()), "7-7");
        assert_eq!(
            runs(&[0, 1, 2, 141, 142, 200].into()),
            "0-2,141-142,200-200"
        );
        assert_eq!(
            runs(&[u32::MAX - 1, u32::MAX].into()),
            "4294967294-4294967295"
        );
    }

    /// Technique: scenario against a stand-in ping -- `cat`, which says
    /// back what it is given and ends once its input is closed, the
    /// stand-in's interrupt -- started, started again while it runs,
    /// stopped, stopped again. Oracle:
    /// docs/boot/testd.md ("Asked on its line"): the ping is started inside
    /// the device's namespace towards the machine's address there, one echo
    /// a second, and its count said once it is ended; a second flow of the
    /// device, and a stop of none, said with why.
    #[test]
    fn a_flow_runs_inside_the_device_s_namespace_until_it_is_stopped_and_says_what_it_counted() {
        let asked = RefCell::new(Vec::new());
        // Boxed: the input's own type is bound to the borrow it was taken
        // by, which would outlive the process handed back.
        let input: RefCell<Option<Box<dyn std::io::Write + Send>>> = RefCell::new(None);
        let start = |argv: &[&str]| -> Result<Running, String> {
            asked.borrow_mut().push(argv.join(" "));
            let mut running = talk_to(&["cat"])?;
            if let Some(given) = running.input() {
                input.replace(Some(Box::new(given)));
            }
            Ok(running)
        };
        let interrupt = |_: u32| -> Result<(), String> {
            let mut given = input.take().ok_or("no input to close")?;
            given
                .write_all(SAID.as_bytes())
                .map_err(|error| atomos_error::said(&error))
        };
        let mut flows = Flows::default();
        let joined = the_sensor();
        assert_eq!(
            flows.started(sensor(), Ok(&joined), &start),
            "TESTD probed flow vpn sensor-hall"
        );
        assert_eq!(
            asked.borrow().as_slice(),
            ["ip netns exec device0 busybox ping -i 1 10.99.0.1"]
        );
        assert_eq!(
            flows.started(sensor(), Ok(&joined), &start),
            "TESTD probed flow vpn sensor-hall\ta flow of it runs already"
        );
        assert_eq!(asked.borrow().len(), 1, "a second ping started");
        assert_eq!(
            flows.stopped(&sensor(), &interrupt),
            "TESTD probed flowed vpn sensor-hall 5 0-1,4-4"
        );
        assert_eq!(
            flows.stopped(&sensor(), &interrupt),
            "TESTD probed flowed vpn sensor-hall\tno flow of it runs"
        );
    }

    /// Technique: fault injection -- a device the prober does not stand as,
    /// a ping that cannot be started, one that ends before it is stopped
    /// having counted nothing, one that cannot be interrupted, and a reader
    /// of it that ends in a panic. Oracle: docs/boot/testd.md ("Asked on its
    /// line"): each said after a tab, with why, and no flow left of it.
    #[test]
    fn a_flow_that_cannot_run_or_ends_uncounted_is_said_with_why() {
        let mut flows = Flows::default();
        let joined = the_sensor();
        let unstarted = |_: &[&str]| -> Result<Running, String> { Err("no ping".to_owned()) };
        assert_eq!(
            flows.started(
                sensor(),
                Err("the test was handed no file of it".to_owned()),
                &unstarted
            ),
            "TESTD probed flow vpn sensor-hall\tthe test was handed no file of it"
        );
        assert_eq!(
            flows.started(sensor(), Ok(&joined), &unstarted),
            "TESTD probed flow vpn sensor-hall\tno ping"
        );
        // A ping that ends at once, complaining, as BusyBox's does when a
        // send fails: `ls` of a path that is not there stands for it.
        let failing = |_: &[&str]| talk_to(&["ls", "/nonexistent/atomos-flow"]);
        let sent = |_: u32| -> Result<(), String> { Ok(()) };
        assert_eq!(
            flows.started(sensor(), Ok(&joined), &failing),
            "TESTD probed flow vpn sensor-hall"
        );
        let said = flows.stopped(&sensor(), &sent);
        assert!(
            said.starts_with(
                "TESTD probed flowed vpn sensor-hall\tthe ping said no count of the echoes it sent \
                 (exit status: 2): "
            ) && said.contains("/nonexistent/atomos-flow"),
            "{said}"
        );
        let refused = |_: u32| -> Result<(), String> { Err("not interrupted".to_owned()) };
        let waiting = |_: &[&str]| talk_to(&["cat"]);
        assert_eq!(
            flows.started(sensor(), Ok(&joined), &waiting),
            "TESTD probed flow vpn sensor-hall"
        );
        assert_eq!(
            flows.stopped(&sensor(), &refused),
            "TESTD probed flowed vpn sensor-hall\tnot interrupted"
        );
        assert_eq!(
            flows.stopped(&sensor(), &sent),
            "TESTD probed flowed vpn sensor-hall\tno flow of it runs"
        );
        // A reader that ended in a panic, where its ping ended by itself.
        let panicked = Flowing {
            running: talk_to(&["true"]).expect("true started"),
            said: std::thread::spawn(|| -> String { std::panic::resume_unwind(Box::new(())) }),
            answered: std::sync::mpsc::channel().1,
        };
        assert_eq!(
            ended(panicked, &sent),
            Err("the thread that read what the ping said ended in a panic".to_owned())
        );
    }

    /// What `awaited` asks of the sensor's flow: an answer to an echo from
    /// `from` on, within `within` seconds.
    fn awaiting(from: u32, within: u64) -> Awaited {
        Awaited {
            device: sensor(),
            from,
            within,
        }
    }

    /// Technique: scenario against a stand-in ping -- `cat`, which says
    /// back the replies it is given -- and the boundaries: an answer before
    /// the number asked for, none within no time, seconds past the clock,
    /// the ping ended, no flow. Oracle: docs/boot/testd.md ("Asked on its
    /// line"): the first answer numbered from the one asked for is said,
    /// `-` where none came within the seconds, and why after a tab where
    /// there is no answer to wait for; the flow runs on, and counts every
    /// answer when it is stopped.
    #[test]
    fn an_answer_is_awaited_from_a_number_on_while_the_flow_runs() {
        let input: RefCell<Option<Box<dyn std::io::Write + Send>>> = RefCell::new(None);
        let start = |_: &[&str]| -> Result<Running, String> {
            let mut running = talk_to(&["cat"])?;
            if let Some(given) = running.input() {
                input.replace(Some(Box::new(given)));
            }
            Ok(running)
        };
        let reply = |number: u32| {
            let mut given = input.borrow_mut();
            let given = given.as_mut().expect("the stand-in's input");
            writeln!(
                given,
                "64 bytes from 10.99.0.1: seq={number} ttl=64 time=0.9 ms"
            )
            .expect("a reply given");
            given.flush().expect("the reply handed on");
        };
        let patience = Timeout::Answer.duration().as_secs();
        let mut flows = Flows::default();
        assert_eq!(
            flows.awaited(&awaiting(0, 0)),
            "TESTD probed awaited vpn sensor-hall 0\tno flow of it runs"
        );
        let joined = the_sensor();
        flows.started(sensor(), Ok(&joined), &start);
        reply(3);
        reply(5);
        assert_eq!(
            flows.awaited(&awaiting(4, patience)),
            "TESTD probed awaited vpn sensor-hall 4 5"
        );
        assert_eq!(
            flows.awaited(&awaiting(9, 0)),
            "TESTD probed awaited vpn sensor-hall 9 -"
        );
        assert_eq!(
            flows.awaited(&awaiting(9, u64::MAX)),
            "TESTD probed awaited vpn sensor-hall 9\t18446744073709551615 seconds reach past \
             the clock"
        );
        reply(9);
        assert_eq!(
            flows.awaited(&awaiting(9, patience)),
            "TESTD probed awaited vpn sensor-hall 9 9"
        );
        // The stand-in ended as a ping that ends: its input closed.
        drop(input.take());
        assert_eq!(
            flows.awaited(&awaiting(10, patience)),
            "TESTD probed awaited vpn sensor-hall 10\tthe ping ended before an echo from 10 on \
             was answered"
        );
        let counted = |_: u32| -> Result<(), String> { Ok(()) };
        assert!(
            flows
                .stopped(&sensor(), &counted)
                .starts_with("TESTD probed flowed vpn sensor-hall\tthe ping said no count"),
            "a stand-in with no statistics counted"
        );
    }

    /// Technique: partition of the commands -- `flow` and `flowed` of a
    /// device the prober does not stand as, and one that is none of the
    /// flows' -- to a prober standing nowhere. Oracle: docs/boot/testd.md
    /// ("Asked on its line"): each of the two answered on a line of its own,
    /// with why after a tab; nothing said of any other.
    #[test]
    fn the_flows_answer_their_own_two_commands_and_say_nothing_of_another() {
        let (transcript, said) = crate::transcript::Transcript::kept();
        let prober = crate::probe::tests::standing_nowhere();
        let mut flows = Flows::default();
        flows.answer(&prober, Command::Flow(sensor()), &transcript);
        flows.answer(&prober, Command::Flowed(sensor()), &transcript);
        flows.answer(&prober, Command::Awaited(awaiting(0, 0)), &transcript);
        flows.answer(&prober, Command::Round, &transcript);
        assert_eq!(
            said(),
            "TESTD probed flow vpn sensor-hall\tno device handed\n\
             TESTD probed flowed vpn sensor-hall\tno flow of it runs\n\
             TESTD probed awaited vpn sensor-hall 0\tno flow of it runs\n"
        );
    }

    /// Technique: scenario on a real process -- `cat`, waiting on its
    /// input, interrupted -- and the boundaries of an id `Pid` does not
    /// take and of one it takes that no Linux process can have. Oracle:
    /// signal(7): `SIGINT`'s default action ends the process, which its
    /// status says. `cat` is given that action by `env --default-signal`: a
    /// process started in the background of a shell that controls no jobs
    /// -- as a build machine's runs are -- inherits `SIGINT` ignored, which
    /// would keep it running. It is interrupted once it said back a line it
    /// was given: `cat` then, not `env` before it, whose `SIGINT` is still
    /// that inherited one. proc(5): a process's id is below `pid_max`, which
    /// is at most 2^22; kill(2) refuses an id no process has (`ESRCH`).
    #[test]
    fn an_interrupt_ends_the_process_it_is_sent_to() {
        use std::io::Read as _;

        let mut running = talk_to(&["env", "--default-signal=INT", "cat"]).expect("cat started");
        let mut input = running.input().expect("its input");
        let mut output = running.output().expect("its output");
        input.write_all(b"here\n").expect("given a line");
        let (said_back, back) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut back = [0; 5];
            let _ = said_back.send(output.read_exact(&mut back).map(|()| back));
        });
        let back = back
            .recv_timeout(Timeout::Start.duration())
            .expect("the line said back in time")
            .expect("the line said back");
        assert_eq!(&back, b"here\n");
        interrupted(running.id()).expect("interrupted");
        let status = running.waited(Timeout::Answer.duration()).expect("ended");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(2)
        );
        assert_eq!(
            interrupted(u32::MAX),
            Err("4294967295 is no process's id".to_owned())
        );
        // An id `Pid` takes, but no Linux process can have: a process's id
        // is below `pid_max`, which is at most 2^22 (proc(5)). An id below
        // that may be a process's, which would be interrupted.
        let unanswered = interrupted(1 << 22);
        assert!(
            unanswered
                .as_ref()
                .is_err_and(|why| why.starts_with("the ping was not interrupted: ")),
            "{unanswered:?}"
        );
    }
}

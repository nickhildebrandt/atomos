// SPDX-License-Identifier: Apache-2.0

//! What the harness asks of a machine before it acts on a person's session
//! (decision 0263, amended 2026-12-24):
//!
//! - **The machine's mark.** A claim that starts the person's apps anew --
//!   `app-motion` and `click-after-drag` -- loses whatever is unsaved in
//!   them, a person's loss. It runs only on a machine its keeper marked a
//!   test machine, by the file [`MARK`]: the mark is the machine's own, laid
//!   once by whoever keeps it, and no word of the caller's makes a machine
//!   a test machine. A machine without it leaves the claim unmet.
//! - **A quiet seat.** A claim that injects input, or starts apps anew,
//!   acts in the session of whoever sits at the machine. Before it does,
//!   the harness watches every input device of the machine for [`QUIET`],
//!   the owner's thirty minutes, and acts only where none sent an event: a
//!   person's input is any event of any device but the harness's own -- a
//!   device on the virtual bus with the harness's vendor
//!   ([`atomos_session_driver::input::VENDOR`]) is the harness's, every other is a
//!   person's. One event ends the wait, and the claim is unmet, naming the
//!   device. The watch is an event -- the devices' descriptors polled
//!   together, the wait the thirty minutes -- never a poll of a clock.
//!   A device that cannot be watched leaves nothing proven, and the claim
//!   invalid. A device that goes away during the wait -- its node hung up
//!   -- sent no input and is watched no more; the devices watched are those
//!   there when the wait begins, and one plugged in during it is not among
//!   them (its first input is after the claim began).
//! - **What starts the apps anew and what acts in the session** is said by
//!   [`crate::command::Claim`] and [`crate::capture::Topic`].
//!   `cargo xtask machine` asks the same before it copies the program:
//!   the crate's `data/guards` holds the mark, the wait and both lists, and
//!   each side is held to it by a test of its own.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_session_driver::input::VENDOR;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::fs::{Mode, OFlags, open};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::machine::Machine;
use crate::record::{Record, Verdict};

/// The file whose presence marks a test machine: laid by the machine's
/// keeper, in the machine's state, which a reboot keeps.
pub const MARK: &str = "/var/lib/atomos-hardware-harness/test-machine";

/// How long no person's input must have come before the harness acts:
/// thirty minutes (the owner's rule for the test laptop, 2026-12-24).
pub const QUIET: Duration = Duration::from_mins(30);

/// The bus a virtual device is on (`BUS_VIRTUAL`), as sysfs says it.
const VIRTUAL_BUS: &str = "0006";

atomos_error::error! {
    /// Why the watch said nothing.
    #[derive(Debug)]
    pub enum Error {
        /// A device's node could not be opened.
        #[error("{node} could not be opened to be watched")]
        Unopened {
            /// The node.
            node: String,
            /// What the kernel answered.
            #[source]
            source: Errno,
        },
        /// The wait for the devices failed.
        #[error("the input devices could not be waited for")]
        Unwaited(#[source] Errno),
    }
}

/// An input device of the machine that is a person's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its node, `/dev/input/eventN`.
    pub node: String,
    /// Its name, as the kernel says it.
    pub name: String,
}

/// Every input device of `machine` but the harness's own: each event node
/// sysfs lists, its device's vendor and bus read from its `id`.
#[must_use]
pub fn people_s(machine: &Machine) -> Vec<Device> {
    let read = |path: String| machine.text(&path).map(|text| text.trim().to_owned());
    machine
        .names("/sys/class/input")
        .into_iter()
        .filter(|name| name.starts_with("event"))
        .filter_map(|name| {
            let device = format!("/sys/class/input/{name}/device");
            let harness = read(format!("{device}/id/vendor"))
                .is_ok_and(|vendor| vendor == format!("{VENDOR:04x}"))
                && read(format!("{device}/id/bustype")).is_ok_and(|bus| bus == VIRTUAL_BUS);
            (!harness).then(|| Device {
                node: format!("/dev/input/{name}"),
                name: read(format!("{device}/name")).unwrap_or_default(),
            })
        })
        .collect()
}

/// What watches the devices.
pub trait Watching {
    /// The first of `devices` to send an event within `within`, by its
    /// place among them; none where every one stayed still so long.
    ///
    /// # Errors
    ///
    /// [`Error`], where the devices could not be watched.
    fn first_event(&mut self, devices: &[Device], within: Duration)
    -> Result<Option<usize>, Error>;
}

/// The machine's own devices, watched through their nodes under its root.
#[derive(Debug)]
pub struct Nodes<'a> {
    machine: &'a Machine,
}

impl<'a> Nodes<'a> {
    /// The devices of `machine`.
    #[must_use]
    pub const fn of(machine: &'a Machine) -> Self {
        Self { machine }
    }
}

impl Watching for Nodes<'_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
    )]
    fn first_event(
        &mut self,
        devices: &[Device],
        within: Duration,
    ) -> Result<Option<usize>, Error> {
        if devices.is_empty() {
            return Ok(None);
        }
        let files = devices
            .iter()
            .map(|device| {
                let path: PathBuf = self.machine.path(&device.node);
                // Read-only and never read: an event node passes each event
                // to every reader, so watching takes nothing from the
                // compositor; not waiting, so that a node no device writes
                // yet is opened at once.
                open(
                    path.as_path(),
                    OFlags::RDONLY | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|source| Error::Unopened {
                    node: device.node.clone(),
                    source,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // An event node opened sees only what comes after: what a person
        // did before is not in it, and the wait is the stretch itself.
        let deadline = Instant::now().checked_add(within);
        // A device that went away -- a wireless mouse asleep, a keyboard
        // pulled out -- says so by a hang-up or an error, never as input:
        // it is watched no more, and the wait goes on for the rest.
        let mut watched: Vec<usize> = (0..files.len()).collect();
        let mut input = None;
        let mut ready = 1;
        // Until the time is up or a device sent input.
        while ready > 0 && input.is_none() {
            let left = deadline.map_or(within, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            let mut waited: Vec<PollFd<'_>> = watched
                .iter()
                .map(|at| PollFd::new(&files[*at], PollFlags::IN))
                .collect();
            // The stopping signals are blocked in every thread of a run
            // that acts in a session, and no other has a handler: nothing
            // interrupts the wait, and a failure is one.
            ready = poll(&mut waited, Some(&Timespec::from(left))).map_err(Error::Unwaited)?;
            input = waited
                .iter()
                .position(|descriptor| descriptor.revents().contains(PollFlags::IN))
                .map(|at| watched[at]);
            watched = watched
                .iter()
                .zip(&waited)
                .filter(|(_, descriptor)| descriptor.revents().is_empty())
                .map(|(at, _)| *at)
                .collect();
        }
        Ok(input)
    }
}

/// The record of `claim`, refused before it acted, with `verdict` and
/// `evidence`.
fn refused(claim: &str, verdict: Verdict, evidence: String) -> Record {
    Record {
        claim: claim.to_owned(),
        requirements: vec!["0263".to_owned()],
        verdict,
        measures: Vec::new(),
        evidence: vec![evidence],
    }
}

/// `claim` refused before it acts, or `None`: where it `starts_apps_anew`
/// on a machine no test machine's mark is on ([`unmarked`]); where it
/// `acts` in the person's session and the program could not take its
/// stopping signals ([`unprotected`]), or a person's input came within
/// [`QUIET`] ([`unquiet`]) -- in that order, the cheapest first, and the
/// wait last.
#[must_use]
pub fn refusal(
    claim: &str,
    machine: &Machine,
    starts_apps_anew: bool,
    acts: bool,
) -> Option<Record> {
    starts_apps_anew
        .then(|| unmarked(claim, machine))
        .flatten()
        .or_else(|| {
            acts.then(|| {
                unprotected(claim, crate::teardown::on_signals())
                    .or_else(|| unquiet(claim, machine, &mut Nodes::of(machine), QUIET))
            })
            .flatten()
        })
}

/// `claim` refused where the program could not take its stopping signals
/// (`taken`, [`crate::teardown::on_signals`]): a run that could not let go
/// of what it pressed when it is stopped does not act in a session --
/// invalid, made again.
#[must_use]
pub fn unprotected(claim: &str, taken: Result<(), Errno>) -> Option<Record> {
    taken.err().map(|error| {
        refused(
            claim,
            Verdict::Invalid,
            format!(
                "the program's stopping signals were not taken, so that a stopped run could not let go of what it pressed: {}",
                atomos_error::said(&error)
            ),
        )
    })
}

/// `claim` refused where `machine` carries no test machine's mark: unmet,
/// saying what the claim would lose a person.
#[must_use]
pub fn unmarked(claim: &str, machine: &Machine) -> Option<Record> {
    (!machine.path(MARK).exists()).then(|| {
        refused(
            claim,
            Verdict::Unmet,
            format!(
                "the machine carries no test machine's mark, {MARK}: {claim} starts its person's apps anew, which loses what is unsaved in them, and runs on a test machine alone"
            ),
        )
    })
}

/// `claim` refused unless no person's input came from any device of
/// `machine` for `within`, as `watching` watched them: unmet, naming the
/// device, where one did; invalid where they could not be watched.
#[must_use]
pub fn unquiet(
    claim: &str,
    machine: &Machine,
    watching: &mut impl Watching,
    within: Duration,
) -> Option<Record> {
    let devices = people_s(machine);
    match watching.first_event(&devices, within) {
        Ok(None) => None,
        Ok(Some(at)) => {
            let device = devices.get(at).map_or_else(String::new, |device| {
                format!("{} ({})", device.node, device.name)
            });
            Some(refused(
                claim,
                Verdict::Unmet,
                format!(
                    "a person's input came from {device} within the {} minutes the harness waits for none: {claim} was not run",
                    within.as_secs() / 60
                ),
            ))
        }
        Err(error) => Some(refused(
            claim,
            Verdict::Invalid,
            format!(
                "the input devices were not watched for a person's input: {}",
                atomos_error::said(&error)
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Device, Error, MARK, Nodes, QUIET, Watching, people_s, unmarked, unprotected, unquiet,
    };
    use crate::machine::Machine;
    use crate::record::Verdict;

    /// A watch that answers as it is told, and notes what it was asked.
    struct Told {
        answer: fn() -> Result<Option<usize>, Error>,
        asked: Vec<(Vec<String>, Duration)>,
    }

    impl Watching for Told {
        fn first_event(
            &mut self,
            devices: &[Device],
            within: Duration,
        ) -> Result<Option<usize>, Error> {
            self.asked.push((
                devices.iter().map(|device| device.node.clone()).collect(),
                within,
            ));
            (self.answer)()
        }
    }

    /// `name`'s device under `machine`'s sysfs, with `vendor` and `bus`.
    fn device(machine: &Machine, name: &str, vendor: &str, bus: &str, called: &str) {
        let device = machine.path(&format!("/sys/class/input/{name}/device"));
        std::fs::create_dir_all(device.join("id")).expect("laid out");
        std::fs::write(device.join("id/vendor"), format!("{vendor}\n")).expect("written");
        std::fs::write(device.join("id/bustype"), format!("{bus}\n")).expect("written");
        std::fs::write(device.join("name"), format!("{called}\n")).expect("written");
    }

    /// A machine with a person's touchpad, a person's virtual keyboard on
    /// the virtual bus of another vendor, the harness's own keyboard, and
    /// an input device that is no event node.
    fn machine() -> (tempfile::TempDir, Machine) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        device(&machine, "event10", "04f3", "0018", "ELAN touchpad");
        device(&machine, "event17", "1234", "0006", "a virtual keyboard");
        device(
            &machine,
            "event18",
            "a705",
            "0006",
            "atomos hardware harness keyboard",
        );
        std::fs::create_dir_all(machine.path("/sys/class/input/input3")).expect("laid out");
        (directory, machine)
    }

    /// Positive: every device but the harness's own is a person's -- a
    /// virtual device of another vendor among them.
    #[test]
    fn every_input_device_but_the_harness_s_is_a_person_s() {
        let (_directory, machine) = machine();
        assert_eq!(
            people_s(&machine),
            [
                Device {
                    node: "/dev/input/event10".to_owned(),
                    name: "ELAN touchpad".to_owned()
                },
                Device {
                    node: "/dev/input/event17".to_owned(),
                    name: "a virtual keyboard".to_owned()
                },
            ]
        );
    }

    /// A quiet seat lets the claim run, its devices watched for the owner's
    /// thirty minutes; an event of one refuses it, unmet, naming the
    /// device; a watch that failed proves nothing, and leaves it invalid.
    #[test]
    fn a_claim_runs_after_a_quiet_seat_alone() {
        let (_directory, machine) = machine();
        let mut quiet = Told {
            answer: || Ok(None),
            asked: Vec::new(),
        };
        assert_eq!(unquiet("app-motion", &machine, &mut quiet, QUIET), None);
        assert_eq!(
            quiet.asked,
            [(
                vec![
                    "/dev/input/event10".to_owned(),
                    "/dev/input/event17".to_owned()
                ],
                QUIET
            )]
        );
        assert_eq!(QUIET.as_secs(), 1_800);
        let mut touched = Told {
            answer: || Ok(Some(0)),
            asked: Vec::new(),
        };
        let record = unquiet("app-motion", &machine, &mut touched, QUIET).expect("refused");
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.claim, "app-motion");
        assert_eq!(
            record.evidence,
            [
                "a person's input came from /dev/input/event10 (ELAN touchpad) within the 30 minutes the harness waits for none: app-motion was not run"
            ]
        );
        let mut failed = Told {
            answer: || Err(Error::Unwaited(atomos_syscall_process::Errno::BADF)),
            asked: Vec::new(),
        };
        let record = unquiet("overview", &machine, &mut failed, QUIET).expect("refused");
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "the input devices were not watched for a person's input: the input devices could not be waited for: Bad file descriptor (os error 9)"
            ]
        );
    }

    /// The machine's own nodes watched: none to watch is quiet at once; a
    /// node that has something to read is an event, by its place; a node
    /// that is not there cannot be watched; and nodes that stay still are
    /// quiet when the time is up.
    #[test]
    fn the_machine_s_nodes_are_watched_for_an_event() {
        let (_directory, machine) = machine();
        let mut nodes = Nodes::of(&machine);
        assert_eq!(nodes.first_event(&[], QUIET).expect("watched"), None);
        let still = Device {
            node: "/dev/input/event10".to_owned(),
            name: "ELAN touchpad".to_owned(),
        };
        let moved = Device {
            node: "/dev/input/event17".to_owned(),
            name: "a virtual keyboard".to_owned(),
        };
        std::fs::create_dir_all(machine.path("/dev/input")).expect("laid out");
        // A FIFO no one writes stays still; a file always has something
        // to read.
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            machine.path(&still.node).as_path(),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        std::fs::write(machine.path(&moved.node), "an event").expect("written");
        assert_eq!(
            nodes
                .first_event(&[still.clone(), moved.clone()], Duration::ZERO)
                .expect("watched"),
            Some(1)
        );
        assert_eq!(
            nodes
                .first_event(std::slice::from_ref(&still), Duration::ZERO)
                .expect("watched"),
            None
        );
        let gone = Device {
            node: "/dev/input/event99".to_owned(),
            name: String::new(),
        };
        let unopened = nodes
            .first_event(&[still, gone], Duration::ZERO)
            .expect_err("not there");
        assert_eq!(
            unopened.to_string(),
            "/dev/input/event99 could not be opened to be watched"
        );
    }

    /// The mark, the wait and which claims act in the session or start the
    /// apps anew are the ones `data/guards` says, which the controller,
    /// `cargo xtask machine`, is held to as well.
    #[test]
    fn the_guards_are_the_ones_the_controller_is_held_to() {
        use crate::capture::Topic;
        use crate::command::Claim;

        let written = include_str!("../data/guards");
        let value = |name: &str| {
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
        };
        assert_eq!(value("mark"), Some(MARK));
        assert_eq!(
            value("quiet-minutes").and_then(|minutes| minutes.parse::<u64>().ok()),
            Some(QUIET.as_secs() / 60)
        );
        let words = |acts: fn(Claim) -> bool, captures: fn(Topic) -> bool| {
            Claim::ALL
                .into_iter()
                .filter(|claim| acts(*claim))
                .map(|claim| claim.word().to_owned())
                .chain(
                    Topic::ALL
                        .into_iter()
                        .filter(|topic| captures(*topic))
                        .map(Topic::claim),
                )
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            value("acting").map(str::to_owned),
            Some(words(
                Claim::acts_in_the_session,
                Topic::acts_in_the_session
            ))
        );
        assert_eq!(
            value("restarting").map(str::to_owned),
            Some(words(Claim::starts_apps_anew, Topic::acts_in_the_session))
        );
    }

    /// A device that goes away while it is watched -- its other end hung
    /// up, as a wireless mouse's node does when it sleeps -- is no person's
    /// input: it is watched no more, and an event of another device after
    /// it is the one said.
    #[test]
    fn a_device_that_goes_away_is_no_person_s_input() {
        use std::io::Write as _;

        let (_directory, machine) = machine();
        std::fs::create_dir_all(machine.path("/dev/input")).expect("laid out");
        let devices: Vec<Device> = ["event20", "event21"]
            .into_iter()
            .map(|name| Device {
                node: format!("/dev/input/{name}"),
                name: name.to_owned(),
            })
            .collect();
        for device in &devices {
            atomos_syscall::fs::mknodat(
                atomos_syscall::fs::CWD,
                machine.path(&device.node).as_path(),
                atomos_syscall::fs::FileType::Fifo,
                atomos_syscall::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .expect("a FIFO");
        }
        let (gone, typed) = (
            machine.path(&devices[0].node),
            machine.path(&devices[1].node),
        );
        // Each FIFO opened to write once the watch opened it to read: the
        // first hung up, then the second written.
        let writer = std::thread::spawn(move || {
            let open = |path| std::fs::OpenOptions::new().write(true).open(path);
            let gone = open(gone)?;
            let mut typed = open(typed)?;
            drop(gone);
            typed.write_all(b"a key")
        });
        let first = Nodes::of(&machine)
            .first_event(
                &devices,
                atomos_testkit::timeout::Timeout::Answer.duration(),
            )
            .expect("watched");
        assert_eq!(first, Some(1));
        writer.join().expect("the writer's end").expect("written");
    }

    /// A program that could not take its stopping signals acts in no
    /// session; one that took them does.
    #[test]
    fn a_run_that_could_not_be_stopped_cleanly_acts_in_no_session() {
        assert_eq!(unprotected("overview", Ok(())), None);
        let record =
            unprotected("overview", Err(atomos_syscall_process::Errno::AGAIN)).expect("refused");
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(
            record.evidence,
            [
                "the program's stopping signals were not taken, so that a stopped run could not let go of what it pressed: Resource temporarily unavailable (os error 11)"
            ]
        );
    }

    /// A machine without the mark leaves a claim that starts apps anew
    /// unmet, saying why; with it, the claim runs.
    #[test]
    fn only_a_marked_machine_has_its_apps_started_anew() {
        let (_directory, machine) = machine();
        let record = unmarked("app-motion", &machine).expect("refused");
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [
                "the machine carries no test machine's mark, /var/lib/atomos-hardware-harness/test-machine: app-motion starts its person's apps anew, which loses what is unsaved in them, and runs on a test machine alone"
            ]
        );
        let mark = machine.path(MARK);
        std::fs::create_dir_all(mark.parent().expect("a directory")).expect("laid out");
        std::fs::write(&mark, "the test laptop\n").expect("marked");
        assert_eq!(unmarked("app-motion", &machine), None);
    }
}

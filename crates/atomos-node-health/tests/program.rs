// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node-health` does as a program, and its watch driven by a
//! test over a sysfs of the test's own: it says its version; it refuses
//! words; started by systemd it says it is ready with its verdict and rests
//! while nothing changes; and over rounds it says each change once, tells
//! the verdict when it changes, and lists the monitors again when one
//! comes.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_journal::notify::{ALIVE, RESTING, Told};
use atomos_node_health::kernel::{self, Waiting, Wake};
use atomos_node_health::program::{Places, watch};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;

/// Verifies: REQ-OBSERVE-7. Technique: partition. Oracle: specification.
/// The program's one argument every atomos program takes; decision 0068.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-node-health"))
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-node-health"))
    );
}

/// Verifies: REQ-OBSERVE-7. Technique: partition. Oracle: specification.
/// Any word but `--version` is refused, with its usage and exit status 2.
#[test]
fn words_it_does_not_take_are_refused_with_its_usage() {
    for words in [&["watch"][..], &["--sysfs", "/tmp"][..]] {
        let out = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-node-health"))
            .args(words)
            .env_remove("JOURNAL_STREAM")
            .output()
            .expect("the program runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "<3>[node-health-words-refused] atomos-node-health: it is run as `atomos-node-health`, without words\n"
        );
    }
}

/// Verifies: REQ-OBSERVE-7, REQ-OBSERVE-392. Technique: scenario. Oracle:
/// observation.
/// The program as systemd starts it, told the socket to notify, its
/// runtime directory and a watchdog of 200 ms: its first datagram says it
/// is ready and its verdict, and with nothing due within half the
/// watchdog's time -- a build machine's sensors are read each minute, a
/// virtual one's never -- it says next that it rests. Alive before it, at
/// each half its first round outlasted, where that round is slow: a loaded
/// machine's, or one measured for coverage. The machine's own sysfs is
/// read, never written.
#[test]
fn started_by_systemd_it_says_it_is_ready_with_its_verdict_and_rests() {
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: the notification socket is named to the program by its path.
    let directory =
        atomos_testkit::shallow::directory("node-health").expect("a directory of the test's own");
    let path = directory.path().join("notify");
    let notify = UnixDatagram::bind(&path).expect("a socket");
    let mut child = atomos_testkit::run::command(env!("CARGO_BIN_EXE_atomos-node-health"))
        .env("NOTIFY_SOCKET", &path)
        .env("WATCHDOG_USEC", "200000")
        .env("RUNTIME_DIRECTORY", directory.path())
        .env_remove("JOURNAL_STREAM")
        .spawn()
        .expect("started");
    // What it tells until it rests, read before anything is asserted, so
    // that a test that fails still ends the program it started.
    let mut words = Vec::new();
    while words.len() < WORDS_AT_MOST
        && let Some(said) = told(&notify)
    {
        let rests = said == RESTING;
        words.push(said);
        if rests {
            break;
        }
    }
    child.kill().expect("ended");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Answer).expect("waited for"),
        "it ends once killed"
    );
    child.wait().expect("reaped");
    let (first, after) = words.split_first().expect("told something");
    let lines: Vec<&str> = first.lines().collect();
    assert_eq!(lines.first(), Some(&"READY=1"), "{first}");
    assert!(
        lines.get(1).is_some_and(|line| line.starts_with("STATUS=")),
        "{first}"
    );
    assert_eq!(lines.len(), 2, "{first}");
    let (rest, alive) = after.split_last().expect("told more");
    assert_eq!(rest, RESTING, "{words:?}");
    assert!(alive.iter().all(|said| said == ALIVE), "{words:?}");
}

/// How many datagrams the test reads at the most: a program that says it
/// is alive and never rests fails it instead of holding it.
const WORDS_AT_MOST: usize = 64;

/// The next datagram `notify` is told, as text; none where nothing is told
/// within [`Timeout::Start`], waited for by `poll(2)`, so that a program
/// that tells nothing fails the test instead of holding it.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn told(notify: &UnixDatagram) -> Option<String> {
    let mut asked = [PollFd::new(notify, PollFlags::IN)];
    let ready = atomos_syscall::io::retry_on_intr(|| {
        atomos_syscall::event::poll(&mut asked, Some(&Timespec::from(Timeout::Start.duration())))
    })
    .expect("waited for");
    let mut heard = [0_u8; 512];
    let length = (ready == 1).then(|| notify.recv(&mut heard).expect("received"))?;
    heard
        .get(..length)
        .map(|said| String::from_utf8_lossy(said).into_owned())
}

/// A sysfs of the test's own, laid out as the kernel lays out a machine's
/// monitors and memory controllers.
struct Machine {
    directory: tempfile::TempDir,
}

impl Machine {
    /// A machine with a processor's monitor, a board's and a controller.
    fn new() -> Self {
        let machine = Self {
            directory: tempfile::tempdir().expect("a directory"),
        };
        for (path, contents) in [
            ("class/hwmon/hwmon0/name", "k10temp\n"),
            ("class/hwmon/hwmon0/temp1_input", "45000\n"),
            ("class/hwmon/hwmon0/temp1_crit", "90000\n"),
            ("class/hwmon/hwmon0/temp1_label", "Tctl\n"),
            ("class/hwmon/hwmon1/name", "nct6775\n"),
            ("class/hwmon/hwmon1/fan1_alarm", "0\n"),
            ("devices/system/edac/mc/mc0/ce_count", "0\n"),
            ("devices/system/edac/mc/mc0/ue_count", "0\n"),
        ] {
            machine.put(path, contents);
        }
        machine
    }

    /// Its root.
    fn root(&self) -> PathBuf {
        self.directory.path().to_owned()
    }

    /// `contents` written at `path`.
    fn put(&self, path: &str, contents: &str) {
        let file = self.directory.path().join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, contents).expect("written");
    }
}

/// One wait of the test's: what it changes of the machine before it wakes
/// the watch, and what it wakes it with -- none ends the watch.
type Step = (Box<dyn Fn(&Path)>, Option<Wake>);

/// The waits of a test, in turn, and what the watch asked of them, on a
/// clock of the test's own: a wait woken with nothing moves it by the
/// whole of its longest where it has one, as a wait that ran out; any
/// other moves it not.
struct Scripted {
    root: PathBuf,
    steps: VecDeque<Step>,
    /// The moment now.
    clock: Instant,
    /// The periods it was paced with.
    paced: Rc<RefCell<Vec<Option<Duration>>>>,
    /// How many alarms each wait was handed, and with what.
    held: Rc<RefCell<Vec<Handed>>>,
}

/// What one wait was handed: how many alarms, and the longest it may wait.
type Handed = (usize, Option<Duration>);

impl Waiting for Scripted {
    fn pace(&mut self, period: Option<Duration>) -> Result<(), kernel::Error> {
        self.paced.borrow_mut().push(period);
        Ok(())
    }

    fn wait(
        &mut self,
        alarms: &[(std::os::fd::BorrowedFd<'_>, PollFlags)],
        longest: Option<Duration>,
    ) -> Result<Wake, kernel::Error> {
        assert!(alarms.iter().all(|(_, events)| *events == kernel::NOTIFIED));
        self.held.borrow_mut().push((alarms.len(), longest));
        let (change, wake) = self.steps.pop_front().expect("a step for every wait");
        change(&self.root);
        // The clock moves as the wake says: to the bound where the wait
        // ran out, by the timer's period where it brought the round.
        if wake == Some(Wake::default())
            && let Some(longest) = longest
        {
            self.clock += longest;
        }
        if wake == Some(ROUND)
            && let Some(Some(period)) = self.paced.borrow().last()
        {
            self.clock += *period;
        }
        wake.ok_or(kernel::Error::Wait(Errno::BADF))
    }

    fn now(&self) -> Instant {
        self.clock
    }
}

/// A step that writes `contents` at `path` and wakes the watch with
/// `wake`.
fn writes(path: &'static str, contents: &'static str, wake: Wake) -> Step {
    (
        Box::new(move |root: &Path| {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, contents).expect("written");
        }),
        Some(wake),
    )
}

/// A round due.
const ROUND: Wake = Wake {
    round: true,
    listing: false,
};

/// Verifies: REQ-OBSERVE-1, REQ-OBSERVE-2, REQ-OBSERVE-3, REQ-OBSERVE-5, REQ-OBSERVE-7. Technique: scenario. Oracle: specification.
/// The watch over rounds: ready with its verdict after the first; a fan's
/// alarm said once, and nothing in a round where nothing changed; the fan
/// back, a processor past its mark and corrected errors in one round, each
/// said; a monitor that came listed again and its alarm held and said; the
/// wait failing ends the watch with the failure. Its timer's rounds come
/// within half the watchdog's time: it never rests, and says it is alive
/// before each wait whose round would come past the half, never woken for
/// the watchdog. Every wait is handed the alarms held, and half the
/// watchdog's time.
#[test]
fn each_change_is_said_once_and_the_verdict_told_when_it_changes() {
    let machine = Machine::new();
    let paced = Rc::new(RefCell::new(Vec::new()));
    let held = Rc::new(RefCell::new(Vec::new()));
    let mut waiting = Scripted {
        root: machine.root(),
        steps: VecDeque::from([
            writes("class/hwmon/hwmon1/fan1_alarm", "1\n", ROUND),
            writes("class/hwmon/hwmon1/name", "nct6775\n", ROUND),
            writes("class/hwmon/hwmon1/name", "nct6775\n", ROUND),
            (
                Box::new(|root: &Path| {
                    std::fs::write(root.join("class/hwmon/hwmon1/fan1_alarm"), "0\n")
                        .expect("written");
                    std::fs::write(root.join("class/hwmon/hwmon0/temp1_input"), "95000\n")
                        .expect("written");
                    std::fs::write(root.join("devices/system/edac/mc/mc0/ce_count"), "2\n")
                        .expect("written");
                }) as Box<dyn Fn(&Path)>,
                Some(ROUND),
            ),
            writes(
                "class/hwmon/hwmon2/in0_alarm",
                "1\n",
                Wake {
                    round: false,
                    listing: true,
                },
            ),
            (Box::new(|_: &Path| {}), None),
        ]),
        paced: Rc::clone(&paced),
        held: Rc::clone(&held),
        clock: Instant::now(),
    };
    let mut journal: Vec<u8> = Vec::new();
    let mut heard = Told::watched(Duration::from_secs(180));
    let ended = watch(
        &Places {
            sysfs: machine.root(),
            kept: None,
        },
        &mut waiting,
        &mut journal,
        &mut heard,
    );
    let Err(ended) = ended;
    assert_eq!(
        ended.to_string(),
        "the kernel's announcements and the alarms could not be waited for"
    );
    let said = String::from_utf8(journal).expect("text");
    assert_eq!(
        said.lines().collect::<Vec<_>>(),
        [
            "<2>[fan-alarm] atomos-node-health: nct6775, fan 1: its driver raised a critical alarm",
            "<2>[temperature-high] atomos-node-health: k10temp, Tctl: 95 degrees Celsius, at or past its critical mark of 90 degrees Celsius",
            "<5>[sensor-within-limit] atomos-node-health: nct6775, fan 1 is within its limit again",
            "<4>[memory-errors-corrected] atomos-node-health: mc0: 2 more corrected memory errors, 2 in all",
            "<4>[voltage-alarm] atomos-node-health: an unnamed chip, voltage 0: its driver raised an alarm",
        ]
    );
    assert_eq!(
        heard.states(),
        [
            "READY=1\nSTATUS=No sensor past a critical limit, none past another; no memory error counted",
            "STATUS=1 sensor past a critical limit, none past another; no memory error counted",
            ALIVE,
            ALIVE,
            ALIVE,
            "STATUS=1 sensor past a critical limit, none past another; 2 corrected and 0 uncorrected memory errors counted",
            ALIVE,
            "STATUS=1 sensor past a critical limit, 1 past another; 2 corrected and 0 uncorrected memory errors counted",
        ]
    );
    // Paced once: the machine has sensors and a controller.
    assert_eq!(*paced.borrow(), [Some(Duration::from_mins(1))]);
    // One alarm held until the third monitor came; half the watchdog's
    // time each wait.
    let half = Some(Duration::from_secs(90));
    assert_eq!(
        *held.borrow(),
        [
            (1, half),
            (1, half),
            (1, half),
            (1, half),
            (1, half),
            (2, half)
        ]
    );
}

/// Verifies: REQ-OBSERVE-5, REQ-OBSERVE-368. Technique: partition. Oracle: specification.
/// A machine with neither a sensor nor a controller -- a virtual one --
/// disarms the timer, and a controller that comes arms it; a monitor's
/// directory that cannot be listed ends the watch with what it could not
/// read. Run without a watchdog, it tells systemd it is ready and its
/// verdict once, and nothing in the rounds whose verdict is the same.
#[test]
fn a_machine_without_sensors_runs_no_timer_until_one_comes() {
    let directory = tempfile::tempdir().expect("a directory");
    let paced = Rc::new(RefCell::new(Vec::new()));
    let mut waiting = Scripted {
        root: directory.path().to_owned(),
        steps: VecDeque::from([
            writes(
                "devices/system/edac/mc/mc0/ce_count",
                "0\n",
                Wake {
                    round: true,
                    listing: true,
                },
            ),
            writes("devices/system/edac/mc/mc0/ue_count", "0\n", ROUND),
            (Box::new(|_: &Path| {}), Some(Wake::default())),
            (Box::new(|_: &Path| {}), Some(ROUND)),
            writes(
                "class/hwmon/hwmon0",
                "",
                Wake {
                    round: false,
                    listing: true,
                },
            ),
        ]),
        paced: Rc::clone(&paced),
        held: Rc::new(RefCell::new(Vec::new())),
        clock: Instant::now(),
    };
    let mut journal: Vec<u8> = Vec::new();
    let mut heard = Told::default();
    let Err(ended) = watch(
        &Places {
            sysfs: directory.path().to_owned(),
            kept: None,
        },
        &mut waiting,
        &mut journal,
        &mut heard,
    );
    let said = atomos_error::said(&ended);
    assert!(said.contains("hwmon0 cannot be read"), "{said}");
    // A controller whose counts cannot be read yet is said unread, never
    // well, and said again once they can be read.
    assert_eq!(
        String::from_utf8(journal)
            .expect("text")
            .lines()
            .collect::<Vec<_>>(),
        [
            "<4>[memory-error-counts-unread] atomos-node-health: mc0: its error counts cannot be read",
            "<5>[memory-error-counts-read-again] atomos-node-health: mc0: its error counts can be read again",
        ]
    );
    assert_eq!(*paced.borrow(), [None, Some(Duration::from_mins(1))]);
    // Without a watchdog, nothing is told of a wait without a round.
    assert_eq!(
        heard.states(),
        [
            "READY=1\nSTATUS=No sensor past a critical limit, none past another; no memory error counted",
            "STATUS=No sensor past a critical limit, none past another; 1 memory controller unread",
            "STATUS=No sensor past a critical limit, none past another; no memory error counted",
        ]
    );
}

/// The watch over `machine`, keeping its moment at `kept`, through
/// `steps`: what it said, and what it told systemd.
fn watched(machine: &Machine, kept: &Path, steps: Vec<Step>) -> (Vec<String>, Vec<String>) {
    let mut waiting = Scripted {
        root: machine.root(),
        steps: steps.into(),
        paced: Rc::new(RefCell::new(Vec::new())),
        held: Rc::new(RefCell::new(Vec::new())),
        clock: Instant::now(),
    };
    let mut journal: Vec<u8> = Vec::new();
    let mut heard = Told::default();
    let Err(ended) = watch(
        &Places {
            sysfs: machine.root(),
            kept: Some(kept.to_owned()),
        },
        &mut waiting,
        &mut journal,
        &mut heard,
    );
    assert_eq!(
        ended.to_string(),
        "the kernel's announcements and the alarms could not be waited for"
    );
    let said = String::from_utf8(journal).expect("text");
    (said.lines().map(str::to_owned).collect(), heard.states())
}

/// The step that ends a watch.
fn ending() -> Step {
    (Box::new(|_: &Path| {}), None)
}

/// Verifies: REQ-OBSERVE-367. Technique: scenario. Oracle: specification.
/// The watch restarted, as systemd restarts its unit, keeps its last
/// moment in its runtime directory: the restarted watch says nothing it
/// said, tells systemd it is ready with the verdict that stands, and says
/// what changed while it was down. A kept moment that cannot be read is
/// said, and counts as none: what stands is said anew.
#[test]
fn a_restart_says_nothing_again_and_a_moment_unreadable_is_said() {
    let machine = Machine::new();
    let directory = tempfile::tempdir().expect("a directory");
    let kept = directory.path().join("observed");
    let fan =
        "<2>[fan-alarm] atomos-node-health: nct6775, fan 1: its driver raised a critical alarm";
    let (said, _) = watched(
        &machine,
        &kept,
        vec![
            writes("class/hwmon/hwmon1/fan1_alarm", "1\n", ROUND),
            ending(),
        ],
    );
    assert_eq!(said, [fan]);
    let (said, told) = watched(&machine, &kept, vec![ending()]);
    assert_eq!(said, [""; 0]);
    assert_eq!(
        told,
        [
            "READY=1\nSTATUS=1 sensor past a critical limit, none past another; no memory error counted"
        ]
    );
    machine.put("devices/system/edac/mc/mc0/ce_count", "1\n");
    let (said, _) = watched(&machine, &kept, vec![ending()]);
    assert_eq!(
        said,
        [
            "<4>[memory-errors-corrected] atomos-node-health: mc0: 1 more corrected memory error, 1 in all"
        ]
    );
    std::fs::write(&kept, "monitor\n").expect("written");
    let (said, _) = watched(&machine, &kept, vec![ending()]);
    assert_eq!(
        said,
        [
            format!(
                "<4>[node-health-moment-unread] atomos-node-health: the moment kept at {} cannot be read, and what stands is said anew: it is not what the watch writes",
                kept.display()
            ),
            fan.to_owned(),
            "<4>[memory-errors-corrected] atomos-node-health: mc0: 1 more corrected memory error, 1 in all".to_owned(),
        ]
    );
}

/// Verifies: REQ-OBSERVE-367. Technique: partition. Oracle: specification.
/// A moment that cannot be kept is said once, however often it fails, and
/// the watch goes on watching: a restart then says what stands anew.
#[test]
fn a_moment_that_cannot_be_kept_is_said_once() {
    let machine = Machine::new();
    let directory = tempfile::tempdir().expect("a directory");
    let kept = directory.path().join("gone").join("observed");
    let (said, _) = watched(
        &machine,
        &kept,
        vec![
            writes("class/hwmon/hwmon1/fan1_alarm", "1\n", ROUND),
            writes("class/hwmon/hwmon1/fan1_alarm", "0\n", ROUND),
            ending(),
        ],
    );
    let unkept = said
        .iter()
        .filter(|line| line.contains("the moment cannot be kept at"))
        .count();
    assert_eq!(unkept, 1, "{said:#?}");
    assert!(
        said[0].starts_with(&format!(
            "<4>[node-health-moment-not-kept] atomos-node-health: the moment cannot be kept at {}, and a restart says what stands anew: ",
            kept.display()
        )),
        "{said:#?}"
    );
    assert!(
        said.iter().any(|line| line.starts_with("<2>[fan-alarm] ")),
        "the watch went on watching: {said:#?}"
    );
}

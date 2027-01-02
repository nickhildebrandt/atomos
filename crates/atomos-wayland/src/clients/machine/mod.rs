// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What the machine took of the dispatching thread's processor time: the
//! part of a thread's clock that no client's requests used, and that no
//! client is charged for.
//!
//! The kernel's clock of a thread (`CLOCK_THREAD_CPUTIME_ID`) counts the
//! time the thread was the one on its processor. Two things count there
//! that are not the thread's work for a client, each measured where it
//! showed (porting record F-14):
//!
//! - **Memory stalls.** A thread that faults on a page the kernel reclaimed
//!   reads it back and, where its control group is at its bound, reclaims
//!   others first: the kernel's work, on the thread's clock. In the
//!   desktop's QEMU test a client's dispatch of two small requests read
//!   286 ms on the clock, 250 ms of it in the kernel, with 331 major faults,
//!   while the compositor's control group stalled on memory for 599 ms. The
//!   kernel's pressure stall information says how long the control group's
//!   tasks stalled (`memory.pressure`, the line `some`); that is time in
//!   which some task waited, asleep for a page read back as well as
//!   reclaiming, so what is left out of a thread's clock is the stall no
//!   longer than the time the thread itself spent in the kernel meanwhile
//!   (its `stat`): a client's own work, its requests parsed and handled, is
//!   the thread's time outside the kernel, and stays charged however much
//!   the machine stalls.
//! - **The hypervisor's time.** A virtual processor the host does not run
//!   stops, and the guest's clock goes on; without
//!   `CONFIG_PARAVIRT_TIME_ACCOUNTING`, which Debian's kernels leave unset,
//!   the time it was stopped counts on the clock of the thread that was on
//!   it. The guest's kernel counts that time, the processor's *steal*, in
//!   `/proc/stat`, in ticks of 10 ms. Interrupts count on the thread's clock
//!   as well -- `CONFIG_IRQ_TIME_ACCOUNTING` is unset there too -- but the
//!   kernel then only samples them at its ticks, which is no measure; they
//!   are a small part, and stay charged.
//!
//! A [`Sample`] is both at one moment, for one thread: the stall of the
//! process's control group, the thread's time in the kernel and the
//! processor it was last on, and the steal of each processor. What two
//! samples of a thread differ by is what the machine took between them:
//! the steal of each processor the thread was seen on -- at a sample, an
//! `Observation` keeps them -- and never of the others, whose time was
//! never on its clock; and the stall, no longer than the thread's time in
//! the kernel. A processor's steal while the thread was elsewhere counts
//! too, so a client may be charged less than it used, never for the steal
//! of a processor it was seen on; the steal of a processor the thread ran
//! on only between two samples is missed. A holder's samples are taken as
//! its watch begins and at each dispatch that takes its window past the
//! budget: apart by the time its window grew from the judged part to the
//! budget, and what other holders' dispatches took meanwhile.
//!
//! A source the machine does not have -- a kernel without pressure stall
//! information, a `/proc` the process does not see -- counts nothing:
//! [`Machine::said`] says which are measured. On an image the compositor
//! runs under the services' hardening baseline, whose `ProcSubset=pid`
//! hides `/proc/stat`; its manager opens the file for it before the walls
//! stand and hands it in by the name [`PROCESSORS_HANDED`]
//! (`OpenFile=/proc/stat:processors:read-only`, the coordinator's ruling of
//! 2026-12-29 on F-14: `ProcSubset=pid` is not lifted), and the file is
//! read again from its start at each sample. Reading `/proc/stat` takes
//! some microseconds a processor -- a sample some 180 us on 64 processors
//! in a build for release, measured 2026-12-30, more than a dispatch of one
//! read of small requests --, so a sample is taken only where a holder's
//! watch begins and where its window passed the budget, never for every
//! dispatch.

pub mod group;
pub mod processors;
pub mod stall;
pub mod task;

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use atomos_syscall_process::process::Pid;

atomos_error::error! {
    /// A file of the machine's times that does not say them as the kernel
    /// writes it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The file is not as the kernel writes it.
        #[error("{file} is not as the kernel writes it: {why}")]
        Malformed {
            /// The file.
            file: &'static str,
            /// What is wrong with it.
            why: &'static str,
        },
    }
}

/// Where the machine's times are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// `/proc/stat`, or the file a test writes in its stead, kept open.
    processors: Option<Processors>,
    /// The directory of the process's threads, `/proc/self/task`.
    tasks: PathBuf,
    /// The control group's `memory.pressure`.
    stall: Option<PathBuf>,
}

/// The machine's times at one moment, as one thread sees them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sample {
    /// The time the hypervisor kept each processor stopped, by its number;
    /// empty where `/proc/stat` was not read.
    stolen: Vec<Duration>,
    /// The thread's time in the kernel and its processor, where its `stat`
    /// was read.
    thread: Option<task::Thread>,
    /// The time the control group's tasks stalled on memory, where it was
    /// read.
    stalled: Option<Duration>,
}

/// The processors' times, open: read again from its start at each sample,
/// so that a file its manager opened for it before its walls stood is read
/// as one opened now.
#[derive(Debug, Clone)]
struct Processors {
    /// The file.
    file: Arc<File>,
    /// Where it is, as [`Machine::said`] names it.
    at: PathBuf,
}

/// Two are the same where they name the same file: the open files' own
/// numbers say nothing of the machine.
impl PartialEq for Processors {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}

impl Eq for Processors {}

/// The machine's `/proc/stat`.
pub const PROCESSORS: &str = "/proc/stat";

/// The name the compositor's manager hands it [`PROCESSORS`] under, opened
/// before its walls stand (`OpenFile=`, `LISTEN_FDNAMES`).
pub const PROCESSORS_HANDED: &str = "processors";

/// The most a file of the processors' times may hold: `/proc/stat` of
/// Linux's most processors, 8,192 lines of some hundred bytes, below it.
const LARGEST: usize = 4 << 20;

/// The first read of the processors' times: what `/proc/stat` holds on
/// some hundred processors. A read that fills it is taken again, twice as
/// large, from the start: the kernel writes the file whole at each read
/// from its start, so a second read that went on would join two moments.
const FIRST_READ: usize = 16 << 10;

/// The directory of the process's threads.
const TASKS: &str = "/proc/self/task";

/// The control group of the process, as the kernel says it.
const GROUP: &str = "/proc/self/cgroup";

/// Where the control groups are.
const GROUPS: &str = "/sys/fs/cgroup";

impl Machine {
    /// The machine this process runs on: each source kept where it could
    /// be read once.
    #[must_use]
    pub fn of_this_process() -> Self {
        Self::of_this_process_handed(None)
    }

    /// The machine this process runs on, its processors' times read from
    /// `handed`, the file its manager opened for it as [`PROCESSORS`]
    /// ([`PROCESSORS_HANDED`]), where it was handed one, else from
    /// [`PROCESSORS`] opened here: each source kept where it could be read
    /// once.
    #[must_use]
    pub fn of_this_process_handed(handed: Option<File>) -> Self {
        let stall = std::fs::read(GROUP)
            .ok()
            .and_then(|written| group::read(&written).ok())
            .map(|group| Path::new(GROUPS).join(group).join("memory.pressure"));
        let processors = handed.or_else(|| File::open(PROCESSORS).ok());
        Self::opened(
            processors.map(|file| (file, PathBuf::from(PROCESSORS))),
            PathBuf::from(TASKS),
            stall,
        )
    }

    /// The machine whose processors' steal `processors` says as
    /// `/proc/stat` does, whose threads' directories are in `tasks`, and
    /// whose control group's stalls `stall` says: each source kept where it
    /// could be read once.
    #[must_use]
    pub fn at(processors: PathBuf, tasks: PathBuf, stall: Option<PathBuf>) -> Self {
        let opened = File::open(&processors).ok().map(|file| (file, processors));
        Self::opened(opened, tasks, stall)
    }

    /// The machine whose processors' steal the file `processors` opened at
    /// its path says, whose threads' directories are in `tasks`, and whose
    /// control group's stalls `stall` says: each source kept where it could
    /// be read once.
    fn opened(processors: Option<(File, PathBuf)>, tasks: PathBuf, stall: Option<PathBuf>) -> Self {
        let processors = processors
            .filter(|(file, _)| {
                whole(file).is_some_and(|written| processors::read(&written).is_ok())
            })
            .map(|(file, at)| Processors {
                file: Arc::new(file),
                at,
            });
        let stall = stall
            .filter(|path| std::fs::read(path).is_ok_and(|written| stall::read(&written).is_ok()));
        Self {
            processors,
            tasks,
            stall,
        }
    }

    /// The machine's times now, as `thread` of this process sees them.
    /// What cannot be read counts nothing.
    #[must_use]
    pub fn sample(&self, thread: Pid) -> Sample {
        let stolen = self
            .processors
            .as_ref()
            .and_then(|processors| whole(&processors.file))
            .and_then(|written| processors::read(&written).ok())
            .unwrap_or_default();
        let task = self
            .tasks
            .join(thread.as_raw_nonzero().to_string())
            .join("stat");
        let thread = std::fs::read(task)
            .ok()
            .and_then(|written| task::read(&written).ok());
        let stalled = self
            .stall
            .as_deref()
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|written| stall::read(&written).ok());
        Sample {
            stolen,
            thread,
            stalled,
        }
    }

    /// The file the processors' steal is read from, where it is measured.
    #[must_use]
    pub fn steal_from(&self) -> Option<&Path> {
        self.processors
            .as_ref()
            .map(|processors| processors.at.as_path())
    }

    /// The control group's `memory.pressure` its stalls are read from,
    /// where they are measured.
    #[must_use]
    pub fn stalls_from(&self) -> Option<&Path> {
        self.stall.as_deref()
    }

    /// What the dispatch budget leaves out, as the compositor says it at
    /// its start.
    #[must_use]
    pub fn said(&self) -> String {
        let measured = |source: Option<&Path>, what: &str| {
            source.map_or_else(
                || format!("{what} not measured here"),
                |path| format!("{what} from {}", path.display()),
            )
        };
        format!(
            "a client is charged only the processor time its requests used: the hypervisor's time \
             left out, {}; memory stalls left out as far as the thread spent them in the kernel, \
             {}",
            measured(self.steal_from(), "the processors' steal"),
            measured(self.stalls_from(), "the control group's stalls")
        )
    }
}

impl Sample {
    /// The processor the thread was last on, where that was read: one an
    /// [`Observation`] keeps among those the thread was seen on.
    fn on(&self) -> Option<usize> {
        self.thread.map(|thread| thread.processor)
    }

    /// What the machine took of the thread's clock since `earlier`, a
    /// sample of the same thread: the steal of the processors in `seen`,
    /// those the thread was seen on, and the control group's stall no
    /// longer than the thread's time in the kernel meanwhile.
    fn taken_since(&self, earlier: &Self, seen: &[usize]) -> Duration {
        let stalled = match (self.stalled, earlier.stalled, self.thread, earlier.thread) {
            (Some(now), Some(then), Some(thread), Some(before)) => now
                .saturating_sub(then)
                .min(thread.system.saturating_sub(before.system)),
            _ => Duration::ZERO,
        };
        seen.iter()
            .enumerate()
            // Each processor once, however often it is named.
            .filter(|(at, processor)| !seen.iter().take(*at).any(|earlier| earlier == *processor))
            .filter_map(|(_, processor)| {
                let now = self.stolen.get(*processor)?;
                let then = earlier.stolen.get(*processor)?;
                Some(now.saturating_sub(*then))
            })
            .fold(stalled, Duration::saturating_add)
    }
}

/// One thread observed from a first sample of it on: what the machine took
/// of its clock since, measured against that sample whole, so that neither
/// the ticks of `/proc/stat` nor those of the thread's time in the kernel
/// are rounded once a sample; and the processors the thread was seen on at
/// any sample, each counted whole since, so that no processor's steal is
/// counted twice. A holder's window watched near its budget
/// judges its dispatches by one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observation {
    /// The machine's times at the first sample.
    first: Sample,
    /// The processors the thread was seen on since, each once.
    seen: Vec<usize>,
}

impl Observation {
    /// An observation that begins with `first`, the thread seen on the
    /// processor it says.
    #[must_use]
    pub(crate) fn new(first: Sample) -> Self {
        Self {
            seen: first.on().into_iter().collect(),
            first,
        }
    }

    /// What the machine took of the thread's clock between the first
    /// sample and `now`, a later sample of the same thread, the processor
    /// `now` says counted from here on among those the thread was seen on.
    pub(crate) fn taken(&mut self, now: &Sample) -> Duration {
        if let Some(on) = now.on().filter(|on| !self.seen.contains(on)) {
            self.seen.push(on);
        }
        now.taken_since(&self.first, &self.seen)
    }
}

/// The file of the processors' times `inherited` holds by the name
/// [`PROCESSORS_HANDED`], taken out of it: the descriptors systemd handed in
/// at the start, each with its name.
#[must_use]
pub fn processors_handed(inherited: &mut Vec<(String, OwnedFd)>) -> Option<File> {
    let at = inherited
        .iter()
        .position(|(name, _)| name == PROCESSORS_HANDED)?;
    Some(File::from(inherited.remove(at).1))
}

/// What `file` holds, read whole from its start in one read; nothing where
/// it does not read or holds more than [`LARGEST`].
fn whole(file: &File) -> Option<Vec<u8>> {
    let mut size = FIRST_READ;
    loop {
        let mut written = vec![0; size];
        let read = file.read_at(&mut written, 0).ok()?;
        if read < size {
            written.truncate(read);
            return Some(written);
        }
        size = size.checked_mul(2).filter(|size| *size <= LARGEST)?;
    }
}

/// A count as the kernel writes one: decimal digits alone.
fn count(word: &[u8]) -> Option<u64> {
    if word.is_empty() || !word.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(word).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::path::Path;
    use std::time::Duration;

    use atomos_syscall_process::process::Pid;

    use super::task::Thread;
    use super::{
        FIRST_READ, LARGEST, Machine, Observation, PROCESSORS, PROCESSORS_HANDED, Sample,
        processors_handed,
    };

    /// The calling thread.
    fn own() -> Pid {
        atomos_syscall::thread::gettid().expect("own")
    }

    /// A sample of steal and stall in milliseconds, of a thread with
    /// `system` milliseconds in the kernel on `processor`.
    fn sample(stolen: &[u64], thread: Option<(u64, usize)>, stalled: Option<u64>) -> Sample {
        Sample {
            stolen: stolen.iter().copied().map(Duration::from_millis).collect(),
            thread: thread.map(|(system, processor)| Thread {
                system: Duration::from_millis(system),
                processor,
            }),
            stalled: stalled.map(Duration::from_millis),
        }
    }

    #[test]
    fn a_machine_s_times_are_read_from_its_files_and_said_where_from() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let thread = own();
        let task = at.join("task").join(thread.as_raw_nonzero().to_string());
        std::fs::create_dir_all(&task).expect("made");
        // The state, eleven fields, 3 ticks in the kernel, 23 fields, and
        // the processor, the 39th.
        let fields = |count: usize| vec!["0"; count].join(" ");
        std::fs::write(
            task.join("stat"),
            format!("7 (x) S {} 3 {} 1 0 0\n", fields(11), fields(23)),
        )
        .expect("written");
        std::fs::write(
            at.join("stat"),
            "cpu0 0 0 0 0 0 0 0 1\ncpu1 0 0 0 0 0 2 1 4\n",
        )
        .expect("written");
        std::fs::write(
            at.join("memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=1500\n",
        )
        .expect("written");
        let machine = Machine::at(
            at.join("stat"),
            at.join("task"),
            Some(at.join("memory.pressure")),
        );
        let read = machine.sample(thread);
        assert_eq!(
            read,
            Sample {
                stolen: vec![Duration::from_millis(10), Duration::from_millis(40)],
                thread: Some(Thread {
                    system: Duration::from_millis(30),
                    processor: 1
                }),
                stalled: Some(Duration::from_micros(1500)),
            }
        );
        assert_eq!(read.on(), Some(1));
        assert_eq!(machine.steal_from(), Some(at.join("stat").as_path()));
        assert_eq!(
            machine.stalls_from(),
            Some(at.join("memory.pressure").as_path())
        );
        assert_eq!(
            machine.said(),
            format!(
                "a client is charged only the processor time its requests used: the \
                 hypervisor's time left out, the processors' steal from {}; memory stalls left \
                 out as far as the thread spent them in the kernel, the control group's stalls \
                 from {}",
                at.join("stat").display(),
                at.join("memory.pressure").display()
            )
        );
    }

    #[test]
    fn a_machine_without_its_files_counts_nothing_and_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        // A file that is not as the kernel writes it is no source either.
        std::fs::write(at.join("stat"), "cpu0 1\n").expect("written");
        for machine in [
            Machine::at(at.join("stat"), at.join("task"), Some(at.join("none"))),
            Machine::at(at.join("none"), at.join("task"), None),
        ] {
            let read = machine.sample(own());
            assert_eq!(read, Sample::default());
            assert_eq!(read.on(), None);
            assert_eq!(
                (machine.steal_from().is_some(), machine.stalls_from()),
                (machine.processors.is_some(), machine.stall.as_deref())
            );
            assert_eq!(
                machine.said(),
                "a client is charged only the processor time its requests used: the \
                 hypervisor's time left out, the processors' steal not measured here; memory \
                 stalls left out as far as the thread spent them in the kernel, the control \
                 group's stalls not measured here"
            );
        }
    }

    #[test]
    fn this_process_s_machine_says_its_processors_and_where_its_thread_is() {
        let machine = Machine::of_this_process();
        assert_eq!(machine.steal_from(), Some(Path::new("/proc/stat")));
        let read = machine.sample(own());
        let on = read.on().expect("the thread's processor");
        assert!(on < read.stolen.len(), "{read:?}");
    }

    /// Verifies: REQ-COMPOSITOR-24. Technique: partition (a file handed,
    /// rewritten in place, its path gone; none handed). Oracle: proc(5) --
    /// the kernel writes `/proc/stat` whole at each read from its start;
    /// systemd.exec(5) on `OpenFile=`, a file opened by the manager and
    /// handed in by its name.
    #[test]
    fn a_handed_file_of_the_processors_is_read_again_from_its_start_at_each_sample() {
        let directory = tempfile::tempdir().expect("a directory");
        let stat = directory.path().join("stat");
        std::fs::write(&stat, "cpu  0 0 0 0 0 0 0 3\ncpu0 0 0 0 0 0 0 0 1\n").expect("written");
        let handed = File::open(&stat).expect("opened");
        let machine = Machine::of_this_process_handed(Some(handed));
        // Named as the file it stands for, the one its walls hide.
        assert_eq!(machine.steal_from(), Some(Path::new(PROCESSORS)));
        assert_eq!(machine.sample(own()).stolen, [Duration::from_millis(10)]);
        // Rewritten in place, as the kernel's is at every read: read anew,
        // from its start, and its path is not looked at again.
        std::fs::write(
            &stat,
            "cpu  0 0 0 0 0 0 0 9\ncpu0 0 0 0 0 0 0 0 4\ncpu1 0 0 0 0 0 0 0 5\n",
        )
        .expect("written");
        std::fs::remove_file(&stat).expect("removed");
        assert_eq!(
            machine.sample(own()).stolen,
            [Duration::from_millis(40), Duration::from_millis(50)]
        );
        // A handed file that is not as the kernel writes it is no source.
        std::fs::write(&stat, "cpu0 1\n").expect("written");
        let malformed = Machine::of_this_process_handed(Some(File::open(&stat).expect("opened")));
        assert_eq!(malformed.steal_from(), None);
    }

    /// Verifies: REQ-COMPOSITOR-24. Technique: boundary-value (a file
    /// longer than the first read; one longer than the most it may hold).
    /// Oracle: proc(5), one line a processor -- a machine of thousands of
    /// processors is read whole, never in two reads of two moments.
    #[test]
    fn the_processors_times_are_read_whole_up_to_the_most_a_file_may_hold() {
        let directory = tempfile::tempdir().expect("a directory");
        let stat = directory.path().join("stat");
        let lines = (0..2000)
            .map(|number| format!("cpu{number} 0 0 0 0 0 0 0 1\n"))
            .collect::<Vec<_>>()
            .concat();
        assert!(lines.len() > FIRST_READ, "{}", lines.len());
        std::fs::write(&stat, &lines).expect("written");
        let machine = Machine::at(stat.clone(), directory.path().join("task"), None);
        assert_eq!(machine.steal_from(), Some(stat.as_path()));
        // The same file opened twice is the same machine; another file, not.
        assert_eq!(
            machine,
            Machine::at(stat.clone(), directory.path().join("task"), None)
        );
        assert_ne!(
            machine,
            Machine::of_this_process_handed(Some(File::open(&stat).expect("opened")))
        );
        assert_eq!(
            machine.sample(own()).stolen,
            vec![Duration::from_millis(10); 2000]
        );
        let largest = directory.path().join("largest");
        File::create(&largest)
            .and_then(|file| file.set_len(u64::try_from(LARGEST).expect("a size") + 1))
            .expect("made");
        let machine = Machine::at(largest, directory.path().join("task"), None);
        assert_eq!(machine.steal_from(), None);
    }

    /// Verifies: REQ-COMPOSITOR-24. Technique: partition (handed among
    /// others; not handed). Oracle: `sd_listen_fds(3)` -- each descriptor
    /// handed in has the name `LISTEN_FDNAMES` gives it.
    #[test]
    fn the_handed_processors_are_taken_out_of_what_was_handed_by_their_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = |name: &str| {
            let path = directory.path().join(name);
            std::fs::write(&path, name).expect("written");
            OwnedFd::from(File::open(path).expect("opened"))
        };
        let mut inherited = vec![
            ("lock".to_owned(), file("lock")),
            (PROCESSORS_HANDED.to_owned(), file("processors")),
        ];
        let taken = processors_handed(&mut inherited).expect("handed");
        assert_eq!(std::io::read_to_string(taken).expect("read"), "processors");
        assert_eq!(
            inherited
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            ["lock"]
        );
        assert!(processors_handed(&mut inherited).is_none());
        assert_eq!(inherited.len(), 1);
    }

    #[test]
    fn what_was_taken_is_the_steal_of_the_processors_seen_and_the_stall_in_the_kernel() {
        let earlier = sample(&[100, 200, 300], Some((0, 1)), Some(50));
        // Stalled 20 ms, of which the thread spent 15 in the kernel; the
        // steal of the processors it was seen on, each once, and not of the
        // one it was never on.
        assert_eq!(
            sample(&[110, 230, 900], Some((15, 0)), Some(70)).taken_since(&earlier, &[1, 0, 1]),
            Duration::from_millis(15 + 30 + 10)
        );
        // A stall longer than the thread's time in the kernel is the
        // kernel's time no longer.
        assert_eq!(
            sample(&[100, 200, 300], Some((500, 1)), Some(60)).taken_since(&earlier, &[1]),
            Duration::from_millis(10)
        );
    }

    #[test]
    fn what_could_not_be_read_counts_nothing() {
        let earlier = sample(&[100], None, Some(10));
        // Without the thread's time in the kernel, no stall is its.
        assert_eq!(
            sample(&[200], Some((5, 0)), Some(15)).taken_since(&earlier, &[0]),
            Duration::from_millis(100)
        );
        // Without the stall, only the steal; without the steal, nothing of
        // a processor.
        assert_eq!(
            sample(&[], Some((5, 0)), None).taken_since(&sample(&[], Some((0, 0)), None), &[0]),
            Duration::ZERO
        );
        // Counts that went back -- a processor taken offline and its line
        // gone -- take nothing.
        assert_eq!(
            sample(&[50], Some((0, 0)), Some(5))
                .taken_since(&sample(&[100], Some((0, 0)), Some(10)), &[0, 7]),
            Duration::ZERO
        );
    }

    #[test]
    fn an_observation_counts_the_steal_of_each_processor_the_thread_was_seen_on_once() {
        // First seen on processor 1, which has stolen 20 ms since; then on
        // processor 0, which stole 10 ms since the first sample, all of it
        // counted though the thread was seen there only now.
        let mut observation = Observation::new(sample(&[100, 200, 300], Some((0, 1)), None));
        assert_eq!(
            observation.taken(&sample(&[110, 220, 300], Some((0, 0)), None)),
            Duration::from_millis(10 + 20)
        );
        // Seen on processor 1 again, it is not counted twice; processor 2,
        // never seen, not at all.
        assert_eq!(
            observation.taken(&sample(&[115, 230, 900], Some((0, 1)), None)),
            Duration::from_millis(15 + 30)
        );
        assert_eq!(
            observation,
            Observation {
                first: sample(&[100, 200, 300], Some((0, 1)), None),
                seen: vec![1, 0],
            }
        );
    }

    #[test]
    fn an_observation_counts_a_processor_only_once_a_sample_says_the_thread_was_on_it() {
        // Neither the first sample nor a later one read the thread's
        // `stat`: no processor was seen, and no steal is the thread's.
        let mut observation = Observation::new(sample(&[100], None, Some(10)));
        assert_eq!(
            observation.taken(&sample(&[200], None, Some(30))),
            Duration::ZERO
        );
        assert_eq!(observation.seen, Vec::<usize>::new());
        // Its processor read later is counted from the first sample on.
        assert_eq!(
            observation.taken(&sample(&[250], Some((0, 0)), Some(40))),
            Duration::from_millis(150)
        );
        assert_eq!(observation.seen, [0]);
    }
}

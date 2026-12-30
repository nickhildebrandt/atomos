// SPDX-License-Identifier: Apache-2.0

//! What the machine underneath took from this one while a claim was asked
//! (roadmap M0.649, REQ-TEST-894; measurement 0520): read around each
//! answer, and said first in every answer that failed -- before its reason,
//! and outside any cut -- in one form ([`Taken::said`]), and on its line as
//! two values the harness reads as one, `steal=` and `unaccounted=`
//! (`docs/boot/testd.md`, "What it says").
//!
//! A claim with a time bound that fails on a loaded host cannot be judged
//! by its reason alone: the host's load shows as steal, and a host that did
//! not run the machine at all -- a QEMU stopped, a build host that itself
//! stood still -- as the time every processor was accounted to nothing,
//! which no steal shows (`atomos_hardware::taken`). Nothing here changes a
//! verdict: what is taken is said, never taken off; a claim judges by its
//! own words (decision 0152).
//!
//! Only a virtual machine has a host: whether this is one is read once, at
//! the start, by every sign the hardware's reader knows
//! (`atomos_hardware::hypervisor`), and a machine of its own hardware says
//! nothing of it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use atomos_hardware::taken::{Reading, reading, taken};
use atomos_syscall::time::{ClockId, clock_gettime};

pub(crate) use atomos_test_world::answer::{HOSTED, Taken};

/// Where the machine's kernel files are read, and whether it is a virtual
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Watch {
    /// The root its `/proc` and `/sys` are under.
    root: PathBuf,
    /// Whether it is a virtual machine, which a host may take from.
    guest: bool,
}

/// The machine's own watch, made once.
static MACHINE: OnceLock<Watch> = OnceLock::new();

impl Watch {
    /// This machine's, read once: a virtual one where any sign says so.
    pub(crate) fn machine() -> &'static Self {
        MACHINE.get_or_init(|| {
            let root = PathBuf::from("/");
            let processor = atomos_hardware::cpuid::Processor::detected();
            Self::under(&root, processor.hypervisor)
        })
    }

    /// The machine whose files are under `root`, its processor setting the
    /// hypervisor bit where `hypervisor` says so.
    pub(crate) fn under(root: &Path, hypervisor: bool) -> Self {
        Self {
            root: root.to_path_buf(),
            guest: !atomos_hardware::hypervisor::signs(root, hypervisor).is_empty(),
        }
    }

    /// A machine of its own hardware, which reads nothing: a test's, whose
    /// lines are the same whatever machine runs it.
    #[cfg(test)]
    pub(crate) fn own_hardware() -> Self {
        Self {
            root: PathBuf::new(),
            guest: false,
        }
    }

    /// What it tells each command it runs of itself ([`HOSTED`]): `1` on a
    /// virtual machine, `0` on its own hardware -- the one judgement of it,
    /// which a claim's script reads rather than judge it again (decision
    /// 0152 as amended 2026-12-29 by hosttaken).
    pub(crate) const fn told(&self) -> &'static str {
        if self.guest { "1" } else { "0" }
    }

    /// What is read as an answer is begun: the clock and the accounting,
    /// on a virtual machine.
    pub(crate) fn begun(&self) -> Begun {
        self.begun_at(monotonic())
    }

    /// What the host took since `begun`.
    pub(crate) fn ended(&self, begun: Begun) -> Hosted {
        self.ended_at(begun, monotonic())
    }

    /// `ask` asked: what it answered, how long it took, and what the host
    /// took meanwhile.
    pub(crate) fn timed<T>(&self, ask: impl FnOnce() -> T) -> (T, Timed) {
        let begun = self.begun();
        let started = std::time::Instant::now();
        let answered = ask();
        let took = started.elapsed();
        (
            answered,
            Timed {
                took,
                hosted: self.ended(begun),
            },
        )
    }

    /// [`Self::begun`], the clock read as `clock` says.
    fn begun_at(&self, clock: Result<Duration, String>) -> Begun {
        if !self.guest {
            return Begun::OwnHardware;
        }
        match self.read(clock) {
            Ok(reading) => Begun::Read(reading),
            Err(why) => Begun::Unread(why),
        }
    }

    /// [`Self::ended`], the clock read as `clock` says.
    fn ended_at(&self, begun: Begun, clock: Result<Duration, String>) -> Hosted {
        let before = match begun {
            Begun::OwnHardware => return Hosted::OwnHardware,
            Begun::Unread(why) => return Hosted::Unread(why),
            Begun::Read(reading) => reading,
        };
        match self.read(clock) {
            Ok(after) => taken(&before, &after).map_or_else(
                || {
                    Hosted::Unread(
                        "the kernel's accounting went back, or named no processor twice".to_owned(),
                    )
                },
                |took| {
                    Hosted::Took(Taken {
                        steal: milliseconds(took.steal),
                        unaccounted: milliseconds(took.unaccounted),
                    })
                },
            ),
            Err(why) => Hosted::Unread(why),
        }
    }

    /// The accounting now, beside `clock`.
    fn read(&self, clock: Result<Duration, String>) -> Result<Reading, String> {
        reading(&self.root, clock?).map_err(|why| atomos_error::said(&why))
    }
}

/// The kernel's monotonic clock: what `took=` is counted by, and which a
/// machine's own suspend does not advance.
fn monotonic() -> Result<Duration, String> {
    crate::measured::nanoseconds(clock_gettime(ClockId::Monotonic)).map(Duration::from_nanos)
}

/// What was read as an answer began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Begun {
    /// Nothing: the machine is no virtual one.
    OwnHardware,
    /// The clock and the accounting.
    Read(Reading),
    /// Nothing, and why.
    Unread(String),
}

/// `ask` asked on this machine ([`Watch::timed`]).
pub(crate) fn timed<T>(ask: impl FnOnce() -> T) -> (T, Timed) {
    Watch::machine().timed(ask)
}

/// How long asking a claim took, and what the machine's host took
/// meanwhile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Timed {
    /// How long asking it took.
    pub(crate) took: Duration,
    /// What the host took meanwhile.
    pub(crate) hosted: Hosted,
}

/// What the machine underneath took while a claim was asked.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum Hosted {
    /// Nothing is said: the machine is no virtual one.
    #[default]
    OwnHardware,
    /// What its host took.
    Took(Taken),
    /// It could not be read, and why.
    Unread(String),
}

impl Hosted {
    /// `reason` as a failed answer says it: after what the host took, or
    /// why that could not be read, on a virtual machine.
    pub(crate) fn before(&self, reason: &str) -> String {
        let first = match self {
            Self::OwnHardware => return reason.to_owned(),
            Self::Took(taken) => return taken.before(reason),
            Self::Unread(why) => format!("what the machine's host took could not be read: {why}"),
        };
        if reason.is_empty() {
            first
        } else {
            format!("{first}; {reason}")
        }
    }

    /// What was taken, as the line carries it.
    pub(crate) fn taken(&self) -> Option<Taken> {
        match self {
            Self::Took(taken) => Some(*taken),
            Self::OwnHardware | Self::Unread(_) => None,
        }
    }
}

/// `span` in whole milliseconds, as a line says one.
fn milliseconds(span: Duration) -> u64 {
    u64::try_from(span.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{Begun, Hosted, Taken, Watch};

    /// `seconds` on the clock.
    const fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    /// A machine's files under a directory of the test's own: `/proc/stat`
    /// as given, and the firmware's maker where given.
    fn machine(stat: &str, maker: Option<&str>) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::create_dir_all(root.path().join("proc")).expect("made");
        std::fs::write(root.path().join("proc/stat"), stat).expect("written");
        if let Some(maker) = maker {
            let dmi = root.path().join("sys/class/dmi/id");
            std::fs::create_dir_all(&dmi).expect("made");
            std::fs::write(dmi.join("sys_vendor"), format!("{maker}\n")).expect("written");
        }
        root
    }

    fn written(root: &Path, stat: &str) {
        std::fs::write(root.join("proc/stat"), stat).expect("written");
    }

    /// Requirement: REQ-TEST-894 -- a machine of its own hardware says
    /// nothing of a host. Technique: partition by the signs of a hypervisor
    /// -- none, the processor's bit, the firmware's maker. Oracle: the
    /// hardware reader's signs, each a veto by itself.
    #[test]
    fn only_a_virtual_machine_reads_what_a_host_took() {
        let stat = "cpu  0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0\n";
        let own = machine(stat, None);
        let watch = Watch::under(own.path(), false);
        assert_eq!(watch.begun(), Begun::OwnHardware);
        assert_eq!(watch.ended(watch.begun()), Hosted::OwnHardware);
        assert_eq!(Hosted::OwnHardware.before("why"), "why");
        assert_eq!(Hosted::OwnHardware.taken(), None);
        assert!(matches!(
            Watch::under(own.path(), true).begun(),
            Begun::Read(_)
        ));
        let qemu = machine(stat, Some("QEMU"));
        assert!(matches!(
            Watch::under(qemu.path(), false).begun(),
            Begun::Read(_)
        ));
        // And so it tells its commands (REQ-BOOT-244).
        assert_eq!(
            [watch.told(), Watch::under(qemu.path(), false).told()],
            ["0", "1"]
        );
        // This machine's, read once: the same each time it is asked.
        assert!(std::ptr::eq(Watch::machine(), Watch::machine()));
        assert_eq!(Watch::machine().root, Path::new("/"));
    }

    /// Requirement: REQ-TEST-894 -- the reading against a stopped and a
    /// throttled machine, both planted. Technique: scenario: the kernel's
    /// files written as a stopped QEMU leaves them -- the accounting stands
    /// still while the clock goes on -- and as one throttled by its host's
    /// load -- the steal grows. Oracle: measurement 0520: a stop is
    /// unaccounted and shows no steal; a load shows as steal.
    #[test]
    fn a_stopped_machine_reads_as_unaccounted_and_a_throttled_one_as_steal() {
        let stat = "cpu  10 0 0 10 0 0 0 0\ncpu0 10 0 0 10 0 0 0 0\n";
        let stopped = machine(stat, Some("QEMU"));
        let watch = Watch::under(stopped.path(), true);
        // Stopped 25 s of a 40-second ask: 15 s accounted, the clock ran 40.
        let begun = watch.begun_at(Ok(at(100)));
        written(
            stopped.path(),
            "cpu  1010 0 0 510 0 0 0 0\ncpu0 1010 0 0 510 0 0 0 0\n",
        );
        assert_eq!(
            watch.ended_at(begun, Ok(at(140))),
            Hosted::Took(Taken {
                steal: 0,
                unaccounted: 25_000,
            })
        );
        // Throttled to half its processor for 40 s: every tick accounted,
        // half of them steal.
        let begun = watch.begun_at(Ok(at(200)));
        written(
            stopped.path(),
            "cpu  3010 0 0 510 0 0 0 2000\ncpu0 3010 0 0 510 0 0 0 2000\n",
        );
        assert_eq!(
            watch.ended_at(begun, Ok(at(240))),
            Hosted::Took(Taken {
                steal: 20_000,
                unaccounted: 0,
            })
        );
        // On the machine's own clock, between two readings with nothing
        // accounted between them: the span read, all of it unaccounted.
        let begun = watch.begun();
        let Hosted::Took(took) = watch.ended(begun) else {
            panic!("read");
        };
        assert_eq!(took.steal, 0);
        // A clock that cannot be read is said so.
        assert_eq!(
            watch.begun_at(Err("no clock".to_owned())),
            Begun::Unread("no clock".to_owned())
        );
    }

    /// Requirement: REQ-TEST-894. Technique: fault injection -- the
    /// kernel's file gone, or going back, between the two readings. Oracle:
    /// the failed answer says why nothing was read, never a figure.
    #[test]
    fn an_accounting_that_cannot_be_read_is_said_as_such_first() {
        let root = machine("cpu  9 0 0 9 0 0 0 9\ncpu0 9 0 0 9 0 0 0 9\n", None);
        let watch = Watch::under(root.path(), true);
        let begun = watch.begun();
        written(root.path(), "cpu  0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0\n");
        let went_back = watch.ended(begun);
        assert_eq!(went_back.taken(), None);
        assert_eq!(
            went_back.before("why"),
            "what the machine's host took could not be read: the kernel's accounting went \
             back, or named no processor twice; why"
        );
        let begun = watch.begun();
        std::fs::remove_file(root.path().join("proc/stat")).expect("removed");
        let gone = watch.ended(begun);
        assert!(
            gone.before("")
                .starts_with("what the machine's host took could not be read: "),
            "{gone:?}"
        );
        assert!(!gone.before("").ends_with("; "), "{gone:?}");
        let unread = watch.begun();
        assert!(matches!(unread, Begun::Unread(_)), "{unread:?}");
        assert!(matches!(watch.ended(unread), Hosted::Unread(_)));
    }

    /// Requirement: REQ-TEST-894. Technique: partition: a machine of its
    /// own hardware and a virtual one, asked through the one way answers
    /// are timed. Oracle: the answer handed back whole, how long it took
    /// counted, and what the host took read on a virtual machine alone.
    #[test]
    fn an_ask_is_timed_with_what_the_host_took_meanwhile() {
        let root = machine("cpu  0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0\n", Some("QEMU"));
        let (answered, timed) = Watch::under(root.path(), false).timed(|| "held");
        assert_eq!(answered, "held");
        assert!(matches!(timed.hosted, Hosted::Took(_)), "{timed:?}");
        let own = machine("", None);
        let ((), timed) = Watch::under(own.path(), false).timed(|| ());
        assert_eq!(timed.hosted, Hosted::OwnHardware);
        assert_eq!(super::Timed::default().hosted, Hosted::OwnHardware);
        let (answered, _) = super::timed(|| 7);
        assert_eq!(answered, 7);
    }

    /// Requirement: REQ-TEST-894. Technique: partition of a reason: empty
    /// and not. Oracle: the one form, first.
    #[test]
    fn what_was_taken_stands_before_any_reason() {
        let taken = Hosted::Took(Taken {
            steal: 1,
            unaccounted: 2,
        });
        assert_eq!(
            taken.taken(),
            Some(Taken {
                steal: 1,
                unaccounted: 2
            })
        );
        assert_eq!(
            taken.before("x"),
            format!(
                "{}; x",
                Taken {
                    steal: 1,
                    unaccounted: 2
                }
                .said()
            )
        );
        assert_eq!(
            taken.before(""),
            Taken {
                steal: 1,
                unaccounted: 2
            }
            .said()
        );
    }
}

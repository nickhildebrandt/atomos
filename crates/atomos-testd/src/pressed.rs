// SPDX-License-Identifier: Apache-2.0

//! A pressure trigger armed on the machine's own pressure, and each time
//! the kernel woke it over a span (`atomos-testd pressed <resource> <line>
//! <stall in us> <window in s> <span in s>`, docs/boot/testd.md): what a QEMU
//! test holds atomos-hardware's trigger to -- woken within its window once
//! work waits, never at rest (roadmap M7.93). The trigger is armed and
//! waited on as the node's collector waits on it, through atomos's event
//! loop (`atomos_hardware::pressure::Trigger::into_source`): the daemon
//! sleeps in the kernel for the whole span but where the trigger fires.
//!
//! It prints `atomos-testd pressed armed at <us>`, a line `atomos-testd
//! pressed fired at <us>` for each wake-up the trigger judged
//! (`Trigger::judged`), `atomos-testd pressed woke unjudged at <us>` for
//! each of the first four, which the kernel's stale start of the window
//! may make without the stall, and `atomos-testd pressed <n> times` at the
//! span's end, the judged counted; each moment the machine's monotonic
//! clock in microseconds, the clock systemd says a unit's start by
//! (`ExecMainStartTimestampMonotonic`).

use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_event_loop::{EventLoop, PostAction, Readiness};
use atomos_hardware::pressure::{Threshold, Trigger, Watched, Window};
use atomos_syscall::time::{ClockId, clock_gettime};

use crate::measured::nanoseconds;

/// The longest span asked for: a day.
const LONGEST: u64 = 86_400;

/// What a run asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The line watched.
    pub(crate) watched: Watched,
    /// When it fires.
    pub(crate) threshold: Threshold,
    /// How long it is waited on.
    pub(crate) span: Duration,
}

/// What `arguments` ask: a resource (`cpu`, `memory`, `io`, `irq`), its
/// line (`some`, `full`), the stall in microseconds, the window in seconds
/// -- two, four, six, eight or ten -- and the span in seconds, nought to a
/// day.
pub(crate) fn asked(arguments: &[String]) -> Result<Asked, String> {
    let [resource, line, stall, window, span] = arguments else {
        return Err("usage: pressed <cpu|memory|io|irq> <some|full> <stall in us> <window in s> <span in s>".to_owned());
    };
    let watched = match (resource.as_str(), line.as_str()) {
        ("cpu", "some") => Watched::ProcessorSome,
        ("cpu", "full") => Watched::ProcessorFull,
        ("memory", "some") => Watched::MemorySome,
        ("memory", "full") => Watched::MemoryFull,
        ("io", "some") => Watched::IoSome,
        ("io", "full") => Watched::IoFull,
        ("irq", "full") => Watched::InterruptsFull,
        _ => {
            return Err(format!(
                "`{resource} {line}` is no line of pressure a trigger watches"
            ));
        }
    };
    let window = match window.as_str() {
        "2" => Window::Two,
        "4" => Window::Four,
        "6" => Window::Six,
        "8" => Window::Eight,
        "10" => Window::Ten,
        _ => {
            return Err(format!(
                "`{window}` is no window of 2, 4, 6, 8 or 10 seconds"
            ));
        }
    };
    let threshold = stall
        .parse()
        .ok()
        .and_then(|stall| Threshold::new(Duration::from_micros(stall), window))
        .ok_or_else(|| format!("`{stall}` is no stall of a microsecond to the window"))?;
    let span = span
        .parse()
        .ok()
        .filter(|span| *span <= LONGEST)
        .ok_or_else(|| format!("`{span}` is no span of nought to {LONGEST} seconds"))?;
    Ok(Asked {
        watched,
        threshold,
        span: Duration::from_secs(span),
    })
}

/// The machine's monotonic clock now, in microseconds.
pub(crate) fn monotonic() -> Result<u64, String> {
    nanoseconds(clock_gettime(ClockId::Monotonic)).map(|nanoseconds| nanoseconds / 1_000)
}

/// A wake-up of the trigger: its moment, and whether the trigger judged
/// it.
type Woken = Result<(u64, bool), String>;

/// What the trigger's source does each time the kernel wakes it: the
/// moment `clock` says and what `judged` answers kept among the wake-ups,
/// the source kept.
fn hearing(
    clock: fn() -> Result<u64, String>,
    judged: impl Fn() -> bool,
) -> impl FnMut(Readiness, &mut Vec<Woken>) -> Result<PostAction, std::io::Error> {
    move |_, woken| {
        let yes = judged();
        woken.push(clock().map(|at| (at, yes)));
        Ok(PostAction::Continue)
    }
}

/// `asked`'s trigger armed on the machine under `root`, waited on through
/// atomos's event loop for its span -- at least one wait, however short --
/// and the moments it was armed and each time it woke, by `clock`, each
/// wake-up with whether the trigger judged it.
pub(crate) fn waited(
    root: &Path,
    asked: &Asked,
    clock: fn() -> Result<u64, String>,
) -> Result<(u64, Vec<(u64, bool)>), String> {
    let trigger =
        Rc::new(Trigger::arm(root, asked.watched, asked.threshold).map_err(|error| said(&error))?);
    let armed = clock()?;
    let end = Instant::now() + asked.span;
    let mut event_loop = EventLoop::<Vec<Woken>>::new().map_err(|error| said(&error))?;
    let judging = Rc::clone(&trigger);
    event_loop
        .handle()
        .insert_source(
            Trigger::into_source(trigger),
            hearing(clock, move || judging.judged()),
        )
        .map_err(|error| format!("the trigger could not be waited on: {}", said(&error)))?;
    let mut fires = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        // Its failure said by a statement of its own: a dispatch that fails
        // is the kernel refusing epoll_wait(2), which no test can make.
        let dispatched = event_loop.dispatch(Some(left), &mut fires);
        dispatched.map_err(|error| said(&error))?;
        if left.is_zero() {
            break;
        }
    }
    let fires = fires.into_iter().collect::<Result<Vec<_>, String>>()?;
    Ok((armed, fires))
}

/// `atomos-testd pressed`: what `arguments` ask, waited on the machine's
/// own pressure and printed.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn pressed(arguments: &[String]) -> ExitCode {
    let ran = asked(arguments).and_then(|asked| waited(Path::new("/"), &asked, monotonic));
    match ran {
        Ok((armed, fires)) => {
            print!("{}", lines(armed, &fires));
            ExitCode::SUCCESS
        }
        Err(why) => crate::program::exited("pressed", Err(why)),
    }
}

/// What a run says: the moment the trigger was armed, each moment it woke
/// -- fired where it judged the wake-up --, and how many times it fired.
fn lines(armed: u64, woken: &[(u64, bool)]) -> String {
    let fired = woken.iter().filter(|(_, judged)| *judged).count();
    std::iter::once(format!("armed at {armed}"))
        .chain(woken.iter().map(|(at, judged)| {
            if *judged {
                format!("fired at {at}")
            } else {
                format!("woke unjudged at {at}")
            }
        }))
        .chain(std::iter::once(format!("{fired} times")))
        .map(|line| format!("atomos-testd pressed {line}\n"))
        .collect::<Vec<_>>()
        .concat()
}

#[cfg(test)]
mod tests {
    //! What is asked, read and refused; each wake-up kept and judged;
    //! the wait on a trigger of the build machine's own pressure, whose
    //! stall of its whole window is never reached in a second; the
    //! kernel's firing is the QEMU test's
    //! (`a_pressure_trigger_fires_under_a_squeeze_and_never_at_rest`).

    use std::path::Path;
    use std::rc::Rc;

    use atomos_event_loop::{PostAction, Readiness};
    use atomos_hardware::pressure::{Trigger, Watched};

    use super::{asked, hearing, lines, monotonic, waited};

    /// The words of a run.
    fn words(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    /// A clock that cannot be read.
    fn failing() -> Result<u64, String> {
        Err("no clock".to_owned())
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition, boundary. Oracle:
    /// specification (docs/boot/testd.md, `pressed`).
    #[test]
    fn what_a_run_asks_is_read_and_anything_else_refused() {
        let read = asked(&words("memory some 100000 2 60")).expect("read");
        assert_eq!(read.watched, Watched::MemorySome);
        assert_eq!(
            (
                read.threshold.stall().as_micros(),
                read.threshold.window().length().as_secs(),
                read.span.as_secs()
            ),
            (100_000, 2, 60)
        );
        for (line, watched) in [
            ("cpu some 1 4 0", Watched::ProcessorSome),
            ("cpu full 1 6 0", Watched::ProcessorFull),
            ("memory full 1 8 0", Watched::MemoryFull),
            ("io some 1 10 0", Watched::IoSome),
            ("io full 1 2 86400", Watched::IoFull),
            ("irq full 1 2 0", Watched::InterruptsFull),
        ] {
            assert_eq!(
                asked(&words(line)).map(|read| read.watched),
                Ok(watched),
                "{line}"
            );
        }
        for (line, why) in [
            (
                "memory some 1 2",
                "usage: pressed <cpu|memory|io|irq> <some|full> <stall in us> <window in s> <span in s>",
            ),
            (
                "irq some 1 2 0",
                "`irq some` is no line of pressure a trigger watches",
            ),
            (
                "memory some 1 3 0",
                "`3` is no window of 2, 4, 6, 8 or 10 seconds",
            ),
            (
                "memory some 0 2 0",
                "`0` is no stall of a microsecond to the window",
            ),
            (
                "memory some 2000001 2 0",
                "`2000001` is no stall of a microsecond to the window",
            ),
            (
                "memory some 1 2 86401",
                "`86401` is no span of nought to 86400 seconds",
            ),
        ] {
            assert_eq!(asked(&words(line)), Err(why.to_owned()), "{line}");
        }
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition. Oracle: invariant
    /// (the monotonic clock never goes back).
    #[test]
    fn the_monotonic_clock_is_read_in_microseconds_and_never_goes_back() {
        let first = monotonic().expect("read");
        assert!(monotonic().expect("read again") >= first);
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition. Oracle:
    /// specification (docs/boot/testd.md, `pressed`: the moment armed, each
    /// wake-up -- fired where judged --, how many times it fired).
    #[test]
    fn a_run_says_when_it_was_armed_each_wake_up_and_how_many_fired() {
        assert_eq!(
            lines(5, &[(7, true), (8, false), (9, true)]),
            "atomos-testd pressed armed at 5\n\
             atomos-testd pressed fired at 7\n\
             atomos-testd pressed woke unjudged at 8\n\
             atomos-testd pressed fired at 9\n\
             atomos-testd pressed 2 times\n"
        );
        assert_eq!(
            lines(5, &[]),
            "atomos-testd pressed armed at 5\natomos-testd pressed 0 times\n"
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: partition. Oracle:
    /// specification (each wake-up of the trigger kept with its moment and
    /// its judgement, the source kept for the next; a clock that fails kept
    /// as its failure).
    #[test]
    fn each_wake_up_is_kept_with_its_moment_and_judgement_and_the_trigger_kept() {
        let mut woken = Vec::new();
        let mut heard = hearing(|| Ok(7), || true);
        assert_eq!(
            heard(Readiness::EMPTY, &mut woken).ok(),
            Some(PostAction::Continue)
        );
        let mut early = hearing(|| Ok(8), || false);
        assert!(early(Readiness::EMPTY, &mut woken).is_ok());
        let mut unread = hearing(|| Err("no clock".to_owned()), || true);
        assert!(unread(Readiness::EMPTY, &mut woken).is_ok());
        assert_eq!(
            woken,
            [Ok((7, true)), Ok((8, false)), Err("no clock".to_owned())]
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: state-transition. Oracle:
    /// specification (`Trigger::judged`: the first four wake-ups after the
    /// arming unjudged, the fifth judged), the trigger asked through the
    /// source's own handle.
    #[test]
    fn a_wake_up_is_asked_of_the_trigger_and_the_first_four_left_unjudged() {
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("proc/pressure")).expect("made");
        std::fs::write(root.path().join("proc/pressure/memory"), "").expect("laid");
        let trigger = Rc::new(
            Trigger::arm(
                root.path(),
                Watched::MemorySome,
                asked(&words("memory some 100 2 0"))
                    .expect("read")
                    .threshold,
            )
            .expect("armed"),
        );
        let judging = Rc::clone(&trigger);
        let mut woken = Vec::new();
        let mut heard = hearing(|| Ok(1), move || judging.judged());
        for _ in 0..5 {
            assert!(heard(Readiness::EMPTY, &mut woken).is_ok());
        }
        assert_eq!(
            woken
                .iter()
                .map(|woken| woken.clone().map(|(_, judged)| judged))
                .collect::<Vec<_>>(),
            [Ok(false), Ok(false), Ok(false), Ok(false), Ok(true)]
        );
    }

    /// Verifies: REQ-OBSERVE-384. Technique: scenario, fault-injection.
    /// Oracle: specification (psi.rst: a trigger of a two-second window is
    /// armed on the machine's own `/proc/pressure/memory` -- the build
    /// machines run Linux 6.12 with pressure accounted -- and waited on
    /// for its span of a second, once with time left and once with none;
    /// a stall of the whole two-second window cannot be reached within the
    /// second, so nothing fires, however busy the machine; a kernel
    /// without pressure has no file). Quiet at rest is the QEMU test's.
    #[test]
    fn a_trigger_of_the_machine_s_pressure_is_armed_and_waited_on_for_its_span() {
        let at_rest = asked(&words("memory full 2000000 2 1")).expect("read");
        let (armed, woken) = waited(Path::new("/"), &at_rest, monotonic).expect("waited");
        assert!(armed > 0);
        // Linux 6.12 may wake it early, at most four times: none judged.
        assert!(
            woken.len() <= 4 && woken.iter().all(|(at, judged)| *at >= armed && !judged),
            "{woken:?}"
        );
        let why = waited(Path::new("/nonexistent-root"), &at_rest, monotonic).expect_err("no file");
        assert!(
            why.contains("/nonexistent-root/proc/pressure/memory"),
            "{why}"
        );
        assert_eq!(
            waited(Path::new("/"), &at_rest, failing),
            Err("no clock".to_owned())
        );
        // A regular file cannot be waited on: said.
        let root = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(root.path().join("proc/pressure")).expect("made");
        std::fs::write(
            root.path().join("proc/pressure/memory"),
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .expect("laid");
        let why = waited(root.path(), &at_rest, monotonic).expect_err("a regular file");
        assert!(
            why.starts_with("the trigger could not be waited on"),
            "{why}"
        );
    }
}

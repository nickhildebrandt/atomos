// SPDX-License-Identifier: Apache-2.0

//! How long a machine took to reach a point of its boot, by the kernel's
//! own clock; the wait for that point, which only a boot that hangs ends;
//! and where a boot was slow.
//!
//! A boot's time is read from its console, where the kernel stamps every
//! line with the seconds since it started (`[    7.075637] ...`), so that
//! what the host's test process waits for, and when it looks, is no part
//! of it ([`kernel_time`]). That time is what a person waits, and a
//! person's wait on the clock is a measurement, taken on a quiet machine
//! reserved for it, never a gate (CONTRIBUTING.md §5d rule 45; the
//! desktop's is [measurement 0208]): a test waits for its point
//! ([`reached`]) only as long as a boot may take on any machine it shares,
//! its liveness bound (rule 35's `Timeout::Boot`), and a boot past it is
//! one that hangs ([`Unreached`]), said with its whole console -- the
//! journal on it -- its slowest stretch, the longest silence of its console
//! ([`slowest`]), and the load it met ([`crate::contention::Contention`]).
//!
//! [measurement 0208]: ../../../docs/measurements/0208-the-desktop-s-time-to-serve.md

use std::fmt;
use std::time::{Duration, Instant};

use crate::contention::Contention;
use crate::timeout::Timeout;

/// How often a wait for a point of a boot reads what the machine said. The
/// time it answers is the line's stamp, so how often it looks changes
/// nothing of it, only how soon the test goes on.
const LOOKED_EVERY: Duration = Duration::from_millis(500);

/// The kernel's time a console line is stamped with, `[    7.075637] ...`.
#[must_use]
pub fn kernel_time(line: &str) -> Option<Duration> {
    let stamp = line.trim_start().strip_prefix('[')?.split_once(']')?.0;
    stamp
        .trim()
        .parse::<f64>()
        .ok()
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
}

/// The longest silence of a console: from the stamped line before it to
/// the stamped line that ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stretch {
    /// When the line before it was said.
    pub from: Duration,
    /// The line before it, as said.
    pub before: String,
    /// When the line that ended it was said.
    pub to: Duration,
    /// The line that ended it.
    pub after: String,
}

impl Stretch {
    /// How long it was.
    #[must_use]
    pub fn length(&self) -> Duration {
        self.to.saturating_sub(self.from)
    }
}

impl fmt::Display for Stretch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:.2} s, from {:?}\n  to {:?}",
            self.length().as_secs_f64(),
            self.before,
            self.after
        )
    }
}

/// The slowest stretch of what a machine `said` -- its plain console,
/// escape sequences taken out ([`crate::qemu::plain`]) -- up to `until` by
/// the kernel's clock: the longest gap between two stamped lines in the
/// order they were said, the first of the longest where two are as long.
/// None where fewer than two lines are stamped by then.
#[must_use]
pub fn slowest(said: &str, until: Duration) -> Option<Stretch> {
    let stamped: Vec<(Duration, &str)> = said
        .lines()
        .filter_map(|line| Some((kernel_time(line)?, line.trim())))
        .take_while(|(time, _)| *time <= until)
        .collect();
    stamped
        .windows(2)
        .fold(None::<&[(Duration, &str)]>, |longest, pair| match longest {
            Some(longest) if gap(longest) >= gap(pair) => Some(longest),
            _ => Some(pair),
        })
        .map(|pair| Stretch {
            from: pair[0].0,
            before: pair[0].1.to_owned(),
            to: pair[1].0,
            after: pair[1].1.to_owned(),
        })
}

/// The time between a pair of stamped lines.
fn gap(pair: &[(Duration, &str)]) -> Duration {
    pair[1].0.saturating_sub(pair[0].0)
}

atomos_error::error! {
    /// A point of a boot not reached within a test's patience: a boot that
    /// hangs, its liveness bound passed. The whole failure, with no cause
    /// beneath it.
    #[error(
        "no line holding {marker:?} within {patience:?} of waiting for it: a boot that hangs, past \
         its liveness bound\n\
         its slowest stretch: {stretch}\n\
         the load it met: {contention}\n\
         what it said, the journal on its console:\n{said}",
        stretch = slowest_said(said)
    )]
    #[derive(Debug, Clone, PartialEq)]
    pub struct Unreached {
        /// What the line that marks the point holds.
        pub marker: String,
        /// How long the test waited for it, on its own clock.
        pub patience: Duration,
        /// Everything the machine said by then, escape sequences taken out:
        /// the journal on its console.
        pub said: String,
        /// The load it met when the patience ran out.
        pub contention: Contention,
    }
}

/// The slowest stretch of all a machine `said`, as a failure says it.
fn slowest_said(said: &str) -> String {
    slowest(said, Duration::MAX).map_or_else(
        || "no two lines of its console stamped".to_owned(),
        |stretch| stretch.to_string(),
    )
}

/// When a machine reached a point of its boot, by the kernel's clock: the
/// stamp of the first stamped line holding `marker` in what `said` answers
/// -- the machine's console, read again until the line is there, escape
/// sequences taken out -- waited for at the most as long as the category
/// `patience` says. A category and never a duration: the wait is a
/// liveness bound, which ends a boot that hangs (§5d rule 35), never a
/// bound on how long the boot took, which is a measurement (rule 45).
///
/// # Errors
///
/// [`Unreached`] where no such line is said within `patience`, holding all
/// that was said and the load met then: boxed, as it carries a whole
/// console.
pub fn reached(
    said: impl FnMut() -> String,
    marker: &str,
    patience: Timeout,
) -> Result<Duration, Box<Unreached>> {
    reached_within(said, marker, patience.duration())
}

/// [`reached`], waited for `patience`: a category's duration, or none at
/// all in the tests of what a boot that hangs says.
fn reached_within(
    mut said: impl FnMut() -> String,
    marker: &str,
    patience: Duration,
) -> Result<Duration, Box<Unreached>> {
    let deadline = Instant::now() + patience;
    loop {
        let plain = crate::qemu::plain(&said());
        if let Some(at) = plain
            .lines()
            .filter(|line| line.contains(marker))
            .find_map(kernel_time)
        {
            return Ok(at);
        }
        if Instant::now() >= deadline {
            return Err(Box::new(Unreached {
                marker: marker.to_owned(),
                patience,
                said: plain,
                contention: Contention::now(),
            }));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): a poll of what the serial line said until its marker is in it; the event is the reader thread's word on a channel as it appends a line"
        )]
        std::thread::sleep(LOOKED_EVERY);
    }
}

/// What a machine's kernel says last as it stops (`kernel/reboot.c`):
/// halted, powered off, or started again.
pub const STOPPED: [&str; 3] = [
    "reboot: System halted",
    "reboot: Power down",
    "reboot: Restarting system",
];

/// What logind says as a machine's power button stops it, the reason of an
/// ordinary shutdown: `systemd-logind[471]: Powering off...`.
pub const POWERING_OFF: &str = "Powering off...";

/// How long a stop on purpose may take, by the kernel's clock, from the
/// line that says why to the kernel's last word ([`stopped_within`]):
/// taken from measurement 0358. A stop held by a unit its stop signal never
/// reaches waits for systemd's limit of 90 s, or for the program's own end
/// -- two minutes for the minimum's wait for the clock -- and the slowest
/// stop not held there took 2.63 s (the desktop's power-off; a halt 1.58 s,
/// atomos-init's own in milliseconds). Half a minute is a third of the
/// shortest hold and more than ten times the slowest stop: a liveness bound
/// (§5d rule 45), which a hold breaks and load does not -- load stretches a
/// stop of seconds by a factor, it does not wait for a limit. Its own, not a
/// [`Timeout`]: a category is a wait's patience, which may grow, and this
/// bound grows only with the measurement.
pub const STOP_BOUND: Duration = Duration::from_secs(30);

/// What systemd says on the console of a stop that waits on a unit its
/// signal did not end: the state it entered for the stop timed out (`State
/// 'stop-sigterm' timed out. Killing.`), or the stop's job ran long enough
/// to be shown running (`Job atomos-update-floor.service/stop running (2s /
/// 5min)`) -- measurement 0358's console, both. No clock in it.
const WAITED_ON: [(&str, &str); 2] = [("State 'stop-", "' timed out"), ("Job ", "/stop running (")];

/// How long a machine took to stop, by the kernel's clock: from the first
/// line of `said` -- its plain console ([`crate::qemu::plain`]) -- holding
/// `reason`, at its stamp, or at the first stamped line after it where the
/// line has none (`atomos-init` writes its reasons to the console, not to
/// the kernel's log, after the waits it names: a stop is timed from its
/// reason on, never with what came before it); to the first of the
/// kernel's last words ([`STOPPED`]) after it. None where no line holds
/// `reason`, or the machine said no stamped last word after it.
#[must_use]
pub fn stop_took(said: &str, reason: &str) -> Option<Duration> {
    let last = |line: &str| STOPPED.iter().any(|word| line.contains(word));
    let mut stamped = said
        .lines()
        .skip_while(|line| !line.contains(reason))
        .filter_map(|line| Some((line, kernel_time(line)?)));
    let (first, from) = stamped.next()?;
    if last(first) {
        return Some(Duration::ZERO);
    }
    let (_, to) = stamped.find(|(line, _)| last(line))?;
    Some(to.saturating_sub(from))
}

/// The first line of `said` from the one holding `reason` on in which
/// systemd says its stop waited on a unit ([`WAITED_ON`]).
fn waited_on<'said>(said: &'said str, reason: &str) -> Option<&'said str> {
    said.lines()
        .skip_while(|line| !line.contains(reason))
        .find(|line| {
            WAITED_ON
                .iter()
                .any(|(first, then)| line.find(first).is_some_and(|at| line[at..].contains(then)))
        })
}

atomos_error::error! {
    /// A stop held up: a machine that did not stop within [`STOP_BOUND`] of
    /// the reason it stopped for, or whose systemd said it waited on a unit
    /// ([`stopped_within`]).
    #[error(
        "a stop held up: from {reason:?} to the kernel's last word{took}, its liveness bound \
         {within:?}{waited}\n\
         its slowest stretch since: {stretch}\n\
         what it said, the journal on its console:\n{said}",
        took = took.map_or_else(
            || " no stamped time: it said no last word after it".to_owned(),
            |took| format!(" {:.2} s by the kernel's clock", took.as_secs_f64())
        ),
        waited = waited.as_ref().map_or_else(String::new, |line| format!(
            "; systemd waited on a unit its stop did not end: {line:?}"
        )),
        stretch = since(said, reason)
    )]
    #[derive(Debug, Clone, PartialEq)]
    pub struct HeldStop {
        /// What the line holds that the machine stopped for.
        pub reason: String,
        /// How long it may take.
        pub within: Duration,
        /// How long it took, where it stopped at all.
        pub took: Option<Duration>,
        /// The line in which systemd said its stop waited on a unit, if any.
        pub waited: Option<String>,
        /// Everything the machine said, escape sequences taken out.
        pub said: String,
    }
}

/// The slowest stretch of what a machine `said` from the first line
/// holding `reason` on, as a failure says it: the wait that held its stop
/// up, and the line that ended it -- the waiting program's own, or
/// systemd's where it ended the wait.
fn since(said: &str, reason: &str) -> String {
    said.find(reason)
        .map(|at| said[..at].rfind('\n').map_or(0, |line| line + 1))
        .and_then(|start| slowest(&said[start..], Duration::MAX))
        .map_or_else(
            || "no two lines stamped from the reason on".to_owned(),
            |stretch| stretch.to_string(),
        )
}

/// That a machine stopped on purpose, for the line holding `reason`, with
/// nothing holding its stop up: systemd says of no unit that its stop
/// waited -- a stop state timed out, a stop job shown running -- which
/// needs no clock and says what was wrong, and the kernel's last word came
/// within [`STOP_BOUND`] of the reason ([`stop_took`]), which catches a
/// hold nothing said. It answers how long the stop took.
///
/// # Errors
///
/// [`HeldStop`] where systemd said a stop waited, the stop took longer, or
/// the machine stopped at no stamped time after the reason: boxed, as it
/// carries a whole console.
pub fn stopped_within(said: &str, reason: &str) -> Result<Duration, Box<HeldStop>> {
    let took = stop_took(said, reason);
    let waited = waited_on(said, reason);
    match took {
        Some(took) if took <= STOP_BOUND && waited.is_none() => Ok(took),
        _ => Err(Box::new(HeldStop {
            reason: reason.to_owned(),
            within: STOP_BOUND,
            took,
            waited: waited.map(str::to_owned),
            said: said.to_owned(),
        })),
    }
}

/// What a machine told `line` on its daemon's line -- `ask`, a round, or
/// `full`, the places filled -- which answered it not within `patience`,
/// says: the line, the bound, the load it met, and what the machine `said`
/// since it was told.
#[must_use]
pub fn unanswered(line: &str, patience: Duration, said: &str) -> String {
    format!(
        "no answer to {line:?} within {patience:?} of asking; the load it met: {}\n{said}",
        Contention::now()
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Stretch, kernel_time, reached, reached_within, slowest, unanswered};
    use crate::timeout::Timeout;

    /// The desktop's milestones in QA's first effect run of 2026-12-22, as
    /// the machine said them.
    const MACHINE_ID: &str =
        "[   24.539263] atomos-init: the machine ID is 86181539fc22449390d398a9a70f8333";
    const GRAPHICAL: &str =
        "[   40.622976] systemd[1]: Reached target graphical.target - Graphical Interface.";
    const SERVED: &str =
        "[   41.804832] env[658]: serving wayland-1 on DISPLAY-1, 1280x800 at 74.994 Hz";

    /// What the compositor's line holds once it serves on the screen.
    const SERVING: &str = "serving wayland-1 on DISPLAY-1";

    /// Its console around them, escape sequences and all.
    fn said() -> String {
        const ESCAPE: char = '\u{1b}';
        format!(
            "BdsDxe: starting Boot0001\r\n\
             [    0.000000] Linux version 6.12.122+deb13-amd64\r\n\
             [    3.517078] Run /init as init process\r\n\
             [    7.506939] atomos-init: the system is read from /dev/vda2 through dm-verity\r\n\
             [   11.100157] atomos-init: the image's signed PCR policy is handed to systemd\r\n\
             {MACHINE_ID}\r\n\
             {ESCAPE}[0;32m  OK  {ESCAPE}[0m] Reached target {ESCAPE}[0;1;39mgraphical.target{ESCAPE}[0m\r\n\
             {GRAPHICAL}\r\n\
             {SERVED}\r\n\
             [   90.000000] systemd[1]: a line long after, which no bound reaches\r\n"
        )
    }

    /// [`said`] up to the compositor's line, which it never says.
    fn hung() -> String {
        let said = said();
        let end = said.find(SERVED).expect("the compositor's line");
        said[..end].to_owned()
    }

    /// The time a line of [`said`] is stamped with.
    fn at(line: &str) -> Duration {
        kernel_time(line).expect("a stamped line")
    }

    #[test]
    fn a_line_s_time_is_its_kernel_stamp() {
        assert_eq!(
            at(SERVED),
            Duration::from_secs(41) + Duration::from_micros(804_832)
        );
        assert_eq!(
            kernel_time("  [ 0.5 ] indented"),
            Some(Duration::from_millis(500))
        );
        assert_eq!(kernel_time("env[611]: serving wayland-1"), None);
        assert_eq!(kernel_time("[ soon ] serving"), None);
        assert_eq!(kernel_time("[ -1.0 ] serving"), None);
        assert_eq!(kernel_time("[ inf ] serving"), None);
        assert_eq!(kernel_time("[ 1.0 serving"), None);
        assert_eq!(kernel_time("[ 1e30 ] serving"), None);
    }

    #[test]
    fn the_slowest_stretch_is_the_longest_silence_up_to_the_point_reached() {
        let said = super::super::qemu::plain(&said());
        let stretch = slowest(&said, at(SERVED)).expect("a stretch");
        assert_eq!(
            stretch,
            Stretch {
                from: at(MACHINE_ID),
                before: MACHINE_ID.to_owned(),
                to: at(GRAPHICAL),
                after: GRAPHICAL.to_owned(),
            }
        );
        assert_eq!(
            Some(stretch.length()),
            at(GRAPHICAL).checked_sub(at(MACHINE_ID))
        );
        assert_eq!(
            stretch.to_string(),
            format!("16.08 s, from {MACHINE_ID:?}\n  to {GRAPHICAL:?}")
        );
        // Up to the machine ID, the stretch that ended there.
        let stretch = slowest(&said, at(MACHINE_ID)).expect("a stretch");
        assert_eq!(stretch.after, MACHINE_ID);
        assert!(stretch.before.ends_with("handed to systemd"), "{stretch}");
        // Two as long: the first.
        let even = "[ 1.0 ] a\n[ 2.0 ] b\n[ 3.0 ] c\n";
        assert_eq!(
            slowest(even, Duration::MAX).map(|stretch| stretch.before),
            Some("[ 1.0 ] a".to_owned())
        );
        // A line stamped earlier than the one before it is no stretch.
        let stepped = "[ 5.0 ] a\n[ 4.0 ] b\n";
        assert_eq!(
            slowest(stepped, Duration::MAX).map(|stretch| stretch.length()),
            Some(Duration::ZERO)
        );
        // Fewer than two lines stamped by then.
        assert_eq!(slowest(&said, Duration::ZERO), None);
        assert_eq!(slowest("", Duration::MAX), None);
    }

    #[test]
    fn a_point_is_reached_at_its_line_s_stamp_however_late_the_line_is_looked_for() {
        // State transition: not yet said at the first look, said at the
        // second. The time is the kernel's stamp of the line, whatever the
        // host's clock said when it was read.
        let mut looks = 0;
        let reached_at = reached(
            || {
                looks += 1;
                if looks == 1 { hung() } else { said() }
            },
            SERVING,
            Timeout::Boot,
        );
        assert_eq!(reached_at, Ok(at(SERVED)));
        assert_eq!(looks, 2);
        // Already said at the first look: answered at once.
        assert_eq!(
            reached_within(said, "graphical.target - Graphical", Duration::ZERO),
            Ok(at(GRAPHICAL))
        );
    }

    #[test]
    fn a_line_without_a_stamp_reaches_no_point_and_a_stamped_one_after_it_does() {
        // Partition: the marker on an unstamped line alone, and with a
        // stamped line after it.
        let unstamped = "env[611]: serving wayland-1 on DISPLAY-1\n";
        let unreached = reached_within(|| unstamped.to_owned(), SERVING, Duration::ZERO)
            .expect_err("no stamped line holds it");
        assert_eq!(unreached.said, unstamped);
        let then = format!("{unstamped}{SERVED}\n");
        assert_eq!(
            reached_within(|| then.clone(), SERVING, Duration::ZERO),
            Ok(at(SERVED))
        );
    }

    #[test]
    fn a_boot_that_never_reaches_its_point_is_one_that_hangs_said_with_its_whole_console() {
        // The breaker of the liveness bound: a compositor that never
        // serves. What fails says the marker and the patience, where the
        // boot was silent longest, the load, and every line the machine
        // said, from the firmware's first.
        let patience = Duration::ZERO;
        let unreached = reached_within(hung, SERVING, patience).expect_err("it never serves");
        assert_eq!(unreached.marker, SERVING);
        assert_eq!(unreached.patience, patience);
        assert_eq!(unreached.said, super::super::qemu::plain(&hung()));
        assert!(unreached.said.starts_with("BdsDxe: starting Boot0001\n"));
        assert!(unreached.said.ends_with(&format!("{GRAPHICAL}\n")));
        assert_eq!(
            atomos_error::said(&*unreached),
            format!(
                "no line holding {SERVING:?} within 0ns of waiting for it: a boot that hangs, \
                 past its liveness bound\n\
                 its slowest stretch: 16.08 s, from {MACHINE_ID:?}\n  to {GRAPHICAL:?}\n\
                 the load it met: {}\n\
                 what it said, the journal on its console:\n{}",
                unreached.contention, unreached.said
            )
        );
        // A console with fewer than two stamped lines has no stretch to name.
        let silent = reached_within(
            || "BdsDxe: starting Boot0001\n".to_owned(),
            SERVING,
            patience,
        )
        .expect_err("it never serves");
        let told = atomos_error::said(&*silent);
        assert!(
            told.contains("\nits slowest stretch: no two lines of its console stamped\n"),
            "{told}"
        );
    }

    #[test]
    fn a_line_unanswered_names_itself_its_patience_the_load_and_what_was_said() {
        let patience = Timeout::Scenario.duration();
        let said = unanswered("ask", patience, "TESTD round 2\n");
        assert!(
            said.starts_with(&format!(
                "no answer to \"ask\" within {patience:?} of asking; the load it met: the host's tasks "
            )),
            "{said}"
        );
        assert!(said.ends_with("\nTESTD round 2\n"), "{said}");
    }

    /// The reason a machine of the vault's test stopped for, as its keyring
    /// says it.
    const REASON: &str = "atomos-keyring: the vault does not open";

    /// The status line systemd redraws while the floor's stop waits, as the
    /// held halt's console says it, but for its times.
    const JOB: &str = "Job atomos-update-floor.service/stop running";

    /// A halt as a machine whose vault did not open said it on 2026-12-24
    /// (measurement 0358, `wrong/serial.log`, shortened): held up by the
    /// minimum's wait for the clock, which its stop signal never reached,
    /// or not.
    fn halted(held: bool) -> String {
        if held {
            format!(
                "[    7.800222] systemd[1]: Starting atomos-update-floor.service...\n\
                 [    8.936086] atomos-keyring[466]: {REASON}: this passphrase does not open \
                 the vault\n\
                 [    9.532654] systemd[1]: Stopped nftables.service - nftables.\n\
                 [*     ] {JOB} (2s / 5min)\n\
                 [  129.523877] atomos-time[523]: atomos-time: the clock is not synchronised \
                 after 120 s: no source met the quorum yet\n\
                 [  129.598395] systemd[1]: Stopped atomos-update-floor.service.\n\
                 [  130.966396] systemd-shutdown[1]: Halting system.\n\
                 [  130.974608] reboot: System halted\n"
            )
        } else {
            format!(
                "[    5.972613] systemd[1]: Starting atomos-update-floor.service...\n\
                 [    6.720765] atomos-keyring[457]: {REASON}: this passphrase does not open \
                 the vault\n\
                 [    7.109375] systemd[1]: Stopped atomos-update-floor.service.\n\
                 [    8.290000] systemd-shutdown[1]: Halting system.\n\
                 [    8.296287] reboot: System halted\n"
            )
        }
    }

    #[test]
    fn a_stop_takes_from_its_reason_s_stamp_to_the_kernel_s_last_word() {
        // Partition: each of the kernel's three last words; the reason on a
        // stamped line, and on one without a stamp, timed from the first
        // stamped line after it -- what came before the reason is not the
        // stop's.
        let took = |said: &str| super::stop_took(said, REASON);
        assert_eq!(
            took(&halted(false)),
            Some(Duration::from_micros(8_296_287 - 6_720_765))
        );
        for word in super::STOPPED {
            let said = format!("[ 2.0 ] a\n[ 3.5 ] {REASON}\n[ 4.0 ] b\n[ 5.0 ] {word}\n");
            assert_eq!(took(&said), Some(Duration::from_millis(1500)), "{word}");
        }
        let unstamped = format!("[ 2.0 ] a\n{REASON}\n[ 3.0 ] b\n[ 5.0 ] reboot: Power down\n");
        assert_eq!(took(&unstamped), Some(Duration::from_secs(2)));
        // atomos-init's: its reason unstamped, the kernel's last word the
        // next stamped line.
        let at_once = format!("[ 2.0 ] a\n{REASON}\n[ 17.0 ] reboot: System halted\n");
        assert_eq!(took(&at_once), Some(Duration::ZERO));
        // The first line that holds it, and the first last word after it.
        let twice = format!(
            "[ 1.0 ] {REASON}\n[ 2.0 ] {REASON}\n[ 3.0 ] reboot: System halted\n[ 9.0 ] reboot: \
             System halted\n"
        );
        assert_eq!(took(&twice), Some(Duration::from_secs(2)));
        // Boundaries: no such line, no last word after it -- one said
        // before it is none -- and a last word unstamped.
        assert_eq!(took("[ 1.0 ] reboot: System halted\n"), None);
        assert_eq!(
            took(&format!("[ 1.0 ] reboot: Power down\n[ 2.0 ] {REASON}\n")),
            None
        );
        assert_eq!(
            took(&format!("[ 1.0 ] {REASON}\nreboot: Power down\n")),
            None
        );
        assert_eq!(took(&format!("{REASON}\nreboot: Power down\n")), None);
    }

    #[test]
    fn a_stop_within_its_bound_answers_how_long_it_took() {
        assert_eq!(
            super::stopped_within(&halted(false), REASON),
            Ok(Duration::from_micros(8_296_287 - 6_720_765))
        );
        // Boundary: a stop that takes its whole bound is within it, one a
        // microsecond longer is not.
        let after = |end: &str| format!("[ 1.000000 ] {REASON}\n[ {end} ] reboot: Power down\n");
        assert_eq!(
            super::stopped_within(&after("31.000000"), REASON),
            Ok(super::STOP_BOUND)
        );
        let held = super::stopped_within(&after("31.000001"), REASON)
            .expect_err("a microsecond past its bound");
        assert_eq!(held.took, Some(Duration::from_micros(30_000_001)));
        assert_eq!(held.waited, None);
        // A line of systemd's waiting before the reason is no wait of the
        // stop's.
        let before = format!("[ 0.5 ] {JOB} (2s / 1min 30s)\n{}", after("2.0"));
        assert_eq!(
            super::stopped_within(&before, REASON),
            Ok(Duration::from_secs(1))
        );
    }

    #[test]
    fn a_stop_systemd_says_waited_is_held_however_quick_it_was() {
        // The oracle without a clock: within its bound, and still a hold,
        // by each of the two things systemd says of a stop that waited.
        for waited in [
            "[ 1.5 ] systemd[1]: atomos-update-floor.service: State 'stop-sigterm' timed out. \
             Killing.",
            "[***   ] Job atomos-update-floor.service/stop running (2s / 1min 30s)",
        ] {
            let said = format!("[ 1.0 ] {REASON}\n{waited}\n[ 3.0 ] reboot: System halted\n");
            let held = super::stopped_within(&said, REASON).expect_err(waited);
            assert_eq!(held.took, Some(Duration::from_secs(2)), "{waited}");
            assert_eq!(held.waited.as_deref(), Some(waited));
            let told = atomos_error::said(&*held);
            assert!(
                told.contains(&format!(
                    "; systemd waited on a unit its stop did not end: {waited:?}\n"
                )),
                "{told}"
            );
        }
        // Neither half alone: a unit's start timed out, a start job shown
        // running.
        for passed in [
            "[ 1.5 ] systemd[1]: x.service: State 'start' timed out. Terminating.",
            "[***   ] Job x.service/start running (2s / 1min 30s)",
        ] {
            let said = format!("[ 1.0 ] {REASON}\n{passed}\n[ 3.0 ] reboot: System halted\n");
            assert!(super::stopped_within(&said, REASON).is_ok(), "{passed}");
        }
    }

    #[test]
    fn a_stop_held_up_by_a_unit_its_signal_never_reached_is_said_with_the_wait_that_held_it() {
        // The breaker of the bound: the halt of 2026-12-24, held by a unit
        // whose stop signal never reached its program, until the program's
        // own wait ended. What fails says the reason, the bound, how long
        // it took, the line in which systemd waited, and the stretch that
        // held it -- ended by the waiting program's own line.
        let said = halted(true);
        let held = super::stopped_within(&said, REASON)
            .expect_err("a stop of 122 s is past half a minute");
        assert_eq!(
            *held,
            super::HeldStop {
                reason: REASON.to_owned(),
                within: super::STOP_BOUND,
                took: Some(Duration::from_micros(130_974_608 - 8_936_086)),
                waited: Some(format!("[*     ] {JOB} (2s / 5min)")),
                said: said.clone(),
            }
        );
        let told = atomos_error::said(&*held);
        assert!(
            told.starts_with(&format!(
                "a stop held up: from {REASON:?} to the kernel's last word 122.04 s by the \
                 kernel's clock, its liveness bound 30s; systemd waited on a unit its stop did \
                 not end: \"[*     ] {JOB} (2s / 5min)\"\n\
                 its slowest stretch since: 119.99 s, from \"[    9.532654] systemd[1]: Stopped \
                 nftables.service - nftables.\"\n  to \"[  129.523877] atomos-time[523]: \
                 atomos-time: the clock is not synchronised after 120 s: no source met the quorum \
                 yet\"\n\
                 what it said, the journal on its console:\n"
            )),
            "{told}"
        );
        assert!(told.ends_with(&said), "{told}");
        // A machine that never said its end: no time, and no stretch where
        // fewer than two lines are stamped from the reason on.
        let unended = format!("[ 1.0 ] {REASON}\n");
        let held = super::stopped_within(&unended, REASON).expect_err("it never stopped");
        assert_eq!(held.took, None);
        let told = atomos_error::said(&*held);
        assert!(
            told.starts_with(&format!(
                "a stop held up: from {REASON:?} to the kernel's last word no stamped time: it \
                 said no last word after it, its liveness bound 30s\n\
                 its slowest stretch since: no two lines stamped from the reason on\n"
            )),
            "{told}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! A bound on how long a machine took to reach a point of its boot, by the
//! kernel's own clock, and what a failure of it says: where the boot was
//! slow, and the load it met.
//!
//! A boot's time is read from its console, where the kernel stamps every
//! line with the seconds since it started (`[    7.075637] ...`), so that
//! what the host's test process waits for, and when it looks, is no part
//! of it ([`kernel_time`]). A boot past its bound names its slowest stretch
//! -- the longest the console was silent before the point bounded, from
//! the line before to the line that ended it ([`slowest`]) -- and the load
//! the machine met then ([`crate::contention::Contention`]), so that a red
//! that comes from a host under load reads as one, and a step of the boot
//! that hangs is named by the lines around it ([`within`]).

use std::fmt;
use std::time::Duration;

use crate::contention::Contention;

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

/// What a boot `what` -- "the compositor served" -- that took `took` by the
/// kernel's clock, past its `bound`, says: its time and bound, its slowest
/// stretch up to then in what the machine `said`, and the load it met.
/// None within the bound.
#[must_use]
pub fn past(
    what: &str,
    said: &str,
    took: Duration,
    bound: Duration,
    contention: &Contention,
) -> Option<String> {
    (took >= bound).then(|| {
        let stretch = slowest(&crate::qemu::plain(said), took).map_or_else(
            || "no two lines of its console stamped by then".to_owned(),
            |stretch| stretch.to_string(),
        );
        format!(
            "{what} {took:?} after the kernel started, past {bound:?}\n\
             its slowest stretch by then: {stretch}\n\
             the load it met: {contention}"
        )
    })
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

/// A boot `what` held to its `bound`: `took`, by the kernel's clock,
/// within it.
///
/// # Panics
///
/// Where `took` is not within `bound`, saying [`past`] with the load now.
pub fn within(what: &str, said: &str, took: Duration, bound: Duration) {
    if let Some(why) = past(what, said, took, bound, &Contention::now()) {
        panic!("{why}");
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Stretch, kernel_time, past, slowest, unanswered, within};
    use crate::contention::Contention;

    /// The desktop's milestones in QA's first effect run of 2026-12-22, as
    /// the machine said them.
    const MACHINE_ID: &str =
        "[   24.539263] atomos-init: the machine ID is 86181539fc22449390d398a9a70f8333";
    const GRAPHICAL: &str =
        "[   40.622976] systemd[1]: Reached target graphical.target - Graphical Interface.";
    const SERVED: &str =
        "[   41.804832] env[658]: serving wayland-1 on DISPLAY-1, 1280x800 at 74.994 Hz";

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

    /// The time a line of [`said`] is stamped with.
    fn at(line: &str) -> Duration {
        kernel_time(line).expect("a stamped line")
    }

    /// The desktop's bound: the compositor serves within it.
    const BOUND: Duration = Duration::from_secs(30);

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
    fn the_slowest_stretch_is_the_longest_silence_up_to_the_point_bounded() {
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
    fn a_boot_past_its_bound_names_its_slowest_stretch_and_the_load_it_met() {
        let contention = Contention {
            processors: None,
            disks: None,
            beside: None,
        };
        let told = past(
            "the compositor served",
            &said(),
            at(SERVED),
            BOUND,
            &contention,
        )
        .expect("past its bound");
        assert_eq!(
            told,
            format!(
                "the compositor served 41.804832s after the kernel started, past 30s\n\
                 its slowest stretch by then: 16.08 s, from {MACHINE_ID:?}\n  to {GRAPHICAL:?}\n\
                 the load it met: {contention}"
            )
        );
        assert_eq!(
            past("the compositor served", "", BOUND, BOUND, &contention),
            Some(format!(
                "the compositor served 30s after the kernel started, past 30s\n\
                 its slowest stretch by then: no two lines of its console stamped by then\n\
                 the load it met: {contention}"
            ))
        );
        let early = at(MACHINE_ID);
        assert_eq!(past("served", &said(), early, BOUND, &contention), None);
        within("served", &said(), early, BOUND);
    }

    #[test]
    fn a_line_unanswered_names_itself_its_patience_the_load_and_what_was_said() {
        let said = unanswered("ask", BOUND, "TESTD round 2\n");
        assert!(
            said.starts_with(
                "no answer to \"ask\" within 30s of asking; the load it met: the host's tasks "
            ),
            "{said}"
        );
        assert!(said.ends_with("\nTESTD round 2\n"), "{said}");
    }

    #[test]
    #[should_panic(
        expected = "the compositor served 41.804832s after the kernel started, past 30s"
    )]
    fn a_boot_held_past_its_bound_fails_its_test() {
        within("the compositor served", &said(), at(SERVED), BOUND);
    }
}

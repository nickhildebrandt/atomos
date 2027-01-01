// SPDX-License-Identifier: Apache-2.0

//! `app-starts`' early clicks: after a cached run that was recorded, each
//! app opened once more with its dock item clicked half a second after
//! Super ([`EARLY`]), as a person's quick click comes, where the measured
//! starts give the overview a second and a half
//! ([`crate::overview::DOCK_SHOWN`]) -- a guest's click at half a second
//! opened nothing (2026-12-29). Whether each window came, and its first
//! frame's time from the click, is said and counted apart
//! (`early-opened`, `early-unopened`); no figure of the counted starts
//! comes from them, and a click that opened nothing judges nothing
//! ([`early`]).

use std::time::Duration;

use atomos_frametrace::suites::ms;
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use super::{Presentations, Shaders};
use crate::launcher::{self, Launched, Launches, Unseen};
use crate::machine::Machine;
use crate::manager::Units;
use crate::starts::{self, Alone, App, Cache, Person, apps_slice};

/// How long the overview is given before the dock is clicked in the early
/// starts ([`early`]): the half second a person's click may come after
/// Super, the overview's own passage and as long again
/// ([`crate::overview::OVERVIEW`]).
pub const EARLY: Duration = crate::overview::OVERVIEW;

/// What an early start reads: the compositor's first presentation of the
/// window the click opened, from the click on.
struct Seen<'a, P>(&'a mut P);

impl<U, P: Presentations> starts::Reading<U> for Seen<'_, P> {
    type Begun = P::Listening;
    type Read = i64;
    type Refusal = Unseen;

    fn begin(&mut self) -> Result<Self::Begun, Unseen> {
        Ok(self.0.listen())
    }

    fn read(
        &mut self,
        listening: Self::Begun,
        _: &mut U,
        Launched {
            requested_us: requested,
            pid,
        }: Launched,
    ) -> Result<i64, Unseen> {
        self.0
            .presented(listening, pid)
            .map(|presented| presented.at_us - requested)
    }
}

/// The person's launcher told to click the dock [`EARLY`] after Super.
pub fn hurried<U, D, W, F, K>(person: &mut Person<U, launcher::Shell<'_, D, W, F, K>>) {
    person.launcher.shown = EARLY;
}

/// `record`, a cached run's that was recorded, with each app of `apps`
/// -- the person `uid`'s -- opened once more after `hurry` told `person`'s
/// launcher to click the dock [`EARLY`] after Super, as a person's quick
/// click comes (the coordinator's word of 2026-12-29): whether its window
/// came and when, `session` heard for it, counted apart from the measured
/// starts and judging nothing of them -- a click that opens nothing is said
/// as such. An uncached run, or one not recorded, is returned as it is.
#[must_use]
pub fn early<U: Units + Launches, P: Presentations>(
    machine: &Machine,
    (uid, apps): (u32, &[App]),
    (person, session): (&mut U, &mut P),
    (shaders, mut record): (Shaders, Conclusion),
    hurry: impl FnOnce(&mut U),
) -> Conclusion {
    if shaders == Shaders::Uncached || record.verdict != Verdict::Recorded {
        return record;
    }
    hurry(person);
    let slice = apps_slice(uid);
    let (mut opened, mut unopened) = (0, 0);
    let mut said = Vec::new();
    for app in apps {
        let start = format!(
            "{} opened early, its dock item clicked {} ms after Super, counted apart",
            app.name,
            EARLY.as_millis()
        );
        let mut seen = Seen(&mut *session);
        let warm = (Cache::Warm, &mut said);
        match starts::alone(machine, person, (&slice, app), warm, &mut seen) {
            Alone::Read { read, stalls } => {
                opened += 1;
                said.push(format!(
                    "{start}: opened, its first frame {} after the click{}",
                    ms(Some(read)),
                    stalls.map_or_else(String::new, super::beside)
                ));
            }
            Alone::Unmeasured(why) => {
                unopened += 1;
                said.push(format!("{start}: not opened: {why}"));
            }
            Alone::Refused(unseen) => said.push(format!(
                "{start}: its window's first frame was not read: {}",
                atomos_error::said(&unseen)
            )),
            Alone::Unstopped(why) => {
                record.verdict = Verdict::Invalid;
                said.push(format!("nothing more is opened early: {why}"));
                break;
            }
            Alone::Occupied(why) => {
                record.verdict = Verdict::Unmet;
                said.push(format!("nothing more is opened early: {why}"));
                break;
            }
        }
    }
    record
        .measures
        .push(Measure::new("early-opened", opened, Unit::Count));
    record
        .measures
        .push(Measure::new("early-unopened", unopened, Unit::Count));
    record.evidence.extend(said);
    record
}

#[cfg(test)]
mod tests {
    use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

    use crate::claims::app_starts::tests::{Disturbed, INSTANCE, Played, Shown, app, laid_out};
    use crate::launcher;
    use crate::machine::Machine;
    use crate::starts::{App, Person};

    /// The early starts of `apps` after a run of `shaders` that came to
    /// `verdict`, on a laid-out machine whose manager, launcher and
    /// compositor `configure` sets: the record, and how often the launcher
    /// was hurried.
    fn opened_early(
        configure: &dyn Fn(&mut Played<'_>, &mut Shown),
        apps: &[App],
        (shaders, verdict): (crate::claims::app_starts::Shaders, Verdict),
    ) -> (Conclusion, u32) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path());
        std::fs::create_dir_all(machine.path(INSTANCE)).expect("the played trace's place");
        let mut played = Played::new(&machine);
        let mut shown = Shown::default();
        configure(&mut played, &mut shown);
        let mut hurried = 0;
        let record = super::early(
            &machine,
            (1000, apps),
            (&mut played, &mut shown),
            (
                shaders,
                Conclusion {
                    claim: crate::claims::app_starts::CLAIM.to_owned(),
                    requirements: Vec::new(),
                    verdict,
                    measures: Vec::new(),
                    evidence: Vec::new(),
                },
            ),
            |_| hurried += 1,
        );
        (record, hurried)
    }

    /// What an early start of the played app is said as.
    const EARLY_START: &str =
        "org-example-One opened early, its dock item clicked 500 ms after Super, counted apart";

    /// Verifies: after a cached run that was recorded, each app is opened
    /// once more with its dock clicked half a second after Super, apart from
    /// the counted starts: a window that came said with its first frame's
    /// time from the click, a click that opened nothing said and counted as
    /// such, a window whose frame was not read neither. Technique: partition
    /// (each way a start comes to). Oracle: specification -- the
    /// coordinator's word of 2026-12-29 (one start per app at 0.5 s, counted
    /// apart).
    #[test]
    fn a_recorded_run_opens_each_app_once_more_early_and_counts_it_apart() {
        let cached = (
            crate::claims::app_starts::Shaders::Cached,
            Verdict::Recorded,
        );
        let (record, hurried) = opened_early(
            &|played, _| played.failing = (true, false, false),
            &[app(), app()],
            cached,
        );
        assert_eq!((record.verdict, hurried), (Verdict::Recorded, 1));
        assert_eq!(
            record.evidence,
            [
                format!("{EARLY_START}: opened, its first frame 569.0 ms after the click"),
                format!("{EARLY_START}: not opened: org.example.One was not opened: no window"),
            ]
        );
        assert_eq!(
            record.measures,
            [
                Measure::new("early-opened", 1, Unit::Count),
                Measure::new("early-unopened", 1, Unit::Count),
            ]
        );
        let (record, _) = opened_early(
            &|played, _| played.disturbed = Disturbed::Stalls,
            &[app()],
            cached,
        );
        assert_eq!(
            record.evidence,
            [format!(
                "{EARLY_START}: opened, its first frame 569.0 ms after the click; stalled on \
                 memory: its own 0 microseconds (its app's and the compositor's), the machine's \
                 10000"
            )]
        );
        let (record, _) = opened_early(&|_, shown| shown.never = true, &[app()], cached);
        assert_eq!(
            record.evidence,
            [format!(
                "{EARLY_START}: its window's first frame was not read: process 1000 showed no \
                 window within 30 s"
            )]
        );
    }

    /// Verifies: a person's app or an app's unit not stopped ends the early
    /// starts, unmet and invalid; an uncached run, or one not recorded,
    /// opens nothing early. Technique: partition. Oracle: specification --
    /// the coordinator's word of 2026-12-29.
    #[test]
    fn early_starts_end_as_the_counted_ones_and_follow_only_a_recorded_cached_run() {
        let cached = (
            crate::claims::app_starts::Shaders::Cached,
            Verdict::Recorded,
        );
        let (record, _) = opened_early(
            &|played, _| {
                played.from = 0;
                played.disturbed = Disturbed::Opens;
            },
            &[app(), app()],
            cached,
        );
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record.evidence[0]
                .starts_with("nothing more is opened early: the person opened an app"),
            "{record:?}"
        );
        assert_eq!(record.evidence.len(), 1, "{record:?}");
        let (record, _) = opened_early(
            &|played, _| {
                played.from = 0;
                played.failing = (false, true, false);
            },
            &[app()],
            cached,
        );
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(
            record.evidence[0].starts_with("nothing more is opened early: "),
            "{record:?}"
        );
        for asked in [
            (
                crate::claims::app_starts::Shaders::Uncached,
                Verdict::Recorded,
            ),
            (crate::claims::app_starts::Shaders::Cached, Verdict::Invalid),
        ] {
            let (record, hurried) = opened_early(&|_, _| {}, &[app()], asked);
            assert_eq!(
                (record.measures.len(), record.evidence.len(), hurried),
                (0, 0, 0)
            );
        }
    }

    /// Verifies: the person's launcher is told to click the dock half a
    /// second after Super. Technique: state transition. Oracle:
    /// specification -- the coordinator's word of 2026-12-29.
    #[test]
    fn the_hurried_launcher_clicks_half_a_second_after_super() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let mut person = Person {
            units: (),
            launcher: launcher::Shell {
                machine: &machine,
                drive: (),
                windows: (),
                front: (),
                clock: (),
                openings: Vec::new(),
                shown: crate::overview::DOCK_SHOWN,
                empty: (640, 400),
            },
        };
        super::hurried(&mut person);
        assert_eq!(person.launcher.shown, crate::overview::OVERVIEW);
    }
}

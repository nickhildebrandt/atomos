// SPDX-License-Identifier: Apache-2.0

//! The long run (Q-266; the coordinator's ruling of 2026-12-31 on the
//! eight-hour router): a machine left to live the hours
//! `ATOMOS_TEST_LONG_RUN` says ([`qemu::LongRun`]) on the clock every
//! machine of its test shares, beside its neighbours -- its certificates'
//! periods short, so that each is renewed several times in its hours; its
//! resources sampled by its daemon from its start and judged by their slope
//! once it is over (roadmap M0.138); a short set of its claims asked once
//! after each hour ([`HOURLY`]), and every claim at its end. What of the
//! short set held in the first round and did not in an hour is said with
//! its hour, beside what the round at its end lost; the run goes on to its
//! end all the same.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Error;
use atomos_test_answer::Speaker;
use atomos_test_world::endurance;

use super::super::qemu::{self, Asked};
use super::super::report;
use super::{A_TEST, Endurance};

/// How often the long run asks its short set ([`HOURLY`]): an hour of the
/// clock every machine of its test shares, as many of them as the long run
/// is told to live ([`qemu::LongRun`]). The virtual clock, on which a
/// machine's own time raced ahead of its neighbours' (measurement 0108),
/// is no long run's: what one machine issues for an hour has ended for
/// another before it began there (the eight-hour router, open-reds
/// dc3e7067f8).
pub(super) const HOUR: Duration = qemu::LongRun::HOUR;

/// The long run's short set (the coordinator's ruling of 2026-12-31): what
/// the hours wear down first -- a lease, the name service, trusted time,
/// room and memory -- each an id, or, ending in `/`, every id it begins.
const HOURLY: [&str; 7] = [
    "networks:lease_name_held/",
    "dns:resolves_through_itself",
    "time:synchronised",
    "storage:room/",
    "journal:files_at_most",
    "memory:upper",
    "memory:services/guaranteed",
];

/// Of `claims`, the image's (docs/boot/testd.md, a claim a line, its id
/// first), the ids of the long run's short set ([`HOURLY`]).
fn hourly(claims: &str) -> Vec<&str> {
    claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|id| {
            HOURLY.iter().any(|of| {
                if of.ends_with('/') {
                    id.starts_with(of)
                } else {
                    id == of
                }
            })
        })
        .collect()
}

/// How long the machine's daemon is given to say it samples its
/// resources, and to judge each by its slope once told the long run is
/// over (roadmap M0.138): a few hundred series of samples, one every ten
/// minutes of its hours.
const JUDGED: Duration = Duration::from_mins(5);

/// What of the long run's short set held in the first round and did not in
/// its hours ([`asked_in_its_hour`]): each claim's id, where it was
/// written, and the hour -- what every other round counts lost, a claim
/// that held before it and not again, with its origin ([`super::lost`]).
pub(super) type Lost = Vec<(String, String, u32)>;

/// The long run `asked`, where one was ([`qemu::LongRun::asked`]): what
/// [`lived`] comes to -- its resources judged, and what of its short set,
/// of the `claims` that held in the first round, `held`, did not hold in
/// its hours. A run, and a step of a test that names it, ask
/// it only where one was ([`super::Disturbance::applies`]); where none was,
/// it is refused here all the same, before anything is asked of `image`
/// or of its `prober`.
///
/// # Errors
///
/// No long run was asked for, or [`lived`]'s.
pub(super) fn lived_as_asked(
    machines: (&mut dyn Asked, Option<&mut dyn Asked>),
    claims: (&str, &BTreeMap<String, String>),
    asked: Option<qemu::LongRun>,
) -> Result<(Option<Endurance>, Lost), Error> {
    let long_run = asked.ok_or_else(|| anyhow::anyhow!("no long run was asked for"))?;
    let (endured, hours) = lived(machines, claims, long_run)?;
    Ok((Some(endured), hours))
}

/// The long run, `long_run` (Q-266; the coordinator's ruling of 2026-12-31
/// on the eight-hour router): `image`'s resources sampled by its daemon
/// from its start, the machine left to live its hours on the clock every
/// machine of its test shares -- each [`HOUR`] taken through `image`'s
/// clock, the short set of its `claims` ([`hourly`]) that held in the first
/// round, `held`, asked of it after each ([`asked_in_its_hour`]), those it
/// leaves to its `prober` of the prober -- its resources then judged by
/// their slope (roadmap M0.138), and every claim asked again. What it comes
/// to: the resources judged, and what of the short set did not hold, with
/// its origin and its hour -- the run going on to its end all the same. A
/// claim that did not hold in the first round is not asked in its hours:
/// the long run cannot lose it. One sampler samples it all
/// along: the hourly questions are asked beside it, not in its place.
///
/// # Errors
///
/// The daemon did not sample, a claim of the short set was not answered in
/// time, or the daemon did not judge what it sampled in time.
fn lived(
    (image, mut prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    (claims, held): (&str, &BTreeMap<String, String>),
    long_run: qemu::LongRun,
) -> Result<(Endurance, Lost), Error> {
    let begun = image.told("sample", JUDGED, &|line| line.contains("TESTD sampling"))?;
    if !begun.contains("TESTD sampling every ") {
        anyhow::bail!("the machine's resources are not sampled: {begun}");
    }
    let short: Vec<(&str, &str)> = hourly(claims)
        .into_iter()
        .filter_map(|id| held.get(id).map(|origin| (id, origin.as_str())))
        .collect();
    let mut lost = Vec::new();
    for which in 1..=long_run.hours {
        image.clock().pause(HOUR);
        lost.extend(asked_in_its_hour(
            (
                &mut *image,
                prober.as_deref_mut().map(|p| p as &mut dyn Asked),
            ),
            &short,
            which,
        )?);
    }
    let from = image.said()?.len();
    image.tell("endured")?;
    let judged = |said: &str| said.get(from..).and_then(endurance::read);
    let said = image.until("each resource judged by its slope", JUDGED, &|said| {
        judged(said).is_some()
    })?;
    let (endured, summary) =
        judged(&said).ok_or_else(|| anyhow::anyhow!("the daemon's judgements were not said"))?;
    image.tell("ask")?;
    Ok((Endurance::of(&endured, summary), lost))
}

/// The short set `short`, each claim by its id and where it was written,
/// asked of `image` once each, in the long run's hour `hour` -- a claim the
/// machine leaves to the prober, as its daemon says
/// ([`report::asked_elsewhere`]), asked of `prober` then, as a round after
/// a disturbance asks the prober ([`super::asked_again`]): a lease's name,
/// which a client on the machine's network asks for. Each that did not
/// hold -- one left to a prober where there is none too --, with its origin
/// and the hour.
///
/// # Errors
///
/// A claim not answered in time.
fn asked_in_its_hour(
    (image, mut prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    short: &[(&str, &str)],
    hour: u32,
) -> Result<Lost, Error> {
    let mut lost = Vec::new();
    for &(id, origin) in short {
        let asked = format!("ask {id}");
        let line = image.told(&asked, A_TEST, &|line| {
            report::answered(line, Speaker::Machine).is_some_and(|claim| claim.id == id)
                || report::asked_elsewhere(line).is_some_and(|left| left == id)
        })?;
        let (line, speaker) = match (
            report::asked_elsewhere(&line),
            prober.as_deref_mut().map(|p| p as &mut dyn Asked),
        ) {
            (None, _) => (line, Speaker::Machine),
            (Some(_), Some(prober)) => (
                prober.told(&asked, A_TEST, &|line| {
                    report::answered(line, Speaker::Prober).is_some_and(|claim| claim.id == id)
                })?,
                Speaker::Prober,
            ),
            (Some(_), None) => {
                lost.push((id.to_owned(), origin.to_owned(), hour));
                continue;
            }
        };
        if report::answered(&line, speaker)
            .is_some_and(|answered| answered.given != report::Given::Held)
        {
            lost.push((id.to_owned(), origin.to_owned(), hour));
        }
    }
    Ok(lost)
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::BTreeMap;

    use crate::testing::qemu;
    use crate::testing::tests::scripted::Scripted;

    /// What a daemon says of its long run where its resources last: the
    /// machine's own, a unit's memory and descriptors, the journal and a
    /// file system, and the summary.
    pub(in super::super) const LASTING: &str = "TESTD endured lasts memory machine\tlevel and slope\n\
            TESTD endured lasts threads machine\tlevel and slope\n\
            TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
            TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
            TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
            TESTD endured lasts disk /\tlevel and slope\n\
            TESTD endured summary 6 last, 0 exhausts, 0 unjudged\n";

    /// And where the machine's memory is exhausted, no file system was
    /// judged, and the summary counts a judgement more than was said.
    const EXHAUSTING: &str = "TESTD endured exhausts memory machine\tlevel and slope\n\
            TESTD endured lasts threads machine\tlevel and slope\n\
            TESTD endured lasts memory system.slice/a.service\tlevel and slope\n\
            TESTD endured lasts descriptors system.slice/a.service\tlevel and slope\n\
            TESTD endured lasts journal /var/log/journal\tlevel and slope\n\
            TESTD endured summary 5 last, 1 exhausts, 0 unjudged\n";

    /// A long run of an hour: shorter than any a run may ask for
    /// ([`qemu::LongRun::shortest`]), its hours' questions and its judgement
    /// alone.
    const AN_HOUR: qemu::LongRun = qemu::LongRun { hours: 1 };

    /// What held in a first round: each claim's id and where it was
    /// written.
    fn held(claims: &[(&str, &str)]) -> BTreeMap<String, String> {
        claims
            .iter()
            .map(|(id, origin)| ((*id).to_owned(), (*origin).to_owned()))
            .collect()
    }

    #[test]
    fn the_long_run_samples_the_machine_judges_its_resources_and_asks_every_claim_again() {
        // Requirement (M0.138): through the long run each resource sampled,
        // each judged by its slope; a growth that would exhaust its budget
        // within thirty days fails -- one sampler all along, the hourly
        // questions of its short set asked beside it (the coordinator's
        // ruling of 2026-12-31). Technique: state transition over the
        // daemon's line -- sample, each hour's question, endured, ask.
        // Oracle: the specification of the lines (docs/boot/testd.md).
        let mut image = Scripted::saying(&[
            "TESTD sampling every 600 s\n",
            "TESTD ok time:synchronised [time.servers:66]\n",
            "TESTD ok time:synchronised [time.servers:66]\n",
            LASTING,
            "TESTD round 2\n",
        ]);
        let two_hours = qemu::LongRun { hours: 2 };
        let (endured, hours) = super::lived(
            (&mut image, None),
            (
                "time:synchronised\ttime.servers:66\n",
                &held(&[("time:synchronised", "time.servers:66")]),
            ),
            two_hours,
        )
        .expect("lived");
        assert_eq!(
            image.done,
            [
                "sample",
                "ask time:synchronised",
                "ask time:synchronised",
                "endured",
                "ask"
            ]
        );
        assert!(hours.is_empty(), "{hours:?}");
        // Its hours lived, each taken through its clock.
        assert_eq!(image.clock.passed(), 2 * super::HOUR);
        assert_eq!(
            endured,
            super::Endurance {
                counted: atomos_test_world::endurance::Summary {
                    lasting: 6,
                    exhausting: 0,
                    unjudged: 0,
                },
                unproven: Vec::new(),
            }
        );

        // One exhausting, and a judgement the console lost.
        let mut image = Scripted::saying(&["TESTD sampling every 600 s\n", EXHAUSTING]);
        let (endured, _) =
            super::lived((&mut image, None), ("", &BTreeMap::new()), AN_HOUR).expect("lived");
        assert_eq!(endured.counted.lasting, 5);
        assert_eq!(endured.unproven.len(), 3, "{:?}", endured.unproven);
        assert_eq!(
            endured.unproven[1],
            ("disk".to_owned(), "judged of nothing".to_owned())
        );
        assert_eq!(
            endured.unproven.first(),
            Some(&(
                "memory machine".to_owned(),
                "exhausts: level and slope".to_owned()
            ))
        );
        assert_eq!(
            endured.unproven.last(),
            Some(&(
                "its judgements".to_owned(),
                "6 said, 5 read: the console lost the rest".to_owned()
            ))
        );

        // A summary whose counts no count holds: lost, never an overflow,
        // which aborts the host's release build.
        let beyond = super::Endurance::of(
            &[],
            atomos_test_world::endurance::Summary {
                lasting: usize::MAX,
                exhausting: 1,
                unjudged: 0,
            },
        );
        assert_eq!(
            beyond.unproven.last(),
            Some(&(
                "its judgements".to_owned(),
                "more than can be counted said, 0 read: the console lost the rest".to_owned()
            ))
        );
    }

    #[test]
    fn a_long_run_whose_daemon_does_not_sample_or_judge_is_no_long_run() {
        // Technique: partition of the daemon's refusals. Oracle: no verdict
        // without samples and their judgement.
        let mut refusing = Scripted::saying(&["TESTD sampling\tno thread to sample in\n"]);
        let refused = super::lived((&mut refusing, None), ("", &BTreeMap::new()), AN_HOUR)
            .expect_err("refused");
        assert!(
            atomos_error::said(refused.as_ref()).contains("not sampled: TESTD sampling\tno thread"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let mut silent = Scripted::saying(&[
            "TESTD sampling every 600 s\n",
            "TESTD endured lasts memory machine\tx\n",
        ]);
        let silence = super::lived((&mut silent, None), ("", &BTreeMap::new()), AN_HOUR)
            .expect_err("not judged");
        assert!(
            atomos_error::said(silence.as_ref()).contains("each resource judged by its slope"),
            "{}",
            atomos_error::said(silence.as_ref())
        );
    }

    /// Verifies: the coordinator's ruling of 2026-12-31 on the eight-hour
    /// router -- the long run asks a short set of the machine's claims (a
    /// lease, the name service, trusted time, room, memory) each hour, every
    /// claim at its end, and goes on to its end whatever of the short set did
    /// not hold; its resources sampled from its start and judged once its
    /// hours are over (roadmap M0.138). Technique: scenario -- a run of two
    /// hours, a daemon that samples, answers the short set's claims, one
    /// failing in the second hour, and judges; one claim of the set that did
    /// not hold in the first round. Oracle: the ruling's set by id and by
    /// family, the lines told in their order -- none of the claim the first
    /// round did not hold, which the long run cannot lose (review 2,
    /// finding 1) --, the hours taken through the machine's clock, and each
    /// claim lost named with its origin and its hour.
    #[test]
    fn the_long_run_asks_its_short_set_each_hour_and_every_claim_at_its_end() {
        let claims = "networks:lease_name_held/lan\tnetworks.dhcp:24\n\
                      networks:lease_name_never_given/lan\tnetworks.dhcp:24\n\
                      dns:resolves_through_itself\tdns:-\n\
                      time:synchronised\ttime.servers:66\n\
                      time:nts/lan\tnetworks.role:13\n\
                      storage:room/state\tpools:3\n\
                      journal:files_at_most\tjournal:-\n\
                      memory:upper\tmemory:-\n\
                      memory:services/guaranteed\tmemory:-\n\
                      memory:services/survivors\tmemory:-\n";
        let short = super::hourly(claims);
        assert_eq!(
            short,
            [
                "networks:lease_name_held/lan",
                "dns:resolves_through_itself",
                "time:synchronised",
                "storage:room/state",
                "journal:files_at_most",
                "memory:upper",
                "memory:services/guaranteed",
            ]
        );
        // What held in the first round: the set but the guaranteed
        // services, which were unbuilt then.
        let first = held(&[
            ("networks:lease_name_held/lan", "networks.dhcp:24"),
            ("dns:resolves_through_itself", "dns:-"),
            ("time:synchronised", "time.servers:66"),
            ("storage:room/state", "pools:3"),
            ("journal:files_at_most", "journal:-"),
            ("memory:upper", "memory:-"),
        ]);
        let asked: Vec<&str> = short
            .iter()
            .copied()
            .filter(|id| *id != "memory:services/guaranteed")
            .collect();
        // The lease's name is the prober's to ask: its client asks it.
        let answer = |id: &str, hour: u32| {
            if id == "time:synchronised" && hour == 2 {
                format!("TESTD failed {id} [time:-]\tunsynchronised\n")
            } else if id.starts_with("networks:") {
                format!("TESTD elsewhere {id} [networks.dhcp:24]\ta client asks it\n")
            } else {
                format!("TESTD ok {id} [x:-]\n")
            }
        };
        let mut answers = vec!["TESTD sampling every 600 s\n".to_owned()];
        answers.extend((1..=2).flat_map(|hour| asked.iter().map(move |id| answer(id, hour))));
        answers.extend([LASTING.to_owned(), "TESTD round 2\n".to_owned()]);
        let mut daemon = Scripted::saying_each(answers);
        let mut prober = Scripted::saying(&[
            "TESTD probed ok networks:lease_name_held/lan [networks.dhcp:24]\n",
            "TESTD probed failed networks:lease_name_held/lan [networks.dhcp:24]\tno name\n",
        ]);
        let long_run = qemu::LongRun { hours: 2 };
        let (endured, lost) = super::lived_as_asked(
            (&mut daemon, Some(&mut prober)),
            (claims, &first),
            Some(long_run),
        )
        .expect("lived");
        assert_eq!(
            prober.done,
            [
                "ask networks:lease_name_held/lan",
                "ask networks:lease_name_held/lan"
            ],
            "the prober asked what the machine left to it, once an hour"
        );
        let mut told = vec!["sample".to_owned()];
        told.extend((1..=2).flat_map(|_| asked.iter().map(|id| format!("ask {id}"))));
        told.extend(["endured".to_owned(), "ask".to_owned()]);
        assert_eq!(daemon.done, told);
        assert_eq!(daemon.clock.passed(), 2 * super::HOUR);
        assert_eq!(
            endured.map(|endured| endured.counted.lasting),
            Some(6),
            "judged once its hours were over"
        );
        assert_eq!(
            lost,
            [
                (
                    "networks:lease_name_held/lan".to_owned(),
                    "networks.dhcp:24".to_owned(),
                    2
                ),
                (
                    "time:synchronised".to_owned(),
                    "time.servers:66".to_owned(),
                    2
                ),
            ]
        );
    }

    /// Verifies: a long run whose short set is not answered ends there,
    /// after its hour, and one not asked for is refused before anything is
    /// asked of the machine. Technique: partition -- answered not, asked
    /// not. Oracle: the errors' words, and what the machine lived and was
    /// told.
    #[test]
    fn a_long_run_not_answered_or_not_asked_for_ends_there() {
        let claims = "time:synchronised\ttime.servers:66\n";
        let first = held(&[("time:synchronised", "time.servers:66")]);
        let mut silent = Scripted::saying(&["TESTD sampling every 600 s\n"]);
        let unanswered =
            super::lived_as_asked((&mut silent, None), (claims, &first), Some(AN_HOUR))
                .expect_err("not answered");
        assert_eq!(
            unanswered.to_string(),
            "nothing answered \"ask time:synchronised\""
        );
        assert_eq!(silent.clock.passed(), super::HOUR);
        let mut unasked = Scripted::saying(&[]);
        let refused = super::lived_as_asked((&mut unasked, None), (claims, &first), None)
            .expect_err("not asked");
        assert_eq!(refused.to_string(), "no long run was asked for");
        assert!(unasked.done.is_empty(), "{:?}", unasked.done);
    }

    /// Verifies: the review of releasereds' interdiff, finding 1 -- a
    /// test's step that lives the long run (`disturb: time`) fails where a
    /// claim of the short set did not hold in one of its hours, though it
    /// held again at its end; and passes where it held in every hour.
    /// Technique: decision table over the hour's answer, through the
    /// step's own question ([`crate::testing::steps::Pair::disturbed`]).
    /// Oracle: the step's verdict, as a run's [`super::super::Disturbed::recovered`]
    /// says it.
    #[test]
    fn a_step_that_lives_the_long_run_fails_where_a_claim_did_not_hold_in_an_hour() {
        use crate::testing::steps::Pair as _;
        let claims = &crate::testing::tests::claims_of(
            "time:synchronised\t4\ttime.servers:66\tcommand-succeeds\ttimedatectl\n",
        );
        let round = "TESTD ok time:synchronised [time.servers:66]\n\
                     TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
        let settled = |in_the_hour: &str| {
            let mut image =
                Scripted::saying(&["TESTD sampling every 600 s\n", in_the_hour, LASTING, round]);
            let links = crate::testing::impairment::Conditions::default();
            let mut machines = super::super::Machines {
                image: &mut image,
                cards: 1,
                prober: None,
                dialled: &[],
                members: &[],
                failover: None,
                links: &links,
                claims,
            };
            let mut held = super::super::Held::of(round, "", claims);
            held.long_run = Some(AN_HOUR);
            machines
                .disturbed(
                    super::super::Disturbance::Time,
                    &held,
                    super::super::FirstRound::Again,
                )
                .expect("lived")
        };
        assert!(
            !settled("TESTD failed time:synchronised [time.servers:66]\tunsynchronised\n"),
            "a claim lost in an hour fails the step"
        );
        assert!(settled("TESTD ok time:synchronised [time.servers:66]\n"));
    }

    /// Verifies: a claim of the short set the machine leaves to the prober,
    /// where its test boots none, is lost in its hour, with its origin, and
    /// the run goes on. Technique: example. Oracle: the loss's fields.
    #[test]
    fn a_claim_left_to_a_prober_where_there_is_none_is_lost_in_its_hour() {
        let mut alone = Scripted::saying(&[
            "TESTD elsewhere networks:lease_name_held/lan [networks.dhcp:24]\ta client asks it\n",
        ]);
        let lost = super::asked_in_its_hour(
            (&mut alone, None),
            &[("networks:lease_name_held/lan", "networks.dhcp:24")],
            1,
        )
        .expect("asked");
        assert_eq!(
            lost,
            [(
                "networks:lease_name_held/lan".to_owned(),
                "networks.dhcp:24".to_owned(),
                1
            )]
        );
    }
}

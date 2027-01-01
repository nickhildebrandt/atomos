// SPDX-License-Identifier: Apache-2.0

//! The continuity objectives (roadmap M5.23, block A; decision 0084): what
//! a workload states in the standards' terms, availability derived by the
//! bounds atomos fixes after BSI 200-2's example, and what every workload
//! and entry needs by BSI 200-2's maximum principle.
//!
//! The oracles are the written rules -- decision 0084's table and its
//! "a `recovery_time` above `tolerable_downtime` is an error", with its
//! note of 2026-12-30 (D-20261230-1927-8: equal is an error too, as BSI
//! 200-4 ch. 7 and ISO 22300:2025 §3.1.58 ask the recovery time shorter),
//! BSI 200-2 §8.2.1's categories with the bounds atomos fixes after their
//! example (D-20261229-2222), its maximum principle (§8.2.2), the
//! research's derivation of the recovery time (`continuity-model.md` §2.1)
//! -- stated as expected values, never computed by the code under test.

use std::fmt::Write as _;

use atomos_config::error::Location;
use atomos_config::schema::units::Duration;
use atomos_config::schema::workloads::{Access, ProtectionNeed};
use atomos_config::workload::objectives::{
    self, Basis, DETECTION, Dependency, Held, Needs, Objectives, availability, recovery_time_of,
};
use atomos_config::workload::{Context, Declared, Platform, Trust};
use atomos_graph::{Relation, Strength};
use proptest::prelude::*;

use super::{
    IMAGE, contradiction_of, line_of, platform, project_of_machines, refusal_of_project,
    taken_as_valid,
};

/// A workload `name` of the lines `lines` beside its image and memory.
fn workload_of(name: &str, lines: &str) -> String {
    format!("  - name: {name}\n    image: {IMAGE}\n    memory: 256MiB\n{lines}")
}

/// A project of one machine whose workloads are `workloads`, the database
/// cluster `shop-db` and the bucket `shop-media` beside them.
fn project_of_workloads(workloads: &[String]) -> String {
    project_of_machines(
        1,
        &format!(
            "database_clusters:\n  - name: shop-db\n    memory: 1GiB\n    databases:\n      - \
             name: shop\nbuckets:\n  - name: shop-media\nworkloads:\n{}",
            workloads.concat()
        ),
    )
}

/// A duration as a file writes it.
fn duration(text: &str) -> Duration {
    text.parse().expect("a duration")
}

/// The needs of the resource `subject` of `source`'s platform.
fn needs_of(source: &str, subject: &str) -> Needs {
    let project = taken_as_valid(source);
    let platform = platform(&project);
    let objectives = Objectives::of(&platform);
    let place = objectives
        .resources
        .iter()
        .position(|resource| resource.subject == subject)
        .unwrap_or_else(|| panic!("no resource {subject}"));
    objectives.needs[place].clone()
}

/// The subject of the resource at `place` of `source`'s platform.
fn subject_at(source: &str, place: usize) -> String {
    let project = taken_as_valid(source);
    let platform = platform(&project);
    Objectives::of(&platform).resources[place].subject.clone()
}

// --- recovery_time within tolerable_downtime ---------------------------

/// Technique: boundary value analysis, the recovery time 1 ms below the
/// tolerable downtime. Oracle: D-20261230-1927-8 and BSI 200-4 ch. 7 -- the
/// recovery time is shorter than the tolerable downtime, so the largest one
/// shorter is taken as written.
#[test]
fn a_recovery_time_a_millisecond_below_the_tolerable_downtime_is_taken() {
    let source = project_of_workloads(&[workload_of(
        "shop",
        "    tolerable_downtime: 4h\n    recovery_time: 14399999ms\n",
    )]);
    let needs = needs_of(&source, "workload shop");
    let recovery_time = needs.recovery_time.expect("its own recovery time");
    assert_eq!(recovery_time.value, duration("14399999ms"));
    assert_eq!(
        recovery_time.basis,
        Basis::Written(Location {
            line: line_of(&source, "recovery_time"),
            column: 20,
        })
    );
}

/// The contradiction `source` is refused with: on the recovery time's line,
/// beside the tolerable downtime's, and its problem saying `written`.
fn refused_naming_both_lines(source: &str, written: &str) {
    let contradiction = contradiction_of(source);
    assert_eq!(contradiction.primary.field, "workloads.recovery_time");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(source, "recovery_time")
    );
    let related: Vec<(&str, u64)> = contradiction
        .related
        .iter()
        .map(|anchor| (anchor.field.as_str(), anchor.location.line))
        .collect();
    assert_eq!(
        related,
        [(
            "workloads.tolerable_downtime",
            line_of(source, "tolerable_downtime")
        )]
    );
    assert!(
        contradiction.problem.contains(written),
        "{}",
        contradiction.problem
    );
    assert!(
        contradiction
            .remedy
            .contains("a `recovery_time` less than the `tolerable_downtime`"),
        "{}",
        contradiction.remedy
    );
}

/// Technique: boundary value analysis, the recovery time at the tolerable
/// downtime. Oracle: D-20261230-1927-8, decision 0084's note of 2026-12-30
/// -- "a `recovery_time` equal to `tolerable_downtime` is an error too" --
/// refused naming both lines.
#[test]
fn a_recovery_time_equal_to_the_tolerable_downtime_is_refused_naming_both_lines() {
    let source = project_of_workloads(&[workload_of(
        "shop",
        "    tolerable_downtime: 4h\n    recovery_time: 14400s\n",
    )]);
    refused_naming_both_lines(&source, "14400s");
}

/// Technique: boundary value analysis, one second above the tolerable
/// downtime. Oracle: decision 0084 -- an error, naming both lines.
#[test]
fn a_recovery_time_a_second_above_the_tolerable_downtime_is_refused_naming_both_lines() {
    let source = project_of_workloads(&[workload_of(
        "shop",
        "    tolerable_downtime: 4h\n    recovery_time: 14401s\n",
    )]);
    refused_naming_both_lines(&source, "14401s");
}

/// Technique: equivalence partitioning, a recovery time with no tolerable
/// downtime beside it. Oracle: decision 0084 -- the error compares the two,
/// and one alone is a fact that stands.
#[test]
fn a_recovery_time_alone_is_taken() {
    let source = project_of_workloads(&[workload_of("shop", "    recovery_time: 30min\n")]);
    let needs = needs_of(&source, "workload shop");
    assert_eq!(
        needs.recovery_time.map(|held| held.value),
        Some(duration("30min"))
    );
    assert_eq!(needs.tolerable_downtime, None);
}

// --- the recovery time derived ------------------------------------------

/// Technique: boundary value analysis around the detection time. Oracle:
/// the research's §2.1 -- the recovery time is the tolerable downtime less
/// the time before the failure is acted on: Kubernetes' node-monitor grace
/// period of 50 s and the controller's period of 5 s (kube-controller-
/// manager's reference), and the 30 s toleration of the owner's decision
/// of 2026-12-20 (roadmap M5.12; M11.20's "about 85 s after the loss");
/// nothing is left at 85 s or less.
#[test]
fn the_recovery_time_is_the_tolerable_downtime_less_the_time_before_a_loss_is_acted_on() {
    assert_eq!(DETECTION.get(), 85_000);
    assert_eq!(recovery_time_of(&duration("4h")), Some(duration("14315s")));
    assert_eq!(recovery_time_of(&duration("86s")), Some(duration("1s")));
    assert_eq!(
        recovery_time_of(&duration("85001ms")),
        Some(duration("1ms"))
    );
    assert_eq!(recovery_time_of(&duration("85s")), None);
    assert_eq!(recovery_time_of(&duration("1min")), None);
}

/// Technique: equivalence partitioning, a tolerable downtime and no
/// recovery time written. Oracle: decision 0084, "`recovery_time`, derived
/// from the MTPD where not written", at the tolerable downtime's line.
#[test]
fn a_recovery_time_not_written_is_derived_at_the_tolerable_downtime_s_line() {
    let source = project_of_workloads(&[workload_of("shop", "    tolerable_downtime: 4h\n")]);
    let held = needs_of(&source, "workload shop")
        .recovery_time
        .expect("derived");
    assert_eq!(held.value.to_string(), "14315s");
    assert!(
        matches!(held.basis, Basis::Derived(at) if at.line == line_of(&source, "tolerable_downtime"))
    );
}

// --- availability -------------------------------------------------------

/// Technique: boundary value analysis at both edges of the bounds atomos
/// fixes after BSI 200-2 §8.2.1's example. Oracle: D-20261229-2222 -- a
/// maximum tolerable downtime of more than 24 hours is normal, of one to 24
/// hours high, of less than one hour very high.
#[test]
fn availability_follows_the_bounds_after_bsi_200_2_s_example_at_their_edges() {
    for (tolerable, need) in [
        ("1ms", ProtectionNeed::VeryHigh),
        ("3599999ms", ProtectionNeed::VeryHigh),
        ("1h", ProtectionNeed::High),
        ("60min", ProtectionNeed::High),
        ("24h", ProtectionNeed::High),
        ("1d", ProtectionNeed::High),
        ("86400001ms", ProtectionNeed::Normal),
        ("2d", ProtectionNeed::Normal),
    ] {
        assert_eq!(availability(&duration(tolerable)), need, "{tolerable}");
    }
}

/// Technique: equivalence partitioning, a consequence written. Oracle:
/// decision 0084 -- availability's need is derived, "never written twice";
/// rules.md S-CLASS-9, a consequence written is refused at its line.
/// Whatever it writes -- a category, a word no category is, a list, a
/// table -- the line itself is the fault, and is refused as one, not as a
/// value to correct.
#[test]
fn availability_written_is_refused_at_its_line() {
    for written in ["high", "critical", "[high]", "{ need: high }"] {
        let source = project_of_workloads(&[workload_of(
            "shop",
            &format!("    tolerable_downtime: 4h\n    availability: {written}\n"),
        )]);
        let refusal = refusal_of_project(&source);
        assert_eq!(refusal.field, "workloads.availability", "{written}");
        assert_eq!(
            refusal.location.line,
            line_of(&source, "availability"),
            "{written}"
        );
        assert!(
            refusal.remedy.contains("tolerable_downtime"),
            "{written}: {}",
            refusal.remedy
        );
    }
}

/// Technique: equivalence partitioning. Oracle: D-20261229-2222 -- atomos
/// derives the category from the tolerable downtime alone, so none is
/// derived without one.
#[test]
fn availability_is_derived_only_from_a_tolerable_downtime() {
    let stated = project_of_workloads(&[workload_of("shop", "    tolerable_downtime: 30min\n")]);
    assert_eq!(
        needs_of(&stated, "workload shop").availability(),
        Some(ProtectionNeed::VeryHigh)
    );
    let silent = project_of_workloads(&[workload_of("shop", "")]);
    assert_eq!(needs_of(&silent, "workload shop").availability(), None);
}

// --- what is not written --------------------------------------------------

/// Technique: equivalence partitioning, a project that states nothing.
/// Oracle: decision 0084 -- no objective is derived where none is stated;
/// the minimum level assumed conservatively, `write` and `100%` (research
/// §2.1, rules.md D5); the protection needs at BSI 200-2's baseline,
/// `normal`.
#[test]
fn a_project_that_states_nothing_has_no_objective_and_the_baseline() {
    let source = project_of_workloads(&[
        workload_of(
            "shop",
            "    database: shop\n    migrations: { at_start: true }\n    uses:\n      - workload: search\n",
        ),
        workload_of("search", "    buckets: [shop-media]\n"),
    ]);
    for subject in [
        "workload shop",
        "workload search",
        "database cluster shop-db",
        "bucket shop-media",
    ] {
        let needs = needs_of(&source, subject);
        assert_eq!(needs.tolerable_downtime, None, "{subject}");
        assert_eq!(needs.recovery_time, None, "{subject}");
        assert_eq!(needs.recovery_point, None, "{subject}");
        assert_eq!(needs.availability(), None, "{subject}");
        assert_eq!(
            needs.minimum_access.map(|held| (held.value, held.basis)),
            Some((Access::Write, Basis::Assumed)),
            "{subject}"
        );
        assert_eq!(
            needs
                .minimum_capacity
                .map(|held| (held.value.percent(), held.basis)),
            Some((100, Basis::Assumed)),
            "{subject}"
        );
        for held in [&needs.confidentiality, &needs.integrity] {
            assert_eq!(
                (held.value, held.basis),
                (ProtectionNeed::Normal, Basis::Baseline)
            );
        }
    }
}

/// Technique: equivalence partitioning, an entry nothing refers to.
/// Oracle: the maximum principle has nothing to carry to it: no minimum
/// level, and the baseline.
#[test]
fn an_entry_nothing_depends_on_needs_only_the_baseline() {
    let source = project_of_workloads(&[workload_of("shop", "    tolerable_downtime: 4h\n")]);
    let needs = needs_of(&source, "bucket shop-media");
    assert_eq!(needs.tolerable_downtime, None);
    assert_eq!(needs.minimum_access, None);
    assert_eq!(needs.minimum_capacity, None);
    assert_eq!(needs.confidentiality.value, ProtectionNeed::Normal);
}

// --- the maximum principle ---------------------------------------------------

/// A shop that refers to the cluster and the bucket and uses `search`,
/// which uses `index`; `shop` states its lines `shop`, `search` its lines
/// `search`.
fn chain(shop: &str, search: &str) -> String {
    project_of_workloads(&[
        workload_of(
            "shop",
            &format!(
                "    database: shop\n    migrations: {{ at_start: true }}\n    buckets: \
                 [shop-media]\n    uses:\n      - workload: search\n{shop}"
            ),
        ),
        workload_of(
            "search",
            &format!("    uses:\n      - workload: index\n{search}"),
        ),
        workload_of("index", ""),
    ])
}

/// Technique: state-based, a need carried down a chain of dependencies.
/// Oracle: BSI 200-2's maximum principle -- every resource the shop
/// depends on, directly or through another, carries its 4 hours, its
/// derived recovery time, its point and its high confidentiality, each
/// naming the shop and what lies between.
#[test]
fn what_a_workload_needs_is_carried_to_everything_it_depends_on() {
    let source = chain(
        "    tolerable_downtime: 4h\n    recovery_point: 15min\n    confidentiality: high\n",
        "",
    );
    let shop_line = line_of(&source, "tolerable_downtime");
    for (subject, through) in [
        ("database cluster shop-db", Vec::new()),
        ("bucket shop-media", Vec::new()),
        ("workload search", Vec::new()),
        ("workload index", vec!["workload search".to_owned()]),
    ] {
        let needs = needs_of(&source, subject);
        let tolerable = needs.tolerable_downtime.as_ref().expect("inherited");
        assert_eq!(tolerable.value, duration("4h"), "{subject}");
        assert_eq!(subject_at(&source, tolerable.origin), "workload shop");
        let between: Vec<String> = tolerable
            .through
            .iter()
            .map(|place| subject_at(&source, *place))
            .collect();
        assert_eq!(between, through, "{subject}");
        assert_eq!(tolerable.basis.line().map(|at| at.line), Some(shop_line));
        assert_eq!(
            needs.recovery_time.as_ref().map(|held| held.value.clone()),
            Some(duration("14315s")),
            "{subject}"
        );
        assert_eq!(
            needs.recovery_point.as_ref().map(|held| held.value.clone()),
            Some(duration("15min")),
            "{subject}"
        );
        assert_eq!(needs.availability(), Some(ProtectionNeed::High));
        assert_eq!(needs.confidentiality.value, ProtectionNeed::High);
        assert_eq!(needs.integrity.value, ProtectionNeed::Normal);
    }
}

/// Technique: equivalence partitioning, a need stricter than what depends
/// on it. Oracle: platform-services §4.2 -- "a stricter value written on
/// `search` is accepted"; it is search's own, and carried on from there.
#[test]
fn a_stricter_need_written_on_what_is_depended_on_stands_and_is_carried_on() {
    let source = chain(
        "    tolerable_downtime: 4h\n",
        "    tolerable_downtime: 1h\n",
    );
    let search = needs_of(&source, "workload search");
    let own = search.tolerable_downtime.expect("its own");
    assert_eq!(own.value, duration("1h"));
    assert_eq!(subject_at(&source, own.origin), "workload search");
    let index = needs_of(&source, "workload index")
        .tolerable_downtime
        .expect("inherited");
    assert_eq!(index.value, duration("1h"));
    assert_eq!(subject_at(&source, index.origin), "workload search");
    // The shop keeps its own: what it depends on needs nothing of it.
    let shop = needs_of(&source, "workload shop")
        .tolerable_downtime
        .expect("own");
    assert_eq!(shop.value, duration("4h"));
}

/// Technique: equivalence partitioning, a weaker need written. Oracle:
/// platform-services §4.2, "a weaker one refused at its line", and rules.md
/// S-CLASS-8 -- writing a fact atomos derives states it, another value is
/// refused: naming the written line and the one it is inherited from.
#[test]
fn a_weaker_need_written_on_what_is_depended_on_is_refused_naming_both_lines() {
    let source = chain(
        "    tolerable_downtime: 4h\n",
        "    tolerable_downtime: 1d\n",
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.tolerable_downtime");
    assert_eq!(
        contradiction.primary.location.line,
        super::last_line_of(&source, "tolerable_downtime")
    );
    assert_eq!(contradiction.related.len(), 1);
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "tolerable_downtime")
    );
    assert!(
        contradiction.problem.contains("workload shop"),
        "{}",
        contradiction.problem
    );
    // A need of its own field may be left to be inherited.
    assert!(
        contradiction.remedy.starts_with(
            "write tolerable_downtime 4h or stricter, or take the line out and let it be \
             inherited:"
        ),
        "{}",
        contradiction.remedy
    );
}

/// Technique: equivalence partitioning, a written recovery time weaker
/// than one derived for what depends on it. Oracle: the maximum principle
/// over the derived recovery time, refused against the tolerable downtime
/// it is derived from.
#[test]
fn a_recovery_time_weaker_than_one_derived_above_is_refused_at_the_tolerable_downtime() {
    let source = chain("    tolerable_downtime: 1h\n", "    recovery_time: 2h\n");
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.recovery_time");
    assert_eq!(
        contradiction.related[0].field,
        "workloads.tolerable_downtime"
    );
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "tolerable_downtime")
    );
    assert!(
        contradiction.problem.contains("3515s"),
        "{}",
        contradiction.problem
    );
}

/// Technique: equivalence partitioning, a need written weaker two steps
/// below. Oracle: platform-services §4.2 and BSI 200-2's maximum principle
/// -- refused at its line, naming what depends on it and what lies between.
#[test]
fn a_weaker_need_written_two_steps_below_is_refused_naming_the_way() {
    let source = chain(
        "    tolerable_downtime: 4h
",
        "",
    )
    .replace(
        "  - name: index\n",
        "  - name: index\n    recovery_point: 1d\n",
    )
    .replace(
        "    tolerable_downtime: 4h\n",
        "    tolerable_downtime: 4h\n    recovery_point: 15min\n",
    );
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.recovery_point");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(&source, "recovery_point: 1d")
    );
    assert_eq!(
        contradiction.problem,
        "workload index writes recovery_point 1d, weaker than the 15min workload shop needs, \
         which depends on it through workload search"
    );
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "recovery_point: 15min")
    );
}

/// The project of `chain`, with an `admin` workload of the lines `admin`
/// that uses `search` too -- declared first where `admin_first`.
fn two_users(shop: &str, admin: &str, search: &str, admin_first: bool) -> String {
    let source = chain(shop, search);
    let admin = workload_of(
        "admin",
        &format!("    uses:\n      - workload: search\n{admin}"),
    );
    // At a line's start: the database `shop` is a name too.
    let at = if admin_first {
        source.find("\n  - name: shop\n")
    } else {
        source.find("\n  - name: index\n")
    }
    .expect("a workload to put it before")
        + 1;
    let mut source = source;
    source.insert_str(at, &admin);
    source
}

/// Technique: equivalence partitioning, a minimum level written below a
/// written one beside an assumed one, in either order. Oracle: rules.md D5
/// -- an assumption refuses nothing, and so hides nothing: search's `50%`
/// is held against the shop's written `80%` though the admin's assumed
/// `100%` is stricter still, whichever is declared first.
#[test]
fn an_assumed_minimum_level_hides_no_written_one() {
    for admin_first in [false, true] {
        let source = two_users(
            "    minimum_capacity: 80%\n",
            "",
            "    minimum_capacity: 50%\n",
            admin_first,
        );
        let contradiction = contradiction_of(&source);
        assert_eq!(
            contradiction.primary.field, "workloads.minimum_capacity",
            "admin first: {admin_first}"
        );
        assert_eq!(
            contradiction.related[0].location.line,
            line_of(&source, "minimum_capacity: 80%"),
            "admin first: {admin_first}"
        );
        assert!(
            contradiction.problem.contains("80% workload shop"),
            "{}",
            contradiction.problem
        );
    }
}

/// The refusal of `source`, a chain whose search writes a recovery time not
/// less than the tolerable downtime of 1 minute the shop writes: at the
/// recovery time's line, naming the tolerable downtime's and the shop the
/// value comes from, saying `written`.
fn refused_against_the_shop_s_minute(source: &str, written: &str) {
    let contradiction = contradiction_of(source);
    assert_eq!(contradiction.primary.field, "workloads.recovery_time");
    assert_eq!(
        contradiction.primary.location.line,
        line_of(source, "recovery_time")
    );
    assert_eq!(
        contradiction.related[0].field,
        "workloads.tolerable_downtime"
    );
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(source, "tolerable_downtime")
    );
    assert!(
        contradiction.problem.contains(&format!(
            "workload search writes recovery_time {written}, not less than the \
             tolerable_downtime 1min workload shop needs"
        )),
        "{}",
        contradiction.problem
    );
    assert!(
        contradiction
            .remedy
            .contains("write recovery_time less than 1min"),
        "{}",
        contradiction.remedy
    );
}

/// Technique: equivalence partitioning, a recovery time written beyond the
/// tolerable downtime of what depends on it, where that downtime is too
/// short to derive a recovery time from. Oracle: decision 0084's error, a
/// recovery time above the tolerable downtime, carried by the maximum
/// principle -- refused at its line, naming the tolerable downtime's.
#[test]
fn a_recovery_time_beyond_an_inherited_tolerable_downtime_is_refused() {
    let source = chain("    tolerable_downtime: 1min\n", "    recovery_time: 2h\n");
    refused_against_the_shop_s_minute(&source, "2h");
}

/// Technique: boundary value analysis, a recovery time written equal to
/// the tolerable downtime of what depends on it, too short to derive one
/// from. Oracle: D-20261230-1927-8 -- a workload's recovery time is
/// strictly less than its tolerable downtime, the inherited one included
/// (the coordinator's ruling of 2026-12-31) -- refused at its line, naming
/// the workload the tolerable downtime comes from.
#[test]
fn a_recovery_time_equal_to_an_inherited_tolerable_downtime_is_refused() {
    let source = chain(
        "    tolerable_downtime: 1min\n",
        "    recovery_time: 1min\n",
    );
    refused_against_the_shop_s_minute(&source, "1min");
}

/// Technique: boundary value analysis, a recovery time written 1 ms below
/// the tolerable downtime of what depends on it. Oracle: D-20261230-1927-8
/// -- strictly less holds, and the written value is the effective one.
#[test]
fn a_recovery_time_a_millisecond_below_an_inherited_tolerable_downtime_is_taken() {
    let source = chain(
        "    tolerable_downtime: 1min\n",
        "    recovery_time: 59999ms\n",
    );
    let needs = needs_of(&source, "workload search");
    assert_eq!(
        needs.recovery_time.map(|held| held.value),
        Some(duration("59999ms"))
    );
}

/// Technique: equivalence partitioning, a tolerable downtime too short to
/// derive a recovery time from, below one that derives one. Oracle:
/// decision 0084 -- a recovery time is never above the tolerable downtime,
/// so the looser one derived above is none of what needs a minute; none is
/// said, with what to write.
#[test]
fn no_recovery_time_is_carried_past_a_tolerable_downtime_too_short_for_it() {
    let source = chain(
        "    tolerable_downtime: 4h\n",
        "    tolerable_downtime: 1min\n",
    );
    for subject in ["workload search", "workload index"] {
        let needs = needs_of(&source, subject);
        assert_eq!(
            needs.tolerable_downtime.map(|held| held.value),
            Some(duration("1min")),
            "{subject}"
        );
        assert_eq!(needs.recovery_time, None, "{subject}");
    }
    let said = needs_said(&source);
    for expected in [
        "workload search  recovery_time  none: the tolerable downtime 1min is no longer than \
         the 85s a lost machine's workloads wait at most before the cluster replaces them, and \
         leaves nothing to derive it from; write it",
        "workload index  recovery_time  none: the tolerable downtime 1min, from workload \
         search, is no longer than the 85s a lost machine's workloads wait at most before the \
         cluster replaces them, and leaves nothing to derive it from; write one on workload \
         search",
        "workload shop  recovery_time  14315s: the tolerable downtime less the 85s a lost \
         machine's workloads wait at most before the cluster replaces them",
    ] {
        assert!(
            said.iter().any(|line| line == expected),
            "{expected}\n{said:#?}"
        );
    }
}

/// Technique: equivalence partitioning, a written protection need weaker
/// than one inherited. Oracle: the maximum principle holds for every basic
/// value of BSI 200-2, confidentiality and integrity as availability.
#[test]
fn a_weaker_protection_need_written_is_refused() {
    let source = chain("    integrity: very_high\n", "    integrity: high\n");
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.integrity");
    assert_eq!(
        contradiction.related[0].location.line,
        line_of(&source, "very_high")
    );
}

/// Technique: equivalence partitioning, a minimum level written below an
/// assumed one. Oracle: rules.md D5 -- an assumption makes the analysis
/// stricter and is said, but is no line to refuse another against: the
/// written `read` stands, and what the shop is assumed to need is carried.
#[test]
fn a_minimum_level_written_below_an_assumed_one_stands_and_the_assumption_is_carried() {
    let source = chain("", "    minimum_access: read\n    minimum_capacity: 50%\n");
    let search = needs_of(&source, "workload search");
    let access = search.minimum_access.expect("carried");
    assert_eq!(
        (access.value, access.basis),
        (Access::Write, Basis::Assumed)
    );
    assert_eq!(subject_at(&source, access.origin), "workload shop");
    assert_eq!(
        search.minimum_capacity.map(|held| held.value.percent()),
        Some(100)
    );
}

/// Technique: equivalence partitioning, a minimum level written below a
/// written one. Oracle: the maximum principle over the MBCO, an objective
/// of decision 0084's table: refused as the other objectives are.
#[test]
fn a_minimum_level_written_below_a_written_one_is_refused() {
    let source = chain("    minimum_capacity: 80%\n", "    minimum_capacity: 50%\n");
    let contradiction = contradiction_of(&source);
    assert_eq!(contradiction.primary.field, "workloads.minimum_capacity");
}

/// Technique: state-based, a cycle of uses. Oracle: the maximum principle
/// over a cycle -- each member depends on every other, so each carries the
/// strictest of all, and the walk ends.
#[test]
fn workloads_that_use_each_other_carry_the_strictest_of_both() {
    let source = project_of_workloads(&[
        workload_of(
            "shop",
            "    tolerable_downtime: 4h\n    uses:\n      - workload: search\n",
        ),
        workload_of("search", "    uses:\n      - workload: shop\n"),
    ]);
    for subject in ["workload shop", "workload search"] {
        assert_eq!(
            needs_of(&source, subject)
                .tolerable_downtime
                .map(|held| held.value),
            Some(duration("4h")),
            "{subject}"
        );
    }
}

/// Technique: equivalence partitioning, a module's own workload. Oracle:
/// Q-442, "modules prefill it for what they ship" -- a need a module
/// states in the workload it constructs, through the one constructor, is
/// carried to its entries as the project's are, named for the module.
#[test]
fn what_a_module_ships_at_very_high_is_carried_to_its_entries() {
    let read = taken_as_valid(&format!(
        "{}plane: alpha\n",
        project_of_workloads(&[workload_of(
            "identity",
            "    database: shop\n    migrations: { at_start: true }\n    confidentiality: \
         very_high\n    integrity: very_high\n",
        )])
    ));
    let context = Context::of(&read, &[]);
    let module = Declared {
        trust: Trust::Plane,
        file: "the identity module",
        workloads: &read.workloads,
        database_clusters: &read.database_clusters,
        key_value_stores: &[],
        buckets: &[],
        volumes: &[],
    };
    let platform = Platform::of(&context, &[module])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let objectives = Objectives::of(&platform);
    let cluster = objectives
        .resources
        .iter()
        .position(|resource| resource.subject == "database cluster shop-db")
        .expect("the module's cluster");
    let needs = &objectives.needs[cluster];
    assert_eq!(needs.confidentiality.value, ProtectionNeed::VeryHigh);
    assert_eq!(needs.integrity.value, ProtectionNeed::VeryHigh);
    assert_eq!(
        objectives.resources[needs.confidentiality.origin].file,
        "the identity module"
    );
}

// --- the walk, over graphs nobody thought of -------------------------------

/// Technique: robustness, places outside the resources. Oracle: the walk's
/// contract -- a dependency naming a place it does not have is no graph
/// (`atomos_graph::Error::Unknown`), and changes nothing.
#[test]
fn a_dependency_on_a_place_outside_the_resources_changes_nothing() {
    let own = vec![own_need(0, Some(1000)), own_need(1, None)];
    let effective = objectives::strictest(
        &own,
        &[
            (0, Relation::Uses, 1),
            (0, Relation::Uses, 5),
            (7, Relation::Uses, 1),
        ],
    );
    assert_eq!(effective, own);
}

/// Technique: equivalence partitioning, the relations of the one model.
/// Oracle: decision 0159 and BSI 200-2's maximum principle -- a need is
/// carried over a use and a hard requirement, the relations a failure
/// follows (`Relation::carries_failure`), and over no order or soft
/// requirement.
#[test]
fn a_need_is_carried_over_a_use_and_a_hard_requirement_alone() {
    let own = vec![own_need(0, Some(1000)), own_need(1, None)];
    for (relation, carried) in [
        (Relation::Uses, true),
        (Relation::Requires(Strength::Hard), true),
        (Relation::Requires(Strength::Soft), false),
        (Relation::OrderedAfter, false),
        (Relation::Observes, false),
    ] {
        let effective = objectives::strictest(&own, &[(0, relation, 1)]);
        assert_eq!(
            effective[1].as_ref().map(|held| held.origin),
            carried.then_some(0),
            "{relation}"
        );
    }
}

/// Technique: equivalence partitioning, a resource of the plane's.
/// Oracle: the coordinator's ruling of 2026-12-26 -- a project's workloads
/// carry nothing to the plane's services before roadmap M5.23's block B, so
/// what the plane does not state is said to be not derived yet, never
/// judged as none; what the module writes stands.
#[test]
fn a_plane_s_resource_is_said_not_derived_yet_never_none() {
    let read = taken_as_valid(&format!(
        "{}plane: alpha\n",
        project_of_workloads(&[workload_of(
            "identity",
            "    database: shop\n    migrations: { at_start: true }\n    confidentiality: \
         very_high\n",
        )])
    ));
    let context = Context::of(&read, &[]);
    let module = Declared {
        trust: Trust::Plane,
        file: "the identity module",
        workloads: &read.workloads,
        database_clusters: &read.database_clusters,
        key_value_stores: &[],
        buckets: &read.buckets,
        volumes: &[],
    };
    let platform = Platform::of(&context, &[module])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said: Vec<String> = objectives::said(&platform)
        .iter()
        .map(|said| format!("{}  {}  {}", said.subject, said.aspect, said.said))
        .collect();
    let not_yet = "not derived yet: a project's workloads carry nothing to the plane's services \
                   before roadmap M5.23's block B, so what they need of it is unknown, not none";
    for expected in [
        format!("workload identity  tolerable_downtime  {not_yet}"),
        format!("workload identity  recovery_point  {not_yet}"),
        format!("workload identity  availability  {not_yet}"),
        format!("database cluster shop-db  tolerable_downtime  {not_yet}"),
        format!("bucket shop-media  minimum_access  {not_yet}"),
        "workload identity  confidentiality  very_high, written".to_owned(),
        "workload identity  integrity  absent: normal, the baseline BSI 200-2's standard \
         protection is built for; what a project's workloads need of it is not derived yet \
         (roadmap M5.23, block B)"
            .to_owned(),
    ] {
        assert!(said.contains(&expected), "{expected}\n{said:#?}");
    }
    assert!(
        !said.iter().any(|line| line.contains("  none")),
        "{said:#?}"
    );
}

/// An own need of `milliseconds`, written, of the resource at `place`.
fn own_need(place: usize, milliseconds: Option<u64>) -> Option<Held<Duration>> {
    milliseconds.map(|milliseconds| {
        Held::own(
            duration(&format!("{milliseconds}ms")),
            Basis::Written(Location {
                line: u64::try_from(place).expect("a place") + 1,
                column: 1,
            }),
            place,
        )
    })
}

/// The strictest own need of each resource and of every resource that
/// reaches it, by a closure of reachability computed apart from the walk
/// (Warshall's algorithm): the maximum principle's oracle.
fn by_closure(own: &[Option<u64>], depends: &[(usize, usize)]) -> Vec<Option<u64>> {
    let count = own.len();
    let mut reaches = vec![vec![false; count]; count];
    for &(user, used) in depends {
        reaches[user][used] = true;
    }
    for middle in 0..count {
        for from in 0..count {
            for to in 0..count {
                if reaches[from][middle] && reaches[middle][to] {
                    reaches[from][to] = true;
                }
            }
        }
    }
    (0..count)
        .map(|to| {
            (0..count)
                .filter(|&from| from == to || reaches[from][to])
                .filter_map(|from| own[from])
                .min()
        })
        .collect()
}

/// `pairs` of who depends on whom, each a use.
fn uses(pairs: &[(usize, usize)]) -> Vec<Dependency> {
    pairs
        .iter()
        .map(|&(user, used)| (user, Relation::Uses, used))
        .collect()
}

/// Up to eight resources, each with or without a need of 1 to 1000 ms,
/// and the pairs of who depends on whom.
fn graphs() -> impl Strategy<Value = (Vec<Option<u64>>, Vec<(usize, usize)>)> {
    (1_usize..=8).prop_flat_map(|count| {
        (
            proptest::collection::vec(proptest::option::of(1_u64..=1000), count),
            proptest::collection::vec((0..count, 0..count), 0..=16),
        )
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Technique: property, against an independent oracle. Oracle: BSI
    /// 200-2's maximum principle -- each resource's effective need is the
    /// strictest of its own and of everything that depends on it, as a
    /// closure of reachability computed apart says; and its origin's own
    /// need is that value.
    #[test]
    fn every_effective_need_is_the_strictest_of_all_that_depends_on_it(
        (own, depends) in graphs()
    ) {
        let needs: Vec<Option<Held<Duration>>> = own
            .iter()
            .enumerate()
            .map(|(place, need)| own_need(place, *need))
            .collect();
        let effective = objectives::strictest(&needs, &uses(&depends));
        let expected = by_closure(&own, &depends);
        for (place, held) in effective.iter().enumerate() {
            prop_assert_eq!(
                held.as_ref().map(|held| held.value.milliseconds()),
                expected[place]
            );
            if let Some(held) = held {
                prop_assert_eq!(own[held.origin], Some(held.value.milliseconds()));
            }
        }
    }

    /// Technique: property, monotonicity. Oracle: the maximum principle --
    /// what is depended on is at least as strict as each that depends on
    /// it.
    #[test]
    fn what_is_depended_on_is_at_least_as_strict_as_what_depends_on_it(
        (own, depends) in graphs()
    ) {
        let needs: Vec<Option<Held<Duration>>> = own
            .iter()
            .enumerate()
            .map(|(place, need)| own_need(place, *need))
            .collect();
        let effective = objectives::strictest(&needs, &uses(&depends));
        for &(user, used) in &depends {
            if let Some(user) = &effective[user] {
                let used = effective[used].as_ref().map(|held| held.value.milliseconds());
                prop_assert!(used.is_some_and(|used| used <= user.value.milliseconds()));
            }
        }
    }

    /// Technique: metamorphic. Oracle: the maximum principle -- a
    /// dependency added never loosens any resource's effective need.
    #[test]
    fn a_dependency_added_never_loosens_a_need(
        (own, depends) in graphs(),
        added in (0_usize..8, 0_usize..8)
    ) {
        let needs: Vec<Option<Held<Duration>>> = own
            .iter()
            .enumerate()
            .map(|(place, need)| own_need(place, *need))
            .collect();
        let before = objectives::strictest(&needs, &uses(&depends));
        let mut more = depends.clone();
        more.push((added.0 % own.len(), added.1 % own.len()));
        let after = objectives::strictest(&needs, &uses(&more));
        for (place, held) in before.iter().enumerate() {
            if let Some(held) = held {
                let now = after[place].as_ref().map(|held| held.value.milliseconds());
                prop_assert!(now.is_some_and(|now| now <= held.value.milliseconds()));
            }
        }
    }

}

/// A project of `stated.len()` workloads `w0`, `w1`, ..., each with its
/// tolerable downtime and recovery time in minutes where stated, each
/// using those `uses` names by place.
fn stated_project(stated: &[(Option<u64>, Option<u64>)], uses: &[(usize, usize)]) -> String {
    let workloads: Vec<String> = stated
        .iter()
        .enumerate()
        .map(|(place, (tolerable, recovery))| {
            let mut lines = String::new();
            if let Some(minutes) = tolerable {
                writeln!(lines, "    tolerable_downtime: {minutes}min")
                    .expect("written to a string");
            }
            if let Some(minutes) = recovery {
                writeln!(lines, "    recovery_time: {minutes}min").expect("written to a string");
            }
            let called: Vec<String> = uses
                .iter()
                .filter(|(user, used)| *user == place && user != used)
                .map(|(_, used)| format!("      - workload: w{used}\n"))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            if !called.is_empty() {
                lines.push_str("    uses:\n");
                lines.push_str(&called.concat());
            }
            workload_of(&format!("w{place}"), &lines)
        })
        .collect();
    project_of_workloads(&workloads)
}

proptest! {
    // Each case reads and checks a whole project: 64 of them keep the
    // target within a second while covering one to four workloads' every
    // stated pair.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Technique: property, over projects that hold. Oracle: decision 0084
    /// with D-20261230-1927-8 -- a recovery time is less than the tolerable
    /// downtime, and the maximum principle keeps that so for every resource
    /// once what depends on it is counted: where a resource has both, the
    /// recovery time is less than the tolerable downtime; and where it has a
    /// tolerable downtime longer than the detection time, it has a recovery
    /// time.
    #[test]
    fn every_effective_recovery_time_is_less_than_the_effective_tolerable_downtime(
        stated in proptest::collection::vec(
            (proptest::option::of(1_u64..=600), proptest::option::of(1_u64..=600)),
            1..=4,
        ),
        uses in proptest::collection::vec((0_usize..4, 0_usize..4), 0..=6),
    ) {
        let uses: Vec<(usize, usize)> = uses
            .into_iter()
            .map(|(user, used)| (user % stated.len(), used % stated.len()))
            .collect();
        // A recovery time less than its own tolerable downtime, as the
        // catalogue's contradiction asks (D-20261230-1927-8), so that most
        // projects hold: one not less is cut to a minute below, and left
        // out where no whole minute is below.
        let stated: Vec<(Option<u64>, Option<u64>)> = stated
            .into_iter()
            .map(|(tolerable, recovery)| {
                let recovery = recovery.and_then(|recovery| match tolerable {
                    Some(most) if recovery >= most => (most > 1).then(|| most - 1),
                    _ => Some(recovery),
                });
                (tolerable, recovery)
            })
            .collect();
        let source = stated_project(&stated, &uses);
        // A need weaker than what depends on it needs is refused, which
        // other tests hold; such a case is rejected and counted, so that
        // too many of them fail the property rather than pass it unchecked.
        let read = super::read_source(&source);
        prop_assume!(read.is_ok());
        let project = taken_as_valid(&source);
        let platform = platform(&project);
        let objectives = Objectives::of(&platform);
        for needs in &objectives.needs {
            if let Some(tolerable) = &needs.tolerable_downtime {
                let tolerable = tolerable.value.milliseconds();
                let recovery = needs.recovery_time.as_ref().map(|held| held.value.milliseconds());
                prop_assert!(recovery.is_none_or(|recovery| recovery < tolerable));
                prop_assert!(tolerable <= DETECTION.get() || recovery.is_some());
            }
        }
    }

    /// Technique: property, over projects. Oracle: decision 0084 -- a
    /// project that states nothing gets no objective, however its
    /// workloads use each other: neither a tolerable downtime, nor a
    /// recovery time, nor a recovery point anywhere.
    #[test]
    fn a_project_stating_nothing_derives_no_objective(
        count in 1_usize..=4,
        uses in proptest::collection::vec((0_usize..4, 0_usize..4), 0..=6),
    ) {
        let uses: Vec<(usize, usize)> = uses
            .into_iter()
            .map(|(user, used)| (user % count, used % count))
            .collect();
        let project = taken_as_valid(&stated_project(&vec![(None, None); count], &uses));
        let platform = platform(&project);
        for needs in &Objectives::of(&platform).needs {
            prop_assert!(needs.tolerable_downtime.is_none());
            prop_assert!(needs.recovery_time.is_none());
            prop_assert!(needs.recovery_point.is_none());
        }
    }
}

// --- a site's hours ------------------------------------------------------

/// A project of one machine at the site `hq`, whose lines `site` follow its
/// timezone, with the workload `shop`.
fn at_a_site(site: &str) -> String {
    project_of_machines(
        1,
        &format!(
            "sites:\n  - name: hq\n    timezone: Europe/Berlin\n    people: 12\n{site}workloads:\n{}",
            workload_of("shop", "")
        ),
    )
}

/// What `validate` prints of `source`'s sites' hours.
fn hours_said(source: &str) -> Vec<String> {
    let project = taken_as_valid(source);
    atomos_config::workload::shown::of(&project, atomos_config::project::FILE, &[])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .said
        .iter()
        .filter(|said| said.aspect == "hours")
        .map(ToString::to_string)
        .collect()
}

/// Technique: golden, the manual's own quotation. Oracle: decision 0100,
/// "printed with the line it follows from" -- every line the page on
/// continuity objectives quotes of `validate` is a line `validate` prints
/// of the listing the page shows, its line number included.
#[test]
fn the_manual_quotes_what_validate_prints_of_its_listing() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: std::path::PathBuf| {
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
    };
    let listing =
        read(here.join("../../manual/listings/projects/continuity-objectives/atomos.project.yaml"));
    let page = read(here.join("../../manual/src/concepts/continuity-objectives.md"));
    let project = taken_as_valid(&listing);
    let printed: Vec<String> =
        atomos_config::workload::shown::of(&project, atomos_config::project::FILE, &[])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .said
            .iter()
            .map(ToString::to_string)
            .collect();
    let quoted = page
        .split("```text\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the page quotes validate");
    assert!(quoted.lines().count() > 0, "the page quotes no line");
    for line in quoted.lines() {
        assert!(
            printed.iter().any(|printed| printed == line),
            "{line}\n{printed:#?}"
        );
    }
}

/// Technique: equivalence partitioning, hours written and absent. Oracle:
/// the research's §2.2 -- `hours` a fact assumed `always` where absent,
/// said so (rules.md D5); written, printed with its line and the hours of
/// the week it holds, counted by hand.
#[test]
fn a_site_s_hours_are_said_with_their_share_of_the_week_or_assumed_always() {
    let written = at_a_site("    hours: monday-friday 07:00-19:00\n");
    assert_eq!(
        hours_said(&written),
        [format!(
            "site hq  hours  monday-friday 07:00-19:00: 60h of the 168h of a week (:{})",
            line_of(&written, "hours:")
        )]
    );
    let absent = at_a_site("");
    let said = hours_said(&absent);
    assert_eq!(said.len(), 1);
    assert!(
        said[0].starts_with("site hq  hours  absent, assumed always"),
        "{said:?}"
    );
}

/// Technique: equivalence partitioning, a malformed value and a value of
/// another type. Oracle: the value type's one reader (rules.md, S-VALUE-2)
/// refuses it where it is read, by its line, saying why or what a weekly
/// time is.
#[test]
fn a_site_s_malformed_hours_are_refused_at_their_line() {
    for (hours, said) in [
        ("weekdays 9-5", "no day"),
        (
            "5",
            atomos_config::schema::weekly_time::WeeklyTime::EXPECTED,
        ),
    ] {
        refused_at_the_hours_line(&at_a_site(&format!("    hours: {hours}\n")), said);
    }
}

/// `source` refused where its `hours` are read, its message saying `said`.
fn refused_at_the_hours_line(source: &str, said: &str) {
    match super::read_source(source) {
        Err(atomos_config::error::Error::Parse {
            message,
            location: Some(location),
            ..
        }) => {
            assert_eq!(location.line, line_of(source, "hours:"));
            assert!(message.contains(said), "{message}");
        }
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("taken"),
    }
}

// --- what validate says ------------------------------------------------

/// What `validate` prints of `source`'s needs, as `subject  aspect  said`
/// lines without the line they follow from.
fn needs_said(source: &str) -> Vec<String> {
    let project = taken_as_valid(source);
    objectives::said(&platform(&project))
        .iter()
        .map(|said| format!("{}  {}  {}", said.subject, said.aspect, said.said))
        .collect()
}

/// Technique: equivalence partitioning, one project of every kind of line.
/// Oracle: the research's §3.5 -- every line names what it rests on: a
/// stated fact as written, a derived one with what it is derived from, an
/// inherited one with the resource it comes from and what lies between, an
/// absent one as absent and how it is read; availability by the three
/// ranges atomos fixes after BSI 200-2's example (D-20261229-2222).
#[test]
fn every_need_is_said_with_what_it_rests_on() {
    let source = project_of_workloads(&[
        workload_of(
            "shop",
            "    tolerable_downtime: 30s\n    minimum_access: read\n    uses:\n      - \
             workload: search\n",
        ),
        workload_of("search", "    uses:\n      - workload: index\n"),
        workload_of("index", ""),
        workload_of("archive", "    tolerable_downtime: 2d\n"),
        workload_of("desk", "    tolerable_downtime: 1h\n"),
    ]);
    let said = needs_said(&source);
    for expected in [
        "workload shop  tolerable_downtime  30s, written",
        "workload shop  recovery_time  none: the tolerable downtime 30s is no longer than the \
         85s a lost machine's workloads wait at most before the cluster replaces them, and \
         leaves nothing to derive it from; write it",
        "workload shop  availability  very_high: a tolerable downtime of 30s, less than one \
         hour (atomos's bounds, after BSI 200-2 §8.2.1's example)",
        "workload shop  minimum_access  read, written",
        "workload index  tolerable_downtime  30s, from workload shop, which depends on it \
         through workload search (BSI 200-2's maximum principle)",
        "workload search  tolerable_downtime  30s, from workload shop, which depends on it \
         (BSI 200-2's maximum principle)",
        "workload search  minimum_access  absent, assumed write: recovery means its full \
         service (rules.md, D5)",
        "workload archive  availability  normal: a tolerable downtime of 2d, more than 24 hours \
         (atomos's bounds, after BSI 200-2 §8.2.1's example)",
        "workload archive  recovery_time  172715s: the tolerable downtime less the 85s a lost \
         machine's workloads wait at most before the cluster replaces them",
        "workload desk  availability  high: a tolerable downtime of 1h, from one hour to 24 \
         (atomos's bounds, after BSI 200-2 §8.2.1's example)",
        "workload desk  recovery_point  none: neither written nor inherited, and nothing is \
         judged against it (decision 0084)",
        "workload desk  integrity  absent: normal, the baseline BSI 200-2's standard protection \
         is built for",
        "bucket shop-media  tolerable_downtime  none: neither written nor inherited, and \
         nothing is judged against it (decision 0084)",
        "bucket shop-media  availability  none: no tolerable downtime to derive it from by the \
         bounds atomos fixes after BSI 200-2's example",
        "bucket shop-media  minimum_access  none: nothing depends on it",
        "bucket shop-media  minimum_capacity  none: nothing depends on it",
    ] {
        assert!(
            said.iter().any(|line| line == expected),
            "{expected}\n{said:#?}"
        );
    }
}

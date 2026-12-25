// SPDX-License-Identifier: Apache-2.0

//! How a component's generations may follow each other: its step rules,
//! and whether members of one group may run different generations side by
//! side (atomos-migrations §2.3, update-compatibility §3.2).
//!
//! These are facts about the software that holds the state, never a choice
//! of a project: Debian supports an upgrade from the release before alone,
//! Kubernetes moves one minor at a time, `pg_upgrade` skips majors. So they
//! are code, each with the upstream statement it follows
//! ([`Compatibility::source`]), and a new upstream rule is a change to
//! atomos, reviewed and tested as any other.
//!
//! - [`Skipping`]: whether a step may jump over a generation published
//!   between.
//! - [`Floor`]: the least a unit must run before it takes a generation --
//!   etcd 3.6 only from 3.5.32 on.
//! - [`Denied`]: a generation never routed through, with the upstream
//!   advisory that says why.
//! - [`Mixed`]: how many generations apart a group's members may run.
//! - [`Numbering`]: which of a release's version numbers name its
//!   generation -- the numbers whose change may change what is stored.
//! - [`Upstream`]: an upstream project's rules -- its numbering and its
//!   [`Compatibility`] -- for a component atomos ships from its releases.

use std::fmt;
use std::num::NonZeroU32;

use crate::migration::names::Generation;

/// Whether a component's step may jump over a generation published between
/// the one a unit runs and the one it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Skipping {
    /// Any later generation directly: `pg_upgrade` from 9.2 on, OpenZFS
    /// with its new features left disabled, atomos's own formats from 1.0
    /// (CONTRIBUTING §13a).
    Free,
    /// Every generation in turn: a Debian release, a Kubernetes minor, an
    /// etcd minor.
    OneStep,
}

impl Skipping {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::OneStep => "one-step",
        }
    }

    /// Of the generations published, oldest first, the place of the oldest
    /// one a unit must run to take the one at `place` directly: the one
    /// before it for a one-step component, none for a free one.
    #[must_use]
    pub fn requires(self, place: usize) -> Option<usize> {
        match self {
            Self::Free => None,
            Self::OneStep => place.checked_sub(1),
        }
    }
}

/// The least a unit must run before it takes a generation: a step to `to`
/// or beyond starts at `at_least` or later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Floor {
    /// The first generation the floor holds for.
    pub to: Generation,
    /// What a unit runs at least before it takes `to` or a later one.
    pub at_least: Generation,
}

/// A generation never routed through: a step never ends at it, and a path
/// never passes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Denied {
    /// The generation.
    pub generation: Generation,
    /// What upstream says of it, and where.
    pub advisory: &'static str,
}

/// How many generations apart the members of one group may run while a
/// rollout moves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mixed {
    /// Members within so many generations of each other: Kubernetes'
    /// control plane within one minor, atomos's own services with the
    /// version before (Q-583).
    NMinus(NonZeroU32),
    /// One generation for the whole group: a PostgreSQL cluster runs one
    /// major.
    None,
}

impl Mixed {
    /// Members within `k` generations of each other.
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for `k` zero -- which is
    /// [`Mixed::None`], spelled once; at run time otherwise.
    #[must_use]
    pub const fn n_minus(k: u32) -> Self {
        match NonZeroU32::new(k) {
            Some(k) => Self::NMinus(k),
            None => panic!("no generation apart is Mixed::None"),
        }
    }

    /// Whether two members `distance` generations apart may run side by
    /// side: within `k` for `n-minus k`, the same generation alone for
    /// `none`.
    #[must_use]
    pub fn admits(self, distance: u32) -> bool {
        match self {
            Self::NMinus(k) => distance <= k.get(),
            Self::None => distance == 0,
        }
    }
}

impl fmt::Display for Mixed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NMinus(k) => write!(formatter, "n-minus {k}"),
            Self::None => formatter.write_str("none"),
        }
    }
}

/// Which of a release's version numbers name the generation it is of: the
/// numbers whose change may change the form of what it stores, while a
/// release that changes only a later number keeps the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Numbering {
    /// The major alone: a PostgreSQL major, whose data directory
    /// `pg_upgrade` converts, while a minor release keeps it.
    Major,
    /// The major and the minor: a Kubernetes or an etcd minor, an OpenZFS
    /// series, whose patch releases store as the series does.
    Minor,
}

impl Numbering {
    /// The word a declaration's canonical form writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Major => "major",
            Self::Minor => "minor",
        }
    }

    /// How many leading numbers a generation has.
    const fn length(self) -> usize {
        match self {
            Self::Major => 1,
            Self::Minor => 2,
        }
    }

    /// The generation the release `version` is of, as its project spells
    /// it -- `2.4.5`, `v1.35.4+k3s1`, `18.1`, `18rc1` -- or nothing where
    /// it does not begin with as many numbers as a generation has: after a
    /// `v` where there is one, each number in decimal digits with no
    /// leading zero, separated by full stops, the last followed by
    /// anything or nothing.
    #[must_use]
    pub fn generation(self, version: &str) -> Option<Generation> {
        let unprefixed = version.strip_prefix('v').unwrap_or(version);
        let length = self.length();
        let mut numbers = [0; Self::Minor.length()];
        let mut rest = unprefixed;
        for (place, number) in numbers[..length].iter_mut().enumerate() {
            let end = rest
                .find(|letter: char| !letter.is_ascii_digit())
                .unwrap_or(rest.len());
            let (digits, after) = rest.split_at(end);
            if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
                return None;
            }
            *number = digits.parse().ok()?;
            rest = if place + 1 < length {
                after.strip_prefix('.')?
            } else {
                after
            };
        }
        Some(Generation::of(&numbers[..length]))
    }
}

/// An upstream project's rules for a component atomos ships from its
/// releases: which of a release's numbers name its generation, and how
/// its generations may follow each other. A row of the table of upstream
/// components (`atomos_modules::generations`), declared with
/// [`crate::migration::Component::upstream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Upstream {
    /// Which of a release's version numbers name its generation.
    pub numbering: Numbering,
    /// Its step rules and mixed-version window.
    pub compatibility: Compatibility,
}

/// A component's step rules and its mixed-version window: what a plan may
/// do to it, as the software that holds its state allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Compatibility {
    /// Whether a step may jump over a generation.
    pub skipping: Skipping,
    /// The least a unit must run before it takes a generation.
    pub floors: &'static [Floor],
    /// The generations never routed through.
    pub denied: &'static [Denied],
    /// How far apart a group's members may run.
    pub mixed: Mixed,
    /// Where the rules come from: the upstream statement, or the decision
    /// for atomos's own components.
    pub source: &'static str,
}

impl Compatibility {
    /// atomos's own components: skipped freely, since every reader reads
    /// every earlier form (CONTRIBUTING §13a), and run beside the version
    /// before (Q-583) -- both binding from 1.0, designed in now.
    pub const OWN: Self = Self {
        skipping: Skipping::Free,
        floors: &[],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "atomos's own: every reader reads every earlier form from 1.0 (CONTRIBUTING \
                 section 13a), and N and N-1 work together from 1.0 (Q-583)",
    };

    /// The advisory that denies `generation`, if one does.
    #[must_use]
    pub fn denied(&self, generation: Generation) -> Option<&Denied> {
        self.denied
            .iter()
            .find(|denied| denied.generation == generation)
    }

    /// Why a unit running `from` may not take `to` in one step, where
    /// `published` are the component's generations known, oldest first:
    /// `to` is not later, or is denied; a one-step component jumps over the
    /// generation published before `to`; or a floor that holds for `to` is
    /// not met. Nothing where the step is admitted.
    ///
    /// A generation coarser than a floor meets it here -- the minor `3.5`
    /// the floor `3.5.32` begins with: whether a unit's patch level does is
    /// read from what the unit runs, by the planner.
    #[must_use]
    pub fn refused(
        &self,
        from: Generation,
        to: Generation,
        published: &[Generation],
    ) -> Option<Refused> {
        let before = self
            .skipping
            .requires(published.partition_point(|one| *one < to))
            .and_then(|place| published.get(place));
        if from >= to {
            Some(Refused::NotForward)
        } else if let Some(denied) = self.denied(to) {
            Some(Refused::Denied(*denied))
        } else if let Some(&skipped) = before.filter(|before| from < **before) {
            Some(Refused::Skips(skipped))
        } else {
            self.floors
                .iter()
                .find(|floor| {
                    to >= floor.to
                        && from < floor.at_least
                        && !floor.at_least.numbers().starts_with(from.numbers())
                })
                .map(|floor| Refused::BelowFloor(*floor))
        }
    }

    /// Whether a unit running `from` may take `to` in one step
    /// ([`Compatibility::refused`] says nothing against it).
    #[must_use]
    pub fn admits(&self, from: Generation, to: Generation, published: &[Generation]) -> bool {
        self.refused(from, to, published).is_none()
    }
}

/// Why a step is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refused {
    /// It does not go forward.
    NotForward,
    /// It ends at a denied generation.
    Denied(Denied),
    /// A one-step component's step jumps over this generation.
    Skips(Generation),
    /// It starts below the floor of where it ends.
    BelowFloor(Floor),
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotForward => formatter.write_str("it does not go forward"),
            Self::Denied(denied) => write!(
                formatter,
                "{} is denied: {}",
                denied.generation, denied.advisory
            ),
            Self::Skips(skipped) => {
                write!(formatter, "it jumps over {skipped}, one step at a time")
            }
            Self::BelowFloor(floor) => write!(
                formatter,
                "{} and later are taken from {} on",
                floor.to, floor.at_least
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, prop_oneof, proptest};

    use super::{Compatibility, Denied, Floor, Mixed, Numbering, Refused, Skipping};
    use crate::migration::names::Generation;

    /// A component of these rules.
    const fn rules(
        skipping: Skipping,
        floors: &'static [Floor],
        denied: &'static [Denied],
    ) -> Compatibility {
        Compatibility {
            skipping,
            floors,
            denied,
            mixed: Mixed::None,
            source: "a test's",
        }
    }

    const fn minor(minor: u32) -> Generation {
        Generation::of(&[3, minor])
    }

    /// Verifies: REQ-MIGRATIONS-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_one_step_component_requires_the_generation_before_and_a_free_one_none() {
        // Boundary: the first place has none before it.
        assert_eq!(Skipping::OneStep.requires(0), None);
        assert_eq!(Skipping::OneStep.requires(3), Some(2));
        assert_eq!(Skipping::Free.requires(3), None);
        assert_eq!(Skipping::OneStep.word(), "one-step");
        assert_eq!(Skipping::Free.word(), "free");
    }

    /// Verifies: REQ-MIGRATIONS-4. Technique: combinatorial. Oracle: specification.
    #[test]
    fn steps_are_admitted_by_skipping_floor_and_denial_combined() {
        // Combinatorial: each rule alone and together, against
        // update-compatibility section 3.2's table.
        const FLOORS: &[Floor] = &[Floor {
            to: Generation::of(&[3, 6]),
            at_least: Generation::of(&[3, 5, 32]),
        }];
        const DENIED: &[Denied] = &[Denied {
            generation: Generation::of(&[3, 7]),
            advisory: "not recommended",
        }];
        let published = [minor(4), minor(5), minor(6), minor(7), minor(8)];
        let one_step = rules(Skipping::OneStep, &[], &[]);
        let free = rules(Skipping::Free, &[], &[]);
        // Only forward.
        assert!(!free.admits(minor(5), minor(5), &published));
        assert!(!free.admits(minor(6), minor(5), &published));
        // One step: the next published, never over one.
        assert!(one_step.admits(minor(4), minor(5), &published));
        assert!(!one_step.admits(minor(4), minor(6), &published));
        assert!(free.admits(minor(4), minor(6), &published));
        // A generation nobody published is no step's to make.
        assert!(one_step.admits(minor(8), minor(10), &published));
        // The floor: from below it refused, from it or later admitted.
        let floored = rules(Skipping::OneStep, FLOORS, &[]);
        assert!(!floored.admits(Generation::of(&[3, 5, 31]), minor(6), &published));
        assert!(floored.admits(Generation::of(&[3, 5, 32]), minor(6), &published));
        assert!(floored.admits(minor(4), minor(5), &published));
        assert_eq!(
            floored.refused(Generation::of(&[3, 5, 31]), minor(6), &published),
            Some(Refused::BelowFloor(FLOORS[0]))
        );
        // Denied: never the end of a step, whatever skipping allows.
        let denied = rules(Skipping::Free, &[], DENIED);
        assert!(!denied.admits(minor(6), minor(7), &published));
        assert!(denied.admits(minor(6), minor(8), &published));
        assert_eq!(
            denied.denied(minor(7)).map(|denied| denied.advisory),
            Some("not recommended")
        );
        assert_eq!(denied.denied(minor(8)), None);
        // Each refusal says why, the advisory with a denial.
        let said = |rules: &Compatibility, from, to| {
            rules
                .refused(from, to, &published)
                .map(|refused| refused.to_string())
        };
        assert_eq!(
            said(&free, minor(5), minor(5)).as_deref(),
            Some("it does not go forward")
        );
        assert_eq!(
            said(&denied, minor(6), minor(7)).as_deref(),
            Some("3.7 is denied: not recommended")
        );
        assert_eq!(
            said(&one_step, minor(4), minor(6)).as_deref(),
            Some("it jumps over 3.5, one step at a time")
        );
        assert_eq!(
            said(&floored, Generation::of(&[3, 5, 31]), minor(6)).as_deref(),
            Some("3.6 and later are taken from 3.5.32 on")
        );
        // A minor the floor begins with meets it: its patch level is the
        // planner's to read.
        assert_eq!(said(&floored, minor(5), minor(6)), None);
        assert_eq!(
            said(&floored, minor(4), minor(6)).as_deref(),
            Some("it jumps over 3.5, one step at a time")
        );
        // All three together: a denial is said before a skip, a skip
        // before a floor, and a one-step component cannot pass over a
        // denied generation, which ends its road there.
        let all = rules(Skipping::OneStep, FLOORS, DENIED);
        assert!(all.admits(Generation::of(&[3, 5, 32]), minor(6), &published));
        assert_eq!(
            all.refused(Generation::of(&[3, 5, 31]), minor(6), &published),
            Some(Refused::BelowFloor(FLOORS[0]))
        );
        assert_eq!(
            all.refused(minor(6), minor(7), &published),
            Some(Refused::Denied(DENIED[0]))
        );
        assert_eq!(
            all.refused(minor(6), minor(8), &published),
            Some(Refused::Skips(minor(7)))
        );
        // A free component with a floor and a denial passes over both.
        let free_all = rules(Skipping::Free, FLOORS, DENIED);
        assert!(free_all.admits(Generation::of(&[3, 5, 32]), minor(8), &published));
        assert_eq!(
            free_all.refused(Generation::of(&[3, 5, 31]), minor(8), &published),
            Some(Refused::BelowFloor(FLOORS[0]))
        );
    }

    /// Verifies: REQ-MIGRATIONS-6. Technique: partition. Oracle: specification.
    #[test]
    fn atomos_s_own_components_skip_freely_and_run_beside_the_version_before() {
        // Oracle: Q-583 (N and N-1 from 1.0) and CONTRIBUTING section 13a.
        assert_eq!(Compatibility::OWN.skipping, Skipping::Free);
        assert_eq!(Compatibility::OWN.mixed, Mixed::n_minus(1));
        assert!(Compatibility::OWN.source.contains("Q-583"));
    }

    /// Verifies: REQ-MIGRATIONS-5. Technique: boundary. Oracle: specification.
    #[test]
    fn mixed_admits_members_up_to_its_distance_and_none_only_one_generation() {
        // Boundary at k and k + 1, and at zero for none; oracle: section
        // 2.3's n-minus k and none.
        assert!(Mixed::n_minus(1).admits(0) && Mixed::n_minus(1).admits(1));
        assert!(!Mixed::n_minus(1).admits(2));
        assert!(Mixed::n_minus(3).admits(3) && !Mixed::n_minus(3).admits(4));
        assert!(Mixed::None.admits(0) && !Mixed::None.admits(1));
    }

    /// Verifies: REQ-MIGRATIONS-5. Technique: partition. Oracle: specification.
    #[test]
    fn mixed_is_said_as_a_declaration_writes_it() {
        assert_eq!(Mixed::n_minus(2).to_string(), "n-minus 2");
        assert_eq!(Mixed::None.to_string(), "none");
    }

    /// Verifies: REQ-MIGRATIONS-5. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "Mixed::None")]
    fn no_generation_apart_is_spelled_none() {
        let _ = Mixed::n_minus(std::hint::black_box(0));
    }

    /// Verifies: REQ-MIGRATIONS-53. Technique: partition, decision-table, boundary. Oracle: specification.
    #[test]
    fn a_release_is_of_the_generation_its_leading_numbers_name() {
        // Partition: each upstream's spelling of a release -- OpenZFS's,
        // k3s's with its `v` and build, PostgreSQL's major and minor and a
        // candidate's -- and each refused class once: too few numbers, an
        // empty number, a leading zero, a letter first, a number too large.
        // Decision table of a number's refusal, "empty, or longer than one
        // digit and beginning with 0", its MC/DC set on the second number:
        // empty `2.4.5`/`2..4`; longer `2.0.1`/`2.00.1`; begins with 0
        // `2.14.1`/`2.04.1`. Boundary: the largest number and one past it.
        let minor = |numbers: &[u32]| Some(Generation::of(numbers));
        for (version, generation) in [
            ("2.4.5", minor(&[2, 4])),
            ("v1.35.4+k3s1", minor(&[1, 35])),
            ("3.6", minor(&[3, 6])),
            ("3.10rc2", minor(&[3, 10])),
            ("0.9.1", minor(&[0, 9])),
            ("2.0.1", minor(&[2, 0])),
            ("2.14.1", minor(&[2, 14])),
            ("2.4294967295", minor(&[2, 4_294_967_295])),
            ("18", None),
            ("2..4", None),
            ("2.00.1", None),
            ("2.04.1", None),
            ("x2.4", None),
            ("vv2.4", None),
            ("2.4294967296", None),
            ("", None),
        ] {
            assert_eq!(
                Numbering::Minor.generation(version),
                generation,
                "{version}"
            );
        }
        for (version, generation) in [
            ("18.1", Some(Generation::of(&[18]))),
            ("18rc1", Some(Generation::of(&[18]))),
            ("18", Some(Generation::of(&[18]))),
            ("018", None),
            ("rc", None),
        ] {
            assert_eq!(
                Numbering::Major.generation(version),
                generation,
                "{version}"
            );
        }
        assert_eq!(
            [Numbering::Major.word(), Numbering::Minor.word()],
            ["major", "minor"]
        );
    }

    /// The first `count` numbers of `version` by the grammar
    /// `v? N ( . N )*`, where an `N` is `0` or a run of digits that does not
    /// begin with `0`, the digit after it none, and its value within a u32:
    /// the oracle the reader is held to, written from the grammar.
    fn by_the_grammar(version: &str, count: usize) -> Option<Vec<u32>> {
        let mut letters = version.chars().peekable();
        if letters.peek() == Some(&'v') {
            letters.next();
        }
        let mut numbers = Vec::new();
        while numbers.len() < count {
            if !numbers.is_empty() && letters.next() != Some('.') {
                return None;
            }
            let mut run = String::new();
            while let Some(&digit) = letters.peek().filter(|letter| letter.is_ascii_digit()) {
                run.push(digit);
                letters.next();
            }
            let well_formed = run == "0" || (!run.is_empty() && !run.starts_with('0'));
            numbers.push(run.parse::<u32>().ok().filter(|_| well_formed)?);
        }
        Some(numbers)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MIGRATIONS-53. Technique: property. Oracle: specification.
        #[test]
        fn a_patch_release_is_of_its_series_generation(
            major in 0_u32..100, minor in 0_u32..100, patch in 0_u32..100, build in "[+~-][a-z0-9]{0,6}",
        ) {
            // Oracle: a generation is the leading numbers alone, whatever
            // follows them (the patch, a build's suffix).
            let version = format!("{major}.{minor}.{patch}{build}");
            prop_assert_eq!(Numbering::Minor.generation(&version), Some(Generation::of(&[major, minor])));
            prop_assert_eq!(Numbering::Major.generation(&version), Some(Generation::of(&[major])));
            prop_assert_eq!(Numbering::Minor.generation(&format!("v{version}")), Some(Generation::of(&[major, minor])));
        }

        /// Verifies: REQ-MIGRATIONS-53. Technique: property. Oracle: reference.
        #[test]
        fn a_text_reads_as_the_generation_its_grammar_gives_and_as_none_otherwise(
            version in prop_oneof![
                "v?[0-9.a-z+]{0,12}",
                "v?(0|[1-9][0-9]{0,10}|0[0-9]{1,2})(\\.(0|[1-9][0-9]{0,10}|0[0-9]{1,2}))?[.a-z+0-9]{0,4}",
            ],
        ) {
            // Both directions, against a second reading by the grammar
            // itself: a text reads as Some exactly where it begins, after
            // one `v`, with as many numbers as the numbering has -- each `0`
            // or a digit run without a leading zero, ending where the digits
            // end, within a u32, separated by a full stop -- and the numbers
            // read are those; every other text reads as none. So neither a
            // reader that refuses all nor one that reads `2.45` as `2.4`
            // passes.
            for numbering in [Numbering::Major, Numbering::Minor] {
                let read = numbering
                    .generation(&version)
                    .map(|generation| generation.numbers().to_vec());
                prop_assert_eq!(read, by_the_grammar(&version, numbering.length()), "{}", version);
            }
        }

        /// Verifies: REQ-MIGRATIONS-5. Technique: property, boundary. Oracle: specification.
        #[test]
        fn n_minus_k_admits_exactly_the_generations_within_k(k in 1_u32..64, distance in 0_u32..128) {
            // Boundary at k and k + 1; oracle: the definition of n-minus k
            // (atomos-migrations section 2.3).
            prop_assert_eq!(Mixed::n_minus(k).admits(distance), distance <= k);
            prop_assert_eq!(Mixed::n_minus(k).admits(k), true);
            prop_assert_eq!(Mixed::n_minus(k).admits(k + 1), false);
            prop_assert_eq!(Mixed::None.admits(distance), distance == 0);
        }

        /// Verifies: REQ-MIGRATIONS-4. Technique: property. Oracle: specification.
        #[test]
        fn a_one_step_component_admits_a_step_over_no_published_generation(
            from in 0_u32..12, to in 0_u32..12, published in proptest::collection::btree_set(0_u32..12, 0..12),
        ) {
            // Oracle: "every intermediate generation" (section 2.5), as a
            // count of the published generations strictly between.
            let published: Vec<Generation> = published.into_iter().map(|one| Generation::of(&[one])).collect();
            let (from, to) = (Generation::of(&[from]), Generation::of(&[to]));
            let between = published.iter().filter(|one| from < **one && **one < to).count();
            prop_assert_eq!(
                rules(Skipping::OneStep, &[], &[]).admits(from, to, &published),
                from < to && between == 0
            );
            prop_assert_eq!(rules(Skipping::Free, &[], &[]).admits(from, to, &published), from < to);
        }
    }
}

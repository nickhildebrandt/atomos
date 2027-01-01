// SPDX-License-Identifier: Apache-2.0

//! The generations of a vault entry: atomos's one model of them (roadmap
//! M5.37; research `cluster-secrets.md` §4.5, `platform-services.md` §6.4).
//!
//! Every value an entry ever holds is a **generation** of it, numbered from
//! 1 and one higher for each value after it. An entry a person puts in, or a
//! key atomos replaces in place, has one generation at a time: a new value
//! is the next generation, and the one before it is gone with it. An entry
//! a counterpart checks -- a workload's client secret, an S3 key, a key the
//! build generates for the workload itself -- changes by **overlapping
//! generations**, so that no copy of the workload ever presents a value the
//! counterpart has stopped accepting. One rotation is two publishes and a
//! third that folds into the next:
//!
//! | Phase | The entry | The counterpart accepts | The workload presents |
//! | --- | --- | --- | --- |
//! | before | `g` active | `g` | `g` |
//! | 1, published | `g` active, `g+1` staged | `g`, `g+1` | `g` |
//! | 2, published | `g` superseded, `g+1` active | `g`, `g+1` | `g+1`, its copies replaced one by one |
//! | 3, the next publish | `g+1` active | `g+1` | `g+1` |
//!
//! Phase 2 is taken only once phase 1 was delivered to every machine that
//! holds the entry -- each runs an image built while the next generation
//! was staged -- and phase 3 only once phase 2 was -- each runs an image
//! that presents it: a [`Delivered`] says so, by the generations each
//! image was built with and never by a clock, and nothing else makes one
//! ([`Generations::activated`], [`Generations::retired`]). A retired generation leaves the vault and
//! never comes back: the numbers only rise, and the three shapes
//! [`Generations`] has are the only ones it can take -- two active, a
//! staged one below the active, or a retired one again are no value of it.
//!
//! The fourth state `cluster-secrets.md` names, *decrypt-only* -- a
//! retired key brought back to read old data in a restore -- belongs to a
//! key that encrypts data, and no workload's entry does: [`State`] has the
//! three Do 4 of the brief names and the one between phase 2 and phase 3
//! the table above needs, *superseded*.

use std::fmt;

/// A generation's number: 1 for an entry's first value, one higher for
/// each value after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u64);

impl Generation {
    /// An entry's first value.
    pub const FIRST: Self = Self(1);

    /// The generation numbered `number`: none for 0, which no generation
    /// is.
    #[must_use]
    pub const fn of(number: u64) -> Option<Self> {
        if number == 0 {
            None
        } else {
            Some(Self(number))
        }
    }

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }

    /// The generation after it: none past the last number there is, which
    /// no entry reaches -- a value a second for longer than the universe
    /// has stood.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// What a generation is for, while the vault keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Delivered to the counterpart, which accepts it beside the active
    /// one; not yet presented (phase 1).
    Staged,
    /// Presented by the workload, and accepted.
    Active,
    /// No longer presented, still accepted until the next publish retires
    /// it, while the workload's copies are replaced (phase 2).
    Superseded,
}

impl State {
    /// As the vault's file and a message write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Superseded => "superseded",
        }
    }

    /// The state `word` names.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        [Self::Staged, Self::Active, Self::Superseded]
            .into_iter()
            .find(|state| state.word() == word)
    }
}

/// An instant, in seconds since the Unix epoch, by the clock of the
/// computer that took the step: when a generation entered its state.
pub type Instant = u64;

/// One generation as the vault keeps it: its number, its state, and since
/// when it is in it -- known for a generation atomos made for a workload,
/// whose age `atomos validate` says; none for a value a person put in or a
/// key atomos replaces in place. An instant is information, never
/// evidence: no phase waits on a clock ([`Delivered`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// Its number.
    pub generation: Generation,
    /// Its state.
    pub state: State,
    /// Since when it is in it.
    pub since: Option<Instant>,
}

/// What the image of one machine that holds an entry was built with of
/// it, as the record of its build says: the generation it presents, and
/// every one the vault kept beside it then -- what a counterpart there
/// accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    /// The active generation.
    pub active: Generation,
    /// Every generation kept, the active one among them.
    pub kept: Vec<Generation>,
}

impl Built {
    /// What an image built from `generations` is built with.
    #[must_use]
    pub fn of(generations: &Generations) -> Self {
        Self {
            active: generations.active().generation,
            kept: generations.accepted(),
        }
    }
}

/// What the machines that hold an entry run of it: the evidence a phase
/// waits for, by the generations each one's image was built with -- never
/// by a clock. Made by the caller from what was delivered -- the record of
/// the build of the version each holder was published last, or a
/// Management Server's reports -- and taken as given here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivered {
    /// The image each holder runs; none where one holder's is not known,
    /// which delivers nothing.
    images: Option<Vec<Built>>,
}

impl Delivered {
    /// The holders run the images `images` say, one each: none for a holder
    /// whose image is not known -- never published, or published an image
    /// whose record says nothing of the entry.
    #[must_use]
    pub fn of(images: impl IntoIterator<Item = Option<Built>>) -> Self {
        Self {
            images: images.into_iter().collect(),
        }
    }

    /// No machine holds the entry: whatever is staged reaches no
    /// counterpart, and no copy presents what is retired, so every phase
    /// is delivered.
    #[must_use]
    pub const fn to_no_holder() -> Self {
        Self {
            images: Some(Vec::new()),
        }
    }

    /// Whether every holder's image was built while `generation` was kept:
    /// what delivers phase 1 of it.
    fn keep(&self, generation: Generation) -> bool {
        self.images
            .as_ref()
            .is_some_and(|images| images.iter().all(|built| built.kept.contains(&generation)))
    }

    /// Whether every holder's image presents `generation`: what delivers
    /// phase 2 of it.
    fn present(&self, generation: Generation) -> bool {
        self.images
            .as_ref()
            .is_some_and(|images| images.iter().all(|built| built.active == generation))
    }
}

atomos_error::error! {
    /// Why a step of an entry's generations is refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// Phase 1 asked while a generation is staged already.
        #[error("generation {staged} is staged already: it becomes active before another is staged")]
        StagedAlready {
            /// The staged generation.
            staged: Generation,
        },
        /// Phase 1 asked while the generation phase 2 superseded is not
        /// retired yet.
        #[error(
            "generation {superseded} is not retired yet: the next publish retires it, and only then \
             is another staged"
        )]
        RetirementPending {
            /// The superseded generation.
            superseded: Generation,
        },
        /// Phase 2 asked with nothing staged.
        #[error("no generation is staged: a rotation stages one first, and publishes it")]
        NothingStaged,
        /// Phase 2 asked before phase 1 reached every machine that holds the
        /// entry.
        #[error(
            "generation {staged} is staged and not yet published to every machine that holds the \
             entry: its counterpart would refuse it. Publish first; it becomes active in the build \
             after"
        )]
        Unpublished {
            /// The staged generation.
            staged: Generation,
        },
        /// Phase 3 asked with nothing superseded.
        #[error("no generation is superseded: nothing is to be retired")]
        NothingSuperseded,
        /// Phase 3 asked before phase 2 reached every machine that holds the
        /// entry.
        #[error(
            "generation {active} became active and is not yet published to every machine that holds \
             the entry: copies still present {superseded}, which stays accepted until it is"
        )]
        Unretirable {
            /// The active generation.
            active: Generation,
            /// The superseded one.
            superseded: Generation,
        },
        /// A rotation by overlap of a value a person put in: a person replaces
        /// it, atomos never makes it.
        #[error(
            "a person put its value in: a person replaces it, and atomos makes no generation of it"
        )]
        Unmade,
        /// A value replaced in place while a rotation by overlap is under way.
        #[error(
            "a rotation by overlapping generations is under way: it ends before the value is replaced"
        )]
        Rotating,
        /// No number is left after the last.
        #[error("no generation is numbered after {last}")]
        Exhausted {
            /// The last.
            last: Generation,
        },
    }
}

atomos_error::error! {
    /// Why the generations a vault's lines name are no entry's.
    #[error("its generations {said} are none an entry takes: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unshaped {
        /// The generations as the lines say them.
        pub said: String,
        /// What is wrong with them.
        pub why: &'static str,
    }
}

/// An entry's generations: one of the three shapes a rotation passes
/// through, and no other -- every step here keeps it true to its shape,
/// the states as its shape says them and the numbers consecutive, and
/// [`Generations::read`] refuses lines that are not. Nothing outside makes
/// one but by those.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generations(Shape);

/// The three shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// One generation, active: no rotation under way.
    Settled {
        /// The active generation.
        active: Kept,
    },
    /// Phase 1: the next generation staged beside the active one.
    Staged {
        /// The active generation.
        active: Kept,
        /// The staged one, the next.
        staged: Kept,
    },
    /// Phase 2: the next generation active, the one before it superseded.
    Superseding {
        /// The superseded generation.
        superseded: Kept,
        /// The active one, the next.
        active: Kept,
    },
}

impl Generations {
    /// An entry's first value: generation 1, active since `since`.
    #[must_use]
    pub const fn first(since: Option<Instant>) -> Self {
        Self(Shape::Settled {
            active: Kept {
                generation: Generation::FIRST,
                state: State::Active,
                since,
            },
        })
    }

    /// The generation a workload presents.
    #[must_use]
    pub const fn active(&self) -> Kept {
        match self.0 {
            Shape::Settled { active }
            | Shape::Staged { active, .. }
            | Shape::Superseding { active, .. } => active,
        }
    }

    /// The generation staged beside the active one: phase 1 taken, phase 2
    /// not yet.
    #[must_use]
    pub const fn staged(&self) -> Option<Kept> {
        match self.0 {
            Shape::Staged { staged, .. } => Some(staged),
            Shape::Settled { .. } | Shape::Superseding { .. } => None,
        }
    }

    /// The generation before the active one, still accepted: phase 2
    /// taken, phase 3 not yet.
    #[must_use]
    pub const fn superseded(&self) -> Option<Kept> {
        match self.0 {
            Shape::Superseding { superseded, .. } => Some(superseded),
            Shape::Settled { .. } | Shape::Staged { .. } => None,
        }
    }

    /// Every generation the vault keeps, in the order of their numbers.
    #[must_use]
    pub fn kept(&self) -> Vec<Kept> {
        match self.0 {
            Shape::Settled { active } => vec![active],
            Shape::Staged { active, staged } => vec![active, staged],
            Shape::Superseding { superseded, active } => vec![superseded, active],
        }
    }

    /// The generations a counterpart accepts: every one the vault keeps.
    #[must_use]
    pub fn accepted(&self) -> Vec<Generation> {
        self.kept().iter().map(|kept| kept.generation).collect()
    }

    /// The highest number it has given: what a next generation follows.
    #[must_use]
    pub const fn last(&self) -> Generation {
        match self.0 {
            Shape::Settled { active } | Shape::Superseding { active, .. } => active.generation,
            Shape::Staged { staged, .. } => staged.generation,
        }
    }

    /// The value replaced in place by the next generation, active since
    /// `since`, the one before it gone with it: a person's new value, or a
    /// key atomos makes anew. Refused while a rotation by overlap is under
    /// way, which ends first.
    ///
    /// # Errors
    ///
    /// [`Refusal::Rotating`], or [`Refusal::Exhausted`].
    pub fn replaced(self, since: Option<Instant>) -> Result<Self, Refusal> {
        let Shape::Settled { active } = self.0 else {
            return Err(Refusal::Rotating);
        };
        Ok(Self(Shape::Settled {
            active: Kept {
                generation: following(active.generation)?,
                state: State::Active,
                since,
            },
        }))
    }

    /// Phase 1: the next generation staged at `since`, beside the active
    /// one.
    ///
    /// # Errors
    ///
    /// [`Refusal::StagedAlready`] or [`Refusal::RetirementPending`] while
    /// a rotation is under way; [`Refusal::Exhausted`].
    pub fn staging(self, since: Instant) -> Result<Self, Refusal> {
        match self.0 {
            Shape::Settled { active } => Ok(Self(Shape::Staged {
                active,
                staged: Kept {
                    generation: following(active.generation)?,
                    state: State::Staged,
                    since: Some(since),
                },
            })),
            Shape::Staged { staged, .. } => Err(Refusal::StagedAlready {
                staged: staged.generation,
            }),
            Shape::Superseding { superseded, .. } => Err(Refusal::RetirementPending {
                superseded: superseded.generation,
            }),
        }
    }

    /// Phase 2: the staged generation active at `since`, the active one
    /// superseded -- only where `delivered` says every holder runs an image
    /// built while it was staged.
    ///
    /// # Errors
    ///
    /// [`Refusal::NothingStaged`]; [`Refusal::Unpublished`] before phase 1
    /// was delivered.
    pub fn activated(self, delivered: &Delivered, since: Instant) -> Result<Self, Refusal> {
        let Shape::Staged { active, staged } = self.0 else {
            return Err(Refusal::NothingStaged);
        };
        if !delivered.keep(staged.generation) {
            return Err(Refusal::Unpublished {
                staged: staged.generation,
            });
        }
        Ok(Self(Shape::Superseding {
            superseded: Kept {
                state: State::Superseded,
                since: Some(since),
                ..active
            },
            active: Kept {
                state: State::Active,
                since: Some(since),
                ..staged
            },
        }))
    }

    /// Phase 3: the superseded generation retired -- gone from the vault
    /// -- only where `delivered` says every holder runs an image that
    /// presents the active one. Answers what is left, and the generation
    /// retired.
    ///
    /// # Errors
    ///
    /// [`Refusal::NothingSuperseded`]; [`Refusal::Unretirable`] before
    /// phase 2 was delivered.
    pub fn retired(self, delivered: &Delivered) -> Result<(Self, Generation), Refusal> {
        let Shape::Superseding { superseded, active } = self.0 else {
            return Err(Refusal::NothingSuperseded);
        };
        if !delivered.present(active.generation) {
            return Err(Refusal::Unretirable {
                active: active.generation,
                superseded: superseded.generation,
            });
        }
        Ok((Self(Shape::Settled { active }), superseded.generation))
    }

    /// The generations `kept` name, in any order, if they are one of the
    /// three shapes: what a vault's lines are read into.
    ///
    /// # Errors
    ///
    /// [`Unshaped`], saying why.
    pub fn read(kept: &[Kept]) -> Result<Self, Unshaped> {
        let mut sorted = kept.to_vec();
        sorted.sort_by_key(|kept| kept.generation);
        let said = || {
            sorted
                .iter()
                .map(|kept| format!("{} {}", kept.generation, kept.state.word()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let unshaped = |why| Unshaped { said: said(), why };
        let consecutive =
            |lower: &Kept, higher: &Kept| lower.generation.next() == Some(higher.generation);
        match sorted.as_slice() {
            [active] if active.state == State::Active => {
                Ok(Self(Shape::Settled { active: *active }))
            }
            [active, staged] if active.state == State::Active && staged.state == State::Staged => {
                if !consecutive(active, staged) {
                    return Err(unshaped("a staged generation is the one after the active"));
                }
                if staged.since.is_none() {
                    return Err(unshaped("a staged generation says since when"));
                }
                Ok(Self(Shape::Staged {
                    active: *active,
                    staged: *staged,
                }))
            }
            [superseded, active]
                if superseded.state == State::Superseded && active.state == State::Active =>
            {
                if !consecutive(superseded, active) {
                    return Err(unshaped(
                        "a superseded generation is the one before the active",
                    ));
                }
                if superseded.since.is_none() {
                    return Err(unshaped("a superseded generation says since when"));
                }
                Ok(Self(Shape::Superseding {
                    superseded: *superseded,
                    active: *active,
                }))
            }
            [] => Err(unshaped("an entry has a generation")),
            [_] => Err(unshaped("an entry's one generation is its active one")),
            [_, _] => Err(unshaped(
                "two generations are an active one and the staged one after it, or a superseded \
                 one and the active one after it",
            )),
            _ => Err(unshaped("an entry keeps two generations at the most")),
        }
    }
}

/// The generation after `last`.
fn following(last: Generation) -> Result<Generation, Refusal> {
    last.next().ok_or(Refusal::Exhausted { last })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Built, Delivered, Generation, Generations, Kept, Refusal, State};

    fn kept(number: u64, state: State, since: Option<u64>) -> Kept {
        Kept {
            generation: Generation::of(number).expect("a generation"),
            state,
            since,
        }
    }

    fn generation(number: u64) -> Generation {
        Generation::of(number).expect("a generation")
    }

    /// Every holder runs an image of `generations`.
    fn run(generations: &[Generations]) -> Delivered {
        Delivered::of(generations.iter().map(|each| Some(Built::of(each))))
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition; oracle: cluster-secrets §4.5's table --
    /// phase 1 stages g+1, phase 2 makes it active with g superseded, phase
    /// 3 retires g; the counterpart accepts both throughout the overlap.
    #[test]
    fn a_rotation_passes_its_three_phases_in_their_order() {
        let first = Generations::first(Some(100));
        assert_eq!(first.accepted(), [Generation::FIRST]);
        assert_eq!((first.staged(), first.superseded()), (None, None));
        let staged = first.staging(200).expect("phase 1");
        assert_eq!(staged.active().generation, Generation::FIRST);
        assert_eq!(staged.staged(), Some(kept(2, State::Staged, Some(200))));
        assert_eq!(staged.accepted(), [generation(1), generation(2)]);
        let active = staged.activated(&run(&[staged]), 300).expect("phase 2");
        assert_eq!(active.active().generation, generation(2));
        assert_eq!(
            active.superseded(),
            Some(kept(1, State::Superseded, Some(300)))
        );
        assert_eq!(active.accepted(), [generation(1), generation(2)]);
        let (retired, gone) = active.retired(&run(&[active])).expect("phase 3");
        assert_eq!(gone, generation(1));
        assert_eq!(retired.kept(), [kept(2, State::Active, Some(300))]);
        assert_eq!(retired.accepted(), [generation(2)]);
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition, partition of the holders' images;
    /// oracle: "phase 2 is refused until phase 1 was published" -- every
    /// holder runs an image built while the generation was staged, or none
    /// holds it; an image built before, or one holder's not known, is no
    /// delivery of it, whatever clock took the steps.
    #[test]
    fn phase_two_waits_for_every_holder_s_image_to_keep_the_staged_one() {
        let before = Generations::first(Some(1));
        let staged = before.staging(200).expect("phase 1");
        let unpublished = Err(Refusal::Unpublished {
            staged: generation(2),
        });
        assert_eq!(staged.activated(&run(&[before]), 300), unpublished);
        assert_eq!(staged.activated(&run(&[staged, before]), 300), unpublished);
        assert_eq!(
            staged.activated(&Delivered::of([Some(Built::of(&staged)), None]), 300),
            unpublished
        );
        assert!(staged.activated(&run(&[staged, staged]), 300).is_ok());
        assert!(staged.activated(&Delivered::to_no_holder(), 300).is_ok());
        assert!(staged.activated(&Delivered::of([]), 300).is_ok());
        // A clock behind the one that staged it changes nothing: the
        // evidence is the generations, never an instant.
        assert!(staged.activated(&run(&[staged]), 0).is_ok());
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition, partition of the holders' images;
    /// oracle: the superseded generation stays accepted until every holder
    /// runs an image that presents the active one.
    #[test]
    fn phase_three_waits_for_every_holder_s_image_to_present_the_active_one() {
        let staged = Generations::first(None).staging(10).expect("phase 1");
        let active = staged.activated(&run(&[staged]), 20).expect("phase 2");
        let unretirable = Err(Refusal::Unretirable {
            active: generation(2),
            superseded: generation(1),
        });
        // An image built while it was staged keeps it, and presents the one
        // before: no delivery of phase 2.
        assert_eq!(active.retired(&run(&[staged])), unretirable);
        assert_eq!(active.retired(&run(&[active, staged])), unretirable);
        assert_eq!(active.retired(&Delivered::of([None])), unretirable);
        assert!(active.retired(&run(&[active, active])).is_ok());
        assert!(active.retired(&Delivered::to_no_holder()).is_ok());
    }

    /// Verifies: REQ-CLUSTER-141.
    /// Technique: state transition (each invalid edge); oracle: the table's
    /// order -- no phase skipped, none taken twice, nothing replaced in
    /// place while a rotation is under way.
    #[test]
    fn every_step_out_of_order_is_refused() {
        let none = Delivered::to_no_holder();
        let settled = Generations::first(Some(0));
        let staged = settled.staging(1).expect("phase 1");
        let superseding = staged.activated(&none, 2).expect("phase 2");
        assert_eq!(settled.activated(&none, 3), Err(Refusal::NothingStaged));
        assert_eq!(settled.retired(&none), Err(Refusal::NothingSuperseded));
        assert_eq!(
            staged.staging(3),
            Err(Refusal::StagedAlready {
                staged: generation(2)
            })
        );
        assert_eq!(staged.retired(&none), Err(Refusal::NothingSuperseded));
        assert_eq!(
            superseding.staging(3),
            Err(Refusal::RetirementPending {
                superseded: generation(1)
            })
        );
        assert_eq!(superseding.activated(&none, 3), Err(Refusal::NothingStaged));
        assert_eq!(staged.replaced(None), Err(Refusal::Rotating));
        assert_eq!(superseding.replaced(None), Err(Refusal::Rotating));
    }

    // Technique: boundary; oracle: generations are numbered from 1, and the
    // last number has no successor.
    #[test]
    fn generations_are_numbered_from_one_to_the_last() {
        assert_eq!(Generation::of(0), None);
        assert_eq!(Generation::FIRST.number(), 1);
        assert_eq!(Generation::FIRST.to_string(), "1");
        let last = generation(u64::MAX);
        assert_eq!(last.next(), None);
        let settled = Generations::read(&[kept(u64::MAX, State::Active, None)]).expect("the last");
        assert_eq!(settled.replaced(None), Err(Refusal::Exhausted { last }));
        assert_eq!(settled.staging(0), Err(Refusal::Exhausted { last }));
    }

    // Technique: partition; oracle: the three shapes and nothing else.
    #[test]
    fn the_lines_read_into_the_three_shapes_alone() {
        let settled = [kept(4, State::Active, None)];
        let read = Generations::read(&settled).expect("settled");
        assert_eq!((read.staged(), read.superseded()), (None, None));
        let staged = [
            kept(5, State::Staged, Some(9)),
            kept(4, State::Active, None),
        ];
        let read = Generations::read(&staged).expect("staged");
        assert_eq!(read.staged(), Some(staged[0]));
        assert_eq!(read.last(), generation(5));
        let superseding = [
            kept(4, State::Superseded, Some(9)),
            kept(5, State::Active, Some(9)),
        ];
        let read = Generations::read(&superseding).expect("superseding");
        assert_eq!(read.superseded(), Some(superseding[0]));
        assert_eq!(read.kept(), superseding);
        let refused: [&[Kept]; 9] = [
            &[],
            &[kept(1, State::Staged, Some(1))],
            &[kept(1, State::Active, None), kept(2, State::Active, None)],
            &[
                kept(1, State::Active, None),
                kept(3, State::Staged, Some(1)),
            ],
            &[
                kept(2, State::Active, None),
                kept(1, State::Staged, Some(1)),
            ],
            &[kept(1, State::Active, None), kept(2, State::Staged, None)],
            &[
                kept(1, State::Superseded, Some(1)),
                kept(3, State::Active, None),
            ],
            &[
                kept(1, State::Superseded, None),
                kept(2, State::Active, None),
            ],
            &[
                kept(1, State::Superseded, Some(1)),
                kept(2, State::Active, None),
                kept(3, State::Staged, Some(1)),
            ],
        ];
        for lines in refused {
            assert!(Generations::read(lines).is_err(), "{lines:?}");
        }
        let said = Generations::read(&[kept(1, State::Active, None), kept(2, State::Active, None)])
            .expect_err("two active");
        let said = atomos_error::said(&said);
        assert!(said.contains("1 active, 2 active"), "{said}");
    }

    // Technique: partition (each state, and a word of none); oracle: the
    // vault format's words, `staged`, `active`, `superseded`, read as
    // written and nothing else read.
    #[test]
    fn each_state_reads_as_its_word() {
        for state in [State::Staged, State::Active, State::Superseded] {
            assert_eq!(State::read(state.word()), Some(state));
        }
        assert_eq!(State::read("retired"), None);
    }

    /// What the holders run, as a step is handed it: none for no holder,
    /// else each one's image -- its active number and the numbers kept --
    /// or none where it is not known.
    type Holders = Option<Vec<Option<(u64, Vec<u64>)>>>;

    /// One step a rotation may be asked to take, with what the holders run.
    #[derive(Debug, Clone)]
    enum Step {
        Replace,
        Stage(u64),
        Activate(Holders, u64),
        Retire(Holders),
    }

    /// What the holders run: none (no holder), or each one's image -- any
    /// generations, a few at most, so that some keep or present the one
    /// asked for and some do not.
    fn holders() -> impl Strategy<Value = Holders> {
        let image = (1..6_u64, prop::collection::vec(1..6_u64, 0..3));
        prop::option::of(prop::collection::vec(prop::option::of(image), 0..3))
    }

    fn delivered(holders: Holders) -> Delivered {
        holders.map_or_else(Delivered::to_no_holder, |images| {
            Delivered::of(images.into_iter().map(|image| {
                image.map(|(active, kept)| Built {
                    active: generation(active),
                    kept: kept.into_iter().map(generation).collect(),
                })
            }))
        })
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::Replace),
            (0..1_000_u64).prop_map(Step::Stage),
            (holders(), 0..1_000_u64).prop_map(|(holders, at)| Step::Activate(holders, at)),
            holders().prop_map(Step::Retire),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        // Technique: property over every sequence of steps and every
        // evidence; oracle: Q-383 "never backwards" -- the active
        // generation and the highest given never fall, a retired
        // generation is never kept again, every value read back from its
        // own lines is the same value -- and a phase is taken only on its
        // evidence: phase 2 where every holder keeps the staged one, phase
        // 3 where every holder presents the active one.
        #[test]
        fn no_sequence_of_steps_goes_backwards(steps in prop::collection::vec(step(), 0..40)) {
            let mut generations = Generations::first(Some(0));
            let mut retired: Vec<Generation> = Vec::new();
            for step in steps {
                let before = generations;
                let after = match step {
                    Step::Replace => generations.replaced(None),
                    Step::Stage(at) => generations.staging(at),
                    Step::Activate(holders, at) => {
                        let delivered = delivered(holders);
                        let after = generations.activated(&delivered, at);
                        if let (Some(staged), Ok(_)) = (before.staged(), &after) {
                            prop_assert!(delivered.keep(staged.generation));
                        }
                        after
                    }
                    Step::Retire(holders) => {
                        let delivered = delivered(holders);
                        let after = generations.retired(&delivered).map(|(after, _)| after);
                        if after.is_ok() {
                            prop_assert!(delivered.present(before.active().generation));
                        }
                        after
                    }
                };
                if let Ok(after) = after {
                    generations = after;
                }
                prop_assert!(generations.active().generation >= before.active().generation);
                prop_assert!(generations.last() >= before.last());
                for gone in before.accepted() {
                    if !generations.accepted().contains(&gone) && gone < generations.last() {
                        retired.push(gone);
                    }
                }
                for gone in &retired {
                    prop_assert!(!generations.accepted().contains(gone));
                }
                prop_assert_eq!(Generations::read(&generations.kept()), Ok(generations));
            }
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! What a machine holds for a peer that does not read, held to the bound
//! the machine states (archreview-r147-9 (b); the class of R146-3 (1)): a
//! sans-IO machine -- a bus's broker, a server of Wayland's wire -- keeps
//! what it wrote for its peer until the peer reads it, and a peer that
//! stops reading while it is sent ever more must meet the machine's bound,
//! never the end of its memory. A fuzz target that lets the peer read after
//! every input never reaches that state: the flood of replies to a peer
//! that reads nothing is found only by a run that withholds the output.
//!
//! A target counts its machine's run on a [`Backlog`]: each step of the run
//! is an input to the machine or a drain -- the peer reading what waits for
//! it -- chosen by the input's bytes, in the target's own format (a
//! connection's record, an instruction's bit, a record byte of its own), so
//! that a run withholds the output across as many inputs as it likes; after
//! every step the target hands the backlog what the machine holds for its
//! peer by the machine's own measure ([`Held`]), and the backlog holds it
//! within the bound the machine states. The backlog invents no bound: the
//! target hands it the machine's. A machine that hands its output back at
//! the step that makes it -- a fresh list of what to send, or the caller's
//! buffer -- holds nothing of its own to bound, and its target needs no
//! backlog.

/// What a machine holds for its peer, written and not yet read: its bytes,
/// and the descriptors that go with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Held {
    /// The bytes.
    pub bytes: usize,
    /// The descriptors.
    pub descriptors: usize,
}

impl Held {
    /// Whether both counts are at most `bound`'s.
    #[must_use]
    pub const fn is_within(self, bound: Self) -> bool {
        self.bytes <= bound.bytes && self.descriptors <= bound.descriptors
    }

    /// The larger of each count: what the fullest of a machine's peers
    /// holds, where each is held to the same bound.
    #[must_use]
    pub fn fullest(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.max(other.bytes),
            descriptors: self.descriptors.max(other.descriptors),
        }
    }
}

/// A step of a run, as the input chose it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// An input given to the machine, which may write for its peer.
    Input,
    /// The peer read what waited for it.
    Drain,
}

/// A run's account of what its machine holds for its peer: each step
/// counted, and what the machine holds after it held to the machine's
/// bound.
#[derive(Debug)]
pub struct Backlog {
    /// The bound the machine states.
    bound: Held,
    /// The steps taken.
    steps: usize,
    /// The inputs given since the peer last read.
    withheld: usize,
}

impl Backlog {
    /// A run of a machine that states `bound` for what it holds for its
    /// peer.
    #[must_use]
    pub const fn new(bound: Held) -> Self {
        Self {
            bound,
            steps: 0,
            withheld: 0,
        }
    }

    /// `step` taken, after which the machine holds `held` for its peer.
    ///
    /// # Panics
    ///
    /// Where `held` is past the bound: the target's finding, said with the
    /// step and how many inputs the peer had not read.
    #[track_caller]
    pub fn after(&mut self, step: Step, held: Held) {
        self.steps += 1;
        self.withheld = match step {
            Step::Input => self.withheld + 1,
            Step::Drain => 0,
        };
        assert!(
            held.is_within(self.bound),
            "after step {} ({step:?}, {} inputs unread) the machine holds {held:?} for its peer, \
             past its bound {:?}",
            self.steps,
            self.withheld,
            self.bound,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::{Backlog, Held, Step};

    /// The stand-ins' bound: a few messages' bytes, and two descriptors.
    const BOUND: Held = Held {
        bytes: 64,
        descriptors: 2,
    };

    /// A message the stand-ins answer every input with: its bytes, and
    /// one descriptor beside every other message.
    const MESSAGE: usize = 24;

    /// A stand-in machine that answers every input with a message for its
    /// peer, and keeps what its peer has not read -- to its bound, past
    /// which it ends the peer and drops what it held, where `bounded`; to no
    /// bound at all otherwise.
    struct Answering {
        bounded: bool,
        outbox: Vec<(usize, usize)>,
        inputs: usize,
    }

    impl Answering {
        fn new(bounded: bool) -> Self {
            Self {
                bounded,
                outbox: Vec::new(),
                inputs: 0,
            }
        }

        fn input(&mut self) {
            self.inputs += 1;
            self.outbox.push((MESSAGE, self.inputs % 2));
            if self.bounded && !self.held().is_within(BOUND) {
                self.outbox.clear();
            }
        }

        fn drain(&mut self) {
            self.outbox.clear();
        }

        fn held(&self) -> Held {
            self.outbox
                .iter()
                .fold(Held::default(), |held, &(bytes, descriptors)| Held {
                    bytes: held.bytes + bytes,
                    descriptors: held.descriptors + descriptors,
                })
        }
    }

    /// `schedule`'s steps -- its bits from the lowest, a set one a drain --
    /// taken by `machine`, each counted by a backlog of the stand-ins'
    /// bound.
    fn driven(machine: &mut Answering, schedule: u16, steps: u32) {
        let mut backlog = Backlog::new(BOUND);
        for at in 0..steps {
            if schedule >> at & 1 == 1 {
                machine.drain();
                backlog.after(Step::Drain, machine.held());
            } else {
                machine.input();
                backlog.after(Step::Input, machine.held());
            }
        }
    }

    /// Verifies: M0.831. Technique: exhaustive schedules. Oracle:
    /// specification.
    ///
    /// A machine that keeps its bound holds it at every step of every
    /// schedule of twelve steps -- withheld across any number of inputs,
    /// drained anywhere between --, twelve inputs withheld among them: 288
    /// bytes asked, four and a half times its bound's 64.
    #[test]
    fn a_machine_that_keeps_its_bound_holds_at_every_step_of_every_schedule() {
        for schedule in 0..1 << 12 {
            let mut machine = Answering::new(true);
            driven(&mut machine, schedule, 12);
        }
        let mut withheld = Answering::new(true);
        driven(&mut withheld, 0, 12);
        assert_eq!(withheld.inputs, 12);
    }

    /// Verifies: M0.831. Technique: breaker. Oracle: specification.
    ///
    /// The breaker: a machine that never bounds what it keeps for a peer
    /// that does not read fails at the third input withheld, the first
    /// past the bound's bytes (three of 24 past 64), and says the step and
    /// the inputs unread; read after every input, it never fails -- as a
    /// target that drains after every step never found it.
    #[test]
    fn a_machine_that_never_bounds_its_outbox_fails_once_three_inputs_are_withheld() {
        let failed = catch_unwind(AssertUnwindSafe(|| {
            let mut machine = Answering::new(false);
            driven(&mut machine, 0, 3);
        }));
        let said = failed.expect_err("an unbounded outbox past its bound passed");
        let said = said
            .downcast_ref::<String>()
            .expect("the failure says itself");
        assert!(
            said.starts_with("after step 3 (Input, 3 inputs unread) the machine holds "),
            "{said}"
        );
        let mut machine = Answering::new(false);
        driven(&mut machine, 0b0101_0101_0101_0101 << 1, 16);
        let mut short = Answering::new(false);
        assert!(
            catch_unwind(AssertUnwindSafe(|| driven(&mut short, 0, 2))).is_ok(),
            "two inputs withheld, within the bound, failed"
        );
    }

    /// Verifies: M0.831. Technique: boundary. Oracle: specification.
    ///
    /// The descriptors are held to their own count: a bound of one fails
    /// at the second input's descriptor, though its bytes are far within.
    #[test]
    fn descriptors_are_held_to_their_own_bound() {
        let mut backlog = Backlog::new(Held {
            bytes: 1024,
            descriptors: 1,
        });
        backlog.after(
            Step::Input,
            Held {
                bytes: MESSAGE,
                descriptors: 1,
            },
        );
        let failed = catch_unwind(AssertUnwindSafe(|| {
            backlog.after(
                Step::Input,
                Held {
                    bytes: 2 * MESSAGE,
                    descriptors: 2,
                },
            );
        }));
        assert!(failed.is_err(), "two descriptors passed a bound of one");
    }

    /// Verifies: M0.831. Technique: partition. Oracle: specification.
    ///
    /// What the fullest of several peers holds: each count's larger.
    #[test]
    fn the_fullest_of_two_takes_each_count_from_the_larger() {
        let bytes = Held {
            bytes: 9,
            descriptors: 1,
        };
        let descriptors = Held {
            bytes: 2,
            descriptors: 5,
        };
        assert_eq!(
            bytes.fullest(descriptors),
            Held {
                bytes: 9,
                descriptors: 5,
            }
        );
        assert_eq!(Held::default().fullest(bytes), bytes);
    }
}

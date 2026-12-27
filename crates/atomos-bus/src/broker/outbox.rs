// SPDX-License-Identifier: Apache-2.0

//! What waits to be written to a connection, and who each frame is charged
//! to (decision 0240).
//!
//! **Three charges, each with its own bound.** A frame in a connection's
//! outbox is charged to one of three:
//!
//! - **its sender** ([`Charge::Sender`]): a call, a signal or a monitor's
//!   copy of another connection's message -- what the receiver did not ask
//!   for by a call of its own. Each sender may hold a fair share of the
//!   receiver's budget, as `dbus-broker`'s `user_charge` gives each actor
//!   one: with `n` senders holding frames, one counted in, a sender holding
//!   `h` may add `c` where `(n + 1) * (h + c) - h` is at most what the
//!   senders left of the budget -- a lone sender half, and each further
//!   one less, so that no number of senders takes it all. Beyond its share
//!   a sender is refused: its call answered `LimitsExceeded`, its signal
//!   not delivered to this receiver. No sender ends a receiver;
//! - **the receiver, for its calls** ([`Charge::Asked`]): replies to its own
//!   calls, held to the budget. A reply beyond it is answered in its place
//!   by the bus's `LimitsExceeded`, so that the call is answered and the
//!   caller never ended for what its callee chose to send;
//! - **the bus** ([`Charge::Bus`]): the bus's own answers and signals and
//!   authentication's lines, held to the budget as a hard ceiling. They are
//!   small, and a connection that leaves a budget of them unread is ended.
//!
//! Where nothing of a charge waits, a frame of it is taken whatever its
//! length, so that a message as long as a message may be still reaches a
//! reader that drains.
//!
//! **A reader is ended for its own stillness, never for another's sending.**
//! An outbox over its budget whose connection takes nothing of it for
//! [`super::Limits::stall`] ends that connection ([`Outbox::progress`]).

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use super::{Limits, PeerId};

/// One message or one authentication line written to a connection: its
/// bytes and the descriptors that go with its first, shared among the
/// connections a broadcast goes to. Each descriptor is shared, never
/// copied: one the bus keeps -- a connection's pidfd, which
/// `GetConnectionCredentials` hands out -- stays open in the frame until
/// the write that hands it over, and the copy is the kernel's, made in
/// the receiver; the broker's filter refuses the `fcntl` a copy of its own
/// would take (decision 0139).
#[derive(Debug, Clone)]
pub(super) struct Frame {
    bytes: Rc<[u8]>,
    fds: Rc<[Rc<OwnedFd>]>,
}

impl Frame {
    /// The frame of `bytes` and `fds`.
    pub(super) fn new(bytes: Vec<u8>, fds: Vec<Rc<OwnedFd>>) -> Self {
        Self {
            bytes: Rc::from(bytes),
            fds: Rc::from(fds),
        }
    }

    /// How many descriptors go with it.
    pub(super) fn fd_count(&self) -> usize {
        self.fds.len()
    }

    /// What it costs an outbox.
    pub(super) fn cost(&self) -> Cost {
        Cost::of(self.bytes.len(), self.fds.len())
    }
}

/// Who a frame is charged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Charge {
    /// The connection that sent it, which the receiver did not call.
    Sender(PeerId),
    /// The receiver: a reply to its own call.
    Asked,
    /// The bus: its own answers, signals and lines.
    Bus,
}

/// What a frame costs its outbox besides its bytes: its place in the queue,
/// so that a budget of bytes bounds a flood of the smallest frames too.
pub const FRAME_COST: usize = size_of::<(Frame, Charge)>();

/// Bytes, each frame with [`FRAME_COST`], and descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Cost {
    bytes: usize,
    fds: usize,
}

impl Cost {
    /// What a frame of `length` bytes and `fds` descriptors costs.
    pub(super) const fn of(length: usize, fds: usize) -> Self {
        Self {
            bytes: length + FRAME_COST,
            fds,
        }
    }

    /// This and `other`.
    pub(super) const fn add(self, other: Self) -> Self {
        Self {
            bytes: self.bytes + other.bytes,
            fds: self.fds + other.fds,
        }
    }

    /// This without `other`, of which it holds all.
    pub(super) const fn sub(self, other: Self) -> Self {
        Self {
            bytes: self.bytes - other.bytes,
            fds: self.fds - other.fds,
        }
    }

    /// Whether this is within `limits`' budget.
    pub(super) const fn within(self, limits: &Limits) -> bool {
        self.bytes <= limits.outbox_bytes && self.fds <= limits.outbox_fds
    }

    /// Whether it is nothing.
    pub(super) const fn is_empty(self) -> bool {
        self.bytes == 0 && self.fds == 0
    }
}

/// The most a sender may hold once its claim is added: of `room`, what
/// the `others` leave, shared among the `members` -- the asker counted in
/// -- and one to come. `dbus-broker`'s `user_charge_check`,
/// `(n + 1) * (h + c) - h <= left` (decision 0240), solved for `h + c`: a
/// lone member gets half, each further one a share of what is left, and
/// no number of members takes it all. The one rule by which the bus shares
/// out what senders hold: a receiver's outbox, and a name's queue
/// ([`super::activation`]).
pub(super) const fn share(room: usize, others: usize, members: usize) -> usize {
    room.saturating_sub(others) / members.saturating_add(1)
}

/// Whether `held` and `added` together fit within `most`, an overflow
/// refused.
fn fits(held: usize, added: usize, most: usize) -> bool {
    held.checked_add(added).is_some_and(|sum| sum <= most)
}

/// What waits to be written to a connection, in order, and who it is
/// charged to.
#[derive(Debug, Default)]
pub struct Outbox {
    frames: VecDeque<(Frame, Charge)>,
    /// How much of the first frame is written already.
    sent: usize,
    /// What each sender holds.
    by_sender: BTreeMap<PeerId, Cost>,
    /// What the senders hold together.
    senders: Cost,
    /// What the replies to its calls hold.
    asked: Cost,
    /// What the bus's own frames hold.
    bus: Cost,
    /// Whether a byte was written since the bus last looked.
    progressed: bool,
    /// Since when the bus has seen it over its budget and taking nothing.
    behind_since: Option<Instant>,
}

/// The next bytes to write to a connection, and the descriptors that go
/// with them: those of a frame of which nothing is written yet.
#[derive(Debug, Clone, Copy)]
pub struct Chunk<'a> {
    /// The bytes.
    pub bytes: &'a [u8],
    /// The descriptors, each shared with whoever else holds it.
    pub fds: &'a [Rc<OwnedFd>],
}

/// What becomes of an outbox the bus looks at for progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Progress {
    /// Within its budget, or taking what waits: nothing to wait for.
    Fine,
    /// Over its budget and taking nothing, for this long yet before its
    /// connection is ended.
    Behind(Duration),
    /// Over its budget and taking nothing for as long as the bus waits.
    Stalled,
}

impl Outbox {
    /// The next bytes to write, or `None` where nothing waits.
    #[must_use]
    pub fn chunk(&self) -> Option<Chunk<'_>> {
        self.frames.front().map(|(frame, _)| Chunk {
            bytes: &frame.bytes[self.sent..],
            fds: if self.sent == 0 { &frame.fds } else { &[] },
        })
    }

    /// `count` bytes of the next written, the descriptors with them.
    pub fn written(&mut self, count: usize) {
        let Some((frame, _)) = self.frames.front() else {
            return;
        };
        let whole = self.sent + count >= frame.bytes.len();
        self.progressed |= count > 0;
        self.sent += count;
        if whole && let Some((frame, charge)) = self.frames.pop_front() {
            self.release(frame.cost(), charge);
            self.sent = 0;
        }
    }

    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// What the frames waiting cost, in bytes: their own, each with its
    /// place in the queue.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.total().bytes
    }

    /// How many descriptors wait.
    #[must_use]
    pub fn fds(&self) -> usize {
        self.total().fds
    }

    /// How many frames wait.
    #[must_use]
    pub fn frames(&self) -> usize {
        self.frames.len()
    }

    /// What all of it costs.
    const fn total(&self) -> Cost {
        self.senders.add(self.asked).add(self.bus)
    }

    /// Whether a frame costing `cost`, charged to `charge`, fits within
    /// `limits`: a sender's within its fair share, a reply or the bus's
    /// within the budget -- each where nothing of its charge waits, too.
    pub(super) fn takes(&self, cost: Cost, charge: Charge, limits: &Limits) -> bool {
        match charge {
            Charge::Sender(sender) => {
                if self.senders.is_empty() {
                    return true;
                }
                let held = self.by_sender.get(&sender).copied().unwrap_or_default();
                let members = self.by_sender.len() + usize::from(held.is_empty());
                let others = self.senders.sub(held);
                fits(
                    held.bytes,
                    cost.bytes,
                    share(limits.outbox_bytes, others.bytes, members),
                ) && fits(
                    held.fds,
                    cost.fds,
                    share(limits.outbox_fds, others.fds, members),
                )
            }
            Charge::Asked => self.asked.is_empty() || self.asked.add(cost).within(limits),
            Charge::Bus => self.bus.is_empty() || self.bus.add(cost).within(limits),
        }
    }

    /// `frame` to be written after what waits, charged to `charge`.
    pub(super) fn push(&mut self, frame: Frame, charge: Charge) {
        let cost = frame.cost();
        match charge {
            Charge::Sender(sender) => {
                let held = self.by_sender.entry(sender).or_default();
                *held = held.add(cost);
                self.senders = self.senders.add(cost);
            }
            Charge::Asked => self.asked = self.asked.add(cost),
            Charge::Bus => self.bus = self.bus.add(cost),
        }
        self.frames.push_back((frame, charge));
    }

    /// `cost` of `charge` let go of: its frame written.
    fn release(&mut self, cost: Cost, charge: Charge) {
        match charge {
            Charge::Sender(sender) => {
                let held = self.by_sender.entry(sender).or_default();
                *held = held.sub(cost);
                if held.is_empty() {
                    self.by_sender.remove(&sender);
                }
                self.senders = self.senders.sub(cost);
            }
            Charge::Asked => self.asked = self.asked.sub(cost),
            Charge::Bus => self.bus = self.bus.sub(cost),
        }
    }

    /// The bus's look at it at `now`: over its budget, whether its
    /// connection took anything since the last look, and for how long
    /// it took nothing, against `limits`' patience.
    pub(super) fn progress(&mut self, now: Instant, limits: &Limits) -> Progress {
        let progressed = std::mem::take(&mut self.progressed);
        if self.total().within(limits) {
            self.behind_since = None;
            return Progress::Fine;
        }
        let since = match self.behind_since {
            Some(since) if !progressed => since,
            _ => *self.behind_since.insert(now),
        };
        let left = limits
            .stall
            .saturating_sub(now.saturating_duration_since(since));
        if left.is_zero() {
            Progress::Stalled
        } else {
            Progress::Behind(left)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Charge, Cost, FRAME_COST, Frame, Outbox, Progress, fits, share};
    use crate::broker::{Limits, PeerId};

    /// A budget of 1 000 bytes and four descriptors, waiting 10 s.
    const LIMITS: Limits = Limits {
        outbox_bytes: 1000,
        outbox_fds: 4,
        match_rules: 1,
        pending_replies: 1,
        names: 1,
        stall: Duration::from_secs(10),
    };

    /// A frame of `length` bytes.
    fn frame(length: usize) -> Frame {
        Frame::new(vec![0; length], Vec::new())
    }

    /// The sender `number`.
    const fn sender(number: u64) -> Charge {
        Charge::Sender(PeerId::new(number))
    }

    #[test]
    fn the_fair_share_is_dbus_broker_s() {
        // A lone sender: half of the room.
        assert_eq!(share(1000, 0, 1), 500);
        // A second, the first holding 400: a third of what the first left.
        assert_eq!(share(1000, 400, 2), 200);
        // Whatever the budget: the most `h + c` for which `dbus-broker`'s
        // `(n + 1) * (h + c) - h <= left` holds, `left` what all senders
        // left of `room`, found by trying each.
        for room in 0..40_usize {
            for others in 0..=room {
                for members in 1..5_usize {
                    let most = (0..=room)
                        .filter(|total| (members + 1) * total <= room - others)
                        .max();
                    assert_eq!(Some(share(room, others, members)), most);
                }
            }
        }
        // Others holding more than the room leave nothing.
        assert_eq!(share(1000, 1001, 1), 0);
        // An overflow is refused.
        assert!(fits(0, 500, 500) && !fits(0, 501, 500));
        assert!(!fits(usize::MAX, 1, usize::MAX));
    }

    #[test]
    fn no_number_of_senders_takes_the_whole_budget() {
        let mut outbox = Outbox::default();
        let small = frame(10);
        for number in 1..1000 {
            while outbox.takes(small.cost(), sender(number), &LIMITS) {
                outbox.push(small.clone(), sender(number));
            }
        }
        assert!(outbox.senders.bytes <= LIMITS.outbox_bytes);
        // The receiver's replies and the bus's frames are not the senders'.
        assert!(outbox.takes(small.cost(), Charge::Asked, &LIMITS));
        assert!(outbox.takes(small.cost(), Charge::Bus, &LIMITS));
    }

    #[test]
    fn where_nothing_of_a_charge_waits_any_one_frame_is_taken() {
        let mut outbox = Outbox::default();
        let huge = frame(5000);
        for charge in [sender(1), Charge::Asked, Charge::Bus] {
            assert!(outbox.takes(huge.cost(), charge, &LIMITS));
            outbox.push(huge.clone(), charge);
            assert!(!outbox.takes(Cost::of(0, 0), charge, &LIMITS));
        }
        assert!(!outbox.takes(Cost::of(0, 0), sender(2), &LIMITS));
        assert_eq!(outbox.bytes(), 3 * (5000 + FRAME_COST));
        assert_eq!(outbox.frames(), 3);
    }

    #[test]
    fn a_frame_written_lets_go_of_its_charge() {
        let mut outbox = Outbox::default();
        outbox.push(frame(100), sender(1));
        outbox.push(frame(10), Charge::Asked);
        outbox.written(60);
        assert_eq!(outbox.by_sender.len(), 1);
        outbox.written(40);
        assert!(outbox.by_sender.is_empty() && outbox.senders.is_empty());
        outbox.written(10);
        assert!(outbox.is_empty());
        assert_eq!(outbox.bytes(), 0);
        // Nothing waits: nothing is written.
        outbox.written(5);
        assert_eq!(outbox.fds(), 0);
    }

    #[test]
    fn a_reader_over_its_budget_is_stalled_only_when_it_takes_nothing_for_its_patience() {
        let second = Duration::from_secs(1);
        let mut outbox = Outbox::default();
        let start = Instant::now();
        assert_eq!(outbox.progress(start, &LIMITS), Progress::Fine);
        outbox.push(frame(3000), Charge::Asked);
        outbox.push(frame(10), Charge::Bus);
        assert_eq!(
            outbox.progress(start, &LIMITS),
            Progress::Behind(LIMITS.stall)
        );
        assert_eq!(
            outbox.progress(start + 6 * second, &LIMITS),
            Progress::Behind(4 * second)
        );
        // A byte taken starts the wait anew.
        outbox.written(1);
        assert_eq!(
            outbox.progress(start + 9 * second, &LIMITS),
            Progress::Behind(LIMITS.stall)
        );
        assert_eq!(
            outbox.progress(start + 9 * second + LIMITS.stall, &LIMITS),
            Progress::Stalled
        );
        // Drained to within its budget: fine again.
        outbox.written(2999);
        assert_eq!(
            outbox.progress(start + 30 * second, &LIMITS),
            Progress::Fine
        );
    }
}

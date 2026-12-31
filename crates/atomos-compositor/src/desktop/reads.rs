// SPDX-License-Identifier: GPL-3.0-or-later

//! A refresh's reads of shared memory: bounded over every client together,
//! and given out in turn (the porting record's D-11, roadmap M22.434).
//!
//! A frame reads the buffers clients committed to shared memory on the
//! compositor's one thread ([`super::Desktop::upload`]), and every
//! client's frame waits while it does. Two bounds hold what it reads. A
//! holder -- a process over all its connections, a sandboxed app's
//! instance, a role of the shell's -- reads at most its share a frame
//! ([`super::READ_BYTES`]). And all holders together read from one
//! [`Allowance`], granted at each head's frame for the time since the grant
//! before: half that time at the copy's measured rate ([`READ_RATE`]),
//! never more than half a refresh of the head drawing, so that several
//! heads, each drawing at its own pace, read from one budget, not one a
//! head. A read is charged for its bytes or for the time it took on the
//! screen's clock, whichever is more ([`charged`]): the rate is `pread`'s
//! alone, and reading into a texture costs more -- on a build VM's
//! llvmpipe a buffer of 3840x2160 took about 6 ms, 1.6 times the rate's
//! 3.8 ms --, so that a machine slower than the rate reads no more of its
//! refresh. What is not read waits, with its damage and its presentation
//! feedback, for the next frame.
//!
//! Who reads first is the turn's ([`turn`]):
//!
//! 1. the person's hand -- the pointer's image and a drag's icon, each of
//!    at most [`HAND_BYTES`] --, whatever the allowance holds;
//! 2. the shell's own surfaces -- the trees of a role of the shell's
//!    ([`Holder::is_role`]): the volume's and the notifications', the
//!    consent dialog, the lock --, each role to its share, whatever the
//!    allowance holds, in every frame, one the focus yields too. They are
//!    not read outside the allowance: they spend it before anyone but the
//!    hand, and what they read past it is a debt of one refresh at most,
//!    as the person's input's is;
//! 3. the holders the person's input goes to -- the keyboard's focus's and
//!    the pointer's, as the seat has them when the frame is drawn --, each
//!    to its share, whatever the allowance holds: what the person acts on
//!    shows in the next frame, whatever others commit, and a window that
//!    takes the focus is read first from the next frame on, whatever its
//!    credit or what it owed -- but for one frame in [`ROUNDS_PART`] at
//!    most: in each frame the focus takes the room a tree of a holder in
//!    turn waits for, the rounds below are credited that part of a whole
//!    refresh's allowance, and the frame that credit covers a whole
//!    allowance is theirs, the hand and the shell still first and the
//!    focus reading what they leave -- what they read past what the
//!    allowance holds owed whole, as in any frame;
//! 4. a holder that waits alone -- no other holder, the shell's, focused or
//!    not, has anything waiting -- is held back by no debt: it reads to its
//!    share, as the focus does, whatever the allowance holds, and what it
//!    reads past what is left is no debt, as nobody waited for that time;
//! 5. otherwise, the holders waiting share what is left by deficit round
//!    robin (Shreedhar and Varghese, 1995): in rounds, the holder read
//!    longest ago first, each is credited its equal share of what the
//!    frame found left, its credit never above what it asks -- its trees
//!    in order to its share --, and reads its next trees while its credit
//!    covers them and they fit in what is left. A round follows while
//!    some holder's next tree still fits, so that what one asks less is
//!    the others' in the same frame, as max-min fairness gives it; when
//!    none does, each keeps its credit for the next frame while it still
//!    asks, and loses it once it asks nothing: a holder idle saves nothing
//!    up. A tree larger than a whole refresh's allowance is read only as
//!    the first of the rounds' reads in a frame that found the allowance
//!    whole, alone, its credit covering it; what it takes past the
//!    allowance is owed, and the grants of the refreshes after repay it
//!    before the rounds read again.
//!
//! What the rounds keep, of holders that each ask again frame after frame
//! -- an ask being what a holder's trees in order to its share take --,
//! with an equal share of a whole refresh's allowance over the holders'
//! count, in frames from one of a holder's reads to the next:
//!
//! - a holder asking no more than the allowance is read within
//!   `ceil(ask / equal share)` frames and, for each other holder, that
//!   one's `ceil(its ask / allowance)`: one for an ask up to the
//!   allowance, as each other holder is read before it once at most, and
//!   for a larger ask the frame of its read and those that repay it. Where
//!   every ask is up to the allowance, that is
//!   `ceil(ask / equal share) + holders - 1`. At 60 Hz the allowance is
//!   72,751,455 bytes, and of nine holders the equal share 8,083,495: a
//!   window of 1600x1200 beside eight windows of two 3840x2160
//!   subsurfaces each is read again within nine frames, 150 ms, the most
//!   a window asking within its equal share waits beside eight asking up
//!   to the allowance; beside eight windows of a 3840x2160 buffer each,
//!   two read a frame, within four frames, 67 ms;
//! - a holder asking more than the allowance waits on top for the grants
//!   that repay its own read before, `ceil(ask / allowance) - 1` frames,
//!   and for each other holder asking more than the allowance once more
//!   for every time that one's ask goes into its own, as that one's credit
//!   covers it anew meanwhile: it is read within
//!   `ceil(ask / equal share) + ceil(ask / allowance) - 1` frames and, for
//!   each other holder, one for an ask up to the allowance and
//!   `(1 + ask / its ask) * ceil(its ask / allowance)` for a larger one.
//!
//! - beside the person's focus, whatever it asks, a holder is read within
//!   [`ROUNDS_PART`] times as many frames, as the focus yields the rounds
//!   a whole allowance once in so many, and the focus misses one frame in
//!   [`ROUNDS_PART`] at most: a focused video of 7680x4320 beside one or
//!   two windows of 3840x2160 drops one frame in thirty and they are read
//!   within 30 frames, 500 ms, beside eight, two in each frame it yields,
//!   within 120, 2 s.
//!
//! So no holder waits without a bound, whatever another asks, the person's
//! focus too.
//!
//! Within a holder, its connection read longest ago comes first, and within
//! a connection its tree -- a surface with its subsurfaces, read whole or
//! left whole -- read longest ago. What the person's hand and input read
//! past the allowance is a debt of at most one refresh's grant: once they
//! stop, the others wait no longer than a refresh for it. What the turn's
//! other reads take past it -- a tree read whole when the allowance was,
//! or read slower than the rate -- is kept whole, until the grants after
//! repay it: over time, holders that share the reads with others read no
//! more than half the time, and a tree larger than the allowance is read
//! once in as many refreshes as it holds allowances, though the frame that
//! reads it waits for all of it. A capture's picture reads what waits as a
//! frame does, within what is left: a window not the person's may show its
//! pixels of a frame before.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::mem;
use std::rc::Rc;

use atomos_graphics::{Format, Renderer};
use atomos_journal::Priority;
use atomos_journal::message::compositor::COMPOSITOR_BUFFER_REFUSED;
use atomos_monotonic::Now;
use atomos_wayland::access;
use atomos_wayland::clients::connections::Holder;
use atomos_wayland::geometry::Rectangle;
use atomos_wayland::shm;
use atomos_wayland_server::Resource as _;
use atomos_wayland_server::{ClientId, ObjectId};

use super::{Content, Desktop, KEPT_ROWS, READ_BYTES, in_place, pixels, refresh, uploaded_bytes};
use crate::time::microseconds;

/// The bytes of shared memory the compositor's thread reads in a
/// microsecond: a buffer of 1920x1080, four bytes a pixel, read by `pread`
/// in 0.95 ms at the 99th percentile (the porting record's F-12): the
/// fastest a read is reckoned, the time a read took counting where it was
/// slower ([`Desktop::time_reads_by`]).
pub const READ_RATE: i64 = 1920 * 1080 * 4 / 950;

/// The most bytes a tree of the person's hand may take and still be read
/// first: a cursor's most on each side ([`super::CURSOR_MOST`]) at a scale
/// of 4, four bytes a pixel. A larger one -- a client's cursor of many
/// large subsurfaces -- is read in its holder's turn.
pub(super) const HAND_BYTES: u64 = (256 * 4) * (256 * 4) * 4;

/// Half of `span_us` microseconds at [`READ_RATE`], in bytes: what the
/// reads may take of that time; nought for a span that is none.
fn half_at_rate(span_us: i64) -> i64 {
    span_us.max(0).saturating_mul(READ_RATE) / 2
}

/// What a read of `bytes` that took `took_us` microseconds is charged: its
/// bytes, or as many as [`READ_RATE`] reads in the time it took, whichever
/// is more -- so that on a machine slower to read and upload than the rate
/// measured, the reads take no more of the time than on one as fast.
pub(super) fn charged(bytes: u64, took_us: i64) -> u64 {
    let timed = u64::try_from(took_us.saturating_mul(READ_RATE)).unwrap_or_default();
    bytes.max(timed)
}

/// What all holders together may still read, in bytes.
#[derive(Debug, Default)]
pub(super) struct Allowance {
    /// What is left but for `owed`: below nought by what the person's hand
    /// and input read past it, a debt of at most one refresh's grant.
    bytes: i64,
    /// What the turn's other reads took past what was left, kept whole
    /// until the grants after repay it.
    owed: i64,
    /// What a refresh grants whole: half of the interval of the head that
    /// drew last.
    most: i64,
    /// When it was granted last, in microseconds of `CLOCK_MONOTONIC`.
    granted_us: Option<i64>,
}

/// What the allowance does with what a read takes past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Debt {
    /// Of the person's hand and input: kept to at most one refresh's
    /// grant.
    Forgiven,
    /// Of a holder waiting alone: none -- what it reads takes what is left,
    /// and past it the time nobody else waited for.
    Idle,
    /// Of a holder sharing the reads with others: kept whole.
    Kept,
}

impl Allowance {
    /// Granted for a frame at `now_us` of a head refreshing every
    /// `interval_us`: half the time since the grant before at
    /// [`READ_RATE`], never above half the interval's -- the first grant
    /// that much whole --, what is owed repaid first. The debt
    /// [`Debt::Forgiven`] is kept to at most that much: what the person's
    /// hand and input read past it, frame after frame, never keeps the
    /// others waiting longer than a refresh once they stop.
    pub(super) fn grant(&mut self, now_us: i64, interval_us: i64) {
        let since = self
            .granted_us
            .map_or(interval_us, |granted| now_us.saturating_sub(granted));
        self.most = half_at_rate(interval_us);
        let granted = half_at_rate(since);
        let repaid = granted.min(self.owed);
        self.owed -= repaid;
        self.bytes = self
            .bytes
            .max(-self.most)
            .saturating_add(granted - repaid)
            .min(self.most);
        self.granted_us = Some(now_us);
    }

    /// `bytes` read, what they take past what is left a debt `debt`.
    pub(super) fn spend(&mut self, bytes: u64, debt: Debt) {
        let after = self
            .bytes
            .saturating_sub(i64::try_from(bytes).unwrap_or(i64::MAX));
        match debt {
            Debt::Forgiven => self.bytes = after,
            Debt::Idle => self.bytes = after.max(self.bytes.min(0)),
            Debt::Kept => {
                // What this read takes past nought is owed; what was below
                // nought before it stays as it was.
                let kept = after.max(self.bytes.min(0));
                self.owed = self.owed.saturating_add(kept.saturating_sub(after));
                self.bytes = kept;
            }
        }
    }

    /// What is left: below nought while anything is owed.
    pub(super) const fn left(&self) -> i64 {
        self.bytes.saturating_sub(self.owed)
    }

    /// What a refresh grants whole.
    pub(super) const fn most(&self) -> i64 {
        self.most
    }
}

/// What a desktop's frames' reads keep between frames.
#[derive(Debug, Default)]
pub(super) struct Reading {
    /// What all holders together may still read.
    pub(super) allowance: Allowance,
    /// How many times buffers were read -- a frame's, the pointer's image
    /// alone, a capture's --: what a surface's last read and `turns` count
    /// by, from 1.
    pub(super) count: u64,
    /// When a frame read each holder's buffers last, of the holders with a
    /// surface: whose turn it is ([`turn`]).
    pub(super) turns: HashMap<Option<Holder>, u64>,
    /// What each holder that still asks for reads the turn left waiting,
    /// and the rounds against the person's focus, kept of their credit
    /// ([`turn`]).
    pub(super) credits: Credits<Option<Holder>>,
    /// The clock a read is timed by, the screen's ([`charged`]); none for
    /// a desktop of no session's, whose reads are charged their bytes.
    pub(super) clock: Option<Rc<dyn Now>>,
}

/// Where a tree waiting stands in the turn, first first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Precedence {
    /// The pointer's image or a drag's icon: what moves with the person's
    /// hand.
    Hand,
    /// A tree of a role of the shell's: its own surfaces -- the volume's
    /// and the notifications', the consent dialog, the lock.
    Shell,
    /// A tree of a holder the keyboard's or the pointer's focus is on.
    Focus,
    /// Any other.
    Turn,
}

/// A tree whose buffers wait to be read, as the turn weighs it. Times are
/// the desktop's count of reads ([`Reading::count`]) -- a frame's, the
/// pointer's image alone, a capture's --, from 1; nought is never.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Waiting<H> {
    /// Whose share it takes.
    pub(super) holder: H,
    /// When a tree of its connection was read last.
    pub(super) connection_read: u64,
    /// When it was read last.
    pub(super) read: u64,
    /// What reading it takes, in bytes.
    pub(super) bytes: u64,
    /// Where it stands.
    pub(super) precedence: Precedence,
}

/// The part of a whole refresh's allowance the rounds are credited in each
/// frame the person's focus takes the room a tree of theirs waits for: one
/// thirtieth, so that the focus yields them one frame in thirty at most --
/// a focused 7680x4320 video drops no more than one frame in thirty --,
/// and no holder waits without a bound beside it.
pub(super) const ROUNDS_PART: u64 = 30;

/// What the turn keeps between frames ([`turn`]).
#[derive(Debug)]
pub(super) struct Credits<H> {
    /// The credit of each holder that still asks for reads the turn left
    /// waiting: what its rounds granted it, unspent.
    pub(super) holders: HashMap<H, u64>,
    /// The rounds' credit against the person's focus, in bytes:
    /// [`ROUNDS_PART`] of a whole refresh's allowance for each frame the
    /// focus took the room a tree of theirs waits for, never above a whole
    /// allowance; spent whole on the frame the focus yields them.
    pub(super) rounds: u64,
}

impl<H> Default for Credits<H> {
    fn default() -> Self {
        Self {
            holders: HashMap::new(),
            rounds: 0,
        }
    }
}

/// The trees of `waiting` a frame reads, by their indices, in the order it
/// reads them, each with what the allowance does with what it takes past
/// it: with `left` bytes allowed of the `most` a refresh grants whole, a
/// holder's share `share`, `turns` saying when each holder was read last
/// (nought never), and `credits` what each holder and the rounds kept of
/// their credit from the frames before -- left with what each keeps for
/// the next --, in the order the module's text gives.
pub(super) fn turn<H: Eq + Hash + Clone>(
    waiting: &[Waiting<H>],
    (left, most): (i64, i64),
    share: u64,
    turns: impl Fn(&H) -> u64,
    credits: &mut Credits<H>,
) -> Vec<(usize, Debt)> {
    let mut choosing = Choosing {
        left,
        whole: left >= most,
        turned: false,
        chosen: Vec::new(),
        read: HashMap::new(),
    };
    for (index, tree) in waiting.iter().enumerate() {
        if tree.precedence == Precedence::Hand {
            choosing.take(index, tree, Debt::Forgiven);
        }
    }
    let shell = holders(waiting, Precedence::Shell);
    for (holder, trees) in &shell {
        for (index, tree) in trees {
            if choosing.read_of(holder) >= share {
                break;
            }
            choosing.take(*index, *tree, Debt::Forgiven);
        }
    }
    let focused = holders(waiting, Precedence::Focus);
    let mut others = holders(waiting, Precedence::Turn);
    // The rounds' order: the holder read longest ago first; stable, so
    // that holders read alike keep the order they wait in.
    others.sort_by_key(|(holder, _)| turns(*holder));
    if yields(
        &focused,
        &others,
        choosing.left,
        (most, share),
        &mut credits.rounds,
    ) {
        // The rounds' frame: a whole allowance less the hand's and the
        // shell's, theirs
        // first, what they read past what the allowance holds owed whole
        // as in any frame; the focus reads what fits in what they leave.
        choosing.left = most.saturating_sub(left.saturating_sub(choosing.left));
        choosing.whole = true;
        rounds(
            &mut choosing,
            &others,
            (share, most),
            Debt::Kept,
            &mut credits.holders,
        );
        for (holder, trees) in &focused {
            for (index, tree) in trees {
                if choosing.read_of(holder) >= share
                    || i64::try_from(tree.bytes).unwrap_or(i64::MAX) > choosing.left
                {
                    break;
                }
                choosing.take(*index, *tree, Debt::Forgiven);
            }
        }
        return choosing.chosen;
    }
    let alone = focused.is_empty() && shell.is_empty();
    for (holder, trees) in focused {
        for (index, tree) in trees {
            if choosing.read_of(holder) >= share {
                break;
            }
            choosing.take(index, tree, Debt::Forgiven);
        }
    }
    if let [(holder, trees)] = others.as_slice()
        && alone
    {
        for (index, tree) in trees {
            if choosing.read_of(holder) >= share {
                break;
            }
            choosing.take(*index, tree, Debt::Idle);
        }
        credits.holders.clear();
        return choosing.chosen;
    }
    rounds(
        &mut choosing,
        &others,
        (share, most),
        Debt::Kept,
        &mut credits.holders,
    );
    choosing.chosen
}

/// Whether the person's focus yields this frame to the rounds: with the
/// focus's holders `focused` asking, and a holder of the rounds, of
/// `others`, waiting with a next tree larger than what is `left` once the
/// focus read to its share, the rounds are credited [`ROUNDS_PART`] of the
/// `most` a refresh grants whole, `rounds` their credit; once it covers a
/// whole allowance, it is spent on this frame. The rounds keep their
/// credit while a holder of theirs waits and the focus does not, and lose
/// it once none waits, or none waits past the focus.
fn yields<H>(
    focused: &[Group<'_, H>],
    others: &[Group<'_, H>],
    left: i64,
    (most, share): (i64, u64),
    rounds: &mut u64,
) -> bool {
    if others.is_empty() {
        *rounds = 0;
        return false;
    }
    let focus: u64 = focused
        .iter()
        .map(|(_, trees)| asked(trees, 0, share))
        .fold(0, u64::saturating_add);
    if focus == 0 {
        return false;
    }
    let after = left
        .saturating_sub(i64::try_from(focus).unwrap_or(i64::MAX))
        .max(0);
    let past = others.iter().any(|(_, trees)| {
        trees
            .first()
            .is_some_and(|(_, tree)| i64::try_from(tree.bytes).unwrap_or(i64::MAX) > after)
    });
    if !past {
        *rounds = 0;
        return false;
    }
    let whole = u64::try_from(most).unwrap_or_default();
    *rounds = rounds
        .saturating_add(whole.div_ceil(ROUNDS_PART))
        .min(whole);
    if whole == 0 || *rounds < whole {
        return false;
    }
    *rounds = 0;
    true
}

/// The rounds of deficit round robin over `others`, the holders of the
/// turn waiting in their order, in what `choosing` has left: each credited
/// its equal share of it a round, its credit -- of `credits`, left with
/// what each keeps -- never above what it asks to its `share`, reading its
/// next trees while its credit covers them and they fit, of the `most` a
/// refresh grants whole; a round follows while a next tree of one still
/// fits. What a read takes past what is left is a debt `debt`.
fn rounds<'a, H: Eq + Hash + Clone>(
    choosing: &mut Choosing<'a, H>,
    others: &[Group<'a, H>],
    (share, most): (u64, i64),
    debt: Debt,
    credits: &mut HashMap<H, u64>,
) {
    let count = u64::try_from(others.len()).unwrap_or(u64::MAX).max(1);
    let quantum = u64::try_from(choosing.left).unwrap_or_default() / count;
    let mut next = vec![0_usize; others.len()];
    let mut credit: Vec<u64> = others
        .iter()
        .map(|(holder, _)| credits.get(*holder).copied().unwrap_or_default())
        .collect();
    loop {
        for (((holder, trees), credit), next) in others.iter().zip(&mut credit).zip(&next) {
            let read = choosing.read_of(holder);
            if read < share {
                *credit = credit.saturating_add(quantum).min(asked(
                    trees.get(*next..).unwrap_or_default(),
                    read,
                    share,
                ));
            }
        }
        for (((holder, trees), credit), next) in others.iter().zip(&mut credit).zip(&mut next) {
            while let Some((index, tree)) = trees.get(*next) {
                // A tree that reads nothing is read past the share too.
                if (choosing.read_of(holder) >= share && tree.bytes > 0)
                    || *credit < tree.bytes
                    || !choosing.fits(tree, most)
                {
                    break;
                }
                choosing.take(*index, *tree, debt);
                choosing.turned = true;
                *credit -= tree.bytes;
                *next += 1;
            }
        }
        // Another round while what is left holds a next tree some holder
        // asks: its credit grows until it covers it.
        let fitting = others.iter().zip(&next).any(|((holder, trees), next)| {
            choosing.read_of(holder) < share
                && trees.get(*next).is_some_and(|(_, tree)| {
                    i64::try_from(tree.bytes).unwrap_or(i64::MAX) <= choosing.left
                })
        });
        if quantum == 0 || !fitting {
            break;
        }
    }
    // A holder keeps its credit while it still asks; one read to its last
    // tree waiting asks nothing more.
    credits.clear();
    for (((holder, trees), credit), next) in others.iter().zip(credit).zip(next) {
        if next < trees.len() {
            credits.insert(H::clone(holder), credit);
        }
    }
}

/// What `trees`, a holder's next trees in the order it reads them, ask of
/// a holder that read `read` of its `share` so far: each while what it
/// read before it is below its share.
fn asked<H>(trees: &[(usize, &Waiting<H>)], read: u64, share: u64) -> u64 {
    let mut asked = 0_u64;
    for (_, tree) in trees {
        if read.saturating_add(asked) >= share {
            break;
        }
        asked = asked.saturating_add(tree.bytes);
    }
    asked
}

/// A holder and its trees waiting, each with its index, in the order it
/// reads them.
type Group<'a, H> = (&'a H, Vec<(usize, &'a Waiting<H>)>);

/// The trees of `waiting` of `precedence`, each with its index, by their
/// holders, each holder's in the order it reads them -- its connection
/// read longest ago first, then its tree --, the holders as their first
/// tree comes.
fn holders<H: Eq + Hash>(waiting: &[Waiting<H>], precedence: Precedence) -> Vec<Group<'_, H>> {
    let mut grouped: Vec<Group<'_, H>> = Vec::new();
    let mut at: HashMap<&H, usize> = HashMap::new();
    for (index, tree) in waiting.iter().enumerate() {
        if tree.precedence != precedence {
            continue;
        }
        let place = *at.entry(&tree.holder).or_insert_with(|| {
            grouped.push((&tree.holder, Vec::new()));
            grouped.len() - 1
        });
        grouped
            .get_mut(place)
            .into_iter()
            .for_each(|(_, trees)| trees.push((index, tree)));
    }
    for (_, trees) in &mut grouped {
        trees.sort_by_key(|(_, tree)| (tree.connection_read, tree.read));
    }
    grouped
}

/// A frame's reads as the turn chooses them: what is left, whether the
/// frame found the allowance whole and whether the turn's rounds read
/// anything yet, the trees chosen, and what each holder read.
struct Choosing<'a, H> {
    left: i64,
    /// Whether the frame found the allowance whole.
    whole: bool,
    /// Whether the rounds read a tree.
    turned: bool,
    chosen: Vec<(usize, Debt)>,
    read: HashMap<&'a H, u64>,
}

impl<'a, H: Eq + Hash> Choosing<'a, H> {
    /// `tree`, at `index`, read, what it takes past what is left a debt
    /// `debt`.
    fn take(&mut self, index: usize, tree: &'a Waiting<H>, debt: Debt) {
        self.left = self
            .left
            .saturating_sub(i64::try_from(tree.bytes).unwrap_or(i64::MAX));
        let read = self.read.entry(&tree.holder).or_default();
        *read = read.saturating_add(tree.bytes);
        self.chosen.push((index, debt));
    }

    /// Whether `tree` fits in what is left, of the `most` a refresh grants
    /// whole: reading nothing, within it, or, larger than `most`, alone --
    /// the first of the rounds' reads in a frame that found the allowance
    /// whole.
    fn fits(&self, tree: &Waiting<H>, most: i64) -> bool {
        let bytes = i64::try_from(tree.bytes).unwrap_or(i64::MAX);
        bytes == 0 || bytes <= self.left || (bytes > most && self.whole && !self.turned)
    }

    /// What `holder` read so far.
    fn read_of(&self, holder: &H) -> u64 {
        self.read.get(holder).copied().unwrap_or_default()
    }
}

impl Desktop {
    /// Times its reads of the clients' buffers by `clock`, the screen's:
    /// each is charged for its bytes or for what [`READ_RATE`] reads in the
    /// time it took, whichever is more, so that a machine slower to read
    /// than the measured rate reads no more of its refresh.
    pub fn time_reads_by(&mut self, clock: Rc<dyn Now>) {
        self.reading.clock = Some(clock);
    }

    /// Grants the frame of a head refreshing every `interval_us`, drawn at
    /// `now_us`, what the clients' reads may take: half the time since the
    /// frame before, of any head, at [`READ_RATE`], never more than half
    /// of `interval_us`. A frame gives its reads out in turn -- the
    /// pointer's image and a drag's icon, then the shell's own surfaces,
    /// then the holders of the keyboard's and the pointer's focus, a holder waiting alone to its
    /// share whatever the debt, else the holders waiting by deficit round
    /// robin, each tree where its holder's credit covers it and it fits,
    /// the focus yielding them one frame in thirty at most --;
    /// what does not fit waits whole, with its damage and its presentation
    /// feedback, for the next frame.
    pub fn grant_reads(&mut self, now_us: i64, interval_us: i64) {
        self.reading.allowance.grant(now_us, interval_us);
    }

    /// Reads the buffers the surfaces of the trees `shown` committed since
    /// they were last read, in the turn [`turn`] gives -- each holder's to
    /// [`READ_BYTES`], all together to the allowance --, and the pointer's
    /// theme image. A tree is read whole or waits whole: its surfaces'
    /// buffers are one picture -- a synchronised subsurface's commit
    /// applied with its parent's --, never shown half new.
    pub(super) fn upload_surfaces(&mut self, renderer: &mut Renderer, shown: Vec<Vec<ObjectId>>) {
        let mut rows = mem::take(&mut self.rows);
        self.pointer.upload_image(renderer, &mut self.said);
        self.close_button.upload(renderer, &mut self.said);
        let mut held: HashMap<Option<ClientId>, u64> = HashMap::new();
        for content in self.contents.values() {
            if let Some(texture) = &content.texture {
                *held.entry(content.client.clone()).or_default() += uploaded_bytes(texture);
            }
        }
        self.reading.count = self.reading.count.saturating_add(1);
        let (trees, waiting) = self.waiting(shown);
        let allowance = &self.reading.allowance;
        let chosen = turn(
            &waiting,
            (allowance.left(), allowance.most()),
            READ_BYTES,
            |holder| self.reading.turns.get(holder).copied().unwrap_or_default(),
            &mut self.reading.credits,
        );
        let mut unread: Vec<Option<Vec<ObjectId>>> = trees.into_iter().map(Some).collect();
        // Now on the clock reads are timed by, where there is one and it
        // can be read.
        let clock = self.reading.clock.clone();
        let now_us = || {
            clock
                .as_ref()
                .and_then(|clock| clock.monotonic().ok().map(microseconds))
        };
        let read: Vec<(Vec<ObjectId>, Debt)> = chosen
            .into_iter()
            .filter_map(|(index, debt)| {
                unread
                    .get_mut(index)
                    .and_then(Option::take)
                    .map(|tree| (tree, debt))
            })
            .collect();
        for (tree, debt) in read {
            for id in tree {
                let Some(content) = self.contents.get_mut(&id) else {
                    continue;
                };
                let Some(buffer) = content.pending.take() else {
                    continue;
                };
                content.read = self.reading.count;
                self.reading
                    .turns
                    .insert(content.holder.clone(), self.reading.count);
                let damage = content.damage.take();
                let holding = held.entry(content.client.clone()).or_default();
                // The pointer picks by what is drawn: a surface's new size is
                // under it from this frame on.
                self.pointer.stale = true;
                let started_us = now_us();
                let refreshed = refresh(
                    renderer,
                    content,
                    (buffer.buffer(), &self.imported),
                    damage,
                    &mut rows,
                    holding,
                );
                let took_us = started_us
                    .zip(now_us())
                    .map_or(0, |(started, ended)| ended.saturating_sub(started));
                match refreshed {
                    Ok(refreshed) => {
                        self.reading
                            .allowance
                            .spend(charged(refreshed.read, took_us), debt);
                        content.refused = None;
                        // The buffer shown before is done with -- released
                        // unless this one is it again, or another surface
                        // holds it; this one is held while it is sampled.
                        if let Some(before) = content.shown.take() {
                            before.release();
                        }
                        if refreshed.sampled {
                            content.shown = Some(buffer);
                        } else {
                            buffer.release();
                        }
                    }
                    Err(why) => {
                        // What a read refused part way took is charged too.
                        self.reading.allowance.spend(charged(0, took_us), debt);
                        let line = format!("a surface's buffer was not shown: {why}");
                        if content.refused.as_ref() != Some(&line) {
                            self.said.push((
                                Priority::Warning,
                                &COMPOSITOR_BUFFER_REFUSED,
                                line.clone(),
                            ));
                        }
                        content.refused = Some(line);
                        buffer.release();
                    }
                }
            }
        }
        self.left_waiting(unread.into_iter().flatten().flatten());
        rows.clear();
        rows.shrink_to(KEPT_ROWS);
        self.rows = rows;
    }

    /// The surfaces of the trees the turn left, `unread`, waiting whole
    /// with their buffers and their damage kept, for the next frame; and
    /// the turns of holders with no surface left forgotten.
    fn left_waiting(&mut self, unread: impl Iterator<Item = ObjectId>) {
        let pending: Vec<ObjectId> = unread
            .filter(|id| {
                self.contents
                    .get(id)
                    .is_some_and(|content| content.pending.is_some())
            })
            .collect();
        self.reads_waiting.extend(pending);
        let holders: HashSet<&Option<Holder>> = self
            .contents
            .values()
            .map(|content| &content.holder)
            .collect();
        self.reading
            .turns
            .retain(|holder, _| holders.contains(holder));
    }

    /// The trees of `shown` with a buffer waiting, each with what the turn
    /// of reads weighs it by ([`Waiting`]): its holder, that of its
    /// first surface waiting; when its connection and it were read last;
    /// what reading it takes ([`due`]); and where it stands -- the
    /// pointer's image and a drag's icon first, where they take no more than
    /// [`HAND_BYTES`], then the trees of the holders the keyboard's
    /// and the pointer's focus are on.
    fn waiting(
        &self,
        shown: Vec<Vec<ObjectId>>,
    ) -> (Vec<Vec<ObjectId>>, Vec<Waiting<Option<Holder>>>) {
        let hand: Vec<ObjectId> = self
            .drag_icon()
            .map(|(icon, _)| icon.id())
            .into_iter()
            .chain(self.pointer.cursor_surface().map(|surface| surface.id()))
            .collect();
        let focus: Vec<Holder> = [
            self.seat.keyboard_focus(),
            self.pointer
                .focus
                .as_ref()
                .map(|(surface, ..)| surface.clone()),
        ]
        .into_iter()
        .flatten()
        .filter_map(|surface| surface.client())
        .map(|client| access::holder_of(&client))
        .collect();
        let mut connections: HashMap<&Option<ClientId>, u64> = HashMap::new();
        for content in self.contents.values() {
            let read = connections.entry(&content.client).or_default();
            *read = (*read).max(content.read);
        }
        shown
            .into_iter()
            .filter_map(|tree| {
                let contents: Vec<&Content> =
                    tree.iter().filter_map(|id| self.contents.get(id)).collect();
                let first = contents.iter().find(|content| content.pending.is_some())?;
                let bytes: u64 = contents.iter().map(|content| due(content)).sum();
                let precedence = if bytes <= HAND_BYTES && tree.iter().any(|id| hand.contains(id)) {
                    Precedence::Hand
                } else if first.holder.as_ref().is_some_and(Holder::is_role) {
                    Precedence::Shell
                } else if first
                    .holder
                    .as_ref()
                    .is_some_and(|holder| focus.contains(holder))
                {
                    Precedence::Focus
                } else {
                    Precedence::Turn
                };
                let waiting = Waiting {
                    holder: first.holder.clone(),
                    connection_read: connections.get(&first.client).copied().unwrap_or_default(),
                    read: contents
                        .iter()
                        .map(|content| content.read)
                        .max()
                        .unwrap_or_default(),
                    bytes,
                    precedence,
                };
                Some((tree, waiting))
            })
            .unzip()
    }
}

/// What reading `content`'s waiting buffer takes, in bytes, as [`refresh`]
/// reads it: nothing of a DMA-BUF buffer, sampled where it lies, or of a
/// buffer of one pixel, whose colour its request carried; the rows a
/// shared-memory buffer's damage touches where its texture takes it in
/// place ([`in_place`]), else the whole buffer.
fn due(content: &Content) -> u64 {
    let Some(layout) = content
        .pending
        .as_ref()
        .and_then(|attached| attached.buffer().data::<shm::BufferData>())
        .map(shm::BufferData::layout)
    else {
        return 0;
    };
    let whole = Rectangle::from_size(layout.size);
    let updated = Format::from_wl_shm(layout.format.into())
        .and_then(|format| in_place(content, pixels(&layout), format))
        .is_some();
    if updated {
        content
            .damage
            .and_then(|damage| whole.intersection(damage))
            .map_or(0, |area| layout.rows_length(area))
    } else {
        layout.rows_length(whole)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{
        Allowance, Credits, Debt, Precedence, READ_BYTES, READ_RATE, ROUNDS_PART, Waiting, charged,
        turn,
    };

    /// A holder's share in these tests.
    const SHARE: u64 = 1000;

    /// A tree of `holder`, its connection and it read last at `connection`
    /// and `read`, taking `bytes`, standing at `precedence`.
    fn tree(
        holder: u8,
        (connection, read): (u64, u64),
        bytes: u64,
        precedence: Precedence,
    ) -> Waiting<u8> {
        Waiting {
            holder,
            connection_read: connection,
            read,
            bytes,
            precedence,
        }
    }

    /// The indices `chosen` names, each with `debt`.
    fn all(chosen: &[usize], debt: Debt) -> Vec<(usize, Debt)> {
        chosen.iter().map(|index| (*index, debt)).collect()
    }

    /// Verifies: M22.434. Technique: boundary -- the first grant, a refresh
    /// later, ten idle seconds later. Oracle: specification: half a
    /// refresh at F-12's 99th percentile, 8,294,400 bytes in 950 us, is
    /// 8,730 bytes a microsecond and 72,751,455 bytes for 16,667 us; no
    /// more however long nothing was granted.
    #[test]
    fn the_allowance_is_half_of_each_refresh_at_the_measured_rate_and_no_more() {
        assert_eq!(READ_RATE, 8730);
        let mut allowance = Allowance::default();
        assert_eq!((allowance.left(), allowance.most()), (0, 0));
        allowance.grant(1_000_000, 16_667);
        assert_eq!(allowance.left(), 72_751_455);
        assert_eq!(allowance.most(), 72_751_455);
        allowance.spend(72_751_455, Debt::Kept);
        allowance.grant(1_016_667, 16_667);
        assert_eq!(allowance.left(), 72_751_455);
        // Ten seconds of nothing read accrue no more than one refresh.
        allowance.grant(11_016_667, 16_667);
        assert_eq!(allowance.left(), 72_751_455);
        // A head of 144 Hz grants half of its own, shorter, refresh.
        allowance.grant(11_023_611, 6_944);
        assert_eq!(allowance.left(), 30_310_560);
        assert_eq!(allowance.most(), 30_310_560);
    }

    /// Verifies: M22.434. Technique: scenario -- two heads of 60 Hz half a
    /// refresh apart, each frame reading all it is allowed. Oracle:
    /// relation: the frames of both heads in a refresh are allowed together
    /// what one head's frame is, 8,333 us and 8,334 us of it.
    #[test]
    fn the_frames_of_several_heads_share_one_refresh_s_allowance() {
        let mut allowance = Allowance::default();
        allowance.grant(0, 16_667);
        allowance.spend(72_751_455, Debt::Kept);
        // The second head's frame, half a refresh on.
        allowance.grant(8_333, 16_667);
        assert_eq!(allowance.left(), 36_373_545);
        allowance.spend(36_373_545, Debt::Kept);
        // The first head's next frame.
        allowance.grant(16_667, 16_667);
        assert_eq!(allowance.left(), 36_377_910);
        assert_eq!(36_373_545 + 36_377_910, 72_751_455);
    }

    /// Verifies: M22.434. Technique: state-transition -- the person's
    /// input spent past what was left, then granted. Oracle: specification:
    /// what the hand and the focus read past the allowance the next grants
    /// repay, a debt of at most one refresh's grant.
    #[test]
    fn what_the_person_s_input_reads_past_the_allowance_is_a_debt_of_one_refresh_at_most() {
        let mut allowance = Allowance::default();
        allowance.grant(0, 16_667);
        allowance.spend(72_751_455 + 40_000_000, Debt::Forgiven);
        assert_eq!(allowance.left(), -40_000_000);
        allowance.grant(16_667, 16_667);
        assert_eq!(allowance.left(), 72_751_455 - 40_000_000);
        // Nothing read is no spending.
        allowance.spend(0, Debt::Forgiven);
        assert_eq!(allowance.left(), 32_751_455);
        // A count past what an allowance holds is spent as the most it
        // holds; spent again, it stays at its least, never wrapped.
        allowance.spend(u64::MAX, Debt::Forgiven);
        assert_eq!(allowance.left(), 32_751_455 - i64::MAX);
        allowance.spend(u64::MAX, Debt::Forgiven);
        assert_eq!(allowance.left(), i64::MIN);
        // However deep, the debt kept is one refresh's grant: the next
        // refresh's grant repays it, and the one after is whole.
        allowance.grant(33_334, 16_667);
        assert_eq!(allowance.left(), 0);
        allowance.grant(50_001, 16_667);
        assert_eq!(allowance.left(), 72_751_455);
        // A debt within one refresh's grant is kept whole.
        allowance.spend(72_751_455 + 72_751_455, Debt::Forgiven);
        allowance.grant(58_334, 16_667);
        assert_eq!(allowance.left(), -72_751_455 + 36_373_545);
    }

    /// Verifies: M22.434 (the review's second finding). Technique:
    /// state-transition -- a tree of 400 MB read by a holder sharing the
    /// reads, granted refresh after refresh; then such a debt beside the
    /// person's. Oracle: specification: what the turn's shared reads take
    /// past the allowance is repaid whole, at the allowance's rate, before
    /// anything is left -- never forgiven as the person's input's debt is.
    #[test]
    fn what_a_holder_sharing_the_reads_takes_past_the_allowance_is_repaid_whole() {
        const MOST: i64 = 72_751_455;
        let mut allowance = Allowance::default();
        allowance.grant(0, 16_667);
        allowance.spend(400_000_000, Debt::Kept);
        assert_eq!(allowance.left(), MOST - 400_000_000);
        // Four refreshes repay 291,005,820 of the 327,248,545 owed; the
        // fifth the rest, and 36,508,730 is left.
        for refresh in 1..=4 {
            allowance.grant(refresh * 16_667, 16_667);
            assert_eq!(allowance.left(), MOST - 400_000_000 + refresh * MOST);
        }
        allowance.grant(5 * 16_667, 16_667);
        assert_eq!(allowance.left(), 6 * MOST - 400_000_000);
        allowance.grant(6 * 16_667, 16_667);
        assert_eq!(allowance.left(), MOST);
        // Below nought by the person's input, a shared read owes all it
        // takes; the person's debt alone is forgiven past a refresh.
        allowance.spend(2 * 72_751_455, Debt::Forgiven);
        allowance.spend(1_000, Debt::Kept);
        assert_eq!(allowance.left(), -MOST - 1_000);
        allowance.grant(7 * 16_667, 16_667);
        assert_eq!(allowance.left(), -1_000);
        allowance.spend(u64::MAX, Debt::Kept);
        assert_eq!(allowance.left(), i64::MIN);
    }

    /// Verifies: M22.434 (the coordinator's ruling: the turn is
    /// work-conserving). Technique: boundary -- a holder waiting alone
    /// reading within what is left, past it, and in debt. Oracle:
    /// specification: what it reads takes what is left and makes no debt.
    #[test]
    fn what_a_holder_waiting_alone_reads_past_the_allowance_is_no_debt() {
        let mut allowance = Allowance::default();
        allowance.grant(0, 16_667);
        allowance.spend(50_000_000, Debt::Idle);
        assert_eq!(allowance.left(), 22_751_455);
        allowance.spend(50_000_000, Debt::Idle);
        assert_eq!(allowance.left(), 0);
        allowance.spend(10, Debt::Forgiven);
        allowance.spend(u64::MAX, Debt::Idle);
        assert_eq!(allowance.left(), -10);
    }

    /// Verifies: M22.434. Technique: boundary -- a read at the rate, one
    /// slower, one on a clock that did not move or went back, a refused
    /// read, and the longest time. Oracle: specification: its bytes or
    /// 8,730 bytes a microsecond it took, whichever is more.
    #[test]
    fn a_read_is_charged_its_bytes_or_its_time_at_the_rate_whichever_is_more() {
        assert_eq!(charged(8_730, 1), 8_730);
        assert_eq!(charged(8_730, 2), 17_460);
        assert_eq!(charged(8_730, 0), 8_730);
        assert_eq!(charged(5, -1), 5);
        assert_eq!(charged(0, 3), 26_190);
        assert_eq!(charged(1, i64::MAX), 9_223_372_036_854_775_807);
    }

    /// Verifies: M22.434. Technique: partition -- the hand, the focus and
    /// the rest with nothing left. Oracle: specification: the person's
    /// hand and input are read whatever the allowance holds, each focused
    /// holder to its share, their debt forgiven past a refresh; the rest
    /// waits.
    #[test]
    fn the_person_s_hand_and_input_are_read_with_nothing_left() {
        let waiting = [
            tree(1, (0, 0), 500, Precedence::Turn),
            tree(2, (0, 0), 600, Precedence::Focus),
            tree(2, (0, 0), 600, Precedence::Focus),
            tree(2, (0, 0), 600, Precedence::Focus),
            tree(3, (0, 0), 64, Precedence::Hand),
        ];
        // The hand first, though it comes last; then the focused holder's
        // trees until it read its share: 600, then 1200, past 1000.
        let read = all(&[4, 1, 2], Debt::Forgiven);
        assert_eq!(
            turn(&waiting, (-1, 4000), SHARE, |_| 0, &mut Credits::default()),
            read
        );
        assert_eq!(
            turn(&waiting, (0, 4000), SHARE, |_| 0, &mut Credits::default()),
            read
        );
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
    /// shell's own surfaces). Technique: partition -- the hand, a role of
    /// the shell's, the focus and a holder in turn, with nothing left, and
    /// in a frame the focus yields. Oracle: specification: the shell's trees
    /// are read right after the hand, each role to its share, whatever the
    /// allowance holds, their debt forgiven; in a frame the focus yields,
    /// before the rounds, and the focus reads what they all leave.
    #[test]
    fn the_shell_s_own_trees_are_read_right_after_the_hand_whatever_the_allowance_holds() {
        let waiting = [
            tree(1, (0, 0), 500, Precedence::Turn),
            tree(2, (0, 0), 3000, Precedence::Focus),
            tree(4, (0, 0), 300, Precedence::Shell),
            tree(3, (0, 0), 64, Precedence::Hand),
        ];
        assert_eq!(
            turn(&waiting, (-1, 4000), SHARE, |_| 0, &mut Credits::default()),
            all(&[3, 2, 1], Debt::Forgiven)
        );
        // The rounds' credit a frame short of a whole allowance, the focus
        // leaving the 500 no room: it yields this frame -- the hand, the
        // shell, the rounds from what the allowance holds but the hand's
        // and the shell's, then the focus in what is left.
        let mut yielding = Credits {
            holders: HashMap::new(),
            rounds: 4000 - 4000_u64.div_ceil(ROUNDS_PART),
        };
        assert_eq!(
            turn(&waiting, (0, 4000), SHARE * 10, |_| 0, &mut yielding),
            [
                (3, Debt::Forgiven),
                (2, Debt::Forgiven),
                (0, Debt::Kept),
                (1, Debt::Forgiven)
            ]
        );
    }

    /// Verifies: M22.434 (the review's first finding). Technique:
    /// boundary -- a holder at its fair share, one a byte past it, and
    /// trees that fit in what is left and do not. Oracle: specification: a
    /// holder whose waiting reads are within the allowance left divided
    /// among the holders waiting is read whole; the others in turn, the
    /// holder read longest ago first, each below its share, a tree only
    /// where it fits in what is left -- one that does not waits, and a
    /// later holder's that does is read.
    #[test]
    fn a_holder_within_its_fair_share_is_read_whole_and_the_rest_in_turn_where_it_fits() {
        // 4,000 left among four holders: a fair share of 1,000.
        let waiting = [
            // Holder 1: 1,000 in two trees, at its fair share.
            tree(1, (0, 0), 400, Precedence::Turn),
            tree(1, (0, 0), 600, Precedence::Turn),
            // Holder 2: 1,001, a byte past it.
            tree(2, (0, 0), 1001, Precedence::Turn),
            // Holder 3: 2,000 in one tree.
            tree(3, (0, 0), 2000, Precedence::Turn),
            // Holder 4: 1,800 in two trees.
            tree(4, (0, 0), 900, Precedence::Turn),
            tree(4, (0, 0), 900, Precedence::Turn),
        ];
        let read_last = |turns: [(u8, u64); 3]| {
            let turns = HashMap::from(turns);
            move |holder: &u8| turns.get(holder).copied().unwrap_or_default()
        };
        let allowed = (4000, 4000);
        // An equal share of 1,000 a round. The first round: holder 1's two
        // trees, 3,000 left; holder 4's first, its credit covering it,
        // 2,100 left. The second: holder 2, read longest ago, its 1,001,
        // 1,099 left; holder 3's 2,000 does not fit and waits; holder 4's
        // second tree does, 199 left.
        assert_eq!(
            turn(
                &waiting,
                allowed,
                SHARE,
                read_last([(2, 1), (3, 3), (4, 5)]),
                &mut Credits::default()
            ),
            all(&[0, 1, 4, 2, 5], Debt::Kept)
        );
        // Holder 4 read longest ago: its first tree, 900 below its share,
        // and its second; then holder 2 with 1,200 left; holder 3 waits.
        assert_eq!(
            turn(
                &waiting,
                allowed,
                SHARE,
                read_last([(4, 1), (2, 3), (3, 5)]),
                &mut Credits::default()
            ),
            all(&[0, 1, 4, 5, 2], Debt::Kept)
        );
        // Holder 4's first tree in the first round, 2,100 left; in the
        // second holder 3, read longest ago, takes 2,000; holder 2's 1,001
        // and holder 4's second 900 do not fit in the 100 left.
        assert_eq!(
            turn(
                &waiting,
                allowed,
                SHARE,
                read_last([(3, 1), (2, 3), (4, 5)]),
                &mut Credits::default()
            ),
            all(&[0, 1, 4, 3], Debt::Kept)
        );
    }

    /// Verifies: M22.434 (the review's first finding; the coordinator's
    /// ruling of 2026-12-30 on an ask larger than the allowance).
    /// Technique: boundary -- a tree larger than a whole refresh's
    /// allowance, its credit covering it, with the allowance whole and a
    /// byte short of it, first in turn and after a small holder; and its
    /// credit a byte short. Oracle: specification: a tree larger than the
    /// allowance is read only alone -- the first of the turn's reads of a
    /// frame that found the allowance whole --, its credit covering it.
    #[test]
    fn a_tree_larger_than_the_allowance_is_read_only_when_the_allowance_is_whole() {
        let waiting = [
            tree(1, (0, 0), 5000, Precedence::Turn),
            tree(2, (0, 0), 100, Precedence::Turn),
        ];
        let covered = |credit| Credits {
            holders: HashMap::from([(1, credit)]),
            rounds: 0,
        };
        let small_first = |holder: &u8| u64::from(*holder == 1);
        assert_eq!(
            turn(
                &waiting,
                (4000, 4000),
                SHARE * 10,
                |_| 0,
                &mut covered(5000)
            ),
            all(&[0], Debt::Kept)
        );
        assert_eq!(
            turn(
                &waiting,
                (3999, 4000),
                SHARE * 10,
                |_| 0,
                &mut covered(5000)
            ),
            all(&[1], Debt::Kept)
        );
        assert_eq!(
            turn(
                &waiting,
                (4000, 4000),
                SHARE * 10,
                small_first,
                &mut covered(5000)
            ),
            all(&[1], Debt::Kept)
        );
        assert_eq!(
            turn(
                &waiting,
                (4000, 4000),
                SHARE * 10,
                |_| 0,
                &mut covered(2999)
            ),
            all(&[1], Debt::Kept)
        );
        // A tree within the allowance that does not fit what is left waits.
        let waiting = [
            tree(1, (0, 0), 3950, Precedence::Turn),
            tree(2, (0, 0), 100, Precedence::Turn),
        ];
        assert_eq!(
            turn(
                &waiting,
                (4000, 4000),
                SHARE * 10,
                |_| 0,
                &mut Credits::default()
            ),
            all(&[1], Debt::Kept)
        );
    }

    /// Verifies: M22.434 (the review's first finding, the coordinator's
    /// ruling: the turn is work-conserving). Technique: partition -- one
    /// holder waiting alone in debt, with trees within and past its share;
    /// the same beside a focused holder and beside another. Oracle:
    /// specification: while no other holder waits, a holder is held back
    /// by no debt, only by its share, as the focus is, and makes none.
    #[test]
    fn a_holder_waiting_alone_is_held_back_by_no_debt_only_by_its_share() {
        let waiting = [
            tree(1, (0, 0), 600, Precedence::Turn),
            tree(1, (0, 0), 300, Precedence::Turn),
            tree(1, (0, 0), 600, Precedence::Turn),
            tree(1, (0, 0), 600, Precedence::Turn),
        ];
        // 600, 900, then 1,500 past its share of 1,000.
        assert_eq!(
            turn(
                &waiting,
                (-5000, 1000),
                SHARE,
                |_| 0,
                &mut Credits::default()
            ),
            all(&[0, 1, 2], Debt::Idle)
        );
        // The hand's reads leave it alone.
        let mut with_hand = waiting.to_vec();
        with_hand.push(tree(2, (0, 0), 64, Precedence::Hand));
        assert_eq!(
            turn(
                &with_hand,
                (-5000, 1000),
                SHARE,
                |_| 0,
                &mut Credits::default()
            ),
            [
                (4, Debt::Forgiven),
                (0, Debt::Idle),
                (1, Debt::Idle),
                (2, Debt::Idle)
            ]
        );
        // Larger than its share, its first tree is read.
        let large = [tree(1, (0, 0), 5000, Precedence::Turn)];
        assert_eq!(
            turn(&large, (-5000, 1000), SHARE, |_| 0, &mut Credits::default()),
            all(&[0], Debt::Idle)
        );
        // Beside a focused holder or another, it waits for its debt.
        let mut beside = waiting.to_vec();
        beside.push(tree(2, (0, 0), 10, Precedence::Focus));
        assert_eq!(
            turn(
                &beside,
                (-5000, 1000),
                SHARE,
                |_| 0,
                &mut Credits::default()
            ),
            all(&[4], Debt::Forgiven)
        );
        let mut beside = waiting.to_vec();
        beside.push(tree(2, (0, 0), 10, Precedence::Turn));
        assert_eq!(
            turn(
                &beside,
                (-5000, 1000),
                SHARE,
                |_| 0,
                &mut Credits::default()
            ),
            Vec::<(usize, Debt)>::new()
        );
    }

    /// Verifies: M22.434. Technique: scenario -- two small holders and one
    /// asking a little more than the fair share of all four, beside a
    /// flood. Oracle: specification (max-min fairness): what the small ask
    /// less than their share is left to the others, so that one asking
    /// 900 of the 3,000 left among four -- 750 each -- is read whole once
    /// the two small took 200.
    #[test]
    fn what_a_holder_asks_less_than_its_share_is_left_to_the_others() {
        let waiting = [
            tree(4, (0, 0), 2500, Precedence::Turn),
            tree(4, (0, 0), 2500, Precedence::Turn),
            tree(3, (0, 0), 900, Precedence::Turn),
            tree(1, (0, 0), 100, Precedence::Turn),
            tree(2, (0, 0), 100, Precedence::Turn),
        ];
        // 1 and 2 take 100 each of 750 and of 966; 3 its 900 of 1,400 --
        // below its share of 1,000 --; the flood's 2,500 does not fit in
        // the 1,900 left and waits.
        assert_eq!(
            turn(
                &waiting,
                (3000, 3000),
                SHARE,
                |_| 0,
                &mut Credits::default()
            ),
            all(&[3, 4, 2], Debt::Kept)
        );
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
    /// turn's fairness). Technique: scenario -- a frame traced on a build
    /// VM: three floods of 3840x2160, a share each, read last at the
    /// desktop's reads 2, 3 and 4, in a whole refresh's allowance of
    /// 72,751,455 bytes, here in thousandths of a share. Oracle:
    /// specification: each is credited its equal share of 731 a round
    /// until its credit covers its 1,000; then, the one read longest ago
    /// first, two fit -- a turn of water-filling as it stood before read
    /// the last two and put the first behind.
    #[test]
    fn of_holders_asking_alike_the_one_read_longest_ago_is_not_put_behind() {
        let waiting = [
            tree(0, (2, 2), 1000, Precedence::Turn),
            tree(1, (3, 3), 1000, Precedence::Turn),
            tree(2, (4, 4), 1000, Precedence::Turn),
        ];
        let turns = HashMap::from([(0, 2), (1, 3), (2, 4)]);
        assert_eq!(
            turn(
                &waiting,
                (2193, 2193),
                SHARE,
                |holder| turns.get(holder).copied().unwrap_or_default(),
                &mut Credits::default()
            ),
            all(&[0, 1], Debt::Kept)
        );
    }

    /// Verifies: M22.434. Technique: scenario -- the case the turn's
    /// property found on the landing of 2026-12-30: a holder whose hand
    /// read past its share waits with a tree of one byte beside three
    /// others. Oracle: specification (max-min fairness): the holder the
    /// hand left nothing of its share is past it whatever the others ask,
    /// and puts none of them past theirs; of the 1,766 left among the
    /// others, 4's 176 and 0's 575 are within a third and are read whole,
    /// 2, asking 1,016 of a share of 1,000, reads in turn and does not fit
    /// in the 1,015 left, and 3 reads nothing. 0, read longer ago, is read
    /// before 4, in the order deficit round robin visits the holders.
    #[test]
    fn a_holder_the_hand_took_past_its_share_puts_no_other_past_theirs() {
        let waiting = [
            tree(0, (0, 0), 36, Precedence::Turn),
            tree(3, (0, 0), 1, Precedence::Turn),
            tree(0, (0, 0), 207, Precedence::Turn),
            tree(3, (0, 0), 1342, Precedence::Hand),
            tree(0, (0, 0), 121, Precedence::Turn),
            tree(4, (0, 0), 176, Precedence::Turn),
            tree(0, (0, 0), 211, Precedence::Turn),
            tree(2, (0, 0), 1016, Precedence::Turn),
        ];
        let mut chosen = all(&[3], Debt::Forgiven);
        chosen.extend(all(&[0, 2, 4, 5, 6], Debt::Kept));
        assert_eq!(
            turn(
                &waiting,
                (3108, 3220),
                SHARE,
                |holder| u64::from(*holder == 4),
                &mut Credits::default()
            ),
            chosen
        );
    }

    /// Verifies: M22.434 (the landing's review of the case above).
    /// Technique: scenario -- a holder whose hand read half its share waits
    /// with more than the other half beside two holders asking 900 each,
    /// in 2,000 left after the hand. Oracle: specification (max-min
    /// fairness with each holder's room): the 500 it may still read is set
    /// aside, so the others' fair share is 750 and both are past it; all
    /// three read in turn, the one read longest ago first, and it is not
    /// put behind for ever.
    #[test]
    fn what_a_holder_past_its_room_may_still_read_is_set_aside_from_the_division() {
        let waiting = [
            tree(3, (0, 0), 500, Precedence::Hand),
            tree(3, (0, 0), 600, Precedence::Turn),
            tree(1, (0, 0), 900, Precedence::Turn),
            tree(2, (0, 0), 900, Precedence::Turn),
        ];
        let turns = HashMap::from([(3, 0), (1, 1), (2, 2)]);
        let mut chosen = all(&[0], Debt::Forgiven);
        chosen.extend(all(&[1, 2], Debt::Kept));
        assert_eq!(
            turn(
                &waiting,
                (2500, 2500),
                SHARE,
                |holder| turns.get(holder).copied().unwrap_or_default(),
                &mut Credits::default()
            ),
            chosen
        );
    }

    /// The trees `chosen` names of `waiting`, by their holders.
    fn holders_read(waiting: &[Waiting<u8>], chosen: &[(usize, Debt)]) -> Vec<u8> {
        chosen
            .iter()
            .map(|(index, _)| waiting[*index].holder)
            .collect()
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30: deficit
    /// round robin). Technique: scenario -- a holder asking 900 beside two
    /// asking 100 each, frame after frame, each frame finding a whole
    /// allowance of 1,000: an equal share of 333. Oracle: specification
    /// (deficit round robin, Shreedhar and Varghese 1995): the 900 is read
    /// every third frame, once its credit covers it; the small lose no
    /// frame but those it is read in. The turn before read the two small
    /// every frame and never the 900.
    #[test]
    fn a_holder_asking_past_its_equal_share_is_read_once_its_credit_covers_it() {
        let waiting = [
            tree(3, (0, 0), 900, Precedence::Turn),
            tree(1, (0, 0), 100, Precedence::Turn),
            tree(2, (0, 0), 100, Precedence::Turn),
        ];
        let (mut turns, mut credits) = (HashMap::new(), Credits::default());
        let mut large = Vec::new();
        for frame in 1..=9 {
            let chosen = turn(
                &waiting,
                (1000, 1000),
                SHARE,
                |holder| turns.get(holder).copied().unwrap_or_default(),
                &mut credits,
            );
            let read = holders_read(&waiting, &chosen);
            for holder in &read {
                turns.insert(*holder, frame);
            }
            if read.contains(&3) {
                large.push(frame);
            } else {
                assert!(read.contains(&1) && read.contains(&2), "{frame}: {read:?}");
            }
        }
        assert_eq!(large, [3, 6, 9]);
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on an
    /// ask larger than the allowance). Technique: scenario -- a tree of 2.5
    /// allowances beside a holder asking 100 every frame, the allowance
    /// granted a refresh at a time and what the reads take past it owed.
    /// Oracle: specification: the large tree is read once its credit covers
    /// it, alone -- the first of the turn's reads of a frame that found the
    /// allowance whole --, what it takes past the allowance owed whole and
    /// repaid by the grants after, so that the small holder waits the
    /// frame it is read in and those that repay it, as many as it holds
    /// allowances, and no more. The turn before read it in the turn's order
    /// beside others that frame.
    #[test]
    fn a_tree_larger_than_the_allowance_is_read_alone_in_a_whole_frame_once_its_credit_covers_it() {
        let mut allowance = Allowance::default();
        allowance.grant(0, 1);
        let most = allowance.most();
        let large = u64::try_from(most).expect("positive") * 5 / 2;
        let waiting = [
            tree(1, (0, 0), 100, Precedence::Turn),
            tree(2, (0, 0), large, Precedence::Turn),
        ];
        let (mut turns, mut credits) = (HashMap::new(), Credits::default());
        let (mut read_large, mut small_waited, mut longest) = (Vec::new(), 0_u64, 0);
        for frame in 1..=24 {
            allowance.grant(frame, 1);
            let whole = allowance.left() >= most;
            let chosen = turn(
                &waiting,
                (allowance.left(), most),
                1_000_000,
                |holder| turns.get(holder).copied().unwrap_or_default(),
                &mut credits,
            );
            let read = holders_read(&waiting, &chosen);
            for (index, debt) in &chosen {
                allowance.spend(waiting[*index].bytes, *debt);
                turns.insert(
                    waiting[*index].holder,
                    u64::try_from(frame).expect("a frame"),
                );
            }
            if read.contains(&2) {
                assert!(whole && read == [2], "{frame}: {read:?}");
                read_large.push(frame);
            }
            small_waited = if read.contains(&1) {
                0
            } else {
                small_waited + 1
            };
            longest = longest.max(small_waited);
        }
        // Its credit covers it after its equal share of five frames and one
        // more; then once in every five frames and two.
        assert!(read_large.len() >= 3, "{read_large:?}");
        assert!(
            read_large.first().is_some_and(|first| *first <= 7),
            "{read_large:?}"
        );
        // Its frame and those that repay what it owes, no more than it holds
        // allowances.
        assert!(
            (1..=large.div_ceil(u64::try_from(most).expect("positive"))).contains(&longest),
            "{longest}"
        );
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
    /// everyday worst case). Technique: scenario -- the allowance as shipped
    /// at 60 Hz, a refresh of 16,667 microseconds at [`READ_RATE`]'s 8,730
    /// bytes a microsecond, half of it: 72,751,455 bytes; a window of
    /// 1600x1200, 7,680,000 bytes, beside eight holders each asking again
    /// frame after frame, and beside eight asking a 3840x2160 buffer each.
    /// Oracle: specification: of nine holders the equal share is 8,083,495
    /// bytes, which covers the window's ask in one frame, and each of the
    /// eight is read before it once at most: it is read again within nine
    /// frames, 150 ms. Beside windows of two 3840x2160 subsurfaces each,
    /// 66,355,200 bytes, the 6,396,255 left after one never hold it, so
    /// that it waits all nine; beside 3840x2160 buffers, two a frame, four.
    #[test]
    fn a_small_window_beside_eight_large_ones_at_60_hz_is_read_again_within_nine_frames() {
        let interval = 16_667;
        let longest = |large: u64| {
            let mut waiting = vec![tree(0, (0, 0), 1600 * 1200 * 4, Precedence::Turn)];
            waiting.extend((1..=8).map(|holder| tree(holder, (0, 0), large, Precedence::Turn)));
            let mut allowance = Allowance::default();
            allowance.grant(0, interval);
            let (mut turns, mut credits) = (HashMap::new(), Credits::default());
            let (mut last, mut longest) = (0, 0);
            for frame in 1..=120_u64 {
                allowance.grant(i64::try_from(frame).expect("few") * interval, interval);
                let chosen = turn(
                    &waiting,
                    (allowance.left(), allowance.most()),
                    READ_BYTES,
                    |holder| turns.get(holder).copied().unwrap_or_default(),
                    &mut credits,
                );
                for (index, debt) in &chosen {
                    allowance.spend(waiting[*index].bytes, *debt);
                    turns.insert(waiting[*index].holder, frame);
                }
                if holders_read(&waiting, &chosen).contains(&0) {
                    longest = longest.max(frame - last);
                    last = frame;
                }
            }
            (allowance.most(), longest)
        };
        assert_eq!(longest(2 * READ_BYTES), (72_751_455, 9));
        assert_eq!(longest(READ_BYTES), (72_751_455, 4));
    }

    /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on the
    /// person's focus). Technique: scenario -- the allowance as shipped at
    /// 60 Hz, 72,751,455 bytes a refresh; the focus waiting every frame with
    /// a video of 7680x4320, 132,710,400 bytes, or a window of two
    /// subsurfaces of 3840x2160, 66,355,200 bytes, beside one, two and eight
    /// holders asking 3840x2160 each, 33,177,600 bytes, and beside eight
    /// asking 40x40; 600 frames. Oracle: specification: the rounds are
    /// credited a thirtieth of the allowance in each frame the focus takes
    /// the room a tree of theirs waits for, and the focus yields them the
    /// frame that credit covers a whole allowance: it misses one frame in
    /// thirty, 20 of 600, whatever waits beside it; one or two 3840x2160
    /// are read in that frame, within 30 frames, 500 ms, eight two at a
    /// time, within 120, 2 s; what fits beside the focus is read every
    /// frame and costs it nothing. The turn before read the focus every
    /// frame and never the others.
    #[test]
    fn the_focus_yields_the_rounds_one_frame_in_thirty_when_a_tree_of_theirs_waits_past_it() {
        let interval = 16_667;
        let frames = |focus: u64, others: u8, bytes: u64| {
            let mut waiting: Vec<Waiting<u8>> = (1..=others)
                .map(|holder| tree(holder, (0, 0), bytes, Precedence::Turn))
                .collect();
            waiting.push(tree(0, (0, 0), focus, Precedence::Focus));
            let mut allowance = Allowance::default();
            allowance.grant(0, interval);
            let (mut turns, mut credits) = (HashMap::new(), Credits::default());
            let (mut missed, mut last, mut longest) = (0, vec![0; usize::from(others)], 0);
            for frame in 1..=600_u64 {
                allowance.grant(i64::try_from(frame).expect("few") * interval, interval);
                let chosen = turn(
                    &waiting,
                    (allowance.left(), allowance.most()),
                    READ_BYTES,
                    |holder| turns.get(holder).copied().unwrap_or_default(),
                    &mut credits,
                );
                for (index, debt) in &chosen {
                    allowance.spend(waiting[*index].bytes, *debt);
                    turns.insert(waiting[*index].holder, frame);
                }
                let read = holders_read(&waiting, &chosen);
                if !read.contains(&0) {
                    missed += 1;
                }
                for (holder, last) in (1..=others).zip(&mut last) {
                    if read.contains(&holder) {
                        longest = longest.max(frame - *last);
                        *last = frame;
                    }
                }
            }
            (missed, longest)
        };
        let video = 7680 * 4320 * 4;
        for focus in [video, 2 * READ_BYTES] {
            assert_eq!(frames(focus, 1, READ_BYTES), (20, 30), "{focus}");
            assert_eq!(frames(focus, 2, READ_BYTES), (20, 30), "{focus}");
            assert_eq!(frames(focus, 8, READ_BYTES), (20, 120), "{focus}");
        }
        assert_eq!(frames(2 * READ_BYTES, 8, 40 * 40 * 4), (0, 1));
    }

    /// Verifies: M22.434. Technique: partition -- a holder's connections
    /// and trees read at different times. Oracle: specification: within a
    /// holder, the connection read longest ago first, then its tree read
    /// longest ago.
    #[test]
    fn within_a_holder_its_connection_and_tree_read_longest_ago_come_first() {
        let waiting = [
            tree(1, (7, 7), 300, Precedence::Turn),
            tree(1, (2, 9), 300, Precedence::Turn),
            tree(1, (2, 1), 300, Precedence::Turn),
            tree(1, (7, 3), 300, Precedence::Turn),
        ];
        // Alone, it reads in its order to its share whatever the debt:
        // the fourth tree begins at 900, below 1,000.
        assert_eq!(
            turn(&waiting, (-900, 900), SHARE, |_| 0, &mut Credits::default()),
            all(&[2, 1, 3, 0], Debt::Idle)
        );
        // Focused, it reads whatever is left, to its share: the fourth
        // tree begins at 900, below 1,000.
        let focused: Vec<_> = waiting
            .iter()
            .map(|tree| Waiting {
                precedence: Precedence::Focus,
                ..tree.clone()
            })
            .collect();
        assert_eq!(
            turn(&focused, (0, 900), SHARE, |_| 0, &mut Credits::default()),
            all(&[2, 1, 3, 0], Debt::Forgiven)
        );
    }

    mod properties {
        //! The turn of a frame's reads, over trees of any holders, sizes,
        //! times and precedences: the person's input first, a holder
        //! waiting alone held back by no debt, the rest each where it fits
        //! in the allowance, a holder within its fair share never deferred,
        //! and every holder read again within a bound, whatever the others
        //! ask.

        use std::collections::HashMap;

        use proptest::prelude::*;

        use super::super::{Allowance, Credits, Debt, Precedence, ROUNDS_PART, Waiting, turn};
        use super::SHARE;

        /// Trees of six holders, the first `focused` of them focused, a
        /// few of the hand; small and large.
        fn waiting() -> impl Strategy<Value = Vec<Waiting<u8>>> {
            (
                0_u8..3,
                prop::collection::vec(
                    (
                        0_u8..6,
                        0_u64..4,
                        0_u64..8,
                        prop_oneof![0_u64..=SHARE / 4, 0_u64..=5 * SHARE],
                        prop::bool::weighted(0.1),
                    ),
                    0..24,
                ),
            )
                .prop_map(|(focused, trees)| {
                    trees
                        .into_iter()
                        .map(|(holder, connection_read, read, bytes, hand)| Waiting {
                            holder,
                            connection_read,
                            read,
                            bytes,
                            precedence: if hand {
                                Precedence::Hand
                            } else if holder < focused {
                                Precedence::Focus
                            } else {
                                Precedence::Turn
                            },
                        })
                        .collect()
                })
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: M22.434. Technique: property. Oracle: invariant.
            #[test]
            fn a_turn_reads_the_person_s_input_first_and_the_rest_where_it_fits(
                waiting in waiting(),
                most in 1000_i64..4 * 1000,
                short in 0_i64..6 * 1000,
                turns in prop::collection::hash_map(0_u8..6, 0_u64..8, 0..6),
            ) {
                let left = most - short;
                let chosen = turn(&waiting, (left, most), SHARE, |holder| {
                    turns.get(holder).copied().unwrap_or_default()
                }, &mut Credits::default());
                let of = |index: &usize| &waiting[*index];
                // Each at most once, the hand first, then the focus.
                let indices: Vec<usize> = chosen.iter().map(|(index, _)| *index).collect();
                let mut seen = indices.clone();
                seen.sort_unstable();
                seen.dedup();
                prop_assert_eq!(seen.len(), indices.len());
                prop_assert!(indices.windows(2).all(|pair| of(&pair[0]).precedence <= of(&pair[1]).precedence));
                for (index, tree) in waiting.iter().enumerate() {
                    if tree.precedence == Precedence::Hand {
                        prop_assert!(indices.contains(&index));
                    }
                }
                let turned: Vec<u8> = waiting
                    .iter()
                    .filter(|tree| tree.precedence == Precedence::Turn)
                    .map(|tree| tree.holder)
                    .collect();
                let alone = waiting.iter().all(|tree| tree.precedence != Precedence::Focus)
                    && turned.windows(2).all(|pair| pair[0] == pair[1]);
                // The person's debt forgiven, a lone holder's none, the
                // others' kept.
                for (index, debt) in &chosen {
                    let tree = of(index);
                    let owed = match tree.precedence {
                        Precedence::Hand | Precedence::Shell | Precedence::Focus => Debt::Forgiven,
                        Precedence::Turn if alone => Debt::Idle,
                        Precedence::Turn => Debt::Kept,
                    };
                    prop_assert_eq!(*debt, owed, "{:?}", tree);
                }
                // No holder starts a tree past its share, but the hand's --
                // a tree that reads nothing reads nothing past it.
                let mut read: HashMap<u8, u64> = HashMap::new();
                for index in &indices {
                    let tree = of(index);
                    let before = read.get(&tree.holder).copied().unwrap_or_default();
                    if tree.precedence != Precedence::Hand && tree.bytes > 0 {
                        prop_assert!(before < SHARE, "{tree:?} after {before}");
                    }
                    read.insert(tree.holder, before + tree.bytes);
                }
                // A focused holder reads all it waits with or its share.
                for (index, tree) in waiting.iter().enumerate() {
                    if tree.precedence == Precedence::Focus && !indices.contains(&index) {
                        prop_assert!(read.get(&tree.holder).copied().unwrap_or_default() >= SHARE);
                    }
                }
                let input: u64 = indices
                    .iter()
                    .map(of)
                    .filter(|tree| tree.precedence != Precedence::Turn)
                    .map(|tree| tree.bytes)
                    .sum();
                let after = left - i64::try_from(input).expect("small");
                let rest: Vec<&Waiting<u8>> = indices
                    .iter()
                    .map(of)
                    .filter(|tree| tree.precedence == Precedence::Turn)
                    .collect();
                if alone {
                    // Alone: read whatever the debt -- something, unless
                    // the hand read its share for it --, to its share.
                    let holder = turned.first().copied();
                    let hand_of: u64 = indices
                        .iter()
                        .map(of)
                        .filter(|tree| tree.precedence == Precedence::Hand && Some(tree.holder) == holder)
                        .map(|tree| tree.bytes)
                        .sum();
                    if hand_of < SHARE {
                        prop_assert_eq!(rest.is_empty(), turned.is_empty());
                    }
                    for (index, tree) in waiting.iter().enumerate() {
                        if tree.precedence == Precedence::Turn && !indices.contains(&index) {
                            prop_assert!(read.get(&tree.holder).copied().unwrap_or_default() >= SHARE);
                        }
                    }
                    return Ok(());
                }
                // Each of the rest where it fits in what is left: within
                // it -- a tree that reads nothing fits whatever the debt --,
                // or larger than a whole refresh's allowance alone: the
                // first of them, with the allowance whole when the frame
                // began.
                let mut running = after;
                for tree in &rest {
                    let bytes = i64::try_from(tree.bytes).expect("small");
                    let alone = bytes > most && left >= most && running == after;
                    prop_assert!(bytes <= running.max(0) || alone, "{tree:?} in {running}");
                    running -= bytes;
                }
                // Something is read while all fits, of a holder the hand
                // left below its share.
                let largest = waiting
                    .iter()
                    .filter(|tree| tree.precedence == Precedence::Turn)
                    .map(|tree| tree.bytes)
                    .max()
                    .unwrap_or_default();
                let below = waiting.iter().any(|tree| {
                    tree.precedence == Precedence::Turn
                        && read.get(&tree.holder).copied().unwrap_or_default() < SHARE
                });
                if after >= i64::try_from(largest).expect("small") && below {
                    prop_assert!(!rest.is_empty());
                }
                // A holder within its fair share is read whole.
                let mut demand: HashMap<u8, u64> = HashMap::new();
                for tree in waiting.iter().filter(|tree| tree.precedence == Precedence::Turn) {
                    *demand.entry(tree.holder).or_default() += tree.bytes;
                }
                let count = u64::try_from(demand.len()).expect("few").max(1);
                let fair = u64::try_from(after.max(0)).expect("positive") / count;
                for (index, tree) in waiting.iter().enumerate() {
                    if tree.precedence != Precedence::Turn {
                        continue;
                    }
                    let hand: u64 = indices
                        .iter()
                        .map(of)
                        .filter(|other| other.precedence == Precedence::Hand && other.holder == tree.holder)
                        .map(|other| other.bytes)
                        .sum();
                    if demand[&tree.holder] <= fair.min(SHARE.saturating_sub(hand)) {
                        prop_assert!(indices.contains(&index), "{tree:?} within {fair}");
                    }
                }
            }

            /// Verifies: M22.434. Technique: property. Oracle: invariant.
            #[test]
            fn every_holder_past_its_fair_share_is_read_within_as_many_frames_as_there_are_of_them(
                holders in 1_u8..8,
                allowances in prop::collection::vec(1000_i64..=2 * 1000, 24),
            ) {
                // Every holder waits with two trees of a share each, frame
                // after frame; each frame finds a whole refresh's allowance,
                // a share or more.
                let waiting: Vec<Waiting<u8>> = (0..holders)
                    .flat_map(|holder| {
                        [0, 1].map(|read| Waiting {
                            holder,
                            connection_read: 0,
                            read,
                            bytes: SHARE,
                            precedence: Precedence::Turn,
                        })
                    })
                    .collect();
                let (mut turns, mut credits): (HashMap<u8, u64>, _) = (HashMap::new(), Credits::default());
                for (frame, most) in (1_u64..).zip(allowances) {
                    let chosen = turn(&waiting, (most, most), SHARE, |holder| {
                        turns.get(holder).copied().unwrap_or_default()
                    }, &mut credits);
                    for (index, _) in chosen {
                        turns.insert(waiting[index].holder, frame);
                    }
                    if frame >= u64::from(holders) {
                        for holder in 0..holders {
                            let last = turns.get(&holder).copied().unwrap_or_default();
                            prop_assert!(
                                frame - last < u64::from(holders),
                                "holder {holder} last read at {last}, now {frame}"
                            );
                        }
                    }
                }
            }

            /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30 on
            /// the turn's fairness). Technique: property -- holders of one
            /// tree each, asking any of seven sizes, below a share to past a
            /// refresh's allowance, read last at any of eight times, in an
            /// allowance whole, short or owed, no credit kept from the
            /// frames before. Oracle: invariants of max-min fairness, which
            /// the rounds give where no credit is kept: what is read stays
            /// within what is left -- a tree larger than a whole refresh's
            /// allowance only where the frame found it whole --; a holder
            /// asking no more than an equal share of what is left is read
            /// whole; of two asking alike, the one read longer ago is never
            /// put behind.
            #[test]
            fn water_filling_keeps_the_bound_reads_what_fits_whole_and_puts_no_equal_ask_behind(
                asks in prop::collection::vec(
                    prop::sample::select(vec![100_u64, 400, 700, 1000, 1500, 2500, 5000]),
                    2..7,
                ),
                read_last in prop::collection::vec(0_u64..8, 7),
                most in 1000_i64..4 * 1000,
                short in 0_i64..2 * 1000,
            ) {
                let waiting = one_tree_each(&asks);
                let left = most - short;
                let chosen = turn(&waiting, (left, most), SHARE, |holder| {
                    read_last[usize::from(*holder)]
                }, &mut Credits::default());
                let read: Vec<usize> = chosen
                    .iter()
                    .map(|(index, _)| usize::from(waiting[*index].holder))
                    .collect();
                let larger = |holder: &usize| i64::try_from(asks[*holder]).expect("small") > most;
                let within: u64 = read
                    .iter()
                    .filter(|holder| !larger(holder))
                    .map(|holder| asks[*holder])
                    .sum();
                prop_assert!(
                    i64::try_from(within).expect("small") <= left.max(0),
                    "{read:?} of {asks:?} in {left}"
                );
                prop_assert!(read.iter().all(|holder| !larger(holder) || left >= most));
                let equal = u64::try_from(left.max(0)).expect("positive")
                    / u64::try_from(asks.len()).expect("few");
                for (holder, ask) in asks.iter().enumerate() {
                    if *ask <= equal.min(SHARE) {
                        prop_assert!(read.contains(&holder), "{holder} of {asks:?} in {left}");
                    }
                }
                for (one, ask) in asks.iter().enumerate() {
                    for (other, alike) in asks.iter().enumerate() {
                        if ask == alike && read_last[one] < read_last[other] && read.contains(&other) {
                            prop_assert!(
                                read.contains(&one),
                                "{one} put behind {other}: {read:?} of {asks:?} read last {read_last:?}"
                            );
                        }
                    }
                }
            }

            /// Verifies: M22.434 (the coordinator's ruling of 2026-12-30:
            /// deficit round robin). Technique: property -- two to six
            /// holders of one tree each, every ask up to a whole refresh's
            /// allowance and none larger, waiting again frame after frame,
            /// each frame finding the allowance whole. Oracle: invariant
            /// (the bound deficit round robin keeps): every holder is read
            /// again within as many frames as its equal share takes to
            /// cover its ask, and one more for each other holder -- each
            /// read before it once at most, as a holder read goes behind it
            /// in turn --, counted from one of its reads to the next. Asks
            /// larger than the allowance cost the frames that repay them on
            /// top:
            /// `no_holder_waits_past_its_bound_whatever_the_others_ask`
            /// bounds those.
            #[test]
            fn every_holder_asking_no_more_than_the_allowance_is_read_within_its_credit_s_frames_and_one_for_each_other(
                holders in 2_usize..7,
                most in 1000_i64..4 * 1000,
                asks in prop::collection::vec(1_u64..=4 * 1000, 7),
            ) {
                let count = u64::try_from(holders).expect("few");
                let whole = u64::try_from(most).expect("positive");
                let share = whole / count;
                let asks: Vec<u64> = asks.iter().take(holders).map(|ask| (*ask).min(whole)).collect();
                let waiting = one_tree_each(&asks);
                let (mut turns, mut credits): (HashMap<u8, u64>, _) = (HashMap::new(), Credits::default());
                for frame in 1..=40_u64 {
                    let chosen = turn(&waiting, (most, most), u64::MAX, |holder| {
                        turns.get(holder).copied().unwrap_or_default()
                    }, &mut credits);
                    for (index, _) in chosen {
                        turns.insert(waiting[index].holder, frame);
                    }
                    for (holder, ask) in asks.iter().enumerate() {
                        let within = ask.div_ceil(share) + count - 1;
                        let last = turns
                            .get(&u8::try_from(holder).expect("few"))
                            .copied()
                            .unwrap_or_default();
                        prop_assert!(
                            frame - last < within,
                            "holder {holder} of {asks:?} last read at {last}, now {frame}, within {within}"
                        );
                    }
                }
            }

            /// Verifies: M22.434 (the coordinator's rulings of 2026-12-30 on
            /// asks larger than the allowance and on the person's focus).
            /// Technique: property -- two to seven holders of one tree each,
            /// asking anything from a byte to four refreshes' allowances,
            /// beside the person's focus asking none, up to one or up to
            /// four allowances, all waiting again frame after frame, the
            /// allowance granted a refresh at a time and what the reads take
            /// past it owed and repaid by the grants after. Oracle:
            /// invariant (the bound deficit round robin keeps beside the
            /// debt and the focus): no holder waits without a bound,
            /// whatever the others and the focus ask -- each is read again
            /// within `frames_within`, counted from one of its reads to the
            /// next, and beside a focus within `ROUNDS_PART` times as many
            /// --; the smallest, its ask within its equal share, within one
            /// frame and the frames each other holder's ask holds
            /// allowances, so many times again beside a focus: what the
            /// larger hold it up by; and the focus misses no more than one
            /// frame in `ROUNDS_PART`.
            #[test]
            fn no_holder_waits_past_its_bound_whatever_the_others_ask(
                holders in 2_usize..8,
                interval in 1_i64..=4,
                permille in prop::collection::vec(
                    prop_oneof![1_u64..=150, 1_u64..=1000, 1001_u64..=4000],
                    7,
                ),
                focus in prop_oneof![Just(0_u64), 1_u64..=1000, 1_u64..=4000],
            ) {
                let mut allowance = Allowance::default();
                allowance.grant(0, interval);
                let most = u64::try_from(allowance.most()).expect("positive");
                let asks: Vec<u64> = permille
                    .iter()
                    .take(holders)
                    .map(|permille| (most * permille / 1000).max(1))
                    .collect();
                let share = most / u64::try_from(holders).expect("few");
                let (smallest, small) = asks
                    .iter()
                    .copied()
                    .enumerate()
                    .min_by_key(|(_, ask)| *ask)
                    .expect("two or more");
                let held_up: u64 = asks
                    .iter()
                    .enumerate()
                    .filter(|(holder, _)| *holder != smallest)
                    .map(|(_, ask)| ask.div_ceil(most))
                    .sum();
                let mut waiting = one_tree_each(&asks);
                let focus = most * focus / 1000;
                let yields = if focus > 0 {
                    waiting.push(Waiting {
                        holder: 7,
                        connection_read: 0,
                        read: 0,
                        bytes: focus,
                        precedence: Precedence::Focus,
                    });
                    ROUNDS_PART
                } else {
                    1
                };
                let longest = (0..holders)
                    .map(|holder| frames_within(&asks, holder, most))
                    .max()
                    .unwrap_or_default();
                let (mut turns, mut credits): (HashMap<u8, u64>, _) = (HashMap::new(), Credits::default());
                let mut missed = 0_u64;
                for frame in 1..=(2 * yields * longest).clamp(240, 3000) {
                    allowance.grant(i64::try_from(frame).expect("few") * interval, interval);
                    let chosen = turn(&waiting, (allowance.left(), allowance.most()), u64::MAX, |holder| {
                        turns.get(holder).copied().unwrap_or_default()
                    }, &mut credits);
                    let mut focused = false;
                    for (index, debt) in chosen {
                        allowance.spend(waiting[index].bytes, debt);
                        turns.insert(waiting[index].holder, frame);
                        focused |= waiting[index].holder == 7;
                    }
                    if focus > 0 && !focused {
                        missed += 1;
                    }
                    prop_assert!(missed <= frame / ROUNDS_PART, "the focus missed {missed} of {frame}");
                    let last = |holder: usize| {
                        turns
                            .get(&u8::try_from(holder).expect("few"))
                            .copied()
                            .unwrap_or_default()
                    };
                    for holder in 0..holders {
                        let within = yields * frames_within(&asks, holder, most);
                        prop_assert!(
                            frame - last(holder) < within,
                            "holder {holder} of {asks:?} beside {focus} in {most} last read at {}, now {frame}, within {within}",
                            last(holder)
                        );
                    }
                    if small <= share {
                        prop_assert!(
                            frame - last(smallest) < yields * (1 + held_up),
                            "the smallest, {smallest} of {asks:?} beside {focus} in {most}, last read at {}, now {frame}",
                            last(smallest)
                        );
                    }
                }
            }
        }

        /// The frames within which `holder` of holders waiting again frame
        /// after frame with one tree each, asking `asks`, is read again,
        /// from one of its reads to the next, with a refresh's allowance of
        /// `most`: as many as its equal share takes to cover its ask; for
        /// an ask larger than the allowance, those whose grants repay its
        /// read before but the one it was read in; and, for each other
        /// holder, the frames that one's ask holds allowances -- once, and
        /// for an ask larger than the allowance once more for every time
        /// it goes into this one's, as that one's credit covers it anew
        /// meanwhile.
        fn frames_within(asks: &[u64], holder: usize, most: u64) -> u64 {
            let ask = asks[holder];
            let share = most / u64::try_from(asks.len()).expect("few");
            let others: u64 = asks
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != holder)
                .map(|(_, other)| {
                    let times = if *other > most { 1 + ask / other } else { 1 };
                    times * other.div_ceil(most)
                })
                .sum();
            ask.div_ceil(share) + ask.div_ceil(most) - 1 + others
        }

        /// Holders 0, 1, ... waiting with one tree each, asking `asks`.
        fn one_tree_each(asks: &[u64]) -> Vec<Waiting<u8>> {
            asks.iter()
                .enumerate()
                .map(|(holder, bytes)| Waiting {
                    holder: u8::try_from(holder).expect("few"),
                    connection_read: 0,
                    read: 0,
                    bytes: *bytes,
                    precedence: Precedence::Turn,
                })
                .collect()
        }
    }
}

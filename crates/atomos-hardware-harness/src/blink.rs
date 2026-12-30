// SPDX-License-Identifier: Apache-2.0

//! The text cursor's blink, told from a motion by its time (decision 0263,
//! amended 2026-12-24): a claim that counts an app's frames counts a frame
//! nobody asked for wherever a caret blinks in a focused text. The harness
//! leaves the person's setting as it is -- it changes nothing of theirs --
//! and tells the blink's frames from the motion's instead.
//!
//! **By time, as GTK blinks.** The kernel's trace holds when each frame was
//! latched, not what it repainted, so the blink is told by GTK's own rule
//! (GTK 4.18.6, `gtk/gtktext.c` and `gtk/gtktextview.c` alike: `blink_cb`,
//! `blink_alpha`, `add_blink_timeout`). A blink cycle lasts the blink time,
//! `gtk-cursor-blink-time`, 1,200 ms by default ([`BLINK_TIME`]), and is
//! split evenly: the cursor shown, fading out, hidden, fading in. Only the
//! fades draw -- a new frame at every refresh while the cursor's alpha
//! changes -- so a blink is a fade of a quarter of the blink time
//! ([`FADE`]), every half of it ([`HALF`]), with nothing between. A focus
//! starts the cycle (the first fade a quarter after it), a key in the text
//! delays it by half a cycle more (three quarters), and the blink ends ten
//! seconds after the last (`gtk-cursor-blink-timeout`).
//!
//! **What is the blink's.** The new frames are taken in bursts -- frames no
//! more than two refreshes apart. A burst no longer than a fade, whose end
//! lies a whole number of half cycles from another burst's end, is a fade:
//! the rhythm proves it. A longer burst whose end lies so from a fade's is a
//! motion the blink's fade joined: its last quarter cycle is the fade's,
//! and what that covers cannot be told from the motion's. Each such stretch
//! is in [`Fades`]: a frame inside it is not the motion's, and a motion
//! that reaches into it is not judged there. One burst alone proves no
//! rhythm and is left to the claim's own rules.
//!
//! **What it cannot tell.** A fade whose partner fell outside the recording
//! proves nothing, so a claim records long enough after its motion to hold
//! the next fade. The person's own blink time is not read: a person who
//! changed it from GTK's default has fades the rule does not find, and
//! their frames are judged as the motion's.

use std::time::Duration;

/// GTK's blink time, a whole cycle: `gtk-cursor-blink-time`'s default,
/// GNOME's `cursor-blink-time` alike.
pub const BLINK_TIME: Duration = Duration::from_millis(1200);

/// A fade, out or in: a quarter of the cycle.
pub const FADE: Duration = Duration::from_millis(300);

/// From one fade to the next: half the cycle.
pub const HALF: Duration = Duration::from_millis(600);

/// The half cycles apart two fades' ends may lie and still prove the
/// rhythm: the next three, the longest a claim's recording holds.
const HALVES: [i64; 3] = [1, 2, 3];

/// `duration` in nanoseconds.
fn nanoseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

/// A run of new frames, none more than two refreshes from the last: its
/// first frame's blank and its last's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Burst {
    first: i64,
    last: i64,
}

/// `blanks` -- the blanks new frames were latched at, in order -- in
/// bursts, at a refresh of `refresh` nanoseconds.
fn bursts(blanks: &[i64], refresh: i64) -> Vec<Burst> {
    let mut bursts: Vec<Burst> = Vec::new();
    for &blank in blanks {
        match bursts.last_mut() {
            Some(burst) if (blank - burst.last + refresh / 2) / refresh <= 2 => burst.last = blank,
            _ => bursts.push(Burst {
                first: blank,
                last: blank,
            }),
        }
    }
    bursts
}

/// The stretches of a trace's new frames that are the text cursor's fades,
/// each from its first blank to its last.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fades {
    stretches: Vec<(i64, i64)>,
}

impl Fades {
    /// The fades among `blanks` -- the blanks new frames were latched at,
    /// in order -- at a refresh of `refresh` nanoseconds, by GTK's rhythm.
    #[must_use]
    pub fn seen(blanks: &[i64], refresh: i64) -> Self {
        if refresh <= 0 {
            return Self::default();
        }
        let (fade, half) = (nanoseconds(FADE), nanoseconds(HALF));
        let bursts = bursts(blanks, refresh);
        let short = |burst: &Burst| burst.last - burst.first <= fade + refresh;
        // Two ends a whole number of half cycles apart, within two
        // refreshes: a blank's own place, and the frame clock's.
        let rhythmic = |one: &Burst, other: &Burst| {
            let apart = (one.last - other.last).abs();
            HALVES
                .iter()
                .any(|halves| (apart - halves * half).abs() <= 2 * refresh)
        };
        let fades: Vec<Burst> = bursts
            .iter()
            .enumerate()
            .filter(|(index, burst)| {
                short(burst)
                    && bursts
                        .iter()
                        .enumerate()
                        .any(|(other, partner)| other != *index && rhythmic(burst, partner))
            })
            .map(|(_, burst)| *burst)
            .collect();
        let stretches = bursts
            .iter()
            .filter(|burst| {
                fades
                    .iter()
                    .any(|fade| fade == *burst || rhythmic(burst, fade))
            })
            .map(|burst| (burst.first.max(burst.last - fade - refresh), burst.last))
            .collect();
        Self { stretches }
    }

    /// Whether the frame latched at `blank` lies in a fade.
    #[must_use]
    pub fn covers(&self, blank: i64) -> bool {
        self.stretches
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&blank))
    }

    /// Whether no fade was found.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.stretches.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{BLINK_TIME, FADE, Fades, HALF, bursts};

    /// A refresh of 60 Hz, in nanoseconds.
    const REFRESH: i64 = 16_666_667;

    /// The blanks of `count` refreshes from the blank `from` on.
    fn run(from: i64, count: i64) -> Vec<i64> {
        (from..from + count).map(|index| index * REFRESH).collect()
    }

    /// GTK's default cycle, split as `blink_alpha` splits it.
    #[test]
    fn a_fade_is_a_quarter_of_gtk_s_cycle_and_one_follows_every_half() {
        assert_eq!(BLINK_TIME.as_millis(), 1200);
        assert_eq!(FADE * 4, BLINK_TIME);
        assert_eq!(HALF * 2, BLINK_TIME);
    }

    /// Frames no more than two refreshes apart are one burst; three apart
    /// begin another.
    #[test]
    fn frames_two_refreshes_apart_are_one_burst_and_three_apart_two() {
        let blanks = [0, REFRESH, 3 * REFRESH, 6 * REFRESH];
        let bursts = bursts(&blanks, REFRESH);
        assert_eq!(bursts.len(), 2, "{bursts:?}");
        assert_eq!((bursts[0].first, bursts[0].last), (0, 3 * REFRESH));
        assert_eq!(
            (bursts[1].first, bursts[1].last),
            (6 * REFRESH, 6 * REFRESH)
        );
    }

    /// GTK's blink: fades of 18 refreshes (300 ms) every 36 (600 ms) --
    /// each is a fade, and a frame between them is not.
    #[test]
    fn fades_every_half_cycle_are_the_blink_s() {
        let mut blanks = run(10, 18);
        blanks.extend(run(46, 18));
        blanks.extend(run(82, 18));
        let fades = Fades::seen(&blanks, REFRESH);
        assert!(!fades.is_empty());
        for blank in &blanks {
            assert!(fades.covers(*blank), "{blank}");
        }
        assert!(!fades.covers(35 * REFRESH));
    }

    /// One fade alone proves no rhythm; two bursts a half cycle apart but
    /// each longer than a fade are a motion's, and so are two short ones
    /// at another distance; and no refresh is no rhythm.
    #[test]
    fn a_burst_without_the_rhythm_is_no_fade() {
        assert!(Fades::seen(&run(10, 18), REFRESH).is_empty());
        let mut long = run(10, 24);
        long.extend(run(46, 24));
        assert!(Fades::seen(&long, REFRESH).is_empty());
        let mut elsewhere = run(10, 6);
        elsewhere.extend(run(30, 6));
        assert!(Fades::seen(&elsewhere, REFRESH).is_empty());
        let mut paired = run(10, 18);
        paired.extend(run(46, 18));
        assert!(Fades::seen(&paired, 0).is_empty());
    }

    /// A motion the next fade joined -- 12 refreshes of motion, then a fade
    /// at once -- has its last quarter cycle, and a refresh before it,
    /// taken as the fade's, proven by the fade a half cycle on; its first
    /// frames stay the motion's.
    #[test]
    fn a_motion_a_fade_joined_has_its_last_quarter_cycle_taken_as_the_fade_s() {
        let mut blanks = run(10, 30);
        blanks.extend(run(61, 15));
        let fades = Fades::seen(&blanks, REFRESH);
        assert!(fades.covers(39 * REFRESH));
        assert!(fades.covers(21 * REFRESH));
        assert!(!fades.covers(20 * REFRESH));
        assert!(!fades.covers(10 * REFRESH));
        assert!(fades.covers(61 * REFRESH));
        assert!(fades.covers(75 * REFRESH));
    }
}

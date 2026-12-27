// SPDX-License-Identifier: Apache-2.0

//! `typing`: what the desktop spends while a person types prose into the
//! text editor (roadmap M22.750, M22.33's battery case; study energywhole,
//! 2026-12-29), measured as [`super::workload`] says.
//!
//! **What is played**: [`PROSE`], over and over, a key at a person's
//! pace through the harness's virtual keyboard ([`atomos_session_driver::input`]) into
//! the editor's scratch document: each key held [`HELD`] and the next
//! [`KEY_GAP`] and up to [`KEY_SPREAD`] more after it -- 300 ms on average,
//! 120 either way, some 38 words a minute -- and after a sentence's full
//! stop or a paragraph's end [`THOUGHT`] and up to as long again: the
//! rhythm of the study's baseline round. The spread is drawn from a
//! stream that repeats from its seed ([`SEED`], `SplitMix64`), so that
//! every run types the same rhythm and two runs differ by the machine,
//! never by the typing. Only lower-case letters, the comma, the full stop,
//! the space and Return are typed: no modifier, so that nothing typed is
//! a shortcut.
//!
//! **Typed only into the person's session in front and unlocked**: where
//! it stands is asked of logind before every sentence and before every
//! Return, and the typing stops, the run invalid, where it is locked or
//! behind -- a lock screen would take the prose for a password and Return
//! for its attempt. Every key is let go on every way out
//! ([`crate::injection`]).
//!
//! **Typed whole**: the file the editor saved at the end holds as many
//! characters as keys were typed ([`typed`]), whatever the keyboard's
//! layout made of each key; where it holds another count, the editor took
//! a key for something else -- a completion accepted, a shortcut -- and
//! the run says nothing of typing.

use std::time::Duration;

use atomos_syscall_process::random::Seeded;

use super::resize::{Fault, Front, in_front};
use super::workload::{Played, key_of};
use crate::command::Settings;
use crate::injection::Typing;
use crate::machine::Machine;
use atomos_test_record::Conclusion;

/// The claim's word.
pub const CLAIM: &str = "typing";

/// What is typed, over and over.
pub const PROSE: &str = "a laptop that rests should draw almost nothing, and one that works \
should spend only what the work needs. each letter a person types is drawn once, at the next \
refresh, and the screen is left alone until the next one. the processor wakes for the key, \
does its part, and sleeps again, deeply, between the keys. a cursor that blinks costs a frame \
a second, no more. the disk is written when the text is saved, not at every letter.\n\
whoever reads this has watched the machine count what it spent while it was typed, joule by \
joule, wakeup by wakeup, so that the next version spends less, and the person who types \
notices nothing but the battery that lasts.\n";

/// How long each key is held.
pub const HELD: Duration = Duration::from_millis(60);

/// The least time from one key to the next, its hold included.
pub const KEY_GAP: Duration = Duration::from_millis(180);

/// How much longer than [`KEY_GAP`] the time to the next key may be,
/// drawn evenly.
pub const KEY_SPREAD: Duration = Duration::from_millis(240);

/// The least time after a sentence's full stop or a paragraph's end
/// before the next key; up to as long again is drawn evenly.
pub const THOUGHT: Duration = Duration::from_millis(1_500);

/// The seed the rhythm is drawn from.
pub const SEED: u64 = 0x2026_1229_0e1e;

/// A step of the typing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stroke {
    /// A sentence begins or Return is next: where the session stands is
    /// asked first.
    Standing,
    /// A key pressed, held [`HELD`], and let go.
    Key(u16),
    /// A wait.
    Pause(Duration),
}

/// The milliseconds of `duration`, as a draw's bound.
fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The strokes that type [`PROSE`] over and over for `seconds`: each key
/// and the wait after it, a [`Stroke::Standing`] before each sentence's
/// first key and before each Return; the last key's wait ends by
/// `seconds`.
#[must_use]
pub fn strokes(seconds: u32) -> Vec<Stroke> {
    let span = Duration::from_secs(u64::from(seconds));
    let mut drawn = Seeded::new(SEED);
    let mut strokes = Vec::new();
    let mut spent = Duration::ZERO;
    let mut sentence_begins = true;
    for character in PROSE.chars().cycle() {
        let Some(code) = key_of(character) else {
            continue;
        };
        let ends_sentence = matches!(character, '.' | '\n');
        let (least, spread) = if ends_sentence {
            (THOUGHT, THOUGHT)
        } else {
            (KEY_GAP, KEY_SPREAD)
        };
        let wait = least + Duration::from_millis(drawn.up_to(milliseconds(spread)));
        if spent + wait > span {
            break;
        }
        if character == '\n' || sentence_begins && character != ' ' {
            strokes.push(Stroke::Standing);
            sentence_begins = false;
        }
        strokes.push(Stroke::Key(code));
        strokes.push(Stroke::Pause(wait.saturating_sub(HELD)));
        spent += wait;
        sentence_begins |= ends_sentence;
    }
    strokes
}

/// `strokes` played through `drive`'s keyboard, the session's standing
/// asked of `front` at each [`Stroke::Standing`]: the keys typed, and why
/// the typing stopped short where it did.
pub fn played(
    drive: &mut impl Typing,
    strokes: &[Stroke],
    front: &mut impl FnMut() -> Front,
) -> Played {
    let mut done = 0;
    for stroke in strokes {
        let step = match stroke {
            Stroke::Standing => in_front(front),
            Stroke::Key(code) => drive
                .press(*code, true)
                .map(|()| drive.pause(HELD))
                .and_then(|()| drive.press(*code, false))
                .map(|()| done += 1)
                .map_err(Fault::from),
            Stroke::Pause(duration) => {
                drive.pause(*duration);
                Ok(())
            }
        };
        if let Err(fault) = step {
            return Played {
                done,
                short: Some(fault),
            };
        }
    }
    Played { done, short: None }
}

/// Whether `saved`, the scratch the editor saved, holds the `keys` typed
/// into it: a character a key, and the editor's own last line end, which
/// it writes after the text where none ends it (`implicit-trailing-newline`,
/// on by default).
#[must_use]
pub fn typed(saved: &str, keys: i64) -> bool {
    let characters = i64::try_from(saved.chars().count()).unwrap_or(i64::MAX);
    characters == keys || characters == keys.saturating_add(1) && saved.ends_with('\n')
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Conclusion {
    super::workload::run(super::workload::Workload::Typing, machine, settings)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_session_driver::input;
    use atomos_syscall::uinput::{KEY_DOT, KEY_ENTER};

    use super::{HELD, KEY_GAP, KEY_SPREAD, PROSE, Stroke, THOUGHT, played, strokes, typed};
    use crate::claims::resize::{Fault, Front};
    use crate::claims::workload::key_of;
    use crate::injection::{Drive, Error, Typing};

    /// The waits of `strokes`, each with the hold before it: the time from
    /// a key to the next.
    fn gaps(strokes: &[Stroke]) -> Vec<(u16, Duration)> {
        strokes
            .windows(2)
            .filter_map(|pair| match pair {
                [Stroke::Key(code), Stroke::Pause(wait)] => Some((*code, *wait + HELD)),
                _ => None,
            })
            .collect()
    }

    /// Verifies: M22.750's typing at a person's pace. Technique: boundary
    /// values of the rhythm over five minutes. Oracle: the study's rhythm
    /// (300 +- 120 ms a key, 1.5 to 3 s after a sentence).
    #[test]
    fn five_minutes_of_typing_keep_a_person_s_pace_and_end_within_them() {
        let seconds = 300;
        let typed = strokes(seconds);
        let span = Duration::from_secs(u64::from(seconds));
        let gaps = gaps(&typed);
        let mut after_sentences = 0;
        for (code, gap) in &gaps {
            if *code == KEY_DOT || *code == KEY_ENTER {
                after_sentences += 1;
                assert!((THOUGHT..=THOUGHT * 2).contains(gap), "{gap:?}");
            } else {
                assert!((KEY_GAP..=KEY_GAP + KEY_SPREAD).contains(gap), "{gap:?}");
            }
        }
        let total: Duration = gaps.iter().map(|(_, gap)| *gap).sum();
        assert!(total <= span, "{total:?}");
        // Within a key's longest wait of the end.
        assert!(total + THOUGHT * 2 > span, "{total:?}");
        // About 38 words a minute: some 190 keys a minute.
        assert!((700..1_000).contains(&gaps.len()), "{}", gaps.len());
        assert!(after_sentences > 5, "{after_sentences}");
        // The mean of the keys within a sentence is about 300 ms, in
        // milliseconds.
        let within: Vec<Duration> = gaps
            .iter()
            .filter(|(code, _)| *code != KEY_DOT && *code != KEY_ENTER)
            .map(|(_, gap)| *gap)
            .collect();
        let mean = within.iter().sum::<Duration>() / u32::try_from(within.len()).expect("few");
        assert!((280..320).contains(&mean.as_millis()), "{mean:?}");
        // The same rhythm every time.
        assert_eq!(strokes(seconds), typed);
        assert_eq!(strokes(0), Vec::<Stroke>::new());
    }

    /// Verifies: M22.750's typing. Technique: specification -- the keys
    /// typed are the prose's, in order, each a key the keyboard has, and
    /// the session's standing is asked before a sentence's first key and
    /// before every Return.
    #[test]
    fn the_prose_is_typed_key_by_key_on_keys_the_keyboard_has() {
        let keyboard = input::keyboard_description();
        let expected: Vec<u16> = PROSE.chars().filter_map(key_of).collect();
        assert_eq!(
            expected.len(),
            PROSE.chars().count(),
            "every character has its key"
        );
        let typed: Vec<u16> = strokes(60)
            .iter()
            .filter_map(|stroke| match stroke {
                Stroke::Key(code) => Some(*code),
                _ => None,
            })
            .collect();
        assert_eq!(typed, expected[..typed.len()]);
        assert!(typed.iter().all(|code| keyboard.keys.contains(code)));
        let first = strokes(60);
        assert_eq!(first[0], Stroke::Standing);
        assert_eq!(first[1], Stroke::Key(key_of('a').expect("a key")));
        // The second sentence's standing is asked after the first's full
        // stop and its space, before its first letter.
        let full_stop = first
            .iter()
            .position(|stroke| *stroke == Stroke::Key(KEY_DOT))
            .expect("a full stop");
        assert_eq!(
            first[full_stop + 2..full_stop + 5],
            [
                Stroke::Key(key_of(' ').expect("a key")),
                Stroke::Pause(first_pause(&first, full_stop + 3)),
                Stroke::Standing,
            ]
        );
        // Every Return is asked for: a lock screen would take it for a
        // password's attempt.
        let whole = strokes(300);
        let returns: Vec<usize> = whole
            .iter()
            .enumerate()
            .filter(|(_, stroke)| **stroke == Stroke::Key(KEY_ENTER))
            .map(|(at, _)| at)
            .collect();
        assert_ne!(returns.len(), 0);
        assert!(
            returns.iter().all(|&at| whole[at - 1] == Stroke::Standing),
            "{returns:?}"
        );
    }

    /// Verifies: M22.750's typing, typed whole. Technique: equivalence
    /// classes of what the editor saved -- the keys' characters, with the
    /// editor's own line end after them, with a character more or fewer,
    /// another layout's letters. Oracle: GtkSourceView's
    /// `implicit-trailing-newline`, which writes a line end after the text.
    #[test]
    fn the_saved_scratch_holds_a_character_a_key_and_the_editor_s_line_end() {
        assert!(typed("a laptop.", 9));
        assert!(typed("a laptop.\n", 9));
        assert!(typed("a laptop.\n\n", 10));
        // A German layout swaps the y and the z: the count holds.
        assert!(typed("a laptop thaz", 13));
        assert!(!typed("a laptop", 9));
        assert!(!typed("a laptop.x", 9));
        assert!(!typed("a laptop.\n\n", 9));
        assert!(typed("", 0));
        assert!(!typed("", 1));
        assert!(!typed("x", i64::MAX));
    }

    fn first_pause(strokes: &[Stroke], at: usize) -> Duration {
        match strokes[at] {
            Stroke::Pause(duration) => duration,
            _ => panic!("no pause at {at}: {:?}", &strokes[at - 2..=at]),
        }
    }

    /// A keyboard that keeps what it was asked, and refuses as told.
    #[derive(Debug, Default)]
    struct Keys {
        done: Vec<(u16, bool)>,
        paused: Duration,
        refusing_after: Option<usize>,
    }

    impl Drive for Keys {
        fn detach(&mut self) -> Result<(), Error> {
            Ok(())
        }

        fn pause(&mut self, duration: Duration) {
            self.paused += duration;
        }
    }

    impl Typing for Keys {
        fn attach_keyboard(&mut self) -> Result<String, Error> {
            Ok("/dev/input/event9".to_owned())
        }

        fn press(&mut self, code: u16, pressed: bool) -> Result<(), Error> {
            if self.refusing_after == Some(self.done.len()) {
                return Err(Error::Detached);
            }
            self.done.push((code, pressed));
            Ok(())
        }
    }

    /// Verifies: M22.750's typing into a session in front only. Technique:
    /// state transition -- typed whole, the session locked at the second
    /// sentence, a key refused. Oracle: specification.
    #[test]
    fn keys_are_pressed_held_and_let_go_and_a_locked_session_stops_the_typing() {
        // Two minutes: past the first sentence.
        let seconds = 120;
        let typed = strokes(seconds);
        let mut keys = Keys::default();
        let whole = played(&mut keys, &typed, &mut || Front::Open);
        assert!(whole.short.is_none());
        let count = typed.iter().filter(|s| matches!(s, Stroke::Key(_))).count();
        assert_eq!(whole.done, i64::try_from(count).expect("few"));
        assert_eq!(keys.done.len(), count * 2);
        assert!(
            keys.done
                .chunks(2)
                .all(|pair| pair[0].0 == pair[1].0 && pair[0].1 && !pair[1].1)
        );
        assert!(
            keys.paused <= Duration::from_secs(u64::from(seconds)),
            "{:?}",
            keys.paused
        );
        let mut asked = 0;
        let mut keys = Keys::default();
        let locked = played(&mut keys, &typed, &mut || {
            asked += 1;
            if asked == 1 {
                Front::Open
            } else {
                Front::Locked
            }
        });
        assert!(matches!(locked.short, Some(Fault::Session(Front::Locked))));
        let first_sentence = PROSE.find('.').expect("a sentence") + 1;
        // The first sentence and the space after it, nothing more.
        assert_eq!(locked.done, i64::try_from(first_sentence + 1).expect("few"));
        let mut keys = Keys {
            refusing_after: Some(3),
            ..Keys::default()
        };
        let refused = played(&mut keys, &typed, &mut || Front::Open);
        assert_eq!(refused.done, 1);
        assert!(matches!(
            refused.short,
            Some(Fault::Driven(Error::Detached))
        ));
    }
}

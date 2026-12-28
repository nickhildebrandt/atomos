// SPDX-License-Identifier: Apache-2.0

//! The keyboard as a person types on it: a name typed letter by letter,
//! a capital with the left Shift held, each key let go once it was pressed
//! ([`Keyboard`]).
//!
//! **Every key held is let go on every way out.** The keyboard keeps which
//! of its keys it holds: [`Keyboard::let_go`] lets each go, and so does
//! the keyboard's drop, which a panic's unwinding runs as well -- so that a
//! test that fails, or a driver that is ended, half-way through a word
//! leaves no key held in the person's session. A program that is killed
//! runs no drop: its device goes with its descriptor, and the kernel's
//! input core lets every key of a device it takes away go first
//! (`input_unregister_device`, Linux 6.12).
//!
//! A letter is typed where the US layout has it, which the compositor's
//! keyboard is by default (`Layout::default`): a layout that moves a
//! letter -- the German one's Y and Z -- types the one in its place.

use std::collections::BTreeSet;

use atomos_syscall::uinput::{Emitter, KEY_A, KEY_LEFT_SHIFT, KEY_Q, KEY_SPACE, KEY_Z};

use crate::input::{self, Error, Maker};

/// The rows of letters, each from its first key code on, in the US
/// layout's order.
const ROWS: [(u16, &str); 3] = [
    (KEY_Q, "qwertyuiop"),
    (KEY_A, "asdfghjkl"),
    (KEY_Z, "zxcvbnm"),
];

/// A key pressed and let go: its code, and whether the left Shift is held
/// around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stroke {
    /// The key's code.
    pub code: u16,
    /// Whether the left Shift is held around it.
    pub shifted: bool,
}

/// A character the keyboard has no key for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no key of the session driver's keyboard: only letters and spaces are typed")]
pub struct Untypable(pub char);

/// Why a text was not typed.
#[derive(Debug, thiserror::Error)]
pub enum Typing {
    /// A character of it has no key.
    #[error("the text was not typed")]
    Untypable(#[from] Untypable),
    /// The device refused a key.
    #[error("a key was not typed")]
    Sent(#[from] Error),
}

/// The strokes `text` is typed by: a letter's key, Shift held for a
/// capital, and the space bar.
///
/// # Errors
///
/// [`Untypable`] with the first character that is neither an ASCII letter
/// nor a space.
pub fn strokes(text: &str) -> Result<Vec<Stroke>, Untypable> {
    text.chars()
        .map(|character| {
            if character == ' ' {
                return Ok(Stroke {
                    code: KEY_SPACE,
                    shifted: false,
                });
            }
            let small = character.to_ascii_lowercase();
            ROWS.iter()
                .find_map(|(first, row)| {
                    let place = row.find(small)?;
                    let place = u16::try_from(place).ok()?;
                    Some(Stroke {
                        code: first + place,
                        shifted: character.is_ascii_uppercase(),
                    })
                })
                .ok_or(Untypable(character))
        })
        .collect()
}

/// The virtual keyboard a person types on, which knows the keys it holds.
#[derive(Debug)]
pub struct Keyboard<E: Emitter> {
    device: E,
    held: BTreeSet<u16>,
}

impl<E: Emitter> Keyboard<E> {
    /// The keyboard made by `maker`, no key held.
    ///
    /// # Errors
    ///
    /// [`Error::Opened`] or [`Error::Made`].
    pub fn made_by(maker: &impl Maker<Made = E>) -> Result<Self, Error> {
        Ok(Self {
            device: maker.make(&input::keyboard_description())?,
            held: BTreeSet::new(),
        })
    }

    /// The device it types through.
    #[must_use]
    pub const fn device(&self) -> &E {
        &self.device
    }

    /// The keys it holds, by their codes.
    #[must_use]
    pub const fn held(&self) -> &BTreeSet<u16> {
        &self.held
    }

    /// The key `code` pressed and held.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`]: the key is not held.
    pub fn press(&mut self, code: u16) -> Result<(), Error> {
        self.device
            .emit(&input::key(code, true))
            .map_err(Error::Sent)?;
        self.held.insert(code);
        Ok(())
    }

    /// The key `code` let go.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`]: the key is held still, and let go again at the
    /// latest when the keyboard is dropped.
    pub fn release(&mut self, code: u16) -> Result<(), Error> {
        self.device
            .emit(&input::key(code, false))
            .map_err(Error::Sent)?;
        self.held.remove(&code);
        Ok(())
    }

    /// The key `code` pressed and let go.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`].
    pub fn tap(&mut self, code: u16) -> Result<(), Error> {
        self.press(code)?;
        self.release(code)
    }

    /// `stroke` typed: Shift held around its key where it is shifted.
    ///
    /// # Errors
    ///
    /// [`Error::Sent`].
    pub fn stroke(&mut self, stroke: Stroke) -> Result<(), Error> {
        if stroke.shifted {
            self.press(KEY_LEFT_SHIFT)?;
        }
        self.tap(stroke.code)?;
        if stroke.shifted {
            self.release(KEY_LEFT_SHIFT)?;
        }
        Ok(())
    }

    /// `text` typed, stroke by stroke ([`strokes`]); nothing typed where a
    /// character of it has no key.
    ///
    /// # Errors
    ///
    /// [`Typing::Untypable`] before any key, and [`Typing::Sent`].
    pub fn type_text(&mut self, text: &str) -> Result<(), Typing> {
        for stroke in strokes(text)? {
            self.stroke(stroke)?;
        }
        Ok(())
    }

    /// Every key it holds let go, each tried whatever the one before it
    /// came to.
    ///
    /// # Errors
    ///
    /// The first [`Error::Sent`]: those keys are held still.
    pub fn let_go(&mut self) -> Result<(), Error> {
        let held: Vec<u16> = self.held.iter().copied().collect();
        let mut first = Ok(());
        for code in held {
            // Each key let go whatever the one before answered.
            let released = self.release(code);
            first = first.and(released);
        }
        first
    }
}

impl<E: Emitter> Drop for Keyboard<E> {
    /// Every key still held let go. A key the device refuses to let go has
    /// no one left to be told to: the device is taken away right after,
    /// and the kernel lets the key go as it takes it.
    fn drop(&mut self) {
        let _refused = self.let_go();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::rc::Rc;

    use atomos_syscall::uinput::{
        Description, Emitter, Event, KEY_A, KEY_D, KEY_ENTER, KEY_L, KEY_LEFT_SHIFT, KEY_M, KEY_P,
        KEY_Q, KEY_SPACE, KEY_Z, Kind,
    };
    use atomos_syscall_process::Errno;

    use super::{Keyboard, Stroke, Typing, Untypable, strokes};
    use crate::input::{Error, Maker, keyboard_description};

    /// Every key event a keyboard sent, as `(code, pressed)`, kept where the
    /// test still reads it once the keyboard is dropped.
    pub(crate) type Sent = Rc<RefCell<Vec<(u16, bool)>>>;

    /// Bytes written to a stream once a key is pressed: what the other end
    /// of a socket answers to that key, and to it alone.
    #[derive(Debug)]
    pub(crate) struct Answer {
        /// The key.
        pub(crate) key: u16,
        /// Where the answer is written.
        pub(crate) to: UnixStream,
        /// The answer.
        pub(crate) bytes: Vec<u8>,
    }

    /// An answer to come, written once.
    pub(crate) type Answering = Rc<RefCell<Option<Answer>>>;

    /// A device that keeps what it sent, refuses to let go of the keys it
    /// is told to refuse, and writes its answer once its key is pressed.
    #[derive(Debug, Default)]
    pub(crate) struct Kept {
        pub(crate) sent: Sent,
        pub(crate) refused: RefCell<Vec<u16>>,
        pub(crate) answer: Answering,
    }

    impl Emitter for Kept {
        fn emit(&self, events: &[Event]) -> Result<(), Errno> {
            for event in events {
                assert_eq!(event.kind, Kind::Key);
                if event.value == 0 && self.refused.borrow().contains(&event.code) {
                    return Err(Errno::NODEV);
                }
                self.sent.borrow_mut().push((event.code, event.value == 1));
                let mut answer = self.answer.borrow_mut();
                if event.value == 1
                    && let Some(mut answered) = answer.take_if(|answer| answer.key == event.code)
                {
                    answered.to.write_all(&answered.bytes).expect("answered");
                }
            }
            Ok(())
        }

        fn system_name(&self) -> Result<String, Errno> {
            Ok("input7".to_owned())
        }
    }

    /// A maker of one kept device, which notes what it was asked to make.
    #[derive(Debug, Default)]
    pub(crate) struct Keeping {
        pub(crate) sent: Sent,
        pub(crate) answer: Answering,
        made: RefCell<Vec<Description>>,
    }

    impl Maker for Keeping {
        type Made = Kept;

        fn make(&self, description: &Description) -> Result<Kept, Error> {
            self.made.borrow_mut().push(description.clone());
            Ok(Kept {
                sent: Rc::clone(&self.sent),
                answer: Rc::clone(&self.answer),
                ..Kept::default()
            })
        }
    }

    #[test]
    fn every_letter_is_typed_by_its_key_and_a_capital_with_shift() {
        // The rows are the kernel's: each runs on from its first key.
        assert_eq!((KEY_P - KEY_Q, KEY_L - KEY_A, KEY_M - KEY_Z), (9, 8, 6));
        let typed = strokes("Qp Al Zm").expect("typed");
        assert_eq!(
            typed,
            [
                Stroke {
                    code: KEY_Q,
                    shifted: true
                },
                Stroke {
                    code: KEY_P,
                    shifted: false
                },
                Stroke {
                    code: KEY_SPACE,
                    shifted: false
                },
                Stroke {
                    code: KEY_A,
                    shifted: true
                },
                Stroke {
                    code: KEY_L,
                    shifted: false
                },
                Stroke {
                    code: KEY_SPACE,
                    shifted: false
                },
                Stroke {
                    code: KEY_Z,
                    shifted: true
                },
                Stroke {
                    code: KEY_M,
                    shifted: false
                },
            ]
        );
        // Every letter of the alphabet has a key, and the keyboard has it.
        let keys = keyboard_description().keys;
        for stroke in strokes("abcdefghijklmnopqrstuvwxyz").expect("typed") {
            assert!(keys.contains(&stroke.code), "{stroke:?}");
        }
        assert_eq!(strokes(""), Ok(Vec::new()));
    }

    #[test]
    fn a_character_without_a_key_is_refused_by_itself() {
        for (text, character) in [
            ("files-1", '-'),
            ("2048", '2'),
            ("Gr\u{fc}\u{df}e", '\u{fc}'),
        ] {
            let refused = strokes(text).expect_err("no key");
            assert_eq!(refused, Untypable(character));
        }
        assert_eq!(
            Untypable('-').to_string(),
            "'-' is no key of the session driver's keyboard: only letters and spaces are typed"
        );
    }

    #[test]
    fn a_name_is_typed_key_by_key_and_nothing_is_held_after_it() {
        let maker = Keeping::default();
        let mut keyboard = Keyboard::made_by(&maker).expect("made");
        assert_eq!(maker.made.borrow()[0], keyboard_description());
        keyboard.type_text("Da").expect("typed");
        assert_eq!(
            *maker.sent.borrow(),
            [
                (KEY_LEFT_SHIFT, true),
                (KEY_D, true),
                (KEY_D, false),
                (KEY_LEFT_SHIFT, false),
                (KEY_A, true),
                (KEY_A, false),
            ]
        );
        assert!(keyboard.held().is_empty());
        assert_eq!(keyboard.device().system_name().expect("named"), "input7");
        // A text with a character of no key types nothing of it.
        let refused = keyboard.type_text("a-b").expect_err("refused");
        assert!(matches!(refused, Typing::Untypable(Untypable('-'))));
        assert_eq!(refused.to_string(), "the text was not typed");
        assert_eq!(maker.sent.borrow().len(), 6);
    }

    #[test]
    fn a_key_the_device_refuses_to_let_go_stays_held_and_is_tried_again() {
        let maker = Keeping::default();
        let mut keyboard = Keyboard::made_by(&maker).expect("made");
        keyboard.device.refused.borrow_mut().push(KEY_LEFT_SHIFT);
        let refused = keyboard
            .stroke(Stroke {
                code: KEY_D,
                shifted: true,
            })
            .expect_err("refused");
        assert!(matches!(refused, Error::Sent(Errno::NODEV)));
        assert_eq!(
            keyboard.held().iter().copied().collect::<Vec<_>>(),
            [KEY_LEFT_SHIFT]
        );
        // A capital: Shift held, and refused its letting go again.
        let typed = keyboard.type_text("A").expect_err("refused");
        assert!(matches!(typed, Typing::Sent(Error::Sent(Errno::NODEV))));
        assert_eq!(typed.to_string(), "a key was not typed");
        // Every key is tried, the refused one held still.
        keyboard.press(KEY_ENTER).expect("pressed");
        assert!(keyboard.let_go().is_err());
        assert_eq!(
            keyboard.held().iter().copied().collect::<Vec<_>>(),
            [KEY_LEFT_SHIFT]
        );
        assert!(
            maker
                .sent
                .borrow()
                .ends_with(&[(KEY_ENTER, true), (KEY_ENTER, false)])
        );
        keyboard.device.refused.borrow_mut().clear();
        keyboard.let_go().expect("let go");
        assert!(keyboard.held().is_empty());
        assert_eq!(maker.sent.borrow().last(), Some(&(KEY_LEFT_SHIFT, false)));
    }

    /// A driver ended mid-press -- its test failed while the key was down
    /// -- lets the key go as its keyboard is dropped.
    #[test]
    fn a_driver_ended_mid_press_lets_every_key_go() {
        let maker = Keeping::default();
        let ended = catch_unwind(AssertUnwindSafe(|| {
            let mut keyboard = Keyboard::made_by(&maker).expect("made");
            keyboard.press(KEY_LEFT_SHIFT).expect("pressed");
            keyboard.press(KEY_D).expect("pressed");
            panic!("the test failed with Shift and D held");
        }));
        assert!(ended.is_err());
        let sent = maker.sent.borrow();
        assert_eq!(
            *sent,
            [
                (KEY_LEFT_SHIFT, true),
                (KEY_D, true),
                (KEY_D, false),
                (KEY_LEFT_SHIFT, false),
            ]
        );
        drop(sent);
        // A keyboard dropped with nothing held sends nothing.
        let keyboard = Keyboard::made_by(&maker).expect("made");
        drop(keyboard);
        assert_eq!(maker.sent.borrow().len(), 4);
    }
}

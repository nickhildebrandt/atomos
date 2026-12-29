// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/screenshot.js`; the picture handed over in a sealed memory file,
//! not written as a PNG to the caller's path, and every capture flashed.
//!
//! `de.ts13.atomos.Compositor.Screenshot` (decision 0219): a picture of the
//! screen, or of an area of it, handed to the caller as a sealed memory
//! file.
//!
//! gnome-shell's `org.gnome.Shell.Screenshot` writes a PNG to a path its
//! caller names, as the compositor's user, and answers with the path: the
//! compositor writes the person's files where a caller says, and encodes an
//! image on its own thread. Here the compositor writes no file: the answer
//! carries the pixels in a memory file (`memfd_create`), sealed against
//! writing, shrinking and growing before it is sent, so that what the
//! caller reads is what was taken and no later write of anyone's changes
//! it. The caller -- the portal -- encodes and stores the picture where
//! the person chose, with the person's rights, not the compositor's.
//!
//! - `Screen(b cursor) -> (u width, u height, h pixels)`: the whole screen,
//!   every output.
//! - `Area(i x, i y, u width, u height, b cursor) -> (u width, u height, h
//!   pixels)`: an area wholly on it, in logical pixels, as gnome-shell's
//!   area is (`_checkArea`).
//!
//! The picture has the pixels of the highest scale of the outputs it shows
//! ([`crate::capture`]): an area of 100x100 on an output at 2 is 200x200.
//!
//! The pixels are four bytes each -- red, green, blue and alpha, the DRM
//! format `ABGR8888` -- in rows from the top, none padded:
//! `width * height * 4` bytes. Every picture is flashed
//! ([`crate::capture`]); gnome-shell's `flash` argument is not offered.

use std::fs::File;
use std::io::{self, Seek as _, Write as _};
use std::os::fd::OwnedFd;

use atomos_dbus::message::{self, Message};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_wayland::geometry::{Point, Rectangle, Size};

use crate::capture::{Asked, Picture};

/// The interface's name.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Compositor", "Screenshot");

/// The method that takes the whole output.
pub const SCREEN: &str = "Screen";

/// The method that takes an area of it.
pub const AREA: &str = "Area";

/// Why a call is not one of the interface's.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The interface has no such method.
    #[error("the interface {INTERFACE} has no method {0}")]
    UnknownMethod(String),
    /// The method's arguments are not of its signature.
    #[error("{member} takes ({expected}), not ({given})")]
    InvalidArgs {
        /// The method.
        member: &'static str,
        /// Its signature.
        expected: &'static str,
        /// The signature it was given.
        given: String,
    },
}

/// What the call of `member` with `signature` and `body` asks for.
///
/// # Errors
///
/// [`Error::UnknownMethod`] for a member the interface does not have,
/// [`Error::InvalidArgs`] for arguments of another signature.
pub fn asked(member: &str, signature: &str, body: &[Value]) -> Result<Asked, Error> {
    let invalid = |member, expected| Error::InvalidArgs {
        member,
        expected,
        given: signature.to_owned(),
    };
    match member {
        SCREEN => match body {
            [Value::Boolean(cursor)] => Ok(Asked {
                area: None,
                cursor: *cursor,
            }),
            _ => Err(invalid(SCREEN, "b")),
        },
        AREA => match body {
            [
                Value::Int32(x),
                Value::Int32(y),
                Value::Uint32(width),
                Value::Uint32(height),
                Value::Boolean(cursor),
            ] => Ok(Asked {
                // A length past what the logical space counts is on no
                // screen: refused as outside it.
                area: Some(Rectangle::new(
                    Point::new(*x, *y),
                    Size::new(
                        i32::try_from(*width).unwrap_or(i32::MAX),
                        i32::try_from(*height).unwrap_or(i32::MAX),
                    ),
                )),
                cursor: *cursor,
            }),
            _ => Err(invalid(AREA, "iiuub")),
        },
        other => Err(Error::UnknownMethod(other.to_owned())),
    }
}

/// The answer to `call` that hands over `picture`.
///
/// # Errors
///
/// When the memory file cannot be made, written or sealed, or the answer
/// made.
pub fn answer(call: &Message, picture: &Picture) -> Result<Message, Unanswerable> {
    let pixels = sealed(&picture.pixels).map_err(Unanswerable::Sealed)?;
    let body = vec![
        Value::Uint32(picture.width),
        Value::Uint32(picture.height),
        Value::UnixFd(0),
    ];
    let answer = Message::method_return(call)?.with_body(body)?;
    Ok(answer.with_fds(vec![pixels]))
}

/// Why a picture taken could not be handed over.
#[derive(Debug, thiserror::Error)]
pub enum Unanswerable {
    /// The memory file could not be made, written or sealed.
    #[error("the picture's memory file could not be made")]
    Sealed(#[source] io::Error),
    /// The answer could not be made.
    #[error("the answer could not be made")]
    Message(#[from] message::Error),
}

/// A memory file that holds `bytes`, read from its start, sealed against
/// any change and any further seal.
fn sealed(bytes: &[u8]) -> Result<OwnedFd, io::Error> {
    let mut file = File::from(atomos_syscall::fs::memfd_create(
        "atomos-compositor-picture",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    file.write_all(bytes)?;
    // The caller's descriptor shares this one's offset.
    file.rewind()?;
    atomos_syscall::fs::fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(OwnedFd::from(file))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::num::NonZeroU32;

    use atomos_dbus::message::Message;
    use atomos_dbus::value::Value;
    use atomos_error::said;
    use atomos_syscall::fs::SealFlags;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{AREA, Error, SCREEN, Unanswerable, answer, asked};
    use crate::capture::{Asked, Picture};

    #[test]
    fn each_method_s_arguments_say_what_is_asked() {
        assert_eq!(
            asked(SCREEN, "b", &[Value::Boolean(true)]).ok(),
            Some(Asked {
                area: None,
                cursor: true
            })
        );
        assert_eq!(
            asked(
                AREA,
                "iiuub",
                &[
                    Value::Int32(-1),
                    Value::Int32(2),
                    Value::Uint32(3),
                    Value::Uint32(4),
                    Value::Boolean(false)
                ]
            )
            .ok(),
            Some(Asked {
                area: Some(Rectangle::new(Point::new(-1, 2), Size::new(3, 4))),
                cursor: false
            })
        );
    }

    #[test]
    fn arguments_of_another_signature_or_another_method_are_refused() {
        assert_eq!(
            asked(SCREEN, "", &[]).map_err(|error| said(&error)),
            Err("Screen takes (b), not ()".to_owned())
        );
        assert_eq!(
            asked(AREA, "iiii", &[const { Value::Int32(0) }; 4]).map_err(|error| said(&error)),
            Err("Area takes (iiuub), not (iiii)".to_owned())
        );
        assert!(matches!(
            asked("ScreenshotWindow", "", &[]),
            Err(Error::UnknownMethod(member)) if member == "ScreenshotWindow"
        ));
        assert_eq!(
            said(&Error::UnknownMethod("Flash".to_owned())),
            "the interface de.ts13.atomos.Compositor.Screenshot has no method Flash"
        );
    }

    #[test]
    fn the_answer_hands_over_the_pixels_sealed_from_their_start() {
        let call = Message::method_call("/de/ts13/atomos/Compositor", SCREEN)
            .and_then(|call| call.with_sender(":1.9"))
            .expect("a call");
        // As the bus hands it over: sent, with its serial.
        let call = Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read");
        let pixels: Vec<u8> = (0..24).collect();
        let mut answer = answer(
            &call,
            &Picture {
                width: 3,
                height: 2,
                pixels: pixels.clone(),
            },
        )
        .expect("an answer");
        assert_eq!(
            answer.body().expect("a body"),
            &[Value::Uint32(3), Value::Uint32(2), Value::UnixFd(0)][..]
        );
        let fds = answer.take_fds();
        let [descriptor] = <[_; 1]>::try_from(fds).expect("one descriptor");
        assert_eq!(
            atomos_syscall::fs::fcntl_get_seals(&descriptor),
            Ok(SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)
        );
        let mut file = File::from(descriptor);
        let mut read = Vec::new();
        file.read_to_end(&mut read).expect("read");
        assert_eq!(read, pixels);
        // Sealed: nobody writes it, the compositor included.
        assert!(file.write_all(b"x").is_err());
        assert!(file.set_len(0).is_err());
    }

    #[test]
    fn a_picture_that_cannot_be_handed_over_says_why() {
        assert_eq!(
            said(&Unanswerable::Message(
                atomos_dbus::message::Error::NotACall
            )),
            "the answer could not be made: only a method call that was sent is replied to"
        );
    }
}

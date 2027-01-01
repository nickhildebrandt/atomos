// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's messages, read by `atomos-picture` from a helper
//! that decoded a picture a program must not trust, and its requests, read
//! by the helper (decision 0247; CONTRIBUTING.md 7: every parser boundary
//! -- a helper the picture took over writes what it likes). What is
//! checked, and nothing more:
//!
//! - the bytes are a message or refused with a malformation that says
//!   itself, never a panic, and a message read is written back as exactly
//!   the bytes it was read from;
//! - a frame's header read holds to the protocol's bounds: each stored side
//!   1 to `LONGEST_SIDE`, the two at most `MOST_PIXELS`, the frame 1 to the
//!   stored size, a stride of exactly a row;
//! - a refusal at a bound read carries the sides its kind declares (decision
//!   0247 as amended 2026-12-30): a side too long, both sides 1 or more and
//!   the longer past `LONGEST_SIDE`; too many pixels, none or both sides 1
//!   to `LONGEST_SIDE`; every other refusal, none;
//! - the bytes read as a request are one written back as they were read,
//!   its box in bounds, the most its decode may hold none or a whole count
//!   of mebibytes, one to 65,535 (attack-r30-1);
//! - each comes as the one channel hands it over (decision 0350,
//!   `atomos_fuzz::channel`): an answer with nothing beside it, read by
//!   the frame as the raw reader (`protocol::read`) reads it, a request
//!   with a memory file beside it -- and, without one, never read as a
//!   request.
//!
//! Checksums: none.

use std::os::fd::AsFd as _;

use atomos_confinement::channel::{Fault, Messages as _};
use atomos_fuzz::channel::framed;
use atomos_picture::protocol::{
    self, Answers, LONGEST_MESSAGE, LONGEST_SIDE, MOST_PIXELS, Message, REQUEST_LENGTH, Refusal,
    Requests, Size,
};
use atomos_syscall::fs::{FileType, MemfdFlags, memfd_create};

/// One run.
fn exercise(data: &[u8]) {
    // The raw reader of an answer, which the channel's frame reads by.
    let raw = protocol::read(data);
    framed::<Answers>(data, &[], |read| match read {
        Ok(received) => {
            let message = &received.message;
            assert_eq!(
                raw.as_ref().ok(),
                Some(message),
                "the channel reads as the raw reader"
            );
            assert_eq!(message.bytes(), data, "a message is written as it was read");
            assert!(data.len() <= LONGEST_MESSAGE, "no message past the longest");
            assert_eq!(Answers::descriptors(message), [], "an answer carries none");
            if let Message::Refused(refusal) = message {
                let held = match refusal {
                    Refusal::SideTooLong(sides) => {
                        sides.width >= 1
                            && sides.height >= 1
                            && sides.width.max(sides.height) > LONGEST_SIDE
                    }
                    Refusal::TooManyPixels(Some(sides)) => {
                        (1..=LONGEST_SIDE).contains(&sides.width)
                            && (1..=LONGEST_SIDE).contains(&sides.height)
                    }
                    _ => refusal.sides().is_none(),
                };
                assert!(held, "a refusal carries the sides its kind declares");
            }
            if let Message::Frame(header) = message {
                assert!(
                    (1..=LONGEST_SIDE).contains(&header.stored_width)
                        && (1..=LONGEST_SIDE).contains(&header.stored_height)
                        && u64::from(header.stored_width) * u64::from(header.stored_height)
                            <= MOST_PIXELS,
                    "a stored size in bounds"
                );
                assert!(
                    (1..=header.stored_width).contains(&header.width)
                        && (1..=header.stored_height).contains(&header.height),
                    "a frame within its picture"
                );
                assert_eq!(
                    u64::from(header.stride),
                    u64::from(header.width) * header.memory.pixel_bytes() as u64,
                    "a stride of a row"
                );
            }
        }
        Err(Fault::Malformed(malformed)) => {
            assert!(
                raw.is_err(),
                "the channel refuses what the raw reader reads"
            );
            assert!(
                !malformed.to_string().is_empty(),
                "a malformation says itself"
            );
        }
        Err(_) => {}
    });
    let memory = memfd_create("read_picture_message", MemfdFlags::empty()).expect("a memory");
    framed::<Requests>(data, &[memory.as_fd()], |read| match read {
        Ok(received) => {
            let request = &received.message;
            assert_eq!(
                request.bytes()[..],
                *data,
                "a request is written as it was read"
            );
            assert!(data.len() <= REQUEST_LENGTH, "no request past the longest");
            assert_eq!(
                Requests::descriptors(request),
                [FileType::RegularFile],
                "a request carries its memory"
            );
            assert!(
                request.most_bytes().is_none_or(
                    |most| most % (1 << 20) == 0 && (1..=65_535).contains(&(most >> 20))
                ),
                "a bound of whole mebibytes"
            );
            if let Size::Fitted { width, height } = request.size() {
                assert!(
                    (1..=LONGEST_SIDE).contains(&width) && (1..=LONGEST_SIDE).contains(&height),
                    "a box in bounds"
                );
            }
        }
        Err(Fault::Malformed(malformed)) => assert!(
            !malformed.to_string().is_empty(),
            "a malformation says itself"
        ),
        Err(_) => {}
    });
    framed::<Requests>(data, &[], |read| {
        assert!(read.is_err(), "a request read without its memory");
    });
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}

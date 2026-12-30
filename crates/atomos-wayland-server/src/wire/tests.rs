// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-backend`: `src/test/many_args.rs`,
//! `src/test/object_args.rs`; each case written anew against this crate's
//! interface.
//!
//! The wire format: frames read whole or not at all, every argument only
//! from its frame, and what is written read back as it was.

#![cfg(test)]

use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use proptest::prelude::*;
use wayland_backend::protocol::{AllowNull, Argument, ArgumentType, Message};

use super::{
    Arguments, Framing, HEADER, Header, LONGEST, Malformed, Unwritable, arguments, frame, write,
};

/// The two words of a header.
fn header(sender: u32, opcode: u16, length: usize) -> Vec<u8> {
    let mut bytes = sender.to_ne_bytes().to_vec();
    let word = (u32::try_from(length).expect("a length of 16 bits") << 16) | u32::from(opcode);
    bytes.extend_from_slice(&word.to_ne_bytes());
    bytes
}

/// A frame of `words` after its header, its length word saying it whole.
fn framed(words: &[u32]) -> Vec<u8> {
    let mut bytes = header(3, 1, HEADER + 4 * words.len());
    for word in words {
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    bytes
}

/// No descriptor came.
const fn none() -> Option<OwnedFd> {
    None
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_is_whole_only_once_its_length_word_s_bytes_are_there() {
    assert_eq!(frame(&[]), Framing::Incomplete);
    assert_eq!(frame(&header(3, 1, 12)[..7]), Framing::Incomplete);
    let mut bytes = header(3, 1, 12);
    assert_eq!(frame(&bytes), Framing::Incomplete);
    bytes.extend_from_slice(&[0; 3]);
    assert_eq!(frame(&bytes), Framing::Incomplete);
    bytes.push(0);
    let whole = Header {
        sender: 3,
        opcode: 1,
        length: 12,
    };
    assert_eq!(frame(&bytes), Framing::Whole(whole));
    // The next message's bytes behind it change nothing.
    bytes.extend_from_slice(&header(4, 0, 8));
    assert_eq!(frame(&bytes), Framing::Whole(whole));
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_length_word_past_the_longest_message_is_never_waited_for() {
    let longest = header(3, 1, LONGEST);
    assert_eq!(frame(&longest), Framing::Incomplete);
    let past = header(3, 1, LONGEST + 4);
    assert_eq!(
        frame(&past),
        Framing::TooLong(Header {
            sender: 3,
            opcode: 1,
            length: LONGEST + 4,
        })
    );
    // The largest the word says.
    let mut largest = 3_u32.to_ne_bytes().to_vec();
    largest.extend_from_slice(&u32::MAX.to_ne_bytes());
    assert!(matches!(
        frame(&largest),
        Framing::TooLong(Header { opcode: 0xFFFF, .. })
    ));
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_shorter_than_its_header_is_whole_and_too_short_to_read() {
    let bytes = header(3, 1, 4);
    let Framing::Whole(read) = frame(&bytes) else {
        panic!("a whole frame");
    };
    assert_eq!(read.length, 4);
    assert_eq!(arguments(&bytes[..4], &[], none), Err(Malformed::Short));
    assert_eq!(arguments(&bytes, &[], none).map(|read| read.len()), Ok(0));
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn an_argument_past_its_frame_is_too_short_whatever_follows_the_frame() {
    // Two words asked, one in the frame; the next message's header after
    // it is never read as the second.
    let mut bytes = framed(&[7]);
    let frame_length = bytes.len();
    bytes.extend_from_slice(&header(3, 0, 8));
    let signature = [ArgumentType::Uint, ArgumentType::Uint];
    assert_eq!(
        arguments(&bytes[..frame_length], &signature, none),
        Err(Malformed::Short)
    );
    // A string whose length runs past the frame, and one whose padding
    // does.
    let string = [ArgumentType::Str(AllowNull::No)];
    assert_eq!(
        arguments(&framed(&[9, 0, 0]), &string, none),
        Err(Malformed::Short)
    );
    // Its padding past the frame: a frame of no whole number of words.
    let mut short_padding = framed(&[5]);
    short_padding.extend_from_slice(b"abcd\0");
    assert_eq!(
        arguments(&short_padding, &string, none),
        Err(Malformed::Unaligned)
    );
    // An array likewise.
    assert_eq!(
        arguments(&framed(&[16, 0]), &[ArgumentType::Array], none),
        Err(Malformed::Short)
    );
    // What follows the last argument inside its frame is ignored.
    assert_eq!(
        arguments(&framed(&[7, 8]), &[ArgumentType::Uint], none).map(|read| read.len()),
        Ok(1)
    );
}

/// Verifies: R22.32. Technique: partition. Oracle: specification.
#[test]
fn a_request_without_its_descriptor_is_refused_and_one_that_came_is_taken_in_order() {
    let signature = [ArgumentType::Fd, ArgumentType::Uint, ArgumentType::Fd];
    let bytes = framed(&[5]);
    assert_eq!(
        arguments(&bytes, &signature, none),
        Err(Malformed::DescriptorExpected)
    );
    let mut queued: Vec<OwnedFd> = (0..2)
        .map(|_| File::open("/dev/null").expect("a descriptor").into())
        .collect();
    let numbers: Vec<i32> = queued.iter().map(std::os::fd::AsRawFd::as_raw_fd).collect();
    queued.reverse();
    let read = arguments(&bytes, &signature, || queued.pop()).expect("read");
    let taken: Vec<i32> = read
        .iter()
        .filter_map(|argument| match argument {
            Argument::Fd(descriptor) => Some(std::os::fd::AsRawFd::as_raw_fd(descriptor)),
            _ => None,
        })
        .collect();
    assert_eq!(taken, numbers);
    // One came for two.
    let mut one: Vec<OwnedFd> = vec![File::open("/dev/null").expect("a descriptor").into()];
    assert_eq!(
        arguments(&bytes, &signature, || one.pop()),
        Err(Malformed::DescriptorExpected)
    );
}

/// Verifies: R22.32. Technique: partition. Oracle: specification (the
/// Wayland wire format: a string is its bytes and one terminating NUL).
#[test]
fn a_string_without_its_nul_or_with_one_inside_is_refused_each_for_what_it_is() {
    let string = [ArgumentType::Str(AllowNull::No)];
    let mut unterminated = framed(&[4]);
    unterminated.extend_from_slice(b"abcd");
    assert_eq!(
        arguments(&unterminated, &string, none),
        Err(Malformed::Unterminated)
    );
    let mut inner = framed(&[4]);
    inner.extend_from_slice(b"a\0c\0");
    assert_eq!(arguments(&inner, &string, none), Err(Malformed::InnerNul));
    // The differential's case (archreview-r132 R132-16): terminated, and
    // a NUL inside.
    let mut cut = framed(&[8]);
    cut.extend_from_slice(b"ab\0cdef\0");
    assert_eq!(arguments(&cut, &string, none), Err(Malformed::InnerNul));
    // A NUL alone is the empty string.
    let mut empty = framed(&[1]);
    empty.extend_from_slice(b"\0\0\0\0");
    let read = arguments(&empty, &string, none).expect("read");
    assert!(matches!(&read[..], [Argument::Str(Some(text))] if text.as_bytes().is_empty()));
    let mut whole = framed(&[4]);
    whole.extend_from_slice(b"abc\0");
    let read = arguments(&whole, &string, none).expect("read");
    assert!(matches!(&read[..], [Argument::Str(Some(text))] if text.as_bytes() == b"abc"));
}

/// Verifies: R22.32. Technique: decision-table. Oracle: specification.
#[test]
fn a_null_is_read_only_where_the_protocol_allows_one() {
    let null = framed(&[0]);
    let cases = [
        (ArgumentType::Object(AllowNull::No), false),
        (ArgumentType::Object(AllowNull::Yes), true),
        (ArgumentType::Str(AllowNull::No), false),
        (ArgumentType::Str(AllowNull::Yes), true),
        (ArgumentType::NewId, false),
        (ArgumentType::Uint, true),
        (ArgumentType::Int, true),
        (ArgumentType::Fixed, true),
        (ArgumentType::Array, true),
    ];
    for (kind, allowed) in cases {
        let read = arguments(&null, &[kind], none);
        assert_eq!(read.is_ok(), allowed, "{kind:?}");
        if !allowed {
            assert_eq!(read.err(), Some(Malformed::Null), "{kind:?}");
        }
    }
}

/// Verifies: R22.32. Technique: partition. Oracle: specification (each
/// sentence says what the wire format's rule it names refuses).
#[test]
fn every_malformation_is_said_for_what_it_is() {
    let said: Vec<&str> = [
        Malformed::Short,
        Malformed::Unaligned,
        Malformed::DescriptorExpected,
        Malformed::Unterminated,
        Malformed::InnerNul,
        Malformed::Null,
        Malformed::TooLong,
    ]
    .into_iter()
    .map(Malformed::said)
    .collect();
    assert_eq!(
        said,
        [
            "the message ends before its header and arguments do",
            "the message's length is no whole number of words",
            "a descriptor it takes did not come",
            "a string does not end in its NUL",
            "a string holds a NUL before its end",
            "a null where the protocol allows none",
            "the message is longer than the 4096 bytes the wire carries",
        ]
    );
    assert_eq!(LONGEST, 4096, "the words name the bound");
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification (the
/// Wayland wire format: a header of two words, and every argument a whole
/// number of words).
#[test]
fn a_frame_of_no_whole_number_of_words_is_refused_whatever_it_holds() {
    // A request of no arguments, at the header's 8 bytes and at 9.
    let mut eight = header(3, 0, 8);
    assert_eq!(arguments(&eight, &[], none).map(|read| read.len()), Ok(0));
    eight.push(0);
    assert_eq!(arguments(&eight, &[], none), Err(Malformed::Unaligned));
    // The hostile-client suite's case (desktop-quality stability §6.1,
    // `size_unaligned`): a sync of 9 bytes, its word's 4 sent behind it.
    let mut sync = header(1, 0, 9);
    sync.extend_from_slice(&[0; 1]);
    assert_eq!(
        arguments(&sync, &[ArgumentType::NewId], none),
        Err(Malformed::Unaligned)
    );
    // Every length from the header to two words past it: refused exactly
    // where it is no whole number of words.
    for length in HEADER..=HEADER + 8 {
        let mut bytes = header(3, 0, length);
        bytes.resize(length, 0);
        assert_eq!(
            arguments(&bytes, &[], none).is_ok(),
            length % 4 == 0,
            "{length}"
        );
    }
}

/// A message of `args` on object 5, opcode 2.
fn message(args: Arguments<u32, BorrowedFd<'_>>) -> Message<u32, BorrowedFd<'_>> {
    Message {
        sender_id: 5,
        opcode: 2,
        args,
    }
}

/// Verifies: R22.32. Technique: boundary. Oracle: specification.
#[test]
fn an_event_longer_than_the_longest_message_is_not_written_and_changes_nothing() {
    // A header and the array's length word leave LONGEST - 12 for it.
    let fits = vec![0_u8; LONGEST - 12];
    let mut bytes = Vec::new();
    let mut descriptors = Vec::new();
    write(
        &message([Argument::Array(Box::new(fits))].into_iter().collect()),
        &mut bytes,
        &mut descriptors,
    )
    .expect("written");
    assert_eq!(bytes.len(), LONGEST);
    let past = vec![0_u8; LONGEST - 11];
    assert_eq!(
        write(
            &message([Argument::Array(Box::new(past))].into_iter().collect()),
            &mut bytes,
            &mut descriptors,
        ),
        Err(Unwritable::TooLong)
    );
    assert_eq!(bytes.len(), LONGEST);
}

/// Verifies: R22.33. Technique: partition. Oracle: specification.
#[test]
fn an_event_s_descriptor_is_duplicated_beside_its_bytes_and_takes_none_of_them() {
    let file = File::open("/dev/null").expect("a descriptor");
    let mut bytes = Vec::new();
    let mut descriptors = Vec::new();
    let args: Arguments<u32, BorrowedFd<'_>> = [Argument::Fd(file.as_fd())].into_iter().collect();
    write(&message(args), &mut bytes, &mut descriptors).expect("written");
    assert_eq!(bytes.len(), HEADER);
    assert_eq!(descriptors.len(), 1);
    assert_ne!(
        std::os::fd::AsRawFd::as_raw_fd(&descriptors[0]),
        std::os::fd::AsRawFd::as_raw_fd(&file)
    );
}

/// One argument and the type the protocol says it by.
fn argument() -> impl Strategy<Value = (ArgumentType, Argument<u32, ()>)> {
    let text = proptest::collection::vec(1_u8..=255, 0..40)
        .prop_map(|bytes| Box::new(CString::new(bytes).expect("no NUL inside")));
    prop_oneof![
        any::<i32>().prop_map(|value| (ArgumentType::Int, Argument::Int(value))),
        any::<u32>().prop_map(|value| (ArgumentType::Uint, Argument::Uint(value))),
        any::<i32>().prop_map(|value| (ArgumentType::Fixed, Argument::Fixed(value))),
        any::<u32>().prop_map(|value| (
            ArgumentType::Object(AllowNull::Yes),
            Argument::Object(value)
        )),
        (1_u32..).prop_map(|value| (ArgumentType::NewId, Argument::NewId(value))),
        text.prop_map(|text| (ArgumentType::Str(AllowNull::No), Argument::Str(Some(text)))),
        Just((ArgumentType::Str(AllowNull::Yes), Argument::Str(None))),
        proptest::collection::vec(any::<u8>(), 0..40)
            .prop_map(|bytes| (ArgumentType::Array, Argument::Array(Box::new(bytes)))),
        Just((ArgumentType::Fd, Argument::Fd(()))),
    ]
}

/// `argument` with its descriptor, where it is one, as `descriptor`.
fn with<'a>(
    argument: &Argument<u32, ()>,
    descriptor: BorrowedFd<'a>,
) -> Argument<u32, BorrowedFd<'a>> {
    match argument {
        Argument::Int(value) => Argument::Int(*value),
        Argument::Uint(value) => Argument::Uint(*value),
        Argument::Fixed(value) => Argument::Fixed(*value),
        Argument::Object(value) => Argument::Object(*value),
        Argument::NewId(value) => Argument::NewId(*value),
        Argument::Str(text) => Argument::Str(text.clone()),
        Argument::Array(bytes) => Argument::Array(bytes.clone()),
        Argument::Fd(()) => Argument::Fd(descriptor),
    }
}

/// `argument` with its descriptor, where it is one, said as none.
fn without(argument: &Argument<u32, OwnedFd>) -> Argument<u32, ()> {
    match argument {
        Argument::Int(value) => Argument::Int(*value),
        Argument::Uint(value) => Argument::Uint(*value),
        Argument::Fixed(value) => Argument::Fixed(*value),
        Argument::Object(value) => Argument::Object(*value),
        Argument::NewId(value) => Argument::NewId(*value),
        Argument::Str(text) => Argument::Str(text.clone()),
        Argument::Array(bytes) => Argument::Array(bytes.clone()),
        Argument::Fd(_) => Argument::Fd(()),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R22.32. Technique: property. Oracle: relation.
    #[test]
    fn a_message_written_is_read_back_as_it_was_and_its_frame_whole(
        written in proptest::collection::vec(argument(), 0..12),
    ) {
        let file = File::open("/dev/null").expect("a descriptor");
        let (signature, plain): (Vec<ArgumentType>, Vec<Argument<u32, ()>>) =
            written.into_iter().unzip();
        let args = plain.iter().map(|argument| with(argument, file.as_fd())).collect();
        let mut bytes = Vec::new();
        let mut descriptors = Vec::new();
        write(&message(args), &mut bytes, &mut descriptors).expect("written");
        prop_assert_eq!(bytes.len() % 4, 0);
        let Framing::Whole(read_header) = frame(&bytes) else {
            return Err(TestCaseError::fail("a whole frame"));
        };
        prop_assert_eq!(read_header, Header { sender: 5, opcode: 2, length: bytes.len() });
        descriptors.reverse();
        let read = arguments(&bytes, &signature, || descriptors.pop()).expect("read back");
        prop_assert!(descriptors.is_empty());
        // Compared as said: the vocabulary compares no arguments without
        // descriptors of their own.
        let read: Vec<String> = read.iter().map(|argument| format!("{:?}", without(argument))).collect();
        let plain: Vec<String> = plain.iter().map(|argument| format!("{argument:?}")).collect();
        prop_assert_eq!(read, plain);
        // The frame cut anywhere short is waited for.
        for cut in 0..bytes.len() {
            prop_assert_eq!(frame(&bytes[..cut]), Framing::Incomplete);
        }
    }
}
